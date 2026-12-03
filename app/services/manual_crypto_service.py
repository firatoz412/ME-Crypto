import hashlib
import hmac
from app.services.kriptogramAES import KriptogramAES

class ManualCryptoService:

    P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
    P256_A = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC

    # RFC 3526 2048-bit MODP Group Asalı
    DH_P = int(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
        "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
        "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
        "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
        "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
        "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
        "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
        "15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16
    )

    @staticmethod
    def encrypt_message(plaintext: str, aes_key: bytes) -> bytes:
        return KriptogramAES.encrypt_text(plaintext, aes_key)

    @staticmethod
    def decrypt_message(ciphertext: bytes, aes_key: bytes) -> str:
        return KriptogramAES.decrypt_text(ciphertext, aes_key)

# --- Manuel HKDF-SHA256 (RFC 5869) ---
    @staticmethod
    def hkdf_sha256(ikm: bytes, length: int = 16, salt: bytes = b"", info: bytes = b"") -> bytes:
        if not salt:
            salt = b"\x00" * 32
        prk = hmac.new(salt, ikm, hashlib.sha256).digest()
        okm = b""
        t = b""
        counter = 1
        while len(okm) < length:
            t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
            okm += t
            counter += 1
        return okm[:length]

    # --- Manuel MGF1-SHA1 (RFC 8017 OAEP için) ---
    @staticmethod
    def _mgf1_sha1(seed: bytes, mask_len: int) -> bytes:
        t = bytearray()
        counter = 0
        while len(t) < mask_len:
            c = counter.to_bytes(4, byteorder="big")
            t.extend(hashlib.sha1(seed + c).digest())
            counter += 1
        return bytes(t[:mask_len])

    # --- Manuel RSA-OAEP (SHA-1) Çözme ---
    @classmethod
    def rsa_decrypt_aes_key(cls, private_key, encrypted_aes_key: bytes) -> bytes:
        k = (private_key.n.bit_length() + 7) // 8
        h_len = 20  # SHA-1 çıktı uzunluğu

        if len(encrypted_aes_key) != k or k < 2 * h_len + 2:
            raise ValueError("Geçersiz RSA şifreli anahtar uzunluğu.")

        # Modüler üs alma: m = c^d mod n
        c_int = int.from_bytes(encrypted_aes_key, byteorder="big")
        m_int = pow(c_int, int(private_key.d), int(private_key.n))
        em = m_int.to_bytes(k, byteorder="big")

        y = em[0]
        masked_seed = em[1:1 + h_len]
        masked_db = em[1 + h_len:]

        seed_mask = cls._mgf1_sha1(masked_db, h_len)
        seed = bytes(a ^ b for a, b in zip(masked_seed, seed_mask))

        db_mask = cls._mgf1_sha1(seed, k - h_len - 1)
        db = bytes(a ^ b for a, b in zip(masked_db, db_mask))

        l_hash = hashlib.sha1(b"").digest()
        if y != 0 or db[:h_len] != l_hash:
            raise ValueError("RSA-OAEP doğrulaması başarısız.")

        # 0x00 dolgularından sonra 0x01 ayırıcısını bul
        idx = h_len
        while idx < len(db) and db[idx] == 0:
            idx += 1
        if idx >= len(db) or db[idx] != 1:
            raise ValueError("RSA-OAEP dolgu ayırıcısı bulunamadı.")

        return db[idx + 1:]

    # --- Manuel DH Ortak Anahtar Türetme ---
    @classmethod
    def dh_shared_key(cls, private_key: int, pub_hex: str) -> bytes:
        y = int(pub_hex, 16)
        if not (1 < y < cls.DH_P - 1):
            raise ValueError("Geçersiz DH açık değeri.")

        shared_secret_int = pow(y, private_key, cls.DH_P)
        shared_secret_bytes = shared_secret_int.to_bytes(256, byteorder="big")
        return cls.hkdf_sha256(shared_secret_bytes, 16)

    # --- Manuel ECC (P-256) Nokta Toplama ve Skaler Çarpım ---
    @classmethod
    def _ecc_point_add(cls, p1, p2):
        if p1 is None:
            return p2
        if p2 is None:
            return p1

        x1, y1 = p1
        x2, y2 = p2
        p = cls.P256_P

        if x1 == x2 and (y1 + y2) % p == 0:
            return None

        if p1 == p2:
            lam = ((3 * x1 * x1 + cls.P256_A) * pow(2 * y1, -1, p)) % p
        else:
            lam = ((y2 - y1) * pow(x2 - x1, -1, p)) % p

        x3 = (lam * lam - x1 - x2) % p
        y3 = (lam * (x1 - x3) - y1) % p
        return (x3, y3)

    @classmethod
    def _ecc_scalar_mult(cls, k: int, point):
        result = None
        addend = point
        while k > 0:
            if k & 1:
                result = cls._ecc_point_add(result, addend)
            addend = cls._ecc_point_add(addend, addend)
            k >>= 1
        return result

    @classmethod
    def ecc_shared_key(cls, private_key, client_public_key) -> bytes:
        d = int(private_key.d)
        qx = int(client_public_key.pointQ.x)
        qy = int(client_public_key.pointQ.y)

        shared_point = cls._ecc_scalar_mult(d, (qx, qy))
        if shared_point is None:
            raise ValueError("Geçersiz ECC ortak noktası.")

        shared_secret = shared_point[0].to_bytes(32, byteorder="big")
        return cls.hkdf_sha256(shared_secret, 16)

    # --- Manuel Kyber Shared Secret -> AES Anahtarı ---
    @classmethod
    def kyber_shared_to_aes(cls, shared_secret: bytes) -> bytes:
        return cls.hkdf_sha256(shared_secret, 16)
        """
        
        # Örnek Kullanım
anahtar = b"0123456789abc3ef" 
mesaj = "Bu mesaj manuel KriptogramAES ile şifreleniyor!"

# Şifreleme
sifreli_veri = ManualCryptoService.encrypt_message(mesaj, anahtar)
print(f"Şifreli (Hex): {sifreli_veri.hex()}")

# Çözme
cozulmus_mesaj = ManualCryptoService.decrypt_message(sifreli_veri, anahtar)
print(f"Çözülen Metin: {cozulmus_mesaj}")
        """