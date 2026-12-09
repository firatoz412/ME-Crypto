import os
import time
import hashlib
import hmac


class RsaService:
    E = 65537
    HLEN = 20 

    _SMALL_PRIMES = [p for p in range(3, 2000, 2)
                     if all(p % d for d in range(3, int(p ** 0.5) + 1, 2))]

    #genişletilmiş öklid
    @staticmethod
    def _egcd(a, b):
        x0, x1, y0, y1 = 1, 0, 0, 1
        while b:
            q = a // b
            a, b = b, a - q * b
            x0, x1 = x1, x0 - q * x1
            y0, y1 = y1, y0 - q * y1
        return a, x0, y0

    #modüler ters
    @classmethod
    def _modinv(cls, a, m):
        g, x, _ = cls._egcd(a, m)
        if g != 1:
            raise ValueError("Ters eleman yok")
        return x % m

    #asallık testi (Miller-Rabin)
    @classmethod
    def _is_prime(cls, n, rounds=40):
        if n < 2:
            return False
        for p in cls._SMALL_PRIMES:
            if n == p:
                return True
            if n % p == 0:
                return False
        d, r = n - 1, 0
        while d % 2 == 0:
            d //= 2
            r += 1
        for _ in range(rounds):
            a = 2 + int.from_bytes(os.urandom((n.bit_length() + 7) // 8), "big") % (n - 3)
            x = pow(a, d, n)
            if x in (1, n - 1):
                continue
            for _ in range(r - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                return False
        return True

    #rsa için gerekli asal sayıları üretir.
    @classmethod
    def _generate_prime(cls, bits):
        while True:
            c = int.from_bytes(os.urandom(bits // 8), "big")
            c |= (1 << (bits - 1)) | (1 << (bits - 2)) | 1  # üst 2 bit + tek sayı
            if cls._is_prime(c) and (c - 1) % cls.E != 0:
                return c


    #OAEP
    @classmethod
    def _mgf1(cls, seed, length):
        out = b""
        counter = 0
        while len(out) < length:
            out += hashlib.sha1(seed + counter.to_bytes(4, "big")).digest()
            counter += 1
        return out[:length]

    @staticmethod
    def _xor(a, b):
        return bytes(x ^ y for x, y in zip(a, b))
    
    @classmethod
    def _oaep_encode(cls, msg, k):
        h = cls.HLEN
        if len(msg) > k - 2 * h - 2:
            raise ValueError("Mesaj RSA-OAEP için çok uzun")
        l_hash = hashlib.sha1(b"").digest()
        ps = b"\x00" * (k - len(msg) - 2 * h - 2)
        db = l_hash + ps + b"\x01" + msg
        seed = os.urandom(h)
        masked_db = cls._xor(db, cls._mgf1(seed, k - h - 1))
        masked_seed = cls._xor(seed, cls._mgf1(masked_db, h))
        return b"\x00" + masked_seed + masked_db
    

    @classmethod
    def _oaep_decode(cls, em, k):
        h = cls.HLEN
        l_hash = hashlib.sha1(b"").digest()
        y, masked_seed, masked_db = em[0], em[1:1 + h], em[1 + h:]
        seed = cls._xor(masked_seed, cls._mgf1(masked_db, h))
        db = cls._xor(masked_db, cls._mgf1(seed, k - h - 1))
        sep = db.find(b"\x01", h)
        ok = (y == 0 and hmac.compare_digest(db[:h], l_hash)
              and sep != -1 and set(db[h:sep]) <= {0})
        if not ok:
            raise ValueError("RSA-OAEP çözme hatası")
        return db[sep + 1:]

    #rsa 
    @classmethod
    def generate_keypair(cls):  # private key, public key (PEM), gen_time, pub_size
        start = time.perf_counter()
        while True:
            p = cls._generate_prime(1024)
            q = cls._generate_prime(1024)
            if p != q:
                break
        n = p * q
        d = cls._modinv(cls.E, (p - 1) * (q - 1))
        pub_key = f"{n:x}:{cls.E:x}"
        gen_time = (time.perf_counter() - start) * 1000
        return {"n": n, "d": d}, pub_key, gen_time, len(pub_key.encode("utf-8"))
    
    
    @classmethod
    def encrypt_aes_key(cls, public_key: str, aes_key: bytes) -> bytes:
        n_hex, e_hex = public_key.split(":")
        n, e = int(n_hex, 16), int(e_hex, 16)
        k = (n.bit_length() + 7) // 8
        em = cls._oaep_encode(aes_key, k)
        c = pow(int.from_bytes(em, "big"), e, n)   # c = m^e mod n
        return c.to_bytes(k, "big")

    @classmethod
    def decrypt_aes_key(cls, private_key, encrypted_key: bytes) -> bytes:
        n, d = private_key["n"], private_key["d"]
        k = (n.bit_length() + 7) // 8
        c = int.from_bytes(encrypted_key, "big")
        if len(encrypted_key) != k or c >= n:
            raise ValueError("RSA-OAEP çözme hatası")
        em = pow(c, d, n).to_bytes(k, "big")
        return cls._oaep_decode(em, k)