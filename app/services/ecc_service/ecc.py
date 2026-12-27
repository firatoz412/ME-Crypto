import base64
import secrets
import time
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF

# P-256  parametreleri
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

P256_SPKI_HEADER = bytes([
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86,
    0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A,
    0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03,
    0x42, 0x00,
])


class EccService:
    @staticmethod
    def _mod(x: int, m: int = P) -> int:
        return x % m

    @staticmethod
    def _mod_inv(a: int, m: int = P) -> int:
        val = a % m
        if val == 0:
            raise ValueError("Sıfırın modüler tersi yok")
        return pow(val, m - 2, m)

    @classmethod#(x,y) denklemi sağlıyor mu?
    def _is_on_curve(cls, pt) -> bool:
        if pt is None:
            return False
        x, y = pt
        if not (0 <= x < P and 0 <= y < P):
            return False
        lhs = cls._mod(y * y)
        rhs = cls._mod(x * x * x + A * x + B)
        return lhs == rhs

    @classmethod #bir noktayı kendisiyle topla
    def _point_double(cls, pt):
        if pt is None:
            return None
        x, y = pt
        if cls._mod(y) == 0:
            return None
        lam = cls._mod((3 * x * x + A) * cls._mod_inv(2 * y))
        x3 = cls._mod(lam * lam - 2 * x)
        y3 = cls._mod(lam * (x - x3) - y)
        return (x3, y3)

    @classmethod #iki farklı noktayı topla
    def _point_add(cls, p1, p2):
        if p1 is None:
            return p2
        if p2 is None:
            return p1
        x1, y1 = p1
        x2, y2 = p2
        if x1 == x2:
            if cls._mod(y1 + y2) == 0:
                return None
            return cls._point_double(p1)
        lam = cls._mod((y2 - y1) * cls._mod_inv(x2 - x1))
        x3 = cls._mod(lam * lam - x1 - x2)
        y3 = cls._mod(lam * (x1 - x3) - y1)
        return (x3, y3)

    @classmethod #k.nokta
    def _scalar_mul(cls, k: int, pt):
        scalar = k % N
        if scalar == 0 or pt is None:
            return None
        acc = None
        addend = pt
        while scalar > 0:
            if scalar & 1:
                acc = cls._point_add(acc, addend)
            addend = cls._point_double(addend)
            scalar >>= 1
        return acc

    @classmethod #0x04 + x + y  -> 91 byte DER
    def _export_spki_der(cls, pub_pt: tuple[int, int]) -> bytes:
        x, y = pub_pt
        raw_point = b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")
        print("------------------------------------------------")
        print("ECC ham açık anahtar:", len(raw_point), "bayt") #65 bayt          
        print("DER:", len(P256_SPKI_HEADER + raw_point), "bayt")#91 bayt   
        print("------------------------------------------------")
        return P256_SPKI_HEADER + raw_point

    @classmethod#DER'i base64'e çevirir.
    def _export_spki_pem(cls, pub_pt: tuple[int, int]) -> str:
        der = cls._export_spki_der(pub_pt)
        b64 = base64.encodebytes(der).decode("ascii").strip()
        return f"-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----"

    @classmethod #DER'in son 65 baytından (x,y) çıkarır. eğri üzerinde mi doğrular.
    def _parse_spki_der(cls, der: bytes) -> tuple[int, int]:
        if len(der) < 65:
            raise ValueError("Geçersiz SPKI anahtarı")
        raw_point = der[-65:]
        if raw_point[0] != 0x04:
            raise ValueError("Yalnızca uncompressed (0x04) P-256 noktası destekleniyor")
        x = int.from_bytes(raw_point[1:33], "big")
        y = int.from_bytes(raw_point[33:65], "big")
        pt = (x, y)
        if not cls._is_on_curve(pt):
            raise ValueError("Açık anahtar noktası P-256 eğrisinde değil")
        return pt

    @classmethod #gizli a'yı üretiyoruz ,a.G ve PEM
    def generate_ecc_keypair(cls):
        start_time = time.perf_counter()
        priv_key = secrets.randbelow(N - 1) + 1
        pub_point = cls._scalar_mul(priv_key, (GX, GY))
        pub_pem = cls._export_spki_pem(pub_point)

        gen_time = (time.perf_counter() - start_time) * 1000
        pub_size = len(pub_pem.encode("utf-8"))
        return priv_key, pub_pem, gen_time, pub_size

    @classmethod
    def load_ecc_public_key(cls, data) -> tuple[int, int]:
        if isinstance(data, bytes):
            text = data.decode("utf-8", errors="ignore")
            if "-----BEGIN PUBLIC KEY-----" in text:
                b64_str = "".join(
                    line.strip() for line in text.splitlines() if not line.startswith("-----")
                )
                der = base64.b64decode(b64_str, validate=True)
            else:
                der = data
        elif isinstance(data, str):
            if "-----BEGIN PUBLIC KEY-----" in data:
                b64_str = "".join(
                    line.strip() for line in data.splitlines() if not line.startswith("-----")
                )
                der = base64.b64decode(b64_str, validate=True)
            else:
                der = base64.b64decode(data, validate=True)
        else:
            raise TypeError("Desteklenmeyen açık anahtar tipi")

        return cls._parse_spki_der(der)

    @classmethod
    def ecc_shared_key(cls, private_key: int, public_key: tuple[int, int]) -> bytes:
        shared_point = cls._scalar_mul(private_key, public_key)
        if shared_point is None:
            raise ValueError("Geçersiz ortak nokta")
        shared_secret = shared_point[0].to_bytes(32, "big")
        return HKDF(shared_secret, 16, b"\x00" * 32, SHA256)