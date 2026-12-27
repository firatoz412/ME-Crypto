import os
import time

from Crypto.Protocol.KDF import HKDF
from Crypto.Hash import SHA256


class DhService:
    #DH-2048 sabiti
    P = int(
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
    )#16'lık tabanda güvenli asal sayı ,2048 bit
    G = 2#generator
    
    @classmethod
    def _check_public(cls, y: int) -> int:
        if not (1 < y < cls.P - 1):
            raise ValueError("geçersiz DH açık değeri")
        return y

    @classmethod
    def generate_keypair(cls):#private key, public key (16 lık tabanda), gen_time, pub_size
        start = time.perf_counter()
        private_key = int.from_bytes(os.urandom(32), "big")#256 bit gizli sayı b
        public_key = pow(cls.G, private_key, cls.P)#B = g^b mod p
        pub_hex = hex(public_key)[2:]
        print("DH ham açık anahtar:", len(public_key.to_bytes(256, "big")), "bayt")  # 256
        print("Gönderilen hex metin:", len(pub_hex), "bayt")                         # en fazla 512
        gen_time = (time.perf_counter() - start) * 1000
        return private_key, pub_hex, gen_time, len(pub_hex.encode("utf-8"))

    @classmethod
    def load_public_key(cls, pub_hex: str) -> int:
        return cls._check_public(int(pub_hex, 16))

    @classmethod
    def shared_key(cls, private_key: int, public_key: int) -> bytes:
        cls._check_public(public_key)
        shared = pow(public_key, private_key, cls.P)#A^b mod p
        shared_bytes = shared.to_bytes(256, "big")
        return HKDF(shared_bytes, 16, b"", SHA256)#128 bit aes anahtarı,16 bayt