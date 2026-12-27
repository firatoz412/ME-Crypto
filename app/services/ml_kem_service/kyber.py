import sys
import site
import time
import base64
sys.path.append(site.getusersitepackages())
from Crypto.Protocol.KDF import HKDF
from Crypto.Hash import SHA256
from pqcrypto.kem import ml_kem_768

class MLKemService:

    """
        kyber için anahtar üretimi:
        public key = 1184 byte
        privte key = 2400 byte
        
        b64 ile bayta çevirdikten sonra:
        public key = 1580 byte olur.
        
    """
    @staticmethod#priv(secret), pub_b64, gen_time, pub_size
    def generate_kyber_keypair():
        
        start_time = time.perf_counter()
        public_key, private_key = ml_kem_768.keygen()#public,secret
        end_time = time.perf_counter()
        
        gen_time = (end_time - start_time)*1000
        pub_b64 = base64.b64encode(public_key).decode('utf-8')
        pub_size = len(pub_b64.encode('utf-8'))
        print("Kyber açık anahtar:", len(public_key), "bayt")#1184
        print("Kyber gizli anahtar:", len(private_key), "bayt")#2400
        print("Gönderilen Base64:", pub_size, "bayt")#1580
        return private_key,pub_b64,gen_time,pub_size
    
    
    #üretilen sk 32 bayttır.bunu aes ye uygun olması için 16 byte a HKDF ile uyarlıyoruz.
    @staticmethod
    def kyber_to_aes_key(shared_secret: bytes) -> bytes:
        return HKDF(shared_secret, 16, b'', SHA256)#ml-kem'in ortak sırrı 32 bayt,aes için 16 bayta indir.


  
    @classmethod
    def kyber_decapsulate(cls,private_key: bytes, ciphertext: bytes) -> bytes:
        shared_secret = ml_kem_768.decaps(private_key, ciphertext)
        print("Ciphertext:", len(ciphertext), "bayt")# 1088
        print("Ortak sır:", len(shared_secret), "bayt")# 32 (HKDF sonrası AES: 16)
        return cls.kyber_to_aes_key(shared_secret)
    
    
