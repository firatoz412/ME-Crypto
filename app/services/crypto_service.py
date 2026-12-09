import os
import sys
import site
import time
import base64
sys.path.append(site.getusersitepackages())
from Crypto.PublicKey import RSA,ECC
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Protocol.KDF import HKDF
from Crypto.Hash import SHA256
from pqcrypto.kem import ml_kem_768


class CryptoService:
        

    #ecc/edhc
    @staticmethod
    def generate_ecc_keypair():
        
        start_time = time.perf_counter()
        private_key = ECC.generate(curve='P-256')
        public_key  = private_key.public_key()
        pub_pem = public_key.export_key(format='PEM')
            
        gen_time = (time.perf_counter() - start_time)*1000
        pub_size = len(pub_pem.encode('utf-8'))
        
        return private_key,pub_pem,gen_time,pub_size


    @staticmethod
    def load_ecc_public_key(pem):
        return ECC.import_key(pem)
    

    @staticmethod
    def ecc_shared_key(private_key,public_key) -> bytes:
        shared_point = private_key.d * public_key.pointQ
        shared_secret = int(shared_point.x).to_bytes(32,byteorder='big')
        aes_key = HKDF(shared_secret,16, b'',SHA256)
        return aes_key#private key + ecc public key = aes anahtarı


    #kyber
    @staticmethod#priv(secret), pub_b64, gen_time, pub_size
    def generate_kyber_keypair():
        start_time = time.perf_counter()
        public_key, private_key = ml_kem_768.keygen()#public,secret
        pub_b64 = base64.b64encode(public_key).decode('utf-8')
        gen_time = (time.perf_counter() - start_time)*1000
        pub_size = len(pub_b64.encode('utf-8'))
        return private_key,pub_b64,gen_time,pub_size
    
    
    @staticmethod
    def kyber_to_aes_key(shared_secret: bytes) -> bytes:
        return HKDF(shared_secret, 16, b'', SHA256)#ml-kem'in ortak sırrı 32 bayt,aes için 16 bayta indir.


    @classmethod
    def kyber_encapsulate(cls,public_key: bytes):
        #istemci: (ciphertext, aes_key_16bayt) döner, ciphertext sunucuya gider
        a, b = ml_kem_768.encaps(public_key)
        ciphertext, shared_secret = (a, b) if len(a) > len(b) else (b, a)
        return ciphertext, cls.kyber_to_aes_key(shared_secret)


    @classmethod
    def kyber_decapsulate(cls,secret_key: bytes, ciphertext: bytes) -> bytes:
        shared_secret = ml_kem_768.decaps(secret_key, ciphertext)
        return cls.kyber_to_aes_key(shared_secret)
    
    
