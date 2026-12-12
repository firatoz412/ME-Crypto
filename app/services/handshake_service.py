import base64
from app.services.crypto_service import CryptoService
from app.services.manual_crypto_service import ManualCryptoService

from app.services.rsa_service.rsa import RsaService as rsa
from app.services.dh_service.dh import DhService as dh
from app.services.ecc_service.ecc import EccService as ecc
 

class HandshakeService:
    @staticmethod
    def _init_rsa(state):
        priv, pub_key, gen_time, pub_size = rsa.generate_keypair()
        state["priv"] = priv
        return pub_key, gen_time, pub_size

    @staticmethod
    def _init_ecc(state):
        priv, pub_key, gen_time, pub_size = ecc.generate_ecc_keypair()
        state["priv"] = priv
        return pub_key, gen_time, pub_size

    @staticmethod
    def _init_dh(state):
        priv, pub_key, gen_time, pub_size = dh.generate_keypair()
        state["priv"] = priv
        return pub_key, gen_time, pub_size

    @staticmethod
    def _init_kyber(state):
        priv, pub_key, gen_time, pub_size = CryptoService.generate_kyber_keypair()
        state["priv"] = priv
        return pub_key, gen_time, pub_size

    @staticmethod
    def _finalize_rsa(state, payload):
        encrypted_key = base64.b64decode(payload, validate=True)
        return rsa.decrypt_aes_key(state["priv"], encrypted_key)
    
    @staticmethod
    def _finalize_ecc(state, payload):
        client_pub = ecc.load_ecc_public_key(
            base64.b64decode(payload, validate=True)
        )
        return ecc.ecc_shared_key(state["priv"], client_pub)

    @staticmethod
    def _finalize_dh(state, payload):
        client_pub = dh.load_public_key(payload)
        return dh.shared_key(state["priv"], client_pub)

    @staticmethod
    def _finalize_kyber(state, payload):
        ciphertext = base64.b64decode(payload, validate=True)
        from pqcrypto.kem import ml_kem_768
        shared_secret = ml_kem_768.decaps(state["priv"], ciphertext)
        return ManualCryptoService.kyber_shared_to_aes(shared_secret)

    METHODS = {
        "RSA": {"init": _init_rsa, "finalize": _finalize_rsa},
        "ECC": {"init": _init_ecc, "finalize": _finalize_ecc},
        "DH": {"init": _init_dh, "finalize": _finalize_dh},
        "KYBER": {"init": _init_kyber, "finalize": _finalize_kyber},
    }

    @classmethod
    def init_handshake(cls, method, state):
        handlers = cls.METHODS.get(method)
        if handlers is None:
            raise ValueError(f"Desteklenmeyen yöntem: {method}")
        return handlers["init"](state)

    @classmethod
    def finalize_handshake(cls, method, state, payload):
        handlers = cls.METHODS.get(method)
        if handlers is None or "priv" not in state:
            raise ValueError("Aktif handshake bulunamadı; önce INIT gönderin.")
        return handlers["finalize"](state, payload)