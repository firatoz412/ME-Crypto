import base64
import time
from app.services.kripto_service.manual_crypto_service import ManualCryptoService


class MessageService:
    @staticmethod
    def encrypted(socketio, clients, sender_sid, sender_id, room, sender_aes_key, ciphertext_b64,msg_id=None):
        
        raw = base64.b64decode(ciphertext_b64, validate=True)
        t0 = time.perf_counter()
        plain_text = ManualCryptoService.decrypt_message(raw, sender_aes_key)
        t1 = time.perf_counter()
        cozme_suresi = (t1 - t0) * 1000

        kac_kisiye_mesaj_gitti = 0
        for other_sid, other in list(clients.items()):
            if other_sid == sender_sid or other.get("room") != room:
                continue
            if not other.get("secure") or not other.get("aes_key"):
                continue

            sifreli_mesaj = ManualCryptoService.encrypt_message(plain_text, other["aes_key"])
            socketio.emit(
                "receive_message",
                {
                    "id":msg_id,
                    "sender": sender_id,
                    "mode": "ENCRYPTED",
                    "ciphertext": base64.b64encode(sifreli_mesaj).decode("utf-8"),
                    "cipher_preview": base64.b64encode(sifreli_mesaj[16:]).decode("utf-8")[:20] + "...",
                    "message_id":msg_id
                },
                to=other_sid,
            )
            kac_kisiye_mesaj_gitti += 1

        return plain_text, cozme_suresi, kac_kisiye_mesaj_gitti