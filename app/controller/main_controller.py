from app.config.database import getDatabase as vt
from flask import render_template, Blueprint, request,session
from flask_socketio import emit,join_room

from app import socketio
from app.services.handshake_service.handshake_service import HandshakeService
from app.services.message_service.message_service import MessageService

import time
import traceback
import os

from app.services.test_service.rsa_test import RsaTestService
from app.services.test_service.ecc_test import ECCTestService
from app.services.test_service.dh_test import DHTestService
from app.services.test_service.kyber_test import KyberTestService
from app.services.test_service.metrics_log import record

main_bp = Blueprint('main', __name__)

clients = {}
message_owners = {}

#ölçümler
METRICS = {
    "RSA": RsaTestService(),
    "ECC": ECCTestService(),
    "DH": DHTestService(),
    "KYBER": KyberTestService(),
}

@main_bp.route('/')
def index():
    return render_template("index.html")

@socketio.on('connect')
def handle_connect():
    sid = request.sid
    session_username = session.get('username')
    client_id = session_username if session_username else f"Kullanici_{sid[:4]}"
    clients[sid] = {
        "id": client_id,
        "room": session.get('room', 'genel'), # Session'da oda varsa al, yoksa genel
        "aes_key": os.urandom(16),
        "secure":False,
        "handshake_state": {}
    }
    print(f"[+] Yeni istemci bağlandı: {client_id} (SID: {sid})")
    emit('connection_response', {'status': 'connected', 'client_id': client_id})

@socketio.on('disconnect')
def handle_disconnect():
    sid = request.sid
    info = clients.pop(sid, None)
    if not info:
        return

    username = info["id"]
    print(f"[-] İstemci ayrıldı: {username}")

    if username.startswith("Kullanici_"):
        return

    if any(c["id"] == username for c in clients.values()):
        return

    try:
        conn = vt()
        if conn:
            cursor = conn.cursor()
            cursor.execute('UPDATE users SET is_online = 0 WHERE username = %s', (username,))
            conn.commit()
    except Exception as e:
        print(f"Disconnect'te DB güncellenemedi: {e}")
        
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()



def emit_handshake_error(method, message):
    emit("handshake_response", {
        "step": "ERROR",
        "method": method,
        "message": message,
    })
   
     
@socketio.on("handshake")
def handle_handshake_event(data):
    if not isinstance(data, dict):
        emit_handshake_error(None, "Geçersiz handshake verisi.")
        return

    sid = request.sid
    requested_method = data.get("method", "RSA")
    step = data.get("step")

    client = clients.setdefault(sid, {
        "id": f"Kullanici_{sid[:4]}",
        "aes_key": None,
        "secure": False,
        "handshake_state": {},
    })

    state = client["handshake_state"]
    client_id = client["id"]

    if step == "INIT":
        method = requested_method#mesajlaşma yöntemi
        client["secure"] = False
        state.clear()#önceki handshake bilgilerini clearla (seçilen yöntem,anahtarlar vb..)
        state["t_start"] = time.perf_counter()#zamanı tut
        state["method"] = method#metodu yaz
        try:
            pub_key, gen_time, pub_size = HandshakeService.init_handshake(method, state)
        except Exception as exc:
            state.clear()
            emit_handshake_error(method, str(exc))
            return

        #ölçümler için
        state["pub_key"] = pub_key
        state["gen_time_ms"] = gen_time
                
        emit("handshake_response", {#emit=iştemciye mesaj gönder
            "method": method,
            "step": "SERVER_PUB",
            "pub_key": pub_key,
            "metrics": {
                "gen_time_ms": round(gen_time, 2),
                "pub_size_bytes": pub_size,
            },
        })
        return

    if step == "FINALIZE":
        method = state.get("method")
        payload = data.get("payload")

        try:
            f0 = time.perf_counter()
            aes_key = HandshakeService.finalize_handshake(method, state, payload)
            finalize_ms = (time.perf_counter() - f0) * 1000

            if len(aes_key) != 16:
                raise ValueError("AES anahtarı 16 bayt olmalı.")
            
        except Exception as exc:
            emit_handshake_error(method, str(exc))
            return

        client["aes_key"] = aes_key
        client["secure"] = True
        handshake_time = (time.perf_counter() - state["t_start"]) * 1000

        print(
            f"[✓] [{client_id}] {method} El Sıkışması Bitti: "
            f"{handshake_time:.2f} ms (sunucu finalize: {finalize_ms:.3f} ms)"
        )
        
        #ölçümler
        METRICS[method].save(
            keygen_ms=state["gen_time_ms"],
            handshake_ms=handshake_time,
            server_public_key=state["pub_key"],
            client_payload=payload,
        )

        record(
            method,
            state["gen_time_ms"],
            handshake_time - state["gen_time_ms"],   #değişim = toplam - üretim
            finalize_ms,
            len(state["pub_key"].encode("utf-8")),
            len((payload or "").encode("utf-8")),
        )
        emit("handshake_response", {
            "step": "OK",
            "method": method,
            "metrics": {
                "handshake_time_ms": round(handshake_time, 2),
                "finalize_ms":round(finalize_ms,3),
                "incoming_bytes": len(payload or ""),
            },
        })
        return

    emit_handshake_error(requested_method, f"Geçersiz handshake adımı: {step}")      
        
@socketio.on('send_message')
def handle_message(data):
    sid = request.sid
    client_info = clients.get(sid)
    
    if not client_info or not isinstance(data,dict):
        print(f"[DEBUG HATA] send_message geldi ama kayıtlı istemci yok! SID: {sid}")
        return
    
    sender_id = client_info["id"]
    room = client_info.get("room", "genel")
    is_secure = client_info.get("secure", False)
    has_aes = client_info.get("aes_key") is not None
    
    mode = data.get("mode")
    raw_payload = data.get("payload")
    msg_id = data.get("id")
    
    if not isinstance(msg_id, str) or not (0 < len(msg_id) <= 64) or msg_id in message_owners:
        msg_id = None
    if msg_id:
        message_owners[msg_id] = {"sender": sender_id, "room": room}
    

    print("\n" + "="*50)
    print(f"[AĞDAN MESAJ GELDİ] Gönderen: {sender_id} | Oda: {room} | Mod: {mode}")
    print(f"[DEBUG KONTROL] İstemci Secure Flag: {is_secure} | AES Anahtarı Mevcut mu?: {has_aes}")
    
    if mode == "UNENCRYPTED":
        print(f"[AÇIK VERİ]: {str(raw_payload)[:80]}")
        socketio.emit('receive_message', {
            "id":msg_id,
            "sender": sender_id,
            "mode": "UNENCRYPTED",
            "text": raw_payload
        }, to=room, skip_sid=sid)

    elif mode == "ENCRYPTED":
        if not is_secure or not has_aes:
            print(f"[HATA] İstemci güvenli tünel kurmamış ama şifreli mesaj gönderiyor! SID: {sid}")
            emit('system_error', {"message": "Güvenli tünel kurulmadan şifreli mesaj gönderilemez"}, to=sid)
            return
        
        ciphertext_b64 = raw_payload.get("ciphertext")
        if not ciphertext_b64:
            emit('system_error', {"message": "Geçersiz şifreli payload."}, to=sid)
            return  
    
        try:        
            print(f"[DEBUG] Alınan Ciphertext (Base64 uzunluğu): {len(ciphertext_b64) if ciphertext_b64 else 'YOK'}")  
            plain_text, dec_ms, target_count = MessageService.encrypted(
                socketio=socketio,
                clients=clients,
                sender_sid=sid,
                sender_id=sender_id,
                room=room,
                sender_aes_key=client_info["aes_key"],
                ciphertext_b64=ciphertext_b64,
                msg_id=msg_id,
            )
            
        except Exception as e:
            print(f"[KRİTİK HATA] Sunucu mesajı çözerken patladı: {str(e)}")
            traceback.print_exc()
            emit('system_error', {"message": f"Sunucu tarafında mesaj çözülemedi: {str(e)}"}, to=sid)
            return

        print(f"[SUNUCUDA ÇÖZÜLDÜ (AES-128)] ({dec_ms:.3f} ms): {plain_text[:80]}")
        print(f"[==>] Mesaj {target_count} kişiye başarıyla şifrelenip iletildi.")
        
    print("----------------------------------------------------") 

@socketio.on('join')
def handle_join(data):
    sid = request.sid
    if sid not in clients or not isinstance(data,dict):
        return
    
    username = data.get("username")
    room = data.get("room", "genel")
    clients[sid]["id"] = username
    clients[sid]["room"] = room
    join_room(room)

    users = [c["id"] for c in clients.values() if c.get("room") == room]
    emit('room_users', users, to=room)
    print(f"[+] {username} '{room}' odasına katıldı")
    
    
    
@socketio.on('delete_message')
def handle_delete_message(data):
    sid = request.sid
    client_info = clients.get(sid)
    
    if not client_info or not isinstance(data, dict):
        return

    msg_id = data.get("id")
    info = message_owners.get(msg_id)
    
    if not info:
        emit('system_error', {"message": "Mesaj bulunamadı, silinemedi."}, to=sid)
        return

    if info["sender"] != client_info["id"] or info["room"] != client_info.get("room"):
        emit('system_error', {"message": "başkasının mesajını silemezsiniz."}, to=sid)
        return

    socketio.emit('message_deleted', {"id": msg_id}, to=info["room"])
    message_owners.pop(msg_id, None)