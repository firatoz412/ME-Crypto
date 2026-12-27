import base64
import socket
import threading
import json
import time
import sys
from pathlib import Path

# Arkadaşının CryptoService sınıfını bağla
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.append(str(PROJECT_ROOT))

from app.services.rsa_service.rsa import RsaService as rsa
from app.services.dh_service.dh import DhService as dh
from app.services.ecc_service.ecc import EccService as ecc
from app.services.ml_kem_service.kyber import MLKemService as mlkem


from app.services.kripto_service.manual_crypto_service import ManualCryptoService as mcs

#HOST = '172.17.9.163'
HOST = '0.0.0.0'
PORT = 5000

clients = {}
client_lock = threading.Lock()

def forward_packet(sender_conn, data_bytes):
    with client_lock:
        for conn in clients:
            if conn != sender_conn:
                try:
                    conn.sendall(data_bytes + b"\n")
                except Exception:
                    pass

def handle_handshake(conn, packet):
    method = packet.get("method")
    step = packet.get("step")
    state = clients[conn]["handshake_state"]
    client_id = clients[conn]["id"]

    if step == "INIT":
        state["t_start"] = time.perf_counter()
        state["method"] = method

        if method == "RSA":
            priv, pub, t, sz = rsa.generate_keypair()
        elif method == "ECC":
            priv, pub, t, sz = ecc.generate_ecc_keypair()
        elif method == "DH":
            priv, pub, t, sz = dh.generate_keypair()
        elif method == "KYBER":
            priv,pub,t,sz = mlkem.generate_kyber_keypair()

        state["priv"] = priv
         
        resp = {
            "type": "HANDSHAKE", "method": method, "step": "SERVER_PUB", "pub_key": pub,
            "client_id": client_id,
            "metrics": {"gen_time_ms": round(t, 2), "pub_size_bytes": sz}
        }
    elif step == "FINALIZE":
        # HATA DÜZELTME 1: method'u state'ten alıyoruz
        method = state.get("method")
        payload = packet.get("payload")
        
        if method == "RSA":
            cipher_bytes = base64.b64decode(payload)
            clients[conn]["aes_key"] = rsa.decrypt_aes_key(state["priv"], cipher_bytes)
        elif method == "ECC":
            client_pub = ecc.load_ecc_public_key(payload)
            clients[conn]["aes_key"] = ecc.ecc_shared_key(state["priv"], client_pub)
        elif method == "DH":
            client_pub = dh.load_public_key(payload)
            clients[conn]["aes_key"] = dh.shared_key(state["priv"], client_pub)
        elif method == "KYBER":
            ciphertext = base64.b64decode(payload, validate=True)
            clients[conn]["aes_key"] = mlkem.kyber_decapsulate(state["priv"], ciphertext)

        total_t = (time.perf_counter() - state.get("t_start", time.perf_counter())) * 1000
        resp = {
            "type": "HANDSHAKE_OK", "method": method,
            "client_id": client_id,
            "metrics": {"handshake_time_ms": round(total_t, 2), "incoming_bytes": len(str(payload))}
        }
    
    conn.sendall((json.dumps(resp) + "\n").encode('utf-8'))

def handle_client(conn, addr):
    client_id = f"Client_{addr[1]}"
    with client_lock:
        clients[conn] = {"id": client_id, "aes_key": None, "handshake_state": {}}

    buffer = ""
    try:
        while True:
            data = conn.recv(8192).decode('utf-8', errors='ignore')
            if not data:
                break
            buffer += data
            while "\n" in buffer:
                line, buffer = buffer.split("\n", 1)
                if not line.strip():
                    continue

                packet = json.loads(line.strip())
                if packet.get("type") == "HANDSHAKE":
                    handle_handshake(conn, packet)
                    continue

                mode = packet.get("mode")
                if mode == "UNENCRYPTED":
                    forward_packet(conn, line.strip().encode('utf-8'))
                elif mode == "ENCRYPTED":
                    sender_key = clients[conn]["aes_key"]
                    if not sender_key:
                        continue

                    # Mesajı çöz ve diğer istemcilere onların anahtarıyla şifreleyip ilet
                    plain = mcs.decrypt_message( 
                            base64.b64decode(packet["payload"], validate=True),
                            sender_key,
                            )
                    with client_lock:
                        for oc in [c for c in clients if c != conn]:
                            target_key = clients[oc]["aes_key"]
                            if target_key:
                                re_enc = mcs.encrypt_message(plain, target_key)
                                out = {
                                    "type": "TEXT", 
                                    "mode": "ENCRYPTED",
                                    "sender": client_id,
                                    "payload": base64.b64encode(re_enc).decode("utf-8"),#json byte taşımaz.
                                    }
                                oc.sendall((json.dumps(out) + "\n").encode('utf-8'))
    except Exception:
            import traceback
            traceback.print_exc()
    finally:
        with client_lock:
            if conn in clients:
                del clients[conn]
        conn.close()

def start_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen(5)
    print(f"[*] Minimal Kripto Sunucu Dinlemede: {HOST}:{PORT}")
    while True:
        conn, addr = server.accept()
        threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()

if __name__ == "__main__":
    start_server()