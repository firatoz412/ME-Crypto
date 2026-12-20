
from unittest import mock
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from app.services.kripto_service.manual_crypto_service import ManualCryptoService as mcs

import sys
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parents[3]))

"""
    Çalıştırma:python -m app.services.test_service.mesaj_test

"""

KEY = b"0123456789abcdef" #16 bayt, AES-128
IV = bytes.fromhex("000102030405060708090a0b0c0d0e0f") #IV

CASES = [
    "merhaba",                                  
    "Bu mesaj manuel AES ile sifreleniyor!",    
    "0123456789abcdef",                         
    "Türkçe karakterler: çğıöşü",                
]

def lib_encrypt(text: str, key: bytes, iv: bytes) -> bytes:
    return iv + AES.new(key, AES.MODE_CBC, iv).encrypt(pad(text.encode("utf-8"), 16))

def lib_decrypt(packet: bytes, key: bytes) -> str:
    iv, ct = packet[:16], packet[16:]
    return unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(ct), 16).decode("utf-8")

def manual_encrypt_fixed_iv(text: str):
    """Manuel şifreleme; IV'yi sabitlemeyi dener, olmazsa üretilen IV'yi döndürür."""
    with mock.patch("os.urandom", return_value=IV):
        packet = mcs.encrypt_message(text, KEY)
    return packet, packet[:16] == IV

print(f"Anahtar: {KEY.hex()}")
print(f"Seçilen IV: {IV.hex()}\n")
print("| # | Düz metin | Manuel çıktı (hex) | Kütüphane çıktısı (hex) | Eşit mi |")
print("-----------------------------------------------")

all_ok = True
for i, text in enumerate(CASES, 1):
    manual, iv_fixed = manual_encrypt_fixed_iv(text)
    used_iv = IV if iv_fixed else manual[:16]         
    lib = lib_encrypt(text, KEY, used_iv)

    enc_ok = manual == lib
    dec_manual = mcs.decrypt_message(lib, KEY) == text #manuel çözüm
    dec_lib = lib_decrypt(manual, KEY) == text #hazır çözüm
    ok = enc_ok and dec_manual and dec_lib
    all_ok &= ok

    print(f"| {i} | {text!r} | {manual.hex()} | {lib.hex()} | {'Evet' if ok else 'HAYIR'} |")
    if not iv_fixed:
        print(f"|   | (IV sabitlenemedi, manuelin ürettiği IV kullanıldı: {used_iv.hex()}) | | | |")

print("\nSonuç:", "TÜM TESTLER GEÇTİ" if all_ok else "UYUŞMAZLIK VAR")