import { bytesToB64, b64ToBytes } from "./crypto_utils.js";
import { rsaHandshake } from "./rsa_client.js";
import { dhHandshake } from "./dh_client.js";
import { eccHandshake } from "./ecc_client.js";
import { kyberHandshake } from "./kyber_client.bundle.js";

const HANDSHAKE_HANDLERS = {
    RSA: rsaHandshake,
    DH: dhHandshake,
    ECC: eccHandshake,
    KYBER: kyberHandshake,
};

async function aesEncryptText(text, keyBytes) {
    const rawBytes = new TextEncoder().encode(text);
    const encryptedPayload = aesEncryptCbcManual(rawBytes, keyBytes);
    return bytesToB64(encryptedPayload);
}

async function aesDecryptText(b64, keyBytes) {
    const payloadBytes = b64ToBytes(b64);
    const decryptedBytes = aesDecryptCbcManual(payloadBytes, keyBytes);
    return new TextDecoder().decode(decryptedBytes);
}

function initiateHandshake(method) {
    console.trace("initiateHandshake çağrıldı:", method);
    clientSession.aes_key_bytes = null;
    currentHandshake.status = "NOT_STARTED";
    appendSystemMessage(`[!] ${method} El Sıkışması Başlatılıyor...`);

    currentHandshake.t0 = performance.now();
    socket.emit("handshake", {
        method: method,
        step: "INIT"
    });
}

socket.on("handshake_response", async (data) => {
    if (data.step === "SERVER_PUB") {
        appendSystemMessage(`[${data.method}] Sunucu açık anahtarı alındı (${data.metrics.pub_size_bytes} byte). El sıkışma tamamlanıyor...`);
        currentHandshake.srvBytes = new TextEncoder().encode(data.pub_key).length;
        const handler = HANDSHAKE_HANDLERS[data.method];
        const c0 = performance.now();
        if (!handler) {
            appendSystemMessage(`[!] ${data.method} henüz entegre edilmedi.`);
            return;
        }

        let payload;
        try {
            payload = await handler(data.pub_key);
            currentHandshake.clientMs = performance.now() - c0;
            currentHandshake.cliBytes = new TextEncoder().encode(payload).length;
        } catch (e) {
            clientSession.aes_key_bytes = null;
            appendSystemMessage(`[X] ${data.method} istemci hatası: ${e.message}`);
            return;
        }
        socket.emit("handshake", { method: data.method, step: "FINALIZE", payload });

    } else if (data.step === "OK") {
        currentHandshake.status = "SECURE";
        currentHandshake.method = data.method;
        const total = performance.now() - currentHandshake.t0;
        appendSystemMessage(`[ÖLÇÜM] istemci: ${currentHandshake.clientMs.toFixed(2)} ms, toplam: ${total.toFixed(2)} ms`);
        appendSystemMessage(`[✓] ${data.method} ve AES-128 tüneli kuruldu! Süre: ${data.metrics.handshake_time_ms} ms`);
        appendSystemMessage(`sunucu→istemci: ${currentHandshake.srvBytes} bayt, istemci→sunucu: ${currentHandshake.cliBytes} bayt`)

    } else if (data.step === "ERROR") {
        clientSession.aes_key_bytes = null;
        appendSystemMessage(`[X] El sıkışma hatası: ${data.message}`);
    }
});

window.initiateHandshake = initiateHandshake;
window.aesEncryptText = aesEncryptText;
window.aesDecryptText = aesDecryptText;