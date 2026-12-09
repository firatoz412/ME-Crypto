import { bytesToB64, b64ToBytes, hkdf16 } from "./crypto_utils.js";

export async function eccHandshake(pem) {
    const der = b64ToBytes(pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""));
    const serverPub = await crypto.subtle.importKey(
        "spki", der, { name: "ECDH", namedCurve: "P-256" }, false, []
    );

    const pair = await crypto.subtle.generateKey(
        { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]
    );
    const shared = new Uint8Array(await crypto.subtle.deriveBits(
        { name: "ECDH", public: serverPub }, pair.privateKey, 256
    ));
    clientSession.aes_key_bytes = await hkdf16(shared);

    const myPub = new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey));
    return bytesToB64(myPub);
}