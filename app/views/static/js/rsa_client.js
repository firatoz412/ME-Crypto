import { bytesToB64, bytesToBig, bigToBytes, modPow, xorBytes } from "./crypto_utils.js";

async function sha1(bytes) {
    return new Uint8Array(await crypto.subtle.digest("SHA-1", bytes));
}

async function mgf1(seed, length) {
    const out = new Uint8Array(Math.ceil(length / 20) * 20);
    for (let i = 0; i * 20 < length; i++) {
        const input = new Uint8Array(seed.length + 4);
        input.set(seed, 0);
        new DataView(input.buffer).setUint32(seed.length, i);
        out.set(await sha1(input), i * 20);
    }
    return out.slice(0, length);
}

async function oaepEncode(msg, k) {
    const h = 20;
    const lHash = await sha1(new Uint8Array(0));
    const db = new Uint8Array(k - h - 1);
    db.set(lHash, 0);
    db[db.length - msg.length - 1] = 0x01;
    db.set(msg, db.length - msg.length);

    const seed = crypto.getRandomValues(new Uint8Array(h));
    const maskedDB = xorBytes(db, await mgf1(seed, k - h - 1));
    const maskedSeed = xorBytes(seed, await mgf1(maskedDB, h));

    const em = new Uint8Array(k);
    em.set(maskedSeed, 1);
    em.set(maskedDB, 1 + h);
    return em;
}

export async function rsaHandshake(pub) {
    const [nHex, eHex] = pub.split(":");
    const n = BigInt("0x" + nHex);
    const e = BigInt("0x" + eHex);
    const k = Math.ceil(nHex.length / 2);

    const aesKey = crypto.getRandomValues(new Uint8Array(16));
    const em = await oaepEncode(aesKey, k);
    const c = modPow(bytesToBig(em), e, n);

    clientSession.aes_key_bytes = aesKey;
    return bytesToB64(bigToBytes(c, k));
}