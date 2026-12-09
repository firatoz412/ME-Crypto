import {
    bytesToB64,
    b64ToBytes,
    bytesToBig,
    bigToBytes,
    modPow,
    hkdf16
} from "./crypto_utils.js";

// P-256 sabitleri
const P  = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const A  = P - 3n;
const B  = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
const GX = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n;
const GY = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n;
const N  = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

// P-256 SPKI başlığı (26 byte) + 65 byte uncompressed point = toplam 91 byte
const P256_SPKI_HEADER = new Uint8Array([
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86,
    0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
    0x42, 0x00
]);

function mod(x, m = P) {
    const r = x % m;
    return r >= 0n ? r : r + m;
}

// P için modüler ters: a^(-1) = a^(P-2) mod P
function modInv(a, m = P) {
    const val = mod(a, m);
    if (val === 0n) throw new Error("Sıfırın modüler tersi yok");
    return modPow(val, m - 2n, m);
}

function isOnCurve(pt) {
    if (!pt) return false;
    const lhs = mod(pt.y * pt.y);
    const rhs = mod(pt.x * pt.x * pt.x + A * pt.x + B);
    return lhs === rhs;
}

function pointDouble(pt) {
    if (!pt || mod(pt.y) === 0n) return null;
    const lam = mod((3n * pt.x * pt.x + A) * modInv(2n * pt.y));
    const x3 = mod(lam * lam - 2n * pt.x);
    const y3 = mod(lam * (pt.x - x3) - pt.y);
    return { x: x3, y: y3 };
}

function pointAdd(p1, p2) {
    if (!p1) return p2;
    if (!p2) return p1;
    if (p1.x === p2.x) {
        if (mod(p1.y + p2.y) === 0n) return null;
        return pointDouble(p1);
    }
    const lam = mod((p2.y - p1.y) * modInv(p2.x - p1.x));
    const x3 = mod(lam * lam - p1.x - p2.x);
    const y3 = mod(lam * (p1.x - x3) - p1.y);
    return { x: x3, y: y3 };
}

function scalarMul(k, pt) {
    let scalar = mod(k, N);
    if (scalar === 0n || !pt) return null;

    let acc = null;
    let addend = pt;
    while (scalar > 0n) {
        if (scalar & 1n) acc = pointAdd(acc, addend);
        addend = pointDouble(addend);
        scalar >>= 1n;
    }
    return acc;
}

function generatePrivateKey() {
    const raw = new Uint8Array(32);
    for (let i = 0; i < raw.length; i++) {
        raw[i] = Math.floor(Math.random() * 256);
    }
    return (bytesToBig(raw) % (N - 1n)) + 1n;
}

function parseServerPublicKey(der) {
    if (der.length < 65) throw new Error("Geçersiz SPKI anahtarı");
    const rawPoint = der.slice(der.length - 65);
    if (rawPoint[0] !== 0x04) {
        throw new Error("Yalnızca uncompressed (0x04) P-256 noktası destekleniyor");
    }
    const x = bytesToBig(rawPoint.slice(1, 33));
    const y = bytesToBig(rawPoint.slice(33, 65));
    const pt = { x, y };
    if (!isOnCurve(pt)) throw new Error("Sunucu noktası P-256 eğrisinde değil");
    return pt;
}

function exportClientSpki(pubPt) {
    const rawPoint = new Uint8Array(65);
    rawPoint[0] = 0x04;
    rawPoint.set(bigToBytes(pubPt.x, 32), 1);
    rawPoint.set(bigToBytes(pubPt.y, 32), 33);

    const spki = new Uint8Array(P256_SPKI_HEADER.length + rawPoint.length);
    spki.set(P256_SPKI_HEADER, 0);
    spki.set(rawPoint, P256_SPKI_HEADER.length);
    return spki;
}

export async function eccHandshake(pem) {
    const cleanB64 = pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
    const der = b64ToBytes(cleanB64);

    const serverPub = parseServerPublicKey(der);
    const privKey = generatePrivateKey();
    const myPubPoint = scalarMul(privKey, { x: GX, y: GY });

    const sharedPoint = scalarMul(privKey, serverPub);
    if (!sharedPoint) throw new Error("Geçersiz ortak nokta");

    const shared = bigToBytes(sharedPoint.x, 32);
    clientSession.aes_key_bytes = await hkdf16(shared);

    const mySpki = exportClientSpki(myPubPoint);
    return bytesToB64(mySpki);
}