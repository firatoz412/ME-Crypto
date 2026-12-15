export function bytesToB64(bytes) {
    let s = "";
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
        s += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(s);
}

export function b64ToBytes(b64) {
    return Uint8Array.from(atob(b64), c => c.charCodeAt(0));
}

export function bytesToBig(bytes) {
    return BigInt("0x" + Array.from(bytes, b => b.toString(16).padStart(2, "0")).join(""));
}

export function bigToBytes(n, length) {
    const hex = n.toString(16).padStart(length * 2, "0");
    return Uint8Array.from(hex.match(/../g).map(h => parseInt(h, 16)));
}

export function modPow(base, exp, mod) {
    let result = 1n;
    base %= mod;
    while (exp > 0n) {
        if (exp & 1n) result = (result * base) % mod;
        base = (base * base) % mod;
        exp >>= 1n;
    }
    return result;
}

export function xorBytes(a, b) {
    const out = new Uint8Array(a.length);
    for (let i = 0; i < a.length; i++) {
        out[i] = a[i] ^ b[i];
    }
    return out;
}


/*
    anahtar türetme:
    SHA-256
    burda gelen gizli/secret anahtarı(ikm) aes anahtarına uygun 
    boyuta ve dağılımına uyarlıyoruz.128 bit aes(16 byte).

*/
export async function hkdf16(secretBytes) {
    const ikm = secretBytes instanceof Uint8Array ? secretBytes : new Uint8Array(secretBytes);
    const key = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits(
        {
            name: "HKDF",
            hash: "SHA-256",
            salt: new Uint8Array(32),
            info: new Uint8Array(0)
        },
        key,
        128
    );
    return  new Uint8Array(bits);
}