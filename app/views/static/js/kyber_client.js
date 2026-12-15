import { createMlKem768 } from "mlkem";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha2";
import { base64 } from "@scure/base";

let mlkem = null;

export async function kyberHandshake(pubB64) {

    mlkem = mlkem ?? await createMlKem768();

    const pubBytes = base64.decode(pubB64);
    if (pubBytes.length !== 1184) {
        throw new Error("Geçersiz ML-KEM-768 public key boyutu");
    }

    const [ciphertext, sharedSecret] = mlkem.encap(pubBytes);

    // sunucu tarafıyla aynı yarlıyoruz: HKDF(shared_secret, 16, b'', SHA256)
    clientSession.aes_key_bytes = hkdf(sha256, sharedSecret, undefined, undefined, 16);

    return base64.encode(ciphertext);
}