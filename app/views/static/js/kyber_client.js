import { createMlKem768 } from "mlkem";
import { bytesToB64, b64ToBytes, hkdf16 } from "./crypto_utils.js";

export async function kyberHandshake(pubB64) {
    const pubBytes = b64ToBytes(pubB64);
    const mlkem = await createMlKem768();
    const [ciphertext, sharedSecret] = mlkem.encap(pubBytes);
    clientSession.aes_key_bytes = await hkdf16(sharedSecret);
    return bytesToB64(ciphertext);
}