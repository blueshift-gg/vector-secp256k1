import { PublicKey } from "@solana/web3.js";

import { signedHash, verifierKey, type Key } from "@blueshift-gg/vector";

/** A copy of `bytes`, which came from the caller, if there are `length` of them. */
function exactly(length: number, bytes: Uint8Array, what: string): Uint8Array {
  if (bytes.length !== length) throw new Error(`${what} is ${length} bytes, got ${bytes.length}`);
  return Uint8Array.from(bytes);
}

/** Length of a secp256k1 signature: r and s. */
export const SECP256K1_SIGNATURE_LEN = 64;

/** The plain secp256k1 ECDSA verifier. */
export const SECP256K1 = new PublicKey("7BiUuJ89VjbsRCVW7gUxCCXvFm76cEVjyBXLDnqBMkcV");

/**
 * A 33-byte compressed public key. Its private key signs the 32-byte message
 * without hashing it again: `r || s`, 64 bytes.
 */
export function secp256k1(publicKey: Uint8Array): Key {
  return verifierKey({
    verifier: SECP256K1,
    signatureLength: SECP256K1_SIGNATURE_LEN,
    identity: exactly(33, publicKey, "A compressed secp256k1 public key"),
    message: signedHash,
  });
}
