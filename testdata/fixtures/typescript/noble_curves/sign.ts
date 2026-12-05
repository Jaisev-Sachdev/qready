import { secp256k1, schnorr } from '@noble/curves/secp256k1';
import { ed25519, x25519 } from '@noble/curves/ed25519';
import { p256 } from '@noble/curves/p256';

export function sigs(msg: Uint8Array, k: Uint8Array) {
  const a = secp256k1.sign(msg, k);
  const b = schnorr.sign(msg, k);
  const c = ed25519.sign(msg, k);
  const d = p256.sign(msg, k);
  return { a, b, c, d };
}

export function agree(priv: Uint8Array, pub: Uint8Array) {
  return x25519.getSharedSecret(priv, pub);
}
