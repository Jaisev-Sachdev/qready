import { ml_kem768 } from '@noble/post-quantum/ml-kem';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';

// Post-quantum code must never produce a classical finding.
export function kem() {
  const { publicKey, secretKey } = ml_kem768.keygen();
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(publicKey);
  return { secretKey, cipherText, sharedSecret };
}

export function sign(msg) {
  const keys = ml_dsa65.keygen();
  return ml_dsa65.sign(keys.secretKey, msg);
}
