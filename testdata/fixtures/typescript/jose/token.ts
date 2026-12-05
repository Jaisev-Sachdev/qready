import * as jose from 'jose';

export async function keys() {
  return jose.generateKeyPair('ES384');
}

export async function issue(privateKey: jose.KeyLike): Promise<string> {
  return new jose.SignJWT({ scope: 'read' })
    .setProtectedHeader({ alg: 'EdDSA' })
    .setExpirationTime('10m')
    .sign(privateKey);
}

export async function seal(pub: jose.KeyLike, data: Uint8Array) {
  return new jose.CompactEncrypt(data)
    .setProtectedHeader({ alg: 'ECDH-ES+A256KW', enc: 'A256GCM' })
    .encrypt(pub);
}

export async function hmac(secret: Uint8Array) {
  return new jose.SignJWT({}).setProtectedHeader({ alg: 'HS256' }).sign(secret);
}
