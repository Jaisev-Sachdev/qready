import * as jose from 'jose';

// Mentions only: log lines, errors and help text that name JOSE algorithms.
export function explain(): void {
  console.info("signing with new jose.SignJWT({}).setProtectedHeader({ alg: 'ES256' })");
  console.debug(`jose.generateKeyPair('RS256') took ${elapsed()} ms`);
}

export const errors = {
  badAlg: "setProtectedHeader({ alg: 'ECDH-ES+A256KW' }) is not allowed here",
  hint: 'jose.generateKeyPair("EdDSA") needs Node 18',
};

export function verifyOnly(token: string, key: jose.KeyLike) {
  return jose.jwtVerify(token, key, { algorithms: allowedFromConfig() });
}
