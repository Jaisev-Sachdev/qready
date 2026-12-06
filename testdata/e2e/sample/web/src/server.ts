import * as tls from 'node:tls';
import { readFileSync } from 'node:fs';

export const server = tls.createServer({
  key: readFileSync('key.pem'),
  cert: readFileSync('cert.pem'),
  ecdhCurve: 'P-256:X25519',
});

// Algorithms offered when a user registers a passkey (WebAuthn, COSE IDs).
export const pubKeyCredParams = [
  { type: 'public-key', alg: -7 },
  { type: 'public-key', alg: -257 },
];
