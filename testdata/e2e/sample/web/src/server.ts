import * as tls from 'node:tls';
import { readFileSync } from 'node:fs';

export const server = tls.createServer({
  key: readFileSync('key.pem'),
  cert: readFileSync('cert.pem'),
  ecdhCurve: 'P-256:X25519',
});
