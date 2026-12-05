import * as tls from 'node:tls';
import { readFileSync } from 'node:fs';

const server = tls.createServer({
  key: readFileSync('key.pem'),
  cert: readFileSync('cert.pem'),
  ecdhCurve: 'P-256:X25519',
  maxVersion: 'TLSv1.2',
});

export default server;
