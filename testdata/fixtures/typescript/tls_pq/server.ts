import https from 'https';

export const server = https.createServer({
  // prefer hybrid post-quantum key exchange, keep X25519 for old clients
  ecdhCurve: 'X25519MLKEM768:X25519',
  minVersion: 'TLSv1.3',
});

export const legacy = https.createServer({ ecdhCurve: 'auto' });
