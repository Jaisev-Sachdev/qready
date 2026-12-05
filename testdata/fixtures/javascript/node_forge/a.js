const forge = require('node-forge');
const tls = require('tls');

const kp = forge.pki.rsa.generateKeyPair({ bits: 2048 });
const ct = kp.publicKey.encrypt(secret, 'RSA-OAEP');
const legacy = kp.publicKey.encrypt(secret);
const priv = forge.pki.privateKeyFromPem(pem);
const ed = forge.pki.ed25519.generateKeyPair();
const cert = forge.pki.createCertificate();

const s = tls.connect({ host: 'x', secureProtocol: 'TLSv1_2_method' });
const t = tls.connect({ host: 'x', secureProtocol: 'TLS_method' });
// const old = forge.pki.rsa.generateKeyPair(1024);
const doc = 'call forge.pki.rsa.generateKeyPair() to make a key';
