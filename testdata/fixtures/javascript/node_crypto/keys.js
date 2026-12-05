'use strict';
const crypto = require('node:crypto');

function rsaKeys() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
}

function edKeys(cb) {
  crypto.generateKeyPair('ed25519', {}, cb);
}

function ecdh() {
  const alice = crypto.createECDH('secp384r1');
  return alice.generateKeys();
}

function signIt(key, data) {
  const s = crypto.createSign('RSA-SHA256');
  s.update(data);
  return s.sign(key);
}

function wrapKey(pub, k) {
  return crypto.publicEncrypt({ key: pub, oaepHash: 'sha256' }, k);
}

function dh() {
  return crypto.createDiffieHellmanGroup('modp14');
}
