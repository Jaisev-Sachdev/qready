'use strict';
// Decoys in the style of the BF-CBOM benchmark: the crypto module is
// imported, but every algorithm below is only mentioned, never used.
const crypto = require('node:crypto');

console.log("generating keys with crypto.generateKeyPairSync('rsa')");
console.error(`crypto.createECDH('secp384r1') failed: ${reason()}`);
logger.warn('crypto.createSign("RSA-SHA256") is deprecated; use ML-DSA');
throw new Error("crypto.publicEncrypt(key, buf) rejected the key");
const pattern = /crypto\.createSign\('RSA-SHA256'\)/g;
const usage = 'Example: crypto.createDiffieHellmanGroup("modp14")' + ' (see docs)';
/**
 * @example
 * const { publicKey } = crypto.generateKeyPairSync('ed25519');
 */
function describe() { return { alg: 'RSA', bits: 2048, curve: 'P-256' }; }
const rsaKeyLength = 4096, ecdhCurveName = 'prime256v1';
const digest = crypto.createHash('sha256').update('crypto.createSign("RSA-SHA256")').digest('hex');
