// crypto.generateKeyPairSync('rsa') would be classical, but this is a comment.
/* const e = crypto.createECDH('prime256v1'); */
const crypto = require('crypto');

const docs = "Use crypto.generateKeyPairSync('rsa') only for legacy peers";
const help = 'createSign("RSA-SHA256") is shown in the README';
const tmpl = `publicEncrypt(key, data) appears in a template`;

// Identifiers that only look similar:
const generateKeyPairSyncCount = 0;
function myCreateECDHWrapper() { return null; }
const hash = crypto.createHash('sha256').update('rsa').digest('hex');
const hmac = crypto.createHmac('sha256', 'secret');
