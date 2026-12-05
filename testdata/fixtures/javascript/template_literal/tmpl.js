const crypto = require('crypto');

const url = `https://example.com/api?x=${encodeURIComponent('a//b')}`; // trailing comment
const nested = `outer ${ `inner // not a comment ${ 1 + 1 }` } end`;
const withComment = `value: ${ /* createECDH('prime256v1') */ 42 }`;

/* after all the templates, the real call is still found on the right line */
const keys = crypto.generateKeyPairSync('x25519');
