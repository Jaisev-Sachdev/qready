const jwt = require('jsonwebtoken');
const fs = require('fs');

const privateKey = fs.readFileSync('private.pem');

function issue(user) {
  return jwt.sign({ sub: user }, privateKey, { algorithm: 'RS256', expiresIn: '15m' });
}

function check(token, publicKey) {
  return jwt.verify(token, publicKey, { algorithms: ['ES256', 'HS256'] });
}

// algorithms: ['PS512'] is documented but not used
