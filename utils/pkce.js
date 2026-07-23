const crypto = require('crypto');

const generateCodeVerifier = () => crypto.randomBytes(32).toString('base64url');

const generateCodeChallenge = verifier => (
  crypto
    .createHash('sha256')
    .update(verifier)
    .digest()
    .toString('base64url')
);

module.exports = {
  generateCodeVerifier,
  generateCodeChallenge,
  generateState: generateCodeVerifier
};
