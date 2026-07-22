const {
  getCookieValue,
  verifyAccessToken
} = require('../utils/tokens');

const rejectUnauthenticated = (req, res, message) => {
  if (req.path.startsWith('/api/')) {
    return res.status(401).send(message);
  }

  return res.redirect('/auth/login');
};

const checkJWT = (req, res, next) => {
  const token = getCookieValue(req, 'token');

  if (!token) {
    return rejectUnauthenticated(req, res, 'Jeton manquant');
  }

  try {
    const decoded = verifyAccessToken(token);
    req.user = decoded;
    return next();
  } catch (err) {
    return rejectUnauthenticated(req, res, 'Jeton invalide ou expire');
  }
};

module.exports = checkJWT;
