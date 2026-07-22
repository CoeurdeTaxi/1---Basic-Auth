const jwt = require('jsonwebtoken');

const getCookieValue = (req, name) => {
  const cookieHeader = req.headers.cookie;

  if (!cookieHeader) {
    return null;
  }

  const cookie = cookieHeader
    .split(';')
    .find(part => part.trim().startsWith(`${name}=`));

  if (!cookie) {
    return null;
  }

  return cookie.trim().slice(name.length + 1);
};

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
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.user = decoded;
    return next();
  } catch (err) {
    return rejectUnauthenticated(req, res, 'Jeton invalide ou expire');
  }
};

module.exports = checkJWT;
