const logConnexion = require('../config/audit');

const isAuthenticated = (req, res, next) => {
  const user = req.session && req.session.user;

  if (user) {
    const expectedFingerprint = req.session.fingerprint;
    const currentFingerprint = {
      ip: req.ip,
      userAgent: req.headers['user-agent'] || ''
    };

    if (
      expectedFingerprint
      && (
        expectedFingerprint.ip !== currentFingerprint.ip
        || expectedFingerprint.userAgent !== currentFingerprint.userAgent
      )
    ) {
      logConnexion(user.username, 'FRAUD', req);

      return req.session.destroy(() => {
        if (req.path.startsWith('/api/')) {
          return res.status(401).send('Session invalide');
        }

        return res.redirect('/auth/login');
      });
    }

    req.user = user;
    return next();
  }

  if (req.path.startsWith('/api/')) {
    return res.status(401).send('Authentification requise');
  }

  return res.redirect('/auth/login');
};

module.exports = isAuthenticated;
