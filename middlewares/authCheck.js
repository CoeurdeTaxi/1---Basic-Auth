const isAuthenticated = (req, res, next) => {
  const user = req.session && req.session.user;

  if (user) {
    req.user = user;
    return next();
  }

  if (req.path.startsWith('/api/')) {
    return res.status(401).send('Authentification requise');
  }

  return res.redirect('/auth/login');
};

module.exports = isAuthenticated;
