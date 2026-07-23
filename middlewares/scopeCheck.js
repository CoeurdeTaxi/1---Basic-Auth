const checkScope = requiredScope => (req, res, next) => {
  const scopes = Array.isArray(req.user && req.user.scopes)
    ? req.user.scopes
    : [];

  if (scopes.includes(requiredScope)) {
    return next();
  }

  return res.status(403).json({ error: 'Privilege insuffisant.' });
};

module.exports = checkScope;
