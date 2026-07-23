require('dotenv').config({ quiet: true });

const express = require('express');
const helmet = require('helmet');
const jwt = require('jsonwebtoken');

const app = express();
const PORT = process.env.BAT_AUTH_RESOURCE_PORT || 5000;
const ISSUER = process.env.BAT_AUTH_ISSUER || 'http://localhost:4000';
const JWT_SECRET = process.env.BAT_AUTH_JWT_SECRET || process.env.JWT_SECRET;
const REQUIRED_SCOPE = 'missions:read';

if (!JWT_SECRET) {
  throw new Error('BAT_AUTH_JWT_SECRET ou JWT_SECRET doit etre defini.');
}

app.use(helmet());

const getBearerToken = authorizationHeader => {
  if (
    typeof authorizationHeader !== 'string' ||
    !authorizationHeader.startsWith('Bearer ')
  ) {
    return null;
  }

  return authorizationHeader.slice('Bearer '.length);
};

const getScopes = decodedToken => {
  if (Array.isArray(decodedToken.scopes)) {
    return decodedToken.scopes;
  }

  if (typeof decodedToken.scope === 'string') {
    return decodedToken.scope.split(' ').filter(Boolean);
  }

  return [];
};

const requireBearerToken = (req, res, next) => {
  const token = getBearerToken(req.headers.authorization);

  if (!token) {
    return res.status(401).json({ error: 'Bearer token requis.' });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET, {
      audience: 'bat-resource-server',
      issuer: ISSUER
    });
    const scopes = getScopes(decoded);

    if (!scopes.includes(REQUIRED_SCOPE)) {
      return res.status(403).json({ error: 'Scope insuffisant.' });
    }

    req.user = decoded;
    return next();
  } catch (err) {
    return res.status(401).json({ error: 'Jeton invalide ou expire.' });
  }
};

app.get('/api/missions', requireBearerToken, (req, res) => {
  res.json([
    {
      id: 'arkham-watch',
      title: 'Surveillance Arkham',
      priority: 'haute',
      assignedTo: req.user.name
    },
    {
      id: 'gotham-grid',
      title: 'Controle du reseau Gotham',
      priority: 'moyenne',
      assignedTo: req.user.name
    }
  ]);
});

app.listen(PORT, () => {
  console.log(`Serveur de ressources Bat-Auth sur http://localhost:${PORT}`);
});
