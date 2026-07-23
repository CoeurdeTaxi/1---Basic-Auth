const express = require('express');
const path = require('path');
const { getProvider } = require('../config/oauthProviders');
const checkJWT = require('../middlewares/authCheck');
const checkScope = require('../middlewares/scopeCheck');
const db = require('../config/db');
const { getCookieValue } = require('../utils/tokens');

const router = express.Router();

router.get('/bat-computer', checkJWT, checkScope('computers:read'), (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'views', 'bat-computer.html'));
});

router.get('/api/secrets', checkJWT, checkScope('armory:weapons'), (req, res) => {
  res.json([
    {
      name: 'Batarang',
      desc: 'Arme de jet',
      icon: 'fa-shuriken'
    },
    {
      name: 'Grappin',
      desc: 'Lance-grappin pour atteindre les toits de Gotham',
      icon: 'fa-anchor'
    },
    {
      name: 'Batmobile',
      desc: 'Vehicule blinde pour les interventions rapides',
      icon: 'fa-car-side'
    }
  ]);
});

router.get('/api/me', checkJWT, checkScope('computers:read'), (req, res) => {
  res.json({
    id: req.user.id,
    username: req.user.username,
    displayName: req.user.displayName || req.user.username,
    role: req.user.role,
    scopes: req.user.scopes || []
  });
});

router.post('/api/reports', checkJWT, checkScope('computers:admin'), (req, res) => {
  const content = typeof req.body.content === 'string'
    ? req.body.content.trim()
    : '';

  if (!content) {
    return res.status(400).send('Le rapport ne peut pas etre vide.');
  }

  const insert = db.prepare(
    'INSERT INTO reports (user_id, content) VALUES (?, ?)'
  );
  const result = insert.run(req.user.id, content);

  res.status(201).json({
    id: result.lastInsertRowid,
    user_id: req.user.id,
    content
  });
});

router.get(
  '/api/bat-auth/missions',
  checkJWT,
  checkScope('computers:read'),
  async (req, res) => {
    const batAuthToken = getCookieValue(req, 'batAuthAccessToken');

    if (!batAuthToken) {
      return res.json([]);
    }

    const provider = getProvider('bat-auth');

    try {
      const response = await fetch(provider.resourceEndpoint(), {
        headers: {
          Accept: 'application/json',
          Authorization: `Bearer ${batAuthToken}`
        }
      });
      const data = await response.json();

      if (!response.ok) {
        return res.status(response.status).json(data);
      }

      return res.json(data);
    } catch (err) {
      return res.status(502).json({
        error: 'Serveur de ressources Bat-Auth indisponible.'
      });
    }
  }
);

module.exports = router;
