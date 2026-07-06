const express = require('express');
const path = require('path');
const checkAuth = require('../middlewares/basicAuth');
const db = require('../config/db');

const router = express.Router();

router.get('/bat-computer', checkAuth, (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'views', 'bat-computer.html'));
});

router.get('/api/secrets', checkAuth, (req, res) => {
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

router.get('/api/me', checkAuth, (req, res) => {
  res.json({
    id: req.user.id,
    username: req.user.username
  });
});

router.post('/api/reports', checkAuth, (req, res) => {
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

module.exports = router;
