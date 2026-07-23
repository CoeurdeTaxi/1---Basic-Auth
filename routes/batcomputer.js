const express = require('express');
const path = require('path');
const isAuthenticated = require('../middlewares/authCheck');
const isAdmin = require('../middlewares/adminCheck');
const db = require('../config/db');

const router = express.Router();

router.get('/bat-computer', isAuthenticated, (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'views', 'bat-computer.html'));
});

router.get('/api/secrets', isAuthenticated, (req, res) => {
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

router.get('/api/me', isAuthenticated, (req, res) => {
  res.json({
    id: req.user.id,
    username: req.user.username,
    role: req.user.role
  });
});

router.get('/admin/logs', isAuthenticated, isAdmin, (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'views', 'admin-logs.html'));
});

router.get('/api/admin/logs', isAuthenticated, isAdmin, (req, res) => {
  const logs = db
    .prepare(`
      SELECT username, action, ip_address, user_agent, created_at
      FROM connexions_audit
      ORDER BY created_at DESC, id DESC
      LIMIT 50
    `)
    .all();

  res.json(logs);
});

router.post('/api/reports', isAuthenticated, (req, res) => {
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
