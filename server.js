const express = require('express');
const bcrypt = require('bcrypt');
const checkAuth = require('./auth');
const db = require('./db');

const app = express();
app.locals.db = db;
app.locals.checkAuth = checkAuth;

app.use(express.json());
app.use(express.static('public'));

app.get('/bat-computer', checkAuth, (req, res) => {
  res.sendFile(__dirname + '/private/bat-computer.html');
});

app.get('/api/secrets', checkAuth, (req, res) => {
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

app.get('/api/me', checkAuth, (req, res) => {
  res.json({
    id: req.user.id,
    username: req.user.username
  });
});

app.post('/api/reports', checkAuth, (req, res) => {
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

app.get('/logout', (req, res) => {
  res.setHeader('WWW-Authenticate', 'Basic realm="Logout"');
  return res
    .status(401)
    .send("Deconnexion demandee. Fermez l'onglet ou reconnectez-vous avec d'autres identifiants.");
});

app.post('/register', async (req, res) => {
  const { username, password } = req.body;
  const trimmedUsername = typeof username === 'string' ? username.trim() : '';

  if (!trimmedUsername) {
    return res.status(400).send("Le nom d'utilisateur est obligatoire.");
  }

  if (/\s/.test(trimmedUsername)) {
    return res.status(400).send("Le nom d'utilisateur ne doit pas contenir d'espaces.");
  }

  if (typeof password !== 'string' || password.length < 8) {
    return res.status(400).send('Le mot de passe doit contenir au moins 8 caracteres.');
  }

  const hash = await bcrypt.hash(password, 10);
  const usersCount = db.prepare('SELECT COUNT(*) AS count FROM users').get().count;
  const role = usersCount === 0 ? 'ADMIN' : 'USER';

  try {
    const insert = db.prepare(
      'INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)'
    );
    insert.run(trimmedUsername, hash, role);
    res.status(201).send('Utilisateur cree avec succes !');
  } catch (err) {
    if (err.code === 'SQLITE_CONSTRAINT_UNIQUE') {
      return res.status(409).send("Erreur : l'utilisateur existe deja.");
    }

    return res.status(500).send("Erreur lors de l'inscription.");
  }
});

const PORT = 3000;

app.listen(PORT, () => {
  console.log(`Serveur demarre sur http://localhost:${PORT}`);
});
