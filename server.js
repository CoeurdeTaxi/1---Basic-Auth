const express = require('express');
const bcrypt = require('bcrypt');
const db = require('./db');

const app = express();
app.locals.db = db;

app.use(express.json());
app.use(express.static('public'));

app.post('/register', async (req, res) => {
  const { username, password } = req.body;
  const hash = await bcrypt.hash(password, 10);

  try {
    const insert = db.prepare(
      'INSERT INTO users (username, password_hash) VALUES (?, ?)'
    );
    insert.run(username, hash);
    res.status(201).send('Utilisateur cree avec succes !');
  } catch (err) {
    res.status(400).send("Erreur : l'utilisateur existe deja.");
  }
});

const PORT = 3000;

app.listen(PORT, () => {
  console.log(`Serveur demarre sur http://localhost:${PORT}`);
});
