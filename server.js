const express = require('express');
const db = require('./db');

const app = express();
app.locals.db = db;

app.use(express.json());
app.use(express.static('public'));

const PORT = 3000;

app.listen(PORT, () => {
  console.log(`Serveur demarre sur http://localhost:${PORT}`);
});
