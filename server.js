const express = require('express');
require('./db');

const app = express();

app.use(express.json());
app.use(express.static('public'));

const PORT = 3000;

app.listen(PORT, () => {
  console.log(`Serveur demarre sur http://localhost:${PORT}`);
});
