require('dotenv').config({ quiet: true });

const express = require('express');
const helmet = require('helmet');
const apiAuthRouter = require('./routes/apiAuth');
const authRouter = require('./routes/auth');
const batcomputerRouter = require('./routes/batcomputer');
const oauthRouter = require('./routes/oauth');
const twoFactorRouter = require('./routes/twoFactor');

const app = express();
const JWT_SECRET = process.env.JWT_SECRET;

if (!JWT_SECRET) {
  throw new Error('JWT_SECRET doit etre defini dans le fichier .env.');
}

app.use(helmet());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static('public'));

app.use('/api/auth', apiAuthRouter);
app.use('/api/auth', oauthRouter);
app.use('/auth', authRouter);
app.use(twoFactorRouter);
app.use(batcomputerRouter);

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log(`Serveur demarre sur http://localhost:${PORT}`);
});
