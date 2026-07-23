require('dotenv').config({ quiet: true });

const express = require('express');
const session = require('express-session');
const createSqliteSessionStore = require('./config/sessionStore');
const authRouter = require('./routes/auth');
const batcomputerRouter = require('./routes/batcomputer');

const app = express();
const SESSION_SECRET = process.env.SESSION_SECRET;
const SqliteSessionStore = createSqliteSessionStore(session);

if (!SESSION_SECRET) {
  throw new Error('SESSION_SECRET doit etre defini dans le fichier .env.');
}

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(
  session({
    name: 'bat_identity',
    secret: SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    store: new SqliteSessionStore(),
    cookie: {
      httpOnly: true,
      sameSite: 'strict',
      maxAge: 1800000
    }
  })
);
app.use(express.static('public'));

app.use('/auth', authRouter);
app.use(batcomputerRouter);

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log(`Serveur demarre sur http://localhost:${PORT}`);
});
