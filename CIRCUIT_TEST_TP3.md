# Circuit de test fonctionnel - TP3 JWT Batcave

## 1. Objectif

Ce circuit valide les fonctionnalites attendues et ajoutees au TP3 :

- inscription et controles de saisie ;
- connexion par JWT ;
- creation des cookies `token` et `refreshToken` ;
- protection des pages et API ;
- expiration du JWT apres 15 secondes ;
- rafraichissement automatique et rejeu de la requete ;
- creation securisee d'un rapport ;
- changement de mot de passe ;
- deconnexion, suppression des cookies et revocation en base.

## 2. Prerequis

1. Verifier que `.env` contient une valeur `JWT_SECRET`.
2. Installer les dependances si necessaire :

   ```powershell
   npm install
   ```

3. Verifier la syntaxe :

   ```powershell
   npm run check
   ```

4. Demarrer l'application :

   ```powershell
   npm start
   ```

5. Ouvrir `http://localhost:3000`.
6. Ouvrir les DevTools du navigateur :
   - onglet **Network** pour voir les requetes et statuts HTTP ;
   - onglet **Application > Cookies > http://localhost:3000** pour voir les cookies ;
   - onglet **Console** pour observer le refresh automatique.

## 3. Donnees de test

Utiliser un nom unique a chaque execution pour eviter un conflit avec un compte existant.

| Donnee | Valeur d'exemple |
| --- | --- |
| Utilisateur | `bruce_test_01` |
| Mot de passe initial | `Batman123!` |
| Mauvais mot de passe | `Mauvais123!` |
| Nouveau mot de passe faible | `batman` |
| Nouveau mot de passe fort | `NouvelleBatcave42!` |
| Rapport valide | `Le Joker a ete repere a Gotham.` |

> Le mot de passe d'inscription doit contenir au moins 8 caracteres. Le nouveau
> mot de passe doit contenir au moins 12 caracteres, une majuscule, une
> minuscule, un chiffre et un caractere special.

## 4. Circuit principal de recette

### CT-01 - Disponibilite des pages publiques

1. Ouvrir `http://localhost:3000`.
2. Cliquer sur **Creer un acces**.
3. Depuis la page d'inscription, ouvrir le lien **Deja un compte ? Connexion**.

Resultats attendus :

- l'accueil repond en `200` ;
- `/register.html` affiche le formulaire d'inscription ;
- `/auth/login` affiche le formulaire de connexion ;
- aucune authentification n'est demandee pour ces pages.

### CT-02 - Validations de l'inscription

Executer les essais suivants depuis `/register.html`.

| Essai | Nom d'utilisateur | Mot de passe | Resultat attendu |
| --- | --- | --- | --- |
| Champ utilisateur vide | vide | `Batman123!` | refus `400` |
| Espace interne | `bruce wayne` | `Batman123!` | refus `400` |
| Mot de passe trop court | `bruce_test_01` | `Bat1!` | refus `400` |
| Inscription valide | `bruce_test_01` | `Batman123!` | succes `201` |
| Doublon | `bruce_test_01` | `Batman123!` | conflit `409` |

Resultats attendus :

- un message explicite est affiche dans le formulaire ;
- le nom est normalise avec `trim()` ;
- le mot de passe n'apparait jamais dans la reponse.

### CT-03 - Refus d'une connexion invalide

1. Ouvrir `/auth/login`.
2. Saisir `bruce_test_01` et `Mauvais123!`.
3. Valider.

Resultats attendus :

- la requete `POST /auth/login` repond en `401` ;
- le texte `Identifiants invalides` est affiche ;
- aucun cookie `token` ou `refreshToken` n'est cree ;
- la page `/bat-computer` n'est pas accessible.

### CT-04 - Connexion JWT valide

1. Revenir sur `/auth/login`.
2. Saisir `bruce_test_01` et `Batman123!`.
3. Valider.
4. Dans les DevTools, ouvrir **Application > Cookies**.

Resultats attendus :

- `POST /auth/login` redirige vers `/bat-computer` ;
- la page affiche `Bienvenue, Justicier bruce_test_01` ;
- les cartes `Batarang`, `Grappin` et `Batmobile` sont affichees ;
- les cookies `token` et `refreshToken` existent ;
- les deux cookies ont les attributs `HttpOnly` et `SameSite=Strict` ;
- `token` expire environ 15 secondes apres sa creation ;
- `refreshToken` expire environ 7 jours apres sa creation.

### CT-05 - Contenu et integrite du JWT

1. Copier temporairement la valeur du cookie `token` depuis les DevTools.
2. Separer sa valeur sur les caracteres `.`.
3. Verifier qu'elle comporte trois parties.
4. Decoder uniquement le payload avec un outil Base64Url local ou la console.

Resultats attendus :

- le payload contient `id`, `username`, `iat` et `exp` ;
- il ne contient ni mot de passe, ni hash, ni secret ;
- la duree entre `iat` et `exp` vaut environ 15 secondes.

Attention : le JWT est signe et lisible, mais il n'est pas chiffre. Ne jamais
coller un vrai jeton dans un service public.

### CT-06 - Protection sans jeton

1. Ouvrir une fenetre de navigation privee, sans se connecter.
2. Ouvrir `http://localhost:3000/bat-computer`.
3. Dans la console de cette fenetre, executer :

   ```js
   fetch('/api/me').then(async response => ({
     status: response.status,
     body: await response.text()
   })).then(console.log)
   ```

4. Refaire le controle avec `/api/secrets`.

Resultats attendus :

- `/bat-computer` redirige vers `/auth/login` ;
- `/api/me` repond `401` avec `Jeton manquant` ;
- `/api/secrets` repond `401` avec `Jeton manquant` ;
- une API refuse l'acces sans renvoyer une page HTML de connexion.

### CT-07 - API de l'utilisateur connecte

Dans la console de la fenetre authentifiee, executer :

```js
fetch('/api/me').then(async response => ({
  status: response.status,
  body: await response.json()
})).then(console.log)
```

Resultats attendus :

- statut `200` ;
- la reponse contient uniquement `id` et `username` ;
- `username` vaut `bruce_test_01` ;
- aucun mot de passe ou hash n'est expose.

### CT-08 - Expiration, refresh et rejeu automatique

1. Se connecter de nouveau si necessaire.
2. Garder ouverts les onglets **Console**, **Network** et **Application**.
3. Attendre au moins 16 secondes sans recharger la page.
4. Dans la console, executer :

   ```js
   loadSecrets()
   ```

5. Observer les requetes reseau et les cookies.

Resultats attendus, dans cet ordre :

1. le premier `GET /api/secrets` repond `401` ;
2. la console affiche la tentative de rafraichissement ;
3. `POST /api/auth/refresh` repond `200` ;
4. un nouveau cookie `token` est cree ;
5. `GET /api/secrets` est rejoue et repond `200` ;
6. l'arsenal reste affiche sans demander une nouvelle connexion ;
7. le cookie `refreshToken` conserve la meme valeur.

### CT-09 - Refresh refuse sans refresh token

Dans une fenetre privee non authentifiee, executer :

```js
fetch('/api/auth/refresh', { method: 'POST' }).then(async response => ({
  status: response.status,
  body: await response.json()
})).then(console.log)
```

Resultats attendus :

- statut `401` ;
- aucun cookie `token` n'est cree ;
- la reponse indique que l'acces est refuse.

### CT-10 - Creation d'un rapport

Dans la console de la fenetre authentifiee, executer :

```js
fetch('/api/reports', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    content: 'Le Joker a ete repere a Gotham.',
    user_id: 999999
  })
}).then(async response => ({
  status: response.status,
  body: await response.json()
})).then(console.log)
```

Resultats attendus :

- statut `201` ;
- le rapport contient le texte envoye ;
- le `user_id` renvoye correspond a l'utilisateur connecte ;
- la valeur frauduleuse `999999` du body est ignoree ;
- l'identite provient exclusivement du JWT.

Executer ensuite :

```js
fetch('/api/reports', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ content: '   ' })
}).then(async response => ({
  status: response.status,
  body: await response.text()
})).then(console.log)
```

Resultat attendu : statut `400`, car un rapport vide est refuse.

### CT-11 - Changement de mot de passe

Les appels suivants doivent etre realises pendant que le cookie `token` est
encore valide. Si plus de 15 secondes se sont ecoulees, recharger
`/bat-computer` afin de declencher le refresh avant l'essai.

#### 11.1 Nouveau mot de passe faible

```js
fetch('/api/auth/change-password', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    oldPassword: 'Batman123!',
    newPassword: 'batman'
  })
}).then(async response => ({
  status: response.status,
  body: await response.json()
})).then(console.log)
```

Resultat attendu : statut `400` avec la regle de robustesse.

#### 11.2 Ancien mot de passe incorrect

```js
fetch('/api/auth/change-password', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    oldPassword: 'Mauvais123!',
    newPassword: 'NouvelleBatcave42!'
  })
}).then(async response => ({
  status: response.status,
  body: await response.json()
})).then(console.log)
```

Resultat attendu : statut `401`.

#### 11.3 Changement valide

```js
fetch('/api/auth/change-password', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    oldPassword: 'Batman123!',
    newPassword: 'NouvelleBatcave42!'
  })
}).then(async response => ({
  status: response.status,
  body: await response.json()
})).then(console.log)
```

Resultats attendus :

- statut `200` ;
- message de confirmation ;
- apres deconnexion, l'ancien mot de passe est refuse ;
- le nouveau mot de passe permet de se connecter.

### CT-12 - Deconnexion et revocation

1. Se connecter avec le nouveau mot de passe.
2. Noter la valeur du cookie `refreshToken`.
3. Cliquer sur **Deconnexion**.
4. Verifier les cookies dans les DevTools.
5. Dans une fenetre non authentifiee, verifier que `/bat-computer` est protege.

Resultats attendus :

- la deconnexion redirige vers `/auth/login` ;
- les cookies `token` et `refreshToken` disparaissent ;
- `/bat-computer` n'est plus accessible ;
- un refresh sans cookie repond `401`.

## 5. Controles SQLite

Ces controles permettent de fournir une preuve de persistance et de revocation.
Ils peuvent etre executes dans un terminal distinct pendant que le serveur
fonctionne :

```powershell
node -e "const db=require('./config/db'); console.table(db.prepare('SELECT id, username FROM users ORDER BY id').all()); db.close()"
```

```powershell
node -e "const db=require('./config/db'); console.table(db.prepare('SELECT id, user_id, expires_at FROM refresh_tokens ORDER BY id').all()); db.close()"
```

```powershell
node -e "const db=require('./config/db'); console.table(db.prepare('SELECT id, user_id, content, created_at FROM reports ORDER BY id').all()); db.close()"
```

Resultats attendus :

- apres inscription, l'utilisateur existe et aucun mot de passe en clair n'est
  stocke ;
- apres connexion, une ligne `refresh_tokens` existe pour l'utilisateur ;
- `expires_at` est une date ISO situee environ 7 jours dans le futur ;
- apres CT-10, le rapport appartient a l'utilisateur connecte ;
- apres deconnexion, le refresh token utilise a disparu de la table.

## 6. Tests de structure et de securite

| ID | Controle | Resultat attendu |
| --- | --- | --- |
| TS-01 | Demarrer sans `JWT_SECRET` | le serveur refuse de demarrer avec une erreur claire |
| TS-02 | Rechercher `express-session` et `req.session` | aucune utilisation dans le code applicatif |
| TS-03 | Verifier `refresh_tokens.token` | colonne `UNIQUE NOT NULL` |
| TS-04 | Verifier `refresh_tokens.user_id` | cle etrangere vers `users(id)` |
| TS-05 | Modifier un caractere du JWT puis appeler une API | reponse `401` |
| TS-06 | Appeler une API avec un JWT expire | reponse `401` avant refresh |
| TS-07 | Consulter `tp3-jwt-flow.svg` | navigateur, middleware, API, SQLite, login, refresh, `401` et rejeu sont representes |

Pour TS-01, restaurer immediatement `.env` apres le test. Ne jamais committer le
secret.

## 7. Matrice de couverture

| User story | Cas de test |
| --- | --- |
| US-01 - Schema du flux JWT | TS-07 |
| US-02 - Preparation JWT et retrait des sessions | prerequis, TS-01, TS-02 |
| US-03 - Table `refresh_tokens` | controles SQLite, TS-03, TS-04 |
| US-04 - Login JWT | CT-03, CT-04, CT-05 |
| US-05 - Middleware `checkJWT` | CT-06, TS-05, TS-06 |
| US-06 - Routes protegees | CT-06, CT-07, CT-10 |
| US-07 - Refresh | CT-08, CT-09 |
| US-08 - Logout et revocation | CT-12, controles SQLite |
| US-09 - Retry frontend | CT-08 |
| US-10 - Changement de mot de passe | CT-11 |
| US-11 - Validation finale | CT-04, CT-08, CT-12 |

## 8. Fiche de recette

| ID | Statut | Preuve ou observation |
| --- | --- | --- |
| CT-01 | A tester | |
| CT-02 | A tester | |
| CT-03 | A tester | |
| CT-04 | A tester | |
| CT-05 | A tester | |
| CT-06 | A tester | |
| CT-07 | A tester | |
| CT-08 | A tester | |
| CT-09 | A tester | |
| CT-10 | A tester | |
| CT-11 | A tester | |
| CT-12 | A tester | |
| TS-01 a TS-07 | A tester | |

Statuts conseilles : `OK`, `KO`, `Bloque` ou `Non applicable`.

La recette est validee lorsque tous les cas critiques CT-03 a CT-12 sont `OK`,
qu'aucun mot de passe n'est expose, que le refresh est transparent et que la
deconnexion revoque bien le token cote serveur.
