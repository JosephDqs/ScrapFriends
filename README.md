# ScrapFriends

Carnet d'amis façon scrapbook : une fiche par personne (goûts, dates, wishlist, allergies, souvenirs…) et un rappel des anniversaires qui approchent.

Web : un seul fichier `index.html` (HTML/CSS/JS sans dépendance) + une petite API Cloudflare Pages Functions (`functions/api/`) sur une base D1 gratuite (`schema.sql`, liée dans `wrangler.toml`).

**Tout est chiffré dans le navigateur** (WebCrypto) : clé tirée du mot de passe (PBKDF2), fiches en AES-GCM, partage par clés ECDH P-256. La base ne contient que du charabia ; seuls les pseudos et « qui partage avec qui » sont lisibles. Mot de passe oublié = seul le code de secours donné à l'inscription permet de récupérer ses fiches.

Pour créer un compte il faut le code d'invitation : la variable secrète `SITE_PASSWORD` du projet Cloudflare Pages.

Plus tard : apps iOS et Android.
