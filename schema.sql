-- Tout le contenu (fiches, partages, clés) est chiffré dans le navigateur : ici, que du charabia.
CREATE TABLE IF NOT EXISTS users (name TEXT PRIMARY KEY, salt TEXT, auth TEXT, wrap TEXT, rauth TEXT, rwrap TEXT, pub TEXT, priv TEXT);
CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, user TEXT, exp INTEGER);
CREATE TABLE IF NOT EXISTS fiches (user TEXT, id TEXT, data TEXT, PRIMARY KEY (user, id));
CREATE TABLE IF NOT EXISTS shares (id TEXT PRIMARY KEY, src TEXT, dst TEXT, data TEXT);
