// API du carnet. Le serveur ne voit jamais rien en clair : fiches, partages et clés arrivent déjà chiffrés.
// Code d'invitation pour créer un compte = la variable secrète SITE_PASSWORD (si elle existe).
const json = (d, status = 200) => Response.json(d, { status });
const sha = async s => btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)))));

export async function onRequest({ request, env, params }) {
  const db = env.DB, [a, b] = params.path || [], m = request.method;
  const body = m === 'POST' || m === 'PUT' ? await request.json().catch(() => ({})) : {};
  const one = (q, ...v) => db.prepare(q).bind(...v).first();
  const all = async (q, ...v) => (await db.prepare(q).bind(...v).all()).results;
  const run = (q, ...v) => db.prepare(q).bind(...v).run();
  const session = async u => { const t = crypto.randomUUID() + crypto.randomUUID(); await run('INSERT INTO sessions VALUES (?,?,?)', await sha(t), u, Date.now() + 180 * 864e5); return t; };

  if (a === 'salt') { const u = await one('SELECT salt FROM users WHERE name=?', body.name || ''); return u ? json(u) : json('Pseudo inconnu', 404); }
  if (a === 'signup') {
    const { name = '', salt, auth, wrap, rauth, rwrap, pub, priv, code } = body;
    if (env.SITE_PASSWORD && code !== env.SITE_PASSWORD) return json('Code d’invitation incorrect', 403);
    if (!/^[a-z0-9_.-]{2,30}$/.test(name)) return json('Pseudo : 2 à 30 caractères, minuscules, chiffres, . _ -', 400);
    if (![salt, auth, wrap, rauth, rwrap, pub, priv].every(x => typeof x === 'string')) return json('Requête incomplète', 400);
    try { await run('INSERT INTO users VALUES (?,?,?,?,?,?,?,?)', name, salt, await sha(auth), wrap, await sha(rauth), rwrap, pub, priv); }
    catch { return json('Ce pseudo est déjà pris', 409); }
    return json({ token: await session(name) });
  }
  if (a === 'login') { // mot de passe OU code de secours
    const u = await one('SELECT * FROM users WHERE name=?', body.name || ''), h = await sha(body.auth || '');
    if (!u || (h !== u.auth && h !== u.rauth)) return json('Pseudo ou mot de passe incorrect', 403);
    return json({ wrap: h === u.auth ? u.wrap : u.rwrap, priv: u.priv, token: await session(u.name) });
  }

  const tok = (request.headers.get('authorization') || '').slice(7);
  const s = tok && await one('SELECT user FROM sessions WHERE token=? AND exp>?', await sha(tok), Date.now());
  if (!s) return json('Non connecté', 401);
  const me = s.user;

  if (a === 'logout') await run('DELETE FROM sessions WHERE token=?', await sha(tok));
  else if (a === 'password') await run('UPDATE users SET auth=?, wrap=? WHERE name=?', await sha(body.auth), body.wrap, me);
  else if (a === 'users') { const u = await one('SELECT pub FROM users WHERE name=?', b || ''); return u ? json(u) : json('Personne avec ce pseudo', 404); }
  else if (a === 'fiches') {
    if (m === 'GET') return json(await all('SELECT id, data FROM fiches WHERE user=?', me));
    if (m === 'PUT') await run('INSERT OR REPLACE INTO fiches VALUES (?,?,?)', me, b, body.data);
    if (m === 'DELETE') await run('DELETE FROM fiches WHERE user=? AND id=?', me, b);
  }
  else if (a === 'shares') {
    if (m === 'GET') return json(await all('SELECT s.id, s.src, s.data, u.pub FROM shares s JOIN users u ON u.name = s.src WHERE s.dst=?', me));
    if (m === 'PUT') await run('INSERT OR REPLACE INTO shares VALUES (?,?,?,?)', me + ':' + body.to + ':' + b, me, body.to, body.data);
    if (m === 'DELETE') await run('DELETE FROM shares WHERE id=? AND dst=?', b, me);
  }
  else return json('Introuvable', 404);
  return json(true);
}
