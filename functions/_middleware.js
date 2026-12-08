// Protège tout le site par mot de passe (Basic Auth).
// Le mot de passe vit dans la variable secrète SITE_PASSWORD du projet Cloudflare Pages.
export async function onRequest({ request, env, next }) {
  const pw = env.SITE_PASSWORD;
  const auth = request.headers.get('Authorization') || '';
  let given = null;
  try { given = atob(auth.replace(/^Basic /, '')).split(':').slice(1).join(':'); } catch (e) {}
  if (pw && given === pw) return next();
  return new Response('Mot de passe requis', {
    status: 401,
    headers: { 'WWW-Authenticate': 'Basic realm="ScrapFriends", charset="UTF-8"' },
  });
}
