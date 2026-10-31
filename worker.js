/* =====================================================================
   HONEYMOONCHERRY — Worker « honeymoon-uploads » (v2 : liens protégés)

   CE QUI NE CHANGE PAS
   - POST /  (envoi d'un fichier) fonctionne exactement comme avant :
     le fichier va dans le stockage public (MEDIA_BUCKET) et le Worker
     renvoie son adresse publique. Le site actuel continue donc de marcher.

   CE QUI EST AJOUTÉ (utilisé seulement par la future version du site)
   - Envoi PRIVÉ : si le site ajoute le champ « private=1 » et que le dossier
     est sensible (contenus payants, contrats, signalements, commandes perso),
     le fichier va dans le stockage privé (PRIVATE_BUCKET, sans adresse
     publique). Le Worker renvoie alors une référence « hmpriv:… », jamais
     une adresse lisible.
   - POST /sign  : le site demande un lien temporaire pour une référence
     « hmpriv:… ». Le Worker vérifie QUI demande (jeton Firebase) et s'il a
     le droit (admin, créatrice propriétaire, acheteur avec commande payée,
     membre destinataire d'une commande perso). Lien valable 15 minutes.
   - GET /m/…    : sert le fichier privé si le lien temporaire est valide
     (signature + date). Gère la lecture vidéo par morceaux (Range).
   - POST /migrate (admin seulement) : déplace un ancien fichier sensible du
     stockage public vers le stockage privé et renvoie sa référence.

   RÉGLAGES CLOUDFLARE NÉCESSAIRES (déjà faits)
   - Liaisons R2 : MEDIA_BUCKET (honeymoon-media), PRIVATE_BUCKET (honeymoon-private)
   - Secrets : MEDIA_SIGNING_KEY, FIREBASE_SERVICE_ACCOUNT (clé JSON hm-nettoyage)
   ===================================================================== */

const FIREBASE_PROJECT_ID = "honeymoonproject2026";
const PUBLIC_BASE_URL = "https://media.honeymooncherry.com";
const ADMIN_EMAIL = "jellyjolly@outlook.com";
const ALLOWED_ORIGINS = [
  "https://honeymooncherry.com",
  "https://www.honeymooncherry.com",
  "https://honeymoonofficiel.vercel.app"
];
const PRIVATE_PREFIX = "hmpriv:";
const LINK_TTL_SECONDS = 15 * 60; // lien temporaire : 15 minutes
// Dossiers sensibles (noms tels que le Worker les nettoie : les « / » deviennent « _ »)
const PRIVATE_FOLDER_RULES = [
  /^paid_(photos|videos|audios)_/,
  /^contracts_/,
  /^reports$/,
  /^custom-orders_/,
  /^kyc_/ // pièces d'identité + selfies des créatrices : admin (et la créatrice elle-même) uniquement
];

/* ---------------- utilitaires ---------------- */
function corsHeaders(origin) {
  const allowed = ALLOWED_ORIGINS.includes(origin) ? origin : ALLOWED_ORIGINS[0];
  return {
    "Access-Control-Allow-Origin": allowed,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type",
    "Vary": "Origin"
  };
}
function json(data, status, origin) {
  return new Response(JSON.stringify(data), {
    status: status || 200,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store", ...corsHeaders(origin) }
  });
}
function base64UrlToUint8Array(base64Url) {
  const base64 = base64Url.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "===".slice((base64.length + 3) % 4);
  const raw = atob(padded);
  const arr = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) arr[i] = raw.charCodeAt(i);
  return arr;
}
function base64UrlToJson(base64Url) {
  return JSON.parse(new TextDecoder().decode(base64UrlToUint8Array(base64Url)));
}
function bytesToBase64Url(bytes) {
  let s = "";
  const arr = new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i++) s += String.fromCharCode(arr[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function strToBase64Url(str) {
  return bytesToBase64Url(new TextEncoder().encode(str));
}
function safeFileName(name) {
  return (name || "file").replace(/[^a-zA-Z0-9._-]/g, "_").slice(-120);
}
function isPrivateFolder(folder) {
  return PRIVATE_FOLDER_RULES.some((re) => re.test(folder));
}
function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

/* ---------------- jeton Firebase de l'utilisateur ---------------- */
let jwkCache = { keys: null, until: 0 };
async function getGoogleKeys() {
  const now = Date.now();
  if (jwkCache.keys && now < jwkCache.until) return jwkCache.keys;
  const res = await fetch("https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com");
  if (!res.ok) throw new Error("jwk_fetch_failed");
  const data = await res.json();
  const m = (res.headers.get("Cache-Control") || "").match(/max-age=(\d+)/);
  jwkCache = { keys: data.keys || [], until: now + (m ? parseInt(m[1], 10) * 1000 : 3600000) };
  return jwkCache.keys;
}
// Renvoie { uid, email, anonymous } si le jeton est valide, sinon null.
async function verifyFirebaseToken(idToken) {
  try {
    const parts = String(idToken || "").split(".");
    if (parts.length !== 3) return null;
    const [headerB64, payloadB64, signatureB64] = parts;
    const header = base64UrlToJson(headerB64);
    const payload = base64UrlToJson(payloadB64);
    if (header.alg !== "RS256") return null;
    if (payload.aud !== FIREBASE_PROJECT_ID) return null;
    if (payload.iss !== `https://securetoken.google.com/${FIREBASE_PROJECT_ID}`) return null;
    const now = Math.floor(Date.now() / 1e3);
    if (!payload.exp || payload.exp < now) return null;
    if (!payload.sub) return null;
    const keys = await getGoogleKeys();
    const jwk = keys.find((k) => k.kid === header.kid);
    if (!jwk) return null;
    const publicKey = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    const valid = await crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5", publicKey, base64UrlToUint8Array(signatureB64),
      new TextEncoder().encode(`${headerB64}.${payloadB64}`)
    );
    if (!valid) return null;
    const provider = payload.firebase && payload.firebase.sign_in_provider;
    return {
      uid: payload.sub,
      email: String(payload.email || "").toLowerCase(),
      anonymous: provider === "anonymous"
    };
  } catch (e) {
    return null;
  }
}
async function readUser(request) {
  const idToken = (request.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
  if (!idToken) return null;
  return verifyFirebaseToken(idToken);
}
function isAdminUser(user) {
  return !!user && !user.anonymous && user.email === ADMIN_EMAIL;
}

/* ---------------- accès Firestore (compte de service) ---------------- */
let gToken = { value: null, until: 0 };
function pemToArrayBuffer(pem) {
  const b64 = pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  const raw = atob(b64);
  const arr = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) arr[i] = raw.charCodeAt(i);
  return arr.buffer;
}
async function getGoogleAccessToken(env) {
  const now = Math.floor(Date.now() / 1e3);
  if (gToken.value && now < gToken.until - 60) return gToken.value;
  const sa = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT);
  const header = strToBase64Url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claims = strToBase64Url(JSON.stringify({
    iss: sa.client_email,
    scope: "https://www.googleapis.com/auth/datastore",
    aud: "https://oauth2.googleapis.com/token",
    iat: now,
    exp: now + 3600
  }));
  const key = await crypto.subtle.importKey(
    "pkcs8", pemToArrayBuffer(sa.private_key),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]
  );
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(`${header}.${claims}`));
  const assertion = `${header}.${claims}.${bytesToBase64Url(sig)}`;
  const res = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=" + assertion
  });
  if (!res.ok) throw new Error("google_token_failed");
  const data = await res.json();
  gToken = { value: data.access_token, until: now + (data.expires_in || 3600) };
  return gToken.value;
}
const FS_ROOT = `https://firestore.googleapis.com/v1/projects/${FIREBASE_PROJECT_ID}/databases/(default)/documents`;
async function fsGet(env, path) {
  const token = await getGoogleAccessToken(env);
  const res = await fetch(`${FS_ROOT}/${path}`, { headers: { Authorization: "Bearer " + token } });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error("firestore_get_failed");
  return res.json();
}
// Requête simple : un seul filtre d'égalité (pas besoin d'index composé).
async function fsQuery(env, parentPath, collectionId, field, value, limit) {
  const token = await getGoogleAccessToken(env);
  const res = await fetch(`${FS_ROOT}/${parentPath}:runQuery`, {
    method: "POST",
    headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
    body: JSON.stringify({
      structuredQuery: {
        from: [{ collectionId }],
        where: { fieldFilter: { field: { fieldPath: field }, op: "EQUAL", value: { stringValue: value } } },
        limit: limit || 20
      }
    })
  });
  if (!res.ok) throw new Error("firestore_query_failed");
  const rows = await res.json();
  return rows.filter((r) => r.document).map((r) => r.document);
}
function fsString(doc, field) {
  const f = doc && doc.fields && doc.fields[field];
  return f && typeof f.stringValue === "string" ? f.stringValue : "";
}

/* ---------------- règles d'accès aux fichiers privés ---------------- */
// key = "<dossier>/<uid de la personne qui a envoyé le fichier>/<horodatage>_<nom>"
async function isCreatorOwner(env, user, profileId) {
  if (!user || user.anonymous || !user.email || !profileId) return false;
  const profile = await fsGet(env, `profiles/${encodeURIComponent(profileId)}`);
  return !!profile && fsString(profile, "ownerEmail").toLowerCase() === user.email;
}
async function canAccess(env, user, key) {
  if (!user) return false;
  if (isAdminUser(user)) return true;
  const [folder, uploaderUid] = key.split("/");
  if (!folder || !uploaderUid) return false;
  // La personne qui a envoyé le fichier peut toujours le revoir.
  if (!user.anonymous && user.uid === uploaderUid) return true;

  // Contenu payant : créatrice propriétaire, ou acheteur avec une commande payée.
  const paid = folder.match(/^paid_(photos|videos|audios)_(.+)$/);
  if (paid) {
    const profileId = paid[2];
    if (await isCreatorOwner(env, user, profileId)) return true;
    if (user.anonymous) return false;
    const items = await fsQuery(env, `profiles/${encodeURIComponent(profileId)}`, "paid_content", "url", PRIVATE_PREFIX + key, 1);
    if (!items.length) return false;
    const itemPath = items[0].name.split("/documents/")[1];
    const orders = await fsQuery(env, itemPath, "orders", "buyerUid", user.uid, 50);
    return orders.some((o) => fsString(o, "status") === "paid");
  }
  // Contrat : la créatrice concernée (et l'admin, déjà vérifié).
  const contract = folder.match(/^contracts_(.+)$/);
  if (contract) return isCreatorOwner(env, user, contract[1]);
  // Commande perso : la créatrice et le membre qui l'a commandée.
  const custom = folder.match(/^custom-orders_(.+)_([A-Za-z0-9]+)$/);
  if (custom) {
    if (!user.anonymous && user.uid === custom[2]) return true;
    return isCreatorOwner(env, user, custom[1]);
  }
  // Signalements : seulement l'admin et la personne qui a envoyé la pièce jointe.
  return false;
}

/* ---------------- liens temporaires signés ---------------- */
async function hmacHex(secret, message) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function buildSignedUrl(env, requestUrl, key) {
  const exp = Math.floor(Date.now() / 1e3) + LINK_TTL_SECONDS;
  const sig = await hmacHex(env.MEDIA_SIGNING_KEY, `${key}|${exp}`);
  const base = new URL(requestUrl).origin;
  const path = key.split("/").map(encodeURIComponent).join("/");
  return { url: `${base}/m/${path}?e=${exp}&s=${sig}`, expiresAt: exp };
}

/* ---------------- routes ---------------- */
async function handleUpload(request, env, origin) {
  const user = await readUser(request);
  if (!user) return json({ error: "invalid_token" }, 401, origin);
  let form;
  try { form = await request.formData(); } catch (e) { return json({ error: "bad_request" }, 400, origin); }
  const file = form.get("file");
  const folder = safeFileName(form.get("folder") || "uploads");
  if (!file || typeof file === "string") return json({ error: "no_file" }, 400, origin);
  const key = `${folder}/${user.uid}/${Date.now()}_${safeFileName(file.name)}`;
  const wantsPrivate = form.get("private") === "1" && isPrivateFolder(folder);
  const bucket = wantsPrivate ? env.PRIVATE_BUCKET : env.MEDIA_BUCKET;
  await bucket.put(key, await file.arrayBuffer(), {
    httpMetadata: { contentType: file.type || "application/octet-stream" }
  });
  if (wantsPrivate) return json({ url: PRIVATE_PREFIX + key, private: true }, 200, origin);
  return json({ url: `${PUBLIC_BASE_URL}/${key}` }, 200, origin);
}

async function handleSign(request, env, origin) {
  const user = await readUser(request);
  if (!user) return json({ error: "invalid_token" }, 401, origin);
  let body;
  try { body = await request.json(); } catch (e) { return json({ error: "bad_request" }, 400, origin); }
  const refs = (Array.isArray(body.refs) ? body.refs : [body.ref]).filter((r) => typeof r === "string").slice(0, 50);
  if (!refs.length) return json({ error: "no_ref" }, 400, origin);
  const out = {};
  for (const ref of refs) {
    if (ref.indexOf(PRIVATE_PREFIX) !== 0) { out[ref] = null; continue; }
    const key = ref.slice(PRIVATE_PREFIX.length);
    let ok = false;
    try { ok = await canAccess(env, user, key); } catch (e) { ok = false; }
    out[ref] = ok ? await buildSignedUrl(env, request.url, key) : null;
  }
  return json({ links: out }, 200, origin);
}

async function handleServe(request, env, url) {
  const key = url.pathname.slice(3).split("/").map(decodeURIComponent).join("/");
  const exp = parseInt(url.searchParams.get("e") || "0", 10);
  const sig = url.searchParams.get("s") || "";
  if (!key || !exp || exp < Math.floor(Date.now() / 1e3)) return new Response("Lien expiré", { status: 403 });
  const expected = await hmacHex(env.MEDIA_SIGNING_KEY, `${key}|${exp}`);
  if (!timingSafeEqual(sig, expected)) return new Response("Accès refusé", { status: 403 });

  const object = await env.PRIVATE_BUCKET.get(key, { range: request.headers });
  if (!object) return new Response("Introuvable", { status: 404 });
  const headers = new Headers();
  object.writeHttpMetadata(headers);
  headers.set("etag", object.httpEtag);
  headers.set("Accept-Ranges", "bytes");
  headers.set("Cache-Control", "private, no-store");
  headers.set("Content-Disposition", "inline");
  headers.set("X-Robots-Tag", "noindex, nofollow");
  headers.set("Referrer-Policy", "no-referrer");
  if (object.range && request.headers.has("Range")) {
    const r = object.range;
    const start = r.offset !== undefined ? r.offset : (r.suffix !== undefined ? object.size - r.suffix : 0);
    const length = r.length !== undefined ? r.length : (r.suffix !== undefined ? r.suffix : object.size - start);
    headers.set("Content-Range", `bytes ${start}-${start + length - 1}/${object.size}`);
    headers.set("Content-Length", String(length));
    return new Response(object.body, { status: 206, headers });
  }
  headers.set("Content-Length", String(object.size));
  return new Response(object.body, { status: 200, headers });
}

async function handleMigrate(request, env, origin) {
  const user = await readUser(request);
  if (!isAdminUser(user)) return json({ error: "forbidden" }, 403, origin);
  let body;
  try { body = await request.json(); } catch (e) { return json({ error: "bad_request" }, 400, origin); }
  const publicUrl = String(body.url || "");
  const prefixes = [PUBLIC_BASE_URL + "/", "https://pub-8d59c3a05ec1482eae3fde9f258ca00a.r2.dev/"];
  const base = prefixes.find((p) => publicUrl.indexOf(p) === 0);
  if (!base) return json({ error: "not_public_media" }, 400, origin);
  const key = decodeURIComponent(publicUrl.slice(base.length).split("?")[0]);
  if (!isPrivateFolder(key.split("/")[0])) return json({ error: "not_sensitive_folder" }, 400, origin);
  const object = await env.MEDIA_BUCKET.get(key);
  if (!object) {
    // Déjà déplacé ? On vérifie dans le stockage privé.
    const already = await env.PRIVATE_BUCKET.head(key);
    if (already) return json({ ref: PRIVATE_PREFIX + key, already: true }, 200, origin);
    return json({ error: "not_found" }, 404, origin);
  }
  await env.PRIVATE_BUCKET.put(key, object.body, { httpMetadata: object.httpMetadata });
  const check = await env.PRIVATE_BUCKET.head(key);
  if (!check) return json({ error: "copy_failed" }, 500, origin);
  await env.MEDIA_BUCKET.delete(key);
  return json({ ref: PRIVATE_PREFIX + key }, 200, origin);
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin") || "";
    const url = new URL(request.url);
    if (request.method === "OPTIONS") return new Response(null, { headers: corsHeaders(origin) });
    try {
      if (request.method === "GET" && url.pathname === "/caps") return json({ private: ["paid", "contracts", "reports", "custom-orders", "kyc"] }, 200, origin);
      if (request.method === "GET" && url.pathname.indexOf("/m/") === 0) return await handleServe(request, env, url);
      if (request.method === "POST" && url.pathname === "/sign") return await handleSign(request, env, origin);
      if (request.method === "POST" && url.pathname === "/migrate") return await handleMigrate(request, env, origin);
      if (request.method === "POST" && (url.pathname === "/" || url.pathname === "")) return await handleUpload(request, env, origin);
      return new Response("Method not allowed", { status: 405, headers: corsHeaders(origin) });
    } catch (e) {
      return json({ error: "server_error" }, 500, origin);
    }
  }
};
