/**
 * Worker Honeymoon — gère les envois de photos/vidéos/audio vers R2 en sécurité.
 *
 * Principe : le navigateur envoie le fichier ICI (pas directement à R2), avec le
 * jeton de connexion Firebase de la personne connectée. Le Worker vérifie que ce
 * jeton est authentique et valide (signature Google vérifiée), puis seulement à
 * ce moment-là écrit le fichier dans le bucket R2. Personne d'autre ne peut
 * écrire dans le bucket : les clés R2 ne sont JAMAIS exposées au navigateur.
 */

const FIREBASE_PROJECT_ID = "honeymoonproject2026";
// Domaine personnalisé du bucket R2 (production). L'ancienne adresse
// https://pub-8d59c3a05ec1482eae3fde9f258ca00a.r2.dev reste active pour les anciens fichiers.
const PUBLIC_BASE_URL = "https://media.honeymooncherry.com";

// Domaines autorisés à appeler ce Worker depuis un navigateur.
// L'ancien domaine Vercel est laissé pendant la transition ; à retirer une
// fois que tu es sûr que plus personne ne charge le site depuis vercel.app.
const ALLOWED_ORIGINS = [
  "https://honeymooncherry.com",
  "https://www.honeymooncherry.com",
  "https://honeymoonofficiel.vercel.app",
];

function corsHeaders(origin) {
  const allowed = ALLOWED_ORIGINS.includes(origin) ? origin : ALLOWED_ORIGINS[0];
  return {
    "Access-Control-Allow-Origin": allowed,
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type",
  };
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
  const bytes = base64UrlToUint8Array(base64Url);
  return JSON.parse(new TextDecoder().decode(bytes));
}

// Vérifie un jeton Firebase ID Token : signature Google authentique, pas expiré,
// émis pour ce projet précis. Retourne l'identifiant (uid) de la personne si tout
// est correct, ou null sinon (jeton absent, expiré, falsifié...).
async function verifyFirebaseToken(idToken) {
  try {
    const parts = idToken.split(".");
    if (parts.length !== 3) return null;
    const [headerB64, payloadB64, signatureB64] = parts;

    const header = base64UrlToJson(headerB64);
    const payload = base64UrlToJson(payloadB64);

    if (header.alg !== "RS256") return null;
    if (payload.aud !== FIREBASE_PROJECT_ID) return null;
    if (payload.iss !== `https://securetoken.google.com/${FIREBASE_PROJECT_ID}`) return null;
    const now = Math.floor(Date.now() / 1000);
    if (!payload.exp || payload.exp < now) return null;
    if (!payload.sub) return null;

    // Récupère la clé publique Google correspondant à ce jeton (kid) et vérifie la signature.
    const jwkRes = await fetch("https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com");
    if (!jwkRes.ok) return null;
    const jwkSet = await jwkRes.json();
    const jwk = (jwkSet.keys || []).find((k) => k.kid === header.kid);
    if (!jwk) return null;

    const publicKey = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"]
    );

    const signedData = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
    const signature = base64UrlToUint8Array(signatureB64);
    const valid = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", publicKey, signature, signedData);
    if (!valid) return null;

    return payload.sub; // uid de la personne connectée
  } catch (e) {
    return null;
  }
}

function safeFileName(name) {
  return (name || "file").replace(/[^a-zA-Z0-9._-]/g, "_").slice(-120);
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin") || "";

    if (request.method === "OPTIONS") {
      return new Response(null, { headers: corsHeaders(origin) });
    }

    if (request.method !== "POST") {
      return new Response("Method not allowed", { status: 405, headers: corsHeaders(origin) });
    }

    const authHeader = request.headers.get("Authorization") || "";
    const idToken = authHeader.replace(/^Bearer\s+/i, "");
    if (!idToken) {
      return new Response(JSON.stringify({ error: "not_authenticated" }), {
        status: 401,
        headers: { "Content-Type": "application/json", ...corsHeaders(origin) },
      });
    }

    const uid = await verifyFirebaseToken(idToken);
    if (!uid) {
      return new Response(JSON.stringify({ error: "invalid_token" }), {
        status: 401,
        headers: { "Content-Type": "application/json", ...corsHeaders(origin) },
      });
    }

    let form;
    try {
      form = await request.formData();
    } catch (e) {
      return new Response(JSON.stringify({ error: "bad_request" }), {
        status: 400,
        headers: { "Content-Type": "application/json", ...corsHeaders(origin) },
      });
    }

    const file = form.get("file");
    const folder = safeFileName(form.get("folder") || "uploads");
    if (!file || typeof file === "string") {
      return new Response(JSON.stringify({ error: "no_file" }), {
        status: 400,
        headers: { "Content-Type": "application/json", ...corsHeaders(origin) },
      });
    }

    const key = `${folder}/${uid}/${Date.now()}_${safeFileName(file.name)}`;

    await env.MEDIA_BUCKET.put(key, await file.arrayBuffer(), {
      httpMetadata: { contentType: file.type || "application/octet-stream" },
    });

    const publicUrl = `${PUBLIC_BASE_URL}/${key}`;

    return new Response(JSON.stringify({ url: publicUrl }), {
      status: 200,
      headers: { "Content-Type": "application/json", ...corsHeaders(origin) },
    });
  },
};
