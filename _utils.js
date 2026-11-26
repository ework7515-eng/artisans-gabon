// Outils communs aux fonctions serveur (ce fichier n'est pas une route).

export const SPECIALITES = ["Mécanique", "Plomberie", "Électricité", "Frigoriste"];

export function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...headers,
    },
  });
}

// Nettoie un texte : retire les caractères de contrôle, coupe les espaces, limite la longueur.
// (Pas d'échappement HTML ici : le site affiche tout avec textContent, ce qui est déjà sûr.)
export function clean(valeur, max = 300) {
  return String(valeur ?? "")
    .replace(/[\u0000-\u001F\u007F]/g, " ")
    .trim()
    .slice(0, max);
}

// Numéro gabonais -> "+241XXXXXXXX". Renvoie null si invalide.
export function normaliserTel(valeur) {
  let chiffres = String(valeur ?? "").replace(/\D/g, "");
  if (chiffres.startsWith("241")) chiffres = chiffres.slice(3);
  if (chiffres.length < 7 || chiffres.length > 10) return null;
  return "+241" + chiffres;
}

const enc = new TextEncoder();

function hex(buffer) {
  return [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function hmac(secret, message) {
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  return hex(await crypto.subtle.sign("HMAC", key, enc.encode(message)));
}

export function egalSecurise(a, b) {
  a = String(a);
  b = String(b);
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

// Jeton de session administrateur : "expiration.signature" (valable 2 heures).
export async function creerJetonAdmin(env) {
  const exp = Date.now() + 2 * 60 * 60 * 1000;
  return exp + "." + (await hmac(env.ADMIN_PASSWORD, "admin." + exp));
}

export async function estAdmin(request, env) {
  if (!env.ADMIN_PASSWORD) return false;
  const cookies = request.headers.get("Cookie") || "";
  const m = cookies.match(/(?:^|;\s*)admin_session=([^;]+)/);
  if (!m) return false;
  const [exp, sig] = m[1].split(".");
  if (!exp || !sig || Number(exp) < Date.now()) return false;
  const attendu = await hmac(env.ADMIN_PASSWORD, "admin." + exp);
  return egalSecurise(sig, attendu);
}

export async function lireJSON(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}
