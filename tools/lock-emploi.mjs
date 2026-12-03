// Chiffre private/emploi.html dans emploi.html (AES-256-GCM, clé dérivée du mail + mot de passe).
// Usage, depuis la racine du projet : node tools/lock-emploi.mjs
import { readFileSync, writeFileSync } from "node:fs";
import { createInterface } from "node:readline/promises";

const root = new URL("../", import.meta.url);
let email = process.env.EMPLOI_EMAIL, password = process.env.EMPLOI_PASSWORD;
if (!email || !password) {
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  email ||= await rl.question("Mail : ");
  password ||= await rl.question("Mot de passe (12 caractères minimum) : ");
  const again = process.env.EMPLOI_PASSWORD ?? await rl.question("Retape le même mot de passe : ");
  rl.close();
  if (again.trim() !== password.trim()) {
    console.error("Les deux mots de passe sont différents. Rien n'a été changé, recommence.");
    process.exit(1);
  }
}
// Même normalisation que dans login-template.html.
password = password.trim().normalize("NFC");
if (!email.trim() || password.length < 12) {
  console.error("Mail vide ou mot de passe trop court (12 caractères minimum).");
  process.exit(1);
}

const iterations = 600000;
const salt = crypto.getRandomValues(new Uint8Array(16));
const iv = crypto.getRandomValues(new Uint8Array(12));
const secret = new TextEncoder().encode(email.trim().toLowerCase() + "\n" + password);
const base = await crypto.subtle.importKey("raw", secret, "PBKDF2", false, ["deriveKey"]);
const key = await crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, base,
  { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
const data = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, readFileSync(new URL("private/emploi.html", root)));
const b64 = (b) => Buffer.from(b).toString("base64");
const payload = JSON.stringify({ iterations, salt: b64(salt), iv: b64(iv), data: b64(data) });
const template = readFileSync(new URL("tools/login-template.html", root), "utf8");
writeFileSync(new URL("emploi.html", root), template.replace("__PAYLOAD__", () => payload));
console.log(`emploi.html généré. Mail : ${email.trim().toLowerCase()} | mot de passe : ${password.length} caractères.`);
