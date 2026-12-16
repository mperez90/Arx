// Ayudas de las pruebas de los canarios del Worker (las comparten varios ficheros de pruebas).

import { readFileSync } from "node:fs";
import { aeadEncrypt, chacha20, hkdf, poly1305, sealTo, x25519, BASE } from "../../src/sealbox.js";
import { canaryLabel, clientOf, derive, powOk, tidOf, validZone, zonesOf, LIMITS } from "../../src/canary.js";
import { b64decode, hex, unhex } from "../../src/envelope.js";
import { handle, purge } from "../../src/index.js";
import { NOW, bodies, keypair, makeEnv, post, seal } from "./helpers.mjs";

const V = JSON.parse(readFileSync(new URL("../../../../tests/vectors/canary.json", import.meta.url), "utf8"));
const ZONE = "example-echo.net";
const h = (s) => unhex(s);
const LADIES = new TextEncoder().encode("Ladies and Gentlemen of the class of '99: If I could offer you only one tip " +
  "for the future, sunscreen would be it.");

// ── el Worker de punta a punta ───────────────────────────────────────────────
const T0 = V.tokens[0];
const T1 = V.tokens[1];
const BITS = "4";   // la dificultad de las altas en las pruebas (en producción, 20)

function env(over = {}) {
  return makeEnv({ CANARY_ZONES: ZONE, CANARY_POW_BITS: BITS, CANARY_ISOLATION: "paid", ...over });
}

function hitReq(host, { path = "/", method = "GET", ua = "aws-cli/2.15.0", ip = "203.0.113.9", cf } = {}) {
  const req = new Request(`https://${host}${path}`, { method, headers: { "user-agent": ua, "CF-Connecting-IP": ip } });
  if (cf) Object.defineProperty(req, "cf", { value: cf });
  return req;
}

async function hit(e, host, opts = {}, now = NOW) {
  const pending = [];
  const res = await handle(hitReq(host, opts), e, { waitUntil: (p) => pending.push(p) }, now);
  const body = await res.text();
  await Promise.all(pending);
  return { status: res.status, body, headers: res.headers };
}

const rnd = (n = 16) => hex(crypto.getRandomValues(new Uint8Array(n)));

// La prueba de trabajo de un r (lo que hace el host): un nonce con BITS ceros delante
async function powFor(r, bits = Number(BITS)) {
  for (let n = 0; ; n++) {
    const nonce = n.toString(16).padStart(16, "0");
    if (await powOk(h(r), nonce, bits)) return nonce;
  }
}

async function item(r, box, { pow = true } = {}) {
  return { r, box, ...(pow ? { pow: await powFor(r) } : {}) };
}

async function registerItems(e, items, { ip = "198.51.100.7", now = NOW, net = "lab" } = {}) {
  const req = new Request("https://telemetry.adsyslabs.com/canary/v1/register", { method: "POST",
    headers: { "content-type": "application/json", "CF-Connecting-IP": ip },
    body: JSON.stringify({ ctx: "arx-canary-reg-v2", net, items }) });
  const res = await handle(req, e, {}, now);
  return { status: res.status, body: await res.json() };
}

async function registerT(e, t = T0, opts = {}) {
  return registerItems(e, [await item(t.r, t.box)], opts);
}

// Un canario cualquiera (con su r y su caja cualesquiera)
async function ownCanary(e, ip, now = NOW) {
  const r = rnd(32);
  const d = await derive(h(r));
  await registerItems(e, [await item(r, rnd(32))], { ip, now });
  return d;
}

const rows = (e, sql) => e.DB.db.prepare(sql).all();
const echoesOf = (e, t) => rows(e, `SELECT * FROM canary_hits WHERE pubid = '${t.pubid}'`).length;

function fakeRL(limit = 60) {
  const m = new Map();
  return { limit: async ({ key }) => {
    m.set(key, (m.get(key) || 0) + 1);
    return { success: m.get(key) <= limit };
  } };
}

async function nasEnv() {
  const nas = await keypair();
  return { nas, e: env({ NAS_PUBKEY: nas.pub }) };
}

async function nasPost(e, path, obj, kp, now = NOW) {
  const req = new Request(`https://telemetry.adsyslabs.com${path}`, { method: "POST",
    headers: { "content-type": "application/json" }, body: JSON.stringify(await seal(obj, kp)) });
  const res = await handle(req, e, {}, now);
  return { status: res.status, body: await res.json() };
}

// ── R1: tickets ciegos (RFC 9474) ────────────────────────────────────────────
const BS = JSON.parse(readFileSync(new URL("../../../../tests/vectors/blindsig.json", import.meta.url), "utf8"));

export { V, ZONE, h, LADIES, T0, T1, BITS, env, hitReq, hit, rnd, powFor, item, registerItems, registerT, ownCanary, rows, echoesOf, fakeRL, nasEnv, nasPost, BS };
