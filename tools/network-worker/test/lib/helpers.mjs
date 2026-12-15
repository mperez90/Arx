// Utilidades de prueba: llaves Ed25519 de Node (o derivadas de las semillas de PRUEBA de los fixtures de Python),
// sellado como `consensus.seal`, peticiones con `cf` y entorno con D1 en memoria.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { handle } from "../../src/index.js";
import { b64encode, hex } from "../../src/envelope.js";
import { D1 } from "./d1.mjs";

export const PY = JSON.parse(readFileSync(new URL("../fixtures/py-fixtures.json", import.meta.url), "utf8"));
export const NOW = PY.at;
export const PREFIX_KEY = "test-only-prefix-key";

const b64url = (bytes) => b64encode(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

export async function keypair() {
  const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  return { pub: hex(new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey))), priv: kp.privateKey };
}

// La llave de PRUEBA que usa el generador de Python: sha256("arx-network-worker-test/<label>") como semilla
export async function pyKeypair(label, pub) {
  const seed = createHash("sha256").update(`arx-network-worker-test/${label}`).digest();
  const priv = await crypto.subtle.importKey("jwk", { kty: "OKP", crv: "Ed25519", d: b64url(seed),
    x: b64url(Uint8Array.from(Buffer.from(pub, "hex"))) }, { name: "Ed25519" }, false, ["sign"]);
  return { pub, priv };
}

function sortKeys(v) {
  if (Array.isArray(v)) return v.map(sortKeys);
  if (v && typeof v === "object") return Object.fromEntries(Object.keys(v).sort().map((k) => [k, sortKeys(v[k])]));
  return v;
}

export const canonical = (obj) => JSON.stringify(sortKeys(obj));

export async function seal(obj, kp) {
  const bytes = new TextEncoder().encode(canonical(obj));
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, kp.priv, bytes));
  return { node: kp.pub, payload: b64encode(bytes), sig: hex(sig) };
}

export function request(path, body, { method = "POST", headers = {}, cf, ip = "198.51.100.7" } = {}) {
  const init = { method, headers: { "content-type": "application/json", ...(ip ? { "CF-Connecting-IP": ip } : {}),
    ...headers } };
  if (body !== undefined) init.body = typeof body === "string" ? body : JSON.stringify(body);
  const req = new Request(`https://telemetry.adsyslabs.com${path}`, init);
  if (cf) Object.defineProperty(req, "cf", { value: cf });
  return req;
}

export function makeEnv(over = {}) {
  return { DB: new D1(), NET: "lab", NAS_PUBKEY: "", PREFIX_KEY, ...over };
}

export async function call(env, req, now = NOW) {
  const res = await handle(req, env, {}, now);
  return { status: res.status, body: await res.json(), headers: res.headers };
}

export async function post(env, path, obj, kp, opts = {}) {
  return call(env, request(path, await seal(obj, kp), opts), opts.now ?? NOW);
}

// Cuerpos válidos de cada tipo (lab, at = NOW salvo que se diga otra cosa)
export const bodies = {
  beat: (kp, at = NOW, extra = {}) => ({ ctx: "arx-beat-v1", net: "lab", at, node: kp.pub, x25519: "ab".repeat(32),
    ai: true, participate: true, version: "0.1.0rc11", ...extra }),
  report: (kp, at = NOW, extra = {}) => ({ ctx: "arx-report-v1", net: "lab", node: kp.pub, at,
    target: { type: "ip", value: "185.220.101.5" }, kind: "c2", tactics: ["TA0011"],
    timeline: [{ code: "exec", n: 1, dt: 0 }],
    samples: [{ sha256: "11".repeat(32), type: "elf", size: 100, verdict: "malicious" },
      { sha256: "22".repeat(32), type: "elf", size: 100, verdict: "malicious" },
      { sha256: "33".repeat(32), type: "elf", size: 100, verdict: "malicious" }],
    ai: { verdict: "confirm", confidence: 80 }, ...extra }),
  sample: (kp, caseId, sha, wraps, at = NOW, blob = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=") => ({ ctx: "arx-samples-v1",
    net: "lab", at, node: kp.pub, case_id: caseId, sha256: sha, blob, wraps }),
  req: (kp, path, extra = {}, at = NOW) => ({ ctx: "arx-req-v1", net: "lab", at, node: kp.pub, path, ...extra }),
  vote: (kp, caseId, at = NOW, extra = {}) => ({ ctx: "arx-vote-v1", net: "lab", case_id: caseId, round: 1,
    pool_root: "00".repeat(32), target: { type: "ip", value: "185.220.101.5" }, juror: kp.pub, verdict: "confirm",
    signals: ["auth_attempts"], sandbox: [], llm: "none", at, ...extra }),
};

export const wrapFor = (pub) => ({ [pub]: { eph: "cd".repeat(32), key: "ef".repeat(48) } });

// 0.1.2 (02-H12): lo que publicaría la autoridad (un cubo): el índice con `buckets` y la página con el panel de cada caso
export function publishPanels(env, panels, at = NOW) {
  const index = { delegation: {}, panels: { payload: b64encode(new TextEncoder().encode(JSON.stringify({ buckets: 1 }))),
    sig: "00" } };
  const page = { ctx: "arx-panels-page-v1", bucket: 0, buckets: 1,
    panels: Object.entries(panels).map(([caseId, nodes]) => ({ case_id: caseId, panel: nodes.map((n) => ({ node: n })) })) };
  const put = env.DB.db.prepare("INSERT INTO published (name, body, sha256, at, rx_at) VALUES (?, ?, 'x', ?, ?) " +
    "ON CONFLICT(name) DO UPDATE SET body = excluded.body, at = excluded.at");
  put.run("network-panels.json", JSON.stringify(index), at, at);
  put.run("network-panels-1.json", JSON.stringify(page), at, at);
}
