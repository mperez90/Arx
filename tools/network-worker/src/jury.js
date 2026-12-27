// El sorteo del jurado, igual que src/arx/jury.py (vectores compartidos: tests/vectors/jury.json). El relevo lo repite
// con sus propios datos antes de firmar un panel.

import { hex, sha256, unhex } from "./envelope.js";

export const DRAND_CHAIN = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971";
const GENESIS = 1692803367;
const PERIOD = 3;
export const CASE_TTL_S = 48 * 3600;
const enc = new TextEncoder();

export const jurySize = (size, net) => (net === "lab" ? 1 : size >= 10000 ? 25 : size >= 1000 ? 15 : 7);
export const need = (n, net) => (net === "lab" ? 1 : Math.max(5, Math.ceil((6 * n) / 10)));
export const drawTime = (at) => (Math.floor(at / 600) + 3) * 600;
export const drandRound = (at) => 1 + Math.max(0, Math.ceil((drawTime(at) - GENESIS) / PERIOD));
export const poolHour = (at) => Math.floor(at / 3600) - 1;

const FIELDS = ["node", "x25519", "asn", "country", "prefix_h"];
const VERIFIED = new Set(["aws", "gcp", "azure", "oracle", "alibaba", "tpm"]);
const byNode = (a, b) => (a.node < b.node ? -1 : a.node > b.node ? 1 : 0);

// Una plaza de la foto en JSON canónico (claves en orden: asn, country, node, prefix_h, v, x25519)
export const poolEntry = (p) => `{"asn":${JSON.stringify(p.asn ?? null)},"country":${JSON.stringify(p.country ?? null)}` +
  `,"node":${JSON.stringify(p.node ?? null)},"prefix_h":${JSON.stringify(p.prefix_h ?? null)}` +
  `${VERIFIED.has(p.v) ? `,"v":"${p.v}"` : ""},"x25519":${JSON.stringify(p.x25519 ?? null)}}`;

export async function poolRoot(pool) {
  return hex(await sha256(enc.encode(`[${[...pool].sort(byNode).map(poolEntry).join(",")}]`)));
}

function join(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}
export { join };

// SHA-256 de 64 bytes exactos (la semilla y una llave), sin salir de aquí: el sorteo resume cada plaza de la foto, y una
// llamada por plaza al WebCrypto costaría más que el propio resumen. El segundo bloque, el relleno, es siempre el mismo.
const primes = [];
for (let c = 2; primes.length < 64; c += 1) if (primes.every((p) => c % p)) primes.push(c);
const frac = (x) => ((x - Math.floor(x)) * 2 ** 32) | 0;
const K = Int32Array.from(primes, (p) => frac(Math.cbrt(p)));
const IV = Int32Array.from(primes.slice(0, 8), (p) => frac(Math.sqrt(p)));
const W = new Int32Array(64);

function expand(w) {
  for (let i = 16; i < 64; i += 1) {
    const a = w[i - 15];
    const b = w[i - 2];
    w[i] = (w[i - 16] + w[i - 7] + (((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3)) +
      (((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10))) | 0;
  }
  return w;
}

const PAD = new Int32Array(64);
PAD[0] = 0x80000000 | 0;
PAD[15] = 512;
expand(PAD);

function rounds(s, w) {
  let [a, b, c, d, e, f, g, h] = s;
  for (let i = 0; i < 64; i += 1) {
    const t = (h + (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) + ((e & f) ^ (~e & g)) +
      K[i] + w[i]) | 0;
    const u = ((((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
    h = g;
    g = f;
    f = e;
    e = (d + t) | 0;
    d = c;
    c = b;
    b = a;
    a = (t + u) | 0;
  }
  s[0] += a;
  s[1] += b;
  s[2] += c;
  s[3] += d;
  s[4] += e;
  s[5] += f;
  s[6] += g;
  s[7] += h;
}

// Los ocho números del resumen de `seed` (ocho enteros) y `node` (64 cifras en hexadecimal)
export function digest64(seed, node) {
  W.set(seed);
  for (let i = 0; i < 8; i += 1) W[8 + i] = parseInt(node.slice(i * 8, i * 8 + 8), 16);
  const s = Int32Array.from(IV);
  rounds(s, expand(W));
  rounds(s, PAD);
  return new Uint32Array(s.buffer);
}

function order(pool, seed) {
  const view = new DataView(seed.buffer, seed.byteOffset, 32);
  const words = Int32Array.from({ length: 8 }, (_, i) => view.getInt32(i * 4));
  const keyed = pool.map((p) => ({ p, h: digest64(words, p.node) }));
  keyed.sort((a, b) => {
    for (let i = 0; i < 8; i += 1) if (a.h[i] !== b.h[i]) return a.h[i] - b.h[i];
    return 0;
  });
  return keyed.map((k) => k.p);
}

const NETWORK = ["asn", "country", "prefix_h"];

// `root`: la raíz de la foto si ya se conoce. Lo demás, como jury.draw (keep: las llaves del jurado anterior).
export async function draw({ cid, round, randomness, pool, reporter, net, recused = [], keep = null, others = [],
  n = null, root = null }) {
  const size = n || jurySize(pool.length, net);
  const lab = net === "lab";
  if (!lab && NETWORK.some((k) => (reporter[k] ?? "") === "")) return null;
  const seed = await sha256(join(enc.encode("arx-jury-v1" + DRAND_CHAIN + String(round)), unhex(randomness), unhex(cid),
    unhex(root || (await poolRoot(pool)))));
  const ordered = order(pool, seed);
  const lim = lab ? { asn: size, prefix_h: size, country: size }
    : { asn: Math.ceil(size / 4), prefix_h: 1, country: Math.ceil(size / 3) };
  const pick = (gone, kept) => {
    const first = new Set(kept.filter((k) => !gone.has(k)));
    const used = { asn: new Map(), prefix_h: new Map(), country: new Map() };
    const panel = [];
    for (const p of [...ordered.filter((x) => first.has(x.node)), ...ordered.filter((x) => !first.has(x.node))]) {
      if (p.node === reporter.node || gone.has(p.node)) continue;
      if (!lab && NETWORK.some((k) => (p[k] ?? null) === null || p[k] === reporter[k])) continue;
      if (others.some((o) => p.node === o.node || (!lab && NETWORK.some((k) => p[k] === o[k])))) continue;
      if (NETWORK.some((k) => (used[k].get(p[k]) || 0) >= lim[k])) continue;
      for (const k of NETWORK) used[k].set(p[k], (used[k].get(p[k]) || 0) + 1);
      panel.push(p);
      if (panel.length === size) return panel;
    }
    return null;
  };
  const out = new Set(recused);
  let before = keep;
  if (before === null) before = out.size ? (pick(new Set(), []) || []).map((p) => p.node) : [];
  return pick(out, before);
}
