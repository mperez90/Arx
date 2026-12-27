// El sorteo del jurado, igual que src/arx/jury.py (vectores compartidos: tests/vectors/jury.json). El relevo lo repite
// con sus propios datos antes de firmar un panel.

import { canonical } from "./canary.js";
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

export function poolEntry(p) {
  const out = Object.fromEntries(FIELDS.map((k) => [k, p[k] ?? null]));
  if (VERIFIED.has(p.v)) out.v = p.v;
  return out;
}

export async function poolRoot(pool) {
  return hex(await sha256(canonical(pool.map(poolEntry).sort(byNode))));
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

async function order(pool, seed) {
  const keyed = await Promise.all(pool.map(async (p) => [hex(await sha256(join(seed, unhex(p.node)))), p]));
  return keyed.sort((a, b) => (a[0] < b[0] ? -1 : 1)).map(([, p]) => p);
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
  const ordered = await order(pool, seed);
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
