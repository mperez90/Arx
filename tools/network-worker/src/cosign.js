// 0.1.3 · La segunda firma y el registro público de la red.
//
// Un índice de la red (paneles, resultados, foto de la piscina) lo firma la autoridad con la llave que le delega la
// maestra. El relevo añade la suya, con otra llave que la maestra delega aparte, y solo si sus propios datos sostienen lo
// publicado: los jurados latieron aquí el tiempo que piden las reglas y desde la red que dice la foto, la foto llegó
// antes del sorteo, el sorteo se repite y da el mismo jurado, y los votos pasaron por aquí. Lo que no se sostiene va por
// su nombre en `out` (un caso no deja sin firma a los demás) y cada Arx lo descarta.
//
// Cada documento publicado añade además una entrada a un registro encadenado (netlog). La firma lleva la cabeza y el
// índice, la cola: quien lo baja comprueba que la historia que ya conocía sigue siendo la misma.
//
// Sin el secreto RELAY_SIGN_KEY, sin su delegación o sin la migración 0007, nada de esto aparece y todo sigue como antes.

import { canonical } from "./canary.js";
import { HEX64, b64decode, hex, isObj, sha256, unhex, unsealWith, utf8, b64encode } from "./envelope.js";
import { CASE_TTL_S, DRAND_CHAIN, draw, drandRound, drawTime, join, jurySize, need, poolHour, poolRoot } from "./jury.js";

const DAY = 86400;
const HOUR = 3600;
const enc = new TextEncoder();
export const RELAY_DELEGATION = "relay-delegation.json";   // guardada en `published`; se sirve dentro de cada índice
const DELEGATION_MAX_S = 30 * DAY;
const DOCS = { "network.json": "feed", "network-panels.json": "panels", "network-pool.json": "pool" };
export const isCosigned = (name) => Object.hasOwn(DOCS, name);

// Las reglas de antigüedad de jury/authority, vistas con los datos del relevo. Un día de margen en los días vistos: el
// relevo cuenta el día en que llegó el latido y la autoridad el día en que lo leyó.
const RULES = { prod: { age: 14 * DAY, days: 9 }, lab: { age: 600, days: 1 } };
const WINDOW_BITS = 0x3fff;          // 14 días
const NEW_CASES_PER_PUBLISH = 8;     // sorteos que se repiten en una petición; los demás, en la siguiente
const MAX_OUT = 200;
const ITEM_TTL_S = 7 * DAY;
const POOL_KEEP_S = 6 * DAY;         // un caso «beacon» reúne informes tres días y se vota en dos
const HELD_KEEP_S = 60 * DAY;
const LOG_KEEP_S = 400 * DAY;
const TAIL = 64;                     // entradas que viajan en cada índice (alrededor de un día)
const TAIL_REUSE = 40;               // un documento que no cambia se vuelve a apuntar antes de salirse de la cola
export const LOG_PAGE = 512;
export const LOG_FILE = /^network-log-([1-9][0-9]{0,6})\.json$/;
const DRAND_URLS = ["https://drand.cloudflare.com", "https://api.drand.sh"];

const missing = (err) => /no such (?:table|column)|has no column named/i.test(String(err && err.message));
const isoSeconds = (s) => {
  const t = typeof s === "string" ? Date.parse(s) : NaN;
  return Number.isFinite(t) ? Math.floor(t / 1000) : null;
};
// los bytes con los que la autoridad escribe cada entrada no cambian mientras no cambie la entrada
const digest = async (obj) => hex(await sha256(enc.encode(JSON.stringify(obj))));

// ── la llave del relevo ──────────────────────────────────────────────────────
const signers = new Map();

async function signer(env) {
  const secret = typeof env.RELAY_SIGN_KEY === "string" ? env.RELAY_SIGN_KEY.trim() : "";   // de un fichero: con su salto
  if (!HEX64.test(secret)) return null;
  let s = signers.get(secret);
  if (!s) {
    const key = await crypto.subtle.importKey("pkcs8",
      join(unhex("302e020100300506032b657004220420"), unhex(secret)), { name: "Ed25519" }, true, ["sign"]);
    const jwk = await crypto.subtle.exportKey("jwk", key);
    const pub = hex(b64decode(jwk.x.replace(/-/g, "+").replace(/_/g, "/") + "="));
    signers.set(secret, (s = { key, pub }));
  }
  return s;
}

async function sealWith(s, obj) {
  const bytes = canonical(obj);
  return { payload: b64encode(bytes), sig: hex(new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, s.key, bytes))) };
}

async function openDelegation(env, sealed, now) {
  const d = await unsealWith(sealed, env.MASTER_PUBKEY);
  if (!d || d.kind !== "relay-delegation" || d.net !== env.NET || !HEX64.test(d.relay_key || "") ||
      !Number.isSafeInteger(d.serial)) return null;
  const start = isoSeconds(d.not_before);
  const end = isoSeconds(d.not_after);
  if (start === null || end === null || end - start > DELEGATION_MAX_S || now > end) return null;
  return { ...d, start, end };
}

// La delegación vigente de ESTA llave ({payload, sig}), o null: sin ella el relevo no firma
async function delegationFor(env, s, now) {
  if (!HEX64.test(env.MASTER_PUBKEY || "")) return null;
  const rows = (await env.DB.prepare("SELECT name, body FROM published WHERE name IN (?1, 'network-revocations.json')")
    .bind(RELAY_DELEGATION).all()).results;
  const row = rows.find((r) => r.name === RELAY_DELEGATION);
  const sealed = row ? JSON.parse(row.body) : null;
  const d = sealed ? await openDelegation(env, sealed, now) : null;
  if (!d || d.relay_key !== s.pub || now < d.start) return null;
  const list = rows.find((r) => r.name === "network-revocations.json");
  const rev = list ? await unsealWith(JSON.parse(list.body), env.MASTER_PUBKEY) : null;
  return rev && Array.isArray(rev.relay_revoked) && rev.relay_revoked.includes(d.relay_key) ? null : sealed;
}

// POST /network/v1/relay-delegation (solo la maestra): la delegación de la llave del relevo. Un serial más viejo no pisa
// el vigente; la que no es de la llave que este Worker tiene se rechaza y se dice (una llave cambiada a medias).
export async function relayDelegation({ env, now, e, json, bad }) {
  const s = await signer(env);
  if (!s) return json(503, { error: "no relay key" });
  const d = await openDelegation(env, e.obj.delegation, now);
  if (!d) throw bad("delegation");
  if (d.relay_key !== s.pub) return json(409, { error: "other key", relay_key: s.pub });
  const body = JSON.stringify(e.obj.delegation);
  const r = await env.DB.prepare(
    "INSERT INTO published (name, body, sha256, at, rx_at) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT(name) DO UPDATE SET " +
    "body = excluded.body, sha256 = excluded.sha256, at = excluded.at, rx_at = excluded.rx_at " +
    "WHERE excluded.at > published.at",
  ).bind(RELAY_DELEGATION, body, hex(await sha256(enc.encode(body))), d.serial, now).run();
  if (!r.meta.changes) {
    const cur = await env.DB.prepare("SELECT body, at FROM published WHERE name = ?1").bind(RELAY_DELEGATION).first();
    if (!cur || cur.at !== d.serial || cur.body !== body) return json(409, { error: "stale" });
  }
  return json(200, { ok: true, serial: d.serial });
}

// ── lo que el relevo sabe de cada nodo ───────────────────────────────────────
const noDays = new WeakSet();   // bases sin la migración 0007: no se intenta en cada latido

export const today = (now) => Math.floor(now / DAY);

// La parte del UPDATE de un latido que lleva la cuenta de los días. `p`: el primer número de parámetro libre
export function beatDays(env, p) {
  if (noDays.has(env.DB)) return "";
  return `days = ((days << MIN(14, MAX(0, ?${p} - day))) | 1) & ${WINDOW_BITS}, day = ?${p}, juror = ?${p + 1}, `;
}

export function withoutDays(env, err) {
  if (!missing(err)) return false;
  noDays.add(env.DB);
  return true;
}

function bitsAt(row, day) {
  let bits = row.day > day ? row.days >> (row.day - day) : (row.days << Math.min(14, day - row.day)) & WINDOW_BITS;
  let n = 0;
  for (; bits; bits >>= 1) n += bits & 1;
  return n;
}

function eligible(row, h, rules) {
  const end = (h + 1) * HOUR;
  return row.juror === 1 && row.born_at <= end - rules.age && row.rx_at >= h * HOUR - DAY &&
    bitsAt(row, today(h * HOUR)) >= rules.days;
}

// ── la foto de la piscina ────────────────────────────────────────────────────
async function pagesOf(env, names, hashes) {
  const rows = (await env.DB.prepare(
    "SELECT name, body, sha256 FROM published WHERE name IN (SELECT value FROM json_each(?1))")
    .bind(JSON.stringify(names)).all()).results;
  const by = new Map(rows.map((r) => [r.name, r]));
  if (!names.every((n, i) => by.has(n) && by.get(n).sha256 === hashes[i])) return null;
  return names.map((n) => JSON.parse(by.get(n).body));
}

const names = (family, pages) => pages.map((_, i) => `network-${family}-${i + 1}.json`);

async function checkPool(env, index, now) {
  if (index.kind !== "network-pool" || !Array.isArray(index.pages) || index.pages.length > 256 ||
      !Number.isSafeInteger(index.h) || index.h > Math.floor(now / HOUR)) return { ok: false, why: "pool index" };
  const old = await env.DB.prepare("SELECT root FROM pools WHERE h = ?1").bind(index.h).first();
  if (old) return old.root === index.pool_root ? { ok: true } : { ok: false, why: "another pool for that hour" };
  if (index.h < Math.floor(now / HOUR) - 1) return { ok: false, why: "late pool" };
  const pages = await pagesOf(env, names("pool", index.pages), index.pages);
  if (!pages) return { ok: false, why: "pool pages" };
  const entries = pages.flatMap((p) => (Array.isArray(p.entries) ? p.entries : []));
  if (entries.length !== index.size || !entries.every((p) => isObj(p) && HEX64.test(p.node || "")) ||
      new Set(entries.map((p) => p.node)).size !== entries.length ||
      (await poolRoot(entries)) !== index.pool_root) return { ok: false, why: "pool root" };
  const rules = RULES[env.NET === "lab" ? "lab" : "prod"];
  const rows = (await env.DB.prepare(
    "SELECT node, x25519, asn, country, prefix_h, born_at, rx_at, day, days, juror, pooled FROM nodes WHERE rx_at >= ?1")
    .bind(index.h * HOUR - DAY).all()).results;
  const known = new Map(rows.map((r) => [r.node, r]));
  const inPool = new Set(entries.map((p) => p.node));
  const bad = entries.filter((p) => {
    const r = known.get(p.node);
    return !r || !eligible(r, index.h, rules) ||
      ["x25519", "asn", "country", "prefix_h"].some((k) => (r[k] ?? null) !== (p[k] ?? null));
  }).map((p) => p.node);
  // un nodo pudo cambiar de red entre la foto y su llegada; más que eso no es la piscina que el relevo ve
  const slack = Math.max(1, Math.floor(entries.length / 20));
  if (bad.length > slack) return { ok: false, why: "pool members", n: bad.length };
  // quienes ya estuvieron en una foto y siguen cumpliendo tienen que seguir en ella (salvo suspendidos, que son pocos)
  const gone = rows.filter((r) => r.pooled === 1 && !inPool.has(r.node) && eligible(r, index.h, rules)).length;
  if (gone > Math.max(2, Math.floor((entries.length + gone) / 10))) return { ok: false, why: "pool omissions", n: gone };
  const sorted = entries.sort((a, b) => (a.node < b.node ? -1 : 1));
  const fresh = entries.filter((p) => known.has(p.node) && known.get(p.node).pooled !== 1).map((p) => p.node);
  await env.DB.batch([
    env.DB.prepare("INSERT INTO pools (h, root, entries, bad, rx_at) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT(h) DO NOTHING")
      .bind(index.h, index.pool_root, JSON.stringify(sorted), JSON.stringify(bad), now),
    ...(fresh.length ? [env.DB.prepare("UPDATE nodes SET pooled = 1 WHERE pooled = 0 AND node IN " +
      "(SELECT value FROM json_each(?1))").bind(JSON.stringify(fresh))] : []),
  ]);
  return { ok: true };
}

// ── los paneles ──────────────────────────────────────────────────────────────
// La aleatoriedad de una ronda, de cualquiera de los dos operadores: null si ninguno contesta (se repite luego)
async function randomnessOf(round) {
  for (const base of DRAND_URLS) {
    try {
      const r = await fetch(`${base}/${DRAND_CHAIN}/public/${round}`, { signal: AbortSignal.timeout(4000) });
      const d = r.ok ? await r.json() : null;
      if (d && d.round === round && /^[0-9a-f]{96,192}$/.test(d.signature || "")) return hex(await sha256(unhex(d.signature)));
    } catch {
      // el otro operador
    }
  }
  return null;
}

// Repite el sorteo de un caso. `d`: {case_id, round, randomness, pool_root, pool_size, n, others, reporter}
async function sameDraw(env, d, panel, pool, votes, prior) {
  const entries = JSON.parse(pool.entries);
  const bad = new Set(JSON.parse(pool.bad));
  if (entries.length !== d.pool_size || panel.some((k) => bad.has(k))) return false;
  const on = new Set(panel);
  if (on.size !== panel.length || panel.length !== d.n) return false;
  const recused = votes.filter((v) => v.case_id === d.case_id && v.verdict === "recuse" && !on.has(v.juror))
    .map((v) => v.juror);
  const drawn = await draw({ cid: d.case_id, round: d.round, randomness: d.randomness, pool: entries, net: env.NET,
    reporter: d.reporter, others: d.others, recused, keep: recused.length ? prior : null, root: pool.root });
  return drawn !== null && drawn.length === panel.length && drawn.every((p) => on.has(p.node));
}

async function votesOf(env, ids) {
  const rows = (await env.DB.prepare("SELECT case_id, juror, sealed FROM votes WHERE case_id IN " +
    "(SELECT value FROM json_each(?1))").bind(JSON.stringify(ids)).all()).results;
  return rows.map((r) => {
    const s = JSON.parse(r.sealed);
    return { case_id: r.case_id, juror: r.juror, payload: s.payload, sig: s.sig,
      verdict: JSON.parse(utf8(b64decode(s.payload))).verdict };
  });
}

const heldOf = async (env, ids) => new Map((await env.DB.prepare(
  "SELECT case_id, digest, draw, panel, item, expires FROM held WHERE case_id IN (SELECT value FROM json_each(?1))")
  .bind(JSON.stringify(ids)).all()).results.map((r) => [r.case_id, r]));

const poolsOf = async (env, roots) => new Map((await env.DB.prepare(
  "SELECT h, root, entries, bad, rx_at FROM pools WHERE root IN (SELECT value FROM json_each(?1))")
  .bind(JSON.stringify(roots)).all()).results.map((r) => [`${r.h}:${r.root}`, r]));

async function checkPanels(env, index, now) {
  if (index.kind !== "network-panels" || !Array.isArray(index.pages) || index.pages.length !== index.buckets ||
      index.buckets > 256) return { ok: false, why: "panels index" };
  const pages = await pagesOf(env, names("panels", index.pages), index.pages);
  if (!pages) return { ok: false, why: "panels pages" };
  const entries = pages.flatMap((p) => (Array.isArray(p.panels) ? p.panels : [])).filter((p) => isObj(p) &&
    HEX64.test(p.case_id || ""));
  const held = await heldOf(env, entries.map((p) => p.case_id));
  const out = [];
  const fresh = [];
  let pending = 0;
  for (const p of entries) {
    const dg = await digest(p);
    if (held.get(p.case_id)?.digest === dg) continue;
    if (fresh.length < NEW_CASES_PER_PUBLISH) fresh.push([p, dg]);
    else {
      out.push(p.case_id);
      pending += 1;
    }
  }
  if (fresh.length) {
    const ids = fresh.map(([p]) => p.case_id);
    const linked = fresh.flatMap(([p]) => (Array.isArray(p.corroboration) ? p.corroboration : [])
      .map((c) => c && c.case_id));
    const reports = new Map((await env.DB.prepare("SELECT case_id, node, payload, rx_at, asn, country, prefix_h FROM " +
      "reports WHERE case_id IN (SELECT value FROM json_each(?1))").bind(JSON.stringify([...ids, ...linked])).all())
      .results.map((r) => [r.case_id, r]));
    const pools = await poolsOf(env, fresh.map(([p]) => p.pool_root));
    const votes = await votesOf(env, ids);
    const rounds = new Map();
    const writes = [];
    for (const [p, dg] of fresh) {
      const d = drawOf(env, p, reports);
      const pool = d && pools.get(`${poolHour(d.at)}:${p.pool_root}`);
      // la foto tuvo que llegar antes de que existiera la aleatoriedad del sorteo
      if (!pool || pool.rx_at >= drawTime(d.at)) {
        out.push(p.case_id);
        continue;
      }
      if (!rounds.has(p.round)) rounds.set(p.round, await randomnessOf(p.round));
      const randomness = rounds.get(p.round);
      if (randomness === null) {
        out.push(p.case_id);
        pending += 1;
        continue;
      }
      const prior = held.get(p.case_id);
      const panel = Array.isArray(p.panel) ? p.panel.map((m) => m && m.node) : [];
      if (randomness !== p.randomness ||
          !(await sameDraw(env, d, panel, pool, votes, prior ? JSON.parse(prior.panel) : null))) {
        out.push(p.case_id);
        continue;
      }
      writes.push(env.DB.prepare("INSERT INTO held (case_id, digest, draw, panel, at) VALUES (?1, ?2, ?3, ?4, ?5) " +
        "ON CONFLICT(case_id) DO UPDATE SET digest = excluded.digest, draw = excluded.draw, panel = excluded.panel")
        .bind(p.case_id, dg, JSON.stringify(d), JSON.stringify(panel), now));
    }
    if (writes.length) await env.DB.batch(writes);
  }
  return { ok: true, out, pending };
}

// El caso según los informes que guarda el relevo, o null si la entrada publicada no sale de ellos
function drawOf(env, p, reports) {
  const mine = reports.get(p.case_id);
  const members = [mine, ...(Array.isArray(p.corroboration) ? p.corroboration.map((c) => reports.get(c && c.case_id))
    : [])];
  if (members.some((r) => !r)) return null;
  const bodies = members.map((r) => JSON.parse(utf8(b64decode(r.payload))));
  const [lead] = bodies;
  if (bodies.some((b) => b.target?.value !== p.target?.value || b.kind !== p.kind)) return null;
  const at = p.kind === "beacon" ? Math.max(...bodies.map((b) => b.at)) : lead.at;
  const n = jurySize(p.pool_size, env.NET);
  if (!Number.isSafeInteger(at) || p.target?.type !== "ip" || p.n !== n || p.need !== need(n, env.NET) ||
      p.round !== drandRound(at) || p.deadline !== drawTime(at) + CASE_TTL_S || !HEX64.test(p.randomness || "")) return null;
  const who = (r) => ({ node: r.node, asn: r.asn, country: r.country, prefix_h: r.prefix_h });
  return { case_id: p.case_id, at, report_hash: p.report_hash, target: p.target.value, kind: p.kind, round: p.round,
    randomness: p.randomness, pool_root: p.pool_root, pool_size: p.pool_size, n, need: p.need, reporter: who(mine),
    others: members.slice(1).map(who) };
}

// ── los resultados ───────────────────────────────────────────────────────────
async function checkFeed(env, feed, now) {
  if (feed.kind !== "network-feed" || !Array.isArray(feed.items)) return { ok: false, why: "feed" };
  const items = feed.items.filter((i) => isObj(i) && HEX64.test(i.case_id || ""));
  if (items.length !== feed.items.length) return { ok: false, why: "feed items" };
  const held = await heldOf(env, items.map((i) => i.case_id));
  const out = [];
  const fresh = [];
  for (const i of items) {
    const h = held.get(i.case_id);
    const dg = h ? await digest(i) : null;
    if (!h) out.push(i.case_id);
    else if (h.item !== dg) fresh.push([i, h, dg]);
  }
  if (fresh.length) {
    const votes = await votesOf(env, fresh.map(([i]) => i.case_id));
    const redrawn = fresh.filter(([i, h]) => String(i.panel) !== String(JSON.parse(h.panel)));
    const pools = redrawn.length ? await poolsOf(env, redrawn.map(([i]) => i.draw?.pool_root)) : new Map();
    const writes = [];
    for (const [i, h, dg] of fresh) {
      if (!(await itemHolds(env, i, h, votes, pools, now))) {
        out.push(i.case_id);
        continue;
      }
      writes.push(env.DB.prepare("UPDATE held SET item = ?2, expires = COALESCE(expires, ?3), panel = ?4 WHERE case_id = ?1")
        .bind(i.case_id, dg, i.expires, JSON.stringify(i.panel)));
    }
    for (let k = 0; k < writes.length; k += 40) await env.DB.batch(writes.slice(k, k + 40));
  }
  return { ok: true, out };
}

async function itemHolds(env, i, h, votes, pools, now) {
  const d = JSON.parse(h.draw);
  const w = i.draw;
  if (!isObj(w) || w.chain !== DRAND_CHAIN || ["round", "randomness", "pool_root", "pool_size", "n", "need"]
    .some((k) => w[k] !== d[k])) return false;
  if (i.kind !== d.kind || i.target?.value !== d.target || i.reporter?.node !== d.reporter.node ||
      i.reporter?.report_hash !== d.report_hash || !Array.isArray(i.panel) || !Array.isArray(i.votes)) return false;
  if (!Number.isSafeInteger(i.expires) || i.expires > (h.expires ?? now + ITEM_TTL_S)) return false;
  const prior = JSON.parse(h.panel);
  if (String(i.panel) !== String(prior)) {   // una recusación rellenó una plaza después del último índice de paneles
    const pool = pools.get(`${poolHour(d.at)}:${d.pool_root}`);
    if (!pool || !(await sameDraw(env, d, i.panel, pool, votes, prior))) return false;
  }
  const mine = new Map(votes.filter((v) => v.case_id === i.case_id).map((v) => [v.juror, v]));
  const seen = new Set();
  let confirms = 0;
  for (const v of i.votes) {
    const got = isObj(v) ? mine.get(v.node) : null;
    if (!got || seen.has(v.node) || !i.panel.includes(v.node) || got.payload !== v.payload || got.sig !== v.sig) return false;
    seen.add(v.node);
    if (got.verdict === "confirm") confirms += 1;
  }
  // un veto solo lo aparta la revisión de una persona; dos o más cierran el caso
  if (i.panel.filter((k) => mine.get(k)?.verdict === "veto").length > 1) return false;
  return confirms >= d.need;
}

const CHECKS = { feed: checkFeed, panels: checkPanels, pool: checkPool };

// ── el registro ──────────────────────────────────────────────────────────────
export const genesis = (net) => sha256(enc.encode(`arx-netlog-v1:${net}`)).then(hex);
export async function link(prev, { n, name, doc, at }) {
  return hex(await sha256(join(enc.encode("arx-netlog-v1"), unhex(prev), canonical({ n, name, doc, at }))));
}

async function tail(env) {
  const rows = (await env.DB.prepare(`SELECT n, name, doc, at, h FROM netlog ORDER BY n DESC LIMIT ${TAIL}`).all())
    .results.reverse();
  return rows;
}

// Lo que acompaña al documento `name` de `body` (ya comprobado que es un JSON), o null si este relevo no firma. Además,
// la sentencia que apunta la entrada: va en el mismo lote que guarda el índice, y solo si el índice entró.
export async function cosign(env, name, body, authority, now) {
  try {
    const s = await signer(env);
    const delegation = s ? await delegationFor(env, s, now) : null;
    if (!delegation || !authority) return null;
    const sealed = body[DOCS[name]];
    const inner = await unsealWith(sealed, authority);
    if (!inner || inner.net !== env.NET) return null;
    const doc = hex(await sha256(b64decode(sealed.payload)));
    let rows = await tail(env);
    const res = await CHECKS[DOCS[name]](env, inner, now);
    const last = rows[rows.length - 1] || { n: 0, h: await genesis(env.NET) };
    let entry = [...rows].reverse().find((r) => r.name === name && r.doc === doc);
    let add = null;
    if (!entry || last.n - entry.n >= TAIL_REUSE) {
      entry = { n: last.n + 1, name, doc, at: now };
      entry.h = await link(last.h, entry);
      add = (at, sha) => env.DB.prepare("INSERT INTO netlog (n, name, doc, at, h) SELECT ?1, ?2, ?3, ?4, ?5 WHERE EXISTS " +
        "(SELECT 1 FROM published WHERE name = ?2 AND at = ?6 AND sha256 = ?7)")
        .bind(entry.n, name, doc, now, entry.h, at, sha);
      rows = [...rows, entry].slice(-TAIL);
    }
    const out = [...new Set(res.out || [])].sort();
    const ok = res.ok && out.length <= MAX_OUT;
    const first = rows[0];
    const base = first.n === 1 ? await genesis(env.NET)
      : (await env.DB.prepare("SELECT h FROM netlog WHERE n = ?1").bind(first.n - 1).first())?.h;
    const head = rows[rows.length - 1];
    // sin la entrada anterior (purgada) la cola empieza después de la primera, que hace de base
    const from = base ? { n: first.n - 1, h: base } : { n: first.n, h: first.h };
    const sign = await sealWith(s, { ctx: "arx-relay-sign-v1", net: env.NET, name, doc, at: now, ok,
      ...(ok ? {} : { why: res.why || "too many cases" }), out: ok ? out : [], entry: entry.n,
      log: { n: head.n, head: head.h } });
    return { relay: { delegation, sign, log: { from, entries: rows.filter((r) => r.n > from.n)
      .map((r) => [r.n, r.name, r.doc, r.at]) } }, add,
      said: { ok, out: out.length, pending: res.pending || 0, n: head.n, head: head.h,
        ...(ok ? {} : { why: res.why || "too many cases" }) } };
  } catch (err) {
    if (missing(err)) return null;   // sin la migración 0007 todavía
    throw err;
  }
}

// La cabeza firmada, para la respuesta de cada latido: quien late la compara con la historia que conoce
const heads = new WeakMap();

export async function signedHead(env, now) {
  const hit = heads.get(env.DB);
  if (hit && now - hit.at < 60) return hit.value;
  let value = null;
  try {
    const s = await signer(env);
    const row = s ? await env.DB.prepare("SELECT n, h FROM netlog ORDER BY n DESC LIMIT 1").first() : null;
    if (row) value = await sealWith(s, { ctx: "arx-relay-head-v1", net: env.NET, n: row.n, head: row.h, at: now });
  } catch {
    // sin la migración 0007: el latido vale igual
  }
  heads.set(env.DB, { at: now, value });
  return value;
}

// GET /vaccines/network-log-<k>.json: las entradas de 512 en 512, para quien estuvo apagado más de lo que cubre la cola
export async function logPage(env, k) {
  try {
    const rows = (await env.DB.prepare("SELECT n, name, doc, at FROM netlog WHERE n > ?1 AND n <= ?2 ORDER BY n")
      .bind((k - 1) * LOG_PAGE, k * LOG_PAGE).all()).results;
    return rows.length ? JSON.stringify({ ctx: "arx-netlog-page-v1", net: env.NET, page: k,
      entries: rows.map((r) => [r.n, r.name, r.doc, r.at]) }) : null;
  } catch (err) {
    if (missing(err)) return null;
    throw err;
  }
}

export async function purgeCosign(env, now) {
  try {
    await env.DB.batch([
      env.DB.prepare("DELETE FROM pools WHERE h < ?1").bind(Math.floor((now - POOL_KEEP_S) / HOUR)),
      env.DB.prepare("DELETE FROM held WHERE at < ?1").bind(now - HELD_KEEP_S),
      env.DB.prepare("DELETE FROM netlog WHERE at < ?1 AND n < (SELECT MAX(n) FROM netlog) - 1000").bind(now - LOG_KEEP_S),
    ]);
  } catch (err) {
    if (!missing(err)) throw err;
  }
}
