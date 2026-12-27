// 0.1.3 · La segunda firma y el registro público de la red.
//
// Un índice de la red (paneles, resultados, foto de la piscina) lo firma la autoridad con la llave que le delega la
// maestra. El relevo añade la suya, con otra llave que la maestra delega aparte, y solo si sus propios datos sostienen lo
// publicado: los jurados latieron aquí el tiempo que piden las reglas y desde la red que dice la foto, la foto llegó
// antes del sorteo, el sorteo se repite y da el mismo jurado, y los votos pasaron por aquí. Cada caso se comprueba por
// separado: `out` nombra los que cada Arx tiene que descartar, y la firma cubre también esa lista.
//
// El trabajo se reparte: la autoridad manda antes cada índice a /network/v1/prepare, que comprueba una parte en cada
// petición y la recuerda (`pools`, `held`); al publicar, lo comprobado solo se coteja por su resumen.
//
// Cada documento publicado añade además una entrada a un registro encadenado (netlog). La firma lleva la cabeza y el
// índice, la cola: quien lo baja comprueba que la historia que ya conocía sigue siendo la misma.
//
// Se activa con el secreto RELAY_SIGN_KEY, su delegación y la migración 0007.

import { canonical } from "./canary.js";
import { HEX64, b64decode, hex, isObj, sha256, unhex, unsealWith, utf8, b64encode } from "./envelope.js";
import { CASE_TTL_S, DRAND_CHAIN, draw, drandRound, drawTime, join, jurySize, need, poolHour } from "./jury.js";

const DAY = 86400;
const HOUR = 3600;
const enc = new TextEncoder();
export const RELAY_DELEGATION = "relay-delegation.json";   // guardada en `published`; se sirve dentro de cada índice
const DELEGATION_MAX_S = 30 * DAY;
const DOCS = { "network.json": "feed", "network-panels.json": "panels", "network-pool.json": "pool" };
// el feed sigue en network-2.json…, cada página con sus dos firmas
export const FEED_PAGE = /^network-([2-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-6])\.json$/;
const partOf = (name) => (typeof name !== "string" ? null
  : Object.hasOwn(DOCS, name) ? DOCS[name] : FEED_PAGE.test(name) ? "feed" : null);
export const isCosigned = (name) => partOf(name) !== null;

// Las reglas de antigüedad de jury/authority, con los datos del relevo: cuenta los días por la llegada de cada latido.
const RULES = { prod: { age: 14 * DAY, days: 9 }, lab: { age: 600, days: 1 } };
const WINDOW_BITS = 0x3fff;          // 14 días
// Lo que se comprueba en una petición: sorteos (uno con 1000 nodos, ocho con 125 o menos) y resultados; lo demás, en la
// siguiente. Lo que los datos de aquí aún no sostienen se vuelve a mirar pasado RETRY_S.
const draws = (size) => Math.max(1, Math.min(8, Math.floor(1000 / Math.max(1, size))));
const ITEMS_PER_CALL = 8;
const ENTRIES_PER_CALL = 64;
const RETRY_S = 240;
const MAX_OUT = 200;
const ITEM_TTL_S = 7 * DAY;
const POOL_KEEP_S = 6 * DAY;         // un caso «beacon» reúne informes tres días y se vota en dos
const HELD_KEEP_S = 60 * DAY;
const DOUBT_KEEP_S = 7 * DAY;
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

export async function signer(env) {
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

export async function sealWith(s, obj) {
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
async function textsOf(env, names, hashes) {
  const rows = (await env.DB.prepare(
    "SELECT name, body, sha256 FROM published WHERE name IN (SELECT value FROM json_each(?1))")
    .bind(JSON.stringify(names)).all()).results;
  const by = new Map(rows.map((r) => [r.name, r]));
  return names.every((n, i) => by.has(n) && by.get(n).sha256 === hashes[i]) ? names.map((n) => by.get(n).body) : null;
}

const names = (family, pages) => pages.map((_, i) => `network-${family}-${i + 1}.json`);

// Las entradas de la foto, tal como vienen escritas en las páginas: el texto que resume la raíz
function entriesText(bodies) {
  const parts = [];
  for (const b of bodies) {
    const i = b.indexOf('"entries":[');
    const j = i < 0 ? -1 : b.indexOf("]", i);
    if (j < 0) return null;
    if (j > i + 11) parts.push(b.slice(i + 11, j));
  }
  return `[${parts.join(",")}]`;
}

// Dos pasos, uno por petición al preparar: la foto se guarda con su hora de llegada y después se coteja con los nodos.
// Una foto que los datos de aquí sostienen es la de esa hora para siempre; si aún no, se vuelve a cotejar, y otra puede
// ocupar su sitio con su propia hora de llegada.
async function checkPool(env, index, now, step) {
  const hour = Math.floor(now / HOUR);
  if (index.kind !== "network-pool" || !Array.isArray(index.pages) || index.pages.length > 256 ||
      !Number.isSafeInteger(index.h) || index.h > hour || !HEX64.test(index.pool_root || "")) {
    return { ok: false, why: "pool index" };
  }
  let row = await env.DB.prepare("SELECT h, root, entries, bad, why, rx_at FROM pools WHERE h = ?1").bind(index.h).first();
  if (row && row.root !== index.pool_root) {
    if (row.why === "") return { ok: false, why: "another pool for that hour" };
    row = null;
  }
  if (!row) {
    if (index.h < hour - 1) return { ok: false, why: "late pool" };
    const bodies = await textsOf(env, names("pool", index.pages), index.pages);
    if (!bodies) return { ok: false, why: "pool pages" };
    const text = entriesText(bodies);
    if (text === null || hex(await sha256(enc.encode(text))) !== index.pool_root) return { ok: false, why: "pool root" };
    row = { h: index.h, root: index.pool_root, entries: text, bad: "[]", why: null, rx_at: now };
    await env.DB.prepare("INSERT INTO pools (h, root, entries, bad, why, tried, rx_at) VALUES (?1, ?2, ?3, '[]', NULL, 0, ?4) " +
      "ON CONFLICT(h) DO UPDATE SET root = excluded.root, entries = excluded.entries, bad = '[]', why = NULL, tried = 0, " +
      "rx_at = excluded.rx_at WHERE pools.why IS NOT '' AND pools.root <> excluded.root")
      .bind(row.h, row.root, text, now).run();
    if (step) return { ok: true, pending: 1 };
  }
  const { why, n } = row.why === "" ? row : await judgePool(env, row, index.size, now);
  return why === "" ? { ok: true } : { ok: false, why, ...(n ? { n } : {}) };
}

const HASHED = (p) => isObj(p) && HEX64.test(p.node || "");

// La foto frente a lo que el relevo sabe de cada nodo. Devuelve {why, n?, bad, entries}; why "" si la sostiene
async function judgePool(env, row, size, now) {
  const entries = JSON.parse(row.entries);
  const res = { entries, bad: [], why: "" };
  if ((size !== null && entries.length !== size) || !entries.every((p, i) => HASHED(p) && (!i || entries[i - 1].node < p.node))) {
    res.why = "pool root";
  }
  let fresh = [];
  if (!res.why) {
    const rules = RULES[env.NET === "lab" ? "lab" : "prod"];
    const rows = (await env.DB.prepare(
      "SELECT node, x25519, asn, country, prefix_h, born_at, rx_at, day, days, juror, pooled FROM nodes WHERE rx_at >= ?1")
      .bind(row.h * HOUR - DAY).all()).results;
    const known = new Map(rows.map((r) => [r.node, r]));
    const inPool = new Set();
    for (const p of entries) {
      inPool.add(p.node);
      const r = known.get(p.node);
      if (!r || !eligible(r, row.h, rules) || (r.x25519 ?? null) !== (p.x25519 ?? null) || (r.asn ?? null) !== (p.asn ?? null) ||
          (r.country ?? null) !== (p.country ?? null) || (r.prefix_h ?? null) !== (p.prefix_h ?? null)) res.bad.push(p.node);
      else if (r.pooled !== 1) fresh.push(p.node);
    }
    // las entradas que no coinciden con lo que el relevo sabe quedan fuera de los sorteos
    if (res.bad.length > Math.max(1, Math.floor(entries.length / 20))) Object.assign(res, { why: "pool members", n: res.bad.length });
    // quienes ya estuvieron en una foto y siguen cumpliendo siguen en ella
    const gone = rows.filter((r) => r.pooled === 1 && !inPool.has(r.node) && eligible(r, row.h, rules)).length;
    if (!res.why && gone > Math.max(2, Math.floor((entries.length + gone) / 10))) Object.assign(res, { why: "pool omissions", n: gone });
  }
  if (res.why) fresh = [];
  await env.DB.batch([
    env.DB.prepare("UPDATE pools SET why = ?3, bad = ?4, tried = ?5 WHERE h = ?1 AND root = ?2 AND why IS NOT ''")
      .bind(row.h, row.root, res.why, JSON.stringify(res.bad), now),
    ...(fresh.length ? [env.DB.prepare("UPDATE nodes SET pooled = 1 WHERE pooled = 0 AND node IN " +
      "(SELECT value FROM json_each(?1))").bind(JSON.stringify(fresh))] : []),
  ]);
  return res;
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

// Repite el sorteo de un caso. `d`: {case_id, round, randomness, pool_root, pool_size, n, others, reporter}; `pool`:
// {root, entries, bad}. Devuelve el jurado en el orden publicado, cada uno con su red, o null si no es ese.
async function sameDraw(env, d, panel, pool, votes, prior) {
  if (pool.entries.length !== d.pool_size || panel.some((k) => pool.bad.has(k))) return null;
  const on = new Set(panel);
  if (on.size !== panel.length || panel.length !== d.n) return null;
  const recused = votes.filter((v) => v.case_id === d.case_id && v.verdict === "recuse" && !on.has(v.juror))
    .map((v) => v.juror);
  const drawn = await draw({ cid: d.case_id, round: d.round, randomness: d.randomness, pool: pool.entries, net: env.NET,
    reporter: d.reporter, others: d.others, recused, keep: recused.length ? prior : null, root: pool.root });
  const nets = new Map((drawn || []).map((p) => [p.node, p.asn]));
  return nets.size === panel.length && panel.every((k) => nets.has(k)) ? panel.map((k) => [k, nets.get(k)]) : null;
}

async function votesOf(env, ids) {
  const rows = (await env.DB.prepare("SELECT case_id, juror, sealed, rx_at FROM votes WHERE case_id IN " +
    "(SELECT value FROM json_each(?1))").bind(JSON.stringify(ids)).all()).results;
  return rows.map((r) => {
    const s = JSON.parse(r.sealed);
    const body = JSON.parse(utf8(b64decode(s.payload)));
    return { case_id: r.case_id, juror: r.juror, payload: s.payload, sig: s.sig, body, verdict: body.verdict, rx_at: r.rx_at };
  });
}

const heldOf = async (env, ids) => new Map((await env.DB.prepare(
  "SELECT case_id, digest, draw, panel, item, expires FROM held WHERE case_id IN (SELECT value FROM json_each(?1))")
  .bind(JSON.stringify(ids)).all()).results.map((r) => [r.case_id, r]));

// Una foto por petición: la que piden la mayoría de sorteos nuevos comparte su lectura entre todos ellos
async function poolOf(env, h, root, now) {
  const row = await env.DB.prepare("SELECT h, root, entries, bad, why, tried, rx_at FROM pools WHERE h = ?1 AND root = ?2")
    .bind(h, root).first();
  if (!row) return null;
  if (row.why !== "") {
    if (now - row.tried < RETRY_S) return null;
    return { judged: true, ...(await judgePool(env, row, null, now)) };
  }
  return { root, rx_at: row.rx_at, entries: JSON.parse(row.entries), bad: new Set(JSON.parse(row.bad)) };
}

// Lo que se miró hace poco y los datos de aquí no sostenían, por el resumen de su contenido
const doubtsOf = async (env, digests, now) => new Map((await env.DB.prepare(
  "SELECT digest, at FROM doubts WHERE digest IN (SELECT value FROM json_each(?1)) AND at > ?2")
  .bind(JSON.stringify(digests), now - RETRY_S).all()).results.map((r) => [r.digest, r.at]));

const doubt = (env, digests, now) => env.DB.prepare("INSERT INTO doubts (digest, at) SELECT value, ?2 FROM json_each(?1) " +
  "WHERE true ON CONFLICT(digest) DO UPDATE SET at = excluded.at").bind(JSON.stringify(digests), now);

// Los paneles de las páginas del índice; al preparar, los que vengan en la propia petición
async function panelsOf(env, index, step) {
  if (index.kind !== "network-panels") return "panels index";
  if (step && Array.isArray(index.entries)) return index.entries.length <= ENTRIES_PER_CALL ? index.entries : "panels index";
  if (!Array.isArray(index.pages) || index.pages.length !== index.buckets || index.buckets > 256) return "panels index";
  const pages = await textsOf(env, names("panels", index.pages), index.pages);
  return pages ? pages.flatMap((p) => JSON.parse(p).panels || []) : "panels pages";
}

async function checkPanels(env, index, now, step) {
  const all = await panelsOf(env, index, step);
  if (!Array.isArray(all)) return { ok: false, why: all };
  const entries = all.filter((p) => isObj(p) && HEX64.test(p.case_id || ""));
  const known = new Map((await env.DB.prepare(
    "SELECT case_id, digest FROM held WHERE case_id IN (SELECT value FROM json_each(?1))")
    .bind(JSON.stringify(entries.map((p) => p.case_id))).all()).results.map((r) => [r.case_id, r.digest]));
  const digests = await Promise.all(entries.map(digest));
  const kept = entries.filter((p, i) => known.get(p.case_id) === digests[i]).map((p) => p.case_id);
  let fresh = entries.map((p, i) => [p, digests[i]]).filter(([p, dg]) => known.get(p.case_id) !== dg);
  if (!fresh.length) return { ok: true, out: [], kept, pending: 0 };
  const recent = await doubtsOf(env, fresh.map(([, dg]) => dg), now);
  const out = fresh.map(([p]) => p.case_id);
  fresh = fresh.filter(([, dg]) => !recent.has(dg));
  const done = new Set();
  if (fresh.length) {
    const root = fresh[0][0].pool_root;
    const some = fresh.filter(([p]) => p.pool_root === root).slice(0, draws(fresh[0][0].pool_size));
    const held = await drawCases(env, some, now);
    if (held === null) return { ok: true, out, kept, pending: fresh.length };   // en esta petición se cotejó la foto
    for (const [p] of some) done.add(p.case_id);
    kept.push(...held);
  }
  const ok = new Set(kept);
  return { ok: true, out: out.filter((c) => !ok.has(c)), kept, pending: fresh.length - done.size };
}

// Los sorteos de unos casos de la misma foto. Devuelve los que se sostienen; null si primero hubo que cotejar la foto
async function drawCases(env, some, now) {
  const ids = some.map(([p]) => p.case_id);
  const linked = some.flatMap(([p]) => (Array.isArray(p.corroboration) ? p.corroboration : []).map((c) => c && c.case_id));
  const reports = new Map((await env.DB.prepare("SELECT case_id, node, payload, rx_at, asn, country, prefix_h FROM " +
    "reports WHERE case_id IN (SELECT value FROM json_each(?1))").bind(JSON.stringify([...ids, ...linked])).all())
    .results.map((r) => [r.case_id, r]));
  const wanted = some.map(([p, dg]) => ({ p, dg, d: drawOf(env, p, reports) }));
  const pools = new Map();
  for (const { d } of wanted) {
    const h = d ? poolHour(d.at) : null;
    if (h === null || pools.has(h)) continue;
    const pool = await poolOf(env, h, d.pool_root, now);
    if (pool && pool.judged) {
      if (pool.why !== "") await doubt(env, some.map(([, dg]) => dg), now).run();
      return null;
    }
    pools.set(h, pool);
  }
  const votes = await votesOf(env, ids);
  const before = await heldOf(env, ids);
  const rounds = new Map();
  const writes = [];
  const held = [];
  const not = [];
  for (const { p, dg, d } of wanted) {
    const pool = d && pools.get(poolHour(d.at));
    let nets = null;
    // la foto tuvo que llegar antes de que existiera la aleatoriedad del sorteo
    if (pool && pool.rx_at < drawTime(d.at)) {
      if (!rounds.has(p.round)) rounds.set(p.round, await randomnessOf(p.round));
      const prior = before.get(p.case_id);
      const panel = Array.isArray(p.panel) ? p.panel.map((m) => m && m.node) : [];
      if (rounds.get(p.round) === p.randomness) {
        nets = await sameDraw(env, d, panel, pool, votes, prior ? JSON.parse(prior.panel).map(([k]) => k) : null);
      }
    }
    if (!nets) {
      not.push(dg);
      continue;
    }
    held.push(p.case_id);
    writes.push(env.DB.prepare("INSERT INTO held (case_id, digest, draw, panel, at) VALUES (?1, ?2, ?3, ?4, ?5) " +
      "ON CONFLICT(case_id) DO UPDATE SET digest = excluded.digest, draw = excluded.draw, panel = excluded.panel")
      .bind(p.case_id, dg, JSON.stringify(d), JSON.stringify(nets), now));
  }
  if (not.length) writes.push(doubt(env, not, now));
  await env.DB.batch(writes);
  return held;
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
    others: members.slice(1).map(who), samples: Array.isArray(lead.samples) ? lead.samples.map((x) => x && x.sha256) : [] };
}

// ── los resultados ───────────────────────────────────────────────────────────
// La llave de quien revisa los casos con vetos: la delega la maestra y viaja con lo que firmó ({delegation, cases})
async function reviewer(env, overruled, now) {
  if (!isObj(overruled) || !isObj(overruled.cases)) return null;
  const d = await unsealWith(overruled.delegation, env.MASTER_PUBKEY);
  const start = d ? isoSeconds(d.not_before) : null;
  const end = d ? isoSeconds(d.not_after) : null;
  if (!d || d.kind !== "reviewer-delegation" || d.net !== env.NET || !HEX64.test(d.reviewer_key || "") || start === null ||
      end === null || end - start > DELEGATION_MAX_S || now < start || now > end) return null;
  const row = await env.DB.prepare("SELECT body FROM published WHERE name = 'network-revocations.json'").first();
  const rev = row ? await unsealWith(JSON.parse(row.body), env.MASTER_PUBKEY) : null;
  return rev && Array.isArray(rev.reviewer_revoked) && rev.reviewer_revoked.includes(d.reviewer_key) ? null : d.reviewer_key;
}

async function checkFeed(env, feed, now, _step, name) {
  const page = FEED_PAGE.exec(name);
  if (feed.kind !== (page ? "network-feed-page" : "network-feed") || (page && feed.page !== Number(page[1])) ||
      !Array.isArray(feed.items)) return { ok: false, why: "feed" };
  const items = feed.items.filter((i) => isObj(i) && HEX64.test(i.case_id || ""));
  if (items.length !== feed.items.length) return { ok: false, why: "feed items" };
  const who = await reviewer(env, feed.overruled, now);
  const signed = who ? feed.overruled.cases : {};
  const held = new Map((await env.DB.prepare(
    "SELECT case_id, item FROM held WHERE case_id IN (SELECT value FROM json_each(?1))")
    .bind(JSON.stringify(items.map((i) => i.case_id))).all()).results.map((r) => [r.case_id, r.item]));
  // con la firma de quien revisó, si la lleva: un resultado se vuelve a mirar si cambia cualquiera de las dos cosas
  const digests = await Promise.all(items.map((i) => digest(Object.hasOwn(signed, i.case_id)
    ? [i, signed[i.case_id], who] : i)));
  const kept = items.filter((i, k) => held.get(i.case_id) === digests[k]).map((i) => i.case_id);
  const others = items.map((i, k) => [i, digests[k]]).filter(([i, dg]) => held.get(i.case_id) !== dg);
  let fresh = others.filter(([i]) => held.has(i.case_id));
  if (fresh.length) {
    const recent = await doubtsOf(env, fresh.map(([, dg]) => dg), now);
    fresh = fresh.filter(([, dg]) => !recent.has(dg));
  }
  const some = fresh.slice(0, ITEMS_PER_CALL);
  if (some.length) kept.push(...(await itemCases(env, some, signed, who, now)));
  const ok = new Set(kept);
  return { ok: true, out: others.map(([i]) => i.case_id).filter((c) => !ok.has(c)), kept, pending: fresh.length - some.length };
}

async function itemCases(env, some, signed, who, now) {
  const ids = some.map(([i]) => i.case_id);
  const [votes, held] = [await votesOf(env, ids), await heldOf(env, ids)];
  const pools = new Map();
  const writes = [];
  const good = [];
  const not = [];
  for (const [i, dg] of some) {
    const h = held.get(i.case_id);
    const panel = h ? await itemHolds(env, i, h, votes, pools, signed[i.case_id], who, now) : null;
    if (!panel) {
      not.push(dg);
      continue;
    }
    good.push(i.case_id);
    writes.push(env.DB.prepare("UPDATE held SET item = ?2, expires = COALESCE(expires, ?3), panel = ?4 WHERE case_id = ?1")
      .bind(i.case_id, dg, i.expires, JSON.stringify(panel)));
  }
  if (not.length) writes.push(doubt(env, not, now));
  await env.DB.batch(writes);
  return good;
}

// Las mismas reglas con las que la autoridad da por bueno un voto (jury.vote_problem y lo que contradice el informe)
const SIGNALS = new Set(["auth_attempts", "intrusion_actor", "blocked_here", "sample_malicious", "sample_known_here",
  "legit_established_login", "beacon_corroborated", "beacon_here", "legit_service_dest"]);
const SAMPLE_VERDICTS = new Set(["malicious", "suspicious", "clean", "unknown"]);

export function isVeto(b, d, juror, net) {
  if (b.verdict !== "veto" || b.ctx !== "arx-vote-v1" || b.net !== net || b.case_id !== d.case_id || b.round !== d.round ||
      b.pool_root !== d.pool_root || b.juror !== juror || !isObj(b.target) || b.target.value !== d.target ||
      b.target.type !== "ip" || Object.keys(b.target).length !== 2) return false;
  const { signals, sandbox } = b;
  if (!["confirm", "insufficient", "none"].includes(b.llm) || !Array.isArray(signals) ||
      !signals.every((x) => SIGNALS.has(x)) || new Set(signals).size !== signals.length) return false;
  if (!Array.isArray(sandbox) || sandbox.length > 3 || !sandbox.every((x) => isObj(x) && Object.keys(x).length === 2 &&
      HEX64.test(x.sha256 || "") && SAMPLE_VERDICTS.has(x.verdict))) return false;
  if (!signals.includes("legit_established_login") && !(d.kind === "beacon" && signals.includes("legit_service_dest"))) return false;
  if (!Number.isSafeInteger(b.at) || b.at < 1_600_000_000 || b.at > 4_000_000_000) return false;
  const listed = new Set(d.samples);
  return sandbox.every((x) => listed.has(x.sha256)) &&
    (!signals.includes("sample_malicious") || sandbox.some((x) => x.verdict === "malicious")) &&
    (!signals.includes("sample_known_here") || listed.size > 0);
}

// Lo que quien revisa firmó de un caso: exactamente los vetos que hay aquí, por el resumen de sus bytes
async function setAside(env, sealed, who, d, vetoes) {
  const o = who && sealed ? await unsealWith(sealed, who) : null;
  if (!o || o.ctx !== "arx-overrule-v1" || o.net !== env.NET || o.case_id !== d.case_id || !Array.isArray(o.vetoes)) return false;
  const mine = await Promise.all(vetoes.map(async (v) => hex(await sha256(b64decode(v.payload)))));
  return String(mine.sort()) === String([...o.vetoes].sort());
}

// El jurado del resultado, cada uno con su red, si los votos de aquí lo sostienen; si no, null
async function itemHolds(env, i, h, votes, pools, sealed, who, now) {
  const d = JSON.parse(h.draw);
  const w = i.draw;
  if (!isObj(w) || w.chain !== DRAND_CHAIN || ["round", "randomness", "pool_root", "pool_size", "n", "need"]
    .some((k) => w[k] !== d[k])) return null;
  if (i.kind !== d.kind || i.target?.value !== d.target || i.reporter?.node !== d.reporter.node ||
      i.reporter?.report_hash !== d.report_hash || !Array.isArray(i.panel) || !Array.isArray(i.votes)) return null;
  if (!Number.isSafeInteger(i.expires) || i.expires > (h.expires ?? now + ITEM_TTL_S)) return null;
  let panel = JSON.parse(h.panel);
  if (String(i.panel) !== String(panel.map(([k]) => k))) {   // una recusación rellenó una plaza después del último índice
    const at = poolHour(d.at);
    if (!pools.size) pools.set(at, await poolOf(env, at, d.pool_root, now));
    const pool = pools.get(at);
    panel = pool && !pool.judged && pool.root === d.pool_root
      ? await sameDraw(env, d, i.panel, pool, votes, panel.map(([k]) => k)) : null;
    if (!panel) return null;
  }
  const deadline = drawTime(d.at) + CASE_TTL_S;
  const mine = new Map(votes.filter((v) => v.case_id === i.case_id && v.rx_at <= deadline).map((v) => [v.juror, v]));
  // un caso se cierra con todos los votos o al pasar su plazo: antes aún puede cambiar
  if (now < deadline && !i.panel.every((k) => mine.has(k))) return null;
  const seen = new Set();
  let confirms = 0;
  for (const v of i.votes) {
    const got = isObj(v) ? mine.get(v.node) : null;
    if (!got || seen.has(v.node) || !i.panel.includes(v.node) || got.payload !== v.payload || got.sig !== v.sig) return null;
    seen.add(v.node);
    if (got.verdict === "confirm") confirms += 1;
  }
  if (confirms < d.need) return null;
  // vetos de dos redes cierran el caso; los de una sola los aparta una persona, con su firma sobre esos mismos vetos
  const vetoes = panel.filter(([k]) => mine.has(k) && isVeto(mine.get(k).body, d, k, env.NET));
  if (new Set(vetoes.map(([, asn]) => asn)).size > 1) return null;
  return !vetoes.length || (await setAside(env, sealed, who, d, vetoes.map(([k]) => mine.get(k)))) ? panel : null;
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
async function opened(env, name, body, authority, now) {
  const s = await signer(env);
  const delegation = s ? await delegationFor(env, s, now) : null;
  const sealed = body[partOf(name)];
  const more = {};
  const inner = delegation && authority ? await unsealWith(sealed, authority, more) : null;
  return inner && inner.net === env.NET ? { s, delegation, bytes: more.bytes, inner } : null;
}

// Una parte de las comprobaciones de un índice que se va a publicar, sin guardarlo ni apuntarlo: {ok, pending}. Quien
// publica lo repite hasta que no quede nada pendiente. null si este relevo no firma.
export async function prepare(env, name, body, authority, now) {
  try {
    const o = await opened(env, name, body, authority, now);
    if (!o) return null;
    const { ok, why, pending = 0, out = [], kept = [] } = await CHECKS[partOf(name)](env, o.inner, now, true, name);
    return { ok, pending, out: out.length, kept: kept.slice(0, ENTRIES_PER_CALL), ...(ok ? {} : { why }) };
  } catch (err) {
    if (missing(err)) return null;
    throw err;
  }
}

export async function cosign(env, name, body, authority, now) {
  try {
    const o = await opened(env, name, body, authority, now);
    if (!o) return null;
    const { s, delegation, bytes, inner } = o;
    const doc = hex(await sha256(bytes));
    let rows = await tail(env);
    const res = await CHECKS[partOf(name)](env, inner, now, false, name);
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
    const ok = res.ok;
    // la lista más corta: los casos que no sostiene o, si son muchos, los que sí
    const kept = [...new Set(res.kept || [])].sort();
    const which = out.length <= MAX_OUT || out.length <= kept.length ? { out } : { out: [], only: kept };
    const first = rows[0];
    const base = first.n === 1 ? await genesis(env.NET)
      : (await env.DB.prepare("SELECT h FROM netlog WHERE n = ?1").bind(first.n - 1).first())?.h;
    const head = rows[rows.length - 1];
    // sin la entrada anterior (purgada) la cola empieza después de la primera, que hace de base
    const from = base ? { n: first.n - 1, h: base } : { n: first.n, h: first.h };
    const sign = await sealWith(s, { ctx: "arx-relay-sign-v1", net: env.NET, name, doc, at: now, ok,
      ...(ok ? which : { why: res.why, out: [] }), entry: entry.n,
      log: { n: head.n, head: head.h } });
    return { relay: { delegation, sign, log: { from, entries: rows.filter((r) => r.n > from.n)
      .map((r) => [r.n, r.name, r.doc, r.at]) } }, add,
      // `entry` y `log`: la que se acaba de apuntar y la cabeza firmada, para que quien publica las tenga ya
      said: { ok, out: out.length, pending: res.pending || 0, n: head.n, head: head.h, key: s.pub.slice(0, 16),
        ...(add ? { entry: [entry.n, name, doc, now] } : {}), log: await sealHead(env, s, head, now),
        ...(ok ? {} : { why: res.why }) } };
  } catch (err) {
    if (missing(err)) return null;   // sin la migración 0007 todavía
    throw err;
  }
}

// La cabeza firmada, para la respuesta de cada latido: quien late la compara con la historia que conoce
const heads = new WeakMap();
const sealHead = (env, s, { n, h }, now) => sealWith(s, { ctx: "arx-relay-head-v1", net: env.NET, n, head: h, at: now });

export async function signedHead(env, now) {
  const hit = heads.get(env.DB);
  if (hit && now - hit.at < 60) return hit.value;
  let value = null;
  try {
    const s = await signer(env);
    const row = s ? await env.DB.prepare("SELECT n, h FROM netlog ORDER BY n DESC LIMIT 1").first() : null;
    if (row) value = await sealHead(env, s, row, now);
  } catch {
    // sin la migración 0007: el latido vale igual
  }
  heads.set(env.DB, { at: now, value });
  return value;
}

// GET /vaccines/network-log-<k>.json: las entradas de 512 en 512, para quien estuvo apagado más de lo que cubre la cola.
// `first`: el resumen de la primera, de donde parte quien empieza a leer ahí.
export async function logPage(env, k) {
  try {
    const rows = (await env.DB.prepare("SELECT n, name, doc, at, h FROM netlog WHERE n > ?1 AND n <= ?2 ORDER BY n")
      .bind((k - 1) * LOG_PAGE, k * LOG_PAGE).all()).results;
    return rows.length ? JSON.stringify({ ctx: "arx-netlog-page-v1", net: env.NET, page: k, first: [rows[0].n, rows[0].h],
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
      env.DB.prepare("DELETE FROM doubts WHERE at < ?1").bind(now - DOUBT_KEEP_S),
      env.DB.prepare("DELETE FROM netlog WHERE at < ?1 AND n < (SELECT MAX(n) FROM netlog) - 1000").bind(now - LOG_KEEP_S),
    ]);
  } catch (err) {
    if (!missing(err)) throw err;
  }
}
