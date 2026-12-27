// 0.1.3 · La copia diaria del relevo. Lo que sabe por su cuenta (quién late y desde cuándo, los casos que ya comprobó, las
// fotos de los que se están votando, a quién avisa si un servidor calla, los canarios con eco y el final del registro
// público) sale por páginas firmadas con su propia llave. La autoridad las guarda sin poder escribirlas, y una base nueva
// las vuelve a poner. Los canales de aviso salen como están en D1, cifrados con ALERT_KEY, que solo tiene el relevo.
//
// Una página son dos líneas: la cabecera firmada {ctx, net, key, id, at, k, part, n, prev, last, sha256} y las filas, un JSON que
// sale de D1 y vuelve a D1 tal cual. `sha256` es el de las filas y `prev` el de la cabecera anterior, así que una copia
// se pone entera, en orden y sin mezclarla con otra.
//
// Se pone una copia firmada por la llave de hoy, de 48 horas como mucho, en una base cuyo registro público está vacío y
// nunca más vieja que otra ya puesta. Con una orden de la maestra, que nombra la copia cabecera a cabecera, vale la que
// ella diga: la que firmó la llave anterior, o una más vieja que la última puesta.

import { genesis, isCosigned, link, sealWith, signer } from "./cosign.js";
import { CLOCK_SKEW_S, HEX64, HttpError, hex, isObj, sha256, unsealWith, utf8 } from "./envelope.js";

const HOUR = 3600;
const DAY = 86400;
const CTX = "arx-relay-copy-v1";
const RESTORE_MAX_AGE_S = 48 * HOUR;
const ORDER_MAX_S = 7 * DAY;
const POOLS_KEPT = 48;               // las fotos de los casos que se están votando
const LOG_KEPT = 1000;               // y las últimas entradas del registro
const MAX_ENTRIES = 2000;            // las que la autoridad puede añadir detrás de la copia
const SEQS = ["nodes", "reports", "votes", "samples", "canary_hits"];
const enc = new TextEncoder();
const digest = async (text) => hex(await sha256(enc.encode(text)));
const missing = (err) => /no such (?:table|column)|has no column named/i.test(String(err && err.message));

const columns = (n) => Array.from({ length: n }, (_, i) => `json_extract(value, '$[${i}]')`);
const upTo = "MAX(nodes.day, excluded.day)";

// Cada parte: cuántas filas por página, cómo se leen desde `?1` y cómo se vuelven a escribir
const PARTS = [
  { name: "nodes", size: 800, first: "",
    read: "SELECT json_group_array(json_array(node, x25519, last_at, rx_at, asn, country, prefix_h, born_at, born_prefix, " +
      "day, days, juror, pooled)) AS rows, MAX(node) AS last, COUNT(*) AS n FROM (SELECT * FROM nodes WHERE node > ?1 " +
      "ORDER BY node LIMIT ?2)",
    // `env` y `seq` son para la autoridad, que ya tiene ese latido: el siguiente de cada nodo los trae. Uno que ya latió
    // en la base nueva conserva lo suyo y recupera su antigüedad y sus días.
    write: () => "INSERT INTO nodes (node, x25519, last_at, rx_at, asn, country, prefix_h, born_at, born_prefix, day, days, " +
      `juror, pooled, env, seq) SELECT ${columns(13).join(", ")}, '{}', ` +
      "MIN(COALESCE((SELECT MIN(seq) FROM nodes), 0), 0) - 1 - key FROM json_each(?1) WHERE true " +
      "ON CONFLICT(node) DO UPDATE SET last_at = MAX(nodes.last_at, excluded.last_at), rx_at = MAX(nodes.rx_at, excluded.rx_at), " +
      "born_prefix = CASE WHEN excluded.born_at < nodes.born_at THEN excluded.born_prefix ELSE nodes.born_prefix END, " +
      "born_at = MIN(nodes.born_at, excluded.born_at), pooled = MAX(nodes.pooled, excluded.pooled), " +
      "juror = CASE WHEN nodes.day = 0 THEN excluded.juror ELSE nodes.juror END, " +
      `days = ((nodes.days << (${upTo} - nodes.day)) | (excluded.days << (${upTo} - excluded.day))) & 16383, day = ${upTo}` },
  { name: "held", size: 100, first: "",
    read: "SELECT json_group_array(json_array(case_id, digest, draw, panel, item, expires, at)) AS rows, " +
      "MAX(case_id) AS last, COUNT(*) AS n FROM (SELECT * FROM held WHERE case_id > ?1 ORDER BY case_id LIMIT ?2)",
    write: () => "INSERT OR IGNORE INTO held (case_id, digest, draw, panel, item, expires, at) " +
      `SELECT ${columns(7).join(", ")} FROM json_each(?1)` },
  { name: "pools", size: 1, first: -1,
    read: "SELECT json_group_array(json_array(h, root, entries, bad, why, tried, rx_at)) AS rows, MAX(h) AS last, " +
      "COUNT(*) AS n FROM (SELECT * FROM pools WHERE h > ?1 AND why = '' AND (h = (SELECT MAX(h) FROM pools WHERE why = '') " +
      `OR h IN (SELECT h FROM pools WHERE root IN (SELECT json_extract(draw, '$.pool_root') FROM held WHERE item IS NULL) ` +
      `ORDER BY h DESC LIMIT ${POOLS_KEPT})) ORDER BY h LIMIT ?2)`,
    write: () => "INSERT OR IGNORE INTO pools (h, root, entries, bad, why, tried, rx_at) " +
      `SELECT ${columns(7).join(", ")} FROM json_each(?1)` },
  // `owner` y `box`, tal cual: sin ALERT_KEY no dicen nada. El primer contacto de cada servidor vuelve a unirlo con su
  // canal (src/life.js).
  { name: "alerts", size: 400, first: "",
    read: "SELECT json_group_array(json_array(node, owner, box, at)) AS rows, MAX(node) AS last, COUNT(*) AS n FROM " +
      "(SELECT * FROM life_alerts WHERE node > ?1 ORDER BY node LIMIT ?2)",
    write: () => `INSERT OR IGNORE INTO life_alerts (node, owner, box, at) SELECT ${columns(4).join(", ")} FROM json_each(?1)` },
  // resúmenes y la pública de cada caja: ni el token ni con qué se abre un eco
  { name: "canaries", size: 800, first: "",
    read: "SELECT json_group_array(json_array(tid, pubid, box, exp_day, born_day)) AS rows, MAX(tid) AS last, " +
      "COUNT(*) AS n FROM (SELECT * FROM canary_tokens WHERE tid > ?1 ORDER BY tid LIMIT ?2)",
    write: () => "INSERT OR IGNORE INTO canary_tokens (tid, pubid, box, exp_day, born_day) " +
      `SELECT ${columns(5).join(", ")} FROM json_each(?1)` },
  // la última siempre: cierra la copia
  { name: "log", size: LOG_KEPT, first: 0,
    read: "SELECT json_group_array(json_array(n, name, doc, at, h)) AS rows, MAX(n) AS last, COUNT(*) AS n FROM " +
      "(SELECT * FROM (SELECT * FROM netlog WHERE n > ?1 ORDER BY n DESC LIMIT ?2) ORDER BY n)",
    write: () => `INSERT INTO netlog (n, name, doc, at, h) SELECT ${columns(5).join(", ")} FROM json_each(?1)` },
];

async function kept(env, k) {
  const row = await env.DB.prepare("SELECT v FROM copies WHERE k = ?1").bind(k).first();
  return row ? JSON.parse(row.v) : null;
}
const keep = (env, k, v) => env.DB.prepare("INSERT INTO copies (k, v) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET v = excluded.v")
  .bind(k, JSON.stringify(v));

async function ready(env, fn) {
  const s = await signer(env);
  if (!s) throw new HttpError(503, { error: "signing key" });
  try {
    return await fn(s);
  } catch (err) {
    if (missing(err)) throw new HttpError(503, { error: "migration" });
    throw err;
  }
}

// POST /network/v1/copy {id, k}: la página siguiente de la copia `id`; con `id` vacío empieza otra
export const copy = ({ env, now, e, bad }) => ready(env, async (s) => {
  const { id, k } = e.obj;
  if (typeof id !== "string" || !Number.isSafeInteger(k)) throw bad("copy");
  const c = id ? await kept(env, "copy")
    : { id: hex(crypto.getRandomValues(new Uint8Array(16))), at: now, k: 0, part: 0, after: PARTS[0].first, prev: "" };
  if (!c || (id && c.id !== id) || c.k !== k || !PARTS[c.part]) throw new HttpError(409, { error: "copy" });
  const part = PARTS[c.part];
  const row = await env.DB.prepare(part.read).bind(c.after, part.size).first();
  const isLog = c.part === PARTS.length - 1;
  const head = JSON.stringify(await sealWith(s, { ctx: CTX, net: env.NET, key: s.pub, id: c.id, at: c.at, k, part: part.name,
    n: row.n, prev: c.prev, last: isLog, sha256: await digest(row.rows) }));
  const full = row.n === part.size && !isLog;
  const next = full ? { part: c.part, after: row.last } : { part: c.part + 1, after: PARTS[c.part + 1]?.first ?? 0 };
  await keep(env, "copy", { id: c.id, at: c.at, k: k + 1, prev: await digest(head), ...next }).run();
  return new Response(`${head}\n${row.rows}`, { status: 200, headers: { "content-type": "text/plain" } });
});

// La orden de la maestra, o null si la petición no trae ninguna
async function orderOf(env, sealed, now, bad) {
  if (sealed === undefined) return null;
  const o = HEX64.test(env.MASTER_PUBKEY || "") ? await unsealWith(sealed, env.MASTER_PUBKEY) : null;
  if (!o || o.kind !== "relay-restore" || o.net !== env.NET || !HEX64.test(o.key || "") || !Array.isArray(o.pages) ||
      !Number.isSafeInteger(o.at) || !Number.isSafeInteger(o.not_after)) throw bad("order");
  if (o.at > now + CLOCK_SKEW_S || now > o.not_after || o.not_after - o.at > ORDER_MAX_S) throw bad("order: not in force");
  return o;
}

// El final del registro: el de la copia y, detrás, lo que el relevo apuntó después, hasta la última cabeza que firmó
async function ending(env, rows, o, key, bad) {
  const list = JSON.parse(rows);
  const heads = new Map(list.map((r) => [r[0], r[4]]));
  const end = list[list.length - 1];
  let n = end ? end[0] : 0;
  let h = end ? end[4] : await genesis(env.NET);
  const more = [];
  if (!Array.isArray(o.entries) || o.entries.length > MAX_ENTRIES) throw bad("entries");
  for (const r of o.entries) {
    if (!Array.isArray(r) || r[0] !== n + 1 || !isCosigned(r[1]) || !HEX64.test(r[2]) || !Number.isSafeInteger(r[3])) {
      throw bad("entries");
    }
    n += 1;
    h = await link(h, { n, name: r[1], doc: r[2], at: r[3] });
    heads.set(n, h);
    more.push([n, r[1], r[2], r[3], h]);
  }
  if (n === 0) return more;
  const head = isObj(o.log) ? await unsealWith(o.log, key) : null;
  if (!head || head.ctx !== "arx-relay-head-v1" || head.net !== env.NET || heads.get(head.n) !== head.head ||
      (more.length && head.n !== n)) throw bad("log");
  return more;
}

// POST /network/v1/restore: el sobre de la autoridad en la primera línea y, detrás, una página de la copia. Contesta cuál
// es la siguiente y con qué llave firma. Con la última van `log` y `entries` (el registro posterior a la copia) y
// `floors` (hasta dónde leyó la autoridad de cada tabla: lo que entre en la base nueva se numera detrás).
export const restore = ({ env, now, e, bad }) => ready(env, async (s) => {
  const o = e.obj;
  const cut = e.raw.indexOf(10);
  if (cut < 0) throw bad("page");
  const order = await orderOf(env, o.order, now, bad);
  let p;
  let line;
  let rows;
  try {
    line = utf8(e.raw.subarray(0, cut));
    rows = utf8(e.raw.subarray(cut + 1));
    p = await unsealWith(JSON.parse(line), order ? order.key : s.pub);
  } catch {
    throw bad("page");
  }
  const part = PARTS.find((x) => p && x.name === p.part);
  if (!p || p.ctx !== CTX || p.net !== env.NET || !part || p.sha256 !== await digest(rows)) throw bad("page");
  const mine = await digest(line);
  if (order && order.pages[p.k] !== mine) throw bad("order: another copy");
  if (p.at > now + CLOCK_SKEW_S || (!order && now - p.at > RESTORE_MAX_AGE_S)) throw new HttpError(409, { error: "old copy" });
  const st = await kept(env, "restore");
  const signs = s.pub.slice(0, 16);
  if (st && st.done === p.id) return Response.json({ ok: true, done: true, key: signs });
  if (!order && st && p.at < st.at) throw new HttpError(409, { error: "older than the last one" });
  if (!order && await env.DB.prepare("SELECT 1 AS x FROM netlog LIMIT 1").first()) {
    throw new HttpError(409, { error: "this database has its own log" });
  }
  if (p.k !== 0 && !(st && st.id === p.id && st.k === p.k && st.prev === p.prev)) {
    throw new HttpError(409, { error: "page", k: st && st.id === p.id ? st.k : 0 });
  }
  const put = (sql, ...args) => env.DB.prepare(sql).bind(...args);
  const todo = [];
  if (p.last) {
    // con otra llave empieza otra historia para quien la sigue: basta con la copia
    const more = p.key === s.pub ? await ending(env, rows, o, p.key, bad) : [];
    if (order) todo.push(env.DB.prepare("DELETE FROM netlog"));
    todo.push(put(part.write(), rows), ...(more.length ? [put(part.write(), JSON.stringify(more))] : []));
    for (const t of SEQS) {
      const floor = isObj(o.floors) ? o.floors[t] : undefined;
      if (!Number.isSafeInteger(floor) || floor < 0) continue;
      todo.push(put(`UPDATE ${t} SET seq = seq + ?1 WHERE seq > 0 AND (SELECT MAX(seq) FROM ${t}) <= ?1`, floor),
        put("INSERT INTO floors (t, v) VALUES (?1, ?2) ON CONFLICT(t) DO UPDATE SET v = MAX(floors.v, excluded.v)", t, floor));
    }
    todo.push(keep(env, "restore", { done: p.id, at: Math.max(p.at, st ? st.at : 0) }));
  } else {
    // `at`: el de la última copia puesta entera, hasta que esta lo esté
    todo.push(put(part.write(), rows), keep(env, "restore", { id: p.id, k: p.k + 1, prev: mine, at: st ? st.at : 0 }));
  }
  await env.DB.batch(todo);
  return Response.json({ ok: true, key: signs, ...(p.last ? { done: true } : { k: p.k + 1 }) });
});
