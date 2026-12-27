// Red de Arx (rc11) · el Worker es solo un RELEVO: recibe sobres firmados, añade lo que solo él ve (ASN, país y prefijo
// de quien llama, y la hora de llegada) y lo guarda en D1, de donde el NAS lo exporta paginado. No sortea ni
// cuenta: la autoridad es el NAS. Lo que ella publica lo firma además él, con su propia llave, si sus datos lo sostienen
// (0.1.3, cosign.js). Sin dependencias; nada de cabeceras ni de `cf` va a ningún registro.

import { HEX64, HttpError, b64decode, b64encode, hex, isObj, openEnvelope, readBody, sha256, unsealWith, utf8 }
  from "./envelope.js";
import { prefixHash } from "./prefix.js";
import { canaryHit, canaryLabel, dnsEcho, exportEchoes, myTickets, postTickets, purgeCanaries,
  register as canaryRegister, zonesOf } from "./canary.js";
import { dayOf, takeAll } from "./counters.js";
import { alerts, life, purgeLife, sweep, telegramHook, view, offers } from "./life.js";
import { copy, restore } from "./backup.js";
import { FEED_PAGE, LOG_FILE, beatDays, cosign, isCosigned, logPage, prepare, purgeCosign, relayDelegation, signedHead, today,
  withoutDays } from "./cosign.js";

const MAX_BODY = 16 * 1024;
// Una muestra de 1 MiB + 16 va en base64 dentro de un payload que va otra vez en base64: ≈ 1,79 MiB con 25 envolturas
const MAX_SAMPLES_BODY = 2 * 1024 * 1024;
const MAX_BLOB = 1024 * 1024 + 16;
const MAX_WRAPS = 25;
const MAX_SAMPLES_PER_CASE = 3;
const MAX_REPORTS_PER_DAY = 20;
const MAX_VOTES_PER_DAY = 50;
const BEAT_MIN_GAP_S = 600;
const EXPORT_MAX = 500;
const STATS_TTL_S = 60;
const DAY = 86400;
const VERDICTS = ["confirm", "insufficient", "veto", "recuse"];
const ATTEST_B64 = /^[A-Za-z0-9+/]{4,11996}={0,2}$/;
// Topes por prefijo y día (una red no da de alta un enjambre de llaves ni llena D1) y globales por día (vars)
// 0.1.2 (02-H12, OWASP API4): también los votos, por prefijo y día; un voto exige además un latido previo del jurado
const PER_PREFIX_DAY = { nodes: 20, reports: 40, samples: 30, votes: 100, lives: 200 };
const GLOBAL_DAY = { MAX_NEW_NODES_DAY: 500, MAX_NEW_LIVES_DAY: 5000, MAX_REPORTS_DAY: 2000, MAX_SAMPLES_DAY: 300,
  MAX_ANCHORS_DAY: 5000, MAX_ANCHORS_DAY_EST: 5000, MAX_ANCHORS_DAY_FIRST: 5000 };
const TABLES = {
  nodes: "node, x25519, env, last_at, rx_at, asn, country, prefix_h, born_at, born_prefix, seq",
  reports: "case_id, node, payload, sig, rx_at, asn, country, prefix_h, seq",
  votes: "case_id, juror, sealed, rx_at, seq",
  samples: "case_id, sha256, node, wraps, rx_at, prefix_h, seq", // sin blob: el NAS no lo necesita
};

// Un tope global de `vars`; si falta o no es un entero positivo, el de serie (nunca «sin tope»)
function globalCap(env, name) {
  const v = Number(env[name]);
  return Number.isSafeInteger(v) && v > 0 ? v : GLOBAL_DAY[name];
}

function quota(scope) {
  return new HttpError(429, { error: "quota", scope });
}

// `seq` creciente por tabla y en la misma sentencia (D1 serializa las escrituras). `floors` guarda el máximo que había
// antes de cada purga: si la purga se llevara la fila de `seq` más alto, el siguiente reutilizaría un número que el
// cursor del NAS ya pasó, y esa fila no se exportaría nunca.
function nextSeq(table) {
  return `(SELECT MAX(COALESCE((SELECT MAX(seq) FROM ${table}), 0), ` +
    `COALESCE((SELECT v FROM floors WHERE t = '${table}'), 0)) + 1)`;
}

function json(status, body, headers = {}) {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });
}

function toBytes(v) {
  if (v instanceof Uint8Array) return v;
  if (v instanceof ArrayBuffer) return new Uint8Array(v);
  if (ArrayBuffer.isView(v)) return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
  return Uint8Array.from(v || []); // D1 puede devolver un BLOB como lista de números
}

// ASN, país y prefijo de quien llama. Con NET == "lab", X-Arx-Lab-Attrs (asn,country,ip) los sustituye para simular
// diversidad con VMs del mismo proveedor; en prod esa cabecera no se mira.
async function attrs(request, env) {
  if (!env.PREFIX_KEY) throw new HttpError(503, { error: "config" });
  let asn = request.cf?.asn;
  let country = request.cf?.country;
  let ip = request.headers.get("CF-Connecting-IP");
  const lab = env.NET === "lab" ? request.headers.get("X-Arx-Lab-Attrs") : null;
  if (lab) {
    const [a, c, i] = lab.split(",").map((s) => s.trim());
    asn = /^[0-9]{1,10}$/.test(a || "") ? Number(a) : null;
    country = c;
    ip = i || null;
  }
  return {
    asn: Number.isSafeInteger(asn) ? asn : null,
    country: typeof country === "string" && /^[A-Z0-9]{2}$/.test(country) ? country : null,
    prefix_h: ip ? await prefixHash(env.PREFIX_KEY, ip) : null,
  };
}

function bad(error) {
  return new HttpError(400, { error });
}

// El binding `ratelimit` (60 por minuto y prefijo). Un limitador roto no debe tumbar la red: los topes diarios de D1
// siguen ahí.
async function allowed(env, prefixH) {
  if (!env.RL) return true;
  try {
    return (await env.RL.limit({ key: prefixH || "none" })).success !== false;
  } catch {
    return true;
  }
}

// ── POST /network/v1/beat ────────────────────────────────────────────────────
// Un nodo conocido se actualiza; uno nuevo solo entra dentro de los topes de altas (por prefijo y global). Los topes
// van en la misma sentencia que la escritura; `IS` para que un prefijo desconocido (NULL) también tenga tope.
async function beat({ env, now, e, a }) {
  const o = e.obj;
  if (!HEX64.test(o.x25519 || "") || typeof o.ai !== "boolean" || typeof o.participate !== "boolean" ||
      typeof o.version !== "string" || o.version.length > 32) throw bad("payload");
  // rc12: la prueba de instancia del nodo, cifrada para la autoridad (el relevo no la abre): solo su forma y su tamaño
  if (o.attest !== undefined && (typeof o.attest !== "string" || !ATTEST_B64.test(o.attest))) throw bad("payload");
  // 0.1.2 · canarios (R1): hasta 4 mensajes cegados por latido, para tickets de alta de canarios (los firma el NAS)
  if (o.tickets !== undefined && (!Array.isArray(o.tickets) || o.tickets.length > 4 ||
      o.tickets.some((t) => typeof t !== "string" || !/^[A-Za-z0-9+/]{340,700}={0,2}$/.test(t)))) throw bad("payload");
  const juror = o.ai && o.participate ? 1 : 0;
  const beaten = async () => {
    const log = await signedHead(env, now);   // la cabeza del registro: quien late la compara con la que conoce
    return { ok: true, server_time: now, ...(log ? { log } : {}) };
  };
  const prev = await env.DB.prepare("SELECT last_at, rx_at FROM nodes WHERE node = ?1").bind(e.node).first();
  if (prev) {
    if (o.at <= prev.last_at) throw new HttpError(409, { error: "replay" });
    if (now - prev.rx_at < BEAT_MIN_GAP_S) throw new HttpError(429, { error: "too soon" });
    // 0.1.3 · segunda firma: los días vistos van en la misma fila (ni una escritura más); sin la 0007, como antes
    const update = () => {
      const days = beatDays(env, 9);
      return env.DB.prepare(
        "UPDATE nodes SET x25519 = ?2, env = ?3, last_at = ?4, rx_at = ?5, asn = ?6, country = ?7, prefix_h = ?8, " +
        `${days}seq = ${nextSeq("nodes")} WHERE node = ?1 AND last_at < ?4 AND rx_at <= ?5 - ${BEAT_MIN_GAP_S}`,
      ).bind(e.node, o.x25519, e.text, o.at, now, a.asn, a.country, a.prefix_h, ...(days ? [today(now), juror] : [])).run();
    };
    let r;
    try {
      r = await update();
    } catch (err) {
      if (!withoutDays(env, err)) throw err;
      r = await update();
    }
    if (!r.meta.changes) throw new HttpError(409, { error: "replay" }); // otro latido se coló entre medias
    return json(200, await beaten());
  }
  const maxNew = globalCap(env, "MAX_NEW_NODES_DAY");
  // 0.1.2 · canarios (H4): los topes de altas con contadores O(1); sin su tabla (migración 0005), la consulta de antes
  const day = dayOf(now);
  const caps = await takeAll(env, [
    { scope: "prefix", key: `nodes:p:${a.prefix_h || "-"}:${day}`, cap: PER_PREFIX_DAY.nodes },
    { scope: "global", key: `nodes:g:${day}`, cap: maxNew }], now);
  if (caps && !caps.ok) throw quota(caps.scope);
  // `?n IS ?n`: con contadores la sentencia no usa esos valores, pero SQLite exige que cada uno enlazado aparezca
  const legacy = caps ? "WHERE ?9 IS ?9 AND ?10 IS ?10" :
    `WHERE (SELECT COUNT(*) FROM nodes WHERE born_prefix IS ?8 AND born_at > ?9) < ${PER_PREFIX_DAY.nodes} ` +
    "AND (SELECT COUNT(*) FROM nodes WHERE born_at > ?9) < ?10";
  const r = await env.DB.prepare(
    "INSERT INTO nodes (node, x25519, env, last_at, rx_at, asn, country, prefix_h, born_at, born_prefix, seq) " +
    `SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?5, ?8, ${nextSeq("nodes")} ${legacy} ON CONFLICT(node) DO NOTHING`,
  ).bind(e.node, o.x25519, e.text, o.at, now, a.asn, a.country, a.prefix_h, now - DAY, maxNew).run();
  if (r.meta.changes) return json(200, await beaten());   // el alta no cuenta días: el primero es el del latido siguiente
  if (await env.DB.prepare("SELECT 1 AS x FROM nodes WHERE node = ?1").bind(e.node).first()) {
    throw new HttpError(409, { error: "replay" }); // dos altas de la misma llave a la vez
  }
  const c = await env.DB.prepare("SELECT (SELECT COUNT(*) FROM nodes WHERE born_prefix IS ?1 AND born_at > ?2) AS n")
    .bind(a.prefix_h, now - DAY).first();
  throw quota(c.n >= PER_PREFIX_DAY.nodes ? "prefix" : "global");
}

// ── POST /network/v1/report ──────────────────────────────────────────────────
async function report({ env, now, e, a }) {
  const o = e.obj;
  const t = o.target;
  if (!isObj(t) || t.type !== "ip" || typeof t.value !== "string" || !/^[0-9a-f.:]{1,45}$/.test(t.value)) {
    throw bad("target");
  }
  if (!Array.isArray(o.tactics) || o.tactics.length > 12 || !Array.isArray(o.timeline) || o.timeline.length > 30 ||
      !Array.isArray(o.samples) || o.samples.length > MAX_SAMPLES_PER_CASE || typeof o.kind !== "string" ||
      !isObj(o.ai)) throw bad("payload");
  const caseId = hex(await sha256(new Uint8Array([...new TextEncoder().encode("arx-case-v1"), ...e.bytes])));
  // 0.1.2 · canarios (H4): un duplicado no gasta cupo; los topes con contadores O(1) (sin su tabla, los de antes)
  if (await env.DB.prepare("SELECT 1 AS x FROM reports WHERE case_id = ?1").bind(caseId).first()) {
    return json(200, { ok: true, case_id: caseId, dup: true });
  }
  const day = dayOf(now);
  const caps = await takeAll(env, [
    { scope: "node", key: `reports:n:${e.node}:${day}`, cap: MAX_REPORTS_PER_DAY },
    { scope: "prefix", key: `reports:p:${a.prefix_h || "-"}:${day}`, cap: PER_PREFIX_DAY.reports },
    { scope: "global", key: `reports:g:${day}`, cap: globalCap(env, "MAX_REPORTS_DAY") }], now);
  if (caps && !caps.ok) throw quota(caps.scope);
  const counts = caps ? [] : [
    ["node", `(SELECT COUNT(*) FROM reports WHERE node = ?2 AND rx_at > ?9)`, MAX_REPORTS_PER_DAY],
    ["prefix", `(SELECT COUNT(*) FROM reports WHERE prefix_h IS ?8 AND rx_at > ?9)`, PER_PREFIX_DAY.reports],
    ["global", `(SELECT COUNT(*) FROM reports WHERE rx_at > ?9)`, globalCap(env, "MAX_REPORTS_DAY")],
  ];
  const args = [caseId, e.node, e.payload, e.sig, now, a.asn, a.country, a.prefix_h, now - DAY];
  const r = await env.DB.prepare(
    "INSERT INTO reports (case_id, node, payload, sig, rx_at, asn, country, prefix_h, seq) " +
    `SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ${nextSeq("reports")} ` +
    `WHERE ${counts.length ? counts.map(([, q, max]) => `${q} < ${max}`).join(" AND ") : "?9 IS ?9"} ` +
    "ON CONFLICT(case_id) DO NOTHING",
  ).bind(...args).run();
  if (r.meta.changes) return json(200, { ok: true, case_id: caseId });
  if (await env.DB.prepare("SELECT 1 AS x FROM reports WHERE case_id = ?1").bind(caseId).first()) {
    return json(200, { ok: true, case_id: caseId, dup: true });
  }
  throw quota(await whichCap(env, counts, args));
}

// Qué tope se llenó (para el 429): la primera cuenta que llegó a su máximo
async function whichCap(env, counts, args) {
  const row = await env.DB.prepare(`SELECT ${counts.map(([name, q]) => `${q} AS "${name}"`).join(", ")}`)
    .bind(...args).first();
  const hit = counts.find(([name, , max]) => row[name] >= max);
  return hit ? hit[0] : "global";
}

// ── POST /network/v1/samples ─────────────────────────────────────────────────
function cleanWraps(w) {
  if (!isObj(w)) return null;
  const keys = Object.keys(w);
  if (keys.length < 1 || keys.length > MAX_WRAPS) return null;
  const out = {};
  for (const k of keys) {
    const v = w[k];
    if (!HEX64.test(k) || !isObj(v) || Object.keys(v).length !== 2 || !HEX64.test(v.eph || "") ||
        !/^[0-9a-f]{96}$/.test(v.key || "")) return null; // eph X25519; key = 32 de llave + 16 de etiqueta
    out[k] = { eph: v.eph, key: v.key };
  }
  return out;
}

function reportShas(payloadB64) {
  try {
    const obj = JSON.parse(utf8(b64decode(payloadB64)));
    return (obj.samples || []).map((s) => s && s.sha256);
  } catch {
    return [];
  }
}

async function samples({ env, now, e, a }) {
  const o = e.obj;
  if (!HEX64.test(o.case_id || "") || !HEX64.test(o.sha256 || "")) throw bad("payload");
  const blob = b64decode(o.blob);
  if (!blob || blob.length < 17 || blob.length > MAX_BLOB) throw bad("blob");
  const wraps = cleanWraps(o.wraps);
  if (!wraps) throw bad("wraps");
  const rep = await env.DB.prepare("SELECT node, payload FROM reports WHERE case_id = ?1").bind(o.case_id).first();
  if (!rep) throw new HttpError(404, { error: "case" });
  if (rep.node !== e.node) throw new HttpError(403, { error: "not the reporter" });
  if (!reportShas(rep.payload).includes(o.sha256)) throw bad("sample not in report");
  const body = blob.buffer.slice(blob.byteOffset, blob.byteOffset + blob.byteLength);
  // 0.1.2 · canarios (H4): el tope por caso (≤ 3 filas) sigue en la sentencia; los del día, con contadores O(1)
  if (await env.DB.prepare("SELECT 1 AS x FROM samples WHERE case_id = ?1 AND sha256 = ?2")
    .bind(o.case_id, o.sha256).first()) return json(200, { ok: true, dup: true });
  if (await env.DB.prepare("SELECT COUNT(*) AS n FROM samples WHERE case_id = ?1").bind(o.case_id).first("n") >=
      MAX_SAMPLES_PER_CASE) throw quota("case");
  const day = dayOf(now);
  const caps = await takeAll(env, [
    { scope: "prefix", key: `samples:p:${a.prefix_h || "-"}:${day}`, cap: PER_PREFIX_DAY.samples },
    { scope: "global", key: `samples:g:${day}`, cap: globalCap(env, "MAX_SAMPLES_DAY") }], now);
  if (caps && !caps.ok) throw quota(caps.scope);
  const counts = [
    ["case", "(SELECT COUNT(*) FROM samples WHERE case_id = ?1)", MAX_SAMPLES_PER_CASE],
    ...(caps ? [] : [
      ["prefix", "(SELECT COUNT(*) FROM samples WHERE prefix_h IS ?7 AND rx_at > ?8)", PER_PREFIX_DAY.samples],
      ["global", "(SELECT COUNT(*) FROM samples WHERE rx_at > ?8)", globalCap(env, "MAX_SAMPLES_DAY")]]),
  ];
  const r = await env.DB.prepare(
    "INSERT INTO samples (case_id, sha256, node, blob, wraps, rx_at, prefix_h, seq) " +
    `SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ${nextSeq("samples")} ` +
    `WHERE ${counts.map(([, q, max]) => `${q} < ${max}`).join(" AND ")} AND ?8 IS ?8 ` +
    "ON CONFLICT(case_id, sha256) DO NOTHING",
  ).bind(o.case_id, o.sha256, e.node, body, JSON.stringify(wraps), now, a.prefix_h, now - DAY).run();
  if (r.meta.changes) return json(200, { ok: true });
  if (await env.DB.prepare("SELECT 1 AS x FROM samples WHERE case_id = ?1 AND sha256 = ?2")
    .bind(o.case_id, o.sha256).first()) return json(200, { ok: true, dup: true });
  // sin el blob: la consulta del tope no lo necesita y D1 no tiene por qué recibirlo dos veces
  throw quota(await whichCap(env, counts, [o.case_id, null, null, null, null, null, a.prefix_h, now - DAY]));
}

// ── POST /network/v1/case ────────────────────────────────────────────────────
async function getCase({ env, e }) {
  const o = e.obj;
  if (!HEX64.test(o.case_id || "")) throw bad("payload");
  if (!(await env.DB.prepare("SELECT 1 AS x FROM nodes WHERE node = ?1").bind(e.node).first())) {
    throw new HttpError(403, { error: "unknown node" }); // al menos un latido antes de leer casos
  }
  const rep = await env.DB.prepare("SELECT node, payload, sig FROM reports WHERE case_id = ?1").bind(o.case_id).first();
  if (!rep) throw new HttpError(404, { error: "case" });
  const rows = (await env.DB.prepare("SELECT sha256, blob, wraps FROM samples WHERE case_id = ?1 ORDER BY sha256")
    .bind(o.case_id).all()).results;
  return json(200, {
    ok: true,
    report: { node: rep.node, payload: rep.payload, sig: rep.sig },
    samples: rows.map((s) => ({ sha256: s.sha256, blob: b64encode(toBytes(s.blob)),
      wrap: JSON.parse(s.wraps)[e.node] || null })),
  });
}

// ── POST /network/v1/vote ────────────────────────────────────────────────────
// 0.1.2 (02-H12): llaves de jurado sin coste ni latido votaban sin más tope que 50 por llave: un prefijo con mil llaves
// eran 50 000 votos al día en D1, y cualquiera con un latido agotaba los 100 votos del prefijo que comparte con
// jurados honrados (revisión de la pista). Ahora un voto solo entra si su jurado latió hace poco (BEAT_RECENT_S) y es
// MIEMBRO DEL PANEL de ese caso según lo que publicó la autoridad (network-panels*.json): el cupo del prefijo lo
// gastan solo los jurados de verdad. Los topes van en la misma sentencia que la escritura, como los demás.
const BEAT_RECENT_S = 2 * DAY;
const PANEL_TTL_S = 60;
const panelMemo = new WeakMap();

function b64json(s) {
  return JSON.parse(utf8(b64decode(s)));
}

// 0.1.2 · lim-confianza (L3-3): el relevo ya no se fía de lo que el NAS publique por tener su llave de sobre. Antes de
// usar los paneles para admitir votos comprueba lo mismo que comprueba cada Arx que los recibe: la delegación de la
// MAESTRA para la llave de la autoridad (en vigor, de esta red, no revocada en la última lista de la maestra que tenga
// el relevo), la firma de esa llave sobre el índice y el sha256 de la página contra el que firma el índice. Lo que no
// cuadra deja el caso sin panel (nadie vota): cerrado.
const DELEGATION_MAX_S = 30 * DAY;

function isoSeconds(s) {
  const t = typeof s === "string" ? Date.parse(s) : NaN;
  return Number.isFinite(t) ? Math.floor(t / 1000) : null;
}

async function revokedNetworkKeys(env) {
  if (!HEX64.test(env.MASTER_PUBKEY || "")) return new Set();
  const row = await env.DB.prepare("SELECT body FROM published WHERE name = 'network-revocations.json'").first();
  if (!row) return new Set();
  const r = await unsealWith(JSON.parse(row.body), env.MASTER_PUBKEY);
  return new Set(r && r.kind === "revocations" && Array.isArray(r.network_revoked) ? r.network_revoked : []);
}

// La llave de la autoridad que vale ahora para firmar índices, o null. Sin MASTER_PUBKEY configurada, la del sobre
// (NAS_PUBKEY), como antes; con ella, solo la que la maestra delega ahora.
async function authorityKey(env, outer, now) {
  if (!HEX64.test(env.MASTER_PUBKEY || "")) return HEX64.test(env.NAS_PUBKEY || "") ? env.NAS_PUBKEY : null;
  const d = await unsealWith(outer && outer.delegation, env.MASTER_PUBKEY);
  if (!d || d.kind !== "network-delegation" || d.net !== env.NET || !HEX64.test(d.network_key || "")) return null;
  const start = isoSeconds(d.not_before);
  const end = isoSeconds(d.not_after);
  if (start === null || end === null || end - start > DELEGATION_MAX_S || now < start || now > end) return null;
  if ((await revokedNetworkKeys(env)).has(d.network_key)) return null;
  return d.network_key;
}

// Los jurados del panel de un caso, según lo publicado por la autoridad (el índice firmado dice cuántos cubos hay; la
// página del cubo del case_id lo lleva). null si no hay panel publicado para él. `fresh`: sin la memoria del aislado.
async function panelOf(env, caseId, now, fresh = false) {
  let memo = panelMemo.get(env.DB);
  if (!memo) panelMemo.set(env.DB, (memo = new Map()));
  const hit = memo.get(caseId);
  if (!fresh && hit && now - hit.at < PANEL_TTL_S) return hit.nodes;
  let nodes = null;
  try {
    const idx = await env.DB.prepare("SELECT body FROM published WHERE name = 'network-panels.json'").first();
    const outer = idx ? JSON.parse(idx.body) : null;
    const key = outer ? await authorityKey(env, outer, now) : null;
    const index = key ? await unsealWith(outer.panels, key) : null;
    const buckets = index && index.kind === "network-panels" && index.net === env.NET ? index.buckets : null;
    if (Number.isSafeInteger(buckets) && buckets >= 1 && buckets <= 256 && Array.isArray(index.pages) &&
        index.pages.length === buckets) {
      const b = parseInt(caseId.slice(0, 8), 16) % buckets;
      const page = await env.DB.prepare("SELECT body, sha256 FROM published WHERE name = ?1")
        .bind(`network-panels-${b + 1}.json`).first();
      const okPage = page && hex(await sha256(new TextEncoder().encode(page.body))) === index.pages[b];
      const entry = okPage ? (JSON.parse(page.body).panels || []).find((p) => p && p.case_id === caseId) : null;
      if (entry && Array.isArray(entry.panel)) nodes = new Set(entry.panel.map((m) => m && m.node));
    }
  } catch {
    nodes = null; // lo publicado no se entiende: nadie es miembro (cerrado)
  }
  memo.set(caseId, { at: now, nodes });
  return nodes;
}

// ── POST /network/v1/revocations (solo la maestra) · L3-3 ───────────────────
// La segunda vía de las revocaciones, independiente del NAS: la maestra (el Mac de Mauricio) publica aquí su lista
// firmada; los Arx la bajan de aquí además de recibirla dentro de los paquetes del NAS, y se quedan con la de serial más
// alto. Un NAS comprometido ya no puede retenerla. El sobre lo firma la maestra (solo MASTER_PUBKEY, comprobado antes
// de la firma) y lleva dentro la lista sellada por ella misma, que es lo que se sirve tal cual.
async function revocations({ env, now, e }) {
  const o = e.obj;
  const r = await unsealWith(o.revocations, env.MASTER_PUBKEY);
  if (!r || r.kind !== "revocations" || !Number.isSafeInteger(r.serial)) throw bad("revocations");
  const issued = isoSeconds(r.issued);
  if (issued === null || issued > now + 300) throw bad("issued");
  for (const f of ["decoy_revoked", "network_revoked", "relay_revoked", "reviewer_revoked", "revoked"]) {
    if (r[f] !== undefined && (!Array.isArray(r[f]) || r[f].length > 20000)) throw bad(f);
  }
  const body = JSON.stringify(o.revocations);
  if (body.length > MAX_PUBLISHED) throw new HttpError(413, { error: "too large" });
  const digest = hex(await sha256(new TextEncoder().encode(body)));
  const res = await env.DB.prepare(
    "INSERT INTO published (name, body, sha256, at, rx_at) VALUES ('network-revocations.json', ?1, ?2, ?3, ?4) " +
    "ON CONFLICT(name) DO UPDATE SET body = excluded.body, sha256 = excluded.sha256, at = excluded.at, " +
    "rx_at = excluded.rx_at WHERE excluded.at > published.at",
  ).bind(body, digest, r.serial, now).run();
  if (!res.meta.changes) {
    const cur = await env.DB.prepare("SELECT at FROM published WHERE name = 'network-revocations.json'").first();
    if (cur && cur.at === r.serial) return json(200, { ok: true, dup: true, serial: r.serial });
    throw new HttpError(409, { error: "stale" });   // un serial más viejo no pisa el vigente
  }
  memoFor(env).delete("network-revocations.json");
  panelMemo.delete(env.DB);
  return json(200, { ok: true, serial: r.serial });
}

async function vote({ env, now, e, a }) {
  const o = e.obj;
  if (!HEX64.test(o.case_id || "") || !VERDICTS.includes(o.verdict)) throw bad("payload");
  if (!(await env.DB.prepare("SELECT 1 AS x FROM reports WHERE case_id = ?1").bind(o.case_id).first())) {
    throw new HttpError(404, { error: "case" });
  }
  const node = await env.DB.prepare("SELECT rx_at FROM nodes WHERE node = ?1").bind(e.node).first();
  if (!node) throw new HttpError(403, { error: "unknown node" }); // al menos un latido antes de votar
  if (node.rx_at < now - BEAT_RECENT_S) throw new HttpError(403, { error: "stale node" }); // y reciente
  let panel = await panelOf(env, o.case_id, now);
  if (!panel || !panel.has(e.node)) panel = await panelOf(env, o.case_id, now, true); // otro aislado pudo verlo ya
  if (!panel || !panel.has(e.node)) throw new HttpError(403, { error: "not on the panel" });
  // 0.1.2 · canarios (H4): un voto repetido no gasta cupo; los topes con contadores O(1) (sin su tabla, los de antes)
  if (await env.DB.prepare("SELECT 1 AS x FROM votes WHERE case_id = ?1 AND juror = ?2").bind(o.case_id, e.node)
    .first()) return json(200, { ok: true, dup: true });
  const day = dayOf(now);
  const caps = await takeAll(env, [
    { scope: "juror", key: `votes:j:${e.node}:${day}`, cap: MAX_VOTES_PER_DAY },
    { scope: "prefix", key: `votes:p:${a.prefix_h || "-"}:${day}`, cap: PER_PREFIX_DAY.votes }], now);
  if (caps && !caps.ok) throw quota(caps.scope);
  let counts = caps ? [] : [
    ["juror", "(SELECT COUNT(*) FROM votes WHERE juror = ?2 AND rx_at > ?5)", MAX_VOTES_PER_DAY],
    ["prefix", "(SELECT COUNT(*) FROM votes WHERE prefix_h IS ?6 AND rx_at > ?5)", PER_PREFIX_DAY.votes],
  ];
  let args = [o.case_id, e.node, e.text, now, now - DAY, a.prefix_h];
  const insert = (withPrefix) => env.DB.prepare(
    `INSERT INTO votes (case_id, juror, sealed, rx_at, ${withPrefix ? "prefix_h, " : ""}seq) ` +
    `SELECT ?1, ?2, ?3, ?4, ${withPrefix ? "?6, " : ""}${nextSeq("votes")} ` +
    "WHERE EXISTS (SELECT 1 FROM reports WHERE case_id = ?1) " +
    `AND EXISTS (SELECT 1 FROM nodes WHERE node = ?2 AND rx_at >= ?4 - ${BEAT_RECENT_S}) ` +
    `${counts.length ? `AND ${counts.map(([, q, max]) => `${q} < ${max}`).join(" AND ")} ` : "AND ?5 IS ?5 "}` +
    "ON CONFLICT(case_id, juror) DO NOTHING",
  ).bind(...args).run();
  let r;
  try {
    r = await insert(true);
  } catch (err) {
    // 0.1.2 (tercera ronda, O-D): el Worker nuevo desplegado antes que la migración 0002 (sin `votes.prefix_h`) no
    // deja la red sin votos: entra con el tope por jurado, como en 0.1.1.1, hasta que se aplique la migración
    // (SQLite: «table votes has no column named prefix_h» o «no such column: prefix_h»; D1 antepone D1_ERROR)
    if (!/(?:no such column:?|has no column named)\s*prefix_h/i.test(String(err && err.message))) throw err;
    counts = counts.slice(0, 1);
    args = args.slice(0, 5);
    r = await insert(false);
  }
  if (r.meta.changes) return json(200, { ok: true });
  if (await env.DB.prepare("SELECT 1 AS x FROM votes WHERE case_id = ?1 AND juror = ?2").bind(o.case_id, e.node)
    .first()) return json(200, { ok: true, dup: true });
  throw quota(await whichCap(env, counts, args));
}

// ── POST /network/v1/export (solo el NAS) ────────────────────────────────────
async function exportRows({ env, e }) {
  if (!HEX64.test(env.NAS_PUBKEY || "") || e.node !== env.NAS_PUBKEY) throw new HttpError(403, { error: "forbidden" });
  const { cursor, limit } = e.obj;
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > EXPORT_MAX || !isObj(cursor) ||
      Object.keys(TABLES).some((t) => !Number.isSafeInteger(cursor[t]) || cursor[t] < 0)) throw bad("payload");
  const names = Object.keys(TABLES);
  const res = await env.DB.batch(names.map((t) =>
    env.DB.prepare(`SELECT ${TABLES[t]} FROM ${t} WHERE seq > ?1 ORDER BY seq LIMIT ?2`).bind(cursor[t], limit + 1)));
  const out = { ok: true };
  const next = {};
  let more = false;
  names.forEach((t, i) => {
    let rows = res[i].results || [];
    if (rows.length > limit) {
      more = true;
      rows = rows.slice(0, limit);
    }
    out[t] = rows;
    next[t] = rows.length ? rows[rows.length - 1].seq : cursor[t];
  });
  return json(200, { ...out, cursor: next, more });
}

// ── POST /network/v1/publish (solo el NAS) y GET /vaccines/<name> ────────────
// Lo que firma la autoridad (el paquete del canal «red», los paneles, la foto de la piscina) lo sirve el Worker: así
// el NAS no acepta conexiones de nadie. El Worker no lo interpreta ni lo firma: cada receptor verifica la firma de
// dentro. `at` creciente por nombre: un sobre viejo repetido (dentro de los 300 s) no vuelve a una versión anterior.
// Los tres nombres son índices firmados; los paneles y la piscina van además en páginas network-<familia>-<1..256>.json
// (sin firmar: el índice firma el sha256 de cada una) y el feed sigue en network-<2..256>.json, firmadas. Nombre
// estricto: sin ceros a la izquierda ni nada más.
// 0.1.2 · canarios: el canal de los ecos (`canary.json`, índice firmado, y `canary-<k>.json`, sus páginas)
const INDEXES = new Set(["network.json", "network-panels.json", "network-pool.json", "canary.json"]);
const MASTER_FILES = new Set(["network-revocations.json"]);   // L3-3: solo los sube la maestra (otra ruta)
const PAGE = /^(?:network-(?:panels|pool)|canary)-(?:[1-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-6])\.json$/;
const PAGE_TTL_S = 7 * DAY; // la autoridad resube cada pocas horas lo que sigue citando: lo que pasa de 7 días, sobra
const isPublished = (name) => typeof name === "string" && (INDEXES.has(name) || FEED_PAGE.test(name) || PAGE.test(name));
const isServed = (name) => isPublished(name) || MASTER_FILES.has(name) || LOG_FILE.test(name);
const MAX_PUBLISHED = 1_900_000; // bytes; una fila de D1 admite 2 000 000
const MAX_ROW = 1_990_000;
// El cuerpo HTTP en el peor caso: JSON escapado dentro del payload (hasta ×2) y en base64 (×4/3) ≈ 5,1 MB
const MAX_PUBLISH_BODY = 6 * 1024 * 1024;
const PUBLISHED_TTL_S = 60;
const publishedMemo = new WeakMap();

async function documentOf(e) {
  const o = e.obj;
  // las páginas del canal de los ecos van por /canary/v1/publish (puede ser otro Worker: condición W2); su índice y lo
  // de la red, por aquí (X3: los hosts bajan el índice del relevo de la red y en él leen el del eco)
  const canaryPage = typeof o.name === "string" && /^canary-[0-9]+\.json$/.test(o.name);
  if (!isPublished(o.name) || canaryPage !== (e.obj.path === "/canary/v1/publish")) throw bad("name");
  if ((typeof o.body === "string") === (e.raw !== undefined) || !HEX64.test(o.sha256 || "")) throw bad("payload");
  const bytes = e.raw || new TextEncoder().encode(o.body);
  if (bytes.length > MAX_PUBLISHED) throw new HttpError(413, { error: "too large" });
  if (hex(await sha256(bytes)) !== o.sha256) throw bad("sha256");
  let parsed;
  let text;
  try {
    text = e.raw ? utf8(bytes) : o.body;
    parsed = JSON.parse(text);
  } catch {
    throw bad("body");
  }
  if (isCosigned(o.name) && isObj(parsed) && Object.hasOwn(parsed, "relay")) throw bad("body");   // esa parte la escribe el relevo
  return { parsed, text, size: bytes.length };
}

// 0.1.3 · POST /network/v1/prepare (solo el NAS): lo que se va a publicar, o una parte de sus casos, para comprobarlo en
// varias peticiones. No guarda el documento: contesta cuánto queda, y quien publica repite hasta que no quede nada.
async function prepared({ env, now, e }) {
  const { parsed } = await documentOf(e);
  if (!isCosigned(e.obj.name) || !isObj(parsed)) throw bad("name");
  const relay = await prepare(env, e.obj.name, parsed, await authorityKey(env, parsed, now), now);
  return json(200, { ok: true, name: e.obj.name, ...(relay ? { relay } : {}) });
}

async function publish({ env, now, e }) {
  const o = e.obj;
  const { parsed, text, size } = await documentOf(e);
  // 0.1.3 · segunda firma: los índices de la red salen con lo que el relevo sostiene con sus propios datos
  let body = text;
  let second = null;
  if (isCosigned(o.name) && isObj(parsed)) {
    second = await cosign(env, o.name, parsed, await authorityKey(env, parsed, now), now);
    if (second) {
      const relay = `"relay":${JSON.stringify(second.relay)}}`;
      body = /[^{]\}$/.test(text.slice(-2)) ? `${text.slice(0, -1)},${relay}` : JSON.stringify({ ...parsed, relay: second.relay });
      if (size + relay.length > MAX_ROW) throw new HttpError(413, { error: "too large" });
    }
    // `signed`: los Arx ya piden las dos firmas, así que sin la de aquí se conserva lo anterior y la autoridad repite
    if (o.signed === true && !(second && second.said.ok)) {
      throw new HttpError(503, { error: "second signature", ...(second ? { relay: second.said } : {}) });
    }
  }
  const store = env.DB.prepare(
    "INSERT INTO published (name, body, sha256, at, rx_at) VALUES (?1, ?2, ?3, ?4, ?5) " +
    "ON CONFLICT(name) DO UPDATE SET body = excluded.body, sha256 = excluded.sha256, at = excluded.at, " +
    "rx_at = excluded.rx_at WHERE excluded.at > published.at",
  ).bind(o.name, body, o.sha256, o.at, now);
  const [r] = await env.DB.batch([store, ...(second && second.add ? [second.add(o.at, o.sha256)] : [])]);
  if (!r.meta.changes) {
    const cur = await env.DB.prepare("SELECT sha256, at FROM published WHERE name = ?1").bind(o.name).first();
    if (cur && cur.at === o.at && cur.sha256 === o.sha256) return json(200, { ok: true, name: o.name, dup: true });
    throw new HttpError(409, { error: "stale" });
  }
  memoFor(env).set(o.name, { at: now, body });
  return json(200, { ok: true, name: o.name, sha256: o.sha256, ...(second ? { relay: second.said } : {}) });
}

function memoFor(env) {
  let m = publishedMemo.get(env.DB);
  if (!m) publishedMemo.set(env.DB, (m = new Map()));
  return m;
}

async function served(env, name, now) {
  const memo = memoFor(env);
  let hit = memo.get(name);
  if (!hit || now - hit.at >= PUBLISHED_TTL_S) {
    const log = LOG_FILE.exec(name);
    const row = log ? { body: await logPage(env, Number(log[1])) }
      : await env.DB.prepare("SELECT body FROM published WHERE name = ?1").bind(name).first();
    hit = { at: now, body: row ? row.body : null };
    memo.set(name, hit);
  }
  if (hit.body === null) return json(404, { error: "not found" });
  return new Response(hit.body, { status: 200, headers: { "content-type": "application/json",
    "cache-control": `public, max-age=${PUBLISHED_TTL_S}` } });
}

// ── GET /network/v1/stats (público, sin identidades) ─────────────────────────
const statsMemo = new WeakMap();

async function stats(env, now) {
  const hit = statsMemo.get(env.DB);
  // públicos y sin credenciales: la página de Arx los puede leer desde el navegador
  const headers = { "cache-control": `public, max-age=${STATS_TTL_S}`, "access-control-allow-origin": "*" };
  if (hit && now - hit.at < STATS_TTL_S) return json(200, hit.body, headers);
  const [n, r] = await env.DB.batch([
    env.DB.prepare("SELECT COUNT(*) AS nodes, COALESCE(SUM(rx_at >= ?1), 0) AS h3, COALESCE(SUM(rx_at >= ?2), 0) AS h24 " +
      "FROM nodes").bind(now - 3 * 3600, now - DAY),
    env.DB.prepare("SELECT COUNT(*) AS n FROM reports WHERE rx_at >= ?1").bind(now - DAY),
  ]);
  const a = n.results[0];
  const body = { online_3h: a.h3, online_24h: a.h24, nodes: a.nodes, reports_24h: r.results[0].n };
  statsMemo.set(env.DB, { at: now, body });
  return json(200, body, headers);
}

// ── POST /network/v1/anchor y GET /network/v1/anchor/<cadena> (0.1.2 · lim-confianza, L3-2) ─────────────────
// El ancla externa del registro de incidentes de cada Arx, desde el primer minuto. «genesis»: la pública con la que
// empieza el sello público de una cadena (pk0), la primera vez que llega y nunca más otra (409 si otra pk0 para la
// misma cadena). «checkpoint»: (seq, cabeza) de esa cadena, solo del nodo que la registró y solo hacia delante. El
// Worker no firma nada: lo que vale es la hora a la que llegó (rx_at) y que no se puede reescribir desde el servidor.
const CHAIN = /^[0-9a-f]{32}$/;
const ANCHOR_CHAINS_PER_DAY = { node: 10, prefix: 40 };
const ANCHOR_ESTABLISHED_DAYS = 7;   // revisión M6: un nodo con historia tiene su propio cupo diario de génesis
const ANCHOR_POINT_GAP_S = 600;
const ANCHOR_POINTS_SHOWN = 500;
const ANCHOR_POINTS_TTL_S = 400 * DAY;

async function anchor({ env, now, e, a }) {
  const o = e.obj;
  if (!CHAIN.test(o.chain || "") || !Number.isSafeInteger(o.seq) || o.seq < 0 || !HEX64.test(o.head || "") ||
      !["genesis", "checkpoint"].includes(o.kind)) throw bad("payload");
  if (o.kind === "genesis") {
    if (!HEX64.test(o.pk || "")) throw bad("payload");
    const cur = await env.DB.prepare("SELECT node, pk0, seq0, head0, rx_at FROM anchor_chains WHERE chain = ?1")
      .bind(o.chain).first();
    if (cur) {
      if (cur.pk0 === o.pk && cur.node === e.node && cur.seq0 === o.seq && cur.head0 === o.head) {
        return json(200, { ok: true, dup: true, rx_at: cur.rx_at });
      }
      throw new HttpError(409, { error: "conflict" });   // primero que escribe, gana
    }
    const born = await env.DB.prepare("SELECT born_at FROM nodes WHERE node = ?1").bind(e.node).first();
    const prior = await env.DB.prepare("SELECT 1 AS x FROM anchor_chains WHERE node = ?1 LIMIT 1").bind(e.node).first();
    // revisión de L3 (R10): tres cupos. Con historia (7 días); la PRIMERA cadena de un nodo (una instalación nueva: que
    // una avalancha de re-registros no le quite el sitio); y el resto (re-registros de nodos sin historia)
    const est = born && born.born_at <= now - ANCHOR_ESTABLISHED_DAYS * DAY ? 1 : (prior ? 0 : 2);
    const cap = globalCap(env, est === 1 ? "MAX_ANCHORS_DAY_EST" : est === 2 ? "MAX_ANCHORS_DAY_FIRST" : "MAX_ANCHORS_DAY");
    const r = await env.DB.prepare(
      "INSERT INTO anchor_chains (chain, node, pk0, seq0, head0, rx_at, prefix_h, est) " +
      "SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?9 WHERE " +
      `(SELECT COUNT(*) FROM anchor_chains WHERE node = ?2 AND rx_at > ?6 - ${DAY}) < ${ANCHOR_CHAINS_PER_DAY.node} ` +
      `AND (SELECT COUNT(*) FROM anchor_chains WHERE prefix_h IS ?7 AND rx_at > ?6 - ${DAY}) < ` +
      `${ANCHOR_CHAINS_PER_DAY.prefix} ` +
      `AND (SELECT COUNT(*) FROM anchor_chains WHERE est = ?9 AND rx_at > ?6 - ${DAY}) < ?8 ` +
      "ON CONFLICT(chain) DO NOTHING",
    ).bind(o.chain, e.node, o.pk, o.seq, o.head, now, a.prefix_h, cap, est).run();
    if (!r.meta.changes) {
      const again = await env.DB.prepare("SELECT 1 AS x FROM anchor_chains WHERE chain = ?1").bind(o.chain).first();
      throw again ? new HttpError(409, { error: "conflict" }) : quota("anchor");
    }
    return json(200, { ok: true, rx_at: now });
  }
  const owner = await env.DB.prepare("SELECT node, seq0 FROM anchor_chains WHERE chain = ?1").bind(o.chain).first();
  if (!owner) throw new HttpError(404, { error: "chain" });
  if (owner.node !== e.node) throw new HttpError(403, { error: "forbidden" });
  const last = await env.DB.prepare("SELECT seq, rx_at FROM anchor_points WHERE chain = ?1 ORDER BY seq DESC LIMIT 1")
    .bind(o.chain).first();
  if (o.seq < owner.seq0 || (last && o.seq <= last.seq)) throw new HttpError(409, { error: "stale" });
  if (last && now - last.rx_at < ANCHOR_POINT_GAP_S) throw new HttpError(429, { error: "too soon" });
  const r = await env.DB.prepare(
    "INSERT INTO anchor_points (chain, seq, head, rx_at) SELECT ?1, ?2, ?3, ?4 WHERE NOT EXISTS " +
    "(SELECT 1 FROM anchor_points WHERE chain = ?1 AND seq >= ?2) ON CONFLICT(chain, seq) DO NOTHING",
  ).bind(o.chain, o.seq, o.head, now).run();
  if (!r.meta.changes) throw new HttpError(409, { error: "stale" });
  return json(200, { ok: true, rx_at: now });
}

const ANCHOR_GET = /^\/network\/v1\/anchor\/([0-9a-f]{32})$/;
const ANCHOR_NODE = /^\/network\/v1\/anchor\/node\/([0-9a-f]{64})$/;

async function anchorGet(env, chain) {
  const c = await env.DB.prepare("SELECT chain, node, pk0, seq0, head0, rx_at FROM anchor_chains WHERE chain = ?1")
    .bind(chain).first();
  if (!c) return json(404, { error: "not found" });
  const pts = await env.DB.prepare(
    `SELECT seq, head, rx_at FROM anchor_points WHERE chain = ?1 ORDER BY seq DESC LIMIT ${ANCHOR_POINTS_SHOWN}`,
  ).bind(chain).all();
  return json(200, { ...c, points: (pts.results || []).reverse() }, { "cache-control": "public, max-age=60" });
}

async function anchorNode(env, node) {
  const rows = await env.DB.prepare(
    "SELECT chain, pk0, seq0, head0, rx_at FROM anchor_chains WHERE node = ?1 ORDER BY rx_at LIMIT 200",
  ).bind(node).all();
  return json(200, { node, chains: rows.results || [] }, { "cache-control": "public, max-age=60" });
}

// ── cron diario ──────────────────────────────────────────────────────────────
export async function purge(env, now) {
  const floors = Object.keys(TABLES).map((t) => env.DB.prepare(
    `INSERT INTO floors (t, v) SELECT ?1, COALESCE(MAX(seq), 0) FROM ${t} WHERE true ` +
    "ON CONFLICT(t) DO UPDATE SET v = MAX(floors.v, excluded.v)").bind(t));
  await env.DB.batch([
    ...floors,
    env.DB.prepare("DELETE FROM samples WHERE rx_at < ?1").bind(now - 3 * DAY),
    env.DB.prepare("DELETE FROM reports WHERE rx_at < ?1").bind(now - 30 * DAY),
    env.DB.prepare("DELETE FROM votes WHERE rx_at < ?1").bind(now - 30 * DAY),
    env.DB.prepare("DELETE FROM nodes WHERE rx_at < ?1").bind(now - 90 * DAY),
    // solo páginas (un índice viejo no se borra nunca); GLOB distingue mayúsculas y no tiene comodines en «-» ni «_»
    env.DB.prepare("DELETE FROM published WHERE at < ?1 AND (name GLOB 'network-panels-[1-9]*.json' " +
      "OR name GLOB 'network-pool-[1-9]*.json' OR name GLOB 'network-[1-9]*.json')").bind(now - PAGE_TTL_S),
  ]);
  try {
    // L3-2: los puntos de control viejos se van (las cadenas, su pk0 y su hora, se quedan siempre). En su lote: sin la
    // migración 0003 la tabla no existe, y eso no rompe la purga de lo demás
    await env.DB.batch([env.DB.prepare("DELETE FROM anchor_points WHERE rx_at < ?1").bind(now - ANCHOR_POINTS_TTL_S)]);
  } catch (_e) {
    // sin la migración 0003 todavía: nada que purgar
  }
  await purgeCanaries(env, now, PAGE_TTL_S); // 0.1.2 · canarios: en su lote (sin la migración 0003, no rompe esta)
  await purgeLife(env, now);
  await purgeCosign(env, now);
}

// ── rutas ────────────────────────────────────────────────────────────────────
const ROUTES = {
  "/network/v1/beat": { ctx: "arx-beat-v1", fn: beat },
  "/network/v1/report": { ctx: "arx-report-v1", fn: report },
  "/network/v1/samples": { ctx: "arx-samples-v1", fn: samples, max: MAX_SAMPLES_BODY },
  "/network/v1/case": { ctx: "arx-req-v1", fn: getCase, req: true },
  "/network/v1/vote": { ctx: "arx-vote-v1", fn: vote, signer: "juror" },
  "/network/v1/export": { ctx: "arx-req-v1", fn: exportRows, req: true, nas: true },
  "/network/v1/publish": { ctx: "arx-publish-v1", fn: publish, max: MAX_PUBLISH_BODY, nas: true },
  // 0.1.3 · como publish, con el documento detrás del sobre y no dentro: una línea con el sobre y, después, sus bytes
  "/network/v1/put": { ctx: "arx-put-v1", fn: publish, max: MAX_PUBLISHED + MAX_BODY, nas: true, req: true, raw: true },
  "/network/v1/prepare": { ctx: "arx-prepare-v1", fn: prepared, max: MAX_PUBLISHED + MAX_BODY, nas: true, req: true, raw: true },
  // 0.1.3 · la copia diaria del relevo, y ponerla en una base nueva (src/backup.js)
  "/network/v1/copy": { ctx: "arx-copy-v1", fn: copy, nas: true, req: true },
  "/network/v1/restore": { ctx: "arx-restore-v1", fn: restore, max: MAX_PUBLISH_BODY, nas: true, req: true, raw: true },
  "/network/v1/anchor": { ctx: "arx-anchor-v1", fn: anchor },
  "/network/v1/life": { ctx: "arx-life-v1", fn: life },        // 0.1.3 · llave de vida
  "/network/v1/alerts": { ctx: "arx-alerts-v1", fn: alerts },
  "/network/v1/revocations": { ctx: "arx-revocations-v1", fn: revocations, master: true },
  "/network/v1/relay-delegation": { ctx: "arx-relay-delegation-v1", fn: relayDelegation, master: true },
};
// Altas de la llave de vida por día, por prefijo y en total: una red entera se actualiza el mismo día
const lifeCaps = (env) => (a, now) => [
  { scope: "prefix", key: `life:p:${a.prefix_h || "-"}:${dayOf(now)}`, cap: PER_PREFIX_DAY.lives },
  { scope: "global", key: `life:g:${dayOf(now)}`, cap: globalCap(env, "MAX_NEW_LIVES_DAY") }];
const VACCINES = /^\/vaccines\/([a-z0-9-]+\.json)$/;

// 0.1.2 · canarios, CONDICIÓN DE DESPLIEGUE (verificación de la revisión, W2): en el plan gratuito de Workers, la cuota
// de peticiones y de D1 es de toda la cuenta, y el eco se alcanza desde lo anónimo: una inundación de la zona del eco
// dejaría sin relevo a la red. Así que el eco solo se atiende si quien despliega DECLARA cómo lo aisló:
//   · CANARY_ISOLATION = "own-account": este Worker es SOLO el del eco (otra cuenta, otra D1): las rutas de la red no
//     se atienden aquí;
//   · CANARY_ISOLATION = "paid": Workers Paid (la cuota deja de ser el límite), red y eco pueden ir juntos.
// Sin la declaración, el disparo recibe la misma respuesta de siempre y no se guarda nada, y el registro dice
// `503 deploy condition` (tools/network-worker/README.md). En el plan gratuito, red y eco nunca comparten cuenta.
export function canaryRole(env) {
  return env.CANARY_ISOLATION === "own-account" || env.CANARY_ISOLATION === "paid" ? env.CANARY_ISOLATION : null;
}

const CANARY_PUBLISH = { ctx: "arx-publish-v1", fn: publish, max: MAX_PUBLISH_BODY, nas: true };

// 0.1.2 · canarios: las rutas del eco (el registro y lo del NAS; el disparo va por el nombre, no por la ruta)
const CANARY_ROUTES = { "/canary/v1/register": canaryRegister, "/canary/v1/export": exportEchoes,
  "/canary/v1/dns": dnsEcho, "/canary/v1/tickets": postTickets, "/canary/v1/mytickets": myTickets };

// Un nombre de alguna zona del eco (CANARY_ZONES, varias: H10). Una zona que cubriera el nombre del relevo
// («adsyslabs.com» por error) la descarta zonesOf: cada latido se contestaría como un disparo.
function isCanaryHost(hostname, env) {
  return canaryLabel(hostname, zonesOf(env)) !== null;
}

export async function handle(request, env, _ctx, now = Math.floor(Date.now() / 1000)) {
  const url = new URL(request.url);
  const path = url.pathname;
  try {
    // un disparo de canario: cualquier método y ruta bajo la zona del eco; responde antes de mirar nada
    const role = canaryRole(env);
    if (isCanaryHost(url.hostname, env)) return await canaryHit(request, role ? env : { ...env, DB: null }, _ctx, now);
    if (CANARY_ROUTES[path] || path === "/canary/v1/publish") {
      if (request.method !== "POST") return json(404, { error: "not found" });
      if (!role) throw new HttpError(503, { error: "deploy condition", need: "CANARY_ISOLATION" });
      if (path === "/canary/v1/publish") {
        const body = await readBody(request, MAX_PUBLISH_BODY);
        const only = HEX64.test(env.NAS_PUBKEY || "") ? env.NAS_PUBKEY : "-";
        const e = await openEnvelope(body, env, CANARY_PUBLISH.ctx, now, "node", only);
        if (e.obj.path !== path) throw bad("path");
        return await publish({ env, now, e });
      }
      return await CANARY_ROUTES[path](request, env, now);
    }
    // un Worker solo del eco (otra cuenta) no atiende la red: así nunca comparten cuota ni D1 por descuido
    if (role === "own-account" && !(VACCINES.exec(path) && /^canary(?:-[0-9]+)?\.json$/.test(VACCINES.exec(path)[1]))) {
      return json(404, { error: "not found" });
    }
    if (path === "/reports" || path.startsWith("/reports/")) return json(410, { error: "gone: update Arx" });
    if (path === "/network/v1/stats" && request.method === "GET") return await stats(env, now);
    if (path === "/network/v1/life" && request.method === "GET") return json(200, await offers(env));
    if (request.method === "GET") {
      const an = ANCHOR_GET.exec(path);
      if (an) return await anchorGet(env, an[1]);
      const nn = ANCHOR_NODE.exec(path);
      if (nn) return await anchorNode(env, nn[1]);
    }
    const pub = VACCINES.exec(path);
    if (pub && request.method === "GET" && isServed(pub[1])) {
      const res = await served(env, pub[1], now);
      // 0.1.2 · canarios (H11): con el índice del eco, la IP desde la que lo pide cada host (la de salida de ESE
      // momento: un escáner propio desde una IP dinámica nueva ya no sale como «de fuera»). Sin caché compartida.
      if (pub[1] !== "canary.json" || res.status !== 200) return res;
      const ip = request.headers.get("CF-Connecting-IP");
      const headers = new Headers(res.headers);
      headers.set("cache-control", "private, no-store");
      if (ip && /^[0-9a-fA-F.:]{2,45}$/.test(ip)) headers.set("x-arx-you", ip);
      return new Response(res.body, { status: 200, headers });
    }
    if (path === "/network/v1/tg" && request.method === "POST") return await telegramHook(request, env, now, _ctx, json);
    if (path === "/network/v1/life/view" && request.method === "POST") {
      if (!(await allowed(env, (await attrs(request, env)).prefix_h))) throw new HttpError(429, { error: "rate" });
      return await view(request, env, now, json, bad);
    }
    const route = ROUTES[path];
    if (!route || request.method !== "POST") return json(404, { error: "not found" });
    // antes de leer el cuerpo y verificar firmas: quien abusa no gasta CPU de Ed25519
    const a = await attrs(request, env);
    if (!(await allowed(env, a.prefix_h))) throw new HttpError(429, { error: "rate" });
    const body = await readBody(request, route.max || MAX_BODY);
    // solo el NAS: con NAS_PUBKEY vacía o no válida no entra nadie
    const only = route.nas ? (HEX64.test(env.NAS_PUBKEY || "") ? env.NAS_PUBKEY : "-")
      : route.master ? (HEX64.test(env.MASTER_PUBKEY || "") ? env.MASTER_PUBKEY : "-") : null;
    const end = route.raw ? body.indexOf(10) : -1;
    if (route.raw && end < 0) throw bad("envelope");
    const e = await openEnvelope(route.raw ? body.subarray(0, end) : body, env, route.ctx, now, route.signer || "node", only);
    if (route.req && e.obj.path !== path) throw bad("path"); // una petición firmada para /case no vale en /export
    if (route.raw) e.raw = body.subarray(end + 1);
    return await route.fn({ env, now, e, a, cx: _ctx, json, bad, caps: lifeCaps(env) });
  } catch (err) {
    if (err instanceof HttpError) return json(err.status, err.body);
    return json(500, { error: "internal" });
  }
}

export const LIFE_CRON = "*/5 * * * *";

export default {
  fetch(request, env, ctx) {
    return handle(request, env, ctx);
  },
  async scheduled(controller, env) {
    if (controller.cron === LIFE_CRON) {   // cada 5 minutos: quién calla (0.1.3)
      if (canaryRole(env) !== "own-account") await sweep(env, Math.floor(controller.scheduledTime / 1000));
      return;
    }
    await purge(env, Math.floor(controller.scheduledTime / 1000));
  },
};
