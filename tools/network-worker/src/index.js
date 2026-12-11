// Red de Arx (rc11) · el Worker es solo un RELEVO: recibe sobres firmados, añade lo que solo él ve (ASN, país y prefijo
// de quien llama, y la hora de llegada) y lo guarda en D1, de donde el NAS lo exporta paginado. No sortea, no cuenta y
// no firma nada: la autoridad es el NAS. Sin dependencias; nada de cabeceras ni de `cf` va a ningún registro.

import { HEX64, HttpError, b64decode, b64encode, hex, isObj, openEnvelope, readBody, sha256, utf8 } from "./envelope.js";
import { prefixHash } from "./prefix.js";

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
const TABLES = {
  nodes: "node, x25519, env, last_at, rx_at, asn, country, prefix_h, seq",
  reports: "case_id, node, payload, sig, rx_at, asn, country, prefix_h, seq",
  votes: "case_id, juror, sealed, rx_at, seq",
  samples: "case_id, sha256, node, wraps, rx_at, seq", // sin blob: el NAS no lo necesita
};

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

// ── POST /network/v1/beat ────────────────────────────────────────────────────
async function beat({ request, env, now, e }) {
  const o = e.obj;
  if (!HEX64.test(o.x25519 || "") || typeof o.ai !== "boolean" || typeof o.participate !== "boolean" ||
      typeof o.version !== "string" || o.version.length > 32) throw bad("payload");
  const prev = await env.DB.prepare("SELECT last_at, rx_at FROM nodes WHERE node = ?1").bind(e.node).first();
  if (prev && o.at <= prev.last_at) throw new HttpError(409, { error: "replay" });
  if (prev && now - prev.rx_at < BEAT_MIN_GAP_S) throw new HttpError(429, { error: "too soon" });
  const a = await attrs(request, env);
  const r = await env.DB.prepare(
    "INSERT INTO nodes (node, x25519, env, last_at, rx_at, asn, country, prefix_h, seq) " +
    `VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ${nextSeq("nodes")}) ` +
    "ON CONFLICT(node) DO UPDATE SET x25519 = excluded.x25519, env = excluded.env, last_at = excluded.last_at, " +
    "rx_at = excluded.rx_at, asn = excluded.asn, country = excluded.country, prefix_h = excluded.prefix_h, " +
    `seq = excluded.seq WHERE excluded.last_at > nodes.last_at AND excluded.rx_at - nodes.rx_at >= ${BEAT_MIN_GAP_S}`,
  ).bind(e.node, o.x25519, e.text, o.at, now, a.asn, a.country, a.prefix_h).run();
  if (!r.meta.changes) throw new HttpError(409, { error: "replay" }); // otro latido se coló entre medias
  return json(200, { ok: true, server_time: now });
}

// ── POST /network/v1/report ──────────────────────────────────────────────────
async function report({ request, env, now, e }) {
  const o = e.obj;
  const t = o.target;
  if (!isObj(t) || t.type !== "ip" || typeof t.value !== "string" || !/^[0-9a-f.:]{1,45}$/.test(t.value)) {
    throw bad("target");
  }
  if (!Array.isArray(o.tactics) || o.tactics.length > 12 || !Array.isArray(o.timeline) || o.timeline.length > 30 ||
      !Array.isArray(o.samples) || o.samples.length > MAX_SAMPLES_PER_CASE || typeof o.kind !== "string" ||
      !isObj(o.ai)) throw bad("payload");
  const caseId = hex(await sha256(new Uint8Array([...new TextEncoder().encode("arx-case-v1"), ...e.bytes])));
  const a = await attrs(request, env);
  const r = await env.DB.prepare(
    "INSERT INTO reports (case_id, node, payload, sig, rx_at, asn, country, prefix_h, seq) " +
    `SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ${nextSeq("reports")} ` +
    `WHERE (SELECT COUNT(*) FROM reports WHERE node = ?2 AND rx_at > ?9) < ${MAX_REPORTS_PER_DAY} ` +
    "ON CONFLICT(case_id) DO NOTHING",
  ).bind(caseId, e.node, e.payload, e.sig, now, a.asn, a.country, a.prefix_h, now - DAY).run();
  if (r.meta.changes) return json(200, { ok: true, case_id: caseId });
  if (await env.DB.prepare("SELECT 1 AS x FROM reports WHERE case_id = ?1").bind(caseId).first()) {
    return json(200, { ok: true, case_id: caseId, dup: true });
  }
  throw new HttpError(429, { error: "quota" });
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

async function samples({ env, now, e }) {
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
  const r = await env.DB.prepare(
    "INSERT INTO samples (case_id, sha256, node, blob, wraps, rx_at, seq) " +
    `SELECT ?1, ?2, ?3, ?4, ?5, ?6, ${nextSeq("samples")} ` +
    `WHERE (SELECT COUNT(*) FROM samples WHERE case_id = ?1) < ${MAX_SAMPLES_PER_CASE} ` +
    "ON CONFLICT(case_id, sha256) DO NOTHING",
  ).bind(o.case_id, o.sha256, e.node, body, JSON.stringify(wraps), now).run();
  if (r.meta.changes) return json(200, { ok: true });
  if (await env.DB.prepare("SELECT 1 AS x FROM samples WHERE case_id = ?1 AND sha256 = ?2")
    .bind(o.case_id, o.sha256).first()) return json(200, { ok: true, dup: true });
  throw new HttpError(429, { error: "quota" });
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
async function vote({ env, now, e }) {
  const o = e.obj;
  if (!HEX64.test(o.case_id || "") || !VERDICTS.includes(o.verdict)) throw bad("payload");
  const r = await env.DB.prepare(
    "INSERT INTO votes (case_id, juror, sealed, rx_at, seq) " +
    `SELECT ?1, ?2, ?3, ?4, ${nextSeq("votes")} ` +
    "WHERE EXISTS (SELECT 1 FROM reports WHERE case_id = ?1) " +
    `AND (SELECT COUNT(*) FROM votes WHERE juror = ?2 AND rx_at > ?5) < ${MAX_VOTES_PER_DAY} ` +
    "ON CONFLICT(case_id, juror) DO NOTHING",
  ).bind(o.case_id, e.node, e.text, now, now - DAY).run();
  if (r.meta.changes) return json(200, { ok: true });
  if (await env.DB.prepare("SELECT 1 AS x FROM votes WHERE case_id = ?1 AND juror = ?2").bind(o.case_id, e.node)
    .first()) return json(200, { ok: true, dup: true });
  if (!(await env.DB.prepare("SELECT 1 AS x FROM reports WHERE case_id = ?1").bind(o.case_id).first())) {
    throw new HttpError(404, { error: "case" });
  }
  throw new HttpError(429, { error: "quota" });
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
  ]);
}

// ── rutas ────────────────────────────────────────────────────────────────────
const ROUTES = {
  "/network/v1/beat": { ctx: "arx-beat-v1", fn: beat },
  "/network/v1/report": { ctx: "arx-report-v1", fn: report },
  "/network/v1/samples": { ctx: "arx-samples-v1", fn: samples, max: MAX_SAMPLES_BODY },
  "/network/v1/case": { ctx: "arx-req-v1", fn: getCase, req: true },
  "/network/v1/vote": { ctx: "arx-vote-v1", fn: vote, signer: "juror" },
  "/network/v1/export": { ctx: "arx-req-v1", fn: exportRows, req: true },
};

export async function handle(request, env, _ctx, now = Math.floor(Date.now() / 1000)) {
  const path = new URL(request.url).pathname;
  try {
    if (path === "/reports" || path.startsWith("/reports/")) return json(410, { error: "gone: update Arx" });
    if (path === "/network/v1/stats" && request.method === "GET") return await stats(env, now);
    const route = ROUTES[path];
    if (!route || request.method !== "POST") return json(404, { error: "not found" });
    const body = await readBody(request, route.max || MAX_BODY);
    const e = await openEnvelope(body, env, route.ctx, now, route.signer || "node");
    if (route.req && e.obj.path !== path) throw bad("path"); // una petición firmada para /case no vale en /export
    return await route.fn({ request, env, now, e });
  } catch (err) {
    if (err instanceof HttpError) return json(err.status, err.body);
    return json(500, { error: "internal" });
  }
}

export default {
  fetch(request, env, ctx) {
    return handle(request, env, ctx);
  },
  async scheduled(controller, env) {
    await purge(env, Math.floor(controller.scheduledTime / 1000));
  },
};
