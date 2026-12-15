// 0.1.2 · canarios con eco externo (DevelopDocs/coord/0.1.2-canarios-diseno.md). Tres cosas, ninguna sabe de nodos:
//
//   · el DISPARO: cualquier petición a `[prefijo-]<token>.<CANARY_ZONE>` (un registro comodín con proxy en la zona del
//     eco). La respuesta es verosímil (un 403 de S3, un 401 de Kubernetes, de npm, de GitLab) y SALE ANTES de mirar
//     nada: la misma exista o no el token, sin oráculo por contenido ni por tiempo. Después (waitUntil): topes, tid →
//     caja, y el eco sellado para esa caja (sealbox.js). En D1 nunca hay un eco en claro;
//   · el REGISTRO de un canario: {tid, caja}, sin firma ni identidad (no da nada salvo los ecos de lo propio); la caja
//     de un tid no se cambia nunca (409 «conflict»), solo se renueva con la misma;
//   · lo del NAS: exportar los ecos sellados (cursor) e ingerir un eco DNS que vio en la analítica de la zona.

import { HEX64, HttpError, b64encode, hex, isObj, openEnvelope, readBody, sha256, unhex } from "./envelope.js";
import { prefixHash } from "./prefix.js";
import { sealTo } from "./sealbox.js";

const DAY = 86400;
export const LIMITS = {
  REG_BODY: 8 * 1024,
  REG_MAX_ITEMS: 16,           // dos consultas por canario: dentro de las 50 por invocación del plan gratuito
  TOKEN_TTL_S: 400 * DAY,
  NEW_PER_PREFIX_DAY: 64,
  MAX_TOKENS_DAY: 20000,       // global, `MAX_CANARY_TOKENS_DAY`
  HITS_PER_TID_DAY: 20,
  HITS_PER_SRC_DAY: 200,
  MAX_HITS_DAY: 5000,          // global, `MAX_CANARY_HITS_DAY`
  HIT_GAP_S: 60,               // un eco por (canario, origen) y minuto: un `aws s3 sync` no son mil ecos
  HIT_KEEP_S: 7 * DAY,
  EXPORT_MAX: 500,
  UA_MAX: 100,
  ASORG_MAX: 64,
};
const LABEL = /^(?:([a-z0-9]{1,8})-)?([0-9a-f]{32})$/;
const ZONE_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const CLIENTS = [
  ["scanner", /trufflehog|gitleaks|ggshield|gitguardian|detect-secrets|noseyparker|nosey parker|kingfisher|secret-?scan/i],
  ["aws", /aws-cli|aws-sdk|botocore|boto3|rclone|s3cmd|minio|cyberduck/i],
  ["kubectl", /kubectl|client-go|kubernetes|helm|k9s|lens/i],
  ["npm", /\bnpm\/|yarn|pnpm|\bbun\//i],
  ["git", /^git\/|jgit|libgit2|go-git/i],
  ["http", /curl|wget|python-requests|python-urllib|aiohttp|httpx|go-http-client|okhttp|node-fetch|axios|undici|powershell|libwww-perl|java\//i],
  ["browser", /mozilla\//i],
];

function json(status, body, headers = {}) {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });
}

function bad(error) {
  return new HttpError(400, { error });
}

function globalCap(env, name, def) {
  const v = Number(env[name]);
  return Number.isSafeInteger(v) && v > 0 ? v : def;
}

// Como `nextSeq` de index.js, para la tabla de los ecos (con su suelo en `floors`)
const NEXT_HIT_SEQ = "(SELECT MAX(COALESCE((SELECT MAX(seq) FROM canary_hits), 0), " +
  "COALESCE((SELECT v FROM floors WHERE t = 'canary_hits'), 0)) + 1)";

// Como `canonical` de Arx (claves ordenadas, sin espacios): el AAD y el claro tienen que ser los mismos bytes
function sortKeys(v) {
  if (Array.isArray(v)) return v.map(sortKeys);
  if (v && typeof v === "object") return Object.fromEntries(Object.keys(v).sort().map((k) => [k, sortKeys(v[k])]));
  return v;
}
export const canonical = (obj) => new TextEncoder().encode(JSON.stringify(sortKeys(obj)));

export function validZone(z) {
  if (typeof z !== "string" || z.length < 3 || z.length > 100 || z !== z.toLowerCase()) return false;
  const labels = z.split(".");
  return labels.length >= 2 && labels.every((l) => ZONE_LABEL.test(l)) && !/^[0-9]+$/.test(labels[labels.length - 1]);
}

// {prefijo, token} de un nombre de la zona del eco; token null si la etiqueta no es la de un canario
export function canaryLabel(host, zone) {
  if (!validZone(zone) || typeof host !== "string") return null;
  const h = host.toLowerCase().replace(/\.$/, "");
  if (!h.endsWith(`.${zone}`)) return null;
  const m = LABEL.exec(h.slice(0, -zone.length - 1));
  return m ? { prefix: m[1] || "", token: m[2] } : { prefix: "", token: null };
}

export async function tidOf(token) {
  return hex(await sha256(new TextEncoder().encode(`arx-canary-id-v1|${token}`)));
}

export function clientOf(ua) {
  if (!ua) return "none";
  for (const [name, re] of CLIENTS) if (re.test(ua)) return name;
  return "other";
}

const printable = (s, max) => String(s || "").replace(/[^\x20-\x7e]/g, "?").slice(0, max);

// ── la respuesta del disparo: verosímil e independiente de que el token exista ──
const K8S_PATH = /^\/(?:api|apis|version|healthz|livez|readyz|openapi)(?:\/|$)/;

export function decoyResponse(prefix, path) {
  if (K8S_PATH.test(path)) {
    return json(401, { kind: "Status", apiVersion: "v1", metadata: {}, status: "Failure", message: "Unauthorized",
      reason: "Unauthorized", code: 401 });
  }
  if (prefix === "npm") return json(401, { error: "Unable to authenticate, need: Bearer" });
  if (prefix === "git") {
    return new Response("HTTP Basic: Access denied\n", { status: 401, headers: { "content-type": "text/plain",
      "www-authenticate": 'Basic realm="GitLab"' } });
  }
  if (prefix === "db") {
    const reason = "unable to authenticate user for REST request [" + printable(path, 64) + "]";
    return json(401, { error: { root_cause: [{ type: "security_exception", reason }], type: "security_exception",
      reason }, status: 401 }, { "www-authenticate": 'Basic realm="security" charset="UTF-8"' });
  }
  return new Response('<?xml version="1.0" encoding="UTF-8"?><Error><Code>InvalidAccessKeyId</Code><Message>The AWS ' +
    "Access Key Id you provided does not exist in our records.</Message></Error>", { status: 403,
    headers: { "content-type": "application/xml" } });
}

// Quién disparó (solo para el sobre: nada de esto se guarda en claro). En lab, X-Arx-Lab-Attrs como en index.js.
async function hitAttrs(request, env) {
  let asn = request.cf?.asn;
  let country = request.cf?.country;
  let asorg = request.cf?.asOrganization;
  let ip = request.headers.get("CF-Connecting-IP");
  const lab = env.NET === "lab" ? request.headers.get("X-Arx-Lab-Attrs") : null;
  if (lab) {
    const [a, c, i] = lab.split(",").map((s) => s.trim());
    asn = /^[0-9]{1,10}$/.test(a || "") ? Number(a) : null;
    country = c;
    ip = i || null;
    asorg = null;
  }
  return {
    asn: Number.isSafeInteger(asn) ? asn : null,
    country: typeof country === "string" && /^[A-Z0-9]{2}$/.test(country) ? country : null,
    asorg: typeof asorg === "string" && asorg ? printable(asorg, LIMITS.ASORG_MAX) : null,
    ip: typeof ip === "string" && /^[0-9a-fA-F.:]{2,45}$/.test(ip) ? ip : null,
    src_h: ip && env.PREFIX_KEY ? await prefixHash(env.PREFIX_KEY, ip) : null,
  };
}

// El binding `ratelimit`, con su propio espacio de claves; roto, deja pasar (los topes de D1 siguen)
async function allowed(env, key) {
  if (!env.RL) return true;
  try {
    return (await env.RL.limit({ key })).success !== false;
  } catch {
    return true;
  }
}

function hidNew() {
  return hex(crypto.getRandomValues(new Uint8Array(16)));
}

// Guarda un eco sellado si caben los topes (en la misma sentencia que la escritura). `src`: prefijo de origen o «dns».
async function storeEcho(env, now, tid, src, plainFields, eph = null) {
  const row = await env.DB.prepare("SELECT box FROM canary_tokens WHERE tid = ?1 AND exp_at > ?2").bind(tid, now).first();
  if (!row || !HEX64.test(row.box)) return false;
  const maxDay = globalCap(env, "MAX_CANARY_HITS_DAY", LIMITS.MAX_HITS_DAY);
  const caps = "(SELECT COUNT(*) FROM canary_hits WHERE tid = ?1 AND rx_at > ?6) < " + LIMITS.HITS_PER_TID_DAY +
    " AND (SELECT COUNT(*) FROM canary_hits WHERE src_h IS ?5 AND rx_at > ?6) < " + LIMITS.HITS_PER_SRC_DAY +
    " AND (SELECT COUNT(*) FROM canary_hits WHERE rx_at > ?6) < ?7" +
    " AND NOT EXISTS (SELECT 1 FROM canary_hits WHERE tid = ?1 AND src_h IS ?5 AND rx_at > ?4 - " + LIMITS.HIT_GAP_S + ")";
  // antes de sellar (la CPU del sello no se gasta en lo que no va a caber); la escritura lo vuelve a mirar
  const pre = await env.DB.prepare(`SELECT 1 AS ok WHERE ${caps}`)
    .bind(tid, null, null, now, src, now - DAY, maxDay).first();
  if (!pre) return false;
  const hid = hidNew();
  const plain = { ctx: "arx-canary-echo-v1", v: 1, net: env.NET, tid, hid, ...plainFields };
  let sealed;
  try {
    sealed = b64encode(await sealTo(unhex(row.box), canonical(plain),
      canonical({ ctx: "arx-canary-echo-v1", net: env.NET, tid, hid }), eph));
  } catch {
    return false; // una caja de orden pequeño: nadie recibe nada (un sello para ella lo abriría cualquiera)
  }
  const r = await env.DB.prepare(
    `INSERT INTO canary_hits (tid, hid, sealed, rx_at, src_h, seq) SELECT ?1, ?2, ?3, ?4, ?5, ${NEXT_HIT_SEQ} ` +
    `WHERE ${caps}`,
  ).bind(tid, hid, sealed, now, src, now - DAY, maxDay).run();
  return Boolean(r.meta.changes);
}

async function recordHit(request, env, now, token, path) {
  const a = await hitAttrs(request, env);
  if (!(await allowed(env, `c:${a.src_h || "none"}`))) return false;
  const ua = request.headers.get("user-agent") || "";
  const method = /^[A-Z]{1,10}$/.test(request.method) ? request.method : "OTHER";
  const fields = { at: now, via: "http", client: clientOf(ua), method,
    ...(ua ? { ua: printable(ua, LIMITS.UA_MAX) } : {}),
    ...(a.asn !== null ? { asn: a.asn } : {}), ...(a.asorg ? { asorg: a.asorg } : {}),
    ...(a.country ? { country: a.country } : {}), ...(a.ip ? { ip: a.ip } : {}) };
  void path; // la ruta no viaja: no hace falta para la historia y podría llevar datos de quien dispara
  return storeEcho(env, now, await tidOf(token), a.src_h, fields);
}

// ── el disparo ───────────────────────────────────────────────────────────────
export async function canaryHit(request, env, ctx, now) {
  const url = new URL(request.url);
  const lab = canaryLabel(url.hostname, env.CANARY_ZONE);
  const resp = decoyResponse(lab ? lab.prefix : "", url.pathname);
  if (lab && lab.token && env.DB) {
    const work = recordHit(request, env, now, lab.token, url.pathname).catch(() => false);
    if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(work);
    else await work;
  }
  return resp;
}

// ── POST /canary/v1/register ─────────────────────────────────────────────────
export async function register(request, env, now) {
  const ip = env.NET === "lab" && request.headers.get("X-Arx-Lab-Attrs")
    ? (request.headers.get("X-Arx-Lab-Attrs").split(",")[2] || "").trim() || null
    : request.headers.get("CF-Connecting-IP");
  const prefixH = ip && env.PREFIX_KEY ? await prefixHash(env.PREFIX_KEY, ip) : null;
  if (!env.PREFIX_KEY) throw new HttpError(503, { error: "config" });
  if (!(await allowed(env, `r:${prefixH || "none"}`))) throw new HttpError(429, { error: "rate" });
  let o;
  try {
    o = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(await readBody(request, LIMITS.REG_BODY)));
  } catch (err) {
    if (err instanceof HttpError) throw err;
    throw bad("body");
  }
  if (!isObj(o) || o.ctx !== "arx-canary-reg-v1" || o.net !== env.NET || !Array.isArray(o.items) ||
      o.items.length < 1 || o.items.length > LIMITS.REG_MAX_ITEMS) throw bad("payload");
  const items = [];
  const seen = new Set();
  for (const it of o.items) {
    if (!isObj(it) || !HEX64.test(it.tid || "") || !HEX64.test(it.box || "") || /^0+$/.test(it.box) ||
        seen.has(it.tid)) throw bad("items");
    seen.add(it.tid);
    items.push({ tid: it.tid, box: it.box });
  }
  const exp = now + LIMITS.TOKEN_TTL_S;
  const maxDay = globalCap(env, "MAX_CANARY_TOKENS_DAY", LIMITS.MAX_TOKENS_DAY);
  const stmts = [];
  for (const it of items) {
    // renovar (misma caja) nunca lo frena el tope de altas; un alta nueva, sí
    stmts.push(env.DB.prepare("UPDATE canary_tokens SET exp_at = MAX(exp_at, ?3) WHERE tid = ?1 AND box = ?2")
      .bind(it.tid, it.box, exp));
    stmts.push(env.DB.prepare(
      "INSERT INTO canary_tokens (tid, box, exp_at, born_at, born_prefix) SELECT ?1, ?2, ?3, ?4, ?5 " +
      `WHERE (SELECT COUNT(*) FROM canary_tokens WHERE born_prefix IS ?5 AND born_at > ?6) < ${LIMITS.NEW_PER_PREFIX_DAY} ` +
      "AND (SELECT COUNT(*) FROM canary_tokens WHERE born_at > ?6) < ?7 " +
      "ON CONFLICT(tid) DO NOTHING",
    ).bind(it.tid, it.box, exp, now, prefixH, now - DAY, maxDay));
  }
  await env.DB.batch(stmts);
  const rows = (await env.DB.prepare(`SELECT tid, box FROM canary_tokens WHERE tid IN (${items.map((_, i) => `?${i + 1}`)
    .join(", ")})`).bind(...items.map((i) => i.tid)).all()).results;
  const have = new Map(rows.map((r) => [r.tid, r.box]));
  return json(200, { ok: true, server_time: now, exp_at: exp, ...(ip ? { you: ip } : {}),
    items: items.map((it) => ({ tid: it.tid,
      status: !have.has(it.tid) ? "quota" : have.get(it.tid) === it.box ? "ok" : "conflict" })) });
}

// ── POST /canary/v1/export (solo el NAS) ─────────────────────────────────────
export async function exportEchoes(request, env, now) {
  if (!HEX64.test(env.NAS_PUBKEY || "")) throw new HttpError(403, { error: "forbidden" });
  const e = await openEnvelope(await readBody(request, 16 * 1024), env, "arx-req-v1", now, "node", env.NAS_PUBKEY);
  if (e.obj.path !== "/canary/v1/export") throw bad("path");
  const { cursor, limit } = e.obj;
  if (!Number.isSafeInteger(cursor) || cursor < 0 || !Number.isSafeInteger(limit) || limit < 1 ||
      limit > LIMITS.EXPORT_MAX) throw bad("payload");
  let rows = (await env.DB.prepare("SELECT tid, hid, sealed, rx_at, seq FROM canary_hits WHERE seq > ?1 ORDER BY seq " +
    "LIMIT ?2").bind(cursor, limit + 1).all()).results || [];
  const more = rows.length > limit;
  rows = rows.slice(0, limit);
  return json(200, { ok: true, echoes: rows, cursor: rows.length ? rows[rows.length - 1].seq : cursor, more });
}

// ── POST /canary/v1/dns (solo el NAS): un eco DNS de la analítica de la zona ─
export async function dnsEcho(request, env, now) {
  if (!HEX64.test(env.NAS_PUBKEY || "")) throw new HttpError(403, { error: "forbidden" });
  const e = await openEnvelope(await readBody(request, 4 * 1024), env, "arx-canary-dns-v1", now, "node",
    env.NAS_PUBKEY);
  const o = e.obj;
  if (!HEX64.test(o.tid || "") || !Number.isSafeInteger(o.seen) || o.seen > now + 300 || o.seen < now - DAY ||
      (o.qtype !== undefined && !/^[A-Z0-9]{1,10}$/.test(o.qtype)) ||
      (o.colo !== undefined && !/^[A-Z]{3,4}$/.test(o.colo))) throw bad("payload");
  const fields = { at: o.seen, via: "dns", client: "dns", ...(o.qtype ? { qtype: o.qtype } : {}),
    ...(o.colo ? { colo: o.colo } : {}) };
  return json(200, { ok: true, stored: await storeEcho(env, now, o.tid, "dns", fields) });
}

// ── purga diaria (aparte: sin la migración 0003, la de la red sigue funcionando) ──
export async function purgeCanaries(env, now, pageTtl) {
  try {
    await env.DB.batch([
      env.DB.prepare("INSERT INTO floors (t, v) SELECT 'canary_hits', COALESCE(MAX(seq), 0) FROM canary_hits WHERE true " +
        "ON CONFLICT(t) DO UPDATE SET v = MAX(floors.v, excluded.v)"),
      env.DB.prepare("DELETE FROM canary_hits WHERE rx_at < ?1").bind(now - LIMITS.HIT_KEEP_S),
      env.DB.prepare("DELETE FROM canary_tokens WHERE exp_at < ?1").bind(now),
      // lo que solo servía para los topes del día, fuera a las 24 h
      env.DB.prepare("UPDATE canary_tokens SET born_prefix = NULL WHERE born_at < ?1 AND born_prefix IS NOT NULL")
        .bind(now - DAY),
      env.DB.prepare("UPDATE canary_hits SET src_h = NULL WHERE rx_at < ?1 AND src_h IS NOT NULL AND src_h != 'dns'")
        .bind(now - DAY),
      env.DB.prepare("DELETE FROM published WHERE at < ?1 AND name GLOB 'canary-[1-9]*.json'").bind(now - pageTtl),
    ]);
    return true;
  } catch {
    return false;
  }
}

export const _test = { storeEcho, hidNew };
