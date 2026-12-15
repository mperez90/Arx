// 0.1.2 · canarios con eco externo (DevelopDocs/coord/0.1.2-canarios-diseno.md), protocolo v2 tras la revisión de la
// pista. Ninguna parte sabe de nodos:
//
//   · el DISPARO: cualquier petición a `[prefijo-]<token>.<zona>` con la zona en CANARY_ZONES (un comodín con proxy en
//     cada zona del eco). La respuesta es verosímil y SALE ANTES de mirar nada: la misma exista o no el token. Después
//     (waitUntil): el tid primero (un token que no existe no gasta ningún limitador ni cupo de nadie: H2), los TRES
//     primeros ecos de cada canario en 24 h van siempre, y solo desde el cuarto cuentan el limitador, el cupo por origen
//     y el global (contadores O(1): H4). Lo descartado se cuenta y se publica. En D1 nunca hay un eco en claro;
//   · el REGISTRO: {r, caja}. El Worker deriva de r el token (lo que va en el fichero), el tid (lo que verá en un
//     disparo) y el pubid (lo que se publica). Quien tiene el fichero solo tiene el token: no puede registrarlo ni
//     reconocer su eco en el canal (H1, R2). Un alta nueva cuesta una prueba de trabajo por canario (R1);
//   · lo del NAS: exportar los ecos sellados y los descartes, e ingerir en lote los ecos DNS de la analítica (H14).

import { HEX64, HttpError, b64decode, b64encode, hex, isObj, openEnvelope, readBody, sha256, unhex } from "./envelope.js";
import { prefixHash } from "./prefix.js";
import { sealTo } from "./sealbox.js";
import { DAY, dayOf, take } from "./counters.js";

export const LIMITS = {
  REG_BODY: 8 * 1024,
  REG_MAX_ITEMS: 8,            // hasta 5 consultas por alta (8 × 5 + 1 = 41): dentro de las 50 por invocación del plan gratuito
  TOKEN_TTL_DAYS: 400,
  NEW_PER_PREFIX_DAY: 64,
  MAX_TOKENS_DAY: 20000,       // global, `MAX_CANARY_TOKENS_DAY`
  GUARANTEED: 3,               // los primeros ecos de cada canario en 24 h: sin limitador ni cupo de nadie (H2)
  HITS_PER_TID_DAY: 20,
  HITS_PER_SRC_DAY: 200,
  MAX_HITS_DAY: 5000,          // global, `MAX_CANARY_HITS_DAY`
  HIT_GAP_S: 60,               // desde el cuarto: un eco por (canario, origen) y minuto
  HIT_KEEP_S: 7 * DAY,
  EXPORT_MAX: 500,
  UA_MAX: 100,
  ASORG_MAX: 64,
  POW_BITS: 20,                // `CANARY_POW_BITS` (0-28): ~1 M de SHA-256 por canario nuevo
  DNS_MAX_ITEMS: 500,
  MAX_TICKET_TOKENS_DAY: 50000, // altas con ticket (R1), global: `MAX_CANARY_TICKET_TOKENS_DAY`
  WEEK: 7 * DAY,
  TICKET_WEEKS: 4,             // W3: un ticket vale la semana que lleva dentro y las 3 siguientes
  TICKET_SPENT_WEEKS: 5,       // y su gasto se recuerda una semana más de lo que vale
  TICKETS_PER_POST: 200,
  DNS_SEALS_PER_CALL: 3,       // sellar cuesta ~2,5 ms: el resto del lote, en la llamada siguiente (`done`)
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
const enc = new TextEncoder();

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

const NEXT_HIT_SEQ = "(SELECT MAX(COALESCE((SELECT MAX(seq) FROM canary_hits), 0), " +
  "COALESCE((SELECT v FROM floors WHERE t = 'canary_hits'), 0)) + 1)";

function sortKeys(v) {
  if (Array.isArray(v)) return v.map(sortKeys);
  if (v && typeof v === "object") return Object.fromEntries(Object.keys(v).sort().map((k) => [k, sortKeys(v[k])]));
  return v;
}
export const canonical = (obj) => enc.encode(JSON.stringify(sortKeys(obj)));

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export function validZone(z) {
  if (typeof z !== "string" || z.length < 3 || z.length > 100 || z !== z.toLowerCase()) return false;
  const labels = z.split(".");
  return labels.length >= 2 && labels.every((l) => ZONE_LABEL.test(l)) && !/^[0-9]+$/.test(labels[labels.length - 1]);
}

// La zona del eco nunca puede cubrir el nombre del relevo (con «adsyslabs.com» por error, cada latido se contestaría
// como un disparo): así configurada, se ignora.
export const OWN_HOST = "telemetry.adsyslabs.com";

// Las zonas del eco (H10: varias; un cambio de zona añade la nueva y mantiene las viejas mientras queden cebos)
export function zonesOf(env) {
  const raw = [env.CANARY_ZONES, env.CANARY_ZONE].filter((x) => typeof x === "string").join(",");
  return [...new Set(raw.split(",").map((z) => z.trim()).filter((z) => validZone(z) && OWN_HOST !== z &&
    !OWN_HOST.endsWith(`.${z}`)))];
}

// {prefijo, token, zona} de un nombre de alguna zona del eco; null si no es de ninguna
export function canaryLabel(host, zones) {
  if (typeof host !== "string") return null;
  const h = host.toLowerCase().replace(/\.$/, "");
  for (const zone of Array.isArray(zones) ? zones : [zones]) {
    if (!validZone(zone) || !h.endsWith(`.${zone}`)) continue;
    const m = LABEL.exec(h.slice(0, -zone.length - 1));
    return m ? { prefix: m[1] || "", token: m[2], zone } : { prefix: "", token: null, zone };
  }
  return null;
}

export async function tidOf(token) {
  return hex(await sha256(enc.encode(`arx-canary-id-v1|${token}`)));
}

// De r (32 bytes, solo lo sabe el host): el token del fichero, el tid y el pubid (vectores: tests/vectors/canary.json)
export async function derive(r) {
  const token = hex((await sha256(concat(enc.encode("arx-canary-token-v2|"), r))).slice(0, 16));
  return { token, tid: await tidOf(token), pubid: hex(await sha256(concat(enc.encode("arx-canary-pub-v1|"), r))) };
}

function leadingZeroBits(b) {
  let n = 0;
  for (const x of b) {
    if (x === 0) {
      n += 8;
      continue;
    }
    return n + Math.clz32(x) - 24;
  }
  return n;
}

// R1: la prueba de trabajo de un alta: SHA-256("arx-canary-pow-v1|" ‖ r ‖ nonce de 8 bytes) con `bits` ceros delante
export async function powOk(r, nonceHex, bits) {
  if (bits <= 0) return true;
  if (typeof nonceHex !== "string" || !/^[0-9a-f]{16}$/.test(nonceHex)) return false;
  return leadingZeroBits(await sha256(concat(enc.encode("arx-canary-pow-v1|"), r, unhex(nonceHex)))) >= bits;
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

// Quién disparó (solo para el sobre). En lab, X-Arx-Lab-Attrs como en index.js.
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

// Un eco (verificación de la revisión, W1): NINGUNA escritura en D1 antes de saber que se guarda. El canario primero
// (un token inventado no gasta nada de nadie); cuántos ecos suyos hay en 24 h se LEE de sus filas (como mucho
// HITS_PER_TID_DAY: lectura acotada). Los GUARANTEED primeros se guardan siempre, sin limitador. Desde ahí: el limitador
// (fuera de D1), y solo si es un origen nuevo para ese canario, dentro de su tope, del tope del origen y del global
// (contadores LEÍDOS), se guarda: la fila y la suma de los dos contadores. Lo que no, cuenta como descarte, con su
// propio tope (DROP_COUNT_MAX escrituras por canario y día): 500 disparos de un tid son ≤ 13 escrituras.
const DROP_COUNT_MAX = 10;
const hourFloor = (t) => t - (t % 3600);

async function readCounter(env, key) {
  const r = await env.DB.prepare("SELECT n FROM counters WHERE k = ?1").bind(key).first();
  return r ? r.n : 0;
}

async function storeEcho(env, now, tid, src, plainFields, { limiter = true, eph = null } = {}) {
  const day = dayOf(now);
  const row = await env.DB.prepare("SELECT pubid, box FROM canary_tokens WHERE tid = ?1 AND exp_day >= ?2")
    .bind(tid, day).first();
  if (!row || !HEX64.test(row.box) || !HEX64.test(row.pubid)) return "unknown";
  let used;
  try {
    used = (await env.DB.prepare("SELECT COUNT(*) AS n FROM canary_hits WHERE pubid = ?1 AND rx_at >= ?2")
      .bind(row.pubid, hourFloor(now - DAY)).first()).n;
  } catch {
    return "unknown";   // sin la migración 0004: nada se guarda
  }
  const srcKey = src || "-";
  const extra = used >= LIMITS.GUARANTEED;
  if (extra) {
    const drop = async (why) => {
      await take(env, `cdrop:${day}:${row.pubid}`, DROP_COUNT_MAX, now, 8 * DAY);
      return why;
    };
    if (used >= LIMITS.HITS_PER_TID_DAY) return drop("tid");
    if (limiter && !(await allowed(env, `c:${srcKey}`))) return drop("rate");
    if (await env.DB.prepare("SELECT 1 AS x FROM canary_hits WHERE pubid = ?1 AND src_h IS ?2 AND rx_at >= ?3")
      .bind(row.pubid, src || null, hourFloor(now - DAY)).first()) return drop("seen");   // ese origen ya está contado
    if ((await readCounter(env, `csrc:${srcKey}:${day}`)) >= LIMITS.HITS_PER_SRC_DAY) return drop("src");
    if ((await readCounter(env, `cglob:${day}`)) >= globalCap(env, "MAX_CANARY_HITS_DAY", LIMITS.MAX_HITS_DAY)) {
      return drop("global");
    }
  }
  const hid = hidNew();
  const plain = { ctx: "arx-canary-echo-v2", v: 2, net: env.NET, pubid: row.pubid, hid, ...plainFields };
  let sealed;
  try {
    sealed = b64encode(await sealTo(unhex(row.box), canonical(plain),
      canonical({ ctx: "arx-canary-echo-v2", net: env.NET, pubid: row.pubid, hid }), eph));
  } catch {
    return "box"; // una caja de orden pequeño: un sello para ella lo abriría cualquiera
  }
  await env.DB.prepare(`INSERT INTO canary_hits (pubid, hid, sealed, rx_at, src_h, seq) SELECT ?1, ?2, ?3, ?4, ?5, ` +
    NEXT_HIT_SEQ).bind(row.pubid, hid, sealed, hourFloor(now), src || null).run();
  if (extra) {
    await take(env, `csrc:${srcKey}:${day}`, Number.MAX_SAFE_INTEGER, now);
    await take(env, `cglob:${day}`, Number.MAX_SAFE_INTEGER, now);
  }
  return "stored";
}

async function recordHit(request, env, now, token) {
  const a = await hitAttrs(request, env);
  const ua = request.headers.get("user-agent") || "";
  const method = /^[A-Z]{1,10}$/.test(request.method) ? request.method : "OTHER";
  const fields = { at: now, via: "http", client: clientOf(ua), method,
    ...(ua ? { ua: printable(ua, LIMITS.UA_MAX) } : {}),
    ...(a.asn !== null ? { asn: a.asn } : {}), ...(a.asorg ? { asorg: a.asorg } : {}),
    ...(a.country ? { country: a.country } : {}), ...(a.ip ? { ip: a.ip } : {}) };
  return storeEcho(env, now, await tidOf(token), a.src_h, fields);
}

// ── el disparo ───────────────────────────────────────────────────────────────
export async function canaryHit(request, env, ctx, now) {
  const url = new URL(request.url);
  const lab = canaryLabel(url.hostname, zonesOf(env));
  const resp = decoyResponse(lab ? lab.prefix : "", url.pathname);
  if (lab && lab.token && env.DB) {
    const work = recordHit(request, env, now, lab.token).catch(() => "error");
    if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(work);
    else await work;
  }
  return resp;
}

// R1: un ticket ciego (RFC 9474): firma RSA-PSS SHA-384 (sal 48) de la autoridad sobre un mensaje que ella no vio.
// La pública, en CANARY_TICKET_JWK (JWK). Sin ella, los tickets no valen y queda la prueba de trabajo.
const ticketKeys = new WeakMap();
// W3: el mensaje lleva su semana (prefijo aleatorio de 32 bytes ‖ "arx-ticket-v1|<semana>|<32 hex>"): vale esa semana y
// las 3 siguientes; su gasto se recuerda TICKET_SPENT_WEEKS semanas desde ella. La semana (null si no vale ahora).
const TICKET_BODY = /^arx-ticket-v1\|([0-9]{1,6})\|[0-9a-f]{32}$/;
function ticketWeek(msg, now) {
  let m;
  try {
    m = TICKET_BODY.exec(new TextDecoder("utf-8", { fatal: true }).decode(msg.subarray(32)));
  } catch {
    return null;
  }
  if (!m) return null;
  const w = Number(m[1]);
  const cur = Math.floor(now / LIMITS.WEEK);
  return w <= cur && w > cur - LIMITS.TICKET_WEEKS ? w : null;
}

async function ticketOk(env, t, now) {
  if (!isObj(t) || typeof t.msg !== "string" || typeof t.sig !== "string" || !env.CANARY_TICKET_JWK) return false;
  const msg = b64decode(t.msg);
  const sig = b64decode(t.sig);
  if (!msg || !sig || msg.length < 33 || msg.length > 512 || sig.length < 256 || sig.length > 512) return false;
  if (ticketWeek(msg, now) === null) return false;
  try {
    let key = ticketKeys.get(env);
    if (!key) {
      const j = JSON.parse(env.CANARY_TICKET_JWK);
      key = await crypto.subtle.importKey("jwk", { kty: "RSA", n: j.n, e: j.e, alg: "PS384", ext: true },
        { name: "RSA-PSS", hash: "SHA-384" }, false, ["verify"]);
      ticketKeys.set(env, key);
    }
    return await crypto.subtle.verify({ name: "RSA-PSS", saltLength: 48 }, key, sig, msg);
  } catch {
    return false;
  }
}

// ── POST /canary/v1/register ─────────────────────────────────────────────────
export async function register(request, env, now) {
  const ip = env.NET === "lab" && request.headers.get("X-Arx-Lab-Attrs")
    ? (request.headers.get("X-Arx-Lab-Attrs").split(",")[2] || "").trim() || null
    : request.headers.get("CF-Connecting-IP");
  if (!env.PREFIX_KEY) throw new HttpError(503, { error: "config" });
  const prefixH = ip ? await prefixHash(env.PREFIX_KEY, ip) : null;
  if (!(await allowed(env, `r:${prefixH || "none"}`))) throw new HttpError(429, { error: "rate" });
  let o;
  try {
    o = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(await readBody(request, LIMITS.REG_BODY)));
  } catch (err) {
    if (err instanceof HttpError) throw err;
    throw bad("body");
  }
  if (!isObj(o) || o.ctx !== "arx-canary-reg-v2" || o.net !== env.NET || !Array.isArray(o.items) ||
      o.items.length < 1 || o.items.length > LIMITS.REG_MAX_ITEMS) throw bad("payload");
  const items = [];
  const seen = new Set();
  for (const it of o.items) {
    if (!isObj(it) || !HEX64.test(it.r || "") || !HEX64.test(it.box || "") || /^0+$/.test(it.box) || seen.has(it.r) ||
        (it.pow !== undefined && typeof it.pow !== "string") || (it.ticket !== undefined && !isObj(it.ticket))) {
      throw bad("items");
    }
    seen.add(it.r);
    items.push({ ...(await derive(unhex(it.r))), r: unhex(it.r), box: it.box, pow: it.pow, ticket: it.ticket });
  }
  const day = dayOf(now);
  const powBits = Math.max(0, Math.min(28, Number.isSafeInteger(Number(env.CANARY_POW_BITS))
    ? Number(env.CANARY_POW_BITS) : LIMITS.POW_BITS));
  const maxDay = globalCap(env, "MAX_CANARY_TOKENS_DAY", LIMITS.MAX_TOKENS_DAY);
  const out = [];
  for (const it of items) {
    const cur = await env.DB.prepare("SELECT box FROM canary_tokens WHERE tid = ?1").bind(it.tid).first();
    if (cur) {
      if (cur.box !== it.box) {
        out.push({ pubid: it.pubid, status: "conflict" });   // solo quien sabe r llega aquí: el estado del host se filtró
        continue;
      }
      // renovar no gasta cupo ni trabajo; la fecha, al día (H7)
      await env.DB.prepare("UPDATE canary_tokens SET exp_day = MAX(exp_day, ?2) WHERE tid = ?1")
        .bind(it.tid, day + LIMITS.TOKEN_TTL_DAYS).run();
      out.push({ pubid: it.pubid, status: "ok" });
      continue;
    }
    // R1: con un ticket de la autoridad (un nodo de la red lo pidió, sin saberse cuál), ni trabajo ni tope por prefijo;
    // sin él, la prueba de trabajo y los topes de siempre. Un ticket se gasta una vez.
    let p, g;
    if (it.ticket !== undefined) {
      if (!(await ticketOk(env, it.ticket, now))) {
        out.push({ pubid: it.pubid, status: "ticket" });
        continue;
      }
      // W4: el cupo global se mira ANTES de gastar el ticket (lleno: «quota» y el ticket sigue valiendo)
      const tcap = globalCap(env, "MAX_CANARY_TICKET_TOKENS_DAY", LIMITS.MAX_TICKET_TOKENS_DAY);
      const used = await env.DB.prepare("SELECT n FROM counters WHERE k = ?1").bind(`creg:gt:${day}`).first();
      if (used && used.n >= tcap) {
        out.push({ pubid: it.pubid, status: "quota" });
        continue;
      }
      const msg = b64decode(it.ticket.msg);
      const spentKey = `ctk:${hex(await sha256(msg))}`;
      const until = (ticketWeek(msg, now) + LIMITS.TICKET_SPENT_WEEKS) * LIMITS.WEEK;
      const spent = await take(env, spentKey, 1, now, Math.max(LIMITS.WEEK, until - now));
      if (spent === null) {
        out.push({ pubid: it.pubid, status: "ticket" });
        continue;
      }
      p = spent;
      g = spent === undefined ? undefined : await take(env, `creg:gt:${day}`, tcap, now);
      if (g === null) {   // otro se llevó el último hueco entre medias: el ticket no se pierde
        await env.DB.prepare("DELETE FROM counters WHERE k = ?1").bind(spentKey).run();
      }
    } else {
      if (!(await powOk(it.r, it.pow, powBits))) {
        out.push({ pubid: it.pubid, status: "work", bits: powBits });
        continue;
      }
      p = await take(env, `creg:p:${prefixH || "-"}:${day}`, LIMITS.NEW_PER_PREFIX_DAY, now);
      g = p === null || p === undefined ? p : await take(env, `creg:g:${day}`, maxDay, now);
    }
    if (p === undefined || g === undefined) throw new HttpError(503, { error: "migration" });
    if (p === null || g === null) {
      out.push({ pubid: it.pubid, status: "quota" });
      continue;
    }
    const r = await env.DB.prepare("INSERT INTO canary_tokens (tid, pubid, box, exp_day, born_day) VALUES " +
      "(?1, ?2, ?3, ?4, ?5) ON CONFLICT DO NOTHING").bind(it.tid, it.pubid, it.box, day + LIMITS.TOKEN_TTL_DAYS, day)
      .run();
    out.push({ pubid: it.pubid, status: r.meta.changes ? "ok" : "conflict" });
  }
  return json(200, { ok: true, server_time: now, pow_bits: powBits, ...(ip ? { you: ip } : {}), items: out });
}

// ── POST /canary/v1/export (solo el NAS): ecos sellados por cursor y los descartes de los dos últimos días ──
export async function exportEchoes(request, env, now) {
  if (!HEX64.test(env.NAS_PUBKEY || "")) throw new HttpError(403, { error: "forbidden" });
  const e = await openEnvelope(await readBody(request, 16 * 1024), env, "arx-req-v1", now, "node", env.NAS_PUBKEY);
  if (e.obj.path !== "/canary/v1/export") throw bad("path");
  const { cursor, limit } = e.obj;
  if (!Number.isSafeInteger(cursor) || cursor < 0 || !Number.isSafeInteger(limit) || limit < 1 ||
      limit > LIMITS.EXPORT_MAX) throw bad("payload");
  let rows = (await env.DB.prepare("SELECT pubid, hid, sealed, rx_at, seq FROM canary_hits WHERE seq > ?1 ORDER BY seq " +
    "LIMIT ?2").bind(cursor, limit + 1).all()).results || [];
  const more = rows.length > limit;
  rows = rows.slice(0, limit);
  // B3: los descartes de ayer y hoy, por rango de la clave (día delante) y paginados con `drops_after`
  const day = dayOf(now);
  const after = typeof e.obj.drops_after === "string" && /^cdrop:[0-9]+:[0-9a-f]{64}$/.test(e.obj.drops_after)
    ? e.obj.drops_after : `cdrop:${day - 1}:`;
  const rs = (await env.DB.prepare("SELECT k, n FROM counters WHERE k > ?1 AND k < ?2 ORDER BY k LIMIT 1001")
    .bind(after, `cdrop:${day}:~`).all()).results || [];
  const drops = [];
  for (const r of rs.slice(0, 1000)) {
    const m = /^cdrop:([0-9]+):([0-9a-f]{64})$/.exec(r.k);
    if (m) drops.push({ pubid: m[2], day: Number(m[1]), n: r.n });
  }
  const dropsMore = rs.length > 1000;
  return json(200, { ok: true, echoes: rows, cursor: rows.length ? rows[rows.length - 1].seq : cursor, more, drops,
    ...(dropsMore ? { drops_after: rs[999].k } : {}) });
}

// ── POST /canary/v1/dns (solo el NAS): un LOTE firmado de ecos DNS de la analítica de la zona (H14) ──
// Sin un origen compartido: cada tid con su garantía y su tope, como un disparo HTTP. Como mucho DNS_SEALS_PER_CALL
// sellos por llamada (CPU); `done` dice cuántos ítems se trataron, y el NAS manda el resto en la siguiente.
export async function dnsEcho(request, env, now) {
  if (!HEX64.test(env.NAS_PUBKEY || "")) throw new HttpError(403, { error: "forbidden" });
  const e = await openEnvelope(await readBody(request, 96 * 1024), env, "arx-canary-dns-v2", now, "node",
    env.NAS_PUBKEY);
  const items = e.obj.items;
  if (!Array.isArray(items) || items.length < 1 || items.length > LIMITS.DNS_MAX_ITEMS) throw bad("payload");
  for (const it of items) {
    if (!isObj(it) || !HEX64.test(it.tid || "") || !Number.isSafeInteger(it.seen) || it.seen > now + 300 ||
        it.seen < now - DAY || (it.qtype !== undefined && !/^[A-Z0-9]{1,10}$/.test(it.qtype)) ||
        (it.colo !== undefined && !/^[A-Z]{3,4}$/.test(it.colo))) throw bad("items");
  }
  let done = 0, sealed = 0, stored = 0;
  for (const it of items) {
    if (sealed >= LIMITS.DNS_SEALS_PER_CALL) break;
    const fields = { at: it.seen, via: "dns", client: "dns", ...(it.qtype ? { qtype: it.qtype } : {}),
      ...(it.colo ? { colo: it.colo } : {}) };
    const r = await storeEcho(env, now, it.tid, `dns:${it.tid}`, fields, { limiter: false });
    if (r === "stored" || r === "box") sealed += 1;
    if (r === "stored") stored += 1;
    done += 1;
  }
  return json(200, { ok: true, done, stored });
}

// ── R1: la autoridad deja las firmas ciegas; cada nodo recoge las suyas ──────
export async function postTickets(request, env, now) {
  if (!HEX64.test(env.NAS_PUBKEY || "")) throw new HttpError(403, { error: "forbidden" });
  const e = await openEnvelope(await readBody(request, 256 * 1024), env, "arx-canary-tickets-v1", now, "node",
    env.NAS_PUBKEY);
  const items = e.obj.items;
  if (!Array.isArray(items) || items.length < 1 || items.length > LIMITS.TICKETS_PER_POST) throw bad("payload");
  const stmts = [];
  for (const it of items) {
    const sig = isObj(it) ? b64decode(it.sig) : null;
    if (!isObj(it) || !HEX64.test(it.node || "") || !HEX64.test(it.h || "") || !sig || sig.length > 512) {
      throw bad("items");
    }
    stmts.push(env.DB.prepare("INSERT INTO canary_tickets (node, h, sig, rx_at) VALUES (?1, ?2, ?3, ?4) " +
      "ON CONFLICT DO NOTHING").bind(it.node, it.h, it.sig, now));
  }
  await env.DB.batch(stmts);
  return json(200, { ok: true, stored: items.length });
}

export async function myTickets(request, env, now) {
  const e = await openEnvelope(await readBody(request, 16 * 1024), env, "arx-req-v1", now);
  if (e.obj.path !== "/canary/v1/mytickets") throw bad("path");
  const rows = (await env.DB.prepare("SELECT h, sig FROM canary_tickets WHERE node = ?1 LIMIT 64").bind(e.node).all())
    .results || [];
  if (rows.length) {
    await env.DB.batch(rows.map((r) => env.DB.prepare("DELETE FROM canary_tickets WHERE node = ?1 AND h = ?2")
      .bind(e.node, r.h)));
  }
  return json(200, { ok: true, tickets: rows });
}

// ── purga diaria (aparte: sin la migración 0004, la de la red sigue funcionando) ──
export async function purgeCanaries(env, now, pageTtl) {
  try {
    await env.DB.batch([
      env.DB.prepare("INSERT INTO floors (t, v) SELECT 'canary_hits', COALESCE(MAX(seq), 0) FROM canary_hits WHERE true " +
        "ON CONFLICT(t) DO UPDATE SET v = MAX(floors.v, excluded.v)"),
      env.DB.prepare("DELETE FROM canary_hits WHERE rx_at < ?1").bind(now - LIMITS.HIT_KEEP_S),
      env.DB.prepare("UPDATE canary_hits SET src_h = NULL WHERE rx_at < ?1 AND src_h IS NOT NULL").bind(now - 2 * DAY),
      env.DB.prepare("DELETE FROM canary_tokens WHERE exp_day < ?1").bind(dayOf(now)),
      env.DB.prepare("DELETE FROM counters WHERE exp < ?1").bind(now),
      env.DB.prepare("DELETE FROM canary_tickets WHERE rx_at < ?1").bind(now - 7 * DAY),
      env.DB.prepare("DELETE FROM published WHERE at < ?1 AND name GLOB 'canary-[1-9]*.json'").bind(now - pageTtl),
    ]);
    return true;
  } catch {
    return false;
  }
}

export const _test = { storeEcho, hidNew, leadingZeroBits };
