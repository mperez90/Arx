// Red de Arx (0.1.3) · la llave de vida: qué juzga el relevo de cada contacto y a quién avisa cuando un servidor calla.
// Las reglas (openMark, judge, quiet, note) son las de src/arx/modules/life.py, una a una; los mismos vectores prueban
// las dos (tests/fixtures/life-vectors.json). El relevo no guarda la IP, ni nombres, ni contenido del registro.

import { canonical } from "./canary.js";
import { dayOf, takeAll } from "./counters.js";
import { HEX64, HttpError, b64decode, b64encode, hex, isObj, readBody, sha256, unhex, utf8, verify } from "./envelope.js";

const MARK = "arx-mark-v1";
const BYE = "arx-bye-v1";
const RELAY = "relay";
const BYES_MAX = 8;
const EVENTS_MAX = 16;
const KS_MAX = 6;
export const QUIET_S = 15 * 60;
export const QUIET_HIGH_S = 2 * 3600;
const TWIN_AGAIN_S = 86400;
const DAY = 86400;
const WHYS = ["reboot", "package", "memory", "restart", "poweroff", "off", "remove", "stop", "window",
  "optout"];

export const EVERY_S = 900;              // cada cuánto llama un servidor
const LIFE_REQS_DAY = 60000;             // de las 100 000 peticiones diarias del plan gratuito, las de esto
const GAP_S = 15 * 60;                   // entre dos pasadas del cron: más, y es el relevo el que faltó
const MASS_MIN = 5;                      // callan a la vez más de la mitad (y son al menos estos): es el relevo
const MASS_AGAIN_S = 7200;
const DEAF_MIN = 3;                      // tantos que tocaba oír, de dos redes o más, y ninguno: es el relevo el que no oye
const DEAF_LATE_S = 300;                 // lo que puede retrasarse un contacto sin que cuente
const DEAF_MAX_S = 3600;                 // y como mucho este rato: pasado, los que no llaman son los servidores
const SWEEP_MAX = 8;                     // servidores por pasada: hasta 4 consultas cada uno, y 50 por invocación
const ALERTS_DAY = 12;                   // avisos por servidor y día
const KEEP_S = 90 * DAY;
const CODE_TTL_S = 900;
const HEX_ANY = /^[0-9a-f]+$/;
const enc = new TextEncoder();

const hx = (v, n) => typeof v === "string" && v.length === n && HEX_ANY.test(v);
const int = (v) => Number.isSafeInteger(v) && v >= -1;

// ── la marca: forma y firma ──────────────────────────────────────────────────
const logOk = (g) => isObj(g) && typeof g.id === "string" && g.id.length <= 64 && int(g.seq) &&
  typeof g.head === "string" && g.head.length <= 64;

const byeOk = (b) => isObj(b) && b.v === BYE && hx(b.pub, 64) && int(b.n) && isObj(b.k) && WHYS.includes(b.why) &&
  int(b.until) && int(b.at) && logOk(b.log);

function markOk(m, to) {
  if (!isObj(m) || m.v !== MARK || m.to !== to || !hx(m.pub, 64) || !int(m.n) || !int(m.k) || !int(m.at) ||
      !hx(m.boot, 32) ||
      !logOk(m.log) || !isObj(m.st) || typeof m.nonce !== "string" || !Array.isArray(m.byes) ||
      m.byes.length > BYES_MAX + 1) return false;
  if ((m.st.nv ?? null) !== null && !int(m.st.nv)) return false;
  if ((m.g ?? null) !== null && !(isObj(m.g) && int(m.g.x))) return false;
  if ((m.away ?? null) !== null && !(isObj(m.away) && WHYS.includes(m.away.why) && int(m.away.until))) return false;
  return true;
}

const signed = async (pub, obj, sig) => hx(sig, 128) && verify(unhex(pub), unhex(sig), canonical(obj));

export async function openMark(m, sig, to) {
  if (!markOk(m, to) || !(await signed(m.pub, m, sig))) return null;
  const byes = [];
  for (const x of m.byes) {
    if (isObj(x) && byeOk(x.bye) && await signed(x.bye.pub, x.bye, x.sig)) byes.push(x.bye);
  }
  return { ...m, byes, s8: sig.slice(0, 16) };
}

// ── lo que decide (las mismas reglas que life.judge) ─────────────────────────
function isBack(rec, log, nv) {
  if (log.id && log.id === rec.id && (log.seq < rec.seq || (log.seq === rec.seq && log.head !== rec.head))) return true;
  return nv !== null && (rec.nv ?? null) !== null && nv < rec.nv;
}

function announced(rec, m) {
  const first = rec.bye ?? m.byes.find((b) => b.pub === rec.pub && b.n === rec.n && (b.k[m.to] ?? -1) >= rec.k) ?? null;
  if (!first) return null;
  let last = first;
  for (let n = rec.n + 1; n < m.n; n++) {
    if (n - rec.n > BYES_MAX) return null;
    last = m.byes.find((b) => b.n === n) ?? null;
    if (!last) return null;
  }
  return last;
}

export function judge(old, m, now, nonce) {
  const ev = [];
  let rec = old ? { ...old } : null;
  const say = (t, sev, more = {}) => ev.push({ t, sev, at: now, from: rec ? rec.seen : now, ...more });
  const pair = [m.k, m.s8];
  if (!rec) {
    say("first", "info");
    return [take({ old: [], ks: [], twin: 0, quiet: 0, nonce: "", prev: "" }, m, now, nonce, pair), ev, "ok"];
  }
  const sayTwin = () => {
    if (now - rec.twin >= TWIN_AGAIN_S) {
      say("twin", "high");
      rec.twin = now;
    }
  };
  const same = m.pub === rec.pub;
  const twin = same && rec.ks.some(([k, s]) => k === m.k && s !== m.s8);
  const cur = m.nonce === rec.nonce;
  const prev = Boolean(rec.prev) && m.nonce === rec.prev && (same ? m.k > rec.k : m.n > rec.n);
  if (!cur && !prev) {
    if (twin) sayTwin();
    return [rec, ev, same && !twin && m.k <= rec.k && m.nonce === rec.prev ? "late" : "again"];
  }
  const { log } = m;
  const nv = m.st.nv ?? null;
  const back = isBack(rec, log, nv);
  const was = rec.quiet;
  const boot = m.boot !== rec.boot;
  const g = m.g ?? {};
  const gx = g.x ?? 0;
  if (same) {
    if (back) say("back", "crit");
    else if (m.k <= rec.k || twin) sayTwin();
    else if (gx > (rec.gx ?? 0)) say(g.oom ? "oom" : "killed", g.oom ? "med" : "high", { who: "guard" });
    else if (was) say("net", "info");
  } else if (rec.old.some(([p]) => p === m.pub)) {
    sayTwin();
  } else {
    const bye = announced(rec, m);
    if (back || (bye && isBack({ id: bye.log.id, seq: bye.log.seq, head: bye.log.head, nv: null }, log, null))) {
      say("back", "crit");
    } else if (m.n <= rec.n) {
      say("back", log.id === rec.id && log.seq > rec.seq ? "high" : "crit");
    } else if (bye) say("bye", "info", { why: bye.why });
    else if (rec.away?.why === "optout") say("bye", "info", { why: "optout" });
    else if (boot) say("cut", "med");
    else if (m.oom) say("oom", "med", { who: "gate" });
    else say("killed", "high", { who: "gate" });
    if (gx > 0 && !ev.some((e) => e.t === "killed" || e.t === "back")) say("killed", "high", { who: "guard" });
  }
  if (rec.id && log.id !== rec.id) say("relog", "med");
  if (was) {
    if (!ev.length) say("net", "info");
    for (const e of ev) e.was = was;
  }
  if (!same) {
    rec.old = [...rec.old, [rec.pub, rec.n]].filter(([p]) => p !== m.pub).slice(-6);
    rec.ks = [];
  }
  let next = rec.nonce;
  if (cur) {
    rec.prev = rec.nonce;
    next = nonce;
  }
  return [take(rec, m, now, next, pair), ev, "ok"];
}

// El plazo que dice un servidor va con su reloj: se guarda lo que le quedaba, contado desde ahora. 0: sin plazo
const mine = (left, m, now) => left && { ...left, until: left.until ? now + Math.max(0, left.until - m.at) : 0 };

function take(rec, m, now, nonce, pair) {
  return { ...rec, pub: m.pub, n: m.n, k: m.k, ks: [...rec.ks, pair].slice(-KS_MAX), boot: m.boot, id: m.log.id,
    seq: m.log.seq, head: m.log.head, nv: m.st.nv ?? rec.nv ?? null, gx: m.g?.x ?? 0, seen: now, quiet: 0, nonce,
    prev: rec.prev, old: rec.old, twin: rec.twin, bye: mine(m.byes.find((b) => b.pub === m.pub) ?? null, m, now),
    away: mine(m.away ?? null, m, now) };
}

export function deadline(rec, every, up) {
  const base = Math.max(rec.seen, up) + every;
  const left = rec.bye ?? rec.away;
  if (!left) return base;
  return left.until ? Math.max(base, left.until) : null;
}

export function quiet(rec, now, every, up, others) {
  const base = deadline(rec, every, up);
  if (base === null || now - base < QUIET_S) return null;
  const level = others && now - base >= QUIET_HIGH_S ? 2 : 1;
  if (level <= rec.quiet) return null;
  rec.quiet = level;
  return { t: "quiet", sev: level === 2 ? "high" : "med", at: now, from: rec.seen, others: level === 2 };
}

export function note(rec, evs) {
  let n = rec.evn ?? 0;
  const box = [...(rec.ev ?? [])];
  for (const e of evs) box.push({ i: ++n, ...e });
  rec.ev = box.slice(-EVENTS_MAX);
  rec.evn = n;
}

// ── en palabras (el aviso lo escribe el relevo: el servidor puede estar parado) ──
const WHY = {
  en: { reboot: "a reboot", poweroff: "a shutdown", package: "an update of Arx", memory: "a restart to free memory",
    restart: "a restart of Arx", window: "the window an account opened", off: "self-protection turned off",
    remove: "Arx being removed", stop: "a stop of Arx", optout: "its calls to the relay being turned off" },
  es: { reboot: "un reinicio", poweroff: "un apagado", package: "una actualización de Arx",
    memory: "un reinicio para liberar memoria", restart: "un reinicio de Arx", window: "la ventana que abrió una cuenta",
    off: "apagar la autoprotección", remove: "quitar Arx", stop: "una parada de Arx",
    optout: "apagar sus llamadas al relevo" },
};
const clock = (t) => `${new Date(t * 1000).toISOString().slice(0, 16).replace("T", " ")} UTC`;
const SAY = {
  en: {
    bye: (e, a, b) => `back at ${b} after ${WHY.en[e.why]}, as announced.`,
    net: (e, a, b) => `the network was cut from ${a} to ${b}; the same Arx kept running all along. Nothing to do.`,
    cut: (e, a, b) => `the server started again without a shutdown (a power cut or a hard reset). Last seen ${a}, back ` +
      `${b}. If you did not expect it, look at the console of the machine or of the provider.`,
    oom: (e, a, b) => `the kernel ended Arx for lack of memory. Last seen ${a}, back ${b}. Look at what used the memory.`,
    killed: (e, a, b) => `Arx was stopped without announcing it, with the server still on. Last seen ${a}, back ${b}. ` +
      "Someone with administrator rights may have stopped it: review what happened in that time (arx findings).",
    back: (e, a, b) => `the state of the server went back to an earlier point (${b}). If you restored a snapshot or a ` +
      "backup, this is it; if you did not, its files were replaced: treat the server as compromised.",
    twin: (e, a, b) => `two copies of this server are running at once with the same keys (${b}). If you cloned the ` +
      "machine, reinstall Arx on the copy; if you did not, someone has a copy of its disk.",
    relog: (e, a, b) => `its incident log started again from zero (${b}). If you did not reinstall Arx, review the server.`,
    otherkey: (e, a, b) => `the same Arx came back with another key on its disk (${b}). If you did not reinstall it, ` +
      "treat the server as compromised.",
    quiet: (e, a) => (e.others ? `silent since ${a}, while other servers of yours on the same network answer. It is ` +
      "stopped, or something keeps it from talking: go and look at it." : `silent since ${a}. It may be off, without ` +
      "network, or stopped. You will get one message when it is back."),
  },
  es: {
    bye: (e, a, b) => `ha vuelto a las ${b} después de ${WHY.es[e.why]}, como avisó.`,
    net: (e, a, b) => `se quedó sin red de ${a} a ${b}; es el mismo Arx, que siguió en marcha. No hay que hacer nada.`,
    cut: (e, a, b) => `el servidor arrancó otra vez sin haberse apagado (un corte de luz o un reinicio forzado). Último ` +
      `contacto ${a}, ha vuelto ${b}. Si no te lo esperabas, mira la consola de la máquina o del proveedor.`,
    oom: (e, a, b) => `el núcleo cerró Arx por falta de memoria. Último contacto ${a}, ha vuelto ${b}. Mira qué gastó ` +
      "la memoria.",
    killed: (e, a, b) => `pararon Arx sin anunciarlo, con el servidor encendido. Último contacto ${a}, ha vuelto ${b}. ` +
      "Puede haberlo parado alguien con permisos de administrador: repasa qué pasó en ese rato (arx findings).",
    back: (e, a, b) => `el estado del servidor volvió a un punto anterior (${b}). Si restauraste una instantánea o una ` +
      "copia, es eso; si no, han sustituido sus ficheros: trata el servidor como comprometido.",
    twin: (e, a, b) => `hay dos copias de este servidor en marcha a la vez con las mismas llaves (${b}). Si clonaste la ` +
      "máquina, reinstala Arx en la copia; si no, alguien tiene una copia de su disco.",
    relog: (e, a, b) => `su registro de incidentes empezó otra vez de cero (${b}). Si no reinstalaste Arx, revisa el ` +
      "servidor.",
    otherkey: (e, a, b) => `el mismo Arx volvió con otra llave en su disco (${b}). Si no lo reinstalaste, trata el ` +
      "servidor como comprometido.",
    quiet: (e, a) => (e.others ? `callado desde ${a}, y otros servidores tuyos de la misma red sí contestan. Está ` +
      "parado, o algo le impide hablar: ve a mirarlo." : `callado desde ${a}. Puede estar apagado, sin red o parado. ` +
      "Te llegará un mensaje cuando vuelva."),
  },
};
const HEAD = { en: { crit: "CRITICAL", high: "HIGH", med: "WARNING", info: "OK" },
  es: { crit: "CRÍTICO", high: "ALTO", med: "AVISO", info: "BIEN" } };

export function words(e, lang, name) {
  const l = SAY[lang] ? lang : "en";
  const text = SAY[l][e.t] ? SAY[l][e.t](e, clock(e.from), clock(e.at)) : e.t;
  return { title: `Arx · ${name} · ${HEAD[l][e.sev] ?? e.sev}`, text: `${name}: ${text}` };
}

// ── el canal del dueño, cifrado ──────────────────────────────────────────────
const configured = (env) => typeof env.ALERT_KEY === "string" && env.ALERT_KEY.length >= 32;
export const telegramOn = (env) => configured(env) && Boolean(env.TG_BOT_TOKEN) && Boolean(env.TG_WEBHOOK_SECRET) &&
  /^[A-Za-z0-9_]{3,64}$/.test(env.TG_BOT_NAME || "");

async function boxKey(env) {
  return crypto.subtle.importKey("raw", await sha256(enc.encode(`arx-alert-box|${env.ALERT_KEY}`)), "AES-GCM", false,
    ["encrypt", "decrypt"]);
}

async function shut(env, node, obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(node) },
    await boxKey(env), enc.encode(JSON.stringify(obj))));
  return b64encode(Uint8Array.from([...iv, ...ct]));
}

async function open(env, node, box) {
  try {
    const raw = b64decode(box);
    return JSON.parse(utf8(new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: raw.subarray(0, 12),
      additionalData: enc.encode(node) }, await boxKey(env), raw.subarray(12)))));
  } catch {
    return null;   // el secreto cambió: ese canal hay que darlo otra vez
  }
}

async function ownerOf(env, ch) {
  const key = await crypto.subtle.importKey("raw", enc.encode(env.ALERT_KEY), { name: "HMAC", hash: "SHA-256" }, false,
    ["sign"]);
  const mac = await crypto.subtle.sign("HMAC", key, enc.encode(`arx-alert-owner|${ch.type}|${ch.to}`));
  return hex(new Uint8Array(mac)).slice(0, 32);
}

const PRIVATE_NAME = /(^|\.)(localhost|local|internal|intranet|lan|home|corp|arpa|test|invalid|example|onion)$/;

// La URL del dueño: https, con un nombre público y sin credenciales
export function cleanUrl(v) {
  if (typeof v !== "string" || v.length > 1000) return null;
  let u;
  try {
    u = new URL(v);
  } catch {
    return null;
  }
  const h = u.hostname.toLowerCase().replace(/\.$/, "");
  if (u.protocol !== "https:" || u.username || u.password || u.port || !/^[a-z0-9.-]+$/.test(h) || !h.includes(".") ||
      /^[0-9.]+$/.test(h) || /(^|\.)0x[0-9a-f]*$/.test(h) || PRIVATE_NAME.test(h) || h === "telemetry.adsyslabs.com") return null;
  u.hash = "";
  return u.href;
}

export function kindOf(url) {
  const h = new URL(url).hostname;
  if (h === "hc-ping.com" || h.endsWith(".healthchecks.io") || h === "healthchecks.io") return "healthchecks";
  if (h === "ntfy.sh" || h.startsWith("ntfy.")) return "ntfy";
  return "webhook";
}

const once = async (url, init) => {
  const r = await fetch(url, { ...init, redirect: "manual", signal: AbortSignal.timeout(8000) });
  await r.body?.cancel();
  return r.status >= 200 && r.status < 300;
};

// Un mensaje por el canal. `ok`: es una recuperación. healthchecks tiene dos estados: caído solo queda el que calla (o el
// que cambió de llave); lo demás lo cuenta un servidor que contesta, así que se dice y se vuelve a dejar en marcha
const DOWN = ["quiet", "otherkey", "moved", "optout", "remove"];
export async function deliver(env, ch, msg, ok) {
  try {
    if (ch.type === "telegram") {
      if (!telegramOn(env)) return false;
      return await once(`https://api.telegram.org/bot${env.TG_BOT_TOKEN}/sendMessage`, { method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ chat_id: ch.to, text: `${ok ? "🟢" : "🔴"} ${msg.text}`, disable_web_page_preview: true }) });
    }
    if (ch.type === "ntfy") {
      const title = `=?UTF-8?B?${b64encode(enc.encode(msg.title))}?=`;
      return await once(ch.to, { method: "POST", headers: { Title: title, Priority: ok ? "default" : "high" }, body: msg.text });
    }
    if (ch.type === "healthchecks") {
      const u = new URL(ch.to);
      if (ok) return await once(u.href, { method: "POST", body: msg.text });
      const up = u.href;
      u.pathname = `${u.pathname.replace(/\/+$/, "")}/fail`;
      return await once(u.href, { method: "POST", body: msg.text }) &&
        (DOWN.includes(msg.t) || await once(up, { method: "POST", body: "" }));
    }
    return await once(ch.to, { method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ text: msg.text, content: msg.text, title: msg.title, sev: msg.sev, event: msg.t }) });
  } catch {
    return false;
  }
}

const nameOf = (ch, node) => ch.name || node.slice(0, 8);
const wanted = (e) => ["crit", "high", "med"].includes(e.sev) || (e.sev === "info" && Boolean(e.was));

// Los avisos de unos sucesos: los que tocan, dentro del cupo del día. Devuelve el trabajo de red (o null).
function outbox(env, now, node, rec, evs) {
  const list = evs.filter(wanted);
  if (!list.length || !configured(env)) return null;
  const day = dayOf(now);
  if (rec.day !== day) {
    rec.day = day;
    rec.sent = 0;
  }
  // la recuperación de un silencio que se dijo siempre sale; la de uno que no se dijo, nunca
  const send = list.filter((e) => (e.was && rec.told) || (e.sev !== "info" && rec.sent < ALERTS_DAY));
  rec.sent += send.length;
  if (send.some((e) => e.t === "quiet")) rec.told = 1;
  return send.length ? () => sendAll(env, now, node, send) : null;
}

async function sendAll(env, now, node, evs) {
  const row = await env.DB.prepare("SELECT box FROM life_alerts WHERE node = ?1").bind(node).first();
  const ch = row && await open(env, node, row.box);
  if (!ch) return;
  for (const e of evs) {
    const msg = { ...words(e, ch.lang, nameOf(ch, node)), sev: e.sev, t: e.t };
    if (!(await deliver(env, ch, msg, e.sev === "info"))) await keep(env, now, node, msg, e.sev === "info");
  }
}

// Lo que no salió, para la pasada siguiente. El silencio de un servidor que ya ha vuelto no se guarda
async function keep(env, now, node, msg, ok) {
  await env.DB.prepare("INSERT INTO life_out (node, kind, body, tries, at) SELECT ?1, ?2, ?3, 1, ?4 WHERE " +
    "?2 != 'quiet' OR EXISTS (SELECT 1 FROM life WHERE node = ?1 AND quiet > 0)")
    .bind(node, msg.t, await shut(env, node, { msg, ok }), now).run();
}

// Lo que se le dice al canal en cada contacto sin nada que contar (healthchecks: sigue en marcha)
async function ping(env, node) {
  const row = await env.DB.prepare("SELECT box FROM life_alerts WHERE node = ?1").bind(node).first();
  const ch = row && await open(env, node, row.box);
  if (ch?.type === "healthchecks") await once(ch.to, { method: "POST", body: "" });
}

// El servidor dejará de llamar para siempre (se apagó la opción, o se quita Arx): no se le espera, y se dice una vez
const ends = (rec) => [rec.away?.why, rec.bye?.why].find((w) => w === "optout" || w === "remove");
async function goodbye(env, now, node, why) {
  const row = await env.DB.prepare("SELECT box FROM life_alerts WHERE node = ?1").bind(node).first();
  const ch = row && await open(env, node, row.box);
  const msg = ch && plain(ch, node, why, "med");
  if (ch && !(await deliver(env, ch, msg, false))) await keep(env, now, node, msg, false);
}

const both = (a, b) => (a ? async () => { await a(); await b(); } : b);

const later = async (ctx, job) => {
  if (!job) return;
  const p = job().catch(() => {});
  if (ctx?.waitUntil) ctx.waitUntil(p);
  else await p;
};

// ── POST /network/v1/life ────────────────────────────────────────────────────
const fresh = () => hex(crypto.getRandomValues(new Uint8Array(16)));

async function runRow(env) {
  return await env.DB.prepare("SELECT last, up, mass, every FROM life_run WHERE id = 1").first() ??
    { last: 0, up: 0, mass: 0, every: EVERY_S };
}

const dueOf = (rec, every, up) => {
  const base = deadline(rec, every, up);
  return base === null ? 0 : base + QUIET_S;
};

export async function life({ env, now, e, a, cx, json, bad, caps }) {
  const o = e.obj;
  if (!HEX64.test(o.read || "") || !int(o.ack ?? 0)) throw bad("payload");
  const m = await openMark(o.life, o.lsig, RELAY);
  if (!m) throw bad("life");
  const [row, run] = [await env.DB.prepare("SELECT rec, tok, owner, quiet, ping FROM life WHERE node = ?1").bind(e.node).first(),
    await runRow(env)];
  const answer = (rec, more = {}) => json(200, { ok: true, nonce: rec.nonce, n: rec.n, every: run.every, server_time: now,
    saw: (rec.ev ?? []).filter((x) => x.i > (o.ack ?? 0) && x.t !== "first"), last: rec.evn ?? 0,
    alerts: Boolean(row?.owner), ...more });
  const nonce = fresh();
  const [rec, evs, how] = judge(row ? JSON.parse(row.rec) : null, m, now, nonce);
  if (how === "late" || (how === "again" && !evs.length)) return answer(rec, { again: how === "again" });
  let job = null;
  if (!row) {
    const c = await takeAll(env, caps(a, now), now);
    if (c && !c.ok) throw new HttpError(429, { error: "quota", scope: c.scope });
    note(rec, evs);
    // la misma cadena y la misma clave de consulta, con otra llave en el disco
    const twin = m.log.id ? await env.DB.prepare("SELECT node, rec, tok FROM life WHERE chain = ?1 AND read_h = ?2 " +
      "AND node != ?3 ORDER BY seen DESC LIMIT 1").bind(m.log.id, o.read, e.node).first() : null;
    if (twin) {
      const was = JSON.parse(twin.rec);
      const ev = { t: "otherkey", sev: "crit", at: now, from: was.seen };
      note(rec, [ev]);
      note(was, [ev]);
      was.quiet = 2;                       // de esa llave ya está dicho: su silencio no es otro aviso
      job = outbox(env, now, twin.node, was, [ev]);
      await env.DB.prepare("UPDATE life SET rec = ?2, quiet = 2, due = 0, tok = tok + 1 WHERE node = ?1 AND tok = ?3")
        .bind(twin.node, JSON.stringify(was), twin.tok).run();
    }
    // una base que viene de una copia ya sabe su canal: sirve si aquí se puede abrir
    const chan = await env.DB.prepare("SELECT owner, box FROM life_alerts WHERE node = ?1").bind(e.node).first();
    const to = chan && configured(env) ? await open(env, e.node, chan.box) : null;
    const r = await env.DB.prepare("INSERT INTO life (node, chain, read_h, owner, prefix_h, seen, quiet, due, tok, ping, " +
      "rec) VALUES (?1, ?2, ?3, ?8, ?4, ?5, 0, ?6, 1, ?9, ?7) ON CONFLICT(node) DO NOTHING").bind(e.node, m.log.id, o.read,
      a.prefix_h, now, dueOf(rec, run.every, run.up), JSON.stringify(rec), to ? chan.owner : null,
      to?.type === "healthchecks" ? 1 : 0).run();
    if (!r.meta.changes) return answer({ nonce: "", n: -1 }, { again: true });
    await later(cx, job);
    return answer(rec, { alerts: Boolean(to) });
  }
  note(rec, evs);
  if (row.owner) {
    job = outbox(env, now, e.node, rec, evs);
    const why = ends(rec);
    if (why && why !== ends(JSON.parse(row.rec))) {
      job = both(job, () => goodbye(env, now, e.node, why));
    } else if (!job && row.ping && configured(env)) job = () => ping(env, e.node);
  }
  if (!rec.quiet) delete rec.told;
  const r = await env.DB.prepare("UPDATE life SET read_h = ?2, prefix_h = ?3, seen = ?4, quiet = ?5, due = ?6, rec = ?7, " +
    "tok = tok + 1 WHERE node = ?1 AND tok = ?8").bind(e.node, o.read, a.prefix_h, rec.seen, rec.quiet,
    dueOf(rec, run.every, run.up), JSON.stringify(rec), row.tok).run();
  if (!r.meta.changes) {                   // otro contacto a la vez: que lo repita con el reto que quedó
    const cur = await env.DB.prepare("SELECT rec FROM life WHERE node = ?1").bind(e.node).first();
    return answer(cur ? JSON.parse(cur.rec) : rec, { again: true });
  }
  // ha vuelto: el aviso de su silencio que aún no había salido ya no hace falta
  if (row.quiet && !rec.quiet) {
    await env.DB.prepare("DELETE FROM life_out WHERE node = ?1 AND kind = 'quiet'").bind(e.node).run();
  }
  await later(cx, job);
  return answer(rec, { again: how === "again" });
}

// ── GET /network/v1/life: qué canales de aviso ofrece este relevo (sin identidades ni consultas por nodo) ──
export async function offers(env) {
  return { ok: true, every: (await runRow(env)).every, alerts: configured(env), telegram: telegramOn(env) };
}

// ── POST /network/v1/life/view: lo que el relevo vio, para quien tiene la clave de consulta ──
export async function view(request, env, now, json, bad) {
  let q;
  try {
    q = JSON.parse(utf8(await readBody(request, 1024)));
  } catch (err) {
    if (err instanceof HttpError) throw err;
    throw bad("payload");
  }
  if (!isObj(q) || !HEX64.test(q.node || "") || !hx(q.key, 64)) throw bad("payload");
  const row = await env.DB.prepare("SELECT read_h, owner, seen, quiet, rec FROM life WHERE node = ?1").bind(q.node).first();
  if (!row || row.read_h !== hex(await sha256(enc.encode(q.key)))) throw new HttpError(404, { error: "not found" });
  const rec = JSON.parse(row.rec);
  const run = await runRow(env);
  return json(200, { ok: true, now, seen: row.seen, quiet: row.quiet, every: run.every, bye: rec.bye ?? rec.away ?? null,
    events: rec.ev ?? [], alerts: Boolean(row.owner) });
}

// ── POST /network/v1/alerts: a quién se avisa ────────────────────────────────
const T = {
  en: { test: (n) => `${n}: this is where Arx will tell you if this server goes silent or comes back changed.`,
    moved: (n) => `${n}: its alerts no longer come here. If you did not change it, look at the server.`,
    optout: (n) => `${n}: its calls to the relay were turned off (log.public_anchor), so no alerts about it will come. If ` +
      "you did not do it, look at the server.",
    remove: (n) => `${n}: Arx is being removed from it, so no alerts about it will come. If you did not do it, look at ` +
      "the server." },
  es: { test: (n) => `${n}: por aquí te avisará Arx si este servidor calla o vuelve cambiado.`,
    moved: (n) => `${n}: sus avisos ya no llegan aquí. Si no lo cambiaste tú, mira el servidor.`,
    optout: (n) => `${n}: se apagaron sus llamadas al relevo (log.public_anchor), así que no llegarán avisos suyos. Si no ` +
      "fuiste tú, mira el servidor.",
    remove: (n) => `${n}: se está quitando Arx de él, así que no llegarán avisos suyos. Si no fuiste tú, mira el ` +
      "servidor." },
};
const plain = (ch, node, what, sev = "info") => ({ title: `Arx · ${nameOf(ch, node)}`,
  text: (T[ch.lang] ?? T.en)[what](nameOf(ch, node)), sev, t: what });

async function replaceChannel(env, now, node, ch, cx) {
  const old = await env.DB.prepare("SELECT box, owner FROM life_alerts WHERE node = ?1").bind(node).first();
  const owner = ch ? await ownerOf(env, ch) : null;
  await env.DB.batch(ch ? [
    env.DB.prepare("INSERT INTO life_alerts (node, owner, box, at) VALUES (?1, ?2, ?3, ?4) ON CONFLICT(node) DO UPDATE " +
      "SET owner = excluded.owner, box = excluded.box, at = excluded.at").bind(node, owner, await shut(env, node, ch), now),
    env.DB.prepare("UPDATE life SET owner = ?2, ping = ?3 WHERE node = ?1").bind(node, owner,
      ch.type === "healthchecks" ? 1 : 0),
  ] : [env.DB.prepare("DELETE FROM life_alerts WHERE node = ?1").bind(node),
    env.DB.prepare("UPDATE life SET owner = NULL, ping = 0 WHERE node = ?1").bind(node)]);
  if (old && old.owner !== owner) {
    const was = await open(env, node, old.box);
    if (was) await later(cx, () => deliver(env, was, plain(was, node, "moved", "med"), false));
  }
}

export async function alerts({ env, now, e, a, cx, json, bad }) {
  const o = e.obj;
  if (!configured(env)) throw new HttpError(503, { error: "alerts off" });
  if (!["url", "telegram", "off", "test", "status"].includes(o.op)) throw bad("payload");
  const name = typeof o.name === "string" ? o.name.replace(/[\x00-\x1f\x7f]/g, " ").trim().slice(0, 60) : "";
  const lang = o.lang === "es" ? "es" : "en";
  if (!(await env.DB.prepare("SELECT 1 AS x FROM life WHERE node = ?1").bind(e.node).first())) {
    throw new HttpError(409, { error: "no life yet" });
  }
  if (o.op !== "status") {
    const c = await takeAll(env, [{ scope: "node", key: `alerts:n:${e.node.slice(0, 32)}:${dayOf(now)}`, cap: 20 },
      { scope: "prefix", key: `alerts:p:${a.prefix_h || "-"}:${dayOf(now)}`, cap: 60 }], now);
    if (c && !c.ok) throw new HttpError(429, { error: "quota", scope: c.scope });
  }
  const row = await env.DB.prepare("SELECT box FROM life_alerts WHERE node = ?1").bind(e.node).first();
  const cur = row && await open(env, e.node, row.box);
  const shown = (ch) => (ch ? { type: ch.type, host: ch.type === "telegram" ? null : new URL(ch.to).hostname } : null);
  if (o.op === "status") return json(200, { ok: true, channel: shown(cur), telegram: telegramOn(env) });
  if (o.op === "off") {
    await replaceChannel(env, now, e.node, null, cx);
    return json(200, { ok: true, channel: null, telegram: telegramOn(env) });
  }
  if (o.op === "test") {
    if (!cur) throw new HttpError(409, { error: "no channel" });
    const sent = await deliver(env, cur, plain(cur, e.node, "test"), true);
    return json(200, { ok: true, sent, channel: shown(cur), telegram: telegramOn(env) });
  }
  if (o.op === "url") {
    const to = cleanUrl(o.url);
    if (!to) throw bad("url");
    const type = ["webhook", "ntfy", "healthchecks"].includes(o.type) ? o.type : kindOf(to);
    const ch = { type, to, lang, name };
    // primero se prueba: una URL que no contesta no sustituye al canal que ya había
    if (!(await deliver(env, ch, plain(ch, e.node, "test"), true))) throw new HttpError(422, { error: "channel" });
    await replaceChannel(env, now, e.node, ch, cx);
    return json(200, { ok: true, sent: true, channel: shown(ch), telegram: telegramOn(env) });
  }
  if (!telegramOn(env)) throw new HttpError(503, { error: "telegram off" });
  const code = fresh();
  await env.DB.batch([env.DB.prepare("DELETE FROM life_codes WHERE node = ?1 OR exp < ?2").bind(e.node, now),
    env.DB.prepare("INSERT INTO life_codes (code_h, node, box, exp) VALUES (?1, ?2, ?3, ?4)")
      .bind(hex(await sha256(enc.encode(code))), e.node, await shut(env, e.node, { lang, name }), now + CODE_TTL_S)]);
  return json(200, { ok: true, link: `https://t.me/${env.TG_BOT_NAME}?start=${code}`, exp: now + CODE_TTL_S,
    telegram: true });
}

// ── POST /network/v1/tg: el bot (Telegram llama aquí con su cabecera secreta) ──
export async function telegramHook(request, env, now, cx, json) {
  const got = request.headers.get("X-Telegram-Bot-Api-Secret-Token") || "";
  if (!telegramOn(env) || hex(await sha256(enc.encode(got))) !== hex(await sha256(enc.encode(env.TG_WEBHOOK_SECRET)))) {
    return json(404, { error: "not found" });
  }
  let msg = null;
  try {
    msg = JSON.parse(utf8(await readBody(request, 64 * 1024)))?.message;
  } catch {
    return json(200, { ok: true });
  }
  const code = /^\/start ([0-9a-f]{32})$/.exec(typeof msg?.text === "string" ? msg.text : "");
  if (!code || !Number.isSafeInteger(msg?.chat?.id)) return json(200, { ok: true });
  const row = await env.DB.prepare("DELETE FROM life_codes WHERE code_h = ?1 AND exp >= ?2 RETURNING node, box")
    .bind(hex(await sha256(enc.encode(code[1]))), now).first();
  const pref = row && await open(env, row.node, row.box);
  if (!pref) return json(200, { ok: true });
  const ch = { type: "telegram", to: msg.chat.id, lang: pref.lang, name: pref.name };
  await replaceChannel(env, now, row.node, ch, cx);
  await later(cx, () => deliver(env, ch, plain(ch, row.node, "test"), true));
  return json(200, { ok: true });
}

// ── cron de cada 5 minutos ───────────────────────────────────────────────────
// ¿Tocaba oír a varios servidores, de más de una red, desde el último contacto, y no llamó ninguno? Solo se mira si hace
// rato que no llama nadie: con muchos servidores, nunca
async function deaf(env, now, heard) {
  if (!heard || now - heard <= DEAF_LATE_S) return false;
  const m = await env.DB.prepare("SELECT COUNT(*) AS n, COUNT(DISTINCT prefix_h) AS nets FROM life WHERE quiet = 0 AND " +
    "due > ?1 AND due <= ?2").bind(heard + QUIET_S, now + QUIET_S - DEAF_LATE_S).first();
  return m.n >= DEAF_MIN && m.nets > 1;
}

export async function sweep(env, now) {
  const run = await runRow(env);
  let { up, mass } = run;
  // una sola lectura de la tabla: cuántos llaman, a cuántos se espera, cuántos pasaron su plazo (y de cuántas redes)
  const c = await env.DB.prepare("SELECT MAX(seen) AS heard, COALESCE(SUM(seen > ?1 - 86400), 0) AS n, " +
    "COALESCE(SUM(quiet = 0 AND due > 0), 0) AS live, COALESCE(SUM(due > 0 AND due <= ?1), 0) AS look, " +
    "COALESCE(SUM(quiet = 0 AND due > 0 AND due <= ?1), 0) AS late, COUNT(DISTINCT CASE WHEN quiet = 0 AND due > 0 " +
    "AND due <= ?1 THEN prefix_h END) AS late_nets FROM life").bind(now).first() ?? {};
  const cap = Number(env.LIFE_REQS_DAY) > 0 ? Number(env.LIFE_REQS_DAY) : LIFE_REQS_DAY;
  const every = Math.max(EVERY_S, Math.ceil(((c.n ?? 0) * DAY) / cap));
  // un hueco entre pasadas, ningún contacto de los que tocaban, o media red callada de golpe: el que faltó es el relevo,
  // y se vuelve a contar desde ahora. Las dos últimas valen una hora desde el último contacto
  const long = c.heard > 0 && now - c.heard > DEAF_MAX_S;
  const gap = !run.last || now - run.last > GAP_S || (!long && await deaf(env, now, c.heard));
  const all = !long && c.late >= MASS_MIN && c.late_nets > 1 && c.late * 2 > c.live &&
    (now - mass > MASS_AGAIN_S || c.heard <= mass);
  if (gap || all) {
    up = now;
    if (all) mass = now;
  }
  await env.DB.batch([
    env.DB.prepare("INSERT INTO life_run (id, last, up, mass, every) VALUES (1, ?1, ?2, ?3, ?4) ON CONFLICT(id) DO UPDATE " +
      "SET last = excluded.last, up = excluded.up, mass = excluded.mass, every = excluded.every").bind(now, up, mass, every),
    ...(gap || all ? [env.DB.prepare("UPDATE life SET due = ?1 WHERE due > 0 AND due < ?1").bind(now + every + QUIET_S)]
      : []),
  ]);
  if (!(gap || all) && c.look) await quietOnes(env, now, every, up);
  await retry(env, now);
}

async function quietOnes(env, now, every, up) {
  const rows = (await env.DB.prepare("SELECT node, owner, prefix_h, rec, tok FROM life WHERE due > 0 AND due <= ?1 " +
    `ORDER BY due LIMIT ${SWEEP_MAX}`).bind(now).all()).results ?? [];
  for (const row of rows) {
    const rec = JSON.parse(row.rec);
    const others = Boolean(row.owner && row.prefix_h && await env.DB.prepare("SELECT 1 AS x FROM life WHERE owner = ?1 " +
      "AND prefix_h = ?2 AND node != ?3 AND quiet = 0 AND seen > ?4 LIMIT 1")
      .bind(row.owner, row.prefix_h, row.node, now - 2 * every).first());
    const ev = quiet(rec, now, every, up, others);
    if (ev) note(rec, [ev]);
    const job = ev && row.owner ? outbox(env, now, row.node, rec, [ev]) : null;
    const base = deadline(rec, every, up);
    // después de «medio», se vuelve a mirar a las 2 h y luego cada hora: el alto depende de que otros contesten
    const due = base === null || rec.quiet === 2 || now - base > 7 * DAY ? 0
      : now - base < QUIET_S ? base + QUIET_S : Math.max(base + QUIET_HIGH_S, now + (now - base >= QUIET_HIGH_S ? 3600 : 0));
    const r = await env.DB.prepare("UPDATE life SET rec = ?2, quiet = ?3, due = ?4, tok = tok + 1 WHERE node = ?1 AND " +
      "tok = ?5").bind(row.node, JSON.stringify(rec), rec.quiet, due, row.tok).run();
    if (r.meta.changes && job) await job().catch(() => {});
  }
}

async function retry(env, now) {
  const rows = (await env.DB.prepare("SELECT id, node, body, tries FROM life_out ORDER BY tries, id LIMIT 3").all()).results ?? [];
  for (const row of rows) {
    const ch = await env.DB.prepare("SELECT box FROM life_alerts WHERE node = ?1").bind(row.node).first();
    const [to, what] = [ch && await open(env, row.node, ch.box), await open(env, row.node, row.body)];
    const done = !to || !what || await deliver(env, to, what.msg, what.ok) || row.tries >= 12;
    await (done ? env.DB.prepare("DELETE FROM life_out WHERE id = ?1").bind(row.id)
      : env.DB.prepare("UPDATE life_out SET tries = tries + 1 WHERE id = ?1").bind(row.id)).run();
  }
}

export async function purgeLife(env, now) {
  try {
    await env.DB.batch([
      env.DB.prepare("DELETE FROM life_alerts WHERE node IN (SELECT node FROM life WHERE seen < ?1)").bind(now - KEEP_S),
      env.DB.prepare("DELETE FROM life WHERE seen < ?1").bind(now - KEEP_S),
      // los que trajo una copia y cuyo servidor no ha vuelto en lo que se recuerda a un nodo
      env.DB.prepare("DELETE FROM life_alerts WHERE node NOT IN (SELECT node FROM life) AND " +
        "node NOT IN (SELECT node FROM nodes)"),
      env.DB.prepare("DELETE FROM life_codes WHERE exp < ?1").bind(now),
      env.DB.prepare("DELETE FROM life_out WHERE at < ?1").bind(now - 2 * DAY),
    ]);
  } catch {
    // sin la migración 0006 todavía: nada que purgar
  }
}
