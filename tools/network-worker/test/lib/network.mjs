// Una red de prueba para los índices de la autoridad: nodos que laten desde hace veinte días, la autoridad que publica
// la foto, los paneles y los resultados, informes y votos en la base del relevo, y un drand simulado.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { b64decode, utf8 } from "../../src/envelope.js";
import { CASE_TTL_S, DRAND_CHAIN, draw, drandRound, drawTime, jurySize, need, poolRoot } from "../../src/jury.js";
import { NOW, call, canonical, keypair, makeEnv, post, request, seal } from "./helpers.mjs";

export const load = (f) => JSON.parse(readFileSync(new URL(`../../../../tests/vectors/${f}`, import.meta.url), "utf8"));
const V = load("jury.json");
export const sha = (x) => createHash("sha256").update(x).digest("hex");
export const iso = (t) => new Date(t * 1000).toISOString().replace(/\.\d{3}Z$/, "+00:00");
export const HOUR = 3600;
export const DAY = 86400;
export const H = Math.floor(NOW / HOUR);
export const T0 = H * HOUR;

// ── una red de prueba con 40 nodos que laten desde hace 20 días ──────────────
export async function setup(over = {}, size = V.pool.length) {
  const asl = await keypair();
  const nas = await keypair();
  const seed = createHash("sha256").update(`relay${Math.random()}`).digest("hex");
  const env = makeEnv({ NET: "prod", NAS_PUBKEY: nas.pub, MASTER_PUBKEY: asl.pub, RELAY_SIGN_KEY: seed, ...over });
  const pool = Array.from({ length: size }, (_, i) => (i < V.pool.length ? (({ v, ...p }) => p)(V.pool[i])
    : { node: sha(`node${i}`), x25519: sha(`x${i}`), asn: 64512 + (i % 97),
      country: `${"ABCDEFGHIJ"[i % 10]}${"KLMNO"[i % 5]}`, prefix_h: sha(`prefix${i}`).slice(0, 32) }));
  const put = env.DB.db.prepare("INSERT INTO nodes (node, x25519, env, last_at, rx_at, asn, country, prefix_h, born_at, " +
    "born_prefix, seq, day, days, juror) VALUES (?, ?, '{}', ?, ?, ?, ?, ?, ?, '', ?, ?, ?, 1)");
  pool.forEach((p, i) => put.run(p.node, p.x25519, T0 - 60, T0 - 60, p.asn, p.country, p.prefix_h, T0 - 20 * DAY, i + 1,
    Math.floor((T0 - 60) / DAY), 0x3fff));
  const delegation = await seal({ kind: "network-delegation", ctx: "arx-delegation-v1", net: "prod", network_key: nas.pub,
    serial: 1, not_before: iso(NOW - DAY), not_after: iso(NOW + 20 * DAY) }, asl);
  const s = { asl, nas, env, pool, delegation, at: T0 };
  s.delegate = async (extra = {}, now = T0) => {
    const relay = await relayPub(s, now);
    const d = await seal({ kind: "relay-delegation", ctx: "arx-delegation-v1", net: "prod", relay_key: relay, serial: 1,
      not_before: iso(NOW - DAY), not_after: iso(NOW + 20 * DAY), ...extra }, asl);
    return post(env, "/network/v1/relay-delegation", { ctx: "arx-relay-delegation-v1", net: "prod", at: now,
      node: asl.pub, delegation: d }, asl, { now });
  };
  s.publish = async (name, text, now, more = {}) => {
    s.at = now;
    return s.raw("/network/v1/put", "arx-put-v1", name, text, now, more);
  };
  // el sobre en la primera línea y los bytes del documento detrás
  s.raw = async (path, ctx, name, text, now, more = {}) => call(env, request(path, `${JSON.stringify(await seal(
    { ctx, net: "prod", at: now, node: nas.pub, path, name, sha256: sha(text), ...more }, nas))}\n${text}`), now);
  s.prepare = async (name, text, now) => (await s.raw("/network/v1/prepare", "arx-prepare-v1", name, text, now)).body;
  s.more = {};          // campos de más en la petición de cada índice
  s.steps = null;       // con una lista, cada índice se prepara antes por partes y aquí queda cuántas hicieron falta
  const PART = { panels: "entries", feed: "items" };
  s.cases = {};
  s.index = async (name, field, inner, now) => {
    const text = JSON.stringify({ delegation, [field]: await seal({ net: "prod", serial: now, ...inner }, nas) });
    let n = 0;
    const part = s.steps && PART[field] ? (s.cases[field] || inner.items) : null;
    for (let i = 0; s.steps && i < (part ? part.length : 1); i += 8) {
      const piece = part ? JSON.stringify({ delegation, [field]: await seal({ net: "prod", ...inner, pages: undefined,
        [PART[field]]: part.slice(i, i + 8) }, nas) }) : text;
      let r;
      do r = (await s.prepare(name, piece, now)).relay; while ((n += 1) < 400 && r?.pending);
    }
    if (s.steps) s.steps.push(n);
    return s.publish(name, text, now, s.more);
  };
  s.poolAt = async (h, list, now) => {
    const entries = [...list].sort((a, b) => (a.node < b.node ? -1 : 1));
    const page = canonical({ ctx: "arx-pool-page-v1", net: "prod", h, page: 1, entries });
    await s.publish("network-pool-1.json", page, now);
    return s.index("network-pool.json", "pool", { ctx: "arx-pool-v1", kind: "network-pool", h, size: entries.length,
      pool_root: await poolRoot(entries), pages: [sha(page)] }, now);
  };
  s.panels = async (panels, now) => {
    const page = canonical({ ctx: "arx-panels-page-v1", bucket: 0, buckets: 1, panels });
    await s.publish("network-panels-1.json", page, now);
    s.cases.panels = panels;
    return s.index("network-panels.json", "panels", { ctx: "arx-panels-v1", kind: "network-panels", buckets: 1,
      pages: [sha(page)] }, now);
  };
  s.feed = (items, now, more = {}) => s.index("network.json", "feed", { ctx: "arx-network-feed-v1", kind: "network-feed",
    items, ...more }, now);
  s.feedPage = (page, items, now, more = {}, k = page) => s.index(`network-${k}.json`, "feed", {
    ctx: "arx-network-feed-v1", kind: "network-feed-page", page, items, ...more }, now);
  // la copia del relevo, página a página, y ponerla: lo que hace la autoridad
  s.copy = async (now) => {
    const pages = [];
    let id = "";
    for (let k = 0; ; k += 1) {
      const r = await post(env, "/network/v1/copy", { ctx: "arx-copy-v1", net: "prod", at: now, node: nas.pub,
        path: "/network/v1/copy", id, k }, nas, { now });
      assert.equal(r.status, 200, JSON.stringify(r.body));
      pages.push(r.body);
      const head = inner(JSON.parse(r.body.split("\n")[0]));
      id = head.id;
      if (head.last) return pages;
    }
  };
  s.restorePage = async (page, now, more = {}) => call(env, request("/network/v1/restore", `${JSON.stringify(await seal(
    { ctx: "arx-restore-v1", net: "prod", at: now, node: nas.pub, path: "/network/v1/restore", entries: [], ...more },
    nas))}\n${page}`), now);
  s.restore = async (pages, now, more = {}) => {
    let r;
    for (const page of pages) {
      r = await s.restorePage(page, now, more);
      if (r.status !== 200) break;
    }
    return r;
  };
  s.served = async (name) => (await call(env, request(`/vaccines/${name}`, undefined, { method: "GET" }), s.at + 600)).body;
  return s;
}

export async function relayPub(s, now) {
  const d = await seal({ kind: "relay-delegation", net: "prod", relay_key: "0".repeat(64), serial: 1,
    not_before: iso(NOW - DAY), not_after: iso(NOW + 20 * DAY) }, s.asl);
  const r = await post(s.env, "/network/v1/relay-delegation", { ctx: "arx-relay-delegation-v1", net: "prod", at: now,
    node: s.asl.pub, delegation: d }, s.asl, { now });
  assert.equal(r.status, 409);
  return r.body.relay_key;
}

export const inner = (sealed) => JSON.parse(utf8(b64decode(sealed.payload)));

// un informe guardado por el relevo y su panel, con la aleatoriedad que da el drand simulado
export async function makeCase(s, i, at = T0 + 600) {
  const reporter = { node: sha(`reporter${i}`), asn: 1, country: "ZZ", prefix_h: "f".repeat(31) + (i % 10) };
  const payload = Buffer.from(canonical({ ctx: "arx-report-v1", net: "prod", node: reporter.node, at, kind: "c2",
    target: { type: "ip", value: `185.220.101.${i + 1}` } })).toString("base64");
  const bytes = Buffer.from(payload, "base64");
  const cid = sha(Buffer.concat([Buffer.from("arx-case-v1"), bytes]));
  s.env.DB.db.prepare("INSERT INTO reports (case_id, node, payload, sig, rx_at, asn, country, prefix_h, seq) VALUES " +
    "(?, ?, ?, '00', ?, ?, ?, ?, ?)").run(cid, reporter.node, payload, at, reporter.asn, reporter.country,
    reporter.prefix_h, i + 1);
  const round = drandRound(at);
  const randomness = sha(Buffer.from(drandSig(round), "hex"));
  const root = await poolRoot(s.pool);
  const n = jurySize(s.pool.length, "prod");
  const panel = (await draw({ cid, round, randomness, pool: s.pool, reporter, net: "prod" })).map((p) => p.node);
  return { reporter, at, entry: { case_id: cid, report_hash: sha(bytes), kind: "c2",
    target: { type: "ip", value: `185.220.101.${i + 1}` }, round, randomness, pool_root: root,
    pool_size: s.pool.length, n, need: need(n, "prod"), deadline: drawTime(at) + CASE_TTL_S,
    panel: panel.map((node) => ({ node })) } };
}

export const drandSig = (round) => sha(`sig${round}`) + sha(`sig2${round}`).slice(0, 32);

export function withDrand(answer = (round) => ({ round, signature: drandSig(round) })) {
  const old = globalThis.fetch;
  const asked = [];
  globalThis.fetch = async (url) => {
    asked.push(String(url));
    const a = answer(Number(String(url).split("/").pop()));
    return a ? new Response(JSON.stringify(a)) : new Response("", { status: 503 });
  };
  return { asked, restore: () => (globalThis.fetch = old) };
}

export function castVotes(s, c, verdicts, at = T0 + 3000, over = {}) {
  const votes = [];
  verdicts.forEach((verdict, i) => {
    const juror = c.entry.panel[i].node;
    const { case_id, round, pool_root, target } = c.entry;
    const v = { node: juror, payload: Buffer.from(canonical({ ctx: "arx-vote-v1", net: "prod", case_id, round, pool_root,
      target, juror, verdict, llm: verdict === "confirm" ? "confirm" : "none", signals: verdict === "confirm"
        ? ["blocked_here"] : verdict === "veto" ? ["legit_established_login"] : [], sandbox: [], at, ...over }))
      .toString("base64"), sig: "ab".repeat(64) };
    const seq = s.env.DB.db.prepare("SELECT COUNT(*) c FROM votes").get().c + 1;
    s.env.DB.db.prepare("INSERT INTO votes (case_id, juror, sealed, rx_at, seq) VALUES (?, ?, ?, ?, ?)")
      .run(c.entry.case_id, juror, JSON.stringify(v), at, seq);
    votes.push(v);
  });
  return votes;
}

export const itemOf = (c, votes, now) => ({ case_id: c.entry.case_id, kind: "c2", target: c.entry.target,
  reporter: { node: c.reporter.node, report_hash: c.entry.report_hash }, expires: now + 6 * DAY,
  draw: { chain: DRAND_CHAIN, round: c.entry.round, randomness: c.entry.randomness, pool_root: c.entry.pool_root,
    pool_size: c.entry.pool_size, n: c.entry.n, need: c.entry.need }, panel: c.entry.panel.map((p) => p.node), votes });
