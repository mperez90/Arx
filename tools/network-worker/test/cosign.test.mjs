// 0.1.3 · La segunda firma: el relevo repite el sorteo con sus datos, firma lo que sostiene, nombra lo que no, y apunta
// cada documento en un registro encadenado. Con red "prod" y llaves de prueba; drand, simulado.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { b64decode, utf8 } from "../src/envelope.js";
import { genesis, link } from "../src/cosign.js";
import { CASE_TTL_S, DRAND_CHAIN, draw, drandRound, drawTime, jurySize, need, poolHour, poolRoot } from "../src/jury.js";
import { NOW, call, canonical, keypair, makeEnv, post, request, seal } from "./lib/helpers.mjs";
import { D1 } from "./lib/d1.mjs";

const load = (f) => JSON.parse(readFileSync(new URL(`../../../tests/vectors/${f}`, import.meta.url), "utf8"));
const V = load("jury.json");
const L = load("netlog.json");
const sha = (x) => createHash("sha256").update(x).digest("hex");
const iso = (t) => new Date(t * 1000).toISOString().replace(/\.\d{3}Z$/, "+00:00");
const HOUR = 3600;
const DAY = 86400;
const H = Math.floor(NOW / HOUR);
const T0 = H * HOUR;

test("sorteo: los vectores de jury.py (foto, tiempos, tamaños y jurados)", async () => {
  assert.equal(await poolRoot(V.pool), V.pool_root);
  assert.equal(await poolRoot(V.verified_pool.pool), V.verified_pool.pool_root);
  for (const t of V.times) {
    assert.deepEqual([drawTime(t.at), drandRound(t.at), poolHour(t.at)], [t.draw_time, t.round, t.pool_hour]);
  }
  for (const s of V.sizes) assert.deepEqual([jurySize(s.pool, "prod"), need(jurySize(s.pool, "prod"), "prod")], [s.n, s.need]);
  for (const c of V.draw) {
    const d = await draw({ ...c, pool: V.pool });
    assert.deepEqual(d && d.map((p) => p.node), c.panel, c.cid);
  }
});

test("registro: los vectores de la cadena", async () => {
  let h = await genesis(L.net);
  assert.equal(h, L.heads[0]);
  for (const [i, [n, name, doc, at]] of L.entries.entries()) {
    h = await link(h, { n, name, doc, at });
    assert.equal(h, L.heads[i + 1]);
  }
});

// ── una red de prueba con 40 nodos que laten desde hace 20 días ──────────────
async function setup(over = {}) {
  const asl = await keypair();
  const nas = await keypair();
  const seed = createHash("sha256").update(`relay${Math.random()}`).digest("hex");
  const env = makeEnv({ NET: "prod", NAS_PUBKEY: nas.pub, MASTER_PUBKEY: asl.pub, RELAY_SIGN_KEY: seed, ...over });
  const pool = V.pool.map(({ v, ...p }) => p);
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
  s.publish = async (name, text, now) => {
    s.at = now;
    return post(env, "/network/v1/publish", { ctx: "arx-publish-v1", net: "prod", at: now, node: nas.pub, name, body: text,
      sha256: sha(text) }, nas, { now });
  };
  s.index = async (name, field, inner, now) => s.publish(name, JSON.stringify({ delegation,
    [field]: await seal({ net: "prod", serial: now, ...inner }, nas) }), now);
  s.poolAt = async (h, entries, now) => {
    const page = JSON.stringify({ ctx: "arx-pool-page-v1", net: "prod", h, page: 1, entries });
    await s.publish("network-pool-1.json", page, now);
    return s.index("network-pool.json", "pool", { ctx: "arx-pool-v1", kind: "network-pool", h, size: entries.length,
      pool_root: await poolRoot(entries), pages: [sha(page)] }, now);
  };
  s.panels = async (panels, now) => {
    const page = JSON.stringify({ ctx: "arx-panels-page-v1", bucket: 0, buckets: 1, panels });
    await s.publish("network-panels-1.json", page, now);
    return s.index("network-panels.json", "panels", { ctx: "arx-panels-v1", kind: "network-panels", buckets: 1,
      pages: [sha(page)] }, now);
  };
  s.feed = (items, now) => s.index("network.json", "feed", { ctx: "arx-network-v1", kind: "network-feed", items }, now);
  s.served = async (name) => (await call(env, request(`/vaccines/${name}`, undefined, { method: "GET" }), s.at + 600)).body;
  return s;
}

async function relayPub(s, now) {
  const d = await seal({ kind: "relay-delegation", net: "prod", relay_key: "0".repeat(64), serial: 1,
    not_before: iso(NOW - DAY), not_after: iso(NOW + DAY) }, s.asl);
  const r = await post(s.env, "/network/v1/relay-delegation", { ctx: "arx-relay-delegation-v1", net: "prod", at: now,
    node: s.asl.pub, delegation: d }, s.asl, { now });
  assert.equal(r.status, 409);
  return r.body.relay_key;
}

const inner = (sealed) => JSON.parse(utf8(b64decode(sealed.payload)));

// un informe guardado por el relevo y su panel, con la aleatoriedad que da el drand simulado
async function makeCase(s, i, at = T0 + 600) {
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
  const panel = (await draw({ cid, round, randomness, pool: s.pool, reporter, net: "prod" })).map((p) => p.node);
  return { reporter, at, entry: { case_id: cid, report_hash: sha(bytes), kind: "c2",
    target: { type: "ip", value: `185.220.101.${i + 1}` }, round, randomness, pool_root: root, pool_size: 40, n: 7, need: 5,
    deadline: drawTime(at) + CASE_TTL_S, panel: panel.map((node) => ({ node })) } };
}

const drandSig = (round) => sha(`sig${round}`) + sha(`sig2${round}`).slice(0, 32);

function withDrand(answer = (round) => ({ round, signature: drandSig(round) })) {
  const old = globalThis.fetch;
  const asked = [];
  globalThis.fetch = async (url) => {
    asked.push(String(url));
    const a = answer(Number(String(url).split("/").pop()));
    return a ? new Response(JSON.stringify(a)) : new Response("", { status: 503 });
  };
  return { asked, restore: () => (globalThis.fetch = old) };
}

function castVotes(s, c, verdicts) {
  const votes = [];
  verdicts.forEach((verdict, i) => {
    const juror = c.entry.panel[i].node;
    const v = { node: juror, payload: Buffer.from(canonical({ ctx: "arx-vote-v1", case_id: c.entry.case_id, juror, verdict }))
      .toString("base64"), sig: "ab".repeat(64) };
    const seq = s.env.DB.db.prepare("SELECT COUNT(*) c FROM votes").get().c + 1;
    s.env.DB.db.prepare("INSERT INTO votes (case_id, juror, sealed, rx_at, seq) VALUES (?, ?, ?, ?, ?)")
      .run(c.entry.case_id, juror, JSON.stringify(v), T0 + 3000, seq);
    votes.push(v);
  });
  return votes;
}

const itemOf = (c, votes, now) => ({ case_id: c.entry.case_id, kind: "c2", target: c.entry.target,
  reporter: { node: c.reporter.node, report_hash: c.entry.report_hash }, expires: now + 6 * DAY,
  draw: { chain: DRAND_CHAIN, round: c.entry.round, randomness: c.entry.randomness, pool_root: c.entry.pool_root,
    pool_size: 40, n: 7, need: 5 }, panel: c.entry.panel.map((p) => p.node), votes });

test("sin llave del relevo todo sigue como antes: ni firma ni registro", async () => {
  const s = await setup({ RELAY_SIGN_KEY: undefined });
  const r = await s.poolAt(H - 1, s.pool, T0 + 60);
  assert.deepEqual([r.status, "relay" in r.body, "relay" in (await s.served("network-pool.json"))], [200, false, false]);
});

test("una base sin la migración 0007 late y publica igual", async () => {
  const s = await setup();
  s.env.DB = new D1({ upTo: "0006" });
  const kp = await keypair();
  const beat = (at) => ({ ctx: "arx-beat-v1", net: "prod", at, node: kp.pub, x25519: "ab".repeat(32), ai: true,
    participate: true, version: "0.1.3" });
  assert.equal((await post(s.env, "/network/v1/beat", beat(T0), kp, { now: T0 })).status, 200);
  assert.equal((await post(s.env, "/network/v1/beat", beat(T0 + 4000), kp, { now: T0 + 4000 })).status, 200);
  assert.equal((await s.poolAt(H - 1, s.pool, T0 + 60)).status, 200);
});

test("delegación del relevo: solo de la llave que tiene, y un serial más viejo no pisa el vigente", async () => {
  const s = await setup();
  assert.equal((await s.delegate({ serial: 5 })).status, 200);
  assert.equal((await s.delegate({ serial: 5 }, T0 + 1)).status, 200);
  assert.equal((await s.delegate({ serial: 4 }, T0 + 2)).body.error, "stale");
  assert.equal((await s.delegate({ serial: 6, not_after: iso(NOW + 60 * DAY) }, T0 + 3)).status, 400);
  const r = await call(s.env, request("/vaccines/relay-delegation.json", undefined, { method: "GET" }));
  assert.equal(r.status, 404);
});

test("latidos: cuentan los días vistos y la respuesta trae la cabeza del registro", async () => {
  const s = await setup();
  await s.delegate();
  const kp = await keypair();
  const beat = (at, extra = {}) => post(s.env, "/network/v1/beat", { ctx: "arx-beat-v1", net: "prod", at, node: kp.pub,
    x25519: "ab".repeat(32), ai: true, participate: true, version: "0.1.3", ...extra }, kp, { now: at });
  const first = await beat(T0);
  assert.equal("log" in first.body, false);          // el registro está vacío
  for (const d of [0, 1, 2, 5]) assert.equal((await beat(T0 + 4000 + d * DAY)).status, 200);
  const row = s.env.DB.db.prepare("SELECT day, days, juror FROM nodes WHERE node = ?").get(kp.pub);
  assert.deepEqual([row.day, row.days, row.juror], [Math.floor((T0 + 4000) / DAY) + 5, 0b111001, 1]);
  const now = T0 + 6 * DAY;
  await s.publish("network.json", JSON.stringify({ delegation: s.delegation, feed: await seal({ kind: "network-feed",
    net: "prod", items: [] }, s.nas) }), now);
  const r = await beat(now + 60, { participate: false });
  const head = inner(r.body.log);
  assert.deepEqual([head.ctx, head.net, head.n, head.head.length], ["arx-relay-head-v1", "prod", 1, 64]);
  assert.equal(s.env.DB.db.prepare("SELECT juror FROM nodes WHERE node = ?").get(kp.pub).juror, 0);
});

test("foto, panel y resultado: lo que sus datos confirman sale firmado y encadenado", async () => {
  const s = await setup();
  await s.delegate();
  const drand = withDrand();
  try {
    let r = await s.poolAt(H - 1, s.pool, T0 + 60);
    assert.deepEqual([r.status, r.body.relay.ok, r.body.relay.n], [200, true, 1]);
    const c = await makeCase(s, 0);
    const t = drawTime(c.at) + 30;
    r = await s.panels([c.entry], t);
    assert.deepEqual([r.body.relay.ok, r.body.relay.out, r.body.relay.pending, r.body.relay.n], [true, 0, 0, 2]);
    assert.equal(drand.asked.length, 1);
    const votes = castVotes(s, c, ["confirm", "confirm", "confirm", "confirm", "confirm", "insufficient"]);
    r = await s.feed([itemOf(c, votes, t + 600)], t + 600);
    assert.deepEqual([r.body.relay.ok, r.body.relay.out, r.body.relay.n], [true, 0, 3]);
    // lo servido: la firma habla de los bytes del documento, y la cola lleva hasta la cabeza
    const doc = await s.served("network.json");
    const sign = inner(doc.relay.sign);
    assert.deepEqual([sign.ctx, sign.net, sign.name, sign.doc, sign.ok, sign.out, sign.entry], ["arx-relay-sign-v1", "prod",
      "network.json", sha(Buffer.from(doc.feed.payload, "base64")), true, [], 3]);
    let h = await genesis("prod");
    assert.deepEqual(doc.relay.log.from, { n: 0, h });
    for (const [n, name, d, at] of doc.relay.log.entries) h = await link(h, { n, name, doc: d, at });
    assert.deepEqual(sign.log, { n: 3, head: h });
    // la misma publicación otra vez no añade entradas, y el sorteo no se repite
    r = await s.feed([itemOf(c, votes, t + 600)], t + 700);
    assert.equal(r.body.relay.n, 4);     // otro serial: otro documento
    r = await s.panels([c.entry], t + 900);
    assert.equal(drand.asked.length, 1);
    const page = await s.served("network-log-1.json");
    assert.deepEqual([page.ctx, page.page, page.entries.length, page.entries[0][0]], ["arx-netlog-page-v1", 1, 5, 1]);
  } finally {
    drand.restore();
  }
});

test("lo que sus datos no confirman queda fuera por su nombre, sin afectar a los demás", async () => {
  const s = await setup();
  await s.delegate();
  const drand = withDrand();
  try {
    await s.poolAt(H - 1, s.pool, T0 + 60);
    const [a, b, c] = [await makeCase(s, 0), await makeCase(s, 1), await makeCase(s, 2)];
    const t = drawTime(a.at) + 30;
    const others = s.pool.map((p) => p.node).filter((n) => !b.entry.panel.some((m) => m.node === n));
    const changed = { ...b.entry, panel: [{ node: others[0] }, ...b.entry.panel.slice(1)] };
    let r = await s.panels([a.entry, changed, c.entry], t);
    assert.deepEqual([r.body.relay.ok, r.body.relay.out], [true, 1]);
    assert.deepEqual(inner((await s.served("network-panels.json")).relay.sign).out, [b.entry.case_id]);
    const va = castVotes(s, a, Array(5).fill("confirm"));
    const vc = castVotes(s, c, Array(4).fill("confirm"));
    r = await s.feed([itemOf(a, va, t + 600), itemOf(c, vc, t + 600)], t + 600);
    assert.deepEqual([r.body.relay.ok, inner((await s.served("network.json")).relay.sign).out], [true, [c.entry.case_id]]);
    // corregido, entra
    r = await s.panels([a.entry, b.entry, c.entry], t + 1200);
    assert.deepEqual([r.body.relay.ok, r.body.relay.out], [true, 0]);
  } finally {
    drand.restore();
  }
});

test("sin respuesta de drand el caso queda pendiente y entra en la publicación siguiente", async () => {
  const s = await setup();
  await s.delegate();
  await s.poolAt(H - 1, s.pool, T0 + 60);
  const c = await makeCase(s, 0);
  const t = drawTime(c.at) + 30;
  let drand = withDrand(() => null);
  try {
    const r = await s.panels([c.entry], t);
    assert.deepEqual([r.body.relay.ok, r.body.relay.out, r.body.relay.pending, drand.asked.length], [true, 1, 1, 2]);
  } finally {
    drand.restore();
  }
  drand = withDrand();
  try {
    assert.equal((await s.panels([c.entry], t + 600)).body.relay.out, 0);
  } finally {
    drand.restore();
  }
});

test("la foto de la piscina: con la red que el relevo ve, a su hora, y una sola por hora", async () => {
  const s = await setup();
  await s.delegate();
  const why = async (h, entries, now) => (await s.poolAt(h, entries, now)).body.relay;
  const strangers = [0, 1, 2].map((i) => ({ ...s.pool[i], node: sha(`other${i}`) }));
  assert.equal((await why(H - 1, [...s.pool, ...strangers], T0 + 60)).why, "pool members");
  assert.equal((await why(H - 1, s.pool.slice(0, 30), T0 + 70)).ok, true);    // la primera: nadie estaba antes
  assert.equal((await why(H - 1, s.pool, T0 + 80)).why, "another pool for that hour");
  assert.equal((await why(H - 5, s.pool, T0 + 90)).why, "late pool");
  assert.equal((await why(H, s.pool.slice(10), T0 + HOUR + 60)).why, "pool omissions");
  assert.equal((await why(H, s.pool, T0 + HOUR + 70)).ok, true);
});

test("una publicación cabe en las 50 consultas del plan gratuito", async () => {
  const s = await setup();
  await s.delegate();
  const drand = withDrand();
  try {
    await s.poolAt(H - 1, s.pool, T0 + 60);
    const cases = [];
    for (let i = 0; i < 20; i += 1) cases.push(await makeCase(s, i));
    const t = drawTime(cases[0].at) + 30;
    const seen = [];
    for (let k = 0; k < 3; k += 1) {
      s.env.DB.queries = 0;
      seen.push((await s.panels(cases.map((c) => c.entry), t + k * 600)).body.relay.pending);
      assert.ok(s.env.DB.queries <= 50, `${s.env.DB.queries}`);   // la página y el índice, juntas
    }
    assert.deepEqual(seen, [12, 4, 0]);
    const items = cases.map((c) => itemOf(c, castVotes(s, c, Array(5).fill("confirm")), t + 3000));
    s.env.DB.queries = 0;
    const r = await s.feed(items, t + 3000);
    assert.deepEqual([r.body.relay.ok, r.body.relay.out], [true, 0]);
    assert.ok(s.env.DB.queries <= 50, `${s.env.DB.queries}`);
  } finally {
    drand.restore();
  }
});
