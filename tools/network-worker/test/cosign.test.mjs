// 0.1.3 · La segunda firma: el relevo repite el sorteo con sus datos, firma lo que sostiene, nombra lo que no, y apunta
// cada documento en un registro encadenado. Con red "prod" y llaves de prueba; drand, simulado.

import { createHash, randomBytes } from "node:crypto";
import assert from "node:assert/strict";
import { test } from "node:test";
import { genesis, link } from "../src/cosign.js";
import { digests64, draw, drandRound, drawTime, jurySize, need, poolHour, poolRoot } from "../src/jury.js";
import { NOW, call, keypair, post, request, seal } from "./lib/helpers.mjs";
import { D1 } from "./lib/d1.mjs";
import { DAY, H, HOUR, T0, castVotes, inner, iso, sha, itemOf, load, makeCase, setup, withDrand } from "./lib/network.mjs";

const V = load("jury.json");
const L = load("netlog.json");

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
    // con el plazo abierto y un voto por llegar el caso aún puede cambiar
    r = await s.feed([itemOf(c, votes, t + 600)], t + 600);
    assert.deepEqual([r.body.relay.ok, r.body.relay.out, r.body.relay.n], [true, 1, 3]);
    const end = c.entry.deadline + 60;
    r = await s.feed([itemOf(c, votes, t + 600)], end);
    assert.deepEqual([r.body.relay.ok, r.body.relay.out, r.body.relay.n], [true, 0, 4]);
    // lo servido: la firma habla de los bytes del documento, y la cola lleva hasta la cabeza
    const doc = await s.served("network.json");
    const sign = inner(doc.relay.sign);
    assert.deepEqual([sign.ctx, sign.net, sign.name, sign.doc, sign.ok, sign.out, sign.entry], ["arx-relay-sign-v1", "prod",
      "network.json", sha(Buffer.from(doc.feed.payload, "base64")), true, [], 4]);
    let h = await genesis("prod");
    assert.deepEqual(doc.relay.log.from, { n: 0, h });
    for (const [n, name, d, at] of doc.relay.log.entries) h = await link(h, { n, name, doc: d, at });
    assert.deepEqual(sign.log, { n: 4, head: h });
    // la misma publicación otra vez no añade entradas, y el sorteo no se repite
    r = await s.feed([itemOf(c, votes, t + 600)], end + 100);
    assert.equal(r.body.relay.n, 5);     // otro serial: otro documento
    r = await s.panels([c.entry], end + 900);
    assert.equal(drand.asked.length, 1);
    const page = await s.served("network-log-1.json");
    assert.deepEqual([page.ctx, page.page, page.entries.length, page.entries[0][0]], ["arx-netlog-page-v1", 1, 6, 1]);
  } finally {
    drand.restore();
  }
});

test("feed en varias páginas: cada una con su firma y su entrada, y cada documento en su nombre", async () => {
  const s = await setup();
  await s.delegate();
  const drand = withDrand();
  try {
    await s.poolAt(H - 1, s.pool, T0 + 60);
    const [a, b] = [await makeCase(s, 0), await makeCase(s, 1)];
    await s.panels([a.entry, b.entry], drawTime(a.at) + 30);
    const end = a.entry.deadline + 60;
    const items = [a, b].map((c) => itemOf(c, castVotes(s, c, Array(5).fill("confirm")), end));
    let r = await s.feedPage(2, [items[1]], end);
    assert.deepEqual([r.status, r.body.relay.ok, r.body.relay.out], [200, true, 0]);
    r = await s.feed([items[0]], end + 1, { pages: [end] });
    assert.deepEqual([r.body.relay.ok, r.body.relay.out], [true, 0]);
    const doc = await s.served("network-2.json");
    const sign = inner(doc.relay.sign);
    assert.deepEqual([sign.name, sign.doc, sign.ok, sign.out], ["network-2.json",
      sha(Buffer.from(doc.feed.payload, "base64")), true, []]);
    assert.deepEqual(doc.relay.log.entries.at(-1).slice(0, 2), [sign.entry, "network-2.json"]);
    // la página 3 no se guarda como la 2, ni una página como la primera
    assert.equal((await s.feedPage(3, [items[1]], end + 2, {}, 2)).body.relay.ok, false);
    assert.equal((await s.feedPage(2, [], end + 3, { kind: "network-feed" })).body.relay.ok, false);
    assert.equal((await s.feed([], end + 4, { kind: "network-feed-page", page: 1 })).body.relay.ok, false);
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
    r = await s.feed([itemOf(a, va, t + 600), itemOf(c, vc, t + 600)], a.entry.deadline + 60);
    assert.deepEqual([r.body.relay.ok, inner((await s.served("network.json")).relay.sign).out], [true, [c.entry.case_id]]);
    // corregido, entra
    r = await s.panels([a.entry, b.entry, c.entry], a.entry.deadline + 900);
    assert.deepEqual([r.body.relay.ok, r.body.relay.out], [true, 0]);
  } finally {
    drand.restore();
  }
});

test("sin respuesta de drand el caso queda fuera por su nombre y entra en la publicación siguiente", async () => {
  const s = await setup();
  await s.delegate();
  await s.poolAt(H - 1, s.pool, T0 + 60);
  const c = await makeCase(s, 0);
  const t = drawTime(c.at) + 30;
  let drand = withDrand(() => null);
  try {
    const r = await s.panels([c.entry], t);
    assert.deepEqual([r.body.relay.ok, r.body.relay.out, r.body.relay.pending, drand.asked.length], [true, 1, 0, 2]);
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
    const left = [];
    for (let k = 0; k < 3; k += 1) {
      s.env.DB.queries = 0;
      const { relay } = (await s.feed(items, cases[0].entry.deadline + 60 + k)).body;
      left.push([relay.ok, relay.out, relay.pending]);
      assert.ok(s.env.DB.queries <= 50, `${s.env.DB.queries}`);
    }
    assert.deepEqual(left, [[true, 12, 12], [true, 4, 4], [true, 0, 0]]);
  } finally {
    drand.restore();
  }
});

// lo que firma quien revisa un caso con vetos, y su delegación
async function reviewed(s, c, vetoes, over = {}, delegation = {}) {
  const key = await keypair();
  const sealed = await seal({ ctx: "arx-overrule-v1", net: "prod", case_id: c.entry.case_id, at: NOW,
    vetoes: vetoes.map((v) => sha(Buffer.from(v.payload, "base64"))).sort(), ...over }, key);
  return { delegation: await seal({ kind: "reviewer-delegation", ctx: "arx-delegation-v1", net: "prod", serial: 1,
    reviewer_key: key.pub, not_before: iso(NOW - DAY), not_after: iso(NOW + 20 * DAY), ...delegation }, s.asl),
  cases: { [c.entry.case_id]: sealed } };
}

async function voted(verdicts, i = 0) {
  const s = await setup();
  await s.delegate();
  await s.poolAt(H - 1, s.pool, T0 + 60);
  const c = await makeCase(s, i);
  const t = drawTime(c.at) + 30;
  await s.panels([c.entry], t);
  const votes = castVotes(s, c, verdicts);
  const item = itemOf(c, votes.filter((_, k) => verdicts[k] === "confirm"), t + 600);
  return { s, c, votes, item, vetoes: votes.filter((_, k) => verdicts[k] === "veto"), end: c.entry.deadline + 60 };
}
const FIVE = Array(5).fill("confirm");

test("un caso con el veto de una red se sostiene con la firma de quien lo revisó sobre ese mismo veto", async () => {
  const drand = withDrand();
  try {
    const { s, c, item, vetoes, end } = await voted([...FIVE, "veto"]);
    let at = end;
    const out = async (overruled) => {
      const r = await s.feed([item], (at += 600), overruled ? { overruled } : {});
      return r.body.relay.out;
    };
    assert.equal(await out(), 1);
    const other = sha("otro");
    for (const wrong of [await reviewed(s, c, []), await reviewed(s, c, vetoes, { vetoes: [other] }),
      await reviewed(s, c, vetoes, { case_id: other }), await reviewed(s, c, vetoes, { net: "lab" }),
      await reviewed(s, c, vetoes, {}, { net: "lab" }), await reviewed(s, c, vetoes, {}, { kind: "relay-delegation" }),
      await reviewed(s, c, vetoes, {}, { not_after: iso(NOW + 60 * DAY) }), { delegation: null, cases: null }]) {
      assert.equal(await out(wrong), 1);
    }
    const good = await reviewed(s, c, vetoes);
    assert.equal(await out(good), 0);
    assert.equal(await out(good), 0);
    // la llave de quien revisa, retirada por la maestra: su firma ya no cuenta
    const key = inner(good.delegation).reviewer_key;
    const rev = JSON.stringify(await seal({ kind: "network-revocations", reviewer_revoked: [key] }, s.asl));
    s.env.DB.db.prepare("INSERT INTO published (name, body, sha256, at, rx_at) VALUES ('network-revocations.json', ?, ?, 1, 1)")
      .run(rev, sha(rev));
    assert.equal(await out(good), 1);
  } finally {
    drand.restore();
  }
});

test("los vetos de dos redes cierran el caso, con firma o sin ella", async () => {
  const drand = withDrand();
  try {
    const { s, c, item, vetoes, end } = await voted([...FIVE, "veto", "veto"]);
    assert.equal((await s.feed([item], end)).body.relay.out, 1);
    assert.equal((await s.feed([item], end + 600, { overruled: await reviewed(s, c, vetoes) })).body.relay.out, 1);
  } finally {
    drand.restore();
  }
});

test("antes del plazo se espera a todos los votos, y uno que llega pasado el plazo no cuenta", async () => {
  const drand = withDrand();
  try {
    const { s, c, item, end } = await voted(FIVE);
    assert.equal((await s.feed([item], T0 + 2 * HOUR)).body.relay.out, 1);
    const late = { ...c, entry: { ...c.entry, panel: c.entry.panel.slice(5) } };
    castVotes(s, late, ["veto"], end);
    assert.equal((await s.feed([item], end + 600)).body.relay.out, 0);
  } finally {
    drand.restore();
  }
});

test("con `signed`, un índice sin segunda firma no se guarda y se sigue sirviendo el anterior", async () => {
  const s = await setup();
  await s.delegate();
  assert.equal((await s.poolAt(H - 1, s.pool, T0 + 60)).status, 200);
  const before = await s.served("network-pool.json");
  s.more = { signed: true };
  const bad = await s.poolAt(H, s.pool.slice(10), T0 + HOUR + 60);
  assert.deepEqual([bad.status, bad.body.error, bad.body.relay.why], [503, "second signature", "pool omissions"]);
  assert.deepEqual(await s.served("network-pool.json"), before);
  assert.equal((await s.poolAt(H, s.pool, T0 + HOUR + 90)).status, 200);
  delete s.env.RELAY_SIGN_KEY;
  assert.equal((await s.poolAt(H + 1, s.pool, T0 + 2 * HOUR + 60)).status, 503);
});

test("una foto que aún no se sostiene se vuelve a cotejar con los datos del momento", async () => {
  const s = await setup();
  await s.delegate();
  const some = s.pool.slice(0, 4).map((p) => p.node);
  const days = s.env.DB.db.prepare("UPDATE nodes SET day = ? WHERE node = ?");
  const day = s.env.DB.db.prepare("SELECT day FROM nodes LIMIT 1").get().day;
  for (const n of some) days.run(day - 20, n);
  assert.equal((await s.poolAt(H - 1, s.pool, T0 + 60)).body.relay.why, "pool members");
  for (const n of some) days.run(day, n);
  assert.equal((await s.poolAt(H - 1, s.pool, T0 + 700)).body.relay.ok, true);
});

test("cuando lo que queda fuera es más que lo que entra, la firma nombra lo que entra", async () => {
  const drand = withDrand();
  try {
    const { s, item, end } = await voted(FIVE);
    const others = Array.from({ length: 230 }, (_, i) => ({ ...item, case_id: sha(`caso${i}`) }));
    const r = await s.feed([item, ...others], end);
    const sign = inner((await s.served("network.json")).relay.sign);
    assert.deepEqual([r.body.relay.out, sign.out, sign.only], [230, [], [item.case_id]]);
  } finally {
    drand.restore();
  }
});

test("el registro dice de qué entrada parte cada página", async () => {
  const s = await setup();
  await s.delegate();
  await s.poolAt(H - 1, s.pool, T0 + 60);
  await s.poolAt(H, s.pool, T0 + HOUR + 60);
  s.env.DB.db.exec("DELETE FROM netlog WHERE n = 1");
  const page = await s.served("network-log-1.json");
  assert.deepEqual(page.first, [2, s.env.DB.db.prepare("SELECT h FROM netlog WHERE n = 2").get().h]);
  assert.equal(page.entries[0][0], 2);
});

test("los resúmenes del sorteo son el SHA-256 de la semilla y cada llave", () => {
  const seed = randomBytes(32);
  const nodes = Array.from({ length: 64 }, () => randomBytes(32).toString("hex"));
  const got = digests64(Int32Array.from({ length: 8 }, (_, i) => seed.readInt32BE(i * 4)), nodes);
  nodes.forEach((node, k) => {
    const want = createHash("sha256").update(seed).update(Buffer.from(node, "hex")).digest();
    assert.deepEqual([...got.subarray(k * 8, k * 8 + 8)], Array.from({ length: 8 }, (_, i) => want.readUInt32BE(i * 4)));
  });
});
