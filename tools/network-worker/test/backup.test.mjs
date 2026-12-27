// 0.1.3 · La copia diaria del relevo y cómo se pone en una base nueva, de principio a fin sobre node:sqlite.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { link, sealWith, signer } from "../src/cosign.js";
import { D1 } from "./lib/d1.mjs";
import { keypair, post, seal } from "./lib/helpers.mjs";
import { DAY, H, HOUR, T0, castVotes, inner, itemOf, makeCase, setup, sha, withDrand } from "./lib/network.mjs";

const headOf = (page) => inner(JSON.parse(page.split("\n")[0]));
const all = (s, sql, ...a) => s.env.DB.db.prepare(sql).all(...a).map((r) => ({ ...r }));
const beating = (s, t) => s.env.DB.db.prepare("UPDATE nodes SET rx_at = ?, last_at = ?").run(t, t);
const rise = async (s) => {                      // otra base, y el estado que vive en memoria con la anterior
  s.env.DB = new D1();
};

// Una red con una foto publicada, un caso cerrado con su vacuna y otro votándose
async function living() {
  const s = await setup();
  await s.delegate();
  const drand = withDrand();
  const said = [];
  const keep = (r) => {
    assert.equal(r.body.relay?.ok, true, JSON.stringify(r.body));
    said.push(r.body.relay);
    return r;
  };
  keep(await s.poolAt(H - 1, s.pool, T0 + 60));
  const c = await makeCase(s, 0);
  const t = c.entry.deadline;
  keep(await s.panels([c.entry], T0 + 3000));
  const item = itemOf(c, castVotes(s, c, Array(c.entry.panel.length).fill("confirm")), t + 60);
  assert.equal(keep(await s.feed([item], t + 60)).body.relay.out, 0);
  return { s, drand, said, c, item, t, keep };
}

test("una base nueva recupera lo que el relevo sabía: la foto del mismo día y las vacunas vigentes", async () => {
  const { s, drand, said, item, t, keep } = await living();
  try {
    beating(s, t + HOUR);
    const pages = await s.copy(t + HOUR);
    assert.deepEqual(pages.map((p) => headOf(p).part).filter((x, i, l) => x !== l[i - 1]), ["nodes", "held", "pools", "alerts", "canaries", "log"]);
    // después de la copia el relevo apunta algo más en su registro: lo guarda quien publica, con la cabeza firmada
    const before = said.length;
    keep(await s.feed([item], t + 2 * HOUR, { note: "x" }));
    const entries = said.slice(before).map((x) => x.entry);
    const log = said.at(-1).log;
    assert.equal(entries.length, 1);
    const [was, chain] = [all(s, "SELECT node, born_at, days, juror FROM nodes ORDER BY node"), all(s, "SELECT * FROM netlog ORDER BY n")];

    await rise(s);
    const now = t + 6 * HOUR;
    const r = await s.restore(pages, now, { entries, log, floors: { nodes: 5000, reports: 70, votes: 80, samples: 0 } });
    assert.deepEqual([r.status, r.body.done], [200, true], JSON.stringify(r.body));
    assert.deepEqual(all(s, "SELECT node, born_at, days, juror FROM nodes ORDER BY node"), was);
    assert.deepEqual(all(s, "SELECT * FROM netlog ORDER BY n"), chain);
    // repetir la petición no cambia nada
    assert.equal((await s.restore(pages, now + 1, { entries, log })).body.done, true);

    assert.equal((await s.delegate({}, now + 2)).status, 200);
    beating(s, now + 30);
    const h = Math.floor(now / HOUR);
    const pool = await s.poolAt(h - 1, s.pool, now + 60);
    assert.equal(pool.body.relay?.ok, true, JSON.stringify(pool.body));
    const feed = await s.feed([item], now + 120);
    assert.deepEqual([feed.body.relay.ok, feed.body.relay.out], [true, 0], JSON.stringify(feed.body));
    // y el registro sigue donde iba
    assert.equal(all(s, "SELECT MIN(n) AS a, MAX(n) AS z, COUNT(*) AS n FROM netlog")[0].n, feed.body.relay.n);
    assert.ok(feed.body.relay.n > chain.at(-1).n);
  } finally {
    drand.restore();
  }
});

test("un caso que se estaba votando sigue: su jurado y la foto de su sorteo van en la copia", async () => {
  const { s, drand, item, t, keep } = await living();
  try {
    beating(s, t);
    keep(await s.poolAt(Math.floor(t / HOUR) - 1, s.pool, t + 100));
    const d = await makeCase(s, 1, t + 600);
    keep(await s.panels([d.entry], t + 4000));
    const pages = await s.copy(t + 4100);
    await rise(s);
    const log = await lastHead(s, pages);
    assert.equal((await s.restore(pages, t + 4200, { log })).body.done, true);
    const votes = castVotes(s, d, Array(d.entry.panel.length).fill("confirm"), t + 5000);
    assert.equal((await s.delegate({}, t + 4300)).status, 200);
    const end = d.entry.deadline + 60;
    beating(s, end);
    const r = await s.feed([item, itemOf(d, votes, end)], end);
    assert.deepEqual([r.body.relay.ok, r.body.relay.out], [true, 0], JSON.stringify(r.body));
  } finally {
    drand.restore();
  }
});

// la cabeza firmada que la autoridad tendría guardada: la de la última entrada de la copia
async function lastHead(s, pages) {
  const last = JSON.parse(pages.at(-1).split("\n")[1]).at(-1);
  return sealWith(await signer(s.env), { ctx: "arx-relay-head-v1", net: "prod", n: last[0], head: last[4], at: T0 });
}

test("un nodo que latió antes en la base nueva conserva su latido y recupera antigüedad y días", async () => {
  const s = await setup();
  const kp = await keypair();
  const beat = async (at) => post(s.env, "/network/v1/beat", { ctx: "arx-beat-v1", net: "prod", at, node: kp.pub,
    x25519: "ab".repeat(32), ai: true, participate: true, version: "0.1.3" }, kp, { now: at });
  for (let d = 0; d < 9; d += 1) assert.equal((await beat(T0 + d * DAY)).status, 200);
  const at = T0 + 8 * DAY + HOUR;
  const row = () => all(s, "SELECT born_at, day, days, seq, env FROM nodes WHERE node = ?", kp.pub)[0];
  const was = row();
  const pages = await s.copy(at);
  await rise(s);
  const cursor = was.seq + 40;
  assert.equal((await beat(at + 20 * HOUR)).status, 200);     // el primero de una base nueva: nace ese día
  assert.equal(row().seq, 1);
  assert.equal((await s.restore(pages, at + 20 * HOUR + 5, { floors: { nodes: cursor } })).body.done, true);
  const now = row();
  assert.deepEqual([now.born_at, now.day, now.seq], [was.born_at, was.day, cursor + 1]);
  assert.equal(now.days, was.days);
  assert.notEqual(now.env, "{}");
  // los que solo están en la copia no se exportan hasta que laten, y lo nuevo se numera detrás de lo que ya leyó
  assert.equal(all(s, "SELECT COUNT(*) AS n FROM nodes WHERE seq > 0")[0].n, 1);
  assert.equal((await beat(at + 30 * HOUR)).status, 200);
  assert.ok(row().seq > cursor + 1);
  assert.equal(row().days & 1, 1);
});

test("los canales de aviso y los canarios con eco van en la copia, tal como los guarda", async () => {
  const s = await setup();
  const put = (sql, ...a) => s.env.DB.db.prepare(sql).run(...a);
  for (let i = 0; i < 401; i += 1) {
    put("INSERT INTO life_alerts (node, owner, box, at) VALUES (?, ?, ?, ?)", sha(`n${i}`), "ab".repeat(16), `box${i}`, T0 + i);
  }
  for (let i = 0; i < 801; i += 1) {
    put("INSERT INTO canary_tokens (tid, pubid, box, exp_day, born_day) VALUES (?, ?, ?, ?, ?)", sha(`t${i}`), sha(`p${i}`),
      sha(`b${i}`), 20900 + i, 20800);
  }
  const was = ["life_alerts ORDER BY node", "canary_tokens ORDER BY tid"].map((x) => all(s, `SELECT * FROM ${x}`));
  const pages = await s.copy(T0 + 60);
  assert.deepEqual(pages.map((p) => headOf(p)).filter((h) => ["alerts", "canaries"].includes(h.part)).map((h) => h.n),
    [400, 1, 800, 1]);
  await rise(s);
  assert.equal((await s.restore(pages, T0 + 90)).body.done, true);
  assert.deepEqual(["life_alerts ORDER BY node", "canary_tokens ORDER BY tid"].map((x) => all(s, `SELECT * FROM ${x}`)), was);
});

test("con una orden de la maestra se puede volver a una copia más vieja que la última puesta", async () => {
  const s = await setup();
  const [older, newer] = [await s.copy(T0 + 30), await s.copy(T0 + 60)];
  await rise(s);
  assert.equal((await s.restore(newer, T0 + 90)).body.done, true);
  const order = await seal({ ctx: "arx-relay-restore-v1", kind: "relay-restore", net: "prod", id: headOf(older[0]).id,
    key: headOf(older[0]).key, at: T0 + 90, not_after: T0 + DAY, pages: older.map((p) => sha(p.split("\n")[0])) }, s.asl);
  assert.equal((await s.restorePage(older[0], T0 + 91)).body.error, "older than the last one");
  assert.equal((await s.restore(older, T0 + 92, { order })).body.done, true);
});

test("la migración de la copia se puede repetir", async () => {
  const s = await setup();
  await s.copy(T0 + 60);
  const was = all(s, "SELECT * FROM copies");
  s.env.DB.db.exec(readFileSync(new URL("../migrations/0008_copies.sql", import.meta.url), "utf8"));
  assert.deepEqual(all(s, "SELECT * FROM copies"), was);
});

test("se ponen las páginas enteras, en orden, de este relevo y de hace 48 horas como mucho", async () => {
  const s = await setup();
  const pages = await s.copy(T0 + 60);
  const older = await s.copy(T0 + 30);
  const other = await setup();
  await rise(s);
  const err = async (page, now, more) => {
    const r = await s.restorePage(page, now, more);
    return [r.status, r.body.error];
  };
  assert.deepEqual(await err(pages[1], T0 + 90), [409, "page"]);
  assert.deepEqual(await err(pages[0], T0 + 60 + 48 * HOUR + 1), [409, "old copy"]);
  assert.equal((await err(`${pages[0]} `, T0 + 90))[0], 400);
  assert.equal((await err((await other.copy(T0 + 60))[0], T0 + 90))[0], 400);
  assert.equal((await s.restorePage(pages[0], T0 + 90)).body.k, 1);
  assert.deepEqual(await err(older[1], T0 + 91), [409, "page"]);
  assert.equal((await s.restore(pages, T0 + 92)).body.done, true);
  assert.deepEqual(await err(older[0], T0 + 93), [409, "older than the last one"]);
  const s2 = await setup();                                  // una base con su propio registro no se toca
  assert.equal((await s2.delegate()).status, 200);
  await s2.poolAt(H - 1, s2.pool, T0 + 60);
  const r = await s2.restore(await s2.copy(T0 + 70), T0 + 80);
  assert.deepEqual([r.status, r.body.error], [409, "this database has its own log"]);
});

test("el registro se repone hasta la última cabeza que firmó", async () => {
  const { s, drand, said, item, t, keep } = await living();
  drand.restore();
  const pages = await s.copy(t + HOUR);
  const n = said.length;
  keep(await s.feed([item], t + 2 * HOUR, { note: "a" }));
  keep(await s.feed([item], t + 3 * HOUR, { note: "b" }));
  const entries = said.slice(n).map((x) => x.entry);
  const log = said.at(-1).log;
  await rise(s);
  const now = t + 4 * HOUR;
  await s.restore(pages.slice(0, -1), now);
  const last = (more) => s.restorePage(pages.at(-1), now, more);
  assert.equal((await last({ entries: entries.slice(0, 1), log })).body.error, "log");
  assert.equal((await last({ entries: entries.slice(1), log })).body.error, "entries");
  assert.equal((await last({ entries })).body.error, "log");
  assert.equal((await last({ entries, log: said.at(-2).log })).body.error, "log");
  assert.equal((await last({ entries, log })).body.done, true);
});

test("un día con muchas publicaciones detrás de la copia también cabe", async () => {
  const { s, drand, said, t } = await living();
  drand.restore();
  const pages = await s.copy(t + HOUR);
  let { n, head } = inner(said.at(-1).log);
  const entries = [];
  for (let i = 0; i < 1500; i += 1) {
    const e = { n: n += 1, name: "network.json", doc: sha(`d${i}`), at: t + HOUR + i };
    head = await link(head, e);
    entries.push([e.n, e.name, e.doc, e.at]);
  }
  const log = await sealWith(await signer(s.env), { ctx: "arx-relay-head-v1", net: "prod", n, head, at: t + 3 * HOUR });
  await rise(s);
  assert.equal((await s.restore(pages, t + 4 * HOUR, { entries, log })).body.done, true);
  assert.deepEqual(all(s, "SELECT MAX(n) AS n, COUNT(*) AS c FROM netlog"), [{ n, c: n }]);
});

test("la orden de la maestra pone una copia de la llave anterior, también en una base con historia", async () => {
  const { s, drand, item, t } = await living();
  try {
    beating(s, t + HOUR);
    const pages = await s.copy(t + HOUR);
    const key = headOf(pages[0]).key;
    await rise(s);
    s.env.RELAY_SIGN_KEY = sha("otra");
    const now = t + 72 * HOUR;
    beating(s, now);
    const order = (over = {}, by = s.asl) => seal({ ctx: "arx-relay-restore-v1", kind: "relay-restore", net: "prod",
      id: headOf(pages[0]).id, key, at: now, not_after: now + DAY, pages: pages.map((p) => sha(p.split("\n")[0])), ...over }, by);
    assert.equal((await s.restore(pages, now)).status, 400);
    const said = async (o) => (await s.restorePage(pages[0], now, { order: await o })).body.error;
    assert.equal(await said(order({}, s.nas)), "order");
    assert.equal(await said(order({ not_after: now - 1 })), "order: not in force");
    assert.equal(await said(order({ not_after: now + 30 * DAY })), "order: not in force");
    assert.equal(await said(order({ pages: [sha("x")] })), "order: another copy");
    assert.equal((await s.delegate({ serial: 2 }, now)).status, 200);
    beating(s, now);
    await s.poolAt(Math.floor(now / HOUR) - 1, s.pool, now + 5);    // ya empezó otro registro
    assert.ok(all(s, "SELECT 1 AS x FROM netlog").length);
    const r = await s.restore(pages, now + 10, { order: await order() });
    assert.equal(r.body.done, true, JSON.stringify(r.body));
    beating(s, now + 20);
    const pool = await s.poolAt(Math.floor(now / HOUR) - 1, s.pool, now + 60);
    assert.equal(pool.body.relay?.ok, true, JSON.stringify(pool.body));
    const feed = await s.feed([item], now + 120);
    assert.deepEqual([feed.body.relay.ok, feed.body.relay.out], [true, 0], JSON.stringify(feed.body));
  } finally {
    drand.restore();
  }
});

test("copiar pide la página que toca y necesita la llave y la migración", async () => {
  const s = await setup();
  const ask = async (id, k, now = T0 + 60) => (await post(s.env, "/network/v1/copy", { ctx: "arx-copy-v1", net: "prod",
    at: now, node: s.nas.pub, path: "/network/v1/copy", id, k }, s.nas, { now }));
  const { id } = headOf((await ask("", 0)).body);
  assert.equal((await ask(id, 2)).status, 409);
  assert.equal((await ask("00", 1)).status, 409);
  assert.equal((await ask(id, 1)).status, 200);
  s.env.RELAY_SIGN_KEY = undefined;
  assert.deepEqual([(await ask("", 0)).body.error], ["signing key"]);
  s.env.RELAY_SIGN_KEY = sha("x");
  s.env.DB = new D1({ upTo: "0007" });
  assert.deepEqual([(await ask("", 0)).body.error], ["migration"]);
});
