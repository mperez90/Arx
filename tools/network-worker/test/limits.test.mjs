// Topes contra el abuso: ratelimit por prefijo en todo POST (antes de leer el cuerpo), y por día altas, informes y
// muestras por prefijo (20/40/30) y globales (vars). Un nodo conocido sigue latiendo aunque las altas estén llenas.

import assert from "node:assert/strict";
import { test } from "node:test";
import { NOW, bodies, keypair, makeEnv, post, publishPanels, wrapFor } from "./lib/helpers.mjs";

const D = 86400;
// IPs de /16 distintos: cada una es otro prefijo
const ipOf = (i) => `10.${i}.0.1`;

function fakeLimiter(limit) {
  const seen = new Map();
  return {
    seen,
    async limit({ key }) {
      seen.set(key, (seen.get(key) || 0) + 1);
      return { success: seen.get(key) <= limit };
    },
  };
}

test("ratelimit: 60 POST por minuto y prefijo, antes de leer el cuerpo; otro prefijo no se ve afectado", async () => {
  const RL = fakeLimiter(60);
  const env = makeEnv({ RL });
  const kp = await keypair();
  for (let i = 0; i < 60; i++) {
    const r = await post(env, "/network/v1/vote", bodies.vote(kp, "ee".repeat(32)), kp, { ip: "203.0.113.5" });
    assert.equal(r.status, 404, `#${i}`); // pasa el limitador; el caso no existe
  }
  const over = await post(env, "/network/v1/vote", bodies.vote(kp, "ee".repeat(32)), kp, { ip: "203.0.200.9" });
  assert.deepEqual([over.status, over.body.error], [429, "rate"], "mismo /16, mismo prefijo");
  const junk = await post(env, "/network/v1/beat", bodies.beat(kp), kp, { ip: "203.0.1.1" });
  assert.equal(junk.status, 429, "también en otra ruta");
  const other = await post(env, "/network/v1/beat", bodies.beat(kp), kp, { ip: "198.18.0.1" });
  assert.equal(other.status, 200);
  assert.equal(RL.seen.size, 2, "la clave es el prefijo HMAC, no la IP");
  assert.ok([...RL.seen.keys()].every((k) => /^[0-9a-f]{64}$/.test(k)));
});

test("ratelimit: un limitador que falla no tumba la red (los topes diarios siguen)", async () => {
  const env = makeEnv({ RL: { limit: async () => { throw new Error("binding caído"); } } });
  const kp = await keypair();
  assert.equal((await post(env, "/network/v1/beat", bodies.beat(kp), kp)).status, 200);
});

test("ratelimit caído: las altas conservan su tope exacto, y sin contadores no entra ninguna", async () => {
  const RL = { limit: async () => { throw new Error("binding caído"); } };
  const env = makeEnv({ RL });
  const got = [];
  for (let i = 0; i < 21; i++) {
    const kp = await keypair();
    got.push((await post(env, "/network/v1/beat", bodies.beat(kp), kp, { ip: "203.0.113.5" })).status);
  }
  assert.deepEqual(got, [...Array(20).fill(200), 429]);
  const DB = env.DB;
  const down = { prepare: (sql) => {
    if (/INTO counters/.test(sql)) throw new Error("D1 caída");
    return DB.prepare(sql);
  } };
  const kp = await keypair();
  const r = await post({ ...env, DB: down }, "/network/v1/beat", bodies.beat(kp), kp, { ip: "198.18.0.1" });
  assert.equal(r.status, 500);
  assert.equal((await DB.prepare("SELECT COUNT(*) AS n FROM nodes").first()).n, 20);
});

test("altas: 20 nodos nuevos por prefijo y día; un nodo conocido sigue latiendo; otro prefijo sí entra", async () => {
  const env = makeEnv();
  const keys = [];
  for (let i = 0; i < 20; i++) {
    const kp = await keypair();
    keys.push(kp);
    assert.equal((await post(env, "/network/v1/beat", bodies.beat(kp), kp, { ip: "203.0.113.5" })).status, 200, `#${i}`);
  }
  const extra = await keypair();
  const r = await post(env, "/network/v1/beat", bodies.beat(extra), extra, { ip: "203.0.7.7" });
  assert.deepEqual([r.status, r.body], [429, { error: "quota", scope: "prefix" }]);
  const known = await post(env, "/network/v1/beat", bodies.beat(keys[0], NOW + 600), keys[0],
    { ip: "203.0.113.5", now: NOW + 600 });
  assert.equal(known.status, 200, "el tope es de altas, no de latidos");
  assert.equal((await post(env, "/network/v1/beat", bodies.beat(extra), extra, { ip: "198.18.0.1" })).status, 200);
  // 24 h después, el prefijo vuelve a tener cupo
  const later = await keypair();
  assert.equal((await post(env, "/network/v1/beat", bodies.beat(later, NOW + D + 1), later,
    { ip: "203.0.113.5", now: NOW + D + 1 })).status, 200);
});

test("altas: un nodo que cambia de prefijo no libera el cupo de altas del primero", async () => {
  const env = makeEnv();
  const keys = [];
  for (let i = 0; i < 20; i++) {
    const kp = await keypair();
    keys.push(kp);
    await post(env, "/network/v1/beat", bodies.beat(kp), kp, { ip: "203.0.113.5" });
  }
  for (const kp of keys) {
    assert.equal((await post(env, "/network/v1/beat", bodies.beat(kp, NOW + 600), kp,
      { ip: "198.18.0.1", now: NOW + 600 })).status, 200);
  }
  const extra = await keypair();
  const r = await post(env, "/network/v1/beat", bodies.beat(extra, NOW + 600), extra,
    { ip: "203.0.113.5", now: NOW + 600 });
  assert.deepEqual(r.body, { error: "quota", scope: "prefix" });
});

test("altas: sin IP (prefijo desconocido) también hay tope: todas comparten uno", async () => {
  const env = makeEnv();
  for (let i = 0; i < 20; i++) {
    const kp = await keypair();
    assert.equal((await post(env, "/network/v1/beat", bodies.beat(kp), kp, { ip: null })).status, 200);
  }
  const kp = await keypair();
  assert.deepEqual((await post(env, "/network/v1/beat", bodies.beat(kp), kp, { ip: null })).body,
    { error: "quota", scope: "prefix" });
});

test("altas: tope global de vars (MAX_NEW_NODES_DAY); uno no válido vuelve al de serie, nunca a «sin tope»", async () => {
  const env = makeEnv({ MAX_NEW_NODES_DAY: "3" });
  for (let i = 0; i < 3; i++) {
    const kp = await keypair();
    assert.equal((await post(env, "/network/v1/beat", bodies.beat(kp), kp, { ip: ipOf(i) })).status, 200);
  }
  const kp = await keypair();
  assert.deepEqual((await post(env, "/network/v1/beat", bodies.beat(kp), kp, { ip: ipOf(9) })).body,
    { error: "quota", scope: "global" });
  for (const v of ["0", "-5", "abc", "", undefined]) {
    const e2 = makeEnv({ MAX_NEW_NODES_DAY: v });
    for (let i = 0; i < 4; i++) {
      const k = await keypair();
      assert.equal((await post(e2, "/network/v1/beat", bodies.beat(k), k, { ip: ipOf(i) })).status, 200, `${v}`);
    }
  }
});

test("informes: 40 por prefijo y día (dos nodos de 20); el tercero del mismo prefijo → 429 prefix", async () => {
  const env = makeEnv();
  for (let k = 0; k < 2; k++) {
    const kp = await keypair();
    for (let i = 0; i < 20; i++) {
      assert.equal((await post(env, "/network/v1/report", bodies.report(kp, NOW - i), kp, { ip: "203.0.113.5" }))
        .status, 200, `${k}/${i}`);
    }
  }
  const third = await keypair();
  const r = await post(env, "/network/v1/report", bodies.report(third), third, { ip: "203.0.9.9" });
  assert.deepEqual([r.status, r.body], [429, { error: "quota", scope: "prefix" }]);
  assert.equal((await post(env, "/network/v1/report", bodies.report(third), third, { ip: "198.18.0.1" })).status, 200);
});

test("informes: el tope por nodo se nombra «node» y el global (MAX_REPORTS_DAY) «global»", async () => {
  const env = makeEnv({ MAX_REPORTS_DAY: "2" });
  const a = await keypair();
  const b = await keypair();
  const c = await keypair();
  await post(env, "/network/v1/report", bodies.report(a), a, { ip: ipOf(1) });
  await post(env, "/network/v1/report", bodies.report(b), b, { ip: ipOf(2) });
  const r = await post(env, "/network/v1/report", bodies.report(c), c, { ip: ipOf(3) });
  assert.deepEqual([r.status, r.body], [429, { error: "quota", scope: "global" }]);
  const e2 = makeEnv();
  for (let i = 0; i < 20; i++) await post(e2, "/network/v1/report", bodies.report(a, NOW - i), a);
  assert.deepEqual((await post(e2, "/network/v1/report", bodies.report(a, NOW - 50), a)).body,
    { error: "quota", scope: "node" });
});

async function cases(env, kp, n, ip) {
  const ids = [];
  for (let i = 0; i < n; i++) {
    const r = await post(env, "/network/v1/report", bodies.report(kp, NOW - i), kp, { ip });
    assert.equal(r.status, 200);
    ids.push(r.body.case_id);
  }
  return ids;
}

test("muestras: 30 por prefijo y día; la 31.ª → 429 prefix; otro prefijo sí", async () => {
  const env = makeEnv();
  const kp = await keypair();
  const ids = await cases(env, kp, 11, "203.0.113.5");
  let sent = 0;
  for (const id of ids) {
    for (const s of ["11", "22", "33"]) {
      const r = await post(env, "/network/v1/samples", bodies.sample(kp, id, s.repeat(32), wrapFor(kp.pub)), kp,
        { ip: "203.0.113.5" });
      if (sent < 30) assert.equal(r.status, 200, `#${sent}`);
      else assert.deepEqual([r.status, r.body], [429, { error: "quota", scope: "prefix" }], `#${sent}`);
      sent += 1;
    }
  }
  const last = ids[ids.length - 1];
  const other = await post(env, "/network/v1/samples", bodies.sample(kp, last, "33".repeat(32), wrapFor(kp.pub)), kp,
    { ip: "198.18.0.1" });
  assert.equal(other.status, 200);
});

test("muestras: tope por caso «case» y global (MAX_SAMPLES_DAY) «global»", async () => {
  const env = makeEnv({ MAX_SAMPLES_DAY: "2" });
  const a = await keypair();
  const b = await keypair();
  const [ca] = await cases(env, a, 1, ipOf(1));
  const [cb] = await cases(env, b, 1, ipOf(2));
  for (const s of ["11", "22"]) {
    assert.equal((await post(env, "/network/v1/samples", bodies.sample(a, ca, s.repeat(32), wrapFor(a.pub)), a,
      { ip: ipOf(1) })).status, 200);
  }
  const g = await post(env, "/network/v1/samples", bodies.sample(b, cb, "11".repeat(32), wrapFor(b.pub)), b,
    { ip: ipOf(2) });
  assert.deepEqual([g.status, g.body], [429, { error: "quota", scope: "global" }]);
  // el duplicado sigue siendo idempotente con el tope lleno
  assert.deepEqual((await post(env, "/network/v1/samples", bodies.sample(a, ca, "11".repeat(32), wrapFor(a.pub)), a,
    { ip: ipOf(1) })).body, { ok: true, dup: true });
});

test("recuentos por rx_at con índice: el planificador usa los índices de cada tope", () => {
  const env = makeEnv();
  const plan = (sql) => env.DB.db.prepare(`EXPLAIN QUERY PLAN ${sql}`).all().map((r) => r.detail).join(" | ");
  const cases = [
    ["SELECT COUNT(*) FROM nodes WHERE born_prefix IS 'x' AND born_at > 1", "nodes_born_prefix"],
    ["SELECT COUNT(*) FROM nodes WHERE born_at > 1", "nodes_born"],
    ["SELECT COUNT(*) FROM reports WHERE node = 'x' AND rx_at > 1", "reports_node"],
    ["SELECT COUNT(*) FROM reports WHERE prefix_h IS 'x' AND rx_at > 1", "reports_prefix"],
    ["SELECT COUNT(*) FROM reports WHERE rx_at > 1", "reports_rx"],
    ["SELECT COUNT(*) FROM samples WHERE prefix_h IS 'x' AND rx_at > 1", "samples_prefix"],
    ["SELECT COUNT(*) FROM samples WHERE rx_at > 1", "samples_rx"],
    ["SELECT COUNT(*) FROM votes WHERE juror = 'x' AND rx_at > 1", "votes_juror"],
    ["SELECT COUNT(*) FROM votes WHERE prefix_h IS 'x' AND rx_at > 1", "votes_prefix"],
  ];
  for (const [sql, index] of cases) assert.match(plan(sql), new RegExp(index), sql);
});

test("votos (0.1.2, 02-H12): ≤ 100 por prefijo y día aunque cada llave esté bajo su tope; otro prefijo sí vota", async () => {
  const env = makeEnv();
  const reporter = await keypair();
  await post(env, "/network/v1/beat", bodies.beat(reporter), reporter, { ip: "198.18.0.1" });
  const ins = env.DB.db.prepare("INSERT INTO reports (case_id, node, payload, sig, rx_at, seq) VALUES (?, 'n', 'p', 's', ?, ?)");
  for (let i = 0; i < 120; i++) ins.run(i.toString(16).padStart(64, "0"), NOW, 5000 + i);
  // tres jurados del mismo prefijo (cada uno bajo sus 50 diarios): 50 + 50 entran, el voto 101 no
  const jurors = [];
  for (let k = 0; k < 3; k++) {
    const j = await keypair();
    jurors.push(j);
    assert.equal((await post(env, "/network/v1/beat", bodies.beat(j), j, { ip: "203.0.113.5" })).status, 200);
  }
  await publishPanels(env, Object.fromEntries(Array.from({ length: 120 },
    (_, i) => [i.toString(16).padStart(64, "0"), jurors.map((j) => j.pub)])));
  let n = 0;
  for (const j of jurors.slice(0, 2)) {
    for (let i = 0; i < 50; i++, n++) {
      const r = await post(env, "/network/v1/vote", bodies.vote(j, n.toString(16).padStart(64, "0")), j,
        { ip: "203.0.113.5" });
      assert.equal(r.status, 200, `#${n}`);
    }
  }
  const over = await post(env, "/network/v1/vote", bodies.vote(jurors[2], (100).toString(16).padStart(64, "0")),
    jurors[2], { ip: "203.0.77.7" });
  assert.deepEqual([over.status, over.body], [429, { error: "quota", scope: "prefix" }]);
  // el mismo jurado desde otro prefijo sí vota (el tope es del prefijo que llama)
  const other = await post(env, "/network/v1/vote", bodies.vote(jurors[2], (100).toString(16).padStart(64, "0")),
    jurors[2], { ip: "198.51.100.9" });
  assert.equal(other.status, 200);
  // 24 h después el prefijo vuelve a tener cupo
  const later = await post(env, "/network/v1/vote", bodies.vote(jurors[2], (101).toString(16).padStart(64, "0"),
    NOW + D + 1), jurors[2], { ip: "203.0.113.5", now: NOW + D + 1 });
  assert.equal(later.status, 200);
});

test("votos (0.1.2, 02-H12): una llave que nunca latió no vota, aunque el caso exista", async () => {
  const env = makeEnv();
  const reporter = await keypair();
  await post(env, "/network/v1/beat", bodies.beat(reporter), reporter);
  const caseId = (await post(env, "/network/v1/report", bodies.report(reporter), reporter)).body.case_id;
  const ghost = await keypair();
  const r = await post(env, "/network/v1/vote", bodies.vote(ghost, caseId), ghost);
  assert.deepEqual([r.status, r.body.error], [403, "unknown node"]);
  assert.equal(env.DB.db.prepare("SELECT COUNT(*) AS n FROM votes").get().n, 0);
});

test("votos (0.1.2, 02-H12, segunda vuelta): solo vota quien está en el panel publicado, y con un latido reciente", async () => {
  const env = makeEnv();
  const reporter = await keypair();
  await post(env, "/network/v1/beat", bodies.beat(reporter), reporter, { ip: "198.18.0.1" });
  const caseId = (await post(env, "/network/v1/report", bodies.report(reporter), reporter)).body.case_id;
  const [member, outsider, sleepy] = [await keypair(), await keypair(), await keypair()];
  for (const k of [member, outsider]) {
    assert.equal((await post(env, "/network/v1/beat", bodies.beat(k), k, { ip: "203.0.113.5" })).status, 200);
  }
  await post(env, "/network/v1/beat", bodies.beat(sleepy, NOW - 3 * D), sleepy, { ip: "203.0.113.5", now: NOW - 3 * D });
  await publishPanels(env, { [caseId]: [member.pub, sleepy.pub] });
  const out = await post(env, "/network/v1/vote", bodies.vote(outsider, caseId), outsider, { ip: "203.0.113.5" });
  assert.deepEqual([out.status, out.body.error], [403, "not on the panel"]);
  const old = await post(env, "/network/v1/vote", bodies.vote(sleepy, caseId), sleepy, { ip: "203.0.113.5" });
  assert.deepEqual([old.status, old.body.error], [403, "stale node"]);
  assert.equal((await post(env, "/network/v1/vote", bodies.vote(member, caseId), member, { ip: "203.0.113.5" })).status,
    200);
  assert.equal(env.DB.db.prepare("SELECT COUNT(*) AS n FROM votes").get().n, 1, "los de fuera no gastan el cupo");
});

test("votos (0.1.2, 02-H12, segunda vuelta): un panel publicado después se ve sin esperar a la memoria del aislado", async () => {
  const env = makeEnv();
  const reporter = await keypair();
  await post(env, "/network/v1/beat", bodies.beat(reporter), reporter, { ip: "198.18.0.1" });
  const caseId = (await post(env, "/network/v1/report", bodies.report(reporter), reporter)).body.case_id;
  const juror = await keypair();
  await post(env, "/network/v1/beat", bodies.beat(juror), juror, { ip: "203.0.113.5" });
  const early = await post(env, "/network/v1/vote", bodies.vote(juror, caseId), juror, { ip: "203.0.113.5" });
  assert.equal(early.status, 403);
  await publishPanels(env, { [caseId]: [juror.pub] });
  const r = await post(env, "/network/v1/vote", bodies.vote(juror, caseId, NOW + 1), juror,
    { ip: "203.0.113.5", now: NOW + 1 });
  assert.equal(r.status, 200);
});
