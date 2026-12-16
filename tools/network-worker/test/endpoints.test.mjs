// Cada endpoint: lo que guarda, sus topes y sus rechazos; rutas viejas y desconocidas.

import assert from "node:assert/strict";
import { test } from "node:test";
import { b64encode } from "../src/envelope.js";
import { NOW, bodies, call, keypair, makeEnv, post, publishPanels, request, wrapFor } from "./lib/helpers.mjs";

const count = (env, table) => env.DB.db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get().n;

async function withCase(env) {
  const rep = await keypair();
  await post(env, "/network/v1/beat", bodies.beat(rep), rep);
  const r = await post(env, "/network/v1/report", bodies.report(rep), rep);
  assert.equal(r.status, 200);
  return { rep, caseId: r.body.case_id };
}

test("beat: alta y actualización del nodo; at repetido o anterior → 409; antes de 10 min → 429", async () => {
  const env = makeEnv();
  const kp = await keypair();
  assert.equal((await post(env, "/network/v1/beat", bodies.beat(kp), kp)).status, 200);
  const row = env.DB.db.prepare("SELECT * FROM nodes").get();
  assert.equal(row.node, kp.pub);
  assert.equal(row.last_at, NOW);
  assert.equal(row.rx_at, NOW);
  assert.deepEqual(Object.keys(JSON.parse(row.env)).sort(), ["node", "payload", "sig"]);
  // el mismo sobre otra vez (repetición) y uno con at anterior
  assert.equal((await post(env, "/network/v1/beat", bodies.beat(kp), kp, { now: NOW + 700 })).status, 401);
  assert.equal((await post(env, "/network/v1/beat", bodies.beat(kp, NOW), kp, { now: NOW + 200 })).status, 409);
  assert.equal((await post(env, "/network/v1/beat", bodies.beat(kp, NOW - 10), kp, { now: NOW + 200 })).status, 409);
  assert.equal((await post(env, "/network/v1/beat", bodies.beat(kp, NOW + 100), kp, { now: NOW + 100 })).status, 429);
  const ok = await post(env, "/network/v1/beat", bodies.beat(kp, NOW + 600, { version: "0.1.0rc12" }), kp,
    { now: NOW + 600 });
  assert.equal(ok.status, 200);
  const after = env.DB.db.prepare("SELECT last_at, seq FROM nodes").get();
  assert.deepEqual({ ...after }, { last_at: NOW + 600, seq: 2 });
  assert.equal(count(env, "nodes"), 1);
});

test("beat: forma del payload (x25519 hex, ai/participate booleanos, version ≤ 32)", async () => {
  const env = makeEnv();
  const kp = await keypair();
  for (const extra of [{ x25519: "zz" }, { ai: "yes" }, { participate: 1 }, { version: "v".repeat(33) },
    { version: 7 }]) {
    const r = await post(env, "/network/v1/beat", bodies.beat(kp, NOW, extra), kp);
    assert.deepEqual([r.status, r.body.error], [400, "payload"], JSON.stringify(extra));
  }
});

test("beat: la prueba de instancia (rc12) viaja cifrada y acotada; el relevo no la abre", async () => {
  const env = makeEnv();
  const kp = await keypair();
  const sealed = "A".repeat(2000) + "==";
  assert.equal((await post(env, "/network/v1/beat", bodies.beat(kp, NOW, { attest: sealed }), kp)).status, 200);
  for (const attest of [7, "no base64!", ""]) {
    const other = await keypair();
    const r = await post(env, "/network/v1/beat", bodies.beat(other, NOW, { attest }), other);
    assert.deepEqual([r.status, r.body.error], [400, "payload"], String(attest).slice(0, 20));
  }
  const big = await keypair();   // demasiado grande: lo para el tope del cuerpo (413) o el de la forma (400)
  const r = await post(env, "/network/v1/beat", bodies.beat(big, NOW, { attest: "A".repeat(12004) }), big);
  assert.ok([400, 413].includes(r.status), String(r.status));
});

test("report: case_id, duplicado idempotente, como mucho 20 por nodo en 24 h, objetivo ≤ 45 caracteres", async () => {
  const env = makeEnv();
  const kp = await keypair();
  const first = await post(env, "/network/v1/report", bodies.report(kp), kp);
  assert.equal(first.status, 200);
  assert.match(first.body.case_id, /^[0-9a-f]{64}$/);
  const dup = await post(env, "/network/v1/report", bodies.report(kp), kp);
  assert.deepEqual(dup.body, { ok: true, case_id: first.body.case_id, dup: true });
  for (let i = 1; i < 20; i++) {
    assert.equal((await post(env, "/network/v1/report", bodies.report(kp, NOW - i), kp)).status, 200, `#${i}`);
  }
  const over = await post(env, "/network/v1/report", bodies.report(kp, NOW - 100), kp);
  assert.deepEqual([over.status, over.body.error], [429, "quota"]);
  // el duplicado sigue siendo idempotente aunque el cupo esté lleno
  assert.equal((await post(env, "/network/v1/report", bodies.report(kp), kp)).body.dup, true);
  // 24 h después vuelve a haber cupo
  assert.equal((await post(env, "/network/v1/report", bodies.report(kp, NOW + 86401), kp,
    { now: NOW + 86401 })).status, 200);
  for (const target of [{ type: "ip", value: "1".repeat(46) }, { type: "url", value: "1.2.3.4" },
    { type: "ip", value: "<b>" }, "1.2.3.4"]) {
    const r = await post(env, "/network/v1/report", bodies.report(kp, NOW, { target }), kp);
    assert.deepEqual([r.status, r.body.error], [400, "target"], JSON.stringify(target));
  }
  const many = await post(env, "/network/v1/report", bodies.report(kp, NOW, { timeline: new Array(31).fill({}) }), kp);
  assert.equal(many.status, 400);
});

test("report: guarda los atributos de quien informa (ASN, país, prefijo) y el sobre tal cual", async () => {
  const env = makeEnv();
  const kp = await keypair();
  await post(env, "/network/v1/report", bodies.report(kp), kp, { cf: { asn: 3320, country: "DE" } });
  const row = env.DB.db.prepare("SELECT node, payload, sig, asn, country, prefix_h, seq FROM reports").get();
  assert.equal(row.node, kp.pub);
  assert.equal(row.asn, 3320);
  assert.equal(row.country, "DE");
  assert.match(row.prefix_h, /^[0-9a-f]{64}$/);
  assert.match(row.sig, /^[0-9a-f]{128}$/);
  assert.equal(row.seq, 1);
});

test("samples: solo quien informó, sha del informe, ≤ 3 por caso, única, blob y envolturas con forma", async () => {
  const env = makeEnv();
  const { rep, caseId } = await withCase(env);
  const juror = await keypair();
  const w = wrapFor(juror.pub);
  const stranger = await keypair();
  const notMine = await post(env, "/network/v1/samples", bodies.sample(stranger, caseId, "11".repeat(32), w), stranger);
  assert.deepEqual([notMine.status, notMine.body.error], [403, "not the reporter"]);
  const unknown = await post(env, "/network/v1/samples", bodies.sample(rep, "ff".repeat(32), "11".repeat(32), w), rep);
  assert.deepEqual([unknown.status, unknown.body.error], [404, "case"]);
  const notListed = await post(env, "/network/v1/samples", bodies.sample(rep, caseId, "44".repeat(32), w), rep);
  assert.deepEqual([notListed.status, notListed.body.error], [400, "sample not in report"]);
  for (const sha of ["11", "22", "33"]) {
    assert.deepEqual((await post(env, "/network/v1/samples", bodies.sample(rep, caseId, sha.repeat(32), w), rep)).body,
      { ok: true });
  }
  assert.deepEqual((await post(env, "/network/v1/samples", bodies.sample(rep, caseId, "11".repeat(32), w), rep)).body,
    { ok: true, dup: true });
  assert.equal(count(env, "samples"), 3);
  // forma: blob vacío o de más, envolturas mal formadas o de más
  const big = b64encode(new Uint8Array(1024 * 1024 + 17));
  for (const [blob, wraps, err] of [["", w, "blob"], ["QUJD", w, "blob"], [big, w, "blob"], ["QUJD!!==", w, "blob"],
    [undefined, {}, "wraps"], [undefined, { [juror.pub]: { eph: "cd".repeat(32) } }, "wraps"],
    [undefined, { [juror.pub]: { eph: "cd".repeat(32), key: "ef".repeat(48), x: 1 } }, "wraps"],
    [undefined, Object.fromEntries(Array.from({ length: 26 }, (_, i) => [i.toString(16).padStart(64, "0"),
      { eph: "cd".repeat(32), key: "ef".repeat(48) }])), "wraps"]]) {
    const body = bodies.sample(rep, caseId, "11".repeat(32), wraps, NOW, ...(blob === undefined ? [] : [blob]));
    const r = await post(env, "/network/v1/samples", body, rep);
    assert.deepEqual([r.status, r.body.error], [400, err], `${String(blob).slice(0, 10)} ${JSON.stringify(wraps)
      .slice(0, 40)}`);
  }
});

test("samples: un cuarto sha distinto en un caso lleno es 429", async () => {
  const env = makeEnv();
  const rep = await keypair();
  const four = bodies.report(rep);
  four.samples = ["11", "22", "33"].map((s) => ({ sha256: s.repeat(32), type: "elf", size: 1, verdict: "malicious" }));
  const caseId = (await post(env, "/network/v1/report", four, rep)).body.case_id;
  for (const s of ["11", "22", "33"]) await post(env, "/network/v1/samples", bodies.sample(rep, caseId, s.repeat(32),
    wrapFor(rep.pub)), rep);
  // forzamos un cuarto sha en la lista del informe guardado (el Worker sigue limitando a 3)
  env.DB.db.prepare("UPDATE reports SET payload = ? WHERE case_id = ?").run(b64encode(new TextEncoder().encode(
    JSON.stringify({ samples: ["11", "22", "33", "44"].map((s) => ({ sha256: s.repeat(32) })) }))), caseId);
  const r = await post(env, "/network/v1/samples", bodies.sample(rep, caseId, "44".repeat(32), wrapFor(rep.pub)), rep);
  assert.deepEqual([r.status, r.body.error], [429, "quota"]);
});

test("case: informe y muestras, con la envoltura de quien pide o null; nodo sin latido → 403", async () => {
  const env = makeEnv();
  const { rep, caseId } = await withCase(env);
  const juror = await keypair();
  const other = await keypair();
  await post(env, "/network/v1/samples", bodies.sample(rep, caseId, "11".repeat(32), wrapFor(juror.pub)), rep);
  const unknown = await post(env, "/network/v1/case", bodies.req(juror, "/network/v1/case", { case_id: caseId }), juror);
  assert.deepEqual([unknown.status, unknown.body.error], [403, "unknown node"]);
  await post(env, "/network/v1/beat", bodies.beat(juror), juror);
  await post(env, "/network/v1/beat", bodies.beat(other), other);
  const r = await post(env, "/network/v1/case", bodies.req(juror, "/network/v1/case", { case_id: caseId }), juror);
  assert.equal(r.status, 200);
  assert.equal(r.body.report.node, rep.pub);
  assert.deepEqual(r.body.samples, [{ sha256: "11".repeat(32), blob: "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=",
    wrap: { eph: "cd".repeat(32), key: "ef".repeat(48) } }]);
  const o = await post(env, "/network/v1/case", bodies.req(other, "/network/v1/case", { case_id: caseId }), other);
  assert.equal(o.body.samples[0].wrap, null);
  const none = await post(env, "/network/v1/case", bodies.req(other, "/network/v1/case", { case_id: "ee".repeat(32) }),
    other);
  assert.deepEqual([none.status, none.body.error], [404, "case"]);
});

test("vote: si el caso existe y el jurado latió; único por (caso, jurado); ≤ 50 por jurado al día", async () => {
  const env = makeEnv();
  const { caseId } = await withCase(env);
  const juror = await keypair();
  const missing = await post(env, "/network/v1/vote", bodies.vote(juror, "ee".repeat(32)), juror);
  assert.deepEqual([missing.status, missing.body.error], [404, "case"]);
  // 0.1.2 (02-H12): sin un latido antes, el voto no entra
  const stranger = await post(env, "/network/v1/vote", bodies.vote(juror, caseId), juror);
  assert.deepEqual([stranger.status, stranger.body.error], [403, "unknown node"]);
  assert.equal(env.DB.db.prepare("SELECT COUNT(*) AS n FROM votes").get().n, 0);
  assert.equal((await post(env, "/network/v1/beat", bodies.beat(juror), juror, { ip: "198.18.9.9" })).status, 200);
  const cases = [caseId, ...Array.from({ length: 50 }, (_, i) => i.toString(16).padStart(64, "0"))];
  await publishPanels(env, Object.fromEntries(cases.map((c) => [c, [juror.pub]])));   // 0.1.2: solo vota el panel
  assert.deepEqual((await post(env, "/network/v1/vote", bodies.vote(juror, caseId), juror)).body, { ok: true });
  assert.deepEqual((await post(env, "/network/v1/vote", bodies.vote(juror, caseId, NOW + 1), juror)).body,
    { ok: true, dup: true });
  const row = env.DB.db.prepare("SELECT juror, sealed FROM votes").get();
  assert.equal(row.juror, juror.pub);
  assert.deepEqual(Object.keys(JSON.parse(row.sealed)).sort(), ["node", "payload", "sig"]);
  const bad = await post(env, "/network/v1/vote", bodies.vote(juror, caseId, NOW, { verdict: "maybe" }), juror);
  assert.deepEqual([bad.status, bad.body.error], [400, "payload"]);
  // tope: 49 casos más (las filas se insertan a mano: el informe de cada uno no es lo que se prueba)
  const ins = env.DB.db.prepare("INSERT INTO reports (case_id, node, payload, sig, rx_at, seq) VALUES (?, 'n', 'p', 's', ?, ?)");
  for (let i = 0; i < 50; i++) ins.run(i.toString(16).padStart(64, "0"), NOW, 1000 + i);
  for (let i = 0; i < 49; i++) {
    assert.equal((await post(env, "/network/v1/vote", bodies.vote(juror, i.toString(16).padStart(64, "0")), juror))
      .status, 200, `#${i}`);
  }
  const over = await post(env, "/network/v1/vote", bodies.vote(juror, (49).toString(16).padStart(64, "0")), juror);
  assert.deepEqual([over.status, over.body.error], [429, "quota"]);
});

test("vote: el Worker nuevo con la base aún sin la migración 0002 sigue aceptando votos (solo el tope por jurado)",
  async () => {
    const { D1 } = await import("./lib/d1.mjs");
    const env = makeEnv({ DB: new D1({ upTo: "0001_init.sql" }) });
    const { caseId } = await withCase(env);
    const juror = await keypair();
    assert.equal((await post(env, "/network/v1/beat", bodies.beat(juror), juror, { ip: "198.18.9.9" })).status, 200);
    const cases = [caseId, ...Array.from({ length: 50 }, (_, i) => i.toString(16).padStart(64, "0"))];
    await publishPanels(env, Object.fromEntries(cases.map((c) => [c, [juror.pub]])));
    assert.deepEqual((await post(env, "/network/v1/vote", bodies.vote(juror, caseId), juror)).body, { ok: true });
    assert.deepEqual((await post(env, "/network/v1/vote", bodies.vote(juror, caseId, NOW + 1), juror)).body,
      { ok: true, dup: true });
    const ins = env.DB.db.prepare("INSERT INTO reports (case_id, node, payload, sig, rx_at, seq) VALUES (?, 'n', 'p', 's', ?, ?)");
    for (let i = 0; i < 50; i++) ins.run(i.toString(16).padStart(64, "0"), NOW, 1000 + i);
    for (let i = 0; i < 49; i++) {
      assert.equal((await post(env, "/network/v1/vote", bodies.vote(juror, i.toString(16).padStart(64, "0")), juror))
        .status, 200, `#${i}`);
    }
    const over = await post(env, "/network/v1/vote", bodies.vote(juror, (49).toString(16).padStart(64, "0")), juror);
    assert.deepEqual([over.status, over.body.error, over.body.scope], [429, "quota", "juror"]);
  });

test("export: solo con la llave del NAS (y nunca con NAS_PUBKEY vacía); forma de la petición", async () => {
  const nas = await keypair();
  const cursor = { nodes: 0, reports: 0, votes: 0, samples: 0 };
  const empty = makeEnv();
  const r0 = await post(empty, "/network/v1/export", bodies.req(nas, "/network/v1/export", { cursor, limit: 10 }), nas);
  assert.deepEqual([r0.status, r0.body.error], [403, "forbidden"]);
  const env = makeEnv({ NAS_PUBKEY: nas.pub });
  const someone = await keypair();
  const r1 = await post(env, "/network/v1/export", bodies.req(someone, "/network/v1/export", { cursor, limit: 10 }),
    someone);
  assert.deepEqual([r1.status, r1.body.error], [403, "forbidden"]);
  for (const extra of [{ cursor, limit: 0 }, { cursor, limit: 501 }, { cursor, limit: "5" }, { limit: 5 },
    { cursor: { nodes: 0, reports: 0, votes: 0 }, limit: 5 }, { cursor: { ...cursor, nodes: -1 }, limit: 5 }]) {
    const r = await post(env, "/network/v1/export", bodies.req(nas, "/network/v1/export", extra), nas);
    assert.deepEqual([r.status, r.body.error], [400, "payload"], JSON.stringify(extra));
  }
  const ok = await post(env, "/network/v1/export", bodies.req(nas, "/network/v1/export", { cursor, limit: 10 }), nas);
  assert.deepEqual(ok.body, { ok: true, nodes: [], reports: [], votes: [], samples: [], cursor, more: false });
});

test("stats: recuentos sin identidades, en caché 60 s", async () => {
  const env = makeEnv();
  const a = await keypair();
  const b = await keypair();
  await post(env, "/network/v1/beat", bodies.beat(a, NOW - 5 * 3600), a, { now: NOW - 5 * 3600 });
  await post(env, "/network/v1/beat", bodies.beat(b), b);
  await post(env, "/network/v1/report", bodies.report(b), b);
  const r = await call(env, request("/network/v1/stats", undefined, { method: "GET" }));
  assert.equal(r.status, 200);
  assert.deepEqual(r.body, { online_3h: 1, online_24h: 2, nodes: 2, reports_24h: 1 });
  assert.equal(r.headers.get("cache-control"), "public, max-age=60");
  assert.equal(r.headers.get("access-control-allow-origin"), "*");
  const c = await keypair();
  await post(env, "/network/v1/beat", bodies.beat(c), c);
  assert.equal((await call(env, request("/network/v1/stats", undefined, { method: "GET" }), NOW + 59)).body.nodes, 2);
  assert.equal((await call(env, request("/network/v1/stats", undefined, { method: "GET" }), NOW + 60)).body.nodes, 3);
});

test("rutas: /reports/* (rc10) → 410; desconocidas, método equivocado → 404; error interno sin detalles", async () => {
  const env = makeEnv();
  for (const [path, method] of [["/reports/v1", "POST"], ["/reports", "GET"], ["/reports/x/y", "PUT"]]) {
    const r = await call(env, request(path, method === "GET" ? undefined : "{}", { method }));
    assert.deepEqual([r.status, r.body], [410, { error: "gone: update Arx" }], path);
  }
  for (const [path, method] of [["/network/v1/nope", "POST"], ["/network/v1/beat", "GET"], ["/network/v1/stats", "POST"],
    ["/", "GET"], ["/network/v2/beat", "POST"]]) {
    const r = await call(env, request(path, method === "GET" ? undefined : "{}", { method }));
    assert.equal(r.status, 404, `${method} ${path}`);
  }
  const broken = { ...env, DB: { prepare() { throw new Error("D1 dice algo con datos internos"); } } };
  const kp = await keypair();
  const r = await post(broken, "/network/v1/beat", bodies.beat(kp), kp);
  assert.deepEqual([r.status, r.body], [500, { error: "internal" }]);
});
