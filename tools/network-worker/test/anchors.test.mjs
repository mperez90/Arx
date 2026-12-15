// 0.1.2 · lim-confianza (L3-2): el ancla externa del registro de cada Arx. La pk0 de una cadena se guarda la primera
// vez y nunca cambia; los puntos de control solo del nodo que la registró y solo hacia delante; lo publicado se lee
// sin credenciales.

import assert from "node:assert/strict";
import { test } from "node:test";
import { purge } from "../src/index.js";
import { NOW, call, keypair, makeEnv, post, request } from "./lib/helpers.mjs";

const CHAIN = "ab".repeat(16);
const body = (kp, extra = {}, at = NOW) => ({ ctx: "arx-anchor-v1", net: "lab", at, node: kp.pub, chain: CHAIN,
  kind: "genesis", seq: 0, head: "11".repeat(32), pk: "22".repeat(32), ...extra });
const get = (env, path, now = NOW) => call(env, request(path, undefined, { method: "GET" }), now);

test("anchor: la genesis se guarda una vez; la misma otra vez es dup; otra pk0 para la misma cadena, 409", async () => {
  const kp = await keypair();
  const env = makeEnv();
  const r = await post(env, "/network/v1/anchor", body(kp), kp);
  assert.deepEqual([r.status, r.body], [200, { ok: true, rx_at: NOW }]);
  const dup = await post(env, "/network/v1/anchor", body(kp, {}, NOW + 5), kp, { now: NOW + 5 });
  assert.deepEqual([dup.status, dup.body.dup, dup.body.rx_at], [200, true, NOW]);
  const evil = await post(env, "/network/v1/anchor", body(kp, { pk: "33".repeat(32) }), kp);
  assert.deepEqual([evil.status, evil.body], [409, { error: "conflict" }]);
  const other = await keypair();   // ni siquiera otro nodo con la misma pk0
  const o = await post(env, "/network/v1/anchor", body(other), other);
  assert.equal(o.status, 409);
  const g = await get(env, `/network/v1/anchor/${CHAIN}`);
  assert.equal(g.status, 200);
  assert.equal(g.body.pk0, "22".repeat(32));
  assert.equal(g.body.node, kp.pub);
  assert.equal(g.body.rx_at, NOW);
});

test("anchor: puntos de control solo del dueño, solo hacia delante y con 10 min entre ellos", async () => {
  const kp = await keypair();
  const env = makeEnv();
  await post(env, "/network/v1/anchor", body(kp), kp);
  const cp = (seq, at) => body(kp, { kind: "checkpoint", seq, head: "44".repeat(32), pk: undefined }, at);
  let r = await post(env, "/network/v1/anchor", cp(10, NOW), kp);
  assert.equal(r.status, 200);
  r = await post(env, "/network/v1/anchor", cp(11, NOW + 60), kp, { now: NOW + 60 });
  assert.deepEqual([r.status, r.body], [429, { error: "too soon" }]);
  r = await post(env, "/network/v1/anchor", cp(9, NOW + 700), kp, { now: NOW + 700 });
  assert.deepEqual([r.status, r.body], [409, { error: "stale" }]);   // hacia atrás: nunca
  r = await post(env, "/network/v1/anchor", cp(20, NOW + 700), kp, { now: NOW + 700 });
  assert.equal(r.status, 200);
  const other = await keypair();
  r = await post(env, "/network/v1/anchor", { ...cp(30, NOW + 1400), node: other.pub }, other, { now: NOW + 1400 });
  assert.deepEqual([r.status, r.body], [403, { error: "forbidden" }]);
  const g = await get(env, `/network/v1/anchor/${CHAIN}`, NOW + 1400);
  assert.deepEqual(g.body.points.map((p) => p.seq), [10, 20]);
  const unknown = await post(env, "/network/v1/anchor", { ...cp(5, NOW), chain: "cd".repeat(16) }, kp);
  assert.equal(unknown.status, 404);
});

test("anchor: las cadenas de un nodo (para ver un registro que empezó de nuevo) y su tope diario", async () => {
  const kp = await keypair();
  const env = makeEnv();
  for (let i = 0; i < 10; i++) {
    const r = await post(env, "/network/v1/anchor", body(kp, { chain: i.toString(16).padStart(32, "0") }), kp);
    assert.equal(r.status, 200);
  }
  const over = await post(env, "/network/v1/anchor", body(kp, { chain: "f".repeat(32) }), kp);
  assert.deepEqual([over.status, over.body], [429, { error: "quota", scope: "anchor" }]);
  const g = await get(env, `/network/v1/anchor/node/${kp.pub}`);
  assert.equal(g.body.chains.length, 10);
});

test("anchor: la purga diaria quita puntos viejos y nunca una cadena", async () => {
  const kp = await keypair();
  const env = makeEnv();
  await post(env, "/network/v1/anchor", body(kp), kp);
  await post(env, "/network/v1/anchor", body(kp, { kind: "checkpoint", seq: 3, pk: undefined }), kp);
  await purge(env, NOW + 401 * 86400);
  const g = await get(env, `/network/v1/anchor/${CHAIN}`, NOW + 401 * 86400);
  assert.equal(g.status, 200);
  assert.deepEqual(g.body.points, []);
});

test("anchor: lo mal formado no entra", async () => {
  const kp = await keypair();
  const env = makeEnv();
  for (const extra of [{ chain: "xyz" }, { seq: -1 }, { head: "zz" }, { kind: "other" }, { pk: "short" }]) {
    const r = await post(env, "/network/v1/anchor", body(kp, extra), kp);
    assert.equal(r.status, 400, JSON.stringify(extra));
  }
});

test("anchor (revisión M6): una avalancha de llaves nuevas no agota el cupo de los nodos con historia", async () => {
  const env = makeEnv({ MAX_ANCHORS_DAY: "3", MAX_ANCHORS_DAY_EST: "3", MAX_ANCHORS_DAY_FIRST: "3" });
  const old = await keypair();
  // un nodo con historia: su primer latido hace más de 7 días
  await env.DB.prepare("INSERT INTO nodes (node, x25519, env, last_at, rx_at, born_at, seq) VALUES (?1, ?2, ?3, ?4, ?4, ?5, 1)")
    .bind(old.pub, "ab".repeat(32), "{}", NOW, NOW - 30 * 86400).run();
  for (let i = 0; i < 3; i++) {
    const kp = await keypair();
    const r = await post(env, "/network/v1/anchor", body(kp, { chain: (i + 1).toString(16).padStart(32, "a") }), kp);
    assert.equal(r.status, 200);
  }
  const fresh = await keypair();
  const over = await post(env, "/network/v1/anchor", body(fresh, { chain: "e".repeat(32) }), fresh);
  assert.deepEqual([over.status, over.body], [429, { error: "quota", scope: "anchor" }]);
  const r = await post(env, "/network/v1/anchor", body(old, { chain: "d".repeat(32) }), old);
  assert.equal(r.status, 200);
});

test("anchor (revisión R10): la primera cadena de un nodo tiene su cupo; los re-registros no se lo quitan", async () => {
  const env = makeEnv({ MAX_ANCHORS_DAY: "2", MAX_ANCHORS_DAY_EST: "2", MAX_ANCHORS_DAY_FIRST: "2" });
  const spam = await keypair();
  await post(env, "/network/v1/anchor", body(spam, { chain: "1".repeat(32) }), spam);   // su primera: cupo «primera»
  for (let i = 2; i < 6; i++) {                                                            // re-registros: cupo general
    await post(env, "/network/v1/anchor", body(spam, { chain: String(i).repeat(32) }), spam);
  }
  const fresh = await keypair();
  const r = await post(env, "/network/v1/anchor", body(fresh, { chain: "a".repeat(32) }), fresh);
  assert.equal(r.status, 200);
});
