// Lo que publica la autoridad: solo la llave del NAS, solo tres nombres, sha256 comprobado, ≤ 1,9 MB, sin volver a
// una versión anterior; y GET /vaccines/<name> devuelve exactamente lo publicado.

import assert from "node:assert/strict";
import { test } from "node:test";
import { hex, sha256 } from "../src/envelope.js";
import { NOW, call, keypair, makeEnv, post, request, seal } from "./lib/helpers.mjs";

const NAMES = ["network.json", "network-panels.json", "network-pool.json"];

async function body(name, text, nas, at = NOW, extra = {}) {
  return { ctx: "arx-publish-v1", net: "lab", at, node: nas.pub, name, body: text,
    sha256: hex(await sha256(new TextEncoder().encode(text))), ...extra };
}

const get = (env, name, now = NOW) => call(env, request(`/vaccines/${name}`, undefined, { method: "GET" }), now);

async function raw(env, name, now = NOW) {
  const { handle } = await import("../src/index.js");
  return handle(request(`/vaccines/${name}`, undefined, { method: "GET" }), env, {}, now);
}

test("publish: la llave del NAS publica los tres nombres; GET devuelve exactamente lo publicado", async () => {
  const nas = await keypair();
  const env = makeEnv({ NAS_PUBKEY: nas.pub });
  for (const [i, name] of NAMES.entries()) {
    // con espacios, saltos y no-ASCII: lo que se sirve son los mismos bytes, no una reserialización
    const text = `{"delegation": {"serial": ${i}},\n  "nota": "año ñ — ✓", "items": [1, 2.50, "x\\"y"]}\n`;
    const r = await post(env, "/network/v1/publish", await body(name, text, nas), nas);
    assert.equal(r.status, 200, name);
    assert.deepEqual(r.body, { ok: true, name, sha256: hex(await sha256(new TextEncoder().encode(text))) });
    const res = await raw(makeEnvShared(env), name);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("content-type"), "application/json");
    assert.equal(res.headers.get("cache-control"), "public, max-age=60");
    assert.equal(await res.text(), text);
  }
});

// otro aislado del mismo Worker: misma D1, sin la memoria del que publicó
function makeEnvShared(env) {
  return { ...env, DB: Object.assign(Object.create(Object.getPrototypeOf(env.DB)), env.DB) };
}

test("publish: sin la llave del NAS → 403 (también con NAS_PUBKEY vacía), antes de verificar la firma", async () => {
  const nas = await keypair();
  const other = await keypair();
  const env = makeEnv({ NAS_PUBKEY: nas.pub });
  const r = await post(env, "/network/v1/publish", await body("network.json", "{}", other), other);
  assert.deepEqual([r.status, r.body], [403, { error: "forbidden" }]);
  // una firma rota de un extraño también es 403 (no se llega a verificar)
  const sealed = await seal(await body("network.json", "{}", other), other);
  const bad = await call(env, request("/network/v1/publish", { ...sealed, sig: "00".repeat(64) }));
  assert.equal(bad.status, 403);
  const empty = makeEnv();
  const e = await post(empty, "/network/v1/publish", await body("network.json", "{}", nas), nas);
  assert.deepEqual([e.status, e.body], [403, { error: "forbidden" }]);
  assert.equal((await get(env, "network.json")).status, 404);
});

test("publish: nombre fuera de la lista → 400; sha256 que no cuadra, cuerpo que no es JSON → 400", async () => {
  const nas = await keypair();
  const env = makeEnv({ NAS_PUBKEY: nas.pub });
  for (const name of ["feed.signed.json", "decoy.json", "../network.json", "network.json ", "NETWORK.JSON", ""]) {
    const r = await post(env, "/network/v1/publish", await body(name, "{}", nas), nas);
    assert.deepEqual([r.status, r.body], [400, { error: "name" }], name);
  }
  const wrongSha = await post(env, "/network/v1/publish", await body("network.json", "{}", nas, NOW,
    { sha256: "00".repeat(32) }), nas);
  assert.deepEqual([wrongSha.status, wrongSha.body], [400, { error: "sha256" }]);
  const notJson = await post(env, "/network/v1/publish", await body("network.json", "{nope", nas), nas);
  assert.deepEqual([notJson.status, notJson.body], [400, { error: "body" }]);
  const notText = await post(env, "/network/v1/publish", { ...(await body("network.json", "{}", nas)), body: { a: 1 } },
    nas);
  assert.deepEqual([notText.status, notText.body], [400, { error: "payload" }]);
});

test("publish: ≤ 1,9 MB; uno de 1,9 MB lleno de comillas cabe en el sobre (JSON escapado y base64)", async () => {
  const nas = await keypair();
  const env = makeEnv({ NAS_PUBKEY: nas.pub });
  const quotes = `[${'"",'.repeat(Math.floor((1_900_000 - 4) / 3))}""]`;
  assert.ok(quotes.length <= 1_900_000);
  const ok = await post(env, "/network/v1/publish", await body("network-pool.json", quotes, nas), nas);
  assert.equal(ok.status, 200);
  assert.equal(await (await raw(env, "network-pool.json")).text(), quotes);
  const big = `"${"a".repeat(1_900_000 - 1)}"`;
  const r = await post(env, "/network/v1/publish", await body("network.json", big, nas), nas);
  assert.deepEqual([r.status, r.body], [413, { error: "too large" }]);
});

test("publish: un sobre más viejo no pisa lo publicado (409); el mismo, repetido, es idempotente", async () => {
  const nas = await keypair();
  const env = makeEnv({ NAS_PUBKEY: nas.pub });
  const v1 = await body("network.json", '{"serial": 1}', nas, NOW - 100);
  const v2 = await body("network.json", '{"serial": 2}', nas, NOW);
  const s1 = await seal(v1, nas);
  assert.equal((await call(env, request("/network/v1/publish", s1))).status, 200);
  assert.equal((await post(env, "/network/v1/publish", v2, nas)).status, 200);
  const replay = await call(env, request("/network/v1/publish", s1));
  assert.deepEqual([replay.status, replay.body], [409, { error: "stale" }]);
  assert.equal(await (await raw(env, "network.json")).text(), '{"serial": 2}');
  const again = await post(env, "/network/v1/publish", v2, nas);
  assert.deepEqual(again.body, { ok: true, name: "network.json", dup: true });
});

test("GET /vaccines: 404 si no hay nada o el nombre no es de la lista; POST ahí no existe", async () => {
  const nas = await keypair();
  const env = makeEnv({ NAS_PUBKEY: nas.pub });
  assert.deepEqual([(await get(env, "network.json")).status, (await get(env, "network.json")).body],
    [404, { error: "not found" }]);
  await post(env, "/network/v1/publish", await body("network.json", "{}", nas), nas);
  for (const name of ["networkX.json", "feed.signed.json", "network.json/x", "network"]) {
    assert.equal((await get(env, name)).status, 404, name);
  }
  const p = await call(env, request("/vaccines/network.json", "{}"));
  assert.equal(p.status, 404);
});

test("GET /vaccines: lo publicado de nuevo se ve como mucho 60 s después en otro aislado; al momento en el mismo",
  async () => {
    const nas = await keypair();
    const env = makeEnv({ NAS_PUBKEY: nas.pub });
    await post(env, "/network/v1/publish", await body("network-panels.json", '{"serial": 1}', nas, NOW), nas);
    const reader = makeEnvShared(env); // otro aislado: su propia memoria
    assert.equal(await (await raw(reader, "network-panels.json", NOW)).text(), '{"serial": 1}');
    await post(env, "/network/v1/publish", await body("network-panels.json", '{"serial": 2}', nas, NOW + 10), nas,
      { now: NOW + 10 });
    assert.equal(await (await raw(env, "network-panels.json", NOW + 10)).text(), '{"serial": 2}');
    assert.equal(await (await raw(reader, "network-panels.json", NOW + 59)).text(), '{"serial": 1}');
    assert.equal(await (await raw(reader, "network-panels.json", NOW + 60)).text(), '{"serial": 2}');
  });
