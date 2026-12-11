// El sobre firmado: interoperabilidad con el Python de Arx y cada rechazo (reloj, red, ctx, firmante, firma, llave,
// tamaño) y la cabecera de lab, que en prod no cuenta.

import assert from "node:assert/strict";
import { test } from "node:test";
import { validPublic } from "../src/ed25519pub.js";
import { b64decode, b64encode, hex, sha256, unhex } from "../src/envelope.js";
import { prefixHash, prefixInput } from "../src/prefix.js";
import { NOW, PREFIX_KEY, PY, bodies, call, keypair, makeEnv, post, request, seal } from "./lib/helpers.mjs";

test("valid_public: las mismas respuestas que Python en 26 llaves (válidas, orden pequeño y mixto, no canónicas)", () => {
  assert.ok(PY.public_keys.length >= 20);
  for (const v of PY.public_keys) assert.equal(validPublic(unhex(v.hex)), v.valid, v.why);
});

test("un latido firmado por consensus.seal (Python) entra; su case_id de informe coincide con jury.case_id", async () => {
  const env = makeEnv();
  const r = await call(env, request("/network/v1/beat", PY.beat));
  assert.equal(r.status, 200);
  assert.deepEqual(r.body, { ok: true, server_time: NOW });
  const rep = await call(env, request("/network/v1/report", PY.report));
  assert.equal(rep.status, 200);
  assert.equal(rep.body.case_id, PY.case_id);
});

test("reloj: más de 300 s de diferencia es 401 con la hora del servidor", async () => {
  const env = makeEnv();
  const kp = await keypair();
  for (const at of [NOW - 301, NOW + 301]) {
    const r = await post(env, "/network/v1/beat", bodies.beat(kp, at), kp);
    assert.equal(r.status, 401);
    assert.deepEqual(r.body, { error: "clock", server_time: NOW });
  }
  assert.equal((await post(env, "/network/v1/beat", bodies.beat(kp, NOW - 300), kp)).status, 200);
});

test("red cruzada: un sobre de lab no vale en prod (ni al revés)", async () => {
  const kp = await keypair();
  const r = await post(makeEnv({ NET: "prod" }), "/network/v1/beat", bodies.beat(kp), kp);
  assert.deepEqual([r.status, r.body.error], [400, "net"]);
  const p = await post(makeEnv(), "/network/v1/beat", bodies.beat(kp, NOW, { net: "prod" }), kp);
  assert.deepEqual([p.status, p.body.error], [400, "net"]);
  const none = await post(makeEnv({ NET: undefined }), "/network/v1/beat", bodies.beat(kp), kp);
  assert.deepEqual([none.status, none.body.error], [400, "net"], "sin NET configurada no entra nada");
});

test("ctx cruzado: lo firmado para un endpoint no vale en otro", async () => {
  const env = makeEnv();
  const kp = await keypair();
  const asReport = await call(env, request("/network/v1/report", await seal(bodies.beat(kp), kp)));
  assert.deepEqual([asReport.status, asReport.body.error], [400, "ctx"]);
  const vote = await call(env, request("/network/v1/beat", await seal(bodies.vote(kp, "aa".repeat(32)), kp)));
  assert.deepEqual([vote.status, vote.body.error], [400, "ctx"]);
  // una petición firmada para /case no vale en /export (mismo ctx, otra ruta)
  const nas = await keypair();
  const env2 = makeEnv({ NAS_PUBKEY: nas.pub });
  const r = await post(env2, "/network/v1/export", bodies.req(nas, "/network/v1/case",
    { cursor: { nodes: 0, reports: 0, votes: 0, samples: 0 }, limit: 10 }), nas);
  assert.deepEqual([r.status, r.body.error], [400, "path"]);
});

test("firmante: payload.node (juror en un voto) tiene que ser node", async () => {
  const env = makeEnv();
  const a = await keypair();
  const b = await keypair();
  const r = await post(env, "/network/v1/beat", bodies.beat(a, NOW, { node: b.pub }), a);
  assert.deepEqual([r.status, r.body.error], [400, "node"]);
  const v = await post(env, "/network/v1/vote", bodies.vote(a, "aa".repeat(32), NOW, { juror: b.pub }), a);
  assert.deepEqual([v.status, v.body.error], [400, "node"]);
});

test("firma: un byte cambiado en el payload, otra llave o un sobre mal formado no entran", async () => {
  const env = makeEnv();
  const kp = await keypair();
  const other = await keypair();
  const env1 = await seal(bodies.beat(kp), kp);
  const bytes = b64decode(env1.payload);
  bytes[bytes.length - 2] ^= 1;
  const tampered = { ...env1, payload: b64encode(bytes) };
  assert.deepEqual((await call(env, request("/network/v1/beat", tampered))).body, { error: "signature" });
  assert.equal((await call(env, request("/network/v1/beat", { ...env1, node: other.pub }))).status, 401);
  for (const bad of ["no json", "[]", JSON.stringify({ ...env1, sig: env1.sig.toUpperCase() }),
    JSON.stringify({ ...env1, payload: ` ${env1.payload}` }), JSON.stringify({ node: env1.node, sig: env1.sig })]) {
    assert.equal((await call(env, request("/network/v1/beat", bad))).status, 400, bad.slice(0, 40));
  }
});

test("llave de orden pequeño: rechazada antes de mirar la firma", async () => {
  const env = makeEnv();
  const kp = await keypair();
  const identity = `01${"00".repeat(31)}`;
  const env1 = await seal(bodies.beat(kp), kp);
  const r = await call(env, request("/network/v1/beat", { ...env1, node: identity }));
  assert.deepEqual([r.status, r.body.error], [400, "key"]);
});

test("tamaño: 16 KB por petición (2 MiB en /samples), con o sin Content-Length", async () => {
  const env = makeEnv();
  const big = "x".repeat(16 * 1024 + 1);
  assert.equal((await call(env, request("/network/v1/beat", big))).status, 413);
  const declared = request("/network/v1/report", "{}", { headers: { "content-length": String(10 ** 7) } });
  assert.equal((await call(env, declared)).status, 413);
  // en /samples, 16 KB y algo no es demasiado (falla después, por el sobre)
  assert.equal((await call(env, request("/network/v1/samples", big))).status, 400);
  assert.equal((await call(env, request("/network/v1/samples", "x".repeat(2 * 1024 * 1024 + 1)))).status, 413);
});

test("una muestra del tamaño máximo (1 MiB + 16, 25 envolturas) cabe en el sobre de /samples", async () => {
  // base64 dentro de un payload que va otra vez en base64: el tope de 1,6 MB no bastaría
  const kp = await keypair();
  const wraps = {};
  for (let i = 0; i < 25; i++) wraps[i.toString(16).padStart(64, "0")] = { eph: "cd".repeat(32), key: "ef".repeat(48) };
  const blob = b64encode(new Uint8Array(1024 * 1024 + 16));
  const size = JSON.stringify(await seal(bodies.sample(kp, "aa".repeat(32), "bb".repeat(32), wraps, NOW, blob), kp))
    .length;
  assert.ok(size > 1.6e6, `${size}`);
  assert.ok(size <= 2 * 1024 * 1024, `${size}`);
});

test("lab: X-Arx-Lab-Attrs sustituye a cf; en prod se ignora", async () => {
  const lab = makeEnv();
  const prod = makeEnv({ NET: "prod" });
  const kp = await keypair();
  const headers = { "X-Arx-Lab-Attrs": "64500,ES,203.0.113.9" };
  const cf = { asn: 13335, country: "US" };
  await post(lab, "/network/v1/beat", bodies.beat(kp), kp, { headers, cf });
  await post(prod, "/network/v1/beat", bodies.beat(kp, NOW, { net: "prod" }), kp, { headers, cf });
  const row = (env) => env.DB.db.prepare("SELECT asn, country, prefix_h FROM nodes").get();
  assert.deepEqual({ ...row(lab) }, { asn: 64500, country: "ES", prefix_h: await prefixHash(PREFIX_KEY, "203.0.113.9") });
  assert.deepEqual({ ...row(prod) }, { asn: 13335, country: "US", prefix_h: await prefixHash(PREFIX_KEY, "198.51.100.7") });
});

test("prefijo: /16 en IPv4, /32 en IPv6, la IPv4 mapeada cuenta como IPv4; HMAC con el secreto", async () => {
  assert.equal(prefixInput("203.0.113.9"), "4:203.0");
  assert.equal(prefixInput("203.0.250.1"), "4:203.0");
  assert.equal(prefixInput("2001:db8:abcd::1"), "6:2001:0db8");
  assert.equal(prefixInput("2001:DB8::"), "6:2001:0db8");
  assert.equal(prefixInput("::ffff:203.0.113.9"), "4:203.0");
  assert.equal(prefixInput("1:2:3:4:5:6:7:8"), "6:0001:0002");
  for (const bad of ["", "1.2.3", "1.2.3.256", "01.2.3.4", "1::2::3", "1:2:3:4:5:6:7:8:9", "fe80::1%eth0", "x"]) {
    assert.equal(prefixInput(bad), null, bad);
  }
  const a = await prefixHash("k1", "203.0.113.9");
  assert.equal(a, await prefixHash("k1", "203.0.7.7"));
  assert.notEqual(a, await prefixHash("k2", "203.0.113.9"));
  assert.notEqual(a, await prefixHash("k1", "203.1.113.9"));
  assert.equal(a, hex(await hmac("k1", "4:203.0")));
});

test("sin PREFIX_KEY no se guarda nada (503), en vez de un prefijo vacío para todos", async () => {
  const env = makeEnv({ PREFIX_KEY: "" });
  const kp = await keypair();
  assert.deepEqual((await post(env, "/network/v1/beat", bodies.beat(kp), kp)).body, { error: "config" });
  assert.equal(env.DB.db.prepare("SELECT COUNT(*) AS n FROM nodes").get().n, 0);
});

test("sha256 de WebCrypto (lo usa case_id)", async () => {
  assert.equal(hex(await sha256(new TextEncoder().encode("abc"))),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
});

async function hmac(key, msg) {
  const enc = new TextEncoder();
  const k = await crypto.subtle.importKey("raw", enc.encode(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, enc.encode(msg)));
}
