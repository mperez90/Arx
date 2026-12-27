// 0.1.2 · canarios con eco externo, protocolo v2: el sello (RFC 7748/8439/5869 y los vectores de Python), el disparo
// (respuesta idéntica exista o no el token, la garantía de los tres primeros ecos, nada en claro en D1), el registro
// (r → token/tid/pubid, prueba de trabajo, la caja no cambia) y lo del NAS.

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { aeadEncrypt, chacha20, hkdf, poly1305, sealTo, x25519, BASE } from "../src/sealbox.js";
import { canaryLabel, canonical, clientOf, derive, powOk, tidOf, validZone, zonesOf, LIMITS } from "../src/canary.js";
import { b64decode, hex, unhex } from "../src/envelope.js";
import { handle, purge } from "../src/index.js";
import { NOW, bodies, keypair, makeEnv, post, seal } from "./lib/helpers.mjs";
import { V, ZONE, h, LADIES, T0, T1, BITS, env, hitReq, hit, rnd, powFor, item, registerItems, registerT, ownCanary, rows, echoesOf, fakeRL, nasEnv, nasPost, BS } from "./lib/canary.mjs";

// ── primitivas ───────────────────────────────────────────────────────────────
test("X25519: RFC 7748 §5.2 y §6.1", () => {
  assert.equal(hex(x25519(h("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
    h("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"))),
  "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
  assert.equal(hex(x25519(h("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"),
    h("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493"))),
  "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957");
  const a = h("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
  const b = h("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
  assert.equal(hex(x25519(a, BASE)), "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
  assert.equal(hex(x25519(a, x25519(b, BASE))), "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
});

test("ChaCha20, Poly1305 y AEAD: RFC 8439 §2.4.2, §2.5.2 y §2.8.2; HKDF: RFC 5869 caso 1", async () => {
  const key = Uint8Array.from({ length: 32 }, (_, i) => i);
  assert.equal(hex(chacha20(key, 1, h("000000000000004a00000000"), LADIES)).slice(0, 32), "6e2e359a2568f98041ba0728dd0d6981");
  assert.equal(hex(poly1305(h("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"),
    new TextEncoder().encode("Cryptographic Forum Research Group"))), "a8061dc1305136c6c22b8baf0c0127a9");
  const blob = aeadEncrypt(Uint8Array.from({ length: 32 }, (_, i) => 0x80 + i), h("070000004041424344454647"), LADIES,
    h("50515253c0c1c2c3c4c5c6c7"));
  assert.equal(hex(blob.slice(0, 16)), "d31a8d34648e60db7b86afbc53ef7ec2");
  assert.equal(hex(blob.slice(-16)), "1ae10b594f09e26a7e902ecbd0600691");
  const okm = await hkdf(new Uint8Array(22).fill(0x0b), h("000102030405060708090a0b0c"), h("f0f1f2f3f4f5f6f7f8f9"), 42);
  assert.equal(hex(okm), "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
});

test("el sello de JS da los mismos bytes que sealbox.seal_to de Python (vectores compartidos)", async () => {
  for (const s of V.seals) {
    const blob = await sealTo(h(s.box), new TextEncoder().encode(s.plain), new TextEncoder().encode(s.aad),
      h(s.eph_secret));
    assert.equal(Buffer.from(blob).toString("base64"), s.sealed);
  }
});

test("un punto de orden pequeño no se sella", async () => {
  await assert.rejects(sealTo(new Uint8Array(32), new Uint8Array(1), new Uint8Array(0)));
  const one = new Uint8Array(32);
  one[0] = 1;
  await assert.rejects(sealTo(one, new Uint8Array(1), new Uint8Array(0)));
});

// ~2,5 ms por sello en un Mac M; la cota es holgada para que una máquina de CI lenta no la haga intermitente: lo que
// importa es el orden de magnitud (un sello que tardara 100 ms no cabría en el plan gratuito)
test("sellar cuesta pocos ms (cabe en los 10 ms de CPU del plan gratuito)", async () => {
  const pub = h(V.tokens[0].box);
  await sealTo(pub, new Uint8Array(300), new Uint8Array(100));
  const t0 = performance.now();
  for (let i = 0; i < 10; i++) await sealTo(pub, new Uint8Array(300), new Uint8Array(100));
  const each = (performance.now() - t0) / 10;
  assert.ok(each < 40, `${each.toFixed(2)} ms por sello`);
});

// ── nombres, tid, pubid, trabajo y clientes (vectores) ───────────────────────
test("r → token, tid y pubid; etiquetas, zonas y prueba de trabajo como en Python", async () => {
  for (const t of V.tokens) {
    assert.deepEqual(await derive(h(t.r)), { token: t.token, tid: t.tid, pubid: t.pubid });
    assert.equal(await tidOf(t.token), t.tid);
  }
  for (const c of V.labels) {
    const got = canaryLabel(c.host, [c.zone]);
    assert.equal(got && got.token, c.token, c.host);
  }
  for (const p of V.pow) assert.equal(await powOk(h(p.r), p.nonce, p.bits), p.ok, JSON.stringify(p));
  for (const z of ["example-echo.net", "a.b.example.org"]) assert.ok(validZone(z));
  for (const z of ["", "net", "Example.net", "*.example.net", "1.2.3.4", "a..b"]) assert.ok(!validZone(z), z);
  for (const u of V.user_agents) {   // el mismo nombre que le da el testigo (witness_echo.client_of)
    assert.equal(clientOf(u.ua), u.client, u.ua);
    assert.equal(u.client === "scanner", u.scanner, u.ua);
  }
  assert.equal(clientOf(""), "none");
  assert.deepEqual(zonesOf({ CANARY_ZONES: "a-echo.net, b-echo.org", CANARY_ZONE: "a-echo.net" }),
    ["a-echo.net", "b-echo.org"]);
  assert.deepEqual(zonesOf({ CANARY_ZONES: "adsyslabs.com,com,ok-echo.net" }), ["ok-echo.net"]);   // nunca el relevo
});

test("el disparo responde lo mismo exista o no el token, y solo guarda el del canario registrado", async () => {
  const e = env();
  const unknown = await hit(e, `${"ab".repeat(16)}.${ZONE}`);
  const before = await hit(e, `${T0.token}.${ZONE}`);
  assert.equal(rows(e, "SELECT * FROM canary_hits").length, 0);
  assert.equal((await registerT(e)).body.items[0].status, "ok");
  const known = await hit(e, `${T0.token}.${ZONE}`, {}, NOW + 1);
  for (const r of [before, known]) {
    assert.equal(r.status, unknown.status);
    assert.equal(r.body, unknown.body);
  }
  assert.equal(echoesOf(e, T0), 1);
  const dump = JSON.stringify(rows(e, "SELECT * FROM canary_hits")) + JSON.stringify(rows(e, "SELECT * FROM canary_tokens"));
  for (const leak of ["203.0.113.9", "aws-cli", T0.token, T0.r]) assert.ok(!dump.includes(leak), leak);
  // lo que se publica va por pubid, nunca por el tid que sabe calcular quien tiene el fichero
  assert.ok(!JSON.stringify(rows(e, "SELECT * FROM canary_hits")).includes(T0.tid));
});

// Abre un sobre de sealTo con el secreto de la caja (lo que hace el dueño en Python): descifra y comprueba la etiqueta.
async function openSealed(boxSecret, blob, aad) {
  const ephPub = blob.subarray(0, 32);
  const boxPub = x25519(boxSecret, BASE);
  const key = await hkdf(x25519(boxSecret, ephPub), new Uint8Array([...ephPub, ...boxPub]),
    new Uint8Array([...new TextEncoder().encode("arx-seal-to-v1|"), ...aad]));
  const body = blob.subarray(32);
  const plain = chacha20(key, 1, new Uint8Array(12), body.subarray(0, body.length - 16));
  assert.equal(hex(aeadEncrypt(key, new Uint8Array(12), plain, aad)), hex(body), "la etiqueta del sobre");
  return JSON.parse(new TextDecoder().decode(plain));
}

test("decisión 0.1.2 · la IP de quien usa el cebo se guarda sellada: solo la caja de su canario la abre", async () => {
  const e = env();
  await registerT(e);
  await hit(e, `${T0.token}.${ZONE}`, { ip: "203.0.113.44" }, NOW + 1);
  const [row] = rows(e, "SELECT * FROM canary_hits");
  assert.ok(!JSON.stringify(row).includes("203.0.113.44"), "en D1, nada en claro");
  const aad = canonical({ ctx: "arx-canary-echo-v2", net: "lab", pubid: row.pubid, hid: row.hid });
  const plain = await openSealed(h(T0.box_secret), b64decode(row.sealed), aad);
  assert.equal(plain.ip, "203.0.113.44");
  assert.equal(plain.pubid, T0.pubid);
  await assert.rejects(openSealed(h(T1.box_secret), b64decode(row.sealed), aad), "otra caja no lo abre");
});

test("respuestas verosímiles por tipo de cebo", async () => {
  const e = env();
  assert.equal((await hit(e, `${T0.token}.${ZONE}`)).status, 403);
  assert.match((await hit(e, `${T0.token}.${ZONE}`)).body, /InvalidAccessKeyId/);
  assert.equal((await hit(e, `${T0.token.toUpperCase()}.${ZONE}`, { path: "/api/v1/pods" })).status, 401);
  const git = await hit(e, `git-${T0.token}.${ZONE}`, { path: "/infra/deploy.git/info/refs" });
  assert.match(git.headers.get("www-authenticate"), /GitLab/);
  assert.match((await hit(e, `npm-${T0.token}.${ZONE}`)).body, /authenticate/);
  assert.match((await hit(e, `db-${T0.token}.${ZONE}`)).body, /security_exception/);
});

test("R1 · un alta nueva cuesta una prueba de trabajo; renovar, no", async () => {
  const e = env({ CANARY_POW_BITS: "12" });
  const r = rnd(32);
  const none = await registerItems(e, [{ r, box: T0.box }]);
  assert.deepEqual([none.body.items[0].status, none.body.items[0].bits], ["work", 12]);
  const ok = await registerItems(e, [{ r, box: T0.box, pow: await powFor(r, 12) }]);
  assert.equal(ok.body.items[0].status, "ok");
  assert.equal(ok.body.pow_bits, 12);
  assert.equal((await registerItems(e, [{ r, box: T0.box }], { now: NOW + 86400 })).body.items[0].status, "ok");
});

test("topes desde el cuarto: solo orígenes nuevos para ese canario, 20 por canario y día", async () => {
  const e = env();
  await registerT(e);
  for (let k = 0; k < 3; k++) await hit(e, `${T0.token}.${ZONE}`, {}, NOW + k);   // garantizados
  await hit(e, `${T0.token}.${ZONE}`, {}, NOW + 500);     // el mismo origen otra vez: ya contado
  assert.equal(echoesOf(e, T0), 3);
  for (let i = 0; i < 40; i++) await hit(e, `${T0.token}.${ZONE}`, { ip: `${11 + i}.1.2.3` }, NOW + 600 + i);
  assert.equal(echoesOf(e, T0), LIMITS.HITS_PER_TID_DAY);
});

test("H7 · fechas al día: dos hosts dados de alta a horas distintas del mismo día no se distinguen", async () => {
  const e = env();
  await registerT(e, T0, { now: NOW });
  await registerT(e, T1, { ip: "203.0.113.8", now: NOW + 3333 });
  const g = rows(e, "SELECT born_day, exp_day, COUNT(*) n FROM canary_tokens GROUP BY born_day, exp_day");
  assert.equal(g.length, 1);
  assert.deepEqual(Object.keys(rows(e, "SELECT * FROM canary_tokens")[0]).sort(),
    ["born_day", "box", "exp_day", "pubid", "tid"]);
});

test("H10 · varias zonas: cambiar de zona no apaga los cebos de la vieja", async () => {
  const e = env({ CANARY_ZONES: `new-echo.org,${ZONE}` });
  await registerT(e);
  await hit(e, `${T0.token}.${ZONE}`, {}, NOW + 5);
  await hit(e, `${T0.token}.new-echo.org`, { ip: "192.0.2.4" }, NOW + 6);
  assert.equal(echoesOf(e, T0), 2);
});

test("H11 · el índice del eco lleva la IP desde la que se pidió, sin caché compartida", async () => {
  const { nas, e } = await nasEnv();
  const body = '{"x":1}';
  const sha = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(body))));
  await nasPost(e, "/network/v1/publish", { ctx: "arx-publish-v1", net: "lab", path: "/network/v1/publish", at: NOW,
    node: nas.pub, name: "canary.json", body, sha256: sha }, nas);
  const res = await handle(new Request("https://telemetry.adsyslabs.com/vaccines/canary.json",
    { headers: { "CF-Connecting-IP": "2001:db8::7" } }), e, {}, NOW);
  assert.equal(res.headers.get("x-arx-you"), "2001:db8::7");
  assert.match(res.headers.get("cache-control"), /no-store/);
  const page = await handle(new Request("https://telemetry.adsyslabs.com/vaccines/network.json",
    { headers: { "CF-Connecting-IP": "2001:db8::7" } }), e, {}, NOW);
  assert.equal(page.headers.get("x-arx-you"), null);
});

test("un limitador que dice que no, desde el cuarto eco: la misma respuesta y el descarte contado", async () => {
  const e = env({ RL: { limit: async ({ key }) => ({ success: !key.startsWith("c:") }) } });
  await registerT(e);
  for (let k = 0; k < 4; k++) assert.equal((await hit(e, `${T0.token}.${ZONE}`, { ip: `${20 + k}.1.1.1` }, NOW + k)).status, 403);
  assert.equal(echoesOf(e, T0), 3);
  assert.equal(rows(e, `SELECT n FROM counters WHERE k LIKE 'cdrop:%:${T0.pubid}'`)[0].n, 1);
});

test("registro: renovar con la misma caja, forma y tope de altas por prefijo (renovar no cuenta)", async () => {
  const e = env();
  const first = await registerT(e);
  assert.equal(first.body.you, "198.51.100.7");
  await registerT(e, T0, { now: NOW + 86400 });
  assert.equal(rows(e, "SELECT exp_day FROM canary_tokens")[0].exp_day, Math.floor((NOW + 86400) / 86400) +
    LIMITS.TOKEN_TTL_DAYS);
  for (const bad of [[], [{ r: "x", box: T0.box }], [{ r: T0.r, box: "00".repeat(32) }],
    [{ r: T0.r, box: T0.box }, { r: T0.r, box: T0.box }]]) {
    assert.equal((await registerItems(e, bad)).status, 400);
  }
  assert.equal((await registerItems(e, [await item(T1.r, T1.box)], { net: "prod" })).status, 400);
  const e2 = env();
  let quota = 0;
  for (let k = 0; k < 10; k++) {
    const items = [];
    for (let i = 0; i < LIMITS.REG_MAX_ITEMS; i++) items.push(await item(rnd(32), T0.box));
    quota += (await registerItems(e2, items)).body.items.filter((i) => i.status === "quota").length;
  }
  assert.equal(quota, 10 * LIMITS.REG_MAX_ITEMS - LIMITS.NEW_PER_PREFIX_DAY);
  // y una petición llena se queda dentro de las 50 consultas por invocación
  const e3 = env();
  const items = [];
  for (let i = 0; i < LIMITS.REG_MAX_ITEMS; i++) items.push(await item(rnd(32), T0.box));
  const before = e3.DB.queries;
  await registerItems(e3, items);
  assert.ok(e3.DB.queries - before <= 50, `consultas: ${e3.DB.queries - before}`);
});

test("exportar los ecos y los descartes: solo el NAS, por cursor y sin nada en claro", async () => {
  const { nas, e } = await nasEnv();
  await registerT(e);
  for (let i = 0; i < 3; i++) await hit(e, `${T0.token}.${ZONE}`, { ip: `${21 + i}.1.2.3` }, NOW + i);
  const req = (cursor, limit, kp = nas, path = "/canary/v1/export") => ({ ctx: "arx-req-v1", net: "lab", at: NOW,
    node: kp.pub, path, cursor, limit });
  const a = await nasPost(e, "/canary/v1/export", req(0, 2), nas);
  assert.equal(a.body.echoes.length, 2);
  assert.equal(a.body.more, true);
  const b = await nasPost(e, "/canary/v1/export", req(a.body.cursor, 2), nas);
  assert.equal(b.body.echoes.length, 1);
  assert.deepEqual(Object.keys(b.body.echoes[0]).sort(), ["hid", "pubid", "rx_at", "sealed", "seq"]);
  assert.ok(Array.isArray(b.body.drops));
  const other = await keypair();
  assert.equal((await nasPost(e, "/canary/v1/export", req(0, 2, other), other)).status, 403);
});

test("el canal de los ecos se publica y se sirve como los demás (X3: el índice, por la red; las páginas, por el eco)",
  async () => {
  const { nas, e } = await nasEnv();
  const body = '{"x":1}';
  const sha = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(body))));
  for (const [name, via] of [["canary.json", "/network/v1/publish"], ["canary-1.json", "/canary/v1/publish"],
    ["canary-256.json", "/canary/v1/publish"]]) {
    const r = await nasPost(e, via, { ctx: "arx-publish-v1", net: "lab", path: via,
      at: NOW, node: nas.pub, name, body, sha256: sha }, nas);
    assert.equal(r.status, 200, name);
    // por la otra ruta, no (las páginas pueden ir en otro Worker: W2; el índice, en el de la red: X3)
    const other = via === "/canary/v1/publish" ? "/network/v1/publish" : "/canary/v1/publish";
    const n = await nasPost(e, other, { ctx: "arx-publish-v1", net: "lab", path: other,
      at: NOW + 1, node: nas.pub, name, body, sha256: sha }, nas);
    assert.equal(n.status, 400, name);
  }
  for (const name of ["canary-0.json", "canary-257.json", "canary-01.json", "canaryx.json"]) {
    const r = await nasPost(e, "/canary/v1/publish", { ctx: "arx-publish-v1", net: "lab", path: "/canary/v1/publish",
      at: NOW, node: nas.pub, name, body, sha256: sha }, nas);
    assert.equal(r.status, 400, name);
  }
});

test("la purga: ecos a los 7 días, canarios caducados y contadores vencidos; el seq nunca se reutiliza", async () => {
  const e = env();
  await registerT(e);
  await hit(e, `${T0.token}.${ZONE}`, {}, NOW);
  await purge(e, NOW + 8 * 86400);
  assert.equal(rows(e, "SELECT * FROM canary_hits").length, 0);
  assert.equal(rows(e, "SELECT * FROM counters WHERE exp < " + (NOW + 8 * 86400)).length, 0);
  await hit(e, `${T0.token}.${ZONE}`, {}, NOW + 8 * 86400);
  assert.equal(rows(e, "SELECT seq FROM canary_hits")[0].seq, 2);
});

test("sin la migración 0005: la red sigue (sus topes, con la consulta de antes) y el disparo responde igual", async () => {
  const { D1 } = await import("./lib/d1.mjs");
  const e = env({ DB: new D1({ upTo: "0002_votes_prefix.sql" }) });
  await purge(e, NOW);
  assert.equal((await hit(e, `${T0.token}.${ZONE}`)).status, 403);
  const kp = await keypair();
  const r = await handle(new Request("https://telemetry.adsyslabs.com/network/v1/beat", { method: "POST",
    headers: { "content-type": "application/json", "CF-Connecting-IP": "198.51.100.9" },
    body: JSON.stringify(await seal({ ctx: "arx-beat-v1", net: "lab", at: NOW, node: kp.pub, x25519: "ab".repeat(32),
      ai: true, participate: true, version: "0.1.2" }, kp)) }), e, {}, NOW);
  assert.equal(r.status, 200);
});

test("H4 · los topes de la red, con contadores: 20 altas por prefijo y día siguen siendo 20", async () => {
  const e = env();
  let ok = 0, last;
  for (let i = 0; i < 22; i++) {
    const kp = await keypair();
    const res = await handle(new Request("https://telemetry.adsyslabs.com/network/v1/beat", { method: "POST",
      headers: { "content-type": "application/json", "CF-Connecting-IP": "198.51.100.9" },
      body: JSON.stringify(await seal({ ctx: "arx-beat-v1", net: "lab", at: NOW, node: kp.pub, x25519: "ab".repeat(32),
        ai: true, participate: true, version: "0.1.2" }, kp)) }), e, {}, NOW);
    last = await res.json();
    if (res.status === 200) ok += 1;
  }
  assert.equal(ok, 20);
  assert.deepEqual(last, { error: "quota", scope: "prefix" });
});

test("R1 · las firmas ciegas de Python verifican con WebCrypto (RSA-PSS SHA-384, sal 48): otra implementación", async () => {
  const key = await crypto.subtle.importKey("jwk", { kty: "RSA", n: BS.jwk.n, e: BS.jwk.e, alg: "PS384", ext: true },
    { name: "RSA-PSS", hash: "SHA-384" }, false, ["verify"]);
  for (const s of BS.sigs) {
    assert.ok(await crypto.subtle.verify({ name: "RSA-PSS", saltLength: 48 }, key, Buffer.from(s.sig, "base64"),
      Buffer.from(s.msg, "base64")));
  }
  assert.ok(!(await crypto.subtle.verify({ name: "RSA-PSS", saltLength: 48 }, key, Buffer.from(BS.bad.sig, "base64"),
    Buffer.from(BS.bad.msg, "base64"))));
});

test("R1/W3 · un alta con ticket no pide trabajo; el ticket vale una vez y solo en sus cuatro semanas", async () => {
  const e = env({ CANARY_POW_BITS: "20", CANARY_TICKET_JWK: JSON.stringify(BS.jwk) });
  const T = BS.tickets;
  const ok = await registerItems(e, [{ r: rnd(32), box: T0.box, ticket: T.now }]);
  assert.equal(ok.body.items[0].status, "ok");
  assert.equal((await registerItems(e, [{ r: rnd(32), box: T0.box, ticket: T.now }])).body.items[0].status, "ticket");
  assert.equal((await registerItems(e, [{ r: rnd(32), box: T0.box, ticket: T.now3 }])).body.items[0].status, "ok");
  for (const bad of [T.old, T.future, { msg: BS.bad.msg, sig: BS.bad.sig }, { msg: BS.sigs[0].msg, sig: BS.sigs[0].sig }]) {
    assert.equal((await registerItems(e, [{ r: rnd(32), box: T0.box, ticket: bad }])).body.items[0].status, "ticket");
  }
  // gastado se recuerda mientras vale: a las cuatro semanas ya no vale, y a las cinco se olvida (sin reutilización)
  const later = NOW + 5 * 7 * 86400 + 86400;
  await purge(e, later);
  assert.equal((await registerItems(e, [{ r: rnd(32), box: T0.box, ticket: T.now }], { now: later })).body.items[0]
    .status, "ticket");
  const nokey = env({ CANARY_POW_BITS: "20" });
  assert.equal((await registerItems(nokey, [{ r: rnd(32), box: T0.box, ticket: T.now2 }])).body.items[0].status,
    "ticket");
});

test("W2 · sin declarar cómo se aisló el eco, no se atiende (y un Worker solo del eco no atiende la red)", async () => {
  const bare = makeEnv({ CANARY_ZONES: ZONE, CANARY_POW_BITS: BITS });
  assert.equal((await registerItems(bare, [await item(T0.r, T0.box)])).status, 503);
  assert.equal((await hit(bare, `${T0.token}.${ZONE}`)).status, 403);   // la misma respuesta, nada guardado
  assert.equal(bare.DB.db.prepare("SELECT COUNT(*) n FROM canary_hits").get().n, 0);
  const own = env({ CANARY_ISOLATION: "own-account" });
  const kp = await keypair();
  assert.equal((await post(own, "/network/v1/beat", bodies.beat(kp), kp)).status, 404);
  assert.equal((await registerT(own)).body.items[0].status, "ok");
});

test("B3 · los descartes se exportan por día y paginados", async () => {
  const { nas, e } = await nasEnv();
  const day = Math.floor(NOW / 86400);
  const put = e.DB.db.prepare("INSERT INTO counters (k, n, exp) VALUES (?, 1, ?)");
  for (let i = 0; i < 1500; i++) put.run(`cdrop:${day}:${i.toString(16).padStart(64, "0")}`, NOW + 86400);
  put.run(`cdrop:${day - 3}:${"f".repeat(64)}`, NOW + 86400);   // de hace tres días: no
  const got = [];
  let after;
  for (let k = 0; k < 5; k++) {
    const r = await nasPost(e, "/canary/v1/export", { ctx: "arx-req-v1", net: "lab", at: NOW, node: nas.pub,
      path: "/canary/v1/export", cursor: 0, limit: 10, ...(after ? { drops_after: after } : {}) }, nas);
    got.push(...r.body.drops);
    after = r.body.drops_after;
    if (!after) break;
  }
  assert.equal(got.length, 1500);
  assert.ok(got.every((d) => d.day === day));
});

test("R1 · la autoridad deja las firmas ciegas y cada nodo recoge solo las suyas (y se borran)", async () => {
  const { nas, e } = await nasEnv();
  const a = await keypair();
  const b = await keypair();
  const sig = BS.sigs[0].sig;
  const r = await nasPost(e, "/canary/v1/tickets", { ctx: "arx-canary-tickets-v1", net: "lab", at: NOW, node: nas.pub,
    items: [{ node: a.pub, h: "11".repeat(32), sig }, { node: b.pub, h: "22".repeat(32), sig }] }, nas);
  assert.equal(r.status, 200);
  const other = await keypair();
  assert.equal((await nasPost(e, "/canary/v1/tickets", { ctx: "arx-canary-tickets-v1", net: "lab", at: NOW,
    node: other.pub, items: [{ node: a.pub, h: "33".repeat(32), sig }] }, other)).status, 403);
  const mine = await nasPost(e, "/canary/v1/mytickets", { ctx: "arx-req-v1", net: "lab", at: NOW, node: a.pub,
    path: "/canary/v1/mytickets" }, a);
  assert.deepEqual(mine.body.tickets.map((t) => t.h), ["11".repeat(32)]);
  const again = await nasPost(e, "/canary/v1/mytickets", { ctx: "arx-req-v1", net: "lab", at: NOW, node: a.pub,
    path: "/canary/v1/mytickets" }, a);
  assert.deepEqual(again.body.tickets, []);
});

test("R1 · el latido lleva hasta 4 mensajes cegados; con otra forma, 400", async () => {
  const e = env();
  const kp = await keypair();
  const blinded = Buffer.alloc(256, 7).toString("base64");
  const beat = (tickets) => post(e, "/network/v1/beat", { ...bodies.beat(kp), tickets }, kp);
  assert.equal((await beat(["x"])).status, 400);
  assert.equal((await beat([blinded, blinded, blinded, blinded, blinded])).status, 400);
  assert.equal((await beat([blinded])).status, 200);
});
