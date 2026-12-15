// 0.1.2 · canarios con eco externo: el sello (RFC 7748/8439/5869 y los vectores de Python), el disparo (respuesta
// idéntica exista o no el token, topes, nada en claro en D1), el registro (la caja de un tid no cambia) y lo del NAS.

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { aeadEncrypt, chacha20, hkdf, poly1305, sealTo, x25519, BASE } from "../src/sealbox.js";
import { canaryLabel, clientOf, tidOf, validZone, LIMITS } from "../src/canary.js";
import { b64decode, hex, unhex } from "../src/envelope.js";
import { handle, purge } from "../src/index.js";
import { NOW, keypair, makeEnv, seal } from "./lib/helpers.mjs";

const V = JSON.parse(readFileSync(new URL("../../../tests/vectors/canary.json", import.meta.url), "utf8"));
const ZONE = "example-echo.net";
const h = (s) => unhex(s);
const LADIES = new TextEncoder().encode("Ladies and Gentlemen of the class of '99: If I could offer you only one tip " +
  "for the future, sunscreen would be it.");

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

// ── nombres, tid y clientes (vectores) ───────────────────────────────────────
test("tid, etiquetas y zonas como en Python", async () => {
  for (const t of V.tokens) assert.equal(await tidOf(t.token), t.tid);
  for (const c of V.labels) {
    const got = canaryLabel(c.host, c.zone);
    assert.equal(got && got.token, c.token, c.host);
  }
  for (const z of ["example-echo.net", "a.b.example.org"]) assert.ok(validZone(z));
  for (const z of ["", "net", "Example.net", "*.example.net", "1.2.3.4", "a..b"]) assert.ok(!validZone(z), z);
  for (const u of V.user_agents) assert.equal(clientOf(u.ua) === "scanner", u.scanner, u.ua);
  assert.equal(clientOf("aws-cli/2.15.0 Python/3.11"), "aws");
  assert.equal(clientOf("kubectl/v1.31.0 (linux/amd64)"), "kubectl");
  assert.equal(clientOf(""), "none");
});

// ── el Worker de punta a punta ───────────────────────────────────────────────
const T0 = V.tokens[0];
const T1 = V.tokens[1];

function env(over = {}) {
  return makeEnv({ CANARY_ZONE: ZONE, ...over });
}

function hitReq(host, { path = "/", method = "GET", ua = "aws-cli/2.15.0", ip = "203.0.113.9", cf } = {}) {
  const req = new Request(`https://${host}${path}`, { method, headers: { "user-agent": ua, "CF-Connecting-IP": ip } });
  if (cf) Object.defineProperty(req, "cf", { value: cf });
  return req;
}

async function hit(e, host, opts = {}, now = NOW) {
  const pending = [];
  const res = await handle(hitReq(host, opts), e, { waitUntil: (p) => pending.push(p) }, now);
  const body = await res.text();
  await Promise.all(pending);
  return { status: res.status, body, headers: res.headers };
}

async function registerItems(e, items, { ip = "198.51.100.7", now = NOW, net = "lab" } = {}) {
  const req = new Request("https://telemetry.adsyslabs.com/canary/v1/register", { method: "POST",
    headers: { "content-type": "application/json", "CF-Connecting-IP": ip },
    body: JSON.stringify({ ctx: "arx-canary-reg-v1", net, items }) });
  const res = await handle(req, e, {}, now);
  return { status: res.status, body: await res.json() };
}

const rows = (e, sql) => e.DB.db.prepare(sql).all();

test("el disparo responde lo mismo exista o no el token, y solo guarda el del token registrado", async () => {
  const e = env();
  const unknown = await hit(e, `${"ab".repeat(16)}.${ZONE}`);
  const before = await hit(e, `${T0.token}.${ZONE}`);
  assert.equal(rows(e, "SELECT * FROM canary_hits").length, 0);   // aún sin registrar: nada
  assert.equal((await registerItems(e, [{ tid: T0.tid, box: T0.box }])).body.items[0].status, "ok");
  const known = await hit(e, `${T0.token}.${ZONE}`, {}, NOW + 1);
  for (const r of [before, known]) {
    assert.equal(r.status, unknown.status);
    assert.equal(r.body, unknown.body);
    assert.equal(r.headers.get("content-type"), unknown.headers.get("content-type"));
  }
  const stored = rows(e, "SELECT * FROM canary_hits");
  assert.equal(stored.length, 1);
  assert.equal(stored[0].tid, T0.tid);
  // en D1, nada en claro: ni la IP, ni el ASN, ni el token, ni el cliente
  const dump = JSON.stringify(rows(e, "SELECT * FROM canary_hits")) + JSON.stringify(rows(e, "SELECT * FROM canary_tokens"));
  for (const leak of ["203.0.113.9", "aws-cli", T0.token]) assert.ok(!dump.includes(leak), leak);
});

test("respuestas verosímiles por tipo de cebo", async () => {
  const e = env();
  assert.equal((await hit(e, `${T0.token}.${ZONE}`)).status, 403);                                  // S3
  assert.match((await hit(e, `${T0.token}.${ZONE}`)).body, /InvalidAccessKeyId/);
  assert.equal((await hit(e, `${T0.token.toUpperCase()}.${ZONE}`, { path: "/api/v1/pods" })).status, 401);   // k8s
  assert.match((await hit(e, `${T0.token}.${ZONE}`, { path: "/version" })).body, /"kind":"Status"/);
  const git = await hit(e, `git-${T0.token}.${ZONE}`, { path: "/infra/deploy.git/info/refs" });
  assert.equal(git.status, 401);
  assert.match(git.headers.get("www-authenticate"), /GitLab/);
  assert.match((await hit(e, `npm-${T0.token}.${ZONE}`, { path: "/@internal%2fapi" })).body, /authenticate/);
  assert.match((await hit(e, `db-${T0.token}.${ZONE}`)).body, /security_exception/);
  assert.equal((await hit(e, `www.${ZONE}`)).status, 403);   // ni siquiera parece un token: la misma de siempre
});

test("el eco sellado lo abre la caja del canario y lleva lo justo de quien disparó", async () => {
  const e = env();
  await registerItems(e, [{ tid: T0.tid, box: T0.box }]);
  await hit(e, `${T0.token}.${ZONE}`, { ua: "TruffleHog", cf: { asn: 14061, country: "DE", asOrganization: "DigitalOcean, LLC" } });
  const [r] = rows(e, "SELECT * FROM canary_hits");
  assert.ok(b64decode(r.sealed).length > 48);
  assert.match(r.hid, /^[0-9a-f]{32}$/);
  // el claro lo comprueba Python (test_0112_canarios_echo); aquí, que es el sello de esa caja y de ese tid/hid
  assert.equal(r.src_h.length, 64);
});

test("topes: un eco por minuto y origen, 20 por canario y día, global por día", async () => {
  const e = env({ MAX_CANARY_HITS_DAY: "3" });
  await registerItems(e, [{ tid: T0.tid, box: T0.box }, { tid: T1.tid, box: T1.box }]);
  await hit(e, `${T0.token}.${ZONE}`, {}, NOW);
  await hit(e, `${T0.token}.${ZONE}`, {}, NOW + 10);          // mismo origen, mismo minuto: no
  assert.equal(rows(e, "SELECT * FROM canary_hits").length, 1);
  await hit(e, `${T0.token}.${ZONE}`, {}, NOW + 61);          // pasado el minuto: sí
  await hit(e, `${T1.token}.${ZONE}`, { ip: "192.0.2.1" }, NOW + 62);
  await hit(e, `${T1.token}.${ZONE}`, { ip: "198.18.0.1" }, NOW + 63);   // el global (3) ya está lleno
  assert.equal(rows(e, "SELECT * FROM canary_hits").length, 3);
  const e2 = env();
  await registerItems(e2, [{ tid: T0.tid, box: T0.box }]);
  for (let i = 0; i < LIMITS.HITS_PER_TID_DAY + 5; i++) await hit(e2, `${T0.token}.${ZONE}`, { ip: `${11 + i}.1.2.3` }, NOW + i);   // otro /16 cada vez
  assert.equal(rows(e2, "SELECT * FROM canary_hits").length, LIMITS.HITS_PER_TID_DAY);
});

test("un limitador que dice que no: la misma respuesta y nada guardado", async () => {
  const e = env({ RL: { limit: async () => ({ success: false }) } });
  await e.DB.db.prepare("INSERT INTO canary_tokens VALUES (?, ?, ?, ?, NULL)").run(T0.tid, T0.box, NOW + 999, NOW);
  const r = await hit(e, `${T0.token}.${ZONE}`);
  assert.equal(r.status, 403);
  assert.equal(rows(e, "SELECT * FROM canary_hits").length, 0);
});

test("registro: alta, renovación con la misma caja, la caja de un tid no cambia, y sus topes", async () => {
  const e = env();
  const first = await registerItems(e, [{ tid: T0.tid, box: T0.box }]);
  assert.equal(first.status, 200);
  assert.equal(first.body.you, "198.51.100.7");   // el host aprende su IP de salida (para reconocer sus propios ecos)
  const renewed = await registerItems(e, [{ tid: T0.tid, box: T0.box }], { now: NOW + 86400 });
  assert.equal(renewed.body.items[0].status, "ok");
  assert.equal(rows(e, "SELECT exp_at FROM canary_tokens")[0].exp_at, NOW + 86400 + LIMITS.TOKEN_TTL_S);
  const hijack = await registerItems(e, [{ tid: T0.tid, box: T1.box }], { ip: "192.0.2.66" });
  assert.equal(hijack.body.items[0].status, "conflict");
  assert.equal(rows(e, "SELECT box FROM canary_tokens")[0].box, T0.box);
  // forma
  for (const bad of [[], [{ tid: "x", box: T0.box }], [{ tid: T0.tid, box: "00".repeat(32) }],
    [{ tid: T0.tid, box: T0.box }, { tid: T0.tid, box: T0.box }],
    Array.from({ length: LIMITS.REG_MAX_ITEMS + 1 }, (_, i) => ({ tid: i.toString(16).padStart(64, "0"), box: T0.box }))]) {
    assert.equal((await registerItems(e, bad)).status, 400);
  }
  assert.equal((await registerItems(e, [{ tid: T1.tid, box: T1.box }], { net: "prod" })).status, 400);
  // tope de altas por prefijo y día (renovar no cuenta)
  const e2 = env();
  let quota = 0;
  for (let k = 0; k < 5; k++) {
    const items = Array.from({ length: 16 }, (_, i) => ({ tid: (k * 16 + i + 1).toString(16).padStart(64, "0"),
      box: T0.box }));
    quota += (await registerItems(e2, items)).body.items.filter((i) => i.status === "quota").length;
  }
  assert.equal(quota, 80 - LIMITS.NEW_PER_PREFIX_DAY);
  assert.equal((await registerItems(e2, [{ tid: (1).toString(16).padStart(64, "0"), box: T0.box }])).body.items[0].status,
    "ok");
});

async function nasEnv() {
  const nas = await keypair();
  return { nas, e: env({ NAS_PUBKEY: nas.pub }) };
}

async function nasPost(e, path, obj, kp, now = NOW) {
  const req = new Request(`https://telemetry.adsyslabs.com${path}`, { method: "POST",
    headers: { "content-type": "application/json" }, body: JSON.stringify(await seal(obj, kp)) });
  const res = await handle(req, e, {}, now);
  return { status: res.status, body: await res.json() };
}

test("exportar los ecos: solo el NAS, por cursor y sin nada en claro", async () => {
  const { nas, e } = await nasEnv();
  await registerItems(e, [{ tid: T0.tid, box: T0.box }]);
  for (let i = 0; i < 3; i++) await hit(e, `${T0.token}.${ZONE}`, { ip: `${21 + i}.1.2.3` }, NOW + i);
  const req = (cursor, limit, kp = nas, path = "/canary/v1/export") => ({ ctx: "arx-req-v1", net: "lab", at: NOW,
    node: kp.pub, path, cursor, limit });
  const a = await nasPost(e, "/canary/v1/export", req(0, 2), nas);
  assert.equal(a.status, 200);
  assert.equal(a.body.echoes.length, 2);
  assert.equal(a.body.more, true);
  const b = await nasPost(e, "/canary/v1/export", req(a.body.cursor, 2), nas);
  assert.equal(b.body.echoes.length, 1);
  assert.equal(b.body.more, false);
  assert.deepEqual(Object.keys(b.body.echoes[0]).sort(), ["hid", "rx_at", "sealed", "seq", "tid"]);
  const other = await keypair();
  assert.equal((await nasPost(e, "/canary/v1/export", req(0, 2, other), other)).status, 403);
  assert.equal((await nasPost(e, "/canary/v1/export", req(0, 2, nas, "/network/v1/export"), nas)).status, 400);
});

test("un eco DNS del NAS se sella igual; de otro, no", async () => {
  const { nas, e } = await nasEnv();
  await registerItems(e, [{ tid: T0.tid, box: T0.box }]);
  const body = (kp, extra = {}) => ({ ctx: "arx-canary-dns-v1", net: "lab", at: NOW, node: kp.pub, tid: T0.tid,
    seen: NOW - 120, qtype: "A", colo: "FRA", ...extra });
  const ok = await nasPost(e, "/canary/v1/dns", body(nas), nas);
  assert.equal(ok.body.stored, true);
  assert.equal((await nasPost(e, "/canary/v1/dns", body(nas), nas)).body.stored, false);   // mismo minuto
  const other = await keypair();
  assert.equal((await nasPost(e, "/canary/v1/dns", body(other), other)).status, 403);
  assert.equal((await nasPost(e, "/canary/v1/dns", body(nas, { seen: NOW - 2 * 86400 }), nas)).status, 400);
  assert.equal((await nasPost(e, "/canary/v1/dns", body(nas, { qtype: "a; drop" }), nas)).status, 400);
  assert.equal(rows(e, "SELECT src_h FROM canary_hits")[0].src_h, "dns");
});

test("el canal de los ecos se publica y se sirve como los demás", async () => {
  const { nas, e } = await nasEnv();
  const body = '{"x":1}';
  const sha = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(body))));
  for (const name of ["canary.json", "canary-1.json", "canary-256.json"]) {
    const r = await nasPost(e, "/network/v1/publish", { ctx: "arx-publish-v1", net: "lab", path: "/network/v1/publish",
      at: NOW, node: nas.pub, name, body, sha256: sha }, nas);
    assert.equal(r.status, 200, name);
    const got = await handle(new Request(`https://telemetry.adsyslabs.com/vaccines/${name}`), e, {}, NOW);
    assert.equal(await got.text(), body);
  }
  for (const name of ["canary-0.json", "canary-257.json", "canary-01.json", "canaryx.json"]) {
    const r = await nasPost(e, "/network/v1/publish", { ctx: "arx-publish-v1", net: "lab", path: "/network/v1/publish",
      at: NOW, node: nas.pub, name, body, sha256: sha }, nas);
    assert.equal(r.status, 400, name);
  }
});

test("la purga: ecos a los 7 días, tokens caducados, y el prefijo del alta y del disparo a las 24 h", async () => {
  const e = env();
  await registerItems(e, [{ tid: T0.tid, box: T0.box }]);
  await e.DB.db.prepare("INSERT INTO canary_tokens VALUES (?, ?, ?, ?, 'p')").run(T1.tid, T1.box, NOW + 10, NOW);
  await hit(e, `${T0.token}.${ZONE}`, {}, NOW);
  await purge(e, NOW + 2 * 86400);
  assert.equal(rows(e, "SELECT born_prefix FROM canary_tokens WHERE born_prefix IS NOT NULL").length, 0);
  assert.equal(rows(e, "SELECT src_h FROM canary_hits WHERE src_h IS NOT NULL").length, 0);
  assert.equal(rows(e, "SELECT * FROM canary_tokens").length, 1);   // el caducado, fuera
  await purge(e, NOW + 8 * 86400);
  assert.equal(rows(e, "SELECT * FROM canary_hits").length, 0);
  // y un eco nuevo tras la purga no reutiliza un seq que el NAS ya pasó
  await hit(e, `${T0.token}.${ZONE}`, {}, NOW + 8 * 86400);
  assert.equal(rows(e, "SELECT seq FROM canary_hits")[0].seq, 2);
});

test("sin la migración 0003: la red sigue (purga incluida) y el disparo responde igual", async () => {
  const { D1 } = await import("./lib/d1.mjs");
  const e = env({ DB: new D1({ upTo: "0002_votes_prefix.sql" }) });
  await purge(e, NOW);
  const r = await hit(e, `${T0.token}.${ZONE}`);
  assert.equal(r.status, 403);
});

test("una zona del eco que cubre el nombre del relevo no se atiende: la red sigue", async () => {
  const e = env({ CANARY_ZONE: "adsyslabs.com" });
  const res = await handle(new Request("https://telemetry.adsyslabs.com/network/v1/stats"), e, {}, NOW);
  assert.equal(res.status, 200);
  assert.ok("online_3h" in (await res.json()));
});
