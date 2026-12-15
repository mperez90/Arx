// 0.1.2 · canarios del Worker: las PoC de la revisión de la pista, como regresiones.

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { aeadEncrypt, chacha20, hkdf, poly1305, sealTo, x25519, BASE } from "../src/sealbox.js";
import { canaryLabel, clientOf, derive, powOk, tidOf, validZone, zonesOf, LIMITS } from "../src/canary.js";
import { b64decode, hex, unhex } from "../src/envelope.js";
import { handle, purge } from "../src/index.js";
import { NOW, bodies, keypair, makeEnv, post, seal } from "./lib/helpers.mjs";
import { V, ZONE, h, LADIES, T0, T1, BITS, env, hitReq, hit, rnd, powFor, item, registerItems, registerT, ownCanary, rows, echoesOf, fakeRL, nasEnv, nasPost, BS } from "./lib/canary.mjs";

test("H1/R2 · con el fichero robado no se registra el cebo, ni se toma al caducar, ni hay oráculo", async () => {
  const e = env();
  await registerT(e);
  // el ladrón solo tiene el token: lo que registre (un r suyo) da otro tid, otro pubid, y nunca «conflict»
  const probe = await registerItems(e, [await item(rnd(32), rnd(32))], { ip: "203.0.113.50", now: NOW + 60 });
  assert.equal(probe.body.items[0].status, "ok");
  assert.notEqual(probe.body.items[0].pubid, T0.pubid);
  // al caducar y purgarse, tampoco: sin el r no hay forma de dar de alta ESE tid
  await purge(e, NOW + (LIMITS.TOKEN_TTL_DAYS + 2) * 86400);
  assert.equal(rows(e, `SELECT * FROM canary_tokens WHERE tid = '${T0.tid}'`).length, 0);
  const back = await registerT(e, T0, { now: NOW + (LIMITS.TOKEN_TTL_DAYS + 3) * 86400 });
  assert.equal(back.body.items[0].status, "ok");   // el host, que sí tiene el r, lo recupera
  // y la caja de un r ya registrado no cambia (solo quien tiene el r llegaría aquí: el estado del host se filtró)
  const other = await registerItems(e, [await item(T0.r, rnd(32))], { now: NOW + (LIMITS.TOKEN_TTL_DAYS + 3) * 86400 });
  assert.equal(other.body.items[0].status, "conflict");
});

test("H2a · 60 tokens inventados desde tu /16 no queman el limitador del uso real", async () => {
  const e = env({ RL: fakeRL(60) });
  await registerT(e);
  for (let i = 0; i < 60; i++) await hit(e, `${rnd()}.${ZONE}`, { ip: "203.0.113.50" }, NOW + 120);
  await hit(e, `${T0.token}.${ZONE}`, { ip: "203.0.113.51" }, NOW + 121);
  assert.equal(echoesOf(e, T0), 1);
});

test("H2b · llenar el cupo de tu /16 con canarios propios no apaga los tres primeros ecos del robado", async () => {
  const e = env();
  await registerT(e);
  const own = [];
  for (let i = 0; i < 10; i++) own.push(await ownCanary(e, "203.0.113.50"));
  let t = NOW + 100;
  for (let r = 0; r < LIMITS.HITS_PER_TID_DAY; r++) {
    for (const o of own) await hit(e, `${o.token}.${ZONE}`, { ip: "203.0.113.50" }, t);
    t += 61;
  }
  for (let k = 0; k < 3; k++) await hit(e, `${T0.token}.${ZONE}`, { ip: "203.0.113.77" }, t + k);
  assert.equal(echoesOf(e, T0), 3);
});

test("H2c · con el tope global lleno por otro, los tres primeros ecos llegan y lo descartado se cuenta", async () => {
  const e = env({ MAX_CANARY_HITS_DAY: "50" });
  await registerT(e);
  // el tope global de ecos de más (los que pasan de tres por canario) ya lleno por otros orígenes y canarios
  e.DB.db.prepare("INSERT INTO counters (k, n, exp) VALUES (?, 50, ?)").run(`cglob:${Math.floor(NOW / 86400)}`,
    NOW + 2 * 86400);
  const t = NOW + 10;
  for (let k = 0; k < 5; k++) await hit(e, `${T0.token}.${ZONE}`, { ip: `100.${64 + k}.9.9` }, t + 61 * k);
  assert.equal(echoesOf(e, T0), 3);                     // los tres primeros, siempre
  const drops = rows(e, `SELECT n FROM counters WHERE k LIKE 'cdrop:%:${T0.pubid}'`);
  assert.equal(drops[0].n, 2);                          // los dos siguientes, contados (y publicados)
});

test("W1 · 500 disparos de un mismo canario desde un mismo origen: como mucho 15 escrituras en D1", async () => {
  const calls = { n: 0 };
  const e = env({ RL: { limit: async () => { calls.n += 1; return { success: true }; } } });
  await registerT(e);
  const changes = () => e.DB.db.prepare("SELECT total_changes() AS n").get().n;
  const before = changes();
  for (let i = 0; i < 500; i++) await hit(e, `${T0.token}.${ZONE}`, { ip: "203.0.113.50" }, NOW + 10 + i);
  const w = changes() - before;
  assert.ok(w <= 15, `${w} escrituras`);
  assert.equal(echoesOf(e, T0), 3);
  // y 500 de tokens inventados: ninguna
  const b2 = changes();
  for (let i = 0; i < 500; i++) await hit(e, `${rnd()}.${ZONE}`, { ip: "203.0.113.50" }, NOW + 600 + i);
  assert.equal(changes() - b2, 0);
});

test("H3/H14 · DNS en lote, sin origen compartido: los nombres propios de otro no apagan el eco DNS del robado", async () => {
  const { nas, e } = await nasEnv();
  await registerT(e);
  const own = [];
  for (let k = 0; k < 4; k++) for (let i = 0; i < 64; i++) own.push(await ownCanary(e, `10.${k}.0.1`));
  const items = own.slice(0, 200).map((o) => ({ tid: o.tid, seen: NOW + 200, qtype: "A" }));
  items.push({ tid: T0.tid, seen: NOW + 201, qtype: "A", colo: "FRA" });
  let left = items, calls = 0;
  while (left.length) {
    const r = await nasPost(e, "/canary/v1/dns", { ctx: "arx-canary-dns-v2", net: "lab", at: NOW + 300, node: nas.pub,
      items: left }, nas, NOW + 300);
    assert.equal(r.status, 200);
    assert.ok(r.body.done >= 1 && r.body.done <= left.length);
    left = left.slice(r.body.done);
    calls += 1;
  }
  assert.ok(calls > 1);                                  // como mucho tres sellos por llamada
  assert.equal(echoesOf(e, T0), 1);
  const other = await keypair();
  assert.equal((await nasPost(e, "/canary/v1/dns", { ctx: "arx-canary-dns-v2", net: "lab", at: NOW, node: other.pub,
    items: [{ tid: T0.tid, seen: NOW }] }, other)).status, 403);
  assert.equal((await nasPost(e, "/canary/v1/dns", { ctx: "arx-canary-dns-v2", net: "lab", at: NOW, node: nas.pub,
    items: [{ tid: T0.tid, seen: NOW - 2 * 86400 }] }, nas)).status, 400);
});

test("W4 · con el cupo global de tickets lleno, el alta dice «quota» y el ticket NO se gasta", async () => {
  const e = env({ CANARY_POW_BITS: "20", CANARY_TICKET_JWK: JSON.stringify(BS.jwk), MAX_CANARY_TICKET_TOKENS_DAY: "1" });
  await registerItems(e, [{ r: rnd(32), box: T0.box, ticket: BS.tickets.now }]);
  const q = await registerItems(e, [{ r: rnd(32), box: T0.box, ticket: BS.tickets.now2 }], { now: NOW + 1 });
  assert.equal(q.body.items[0].status, "quota");
  const next = await registerItems(e, [{ r: rnd(32), box: T0.box, ticket: BS.tickets.now2 }], { now: NOW + 86400 + 1 });
  assert.equal(next.body.items[0].status, "ok");
});
