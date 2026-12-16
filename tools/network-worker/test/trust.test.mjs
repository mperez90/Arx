// 0.1.2 · lim-confianza (L3-3): el relevo ya no se fía de lo que el NAS publique por tener su llave. Para admitir votos
// comprueba la delegación de la maestra (en vigor, de esta red, no revocada), la firma del índice de paneles con la
// llave delegada y el sha256 de la página contra el índice. Y la maestra publica sus revocaciones aquí, sin el NAS.

import assert from "node:assert/strict";
import { test } from "node:test";
import { hex, sha256 } from "../src/envelope.js";
import { NOW, bodies, call, keypair, makeEnv, post, request, seal } from "./lib/helpers.mjs";

const iso = (t) => new Date(t * 1000).toISOString().replace(/\.\d{3}Z$/, "+00:00");
const CASE = "ab".repeat(32);

async function setup({ master = true, delegation = {}, tamperPage = false, badIndex = false } = {}) {
  const nas = await keypair();
  const asl = await keypair();
  const juror = await keypair();
  const env = makeEnv({ NAS_PUBKEY: nas.pub, ...(master ? { MASTER_PUBKEY: asl.pub } : {}) });
  const page = JSON.stringify({ ctx: "arx-panels-page-v1", bucket: 0, buckets: 1,
    panels: [{ case_id: CASE, panel: [{ node: juror.pub }] }] });
  const deleg = await seal({ kind: "network-delegation", net: "lab", network_key: nas.pub, serial: 1,
    not_before: iso(NOW - 86400), not_after: iso(NOW + 86400 * 20), ...delegation }, asl);
  const index = await seal({ ctx: "arx-panels-v1", kind: "network-panels", net: "lab", serial: 1, buckets: 1,
    pages: [hex(await sha256(new TextEncoder().encode(page)))] }, badIndex ? juror : nas);
  const put = env.DB.db.prepare("INSERT INTO published (name, body, sha256, at, rx_at) VALUES (?, ?, 'x', ?, ?)");
  put.run("network-panels.json", JSON.stringify({ delegation: deleg, panels: index }), NOW, NOW);
  put.run("network-panels-1.json", tamperPage ? page.replace("panel", "panel ") : page, NOW, NOW);
  // el caso y el latido del jurado
  const reporter = await keypair();
  await post(env, "/network/v1/beat", bodies.beat(reporter), reporter);
  await post(env, "/network/v1/beat", bodies.beat(juror), juror);
  env.DB.db.prepare("INSERT INTO reports (case_id, node, payload, sig, rx_at, seq) VALUES (?, ?, 'e30=', '00', ?, 1)")
    .run(CASE, reporter.pub, NOW);
  return { env, nas, asl, juror };
}

const vote = async ({ env, juror }, now = NOW) => post(env, "/network/v1/vote", bodies.vote(juror, CASE, now), juror,
  { now });

test("paneles: con la cadena entera (delegación de la maestra, índice firmado, página con su hash) se vota", async () => {
  const s = await setup();
  assert.equal((await vote(s)).status, 200);
});

test("paneles: un índice firmado por otra llave, o una página cambiada, deja el caso sin panel", async () => {
  for (const opt of [{ badIndex: true }, { tamperPage: true }]) {
    const r = await vote(await setup(opt));
    assert.deepEqual([r.status, r.body], [403, { error: "not on the panel" }], JSON.stringify(opt));
  }
});

test("paneles: una delegación caducada, de otra red o para otra llave no vale", async () => {
  for (const delegation of [{ not_after: iso(NOW - 10) }, { net: "prod" }, { network_key: "cd".repeat(32) },
    { not_before: iso(NOW - 40 * 86400), not_after: iso(NOW + 86400) }]) {
    const r = await vote(await setup({ delegation }));
    assert.equal(r.status, 403, JSON.stringify(delegation));
  }
});

async function revoke(s, serial, extra = {}, signer = s.asl, now = NOW) {
  const list = await seal({ kind: "revocations", serial, issued: iso(now - 60), decoy_revoked: [],
    network_revoked: [], revoked: [], ...extra }, s.asl);
  return post(s.env, "/network/v1/revocations", { ctx: "arx-revocations-v1", net: "lab", at: now, node: signer.pub,
    revocations: list }, signer, { now });
}

test("revocaciones: la maestra las publica aquí sin el NAS; retirar la llave de la autoridad cierra sus paneles", async () => {
  const s = await setup();
  assert.equal((await vote(s)).status, 200);
  const r = await revoke(s, 5, { network_revoked: [s.nas.pub] });
  assert.deepEqual([r.status, r.body], [200, { ok: true, serial: 5 }]);
  const other = await keypair();
  const juror2 = s.juror;
  const again = await post(s.env, "/network/v1/vote", bodies.vote(juror2, CASE, NOW + 1, { verdict: "insufficient",
    signals: [] }), juror2, { now: NOW + 1 });
  assert.equal(again.status, 403);
  const served = await call(s.env, request("/vaccines/network-revocations.json", undefined, { method: "GET" }));
  assert.equal(served.status, 200);
  assert.ok(served.body.payload && served.body.sig);
  assert.ok(other);
});

test("revocaciones: solo la maestra (antes de verificar la firma), nunca un serial más viejo, la misma es idempotente",
  async () => {
    const s = await setup();
    assert.equal((await revoke(s, 5, {}, s.nas)).status, 403);
    assert.equal((await revoke(s, 5)).status, 200);
    assert.deepEqual((await revoke(s, 5)).body, { ok: true, dup: true, serial: 5 });
    const old = await revoke(s, 4);
    assert.deepEqual([old.status, old.body], [409, { error: "stale" }]);
    const future = await revoke(s, 9, { issued: iso(NOW + 3600) });
    assert.equal(future.status, 400);
    const none = await setup({ master: false });
    assert.equal((await revoke(none, 6)).status, 403);   // sin MASTER_PUBKEY no entra nadie
  });
