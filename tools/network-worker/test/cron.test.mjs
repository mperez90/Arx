// El cron diario: muestras a las 72 h, informes y votos a los 30 días, nodos sin latido a los 90; y un `seq` nunca se
// reutiliza aunque la purga se lleve la fila más alta (si no, el cursor del NAS se saltaría la fila siguiente).

import assert from "node:assert/strict";
import { test } from "node:test";
import worker, { purge } from "../src/index.js";
import { NOW, bodies, keypair, makeEnv, post, publishPanels, seal, call, request, wrapFor } from "./lib/helpers.mjs";

const H = 3600;
const D = 86400;
const n = (env, t) => env.DB.db.prepare(`SELECT COUNT(*) AS n FROM ${t}`).get().n;

async function at(env, path, body, kp, now) {
  const r = await post(env, path, body, kp, { now });
  assert.equal(r.status, 200, `${path} ${JSON.stringify(r.body)}`);
  return r.body;
}

test("purga: muestras > 72 h, informes y votos > 30 días, nodos sin latido > 90 días; lo reciente se queda", async () => {
  const env = makeEnv();
  const old = await keypair();
  const fresh = await keypair();
  const t0 = NOW - 91 * D;
  await at(env, "/network/v1/beat", bodies.beat(old, t0), old, t0);
  await at(env, "/network/v1/beat", bodies.beat(fresh, NOW - D), fresh, NOW - D);
  const oldCase = (await at(env, "/network/v1/report", bodies.report(fresh, NOW - 31 * D), fresh, NOW - 31 * D)).case_id;
  const newCase = (await at(env, "/network/v1/report", bodies.report(fresh, NOW - 2 * D), fresh, NOW - 2 * D)).case_id;
  await at(env, "/network/v1/samples", bodies.sample(fresh, newCase, "11".repeat(32), wrapFor(fresh.pub), NOW - 73 * H),
    fresh, NOW - 73 * H);
  await at(env, "/network/v1/samples", bodies.sample(fresh, newCase, "22".repeat(32), wrapFor(fresh.pub), NOW - 71 * H),
    fresh, NOW - 71 * H);
  await publishPanels(env, { [oldCase]: [fresh.pub], [newCase]: [fresh.pub] });   // 0.1.2: solo vota el panel
  await at(env, "/network/v1/vote", bodies.vote(fresh, oldCase, NOW - 31 * D), fresh, NOW - 31 * D);
  await at(env, "/network/v1/vote", bodies.vote(fresh, newCase, NOW - D), fresh, NOW - D);

  await worker.scheduled({ scheduledTime: NOW * 1000 }, env, {});

  assert.deepEqual(env.DB.db.prepare("SELECT node FROM nodes").all().map((r) => r.node), [fresh.pub]);
  assert.deepEqual(env.DB.db.prepare("SELECT case_id FROM reports").all().map((r) => r.case_id), [newCase]);
  assert.deepEqual(env.DB.db.prepare("SELECT sha256 FROM samples").all().map((r) => r.sha256), ["22".repeat(32)]);
  assert.deepEqual(env.DB.db.prepare("SELECT case_id FROM votes").all().map((r) => r.case_id), [newCase]);
});

test("seq: tras purgar la fila más alta, la siguiente sale con un seq mayor y el cursor del NAS la ve", async () => {
  const nas = await keypair();
  const env = makeEnv({ NAS_PUBKEY: nas.pub });
  const kp = await keypair();
  const t0 = NOW - 40 * D;
  await at(env, "/network/v1/report", bodies.report(kp, t0), kp, t0);
  await at(env, "/network/v1/report", bodies.report(kp, t0 + 1), kp, t0 + 1);
  const exp = async (cursor, now) => (await call(env, request("/network/v1/export", await seal(
    bodies.req(nas, "/network/v1/export", { cursor, limit: 500 }, now), nas)), now)).body;
  const first = await exp({ nodes: 0, reports: 0, votes: 0, samples: 0 }, t0 + 2);
  assert.deepEqual(first.cursor.reports, 2);

  await purge(env, NOW); // se lleva las dos (40 días)
  assert.equal(n(env, "reports"), 0);
  await purge(env, NOW + 1); // dos purgas seguidas no bajan el suelo

  await at(env, "/network/v1/report", bodies.report(kp, NOW), kp, NOW);
  const next = await exp(first.cursor, NOW);
  assert.deepEqual(next.reports.map((r) => r.seq), [3]);
  assert.deepEqual(next.cursor.reports, 3);
});

test("purga sin nada que borrar no falla y deja los suelos a 0", async () => {
  const env = makeEnv();
  await purge(env, NOW);
  assert.deepEqual(env.DB.db.prepare("SELECT t, v FROM floors ORDER BY t").all().map((r) => [r.t, r.v]),
    // 0.1.2 · canarios: también el suelo de los ecos (canary_hits), en su propio lote
    [["canary_hits", 0], ["nodes", 0], ["reports", 0], ["samples", 0], ["votes", 0]]);
});
