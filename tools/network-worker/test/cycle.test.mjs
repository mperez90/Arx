// El ciclo completo con sobres firmados por el Python de Arx: beat → report → samples → case → vote → export paginado.
// El jurado firma en JS con la llave que deriva de la misma semilla de PRUEBA: su pública tiene que ser la de Python.

import assert from "node:assert/strict";
import { test } from "node:test";
import { b64decode, utf8 } from "../src/envelope.js";
import { NOW, PY, bodies, call, keypair, makeEnv, post, publishPanels, pyKeypair, request, seal } from "./lib/helpers.mjs";

const COLUMNS = {
  nodes: ["node", "x25519", "env", "last_at", "rx_at", "asn", "country", "prefix_h", "born_at", "born_prefix", "seq"],
  reports: ["case_id", "node", "payload", "sig", "rx_at", "asn", "country", "prefix_h", "seq"],
  votes: ["case_id", "juror", "sealed", "rx_at", "seq"],
  samples: ["case_id", "sha256", "node", "wraps", "rx_at", "prefix_h", "seq"],
};

test("ciclo completo con Python: latido, informe, muestra, caso, voto y export paginado", async () => {
  const nas = await keypair();
  const env = makeEnv({ NAS_PUBKEY: nas.pub });
  env._nas = nas;   // 0.1.2 · lim-confianza (L3-3): la autoridad firma el índice de paneles con su llave
  const juror = await pyKeypair("juror", PY.juror);
  let maxQueries = 0;
  const step = async (req, now = NOW) => {
    const before = env.DB.queries;
    const r = await call(env, req, now);
    maxQueries = Math.max(maxQueries, env.DB.queries - before);
    return r;
  };

  assert.equal((await step(request("/network/v1/beat", PY.beat))).status, 200);
  const jb = await post(env, "/network/v1/beat", bodies.beat(juror, NOW, { x25519: PY.juror_x25519 }), juror,
    { ip: "2001:db8:1::5", cf: { asn: 64501, country: "FR" } });
  assert.equal(jb.status, 200, "la llave JS derivada de la semilla firma como la pública de Python");

  const rep = await step(request("/network/v1/report", PY.report));
  assert.deepEqual(rep.body, { ok: true, case_id: PY.case_id });
  assert.deepEqual((await step(request("/network/v1/samples", PY.sample))).body, { ok: true });

  const reqBody = await seal(
    bodies.req(juror, "/network/v1/case", { case_id: PY.case_id }), juror);
  const c = await step(request("/network/v1/case", reqBody));
  assert.equal(c.status, 200);
  assert.deepEqual(c.body.report, PY.report);
  const sent = JSON.parse(utf8(b64decode(PY.sample.payload)));
  assert.deepEqual(c.body.samples, [{ sha256: PY.sample_sha256, blob: sent.blob, wrap: sent.wraps[PY.juror] }]);

  await publishPanels(env, { [PY.case_id]: [PY.juror] });   // 0.1.2 (02-H12): el jurado está en el panel publicado
  assert.deepEqual((await step(request("/network/v1/vote", PY.vote))).body, { ok: true });

  // export de 1 en 1 hasta que no quede nada
  const got = { nodes: [], reports: [], votes: [], samples: [] };
  let cursor = { nodes: 0, reports: 0, votes: 0, samples: 0 };
  let pages = 0;
  for (;;) {
    const r = await step(request("/network/v1/export", await seal(
      bodies.req(nas, "/network/v1/export", { cursor, limit: 1 }), nas)));
    assert.equal(r.status, 200);
    assert.deepEqual(Object.keys(r.body).sort(), ["cursor", "more", "nodes", "ok", "reports", "samples", "votes"]);
    for (const t of Object.keys(got)) {
      assert.ok(r.body[t].length <= 1);
      for (const row of r.body[t]) assert.deepEqual(Object.keys(row), COLUMNS[t], t);
      got[t].push(...r.body[t]);
    }
    cursor = r.body.cursor;
    pages += 1;
    if (!r.body.more) break;
    assert.ok(pages < 10);
  }
  assert.equal(pages, 2, "2 nodos con límite 1: dos páginas");
  assert.deepEqual(got.nodes.map((n) => n.node), [PY.reporter, PY.juror]);
  assert.deepEqual(JSON.parse(got.nodes[0].env), PY.beat);
  assert.equal(got.nodes[1].country, "FR");
  assert.deepEqual(got.reports.map((r) => [r.case_id, r.payload, r.sig]), [[PY.case_id, PY.report.payload,
    PY.report.sig]]);
  assert.deepEqual(JSON.parse(got.votes[0].sealed), PY.vote);
  assert.equal(got.votes[0].juror, PY.juror);
  assert.deepEqual(JSON.parse(got.samples[0].wraps), sent.wraps);
  assert.ok(!("blob" in got.samples[0]));
  assert.deepEqual(cursor, { nodes: 2, reports: 1, votes: 1, samples: 1 });
  // 0.1.2 · canarios (H4): los topes con contadores son 2-3 consultas de UNA fila cada una en vez de COUNT(*) que leían
  // todas las del día: alguna consulta más por invocación y órdenes de magnitud menos filas leídas
  assert.ok(maxQueries <= 12, `consultas por invocación: ${maxQueries} (el plan gratuito permite 50)`);

  // un latido nuevo del informante vuelve a salir en el export (su seq sube)
  await post(env, "/network/v1/beat", bodies.beat(juror, NOW + 700, { x25519: PY.juror_x25519 }), juror,
    { now: NOW + 700 });
  const again = await call(env, request("/network/v1/export", await seal(
    bodies.req(nas, "/network/v1/export", { cursor, limit: 500 }, NOW + 700), nas)), NOW + 700);
  assert.deepEqual(again.body.nodes.map((n) => [n.node, n.seq]), [[PY.juror, 3]]);
  assert.equal(again.body.more, false);
});
