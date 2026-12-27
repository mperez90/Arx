// 0.1.2 · canarios: el Worker de verdad (index.js, con D1 sobre node:sqlite) en un servidor HTTP local, para la prueba
// de punta a punta entre lenguajes (tests/test_0112_canarios_e2e.py): Arx en Python registra y planta, alguien dispara
// el cebo, la autoridad en Python exporta y publica, y Arx recoge el eco. Solo pruebas: escucha en 127.0.0.1.
//   node serve.mjs <NAS_PUBKEY> <CANARY_ZONES> [CANARY_POW_BITS]        → imprime el puerto
import http from "node:http";
import { handle } from "../../src/index.js";
import { D1 } from "./d1.mjs";

const env = { DB: new D1(), NET: "lab", NAS_PUBKEY: process.argv[2], PREFIX_KEY: "local-test-only",
  CANARY_ZONES: process.argv[3], CANARY_POW_BITS: process.argv[4] || "4", CANARY_ISOLATION: "paid",
  // 0.1.3 · la segunda firma (tests/test_013_netlog_e2e.py): la maestra y la llave del relevo, de pruebas
  ...(process.env.TEST_MASTER_PUBKEY ? { MASTER_PUBKEY: process.env.TEST_MASTER_PUBKEY } : {}),
  ...(process.env.TEST_RELAY_SIGN_KEY ? { RELAY_SIGN_KEY: process.env.TEST_RELAY_SIGN_KEY } : {}) };

const server = http.createServer(async (req, res) => {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const headers = new Headers();
  for (const [k, v] of Object.entries(req.headers)) if (typeof v === "string") headers.set(k, v);
  headers.set("CF-Connecting-IP", req.headers["x-test-ip"] || "127.0.0.1");
  const body = ["GET", "HEAD"].includes(req.method) ? undefined : Buffer.concat(chunks);
  const request = new Request(`http://${req.headers.host}${req.url}`, { method: req.method, headers, body });
  const pending = [];
  const r = await handle(request, env, { waitUntil: (p) => pending.push(p) });
  await Promise.all(pending);
  res.writeHead(r.status, Object.fromEntries(r.headers));
  res.end(Buffer.from(await r.arrayBuffer()));
});
server.listen(0, "127.0.0.1", () => console.log(server.address().port));
