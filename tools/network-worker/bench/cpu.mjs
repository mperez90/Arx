// CPU de cada petición de la autoridad, con la base en memoria: `node bench/cpu.mjs [nodos…]`. Da la mediana y el
// máximo de cada tipo de petición tras una ronda que compila. En la nube la base corre aparte, y su parte no cuenta.
import { randomBytes } from "node:crypto";
import { probe } from "../test/lib/helpers.mjs";
import { H, HOUR, T0, castVotes, itemOf, makeCase, setup, withDrand } from "../test/lib/network.mjs";

const CASES = Number(process.env.CASES || 50);
let by = new Map();
let kind = null;
probe.run = async (answer) => {
  const from = process.cpuUsage();
  const r = await answer();
  const d = process.cpuUsage(from);
  if (kind) by.set(kind, [...(by.get(kind) || []), (d.user + d.system) / 1000]);
  return r;
};
const at = (name, fn) => async (...args) => {
  kind = `${name} ${args[0]}`;
  try {
    return await fn(...args);
  } finally {
    kind = null;
  }
};

for (const size of (process.argv.slice(2).length ? process.argv.slice(2) : ["40", "300", "1000"]).map(Number)) {
  for (const warm of [true, false]) {
    by = new Map();
    const s = await setup({ RELAY_SIGN_KEY: randomBytes(32).toString("hex") }, size);
    await s.delegate();
    s.steps = [];
    s.publish = at("publicar", s.publish);
    s.prepare = at("preparar", s.prepare);
    const drand = withDrand();
    try {
      for (let k = 0; k < 6; k += 1) {
        s.env.DB.db.prepare("UPDATE nodes SET rx_at = ?").run(T0 + k * HOUR);
        const r = await s.poolAt(H - 1 + k, s.pool, T0 + 60 + k * HOUR);
        if (r.body.relay?.ok !== true) throw new Error(JSON.stringify(r.body));
      }
      const cases = [];
      for (let i = 0; i < (warm ? 8 : CASES); i += 1) cases.push(await makeCase(s, i));
      const end = cases[0].entry.deadline + 60;
      let r = await s.panels(cases.map((c) => c.entry), end);
      if (r.body.relay?.out !== 0) throw new Error(JSON.stringify(r.body));
      const items = cases.map((c) => itemOf(c, castVotes(s, c, Array(c.entry.panel.length).fill("confirm")), end));
      r = await s.feed(items, end + 1);
      if (r.body.relay?.out !== 0) throw new Error(JSON.stringify(r.body));
      for (let k = 2; k < 8; k += 1) {
        await s.panels(cases.map((c) => c.entry), end + k);
        await s.feed(items, end + k);
      }
    } finally {
      drand.restore();
    }
    if (warm) continue;
    for (const [name, ms] of by) {
      ms.sort((a, b) => a - b);
      console.log(`${size} nodos, ${CASES} casos · ${name}: ${ms.length} peticiones, mediana ` +
        `${ms[ms.length >> 1].toFixed(1)} ms, máximo ${ms.at(-1).toFixed(1)} ms`);
    }
  }
}
