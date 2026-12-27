// Lo que cuesta cada petición de la autoridad, de principio a fin y con la base en memoria: `node --js-base-64 bench/cpu.mjs [nodos…]`. Da la mediana y el
// máximo de cada tipo de petición tras una ronda que compila. En la nube la base corre aparte, y su parte no cuenta.
import { randomBytes } from "node:crypto";
import { D1 } from "../test/lib/d1.mjs";
import { probe } from "../test/lib/helpers.mjs";
import { H, HOUR, T0, castVotes, inner, itemOf, makeCase, setup, withDrand } from "../test/lib/network.mjs";

const CASES = Number(process.env.CASES || 50);
let by = new Map();
let kind = null;
let base = 0;
const S = Object.getPrototypeOf(new D1().prepare("SELECT 1"));
for (const m of ["first", "_all", "_run"]) {
  const fn = S[m];
  S[m] = function timed(...a) {
    const from = performance.now();
    try {
      return fn.apply(this, a);
    } finally {
      base += performance.now() - from;
    }
  };
}
probe.run = async (answer) => {
  base = 0;
  const from = performance.now();
  const r = await answer();
  const ms = performance.now() - from - base;
  if (kind) by.set(kind, [...(by.get(kind) || []), ms]);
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
      s.steps = null;
      for (let k = 2; k < 12; k += 1) {
        await s.panels(cases.map((c) => c.entry), end + k);
        await s.feed(items, end + k);
      }
      kind = "copiar";
      const pages = await s.copy(end + 20);
      const log = (await s.feed(items, end + 21)).body.relay.log;
      s.env.DB = new D1();
      for (const page of pages) {
        kind = `reponer ${inner(JSON.parse(page.split("\n")[0])).part}`;
        await s.restorePage(page, end + 30, { log });
      }
      kind = null;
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
