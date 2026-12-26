// 0.1.3 · llave de vida en el relevo: los vectores compartidos con Python, el contacto, el barrido y los avisos.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { afterEach, test } from "node:test";
import worker, { LIFE_CRON } from "../src/index.js";
import { cleanUrl, judge, kindOf, note, openMark, quiet, words } from "../src/life.js";
import { NOW, call, canonical, keypair, makeEnv, post, request, seal } from "./lib/helpers.mjs";

const VECTORS = JSON.parse(readFileSync(new URL("../../../tests/fixtures/life-vectors.json", import.meta.url), "utf8"));
const same = (a, b, why) => assert.equal(canonical(a), canonical(b), why);

for (const story of VECTORS.stories) {
  test(`vectores: ${story.name}`, async () => {
    let rec = null;
    for (const [i, s] of story.steps.entries()) {
      const at = `${story.name} #${i}`;
      if (s.op === "mark") {
        const m = await openMark(s.life, s.lsig, "relay");
        assert.ok(m, at);
        const [next, evs, how] = judge(rec, m, s.now, s.fresh);
        note(next, evs);
        assert.equal(how, s.how, at);
        same(evs, s.ev, at);
        rec = next;
      } else {
        const ev = quiet(rec, s.now, story.every, s.up, s.others);
        note(rec, ev ? [ev] : []);
        same(ev ? [ev] : [], s.ev, at);
      }
      same(rec, s.rec, at);
      rec = JSON.parse(JSON.stringify(rec));
    }
  });
}

test("una marca con otra firma, otro destino u otra forma no se abre", async () => {
  const s = VECTORS.stories[0].steps[0];
  assert.ok(await openMark(s.life, s.lsig, "relay"));
  assert.equal(await openMark(s.life, s.lsig, "witness"), null);
  assert.equal(await openMark({ ...s.life, k: s.life.k + 1 }, s.lsig, "relay"), null);
  assert.equal(await openMark({ ...s.life, st: null }, s.lsig, "relay"), null);
  assert.equal(await openMark(s.life, "00", "relay"), null);
});

// ── un servidor de mentira ───────────────────────────────────────────────────
const sha = (t) => createHash("sha256").update(t).digest("hex");
const sign = async (kp, obj) => (await seal(obj, kp)).sig;
const ALERT_KEY = "k".repeat(40);
const TG = { TG_BOT_TOKEN: "111:test", TG_BOT_NAME: "arx_test_bot", TG_WEBHOOK_SECRET: "hook-secret" };

class Box {
  constructor(node, chain = "c1") {
    Object.assign(this, { node, chain, n: 0, seq: 5, nv: 1, byes: [], nonce: "", ack: 0, read: "ab".repeat(32), boots: 0 });
  }

  async start(boot = false) {
    this.live = await keypair();
    this.n += 1;
    this.k = 0;
    if (boot || !this.boot) this.boot = sha(`boot${++this.boots}${this.node.pub}`).slice(0, 32);
    return this;
  }

  log() {
    return { id: this.chain, seq: this.seq, head: sha(`${this.chain}${this.seq}`) };
  }

  async bye(why, now, until) {
    const bye = { v: "arx-bye-v1", pub: this.live.pub, n: this.n, k: { relay: this.k }, boot: this.boot, why, at: now, until,
      log: this.log(), st: { nv: this.nv, sum: null } };
    this.byes.push({ bye, sig: await sign(this.live, bye) });
  }

  async body(now) {
    const life = { v: "arx-mark-v1", pub: this.live.pub, n: this.n, k: ++this.k, to: "relay", nonce: this.nonce,
      boot: this.boot, started: now, ver: "0.1.3", at: now, log: this.log(), st: { nv: this.nv, sum: null }, oom: false,
      g: null, byes: this.byes };
    return { ctx: "arx-life-v1", net: "lab", node: this.node.pub, at: now, ack: this.ack, read: sha(this.read), life,
      lsig: await sign(this.live, life) };
  }

  async beat(env, now, opts = {}) {
    let r = await post(env, "/network/v1/life", await this.body(now), this.node, { now, ...opts });
    if (r.body.again) {
      this.nonce = r.body.nonce;
      r = await post(env, "/network/v1/life", await this.body(now), this.node, { now, ...opts });
    }
    if (r.status === 200) this.nonce = r.body.nonce;
    return r;
  }
}

const box = async (chain) => (await new Box(await keypair(), chain).start());
const env1 = (over = {}) => makeEnv({ ALERT_KEY, ...over });
const tick = (env, now) => worker.scheduled({ scheduledTime: now * 1000, cron: LIFE_CRON }, env, {});
const row = (env, b) => ({ ...env.DB.db.prepare("SELECT * FROM life WHERE node = ?").get(b.node.pub) });

// Lo que sale del relevo hacia el canal del dueño
const realFetch = globalThis.fetch;
let out = [];
let answer = () => 200;
function net() {
  out = [];
  answer = () => 200;
  globalThis.fetch = async (url, init) => {
    out.push({ url: String(url), body: String(init.body), redirect: init.redirect, headers: init.headers });
    return new Response("ok", { status: answer(String(url)) });
  };
}
afterEach(() => { globalThis.fetch = realFetch; });

const setUrl = (env, b, now, url = "https://hooks.example.org/x1", more = {}) => post(env, "/network/v1/alerts",
  { ctx: "arx-alerts-v1", net: "lab", node: b.node.pub, at: now, op: "url", url, name: "web-1", lang: "es", ...more }, b.node,
  { now });
const op = (env, b, now, what, more = {}) => post(env, "/network/v1/alerts",
  { ctx: "arx-alerts-v1", net: "lab", node: b.node.pub, at: now, op: what, ...more }, b.node, { now });

// Un reloj que hace pasar el tiempo con el cron cada 5 minutos y los servidores que laten
async function run(env, from, seconds, beating = []) {
  let now = from;
  for (; now < from + seconds; now += 300) {
    await tick(env, now);
    for (const b of beating) if ((now - from) % 900 === 0) await b.beat(env, now);
  }
  return now;
}

test("contacto: alta, reto, respuesta y lo que se vio", async () => {
  const env = env1();
  const b = await box();
  let r = await b.beat(env, NOW);
  assert.equal(r.status, 200);
  assert.equal(r.body.every, 900);
  assert.match(r.body.nonce, /^[0-9a-f]{32}$/);
  assert.deepEqual(r.body.saw, []);
  await b.start();
  r = await b.beat(env, NOW + 60);
  assert.deepEqual(r.body.saw.map((e) => [e.t, e.sev]), [["killed", "high"]]);
  b.ack = r.body.last;
  r = await b.beat(env, NOW + 120);
  assert.deepEqual(r.body.saw, []);
  const saved = JSON.stringify(row(env, b));
  assert.ok(!saved.includes("198.51.100.7"));
});

test("contacto: sin llave de vida válida, o con la hora movida, no se apunta", async () => {
  const env = env1();
  const b = await box();
  const body = await b.body(NOW);
  assert.equal((await post(env, "/network/v1/life", { ...body, lsig: "00".repeat(64) }, b.node)).status, 400);
  assert.equal((await post(env, "/network/v1/life", { ...body, read: "x" }, b.node)).status, 400);
  const late = await post(env, "/network/v1/life", body, b.node, { now: NOW + 4000 });
  assert.equal(late.status, 401);
  assert.equal(late.body.server_time, NOW + 4000);
  assert.equal(row(env, b).node, undefined);
});

test("dos contactos a la vez: el segundo repite y no se pierde ninguno", async () => {
  const env = env1();
  const b = await box();
  await b.beat(env, NOW);
  const [x, y] = [await b.body(NOW + 900), await b.body(NOW + 900)];
  const res = await Promise.all([x, y].map((o) => post(env, "/network/v1/life", o, b.node, { now: NOW + 900 })));
  assert.deepEqual(res.map((r) => r.status), [200, 200]);
  assert.deepEqual(res.flatMap((r) => r.body.saw), []);
});

test("silencio: un aviso, con las horas, y otro al volver", async () => {
  net();
  const env = env1();
  const b = await box();
  await tick(env, NOW - 300);
  await b.beat(env, NOW);
  assert.equal((await setUrl(env, b, NOW)).status, 200);
  assert.equal(out.length, 1);                    // el de prueba
  const now = await run(env, NOW + 300, 5 * 3600);
  assert.equal(out.length, 2);
  assert.match(out[1].body, /web-1: callado desde/);
  assert.equal(JSON.parse(out[1].body).sev, "med");
  const r = await b.beat(env, now);
  assert.deepEqual(r.body.saw.map((e) => e.t), ["quiet", "net"]);
  assert.equal(out.length, 3);
  assert.match(out[2].body, /el mismo Arx, que siguió en marcha/);
  assert.ok(out.every((o) => o.redirect === "manual"));
});

test("silencio con otros del mismo dueño y la misma red: medio, y alto a las 2 h", async () => {
  net();
  const env = env1();
  const [b, c] = [await box("c1"), await box("c2")];
  await tick(env, NOW - 300);
  for (const x of [b, c]) {
    await x.beat(env, NOW);
    await setUrl(env, x, NOW);
  }
  out = [];
  await run(env, NOW + 300, 4 * 3600, [c]);
  assert.deepEqual(out.map((o) => JSON.parse(o.body).sev), ["med", "high"]);
});

test("apagado anunciado: no se le espera; reinicio anunciado: hasta su plazo", async () => {
  net();
  const env = env1();
  const b = await box();
  await tick(env, NOW - 300);
  await b.beat(env, NOW);
  await setUrl(env, b, NOW);
  out = [];
  await b.bye("poweroff", NOW + 60, 0);
  await b.beat(env, NOW + 60);
  assert.equal(row(env, b).due, 0);
  const now = await run(env, NOW + 300, 12 * 3600);
  assert.equal(out.length, 0);
  await b.start(true);
  const r = await b.beat(env, now);
  assert.deepEqual(r.body.saw.map((e) => [e.t, e.why]), [["bye", "poweroff"]]);
  assert.equal(out.length, 0);
});

test("el relevo estuvo parado: nadie calla, y el plazo empieza otra vez", async () => {
  net();
  const env = env1();
  const b = await box();
  await tick(env, NOW - 300);
  await b.beat(env, NOW);
  await setUrl(env, b, NOW);
  out = [];
  await tick(env, NOW + 6 * 3600);
  await tick(env, NOW + 6 * 3600 + 300);
  assert.equal(out.length, 0);
  await b.beat(env, NOW + 6 * 3600 + 600);
  assert.equal(out.length, 0);
});

test("callan casi todos a la vez: no se avisa a nadie en esa pasada", async () => {
  net();
  const env = env1();
  const all = [];
  await tick(env, NOW - 300);
  for (let i = 0; i < 6; i++) {
    all.push(await box(`m${i}`));
    await all[i].beat(env, NOW);
    await setUrl(env, all[i], NOW, `https://hooks.example.org/m${i}`);
  }
  out = [];
  const now = await run(env, NOW + 300, 2100);
  assert.equal(out.length, 0);
  for (const b of all) await b.beat(env, now);
  assert.equal(out.length, 0);
});

test("barrido: dentro de las 50 consultas por invocación, con todos callados", async () => {
  net();
  const env = env1();
  await tick(env, NOW - 300);
  for (let i = 0; i < 40; i++) {
    const b = await box(`q${i}`);
    await b.beat(env, NOW, { ip: `203.0.${i}.7` });
    env.DB.db.prepare("UPDATE life SET owner = 'o' WHERE node = ?").run(b.node.pub);
  }
  env.DB.db.prepare("UPDATE life_run SET last = ?, up = 1, mass = ?").run(NOW + 4000, NOW + 4000);
  env.DB.queries = 0;
  await tick(env, NOW + 4200);
  assert.ok(env.DB.queries <= 50, String(env.DB.queries));
});

test("ritmo: con 1000 servidores se les pide que llamen más espaciado", async () => {
  const env = env1();
  const add = env.DB.db.prepare("INSERT INTO life (node, chain, read_h, seen, quiet, due, tok, rec) VALUES " +
    "(?, 'c', 'r', ?, 0, ?, 1, '{}')");
  for (let i = 0; i < 1000; i++) add.run(`n${i}`, NOW, NOW + 9000);
  await tick(env, NOW + 1);
  const b = await box();
  const { body } = await b.beat(env, NOW + 2);
  assert.equal(body.every, 1440);
  assert.ok((1000 * 86400) / body.every <= 60000);
});

test("la misma cadena con otra llave en el disco: crítico, una vez", async () => {
  net();
  const env = env1();
  const b = await box();
  await tick(env, NOW - 300);
  await b.beat(env, NOW);
  await setUrl(env, b, NOW);
  out = [];
  const c = await box();
  const r = await c.beat(env, NOW + 600);
  assert.deepEqual(r.body.saw.map((e) => [e.t, e.sev]), [["otherkey", "crit"]]);
  assert.deepEqual(out.map((o) => JSON.parse(o.body).event), ["otherkey"]);
  await run(env, NOW + 900, 2 * 3600);
  assert.equal(out.length, 1);
});

test("consulta: solo con la clave que dio el servidor", async () => {
  const env = env1();
  const b = await box();
  await b.beat(env, NOW);
  await b.start(true);
  await b.beat(env, NOW + 600);
  const ask = (node, key) => call(env, request("/network/v1/life/view", { node, key }), NOW + 700);
  const ok = await ask(b.node.pub, b.read);
  assert.equal(ok.status, 200);
  assert.equal(ok.body.seen, NOW + 600);
  assert.deepEqual(ok.body.events.map((e) => e.t), ["first", "cut"]);
  assert.equal((await ask(b.node.pub, "cd".repeat(32))).status, 404);
  assert.equal((await ask("cd".repeat(32), b.read)).status, 404);
  assert.equal((await ask(b.node.pub, "x")).status, 400);
});

test("canal: la URL se guarda cifrada, se prueba antes y el cambio se dice por el de antes", async () => {
  net();
  const env = env1();
  const b = await box();
  assert.equal((await setUrl(env, b, NOW)).status, 409);       // antes, un contacto
  await b.beat(env, NOW);
  let r = await setUrl(env, b, NOW, "https://ntfy.sh/mi-tema");
  assert.deepEqual(r.body.channel, { type: "ntfy", host: "ntfy.sh" });
  const saved = JSON.stringify(env.DB.db.prepare("SELECT * FROM life_alerts").all());
  assert.ok(!saved.includes("ntfy") && !saved.includes("web-1"));
  answer = (u) => (u.includes("bad") ? 500 : 200);
  r = await setUrl(env, b, NOW, "https://hooks.example.org/bad");
  assert.equal(r.status, 422);
  assert.equal((await op(env, b, NOW, "status")).body.channel.host, "ntfy.sh");
  out = [];
  await setUrl(env, b, NOW, "https://hooks.example.org/good");
  assert.deepEqual(out.map((o) => new URL(o.url).hostname), ["hooks.example.org", "ntfy.sh"]);
  assert.match(out[1].body, /ya no llegan aquí/);
  out = [];
  await op(env, b, NOW, "off");
  assert.equal(out.length, 1);
  assert.equal((await op(env, b, NOW, "status")).body.channel, null);
  assert.equal((await op(env, b, NOW, "test")).status, 409);
});

test("canal: qué URL vale", () => {
  for (const u of ["http://a.example.org/x", "https://127.0.0.1/x", "https://[::1]/", "https://localhost/", "https://nas.local/",
    "https://u:p@a.org/", "https://a.org:8443/", "https://intranet/", "https://2130706433/", "https://0x7f.1/",
    "https://telemetry.adsyslabs.com/network/v1/beat", "ftp://a.org", "x", null, `https://a.org/${"x".repeat(1000)}`]) {
    assert.equal(cleanUrl(u), null, String(u));
  }
  assert.equal(cleanUrl("https://ntfy.sh/tema"), "https://ntfy.sh/tema");
  assert.equal(kindOf("https://hc-ping.com/uuid"), "healthchecks");
  assert.equal(kindOf("https://ntfy.sh/x"), "ntfy");
  assert.equal(kindOf("https://hooks.slack.com/x"), "webhook");
});

test("canal: sin los secretos no se ofrece", async () => {
  const b = await box();
  const off = makeEnv();
  await b.beat(off, NOW);
  assert.equal((await setUrl(off, b, NOW)).status, 503);
  const env = env1();
  const c = await box();
  await c.beat(env, NOW);
  assert.equal((await op(env, c, NOW, "status")).body.telegram, false);
  assert.equal((await op(env, c, NOW, "telegram")).status, 503);
  assert.equal((await call(env, request("/network/v1/tg", {}))).status, 404);
});

test("qué canales se ofrecen y cada cuánto se llama, sin identidad", async () => {
  const get = async (env) => (await call(env, request("/network/v1/life", undefined, { method: "GET" }))).body;
  assert.deepEqual(await get(makeEnv()), { ok: true, every: 900, alerts: false, telegram: false });
  assert.deepEqual(await get(env1()), { ok: true, every: 900, alerts: true, telegram: false });
  assert.deepEqual(await get(env1(TG)), { ok: true, every: 900, alerts: true, telegram: true });
});

test("canal: un aviso que no sale se intenta otra vez", async () => {
  net();
  const env = env1();
  const b = await box();
  await tick(env, NOW - 300);
  await b.beat(env, NOW);
  await setUrl(env, b, NOW);
  answer = () => 503;
  await b.start();
  await b.beat(env, NOW + 60);
  assert.equal(env.DB.db.prepare("SELECT COUNT(*) AS n FROM life_out").get().n, 1);
  answer = () => 200;
  out = [];
  await tick(env, NOW + 100);
  assert.equal(out.length, 1);
  assert.match(out[0].body, /pararon Arx sin anunciarlo/);
  await tick(env, NOW + 400);
  assert.equal(out.length, 1);
});

test("canal: cupo de avisos por día, y la recuperación siempre sale", async () => {
  net();
  const env = env1();
  const b = await box();
  await b.beat(env, NOW);
  await setUrl(env, b, NOW);
  out = [];
  for (let i = 1; i <= 20; i++) {
    await b.start();
    await b.beat(env, NOW + i * 10);
  }
  assert.equal(out.length, 12);
});

test("Telegram: enlace de un uso, con la cabecera del bot", async () => {
  net();
  const env = env1(TG);
  const b = await box();
  await b.beat(env, NOW);
  const { body } = await op(env, b, NOW, "telegram", { name: "web-1", lang: "es" });
  const code = /^https:\/\/t\.me\/arx_test_bot\?start=([0-9a-f]{32})$/.exec(body.link)[1];
  assert.ok(!JSON.stringify(env.DB.db.prepare("SELECT * FROM life_codes").all()).includes(code));
  const hook = (text, secret = TG.TG_WEBHOOK_SECRET, now = NOW + 5) => call(env, request("/network/v1/tg",
    { message: { text, chat: { id: 42 } } }, { headers: { "X-Telegram-Bot-Api-Secret-Token": secret } }), now);
  assert.equal((await hook(`/start ${code}`, "otro")).status, 404);
  assert.equal(out.length, 0);
  assert.equal((await hook(`/start ${code}`)).status, 200);
  assert.equal(out.length, 1);
  assert.equal(JSON.parse(out[0].body).chat_id, 42);
  assert.deepEqual((await op(env, b, NOW, "status")).body.channel, { type: "telegram", host: null });
  await hook(`/start ${code}`);                                // ya usado
  await hook("hola");
  assert.equal(out.length, 1);
  const again = (await op(env, b, NOW, "telegram")).body.link.split("=")[1];
  await hook(`/start ${again}`, TG.TG_WEBHOOK_SECRET, NOW + 1000);   // caducado
  assert.equal(out.length, 1);
});

test("altas: con tope por red y por día", async () => {
  const env = env1();
  let last = null;
  for (let i = 0; i < 25 && (!last || last.status === 200); i++) last = await (await box(`t${i}`)).beat(env, NOW);
  assert.equal(last.status, 429);
});

test("la purga diaria quita lo que ya no llama; el cron de cada 5 minutos no purga", async () => {
  const env = env1();
  const b = await box();
  await b.beat(env, NOW);
  await tick(env, NOW + 91 * 86400);
  assert.ok(row(env, b).node);
  await worker.scheduled({ scheduledTime: (NOW + 91 * 86400) * 1000 }, env, {});
  assert.equal(row(env, b).node, undefined);
});

test("cada suceso tiene su frase en los dos idiomas", () => {
  for (const t of ["bye", "net", "cut", "oom", "killed", "back", "twin", "relog", "otherkey", "quiet"]) {
    for (const lang of ["en", "es"]) {
      const w = words({ t, sev: "med", at: NOW, from: NOW - 60, why: "reboot" }, lang, "web-1");
      assert.ok(w.text.startsWith("web-1: ") && w.text.length > 40 && !w.text.includes("undefined"), `${t} ${lang}`);
    }
  }
});
