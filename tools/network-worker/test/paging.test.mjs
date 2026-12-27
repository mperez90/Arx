// Paged publication (rc11b): the three names are signed indexes; their pages are network-panels-<1..256>.json and
// network-pool-<1..256>.json, with a strict name (no leading zeros, nothing else). The relay does not interpret them:
// the signed index carries the sha256 of every page. The daily cron removes pages older than 7 days, never an index.

import assert from "node:assert/strict";
import { test } from "node:test";
import worker, { purge } from "../src/index.js";
import { hex, sha256 } from "../src/envelope.js";
import { NOW, call, keypair, makeEnv, post, request } from "./lib/helpers.mjs";

const D = 86400;

async function body(name, text, nas, at = NOW) {
  return { ctx: "arx-publish-v1", net: "lab", at, node: nas.pub, name, body: text,
    sha256: hex(await sha256(new TextEncoder().encode(text))) };
}

const publish = async (env, name, text, nas, at = NOW) =>
  post(env, "/network/v1/publish", await body(name, text, nas, at), nas, { now: at });

// another isolate of the same Worker: same D1, without the memory of the one that published
const isolate = (env) => ({ ...env, DB: Object.assign(Object.create(Object.getPrototypeOf(env.DB)), env.DB) });

async function served(env, name, now = NOW) {
  const { handle } = await import("../src/index.js");
  return handle(request(`/vaccines/${name}`, undefined, { method: "GET" }), env, {}, now);
}

const names = (env) => env.DB.db.prepare("SELECT name FROM published ORDER BY name").all().map((r) => r.name);

test("pages: network-panels-<1..256>.json and network-pool-<1..256>.json are published and served byte for byte",
  async () => {
    const nas = await keypair();
    const env = makeEnv({ NAS_PUBKEY: nas.pub });
    for (const family of ["network-panels", "network-pool"]) {
      for (const k of [1, 2, 9, 10, 99, 100, 109, 199, 200, 249, 250, 255, 256]) {
        const name = `${family}-${k}.json`;
        const text = `{"page": ${k},\n "family": "${family}", "ñ": "✓"}\n`;
        const r = await publish(env, name, text, nas);
        assert.equal(r.status, 200, `${name} ${JSON.stringify(r.body)}`);
        assert.equal(r.body.name, name);
        const res = await served(isolate(env), name);
        assert.equal(res.status, 200, name);
        assert.equal(res.headers.get("cache-control"), "public, max-age=60");
        assert.equal(await res.text(), text, name);
      }
    }
  });

const BAD = [
  "network-panels-0.json", "network-panels-00.json", "network-panels-01.json", "network-panels-001.json",
  "network-panels-010.json", "network-panels-0256.json", "network-panels-257.json", "network-panels-260.json",
  "network-panels-300.json", "network-panels-999.json", "network-panels-1000.json", "network-panels-2560.json",
  "network-panels--1.json", "network-panels-+1.json", "network-panels-1e2.json", "network-panels-0x10.json",
  "network-panels-1.5.json", "network-panels- 1.json", "network-panels-1 .json", "network-panels-1.JSON",
  "network-panels-1.json.bak", "network-panels-1.json\n", "network-panels-1.jsonx", "network-panels-.json",
  "network-panels-١.json", "network-panels-１.json", "network-panels-1", "network-panels1.json",
  "network-panels_1.json", "Network-panels-1.json", "network-pool-0.json", "network-pool-01.json",
  "network-pool-257.json", "network-1.json", "network-feed-1.json", "network--1.json", "network-panels-1-2.json",
  "network-pool-panels-1.json", "../network-panels-1.json", "network-panels-1.json/x",
];

test("pages: anything that is not exactly <family>-<1..256>.json is refused on publish (400 name)", async () => {
  const nas = await keypair();
  const env = makeEnv({ NAS_PUBKEY: nas.pub });
  for (const name of BAD) {
    const r = await publish(env, name, "{}", nas);
    assert.deepEqual([r.status, r.body], [400, { error: "name" }], JSON.stringify(name));
  }
  assert.deepEqual(names(env), []);
});

test("pages: GET of a name outside the list is 404, even with that row forced into D1", async () => {
  const nas = await keypair();
  const env = makeEnv({ NAS_PUBKEY: nas.pub });
  const ins = env.DB.db.prepare("INSERT INTO published (name, body, sha256, at, rx_at) VALUES (?, '{}', ?, ?, ?)");
  for (const name of BAD.filter((n) => !n.includes("/") && !/\s/.test(n))) ins.run(name, "00".repeat(32), NOW, NOW);
  for (const name of BAD) {
    const res = await served(env, encodeURIComponent(name).replace(/%2F/g, "/"));
    assert.equal(res.status, 404, JSON.stringify(name));
  }
  // and a valid page name that was never published is 404 too
  assert.equal((await served(env, "network-panels-7.json")).status, 404);
});

test("pages: the at of each name only moves forward, as with the indexes (409 stale; same envelope, dup)", async () => {
  const nas = await keypair();
  const env = makeEnv({ NAS_PUBKEY: nas.pub });
  assert.equal((await publish(env, "network-pool-3.json", '{"v": 2}', nas, NOW)).status, 200);
  const old = await publish(env, "network-pool-3.json", '{"v": 1}', nas, NOW - 10);
  assert.deepEqual([old.status, old.body], [409, { error: "stale" }]);
  assert.equal(await (await served(isolate(env), "network-pool-3.json")).text(), '{"v": 2}');
});

test("cron: pages with at older than 7 days go; recent pages and the indexes (however old) stay", async () => {
  const nas = await keypair();
  const env = makeEnv({ NAS_PUBKEY: nas.pub });
  const t8 = NOW - 8 * D;
  for (const name of ["network.json", "network-panels.json", "network-pool.json", "network-panels-1.json",
    "network-panels-2.json", "network-pool-1.json", "network-pool-256.json", "network-2.json", "network-64.json"]) {
    assert.equal((await publish(env, name, `{"n": "${name}"}`, nas, t8)).status, 200, name);
  }
  // refreshed within the week: stays (the authority republishes every page it still references every few hours)
  assert.equal((await publish(env, "network-panels-1.json", '{"n": "fresh"}', nas, NOW - 7 * D + 1)).status, 200);
  assert.equal((await publish(env, "network-pool-2.json", '{"n": "edge"}', nas, NOW - 7 * D)).status, 200);
  assert.equal((await publish(env, "network-64.json", '{"n": "fresh"}', nas, NOW - D)).status, 200);

  await worker.scheduled({ scheduledTime: NOW * 1000 }, env, {});

  assert.deepEqual(names(env), ["network-64.json", "network-panels-1.json", "network-panels.json", "network-pool-2.json",
    "network-pool.json", "network.json"]);
  const gone = await served(isolate(env), "network-panels-2.json");
  assert.equal(gone.status, 404);
  assert.equal(await (await served(isolate(env), "network-panels.json")).text(), '{"n": "network-panels.json"}');
});

test("cron: a name in D1 that only looks like a page (forced) is not what the purge keys on; the rest is intact",
  async () => {
    const env = makeEnv();
    const ins = env.DB.db.prepare("INSERT INTO published (name, body, sha256, at, rx_at) VALUES (?, '{}', ?, ?, ?)");
    // LIKE wildcards in the name must not widen the purge to the indexes
    for (const name of ["network-panels.json", "network-pool.json", "network.json", "network-panels-3.json"]) {
      ins.run(name, "00".repeat(32), NOW - 30 * D, NOW - 30 * D);
    }
    await purge(env, NOW);
    assert.deepEqual(names(env), ["network-panels.json", "network-pool.json", "network.json"]);
  });

test("publish: a page and its index are independent rows; the 1.9 MB cap applies to each page", async () => {
  const nas = await keypair();
  const env = makeEnv({ NAS_PUBKEY: nas.pub });
  const big = `"${"a".repeat(1_900_000 - 1)}"`;
  const r = await publish(env, "network-panels-4.json", big, nas);
  assert.deepEqual([r.status, r.body], [413, { error: "too large" }]);
  const fits = `"${"a".repeat(1_500_000 - 2)}"`;
  assert.equal((await publish(env, "network-panels-4.json", fits, nas)).status, 200);
  assert.equal((await publish(env, "network-panels.json", '{"pages": 4}', nas)).status, 200);
  assert.deepEqual(names(env), ["network-panels-4.json", "network-panels.json"]);
});

test("GET of a page is a plain GET: no POST, no other method", async () => {
  const nas = await keypair();
  const env = makeEnv({ NAS_PUBKEY: nas.pub });
  await publish(env, "network-panels-1.json", "{}", nas);
  assert.equal((await call(env, request("/vaccines/network-panels-1.json", "{}"))).status, 404);
  assert.equal((await served(env, "network-panels-1.json")).status, 200);
});
