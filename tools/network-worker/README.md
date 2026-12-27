# Arx network relay (Cloudflare Worker)

The Arx peer network (0.1.0) lets Arx nodes report an attacker, lets a randomly drawn jury of other nodes check the
report against their own evidence, and publishes what the jury confirms. This Worker is only the **relay** in front
of that network:

- it receives envelopes signed by nodes, adds what only it can see (the caller's ASN, country and network prefix, and
  the arrival time) and stores them in D1;
- the authority (the NAS) exports everything, paginated, and does the rest: eligibility, the draw, the count and the
  publication;
- it **does not** draw juries or count votes. Since 0.1.3 it also signs what the authority publishes, with a key of its
  own, when its own data backs it (see [Second signature](#second-signature-013)).
- 0.1.2 (L3-3): before it lets a vote in, it checks the published panels as every Arx does: the master's delegation for
  the authority key (in force, for this `NET`, not revoked in the master's latest list it holds), that key's signature on
  `network-panels.json` and the page's sha256 against the index. Anything that does not add up leaves the case without a
  panel (`403 not on the panel`). Without `MASTER_PUBKEY` it checks only the index signature with `NAS_PUBKEY`.

It is plain JavaScript (ES modules), with no dependencies and no build step. It is **not** part of the Arx package.

## Requests

Every `POST` body is a signed envelope, the same as Arx's `consensus.seal` plus the signer's key:

```json
{"node": "<Ed25519 public key, hex>", "payload": "<base64 of the canonical JSON>", "sig": "<hex>"}
```

The signature is checked (WebCrypto Ed25519) over the decoded `payload` bytes before anything in it is read. The key
must be canonical and not of small order. Then `payload.ctx` must match the endpoint, `payload.net` must be this
deployment's `NET` (`prod` or `lab`), `payload.node` must be the signer (`payload.juror` for a vote), and
`payload.at` must be within 300 s of the Worker's clock; otherwise `401 {"error": "clock", "server_time": …}`.
Bodies are limited to 16 KB (2 MiB for `/samples`).

| Endpoint | `ctx` | What it does |
|---|---|---|
| `POST /network/v1/beat` | `arx-beat-v1` | Node heartbeat (every 3 h). Replayed or older `at` → 409; less than 10 min since the last one → 429. |
| `POST /network/v1/report` | `arx-report-v1` | Stores a report. `case_id = sha256("arx-case-v1" ‖ payload bytes)`; a duplicate returns `dup: true`. At most 20 per node in 24 h. |
| `POST /network/v1/samples` | `arx-samples-v1` | Stores one encrypted sample of a case, with one key wrap per juror (≤ 25). Only the reporter; only a hash listed in the report; at most 3 per case. |
| `POST /network/v1/case` | `arx-req-v1` | Returns the signed report and its samples, each with the caller's key wrap or `null`. The caller must have sent a heartbeat. |
| `POST /network/v1/vote` | `arx-vote-v1` | Stores a signed vote if the case exists, the juror sent a heartbeat in the last 2 days (otherwise `403 unknown node` / `403 stale node`) and is on that case's panel as the authority published it in `network-panels*.json` (otherwise `403 not on the panel`). One per (case, juror); at most 50 per juror and 100 per caller prefix per day, spent only by panel members. |
| `POST /network/v1/export` | `arx-req-v1` | Only for `NAS_PUBKEY`: rows with `seq` above a cursor, per table, up to 500 each, without sample blobs. |
| `POST /network/v1/publish` | `arx-publish-v1` | Only for `NAS_PUBKEY` (checked before the signature): stores `network.json`, `network-panels.json` or `network-pool.json` (signed indexes), `network-<k>.json` with `k` in 2–256 (more pages of the feed, signed like an index), or a page `network-panels-<k>.json` / `network-pool-<k>.json` with `k` in 1–256 and no leading zeros (each ≤ 1.9 MB, `sha256` checked, valid JSON). An older signed `at` than the stored one → 409, so a replayed envelope cannot roll a file back. |
| `POST /network/v1/anchor` | `arx-anchor-v1` | 0.1.2 (L3-2): the external anchor of each Arx's incident log. `kind: "genesis"` stores the public key the log's public seal starts with (`pk`, with `chain`, `seq`, `head`) the first time and never another one for that chain (`409 conflict`); at most 10 new chains per node, 40 per prefix and `MAX_ANCHORS_DAY` (5000) a day. `kind: "checkpoint"` stores `(seq, head)`: only from the node that registered the chain (`403`), only forwards (`409 stale`), at most one per 10 minutes (`429`). The Worker's arrival time is what counts. |
| `GET /network/v1/anchor/<chain>` | – | That chain's genesis (`node`, `pk0`, `seq0`, `head0`, `rx_at`) and its last 500 checkpoints, or 404. No credentials (only hashes and a pseudonymous key). |
| `GET /network/v1/anchor/node/<key>` | – | The chains a node registered (a log that started over shows up as a second chain). |
| `POST /network/v1/life` | `arx-life-v1` | 0.1.3: a server's contact (see [Life key](#life-key-013)). Answers the next question (`nonce`), how far apart to call (`every`), the events seen since the last one it read, and whether it has an alert channel. |
| `GET /network/v1/life` | – | What this relay offers: `every`, `alerts`, `telegram`. |
| `POST /network/v1/life/view` | – | What was seen of one server, for whoever holds the read key that server gave (`arx witness life`). |
| `POST /network/v1/alerts` | `arx-alerts-v1` | The owner's alert channel: `op` is `url`, `telegram`, `test`, `off` or `status`. Only for a server that has a contact. |
| `POST /network/v1/tg` | – | The Telegram bot's webhook: only with the header secret `TG_WEBHOOK_SECRET`. |
| `POST /network/v1/revocations` | `arx-revocations-v1` | 0.1.2 (L3-3): only for `MASTER_PUBKEY` (checked before the signature): the master key's whole signed revocation list (`revocations`, sealed by the master itself), stored as `network-revocations.json` if its `serial` is higher (an older one → `409 stale`; `issued` in the future → 400). The second path of revocations, independent of the NAS. |
| `POST /network/v1/relay-delegation` | `arx-relay-delegation-v1` | 0.1.3: only for `MASTER_PUBKEY`: the master's delegation for this relay's signing key (at most 30 days). It must name the key of `RELAY_SIGN_KEY`; an older `serial` → `409 stale`. |
| `GET /vaccines/network-log-<k>.json` | – | 0.1.3: page `k` of the public log, 512 entries each (the last one, partial). |
| `GET /vaccines/<name>` | – | One of those files (indexes and pages), byte for byte as published (`Cache-Control: public, max-age=60`), or 404. Receivers verify the signature inside (a page through the sha256 its signed index carries); the Worker does not interpret it. |
| `GET /network/v1/stats` | – | Public counts, no identities: `online_3h`, `online_24h`, `nodes`, `reports_24h` (cached 60 s). |
| `/reports/*` | – | `410 {"error": "gone: update Arx"}` (the endpoint of earlier releases). |

`case` and `export` requests also sign the path they are meant for: a request signed for one does not work on the
other.

### Canary echoes (0.1.2)

**Deploy condition (must hold before `CANARY_ZONES` is set).** The echo is reachable by anyone, anonymously. On the
Workers Free plan the request and D1 allowances belong to the whole account, so a flood of the echo zones would take
the network relay down with it. The echo is therefore served only when `CANARY_ISOLATION` declares how it was isolated:
`"paid"` (Workers Paid: the network and the echo may share this Worker) or `"own-account"` (a Worker of its own, in
another account with its own D1: that Worker serves only the echo; network routes answer 404). Without it a request to
an echo zone gets the same believable answer and nothing is stored, and `/canary/v1/*` answers `503 deploy condition`.
The authority takes the echo relay's URL with `--canary-worker` (default: `--worker`; https, and outside the echo
zones). It goes in the signed index, `canary.json`, which is published on the network relay; the pages go to the echo
relay. Hosts read the index from the network relay and register, fetch the pages and collect their blind tickets at the
relay the index names: `"own-account"` needs no change in Arx.

Baits that carry a name of the client's own domain (`arx canaries own-zone`, 0.1.3) are heard by the client's witness and
never reach this Worker: they need no zone, route, secret or migration here.

An Arx canary with an echo carries an address that exists only for it (`https://<token>.<zone>`, `db-<token>.<zone>`,
…). When someone tries the credential from their own machine, the request reaches this Worker through a proxied
wildcard record of an echo zone (`CANARY_ZONES`, comma separated). The design is in the Arx repository's development
notes (`0.1.2-canarios-diseno.md`); in short:

| Endpoint | What it does |
|---|---|
| any request to `[prefix-]<32 hex>.<zone>` | Answers at once with a believable error (an S3 `403 InvalidAccessKeyId`, a Kubernetes `401 Status`, an npm, GitLab or Elasticsearch `401`), **the same whether or not the token exists**. Afterwards (`waitUntil`), if the token's `tid` is registered: the first 3 echoes of each canary in a day are always kept; from the 4th on, the `RL` binding first, then only a source prefix new for that canary, within 20 per canary, 200 per source prefix and `MAX_CANARY_HITS_DAY`. Nothing is written to D1 before an echo is known to be kept: counts are read (a canary's own rows, bounded) and written only with the echo; what is dropped is counted with its own cap (10 per canary and day, `cdrop:<day>:<pubid>`, exported page by page and published): 500 requests for one canary from one source are at most 13 writes. The echo (time, ASN, AS name, country, IP, client family, user agent, method) is sealed for that canary's X25519 box (`src/sealbox.js`, the format of Arx's `sealbox.seal_to`). D1 never holds an echo in clear. |
| `POST /canary/v1/register` | `{"ctx": "arx-canary-reg-v2", "net", "items": [{"r", "box", "pow" \| "ticket"}]}` (1-8, no identity). From `r` (32 bytes only the host knows) the Worker derives the token (in the file), the `tid` (what a request gives) and the `pubid` (what is published): whoever holds the file cannot register, take over or recognise the canary. A new canary needs a proof of work (`CANARY_POW_BITS`, 20 by default) or a blind ticket (RFC 9474, `CANARY_TICKET_JWK`; its message carries its week and it is valid that week and the 3 after; spent once, remembered 5 weeks; the global ticket quota is checked before spending it; no per-prefix limit); renewing (same `r` and box) needs neither. Answers each item's status (`ok`, `conflict`, `quota`, `work`, `ticket`) and the caller's IP (`you`). |
| `POST /canary/v1/export` | Only for `NAS_PUBKEY`: sealed echoes above a `cursor` (up to 500) and the drop counters of the last two days (1000 per page, `drops_after`). |
| `POST /canary/v1/publish` | Only for `NAS_PUBKEY`: the pages `canary-<k>.json` (their index `canary.json` and the network files go through `/network/v1/publish`). |
| `POST /canary/v1/dns` | Only for `NAS_PUBKEY` (`arx-canary-dns-v2`): a batch of up to 500 DNS echoes the authority saw in the zones' analytics; at most 3 sealed per call, `done` says how many items were handled. |
| `POST /canary/v1/tickets`, `POST /canary/v1/mytickets` | The authority leaves blind signatures for the nodes that asked for them in their heartbeat (up to 4 per heartbeat, 32 per node and week, only nodes at least 7 days old); each node picks up its own with a signed request, and they are deleted. |
| `GET /vaccines/canary.json`, `/vaccines/canary-<k>.json` | The echo channel (signed index, re-signed hourly; pages without a serial, by `pubid` bucket). `canary.json` carries `x-arx-you` (the caller's IP) and `cache-control: private, no-store`. |

All limits use O(1) counters (`counters` table, `INSERT … ON CONFLICT … WHERE n < cap RETURNING n`): checking one no
longer reads the day's rows. The network endpoints (`beat`, `report`, `samples`, `vote`) use them too, and fall back to
their previous `COUNT(*)` queries while the database lacks migration `0005_canaries.sql`. The daily cron deletes echoes
after 7 days, expired canaries (day granularity), expired counters and picked-up tickets after 7 days. Sealing costs
~2-3 ms of CPU per echo.

## Second signature (0.1.3)

An index (`network.json`, `network-panels.json`, `network-pool.json`) needs two signatures: the authority's and this
relay's. The master key delegates each one separately, so neither is enough alone. The feed goes on in `network-<k>.json`
when it takes more than one page: each page has both signatures and its own entry in the log, and its signed text says
which page it is.

- **What it checks.** The pool snapshot lists nodes it has heard, from the network it saw, on enough different days, and
  there is one snapshot per hour. For each case it repeats the draw (`src/jury.js`, the same rules as
  `src/arx/jury.py`, with shared vectors in `tests/vectors/jury.json`) with that hour's snapshot and drand's round, and
  checks that the votes came through it. A case it cannot back is named in `out` and servers skip only that one; a case
  still waiting for data is `pending` and the authority uploads the index again in its next cycle.
- **What it adds.** `relay: {delegation, sign, log}` beside the authority's signature. Earlier versions of Arx ignore it.
- **The public log.** Each signed document is an entry `[n, name, sha256, at]` of a hash chain,
  `h(n) = sha256("arx-netlog-v1" ‖ h(n-1) ‖ entry)` (`tests/vectors/netlog.json`). The last 64 entries travel in every index
  and the signed head in the answer to every heartbeat, so comparing them costs no request.
- **Votes set aside.** A result that sets votes aside carries the reviewer's signature over exactly those votes, with a
  third key the master delegates; the relay compares them with the ones it holds.
- **Cost.** The work is spread over several requests: `/network/v1/prepare` checks a part of an index at a time and
  remembers it, and publishing only compares digests. Every request stays within the 50 D1 queries of the free plan (the
  tests count them); `node bench/cpu.mjs` measures the CPU of each one.
- **The daily copy.** `/network/v1/copy` gives the authority what this relay knows by itself (nodes with their days, the
  cases it checked, the snapshots in use, the alert channels, the canaries with an echo, the end of the public log) in pages signed with the relay's key. A new database
  takes it back through `/network/v1/restore`: the pages of one copy, in order, signed by this relay, at most 48 hours old
  and never older than one already restored. For a copy of a previous key, or an older one, the master signs an order that
  names every page (`feed.py restore-order`). Alert channels are copied as they are stored, encrypted with `ALERT_KEY`:
  the Worker that takes the copy back needs the same secret.
- It starts to sign when it has the secret, its delegation and migration `0007_cosign.sql`; copies need `0008_copies.sql`.

```sh
python3 tools/vaccines/feed.py network-keys --out DIR          # on the Mac: the relay's key and the reviewer's
(cd tools/network-worker && wrangler secret put RELAY_SIGN_KEY < DIR/arx-relay.key)   # DIR: an absolute path
rm DIR/arx-relay.key                                           # its place is the secret; or keep it offline
```

`MASTER_PUBKEY` must be set. The order of the whole deployment, the date from which both signatures are required, how
to change this key and how to bring back the database are in `tools/network/README.md`.

## Life key (0.1.3)

Each Arx gate makes an Ed25519 key at start that only exists in its memory, and vouches for it with its disk key. Every
contact carries a mark signed by that key: the process number, a counter, the boot, the head of the incident log, the
version of its state, and the answer to the last `nonce`. Announced stops (`bye`) travel with the next process. `judge()`
in `src/life.js` compares the mark with what it remembers and says what happened; it is the same function as
`arx.modules.life.judge`, and both are tested with `tests/fixtures/life-vectors.json` (made by `tests/life_vectors.py`).

Every 5 minutes a cron looks for servers past their time (`sweep`): medium 15 minutes after the contact that did not
come, high 2 hours after it if others of the same owner, on the same network prefix, answer. The relay remembers when it
ran itself (`life_run`): time it was not running never counts as a server's silence. Neither does time in which it heard
nobody: when three or more servers of two or more prefixes were due and none called, or most of them go quiet in the
same pass, the time of all of them starts again, for up to one hour in all: after that they are told. One message per event, another on recovery, at most 12 a day per server;
one that did not go out is tried again, the least tried first, and a silence that is over is dropped. The deadline a
server announces is kept as time left, so its clock does not matter. A server that turns its calls off (`optout`) or is
removed (`remove`) is told once and no longer waited for.

The owner's channel is a URL (`webhook`, `ntfy`, `healthchecks`; https only, checked before each use and never
followed through a redirect) or a chat with the service's Telegram bot, joined with a link that works once. It is
stored with AES-GCM under `ALERT_KEY`, tested before it is kept, and a change is told through the previous one. A
`healthchecks` URL gets a ping with every contact, and `/fail` with a silence or an alert.

**What it costs** (Workers Free: 100,000 requests, 100,000 D1 rows written and 5 million read a day). The relay asks for
`every = max(900, ceil(servers * 86400 / LIFE_REQS_DAY))` seconds, so contacts stay within `LIFE_REQS_DAY` (60,000) with
any number of servers. With 1000 servers: one contact every 24 min, 60,000 requests; with the heartbeats (8,000), the
panels (24,000) and the cron (288), about 92,000 requests a day. Each contact writes one row (about 60,000 a day; the
index does not change). A cron pass reads the table once (288,000 rows a day) and uses fewer than 50 queries. With 5000
servers: one contact every 2 hours, the same 60,000 requests and rows written, 1.5 million rows read; their heartbeats and
panels already need the paid plan.

## Quotas

Keys cost nothing to make, so per-key limits alone do not stop a flood. On top of them, by caller prefix (see below):

- the `ratelimit` binding: 60 `POST`s per minute per prefix, checked before the body is read or any signature is
  verified;
- per prefix and day: 20 new nodes, 40 reports, 30 samples, 100 votes (0.1.2; migration `0002_votes_prefix.sql`
  adds the column and its index);
- for the whole network and day (`vars`): `MAX_NEW_NODES_DAY` (500), `MAX_REPORTS_DAY` (2000), `MAX_SAMPLES_DAY`
  (300); for the life key, 200 new servers per prefix and `MAX_NEW_LIVES_DAY` (5000). A missing or invalid value means the default, never "no limit".

A full limit answers `429 {"error": "quota", "scope": "node" | "juror" | "prefix" | "global" | "case"}`. Each limit is checked
in the same statement as the write, and every count has its index. A node that already exists keeps sending
heartbeats when new nodes are full.

## Privacy

- The prefix is pseudonymous: HMAC-SHA256, with a secret only the Worker has (`PREFIX_KEY`), of the /16 (IPv4) or
  /32 (IPv6). A plain or salted hash would not do: a /16 is small enough to enumerate.
- Observability and logs are off. No headers, IP addresses or `request.cf` data are logged anywhere.
- A life contact stores a pseudonymous key, the prefix above, hashes and counters. The alert channel, and the name the
  owner gives the server in it, are encrypted.
- A daily cron deletes samples after 72 h, reports and votes after 30 days, nodes without a heartbeat for 90 days, anchor checkpoints after 400 days (never a chain's genesis), and pages whose signed `at` is older than 7 days (the authority republishes every page it still references every few hours; indexes are never purged).
- With `NET = "lab"` (staging only), the `X-Arx-Lab-Attrs: asn,country,ip` header replaces `request.cf`, so lab VMs
  from one provider can simulate a diverse network. In production the header is ignored.

## Deploy

```sh
cd tools/network-worker
wrangler d1 create arx-network                   # put the id in wrangler.toml (database_id)
wrangler d1 migrations apply arx-network --remote
wrangler secret put PREFIX_KEY                   # a long random value; never in wrangler.toml or D1
wrangler secret put ALERT_KEY                    # 0.1.3: a long random value (32 characters or more), for the alert channels
# set NAS_PUBKEY in wrangler.toml to the NAS's network public key, then:
wrangler deploy
```

Without `ALERT_KEY` the relay follows the servers and does not offer alerts. The Telegram bot is optional: set
`TG_BOT_NAME` in `wrangler.toml`, `wrangler secret put TG_BOT_TOKEN` and `wrangler secret put TG_WEBHOOK_SECRET` (letters
and digits), and register the webhook once with Telegram's `setWebhook`: `url` = `https://<relay>/network/v1/tg`,
`secret_token` = the same secret, `allowed_updates` = `["message"]`. Until the three are set, that option is not offered.

Staging (`workers.dev`, `NET = "lab"`, its own D1, no routes): the same with `--env staging` and the
`arx-network-staging` database.

### Upgrade (an existing network)

Apply the new migrations first, staging and then production, and deploy after them. `wrangler d1 migrations apply`
only runs the files the database has not seen yet (it keeps its own list in `d1_migrations`).

```sh
cd tools/network-worker
wrangler d1 migrations list  arx-network-staging --remote --env staging   # what is still to apply
wrangler d1 migrations apply arx-network-staging --remote --env staging
wrangler deploy --env staging                    # then check staging (a heartbeat and a vote)
wrangler d1 migrations apply arx-network --remote
wrangler deploy
```

From 0.1.2 to 0.1.3 the migration is `0006_life.sql`, with the `ALERT_KEY` secret and the second cron
(`*/5 * * * *`), `0007_cosign.sql` for the second signature and `0008_copies.sql` for its daily copy. Deploy the relay before publishing the version: a server that finds no
`/network/v1/life` asks again only every 6 hours, and until then nobody follows it. Everything else works the same
meanwhile.

If applying `0007_cosign.sql` was interrupted, the next `apply` says `duplicate column name: day`. The file only adds
columns and tables that the new Worker fills, so before deploying that Worker take them out and apply it again (an `error`
for a column that was not there yet is fine):

```sh
for c in day days juror pooled; do
  wrangler d1 execute arx-network --remote --command "ALTER TABLE nodes DROP COLUMN $c"
done
wrangler d1 execute arx-network --remote \
  --command "DROP TABLE IF EXISTS pools; DROP TABLE IF EXISTS held; DROP TABLE IF EXISTS doubts; DROP TABLE IF EXISTS netlog"
wrangler d1 migrations apply arx-network --remote
```

The relay must also be deployed before the authority of 0.1.3: from then on the pool can name nodes verified by `azure`,
`oracle`, `alibaba` or `tpm`, and an older relay would compute another root for it and refuse to sign. The full order is in
`tools/network/README.md`.

For the canary echoes (0.1.2) the migration is `0005_canaries.sql` (`0003` and `0004` are the anchors and genesis
ones), plus the new routes, `CANARY_ZONES`, `CANARY_POW_BITS`, `CANARY_TICKET_JWK` and `CANARY_ISOLATION` (see
`wrangler.toml`). Without the migration the network keeps working (its limits fall back to the previous queries, and
the daily purge of the canary tables runs in its own batch) and a canary request is answered the same; nothing is
stored until it is applied.

From 0.1.1.1 to 0.1.2 the migrations are `0002_votes_prefix.sql` (the per-prefix vote limit) and `0003_anchors.sql`
(the external anchor of the incident logs: until it is applied, `POST /network/v1/anchor` fails and Arx keeps retrying
with a growing wait; nothing else depends on it). If the new Worker goes
out before it, votes still go in with the per-juror limit only, as in 0.1.1.1, until the migration is applied; nothing
else depends on it.

## Tests

```sh
node --test 'tools/network-worker/test/*.test.mjs'     # Node 24; D1 is emulated with node:sqlite
```

`test/fixtures/py-fixtures.json` holds envelopes signed by Arx's Python code, so the Worker is tested against what
the nodes really send. Regenerate it with `test/fixtures/gen_py_fixtures.py` (test-only keys).
