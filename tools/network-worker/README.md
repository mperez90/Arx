# Arx network relay (Cloudflare Worker)

The Arx peer network (0.1.0) lets Arx nodes report an attacker, lets a randomly drawn jury of other nodes check the
report against their own evidence, and publishes what the jury confirms. This Worker is only the **relay** in front
of that network:

- it receives envelopes signed by nodes, adds what only it can see (the caller's ASN, country and network prefix, and
  the arrival time) and stores them in D1;
- the authority (the NAS) exports everything, paginated, and does the rest: eligibility, the draw, the count and the
  publication;
- it **does not** draw juries, count votes or sign anything. It holds no signing key.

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
| `POST /network/v1/publish` | `arx-publish-v1` | Only for `NAS_PUBKEY` (checked before the signature): stores `network.json`, `network-panels.json` or `network-pool.json` (signed indexes), or a page `network-panels-<k>.json` / `network-pool-<k>.json` with `k` in 1–256 and no leading zeros (each ≤ 1.9 MB, `sha256` checked, valid JSON). An older signed `at` than the stored one → 409, so a replayed envelope cannot roll a file back. |
| `GET /vaccines/<name>` | – | One of those files (indexes and pages), byte for byte as published (`Cache-Control: public, max-age=60`), or 404. Receivers verify the signature inside (a page through the sha256 its signed index carries); the Worker does not interpret it. |
| `GET /network/v1/stats` | – | Public counts, no identities: `online_3h`, `online_24h`, `nodes`, `reports_24h` (cached 60 s). |
| `/reports/*` | – | `410 {"error": "gone: update Arx"}` (the endpoint of earlier releases). |

`case` and `export` requests also sign the path they are meant for: a request signed for one does not work on the
other.

### Canary echoes (0.1.2)

An Arx canary with an echo carries an address that exists only for it (`https://<token>.<zone>`, `db-<token>.<zone>`,
…). When someone tries the credential from their own machine, the request reaches this Worker through a proxied
wildcard record of the echo zone (`CANARY_ZONE`). The design is in the Arx repository's development notes
(`0.1.2-canarios-diseno.md`); in short:

| Endpoint | What it does |
|---|---|
| any request to `[prefix-]<32 hex>.<CANARY_ZONE>` | Answers at once with a believable error (an S3 `403 InvalidAccessKeyId`, a Kubernetes `401 Status`, an npm, GitLab or Elasticsearch `401`), **the same whether or not the token exists**. Afterwards (`waitUntil`), if `sha256("arx-canary-id-v1\|" + token)` is registered, the echo (time, ASN, AS name, country, IP, client family, user agent, method) is sealed for that canary's X25519 box (`src/sealbox.js`, the same format as Arx's `sealbox.seal_to`) and stored. D1 never holds an echo in clear. |
| `POST /canary/v1/register` | `{"ctx": "arx-canary-reg-v1", "net", "items": [{"tid", "box"}]}` (1-16, unsigned: registering gives nothing but echoes of your own canaries). A `tid` keeps its first box forever (`conflict` otherwise); the same box renews it for 400 days. Answers each item's status (`ok`, `conflict`, `quota`) and the caller's IP (`you`), so a host can recognise echoes it triggered itself. |
| `POST /canary/v1/export` | Only for `NAS_PUBKEY` (`arx-req-v1`, `path` signed): sealed echoes above a `cursor`, up to 500. |
| `POST /canary/v1/dns` | Only for `NAS_PUBKEY` (`arx-canary-dns-v1`): one echo the authority saw in the zone's DNS analytics (`tid`, `seen`, `qtype`, `colo`), sealed the same way. |
| `GET /vaccines/canary.json`, `/vaccines/canary-<k>.json` | The echo channel the authority publishes (signed index and pages by `tid` bucket), like the other files. |

Limits: the `RL` binding per source prefix before anything is stored; one echo per (canary, source prefix) and minute;
20 per canary and day; 200 per source prefix and day; `MAX_CANARY_HITS_DAY` (5000) for the whole network and day; 64
new canaries per prefix and day and `MAX_CANARY_TOKENS_DAY` (20 000) in all (renewing never counts). What goes over a
limit is not stored, and the answer does not change. The daily cron deletes echoes after 7 days, expired canaries, and
the source and registration prefixes after 24 h (they only serve the daily limits). Sealing costs ~1-3 ms of CPU per
echo (X25519 in plain JavaScript).

## Limits

Keys cost nothing to make, so per-key limits alone do not stop a flood. On top of them, by caller prefix (see below):

- the `ratelimit` binding: 60 `POST`s per minute per prefix, checked before the body is read or any signature is
  verified (approximate: it counts per Cloudflare location; if the binding fails, requests go through and the daily
  limits still apply);
- per prefix and day: 20 new nodes, 40 reports, 30 samples, 100 votes (0.1.2; migration `0002_votes_prefix.sql`
  adds the column and its index);
- for the whole network and day (`vars`): `MAX_NEW_NODES_DAY` (500), `MAX_REPORTS_DAY` (2000), `MAX_SAMPLES_DAY`
  (300). A missing or invalid value means the default, never "no limit".

A full limit answers `429 {"error": "quota", "scope": "node" | "juror" | "prefix" | "global" | "case"}`. Each limit is checked
in the same statement as the write, and every count has its index. A node that already exists keeps sending
heartbeats when new nodes are full.

## Privacy

- The prefix is pseudonymous: HMAC-SHA256, with a secret only the Worker has (`PREFIX_KEY`), of the /16 (IPv4) or
  /32 (IPv6). A plain or salted hash would not do: a /16 is small enough to enumerate.
- Observability and logs are off. No headers, IP addresses or `request.cf` data are logged anywhere.
- A daily cron deletes samples after 72 h, reports and votes after 30 days, nodes without a heartbeat for 90 days, and pages whose signed `at` is older than 7 days (the authority republishes every page it still references every few hours; indexes are never purged).
- With `NET = "lab"` (staging only), the `X-Arx-Lab-Attrs: asn,country,ip` header replaces `request.cf`, so lab VMs
  from one provider can simulate a diverse network. In production the header is ignored.

## Deploy

```sh
cd tools/network-worker
wrangler d1 create arx-network                   # put the id in wrangler.toml (database_id)
wrangler d1 migrations apply arx-network --remote
wrangler secret put PREFIX_KEY                   # a long random value; never in wrangler.toml or D1
# set NAS_PUBKEY in wrangler.toml to the NAS's network public key, then:
wrangler deploy
```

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

For the canary echoes (0.1.2) the migration is `0003_canaries.sql`, plus the new routes and `CANARY_ZONE` (see
`wrangler.toml`). Without the migration the network keeps working (the daily purge of the canary tables runs in its
own batch) and a canary request is answered the same; nothing is stored until it is applied.

From 0.1.1.1 to 0.1.2 the migration is `0002_votes_prefix.sql` (the per-prefix vote limit). If the new Worker goes
out before it, votes still go in with the per-juror limit only, as in 0.1.1.1, until the migration is applied; nothing
else depends on it.

## Tests

```sh
node --test 'tools/network-worker/test/*.test.mjs'     # Node 24; D1 is emulated with node:sqlite
```

`test/fixtures/py-fixtures.json` holds envelopes signed by Arx's Python code, so the Worker is tested against what
the nodes really send. Regenerate it with `test/fixtures/gen_py_fixtures.py` (test-only keys).
