# Arx: architecture

## 1. Two layers

**Fast layer (deterministic).** Kernel sensors and rules, with no network and no model in the hot path. It contains
threats on its own. Its inputs:

| Sensor | What it sees | How fast |
|---|---|---|
| Process connector (netlink) | every `exec`, fork and exit, with its cgroup, unit or container | as it happens |
| fanotify | opens of secrets (shadow, private keys, cloud credentials), mass rewrites of data files (ransomware), and, in `arx-gate`, permission to run from writable places | as it happens |
| inotify | watched configuration and persistence files | about 2 s |
| nftables | a passive SYN trail (scans), NFLOG for each service's new outbound connections and DNS lookups, per-service byte counters | about 2 s |
| sock_diag / `/proc/net` | listening ports (TCP and UDP), connections per network namespace | every 2 s |
| auditd | denied reads of secrets, `ptrace`, SUID/SGID bits being set | as auditd writes them |
| journald | sshd, sudo/su, web servers, FTP, Samba, PostgreSQL, only from their real binaries | as they log |
| eBPF-LSM (experimental) | `bprm_check_security`: deny an exec in the kernel | before it runs |
| Sweep | everything above that needs a full look, plus integrity, SUID walk, kernel modules, miners | every 30 s, woken early by any event |

**Slow layer (reasoning).** An optional model with the customer's own keys works **outside the hot path**, only when
the fast layer finds something new. For each incident it builds a dossier in which every fact carries its source and
how far it can be trusted (`kernel`, `package_db`, `repo`, `hash`, `baseline` or `attacker_writable`), investigates
with read-only tools (process tree, connections, package origin, sessions, recent changes, the history of the same
behavior) and returns a structured verdict: what it is, what to do, which evidence it used and why.

Rule: if the fast layer can decide alone and the action is reversible, it acts now; the model explains, refines and,
if you let it, acts within the limits in section 2. Containing never waits for it.

**From minute zero.** There is no time without a defense while Arx learns:

1. `arx setup` (or `arx triage`) first checks, with no baseline, whether the server is already compromised: processes
   from memory or writable places, shells with a channel out, persistence that downloads and runs code, uid 0
   accounts, system programs that no longer match their package, hidden or unsigned kernel modules.
2. The guard then starts at once and learns at the same time. Detectors are split in two classes:
   - **Unequivocal ones** (`guard.learning_keeps`, `response.unequivocal`) report and contain from the first sweep,
     with or without `--enforce`.
   - **Ones that depend on the baseline** (new programs, ports, services, destinations, file integrity) are not
     compared until it is sealed. Logins still feed the intrusion story.
3. The guard takes a sample every hour and seals the baseline by itself when it is mature (`baseline_days`).
4. Learning is clean (`baseline.clean_sample`). These are never learned:
   - programs from `/tmp`, `/var/tmp`, `/dev/shm`, `/run/user` or memory;
   - logins of an account with an intrusion story, or from an address Arx blocks;
   - whatever is in quarantine or was flagged by the triage.

## 2. Tiered response

| Tier | Examples | Authority |
|------|----------|-----------|
| **0** | log evidence and alert | automatic, always |
| **1** | block an IP, a port or a reverse shell channel; suspend a process or freeze a container; confine a program of unproven origin; quarantine a new webshell; limit a service's outbound rate | automatic for what is unequivocal from the first minute (`response.unequivocal`: confirmed intrusion, ransomware, reverse shell, memory-only program, miner, webshell, brute force, scan, flood, command-and-control, a program with harm that does not depend on the baseline); for what is only new, with `--enforce`; undoes itself after 60 min (confinement, a suspended program with clear signs of harm, a reverse shell's channel and an intrusion's command-and-control server and origin wait for you) |
| **2** | restore critical files, quarantine what was planted, lock an account and close its sessions, end a process that came back, remove a SUID bit | **you**, with your word or a one-time code |

Everything Arx does on its own is in one undo register: `arx undo` lists it and undoes an incident with all its
actions.

**The intrusion chain** (`modules/intrusion.py`) runs after every sweep, without a model. Each finding is attributed to
an account: the one that logged in (`login_users`), the owner of the process, the crontab or `/home/<user>` path, the
login uid (auid) of the writer auditd saw, the login uid of the session that ran an intruder tool. It adds one class
of signal: access, execution, persistence, privilege escalation, evasion or impact, with a strength from 1 to 4 (a
program with weak signs of harm, a user's own crontab or `~/.bashrc` count as the class but not as serious; a planted
download-and-run is critical). The state is `intrusions.json`, a 24-hour window per account. Confirmed: a normal or
service account with two classes and one serious non-access signal, or one unambiguous signal (reverse shell,
ransomware, critical miner or memory-only program, an unambiguous intruder tool, a planted download-and-run); an
administrator's account with three classes including execution or impact, or an unambiguous signal plus another class;
never root or an unknown account. Containment: evidence copies from `/proc/<pid>/exe`; the account locked with its
sessions closed and origin blocked (`contain_identity`), or, for a service account, its processes involved ended;
persistence and privilege findings through the Tier 2 executor (quarantine, vault restore, setuid bit removed); the
actor's pending decisions settled; one critical `intrusion` incident with the undo commands. At most 3 accounts an
hour (the same one again counts once); the next one gets the reversible containment of its actor
(`response/actors.py`) and an `intrusion_brake` incident. Then `decide_pending` executes what has waited more than `autonomy.decide_after_s`
(60) for a normal or service account's process, persistence or setuid bit at high or critical. `autonomy.mode:
assisted` turns both off.

**Intruder tools** (`modules/ttp.py`) are classified by program name, script name under an interpreter, `argv[0]` and
the shape of the command line, in the same once-per-process read the miner detector already does (no extra `/proc`
walk). Who runs it sets the severity: the login uid of the session, or the service unit; an administrator's session is
alert only, a unit present at the seal is skipped, a container is left to the container checks.

**The AI operator's autonomy** is set per severity. Shadow mode (it records what it would have done) only applies to
what is ambiguous: `operator._evident` (code, not the model) marks as evident a finding with the signs that hold a
process or one that belongs to an account story past its threshold, and those are decided outside the shadow. The
shadow lifts by itself (`autonomy.shadow_exit_due`, checked hourly) at 95 % precision in 30 labeled cases, or after 14
days without a disagreement and with at least 5 decisions; the owner is told, with a button to send it back, after
which it never lifts on its own again. Accounts are judged only here and by the story (P0-4): the separate path where
a model locked an account at 70 % on the login alone is gone. Models are chosen per role (`triage` for low and
medium, `decision` for high, `critical` for critical, falling back to `decision`), with the reasoning effort of each
(`engine.REASONING_DEFAULT`: low, high, max).

| Level | What it may do on its own |
|---|---|
| 0 | explain |
| 1 | propose; the action waits for your word |
| 2 | Tier 1: contain, block the origin, release what it contained |
| 3 | Tier 2 actions that can be undone (quarantine, restore, lock an account) on high and critical findings; ending a process only on critical ones with a certainty of 85 or more |

The certainty is computed by code, from evidence that isn't attacker-writable, deviation from the baseline and the
investigation's results; the model's own confidence weighs little. Scope limits on top of the usual guardrails: no
automatic Tier 2 on a service in the baseline or an account with a verified legitimate session; releasing needs a
benign verdict on trustworthy evidence; a verdict that contradicts its action is asked, not done; at most 10 actions an
hour. What you undo is remembered by behavior fingerprint, so the same behavior coming back is reported, not acted on
again. What you release whole together with the rest of an actor is remembered for a day by actor, cause and process, so
a new cause contains it again. Exceptions it learns need your explicit confirmation, are narrow and expire after 90 days.

Guardrails that hold whoever decides: never your SSH port, PID 1, Arx itself, root, the last account that can
administer the host, or an authenticated SSH session seen to persist. The safety brake counts what acts on the host
itself by class (new ports, processes, services) and by actor: the account, service or container that causes it, as the
kernel tells it (its slice of cgroups, its container, its login uid, its uid, its unit). An overall ceiling, in which one
actor counts for at most 8 of 40, and a reserve for critical findings complete it. One rule says who the actor is for all
of Arx, the gate included (`modules/actorkey.py`); what has no known actor is keyed by what is known of it and shares one
quota. Past its own quota an actor stays
contained in one single record (`response/actors.py`), undone at once. Blocking an attacker's address is counted apart, by the kind of proof:
failed logins that the system journal attributes to sshd, over a completed TCP connection, get a reversible /32 block
with an expiry; what can be forged with SYN packets (a port scan, a connection flood) is counted on its own and never
reaches an address the host trusts.

## 3. Proof of origin and behavior

New software is judged by proof of origin, not by its path. A binary from a package in a signed repository, intact
(and, if it listens, started by a unit from the same source package) is only logged. One that can't prove it is
confined: its cgroup can't open connections (nftables matching by cgroup v2; systemd's `NFTSet=` keeps it after
restarts), so it keeps serving but can't call home. Only signs of harm suspend it. The package database is read
directly: dpkg on Debian and Ubuntu, `rpmdb.sqlite` on the RHEL family, with the signing key checked against the keys
of the enabled repositories.

An update isn't trusted on its signature alone. Arx scores the package in layers: signed repository, files intact, a
fresh copy from the repository compared file by file (the mirror is the reference, not the local package
database), known-malicious databases, its install scripts run in a sandbox, and reproducible builds where the
distribution publishes them. Below the minimum, the service is confined.

Per service, Arx learns through the kernel which programs it starts, the domains it looks up, where it connects, the
libraries it loads, the secrets it opens and how much it sends each hour. Something new after the observation is
reported or cut: a new connection is dropped in the kernel, an injected library or a newly opened secret leaves the
service without outbound network while it keeps serving, sending five times more than learned for ten minutes limits
its outbound rate for an hour.

Containers are identified from their cgroup (Docker, Podman, containerd/CRI, CRI-O, nerdctl, LXC/Incus, nspawn), with
metadata read from disk and never from the runtime's socket. What runs inside is judged against its image: a program
that wasn't in the image is drift. A process is never moved out of its container; a critical drift freezes the whole
container, and in Kubernetes its network is cut instead.

## 4. Prevention before a program runs

`arx-gate` is a separate unit with no CPU cap. It holds a fanotify permission group only on writable places (tmpfs,
`/tmp`, `/var/tmp`) and on the roots of images you marked immutable: programs in `/usr/bin` never wait for it. In
prevent mode, a service or a container can't run a file from those places unless you allowed it, and known malicious
hashes are denied anywhere it watches. It never delays the system's own programs, and systemd watches it. A script
read by an interpreter from those places is judged by the process watch: a service doing that is frozen at once. The
experimental eBPF-LSM backend loads a small program on `bprm_check_security` (built from the kernel's own BTF, no
compiler) that denies in the kernel for the units and zones the gate hands it, and counts each denial by cgroup and account. What
breaks several services at once is told apart by `modules/gatebreak.py`: the guard answers whose each unit is, and the ones
of a package are watched for an hour; the kernel and fanotify read that one list. What the gate only watches, and what it
learned of the services of other slices, is kept in its sealed state: when that cannot be checked, the gate prevents.

## 5. Tamper resistance

The incident log is a hash chain sealed with a key that moves forward every hour and is then forgotten: a root
intruder can't rewrite what was already sealed without `arx log verify` noticing. A witness on another host receives a
signed heartbeat (Ed25519, pinned TLS) every minute and the log as it is written, and alerts if the server goes silent,
Arx stops without notice, the guard stops sweeping or the chain breaks. The console is a witness with a screen.

## 6. The console

`arx console` runs on a host you choose, as its own user, without root. Servers push signed reports to it; no agent
listens. Its screen listens only on 127.0.0.1 and is reached through an SSH tunnel or your own TLS proxy, behind a
one-time code, a device cookie, a CSRF token and a list of allowed host names. It renders everything as text (strict
CSP, no HTML from servers), because what it shows includes text an attacker wrote. Actions are off by default and
turned on per server; anything that loosens protection needs that server's own one-time code, which the server checks,
and the server also tells you about it through its own channels.

## 7. Integrations

`arx export` sends `arx.event/1` (JSON with ATT&CK techniques) to syslog (RFC 5424 or 3164, over UDP, TCP or TLS),
CEF, JSON Lines, Slack, Discord, Teams, a signed webhook, SMTP or a Prometheus textfile, from a cursor so nothing is
lost if a receiver restarts. Wazuh rules and decoders, CrowdSec in both directions (its decisions block here; Arx's
blocks become its alerts), AbuseIPDB with your key (reporting is off by default), Sigma `process_creation` rules and
YARA rules are optional.

## 8. Customer side vs. service side

- **On the customer's host (Core):** everything above. Customers bring their **own** model keys: zero inference cost
  for us, and their telemetry doesn't leave the machine beyond the model they choose (optionally anonymized: account
  names, the host name and internal addresses). The one exception is opt-in: an owner who joins the improvement
  program sends an anonymous report of counters every few days ([telemetry.md](telemetry.md)).
- **On the service side (higher tiers):** managed intelligence, licensing and the console for more than 5 servers.
- **The Arx network: peer jury** (opt-in for hosts with an AI provider; every host receives what it approves). A host
  whose rules confirmed an intrusion reports the attacker, signed, once its own AI agrees. The relay (a Cloudflare
  Worker with no signing key) stores reports and votes. The network authority (run by ASL, outbound only) takes an
  hourly signed snapshot of eligible peers, draws a jury with public drand randomness from a round after the report
  arrived (other country, provider and range than the reporter; caps per provider, range and country), and counts
  the signed votes. Each juror checks only its own evidence and the samples encrypted for it, never contacts the
  address, and confirms only if its AI agrees. What the jury approves (and, while the network is small, a person at
  ASL) is signed into the network channel; each host counts the signed votes again before applying a single address
  for at most 7 days, never against what is legitimate on that host. Details: manual 11.4.1.

**Core is defense only.** It includes no offensive tools of any kind. Authorized assessment, paid and only on your own
assets, is planned for the paid tiers, with scope enforced in code and human approval per exercise; its code doesn't
live in this repository.

## 9. Config and secrets on the host

Config and the **hash** of the authorization word: root-only, with strict permissions. The word is never stored in
clear text. One-time codes (TOTP) for the chat, buttons and console. A secret redactor is always on: no key or
credential goes out in logs, incidents, exports or to the model.
