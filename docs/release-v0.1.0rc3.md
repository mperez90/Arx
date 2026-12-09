# Arx v0.1.0rc3

Third release candidate of Arx 0.1.0. On top of rc2 it brings the integrations (SIEMs, chats, email, Prometheus,
Wazuh, CrowdSec, AbuseIPDB, Sigma, YARA), the rest of the AI operator (buttons, learned exceptions, a second opinion),
ransomware and exfiltration detection, real-time outbound connections, a self-hosted console for up to 5 servers and
an experimental eBPF-LSM backend for the gate. This is a prerelease: `install.sh` keeps installing v0.0.9.2.

## Highlights

### Your SIEM, your chat, your email
- **`arx export`** sends every event of the sealed incident log as `arx.event/1` (JSON, with its ATT&CK
  techniques) to syslog (RFC 5424 or 3164, over UDP, TCP or TLS; JSON or CEF), a JSON Lines file, Slack, Discord,
  Teams, a signed webhook, email (SMTP with STARTTLS) or a Prometheus textfile. Each destination keeps its own cursor:
  a receiver that restarts loses nothing.
- **Wazuh:** `arx export wazuh-rules` writes decoders and rules for Arx's events (tested against a real manager in
  the CI).
- **CrowdSec, both ways:** its decisions block here; what Arx blocks reaches it as alerts, with a `ban` decision for
  public IPs (tested against a real CrowdSec in the CI).
- **AbuseIPDB** with your own key: the abuse confidence of the IPs in attacks and logins goes into alerts and into
  the AI operator's dossier. Reporting what Arx blocked is **off by default**; turning it on shows what is sent and
  asks for your word.
- **Your Sigma rules** (`arx sigma`, `process_creation`) on what services and containers run: they only warn. **Your
  YARA rules** (`arx yara`) in `arx scan`, with the `yara` program if installed, or Arx's own engine for the common
  subset.

### The AI operator, finished
- **Buttons.** Each alert says what happened, what Arx did and what it needs, with one-time buttons in Telegram.
  Tightening needs nothing; loosening (undo, authorize, it is normal) needs your one-time code. A signed webhook and the
  terminal (`arx undo`, `arx authorize`, `arx ai decisions`, `arx ai learned`) do the same.
- **Learned exceptions** only on your explicit confirmation: exactly that behavior (the same executable content,
  image, key, origin or destination), for 90 days, never for what is malicious by nature or runs from a place others
  can write. `arx ai learned` lists them; `--forget` removes one.
- **A second opinion** (`ai.deliberation`): high and critical incidents also go to a second model; if they disagree,
  only what can be undone goes ahead and the rest is asked.

### Ransomware and exfiltration
- **Ransomware:** a process (or a session starting one process per file) rewriting many files in your data roots
  (`/home`, `/srv`, `/var/www`, Samba shares, NFS exports, learned web roots…) with content that samples as encrypted
  is frozen, with what it launched, within about 2 seconds of the burst. In the lab, 249 of 300 files were intact;
  `gzip -r` and copying documents raise nothing. An encrypting backup you confirm, or one the baseline learned, is
  spared.
- **Exfiltration:** per-service byte counters in the kernel. A service sending five times more than it learned for
  that hour, two 5-minute windows in a row, has its outbound rate limited for an hour (it keeps working, slowly);
  `arx undo` lifts it.

### Network and logins
- **New outbound connections** of watched services are seen as they open (NFLOG), with deduplication in the kernel:
  a reverse shell opened by an interpreter that was already running is seen in about a second.
- **Successful logins from new origins** on web basic auth, FTP, Samba and PostgreSQL are reported; a success right
  after a burst of failures is a **guessed credential** (critical, the source IP blocked).
- **SUID and SGID bits are seen when they are set** (auditd), on the next sweep instead of the hourly walk.

### Hardening
- **A hardening score (0-100)** in `arx doctor` and `arx proposals`, with what to do to raise it; kernel settings are
  proposed as reversible changes.
- In observe mode, **"this would have blocked today"**: what `--enforce` would have done.

### A console for your servers
- **`arx console`** runs on a host you choose, as its own user, without root: a witness with a screen. Servers push
  signed reports to it (Ed25519, pinned TLS); no agent listens. The screen listens only on 127.0.0.1 (reach it through
  an SSH tunnel or your own TLS proxy), behind a one-time code, a device cookie, CSRF protection and a list of allowed
  host names, and renders everything as text under a strict CSP: what it shows includes text an attacker wrote.
- Actions are **off by default** and turned on per server (`arx console actions on`, with the word). Undo, authorize
  and mute need that server's own one-time code, checked by the server, which also tells you through its own channels.
  Core: up to 5 servers per console.

### Prevention in the kernel (experimental)
- **`arx gate backend bpf-lsm`** has the kernel itself deny a service running a file from a tmpfs, with a small eBPF
  LSM program built from the kernel's own BTF (no compiler). Tested on Debian 13 (6.12) and Rocky Linux 9 (5.14);
  Ubuntu needs `lsm=…,bpf` on the kernel command line. If the gate dies, the program goes with it.

## Security

Every phase gets a correctness review and a security review with an independent verifier per finding. Fixed in this
candidate:
- **PostgreSQL log injection.** A client could write a user, database or `application_name` with a forged log line
  inside, to get another IP blocked or hide a login. The text log is now parsed structurally, the address is taken only
  from the one `connection received` line of each connection (a repeat is reported as log injection), `jsonlog` is
  supported, and the kernel must confirm the address talked to this server before it is blocked.
- **Ransomware, confused deputy.** fanotify reports who closed a file, not who wrote it: a descriptor passed to a
  system daemon could have got that daemon frozen. Arx now checks the attribution; critical daemons are never frozen on
  their own, and doubtful cases are asked.
- **The Authorize button** carried out reversible actions without a one-time code (restoring `authorized_keys` from
  the vault among them). Now only a closed list of actions that tighten skips the code.
- **eBPF-LSM handoff.** The gate and the kernel program now both judge by the systemd unit's cgroup (a service with a
  delegated subtree could move a thread to a sub-cgroup the program didn't know), and the gate only hands a zone to the
  kernel when the kernel's map holds it.

## Also fixed

- A watched path that appears for the first time (the `~/.ssh` of a new account) got its audit rule, and that counted
  as "Arx's audit rules were removed": a false high alert. Only a rule Arx had loaded and lost counts now.
- Idle CPU: audit rules the system cannot load (there is no 64-bit `chmod` on aarch64; Rocky 9's auditctl does not know
  `fchmodat2`) were retried every minute with three more `auditctl` calls; the exfiltration counters listed the whole
  nftables table on every read. Measured on Rocky 9 before the fix: 0.70 % of a core at rest.

- A critical drift in a container whose program ended between the sweep and the response ("could not suspend") left
  the container running; it is now frozen, as when the exec watch sees it.

## Upgrading from rc2

- In-place upgrade with `apt install ./arx_all.deb` (or `dnf install ./arx.noarch.rpm`). The ransomware watcher,
  the NFLOG rule and the exfiltration counters start with the upgraded guard. Exfiltration needs each service's
  observation first, so it starts judging once that is done.
- Exports, CrowdSec, AbuseIPDB, Sigma, YARA and the console do nothing until you configure them.
- The rc2 dedup sets of new outbound connections are replaced (`seen_out4/6` → `seen_new4/6`) on the first start.

## Known limitations

- Ransomware is caught by its writing, not prevented: what was rewritten before the freeze needs your backups.
- Exfiltration is judged per service against what it learned; a host process outside any service isn't counted.
- The eBPF-LSM backend is experimental and off unless you choose it; it needs the `bpf` LSM.
- Field testing on VPSs (Ubuntu, Debian, Rocky) is scheduled for the final release; this candidate passed the CI
  matrix (Python 3.10-3.14 and Rocky 9, Alma 10, Fedora and Amazon Linux 2023 containers), the Docker, systemd,
  container, operator, witness and gate labs, and the local VM labs (network, ransomware, exports, console with a real
  Chrome, eBPF-LSM on two kernels).
