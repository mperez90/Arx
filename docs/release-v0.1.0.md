# Arx v0.1.0

Arx 0.1.0 is the release that turns Arx from a careful host monitor into an autonomous defender for servers nobody
watches full time. It sees what happens in the kernel as it happens, inside containers too; it stops a program before
it runs; a confirmed intrusion is eradicated on its own; an AI operator with your own key investigates and, only if
you let it, acts within limits set by code; another host notices if Arx goes silent; it is governed by personal
accounts rather than a shared word; and it runs on Debian, Ubuntu and the Red Hat family, from signed repositories.

Everything here was measured on virtual machines with real kernels (Ubuntu 24.04, Debian 13 and Rocky Linux 9 with
SELinux enforcing), in CI, and on an internet-facing decoy that real attackers found. The figures below are those
measurements, not targets. Arx Core stays free; everything in these notes is in Core.

## Measured

| What | Result |
|---|---|
| ATT&CK, Atomic Red Team's Linux tests run as a compromised service ([the whole table](attack-coverage.md)) | Ubuntu 24.04: 39 of 84 tests detected with their technique, 19 as another, 26 not alerted by design, **nothing unseen**; Debian 13: 38 / 20 / 21 of 79; Rocky 9: 38 / 19 / 21 of 78 |
| A confirmed intrusion (an unknown login that plants a program and persistence) | contained by rules alone: the account closed with its sessions, what it planted quarantined, its origin and its command-and-control blocked until you decide |
| Reverse shell (any language) | seen and cut in about 1 s |
| A service running a script from `/tmp`, or `curl … \| bash` | frozen in about 1 s, before it does anything |
| `ptrace` on another process | seen in 0.3 s |
| Persistence (cron, systemd, SSH keys, shell start-up files, PAM…) | seen in about 2 s |
| Ransomware rewriting a data tree, with the kernel brake | on ext4 no document lost, even when an accomplice resumes the encryptor; on XFS 1 to 6 before the stop and none after |
| Exfiltration at 5 MB/s from a service | limited to about 1 MB/s after two 5-minute windows; the service keeps working |
| AI operator, 1,000 low findings queued ahead of a critical one | the critical one judged in 1.7 s |
| CPU at rest, guard and gate together, 30 minutes by cgroup on 2-vCPU servers | 0.67 % of one core on Ubuntu 24.04 with self-protection on, 0.78 % on Debian 13, 0.70 % on Rocky 9; about 1 % on the decoy with everything on |
| Automated tests | 4,357, on Python 3.10 to 3.14 and in Rocky 9, Alma 10, Fedora and Amazon Linux 2023, plus labs with real containers, systemd and attacks in CI |

## Highlights

### Protected from minute zero
Installing ends with a check that the server is not already compromised (`arx triage`) and the service guarding
while it learns. What is unequivocal is contained from the first minute; what depends on this server's normal is only
reported until the baseline seals itself (when mature, 3 days by default).

### Detection, in the kernel and in real time
- **Containers:** Docker, Podman, containerd/CRI, CRI-O, nerdctl, LXC/Incus and nspawn, identified from their cgroup.
  What runs inside is judged against its image; a program that was not in the image is drift; a critical drift
  freezes the container, never moving a process out of it.
- **Malicious execution:** reverse shells by behavior in any language; programs running from memory or after deleting
  their file; `ptrace`; webshells written into web roots; miners; scripts read from world-writable places and
  downloads piped into an interpreter (`curl … | bash`, `base64 -d | sh`), the usual way around exec blocking.
- **Persistence and privileges:** cron, systemd (system and user), shell start-up files, PAM, udev, motd, kernel
  modules, `sshd_config`, NSS, initramfs, `ld.so.preload`, auditd's own rules and plugins; SUID/SGID bits and file
  capabilities when they are set, also on `/tmp`.
- **Network:** new TCP/UDP listeners and new outbound connections per service within seconds, exfiltration by volume
  per service, and a listener that closes at once still has an owner (the bind is traced in the kernel).
- **Authentication:** SSH beyond passwords (rejected keys, pre-auth), sudo/su, web basic auth, FTP, Samba,
  PostgreSQL; first logins from new origins; guessed credentials.
- **Ransomware:** bait files the kernel watches, mass encryption of your data roots frozen in seconds, and
  `arx recover`, which brings files back from the hourly versions Arx keeps of each data root.
- **Rootkits and malware with root:** four independent channels compared against each other (what the kernel
  announces, what `/proc` says, what the disk blocks say, what the kernel's own memory says), and `arx verify-disk`
  to check the disk from outside the server.

### When the signals say intrusion, Arx doesn't wait
- **The intrusion chain:** each finding is tied to an account and to a class: access, execution, persistence,
  privilege escalation, evasion, impact. Two classes with one serious, or one unambiguous signal, from a normal or
  service account is an intrusion, confirmed by rules, never by a model. `arx explain` tells the whole story with its
  ATT&CK tactics.
- **Eradicated at once:** evidence kept, the account locked with its sessions closed (a service account's processes
  ended instead), its persistence removed, its source IPs and its command-and-control blocked and kept blocked until
  you decide (`arx blocks`). Never root; more evidence for an administrator; at most 3 an hour.
- **Intruder tools** by name and by command line (tunnels, scanners, brute forcers, privilege-escalation kits,
  credential stealers, implants, log wipers), so a renamed binary with its usual arguments is still caught.
- **Held means held:** a program suspended with clear signs of harm doesn't resume at 60 minutes, and is suspended
  again if it comes back or if someone sends it `SIGCONT`.

### Prevention
- **`arx-gate`**, a separate unit that the kernel asks before a service or a container runs anything from a writable
  place. It fails open in three ways and backs off by itself on a storm of denials.
- **eBPF-LSM, where the `bpf` LSM is active** (Debian 13 and the Red Hat family out of the box; Ubuntu with one boot
  option): the kernel itself denies; kernel modules load only signed and never from an interactive session without an
  account; a process stopped for ransomware cannot write a byte more; nobody outside Arx can kill, freeze or trace it.
  The exec backend of the gate is still experimental.

### The AI operator (your key, your model)
- A structured verdict for every incident after a read-only investigation; certainty computed by code from evidence
  the attacker cannot write. Everything the model reads that an attacker could write reaches it marked as data.
- **Shadow mode by default**; autonomy levels 0-3 per severity, with scope limits; everything it does can be undone,
  and what you undo is remembered. It earns the right to act with measured precision.
- It hunts in the history of the server, answers in the chat knowing the state of the server, and resolves what has
  waited hours for a person (`arx ai pending`), with a five-part report, never unlocking, lifting or sharing on its
  own. Token accounting, a soft cap and an alert on unusual spending.

### The Arx network
A host that confirms an intrusion can report it; a jury of peers drawn by public randomness, from other countries,
networks and prefixes, re-judges it with their own history, sandbox and model; what the jury confirms reaches every
Arx as a signed, short-lived block. Verified nodes prove they run on a real cloud instance. Participation is off by
default and needs an AI provider.

### Governed by accounts
- One superadmin, admins and subadmins with permission groups (read, operate, decide, maintain, configure). Each
  account has its own security key, a mandatory authenticator (Google Authenticator, Microsoft Authenticator or any
  TOTP app) and twelve recovery words, shown once. The shared authorization word is gone.
- Telegram, the web console and `arx remote` act as an account, with its codes and its permissions; the AI inherits
  the permissions of whoever asks, never more. Succession is a handover accepted by both sides, or an emergency claim
  by two admins that passes after 72 hours unless vetoed.
- `arx pause`: a maintenance pause with an end (4 hours at most) that keeps the unequivocal contained while you work.
- Going back to an older Arx or removing it needs a 15-minute permit from an account; on Debian and Ubuntu a dpkg hook
  stops an older package before anything is unpacked.

### Everything from the console, and from another terminal
- `arx config` lists, reads and changes every setting with its type, its limits and its default.
- `arx remote`: an administrator works from another terminal over SSH without ever getting a shell. Reading from
  anywhere, operating with a code, sensitive changes only from a trusted device inside the network, and a break-glass
  path with a hardware key, a delay and a cancel button.

### Tamper resistance
- Self-protection: systemd refuses a manual stop, the guard decides its own SIGTERM, and where the `bpf` LSM is active
  nobody outside Arx can signal, trace, freeze or kill it. Opening it needs an account.
- A hash-chained incident log sealed with a key that moves forward every hour, and an external witness (another host)
  that notices silence, a stopped guard or a broken chain, with cloud isolation on a dead-man switch.

### Your tools
- Exports to syslog (RFC 5424/3164, UDP/TCP/TLS), CEF, JSON Lines, Slack, Discord, Teams, a signed webhook, email and
  Prometheus; Wazuh rules; CrowdSec both ways; AbuseIPDB with your key (reporting off by default); your Sigma and YARA
  rules. Every event carries its ATT&CK techniques.
- Known vulnerabilities in what is installed (`arx vulns`): exploited, exposed, fixable now, with a security review by
  your model.
- **`arx console`:** your servers on one screen, self-hosted, behind a one-time code, rendering everything as text.
  Core: up to 5 servers.

### Platforms
Debian and Ubuntu (`.deb`), the Red Hat family (`.rpm`: RHEL, Rocky, AlmaLinux, Fedora, Amazon Linux 2023) with
SELinux-aware restores, signed APT and dnf repositories, signed build provenance, a man page, and an installer that
verifies the SHA-256 of what it downloads.

## Upgrading from 0.0.9.2

`sudo sh install.sh`, `sudo apt upgrade arx` or `sudo dnf upgrade arx`. The upgrade keeps the service running and
stops it only for the seconds the archive is replaced.

- **The authorization word keeps working until the superadmin exists.** `sudo arx account init <name>` asks for the
  word once, creates the superadmin (key, authenticator, recovery words) and removes the word. `arx status` and the
  daily summary remind you until then. With self-protection on, the running protection takes the accounts at that
  moment.
- **Telegram and the console** then use the codes of the account each channel acts as (the superadmin by default),
  not the server-wide code.
- **New installs** create the superadmin in `arx setup`, step 2. Unattended installs give its name and key in the
  answers file; the authenticator key and the recovery words go to a root-only file the person collects and deletes.
- Detections that are new adopt what is already on the host once, with a single notice; nothing is suspended because
  Arx was upgraded. The AI operator starts in shadow mode; without a model configured, nothing changes.
  `arx-gate.service` is installed and started; exec prevention stays off until `arx gate on`.

## Security

Every phase of 0.1.0 had a correctness review and a security review with an independent verifier per finding, and
the candidates' notes (`docs/release-v0.1.0rc*.md`) list what each one fixed. The last review, on the accounts, found
and the release fixes:

- a removed account, a changed key or a withdrawn permission now reaches self-protection at once, and the protection
  process locks an account for 15 minutes after five wrong attempts, like the terminal;
- without the accounts file Arx does not fall back to the word: nothing can be authorized until the file is restored or
  the superadmin is created again, which every channel is told about as critical;
- the checks that guard downgrades and removal fail closed, and the dpkg hook judges the real path of every file given
  to dpkg, whatever its name, including links, descriptors and what `dpkg -R` finds in a directory;
- running `arx setup` again, `arx accept`, learning again on a sealed baseline, removing or reinstalling the service,
  telemetry, the license, the Arx network, the central console, YARA rules and removing a vaccine all ask for an
  account with the right permission;
- the AI no longer treats the author of a change as an intruder because of the very change it is judging, and what a
  person accepts as normal (`arx accept`) leaves the attack story of the account that made it; a story that only
  shrinks is not recorded again.

See [SECURITY.md](../SECURITY.md) for the reporting policy and the scope for audits, and [AI-USE.md](../AI-USE.md)
for how Arx is built.

## Known limitations

See "Known limits" in the [README](../README.md). The main ones: ransomware is caught by its writing, not prevented;
the gate is not a sandbox and its eBPF-LSM exec backend is experimental; root still owns the server (it can read Arx's
files, boot another system or force the package tool past its scripts, and on the RHEL family nothing stops a package
older than 0.1.0: self-protection refuses and every channel is told); a package file that someone else can write
could change between the hook's check and the install; false-positive rates are measured on our own servers, labs and
decoy.
