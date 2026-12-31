<h1>Arx</h1>

**Autonomous defensive security for Linux servers.** Arx sees the whole server, contains what is plainly an attack
the moment it starts, and lets its AI operator, your model with your key, judge the rest. Blocks, confinements,
quarantines and locked accounts can be undone from your phone.

![Arx containing a port scan, an SSH brute force and a reverse shell](docs/assets/arx-demo.gif)

<sub>Real output of [`lab/demo.sh`](lab/demo.sh), with long waits shortened.</sub>

> **Status:** v0.1.1.1 (Core) is the stable release (`install.sh` installs it). **Arx Core is free and available
> now.** The paid
> tiers open after Core completes its public testing phase, **Pro first, Business last**.
> Founding pricing (half price, first 500 purchases of each plan) is reserved for that
> opening: [get notified](https://github.com/mperez90/Arx/discussions/1).
> © ASL — Advanced Systems Laboratories.

---

## Why

Classic tooling raises an alert and waits for a human, and the breach happens in the gap between detection and
response. Arx closes that gap on a server with no SOC behind it. It ties each step of an intruder into one story
(the login, the hidden program, the persistence, the reach for root) and contains that story on its own the moment
the evidence leaves no doubt, with actions it can undo. What only you can judge, it asks you, in three lines and with
a button.

## Install: protected from minute zero

Arx protects a server from the moment it is installed; there are no days of learning without a defense. First it
checks that the server is not already compromised. Then it guards and learns at the same time. What is unequivocal is
contained on its own from the first minute: a confirmed intrusion, ransomware, a reverse shell, a program running from
memory, a miner, a webshell, brute force, a scan, a flood, a known command-and-control server. What depends on this
server's normal (a new program, port or destination) is only reported until the baseline is sealed (it seals itself
when mature, 3 days by default), and acted on only once you allow it.

```bash
curl -fsSLO https://github.com/mperez90/Arx/releases/latest/download/install.sh
less install.sh          # a root installer for a security tool: read it first
sudo sh install.sh       # Debian 12+, Ubuntu 22.04+, RHEL/Rocky/Alma 9+, Fedora or Amazon Linux 2023: sets up Arx's
                         # signed repository

sudo arx setup           # your superadmin account (key, authenticator, recovery words); LLM keys and alerts are
                         # optional. It ends with «Start protecting now?»:
                         # a check that the server is not already compromised (arx triage), then the service, guarding
sudo arx account key add # your first signing key (FIDO2, or a key file): the configuration, the accounts and opening
                         # self-protection ask for its signature
sudo arx status          # what it sees and how the learning goes
```

The installer carries Arx's signing key and installs nothing it downloads until that key has verified it; from then
on `apt` or `dnf` verify every update from Arx's [signed repository](docs/manual.md#32-signed-repository). Key
fingerprint: <!-- arx-key -->`BE32 13E2 D5C9 AF81 6C30  283C D944 3626 F449 916A`<!-- /arx-key -->

If you update from 0.1.1.1 with dnf and added Arx's repository by hand (`/etc/yum.repos.d/arx.repo` from the site),
run the installer once: dnf alone may not move to the new key (on Fedora it skips the repository without a word), and
the installer switches that file to the local key file ([manual, 3.2](docs/manual.md#32-signed-repository)).

When you trust what it reports, let it act on anomalies too: `sudo arx service install --enforce`. To try it with
nothing automatic at all, run `sudo arx config set observe_only true`. On other distros, download `arx.pyz` from
[Releases](https://github.com/mperez90/Arx/releases) and run it with Python 3.10 or newer.
Each release carries a signed `SHA256SUMS` (`SHA256SUMS.asc`) and signed build provenance:
`gh attestation verify install.sh -R mperez90/Arx`.

**What it changes on your system:** its config and state (`/etc/arx`,
`/var/lib/arx`), a backup of your critical files in its vault when you seal the baseline,
its own `inet arx` nftables table (a passive SYN tracker and empty block sets), and auditd
watch rules. auditd is installed with Arx, and nftables too unless you skip recommended packages (without it, or an
active ufw, Arx cannot block addresses, and says so).

## What it does against real attacks

Don't take the table's word for it. `bash lab/docker-lab.sh` runs these attacks with real
tools in two isolated, throwaway containers, and `bash lab/demo.sh` is the short version
shown above. Both only need Docker.

| Attack | Arx's response | Verified by |
|---|---|---|
| Port scan (`nmap -sS`) | Blocks the source IP | Lab |
| SSH brute force, also on key-only servers (invalid users, rejected keys, pre-auth disconnects), in bursts and slow (a patient attacker over 24 hours: rejected credentials, connections that never log in, invented account names) | Blocks the source IP, longer each time it comes back | Lab, cloud servers |
| Brute force on web basic auth (401), FTP, PostgreSQL, or Samba once it writes its logins (Arx proposes the setting); a success right after failures (a guessed credential) | Blocks the source IP; a guessed credential is critical. A first login from a new origin is reported | Lab |
| New service from a signed package (`apt install nginx`, `dnf install nginx`) | Alerts only: it proves it comes from a signed repository, intact, started by its own unit | VM |
| New listening port, TCP or UDP, from software that can't prove that | Reports it; in protect mode (`--enforce`, baseline sealed), blocks the port within about 2 seconds | VM |
| New program of unproven origin, with no sign of harm | Reports it; in protect mode, confines it: it keeps running, but can't open connections. Survives restarts and reboots | VM |
| Dropper in `/tmp`, a hidden path, or started by a web server | Suspends the process; with the gate in prevent mode, a service, a container or an account without administration can't even run it | Lab, VM, cloud servers |
| A service running a script from `/tmp` through an interpreter (`sh /tmp/x.sh`, `python3 /dev/shm/x.py`), the way around the gate | Freezes it at once, with what it started, and keeps a copy of the script | VM |
| Reverse shell in any language (bash, Python, Perl, PHP, `nc`, `socat`…), on the host or inside a container | Cuts the channel and suspends only that process, in about a second | Lab, VM |
| Program running only from memory (`memfd`) or from a deleted file; `ptrace` on another process | Critical; keeps a copy and suspends it | Lab, VM |
| Webshell: a new script the web server writes into its own document root | Moves it to quarantine; with a webshell signature it is critical | Lab |
| Cryptominer by name or command line | Suspends it; CPU alone from a packaged program is never treated as one | Lab, VM |
| Ransomware: one process rewriting many of your data files with encrypted content | Bait files the kernel watches, and a kernel brake: the encryptor cannot write a byte more (lab, ext4: no document lost, even when an accomplice resumes it; XFS: 1 to 6 before the stop). Where the kernel has no room for that brake it is frozen within about 2 seconds of the first burst (lab: 249 of 300 files intact). **♻ Recover** brings back what it encrypted from the hourly version (btrfs, ZFS or LVM-thin snapshots, or protected copies): 240 of 240 files in the lab | VM, cloud servers |
| A service sending out five times more than it learned, for 10 minutes | Limits that service's outbound rate for an hour (it keeps working, slowly) and tells you | VM |
| A container running a program that wasn't in its image (drift) | Reported; from a temporary directory or a known miner it is critical and the container is frozen, like `docker pause` | Lab |
| A signed update whose install script plants an SSH key | Confines the service: it keeps serving, without network. The key raises its own critical alert | VM |
| A signed update of a library a service loads, like the xz backdoor (the service itself didn't change) | Confines the services that load it; they keep serving | VM |
| A trusted service starts doing something it never did, like a tampered update calling home | Cuts that action in the kernel and tells you within about 2 seconds; the service keeps running | VM |
| A watched service starts a program it never started | That process loses its network in a scope of its own; the service keeps running | VM |
| sshd runs anything before authenticating (the xz backdoor's pattern), also with OpenSSH 10 and per-connection sshd | Freezes it and whatever it already started within milliseconds, in a frozen cgroup an outside SIGCONT can't wake; critical alert | VM |
| A watched service looks up a domain it never used | Alert, higher if the name looks machine-generated | VM |
| A library injected into a service (`/dev/shm`, a hidden path, no package, a new `LD_PRELOAD`) | Critical alert; the service keeps running without outbound network | VM |
| A service opens shadow, private keys or cloud credentials it never opened | The service keeps running without outbound network; alert | VM |
| New SUID or SGID binary, or a file capability like `cap_setuid+ep` | Critical alert the moment the bit is set; on your word, drops it | Lab, VM |
| Persistence: cron, systemd units (also per user), shell start-up files, `authorized_keys`, PAM, udev, motd, kernel modules, `sshd_config`, `ld.so.preload`, auditd's own rules and plugins, and more | Alert within about 2 seconds; on your word, restores from the vault and quarantines the planted file | Lab |
| A new, unsigned or hidden kernel module | Critical alert | VM |
| Unknown or new-origin login, with or without a terminal | On your word, or the model's (see below): closes password and SSH-key access, its open sessions and whatever they started, and blocks its source IP. Only you lift it | Lab |
| A second root account (uid 0) | Critical alert; on your word, locks it without touching root | Lab |
| SELinux switched to permissive, a permissive domain, an AppArmor profile put in complain or unloaded (also when it was made stricter after learning) | Critical or high alert naming it; putting it back is your call | VM |
| The host firewall emptied, a chain switched from drop to accept, or a drop rule removed (`iptables -F`, `nft flush ruleset`) | High or medium alert naming the program that did it, from the kernel's own record | VM |
| Kernel protections weakened: ASLR off, `ptrace` opened, protected links off, `core_pattern` or `modprobe` pointing at a planted program | High alert with the command that puts it back; critical for a planted program | VM |
| Auditing switched off in the kernel (`auditctl -e 0`) or its rules flushed; system logs deleted or emptied without rotation; the systemd journal deleted (`journalctl --vacuum-time=0`) or left in memory only (`Storage=none`) | Switches auditing back on, puts its rules back and alerts; alert for the logs | VM, cloud servers |
| A connection or HTTP flood from one source | The kernel throttles only that source at once (it keeps getting in, slowly); everyone else keeps being served. SYN floods are absorbed with SYN cookies | Cloud servers |
| A package repository added or changed to skip signature checks (`gpgcheck=0`, `trusted=yes`) | Critical alert | VM |
| A known vulnerability in an installed package that is exploited in the wild (CISA KEV) or likely (EPSS) and serves something on the network | `arx vulns`: compared locally with OSV (Ubuntu: its OVAL) for your release, nothing sent. Critical or high alert, and **Update** (your word) from your distribution's repository when the fix is there, checking the service and going back if it fails | Cloud servers |
| Someone stops Arx, edits its unit, freezes it or rewrites its incident log | Alert through your channels; a witness on another host notices silence and a broken log chain | VM |
| Root tries to kill, stop, trace or freeze Arx (`kill -9`, `systemctl stop`/`kill`, `cgroup.kill`, `ptrace`) or remove its package | With `arx protect on`: refused (in the kernel), Arx keeps its pid, and each attempt is a critical alert naming who tried. Only an authorized Arx account opens it | Cloud servers |
| Decoy (canary) file read | High-severity alert | Lab |
| Rootkits and malware with root: what the kernel announces, what `/proc` says, what the disk blocks say and what the kernel's own memory says, compared against each other; `arx verify-disk` checks the disk from outside the server | Critical alert naming what is hidden and where | Lab, VM |

Measured against [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team): each Linux test Arx detected and how fast,
in [docs/attack-coverage.md](docs/attack-coverage.md).

Real systemd, real `ufw`, containers and a simulated day of normal admin work have their own labs. What needs a
real kernel (cgroups, fanotify, eBPF, a reboot) runs in VMs with Ubuntu 24.04, Debian 13 and Rocky Linux 9 with
SELinux enforcing, with a second VM as the attacker. Every lab is a script in [`lab/`](lab/README.md).

## Everything from the terminal

The agent adds no web page and no listening port to the server it defends. The [manual](docs/manual.md)
([en español](docs/manual.es.md), and `man arx` once installed) covers every command. These are the ones you'll use
most; `arx --help` lists them all:

| Command | What it's for |
|---|---|
| `arx status` | How things stand. `--json` for scripts |
| `arx doctor` | Whether Arx is really protecting this server, and the command that fixes each problem |
| `arx explain <id>` | The whole story of one incident: evidence, analysis, actions, related incidents |
| `arx authorize` | What's waiting for your decision |
| `arx undo` | Everything Arx did on its own, and undoing an incident with all its actions |
| `arx unlock` | Accounts Arx has locked. They stay locked until you say so |
| `arx accept` | "This is normal": it stops flagging it and lifts its block right away |
| `arx restore` | Files in quarantine, back to where they were |
| `arx proposals` | What Arx suggests changing, like closing SSH passwords. Nothing applies by itself |
| `arx vulns` | Known vulnerabilities in what is installed: exploited, exposed, fixable now. `arx vulns review`: a security review of this server with your model |
| `arx recover` | After ransomware: the files as they were before, from read-only snapshots |
| `arx protect` | Nobody, not even root, stops, kills or traces Arx without an Arx account |
| `arx account` | Who governs Arx: one superadmin, admins and subadmins, each with their own key, authenticator and recovery words |
| `arx config` | Every setting from the console, checked against its type and limits |
| `arx remote` | Manage Arx from another terminal over SSH, never with a shell: read from anywhere, operate with your code, sensitive changes only from inside the network |
| `arx pause` | A maintenance pause with an end (4 hours at most): what is unequivocal is still contained |
| `arx authorize-upgrade` | Allow going back to an older Arx, or removing it, for 15 minutes |
| `arx metrics` | How much noise it makes on this host. `--json` has only numbers, safe to share |
| `arx scan <file>` | Static verdict on a file, without ever running it |
| `arx forensics` | A sealed report of what happened |
| `arx verify-disk` | Check the disk from outside the server, against what the running kernel claims |
| `arx ai` | The AI operator: its record, its autonomy, its spending, its hunt every 6 hours and what it resolved for you (`arx ai pending`) |
| `arx gate` | Stop programs before they run from writable places |
| `arx witness` | Another host that notices if this one goes silent |
| `arx log verify` | Check the sealed incident log |
| `arx export` | Send incidents to your SIEM (syslog, CEF, JSON), Slack, Discord, Teams, email, a webhook or Prometheus |
| `arx intel` | IP reputation (AbuseIPDB, your key) and CrowdSec, both ways |
| `arx sigma`, `arx yara` | Your own Sigma and YARA rules |
| `arx console` | Up to 5 servers on one screen, on a host you choose, reachable only through an SSH tunnel |
| `arx vaccines` | Signed vaccines (attacker addresses and malware hashes) from ASL's review, our decoys and the Arx network, checked again on this host before anything is applied |
| `arx network` | The Arx network: what its members detect, validated by a jury of peers and sent to every Arx as a vaccine. Joining (to report and to judge) is optional and needs an AI provider |
| `arx shell` | An interactive console: colored prompt, history, Tab completion |
| `arx telemetry` | The opt-in improvement program. `arx telemetry show` prints exactly what would be sent |

If you want to hear from it, or decide from your phone, give it your own Telegram bot in `arx setup`: each alert
says what happened, what Arx did and what it needs, with buttons. Anything that loosens protection takes a one-time
code from an authenticator app and is confirmed from somewhere else (the server, the console or `arx remote`): your
security key never travels through a chat. It only makes outbound connections and opens no port. A signed webhook and the terminal can do everything the chat does.

Output is in English; Arx also speaks Spanish. Pick it in `arx setup` or with `ARX_LANG=es`. On a
terminal, user names are blue, commands yellow and paths green; `NO_COLOR=1` turns that off.

**Improvement program.** Arx can send an anonymous usage report every few days, only if you say yes
(during installation, in `arx setup` or with `arx telemetry enable`). Nothing is sent by default.
Reports hold numbers only, never host names, IPs, paths, users or secrets:
[docs/telemetry.md](docs/telemetry.md).

## The doctrine: three speeds, everything reversible

| Speed | When | What | Needs a model |
|---|---|---|---|
| **Reflex** | milliseconds to about a second | What is plainly harm is stopped where it happens: a reverse shell's channel cut, mass encryption frozen, sshd running something before authentication, a program from a writable place stopped by `arx-gate` | No |
| **Instinct** | seconds | Every step is tied to the account behind it and scored by ATT&CK tactic; past the threshold, the whole story is contained | No |
| **Judgment** | seconds | The AI operator reads the whole story, investigates with read-only tools, decides what to contain, release or learn, and tells you in three lines | Yes (yours, or a local one) |

| Tier | What happens | Authority |
|------|---------|-----------|
| **0** | Record evidence and alert | Automatic, always |
| **1** | Block an IP, a port or a reverse-shell channel; suspend a suspicious process or freeze a container; confine a program of unproven origin; quarantine a new webshell; limit a service's outbound rate | Automatic for what is unequivocal, from the first minute; for what is only new, with `--enforce`. Each action undoes itself after 60 minutes, except confinement, the suspension of a program with clear signs of harm, a reverse shell's channel and, after a confirmed intrusion, its command-and-control server and its origin: those wait for you (`arx blocks`). `arx undo` undoes any of them now |
| **2** | Restore critical files, quarantine what was planted, lock an account and close its sessions, end a process that came back | Arx itself when the rules confirm an intrusion, or when a strong pending action waited 60 seconds without an answer; the AI operator within its levels; or **you**, from your Arx account (your key and your authenticator code) |

**The story of an attack, contained as one.** Each finding is tied to an account: the one that logged in, the one that
owns the process, the one whose crontab changed, the login account behind a write auditd saw or behind a session (it
survives `sudo` and an exploit). Each step is scored by its ATT&CK tactic (initial access, execution, persistence,
privilege escalation, credential access, discovery, command and control, stealth, defense impairment, exfiltration,
impact) with fixed weights: a new login 25, a weak sign 10, a serious one 35, a critical one 45, one that is
unambiguous on its own 60 (a reverse shell, ransomware, a miner, a brute forcer, a privilege-escalation kit, a
credential stealer, an implant, a log wiper, a planted command that downloads code and runs it), and 10 more for each
serious tactic beyond the first. At 60 points a normal or service account is an intrusion; an administrator's account
needs 85, with execution, command and control or impact among them; root never. No legitimate user plants
persistence, reaches for root or runs those tools. The rules decide, never a model, and Arx contains the whole story
at once: it keeps each program involved as evidence, locks the account and closes its sessions (a service account
isn't locked, since that would take the service down: its processes are ended), sends its persistence to quarantine
or back from the vault, blocks its source IPs, cuts its command-and-control channel on the way out (with no time
limit: cut for a week, the same server would be back after it; you keep it, make it permanent or lift it) and sends
everything it left in `/tmp`, `/var/tmp` and `/dev/shm` to quarantine, even what never ran. The alert carries the story (the process tree from the login down,
with its audit session) and two buttons: Unlock (with your one-time code) and Well done. A login accepted by sshd, a
failed `sudo` and a session running something from `/tmp` or `/var/tmp` wake Arx at once, so the story is judged in
seconds, not at the next sweep. What still waits for a word with strong signals from a normal or service account
runs on its own after 60 seconds. At most 3 containments an hour. `"autonomy": {"mode": "assisted"}` brings back
waiting for you, and `"observe_only": true` makes Arx only say what it would do. This comes from a real intrusion: a bot got in
through a weak password, hid a program in `/var/tmp` and left a cron entry to bring it back. Arx tied its steps into one story and contained all of it: the account locked, its
command-and-control cut, its programs kept as evidence and everything it left quarantined, the SSH key it planted
included. Then the AI hunter, reading the server's history, found on its own a second account the bot had taken. In
the lab, against a real attacker server, an intrusion like this is contained in 3 seconds.

**Your AI, your key, in the shadow only for what is ambiguous.** A model is optional: everything above works without
one. With one configured (your provider, your key, ideally one with a spending limit), every incident gets a verdict:
what it is, what to do and why, from the whole story. It investigates first with read-only tools (process tree,
connections, package origin, sessions). Its certainty is computed by code from what the evidence proves; text an
attacker could write never raises it. Each decision uses the model and the reasoning it deserves: a fast, cheap one
to classify what is minor, the most capable one, reasoning more, for high and critical. What is plainly harm (the
signs that hold a process, or an account story past its threshold) it decides on its own from the first minute. What
is ambiguous and particular to your server it decides in **shadow mode**: it records what it would have done, and
`arx ai` shows its record. The shadow lifts by itself when its measured precision earns it (95 % or more in at least
30 cases you labeled, or 14 days without a single disagreement and at least 10 you confirmed), and Arx tells you,
with a button to send it back. If its precision then drops, it goes back to the shadow on its own and tells you. Every 6 hours it hunts through
the server's history for attack stories the rules did not connect; in a real intrusion it found, on its own, a second account
a bot had taken. And nothing waits for a person forever: what has waited hours for you it investigates and resolves
within rules code enforces, with a five-part report you can undo; it never unlocks an account, lifts a block or warns
the Arx network on its own. What it may do on its own, per severity:

| Level | What the operator may do on its own |
|---|---|
| 0 | Explain |
| 1 | Propose; the action waits for your word |
| 2 | Tier 1: contain, block the origin, release what it contained |
| 3 | Also Tier 2 actions that can be undone (quarantine, restore, lock an account) on high and critical findings; ending a process only on critical ones with a certainty of 85 or more |

Whatever it does on its own, `arx undo` undoes, and Arx remembers what you undid: the same behavior coming back is
reported, not acted on again. It never touches root, the last account that can administer the host, your SSH port,
PID 1 or Arx itself; it takes no Tier 2 action on its own on a service Arx learned or an account with a verified
legitimate session; at most 10 actions an hour. It only releases what it contained itself, on a benign verdict backed
by evidence the attacker can't write; loosening anything else needs your one-time code.

Guardrails against self-inflicted damage:

- It never acts on your SSH port, PID 1, itself, the host's own IPs or an authenticated SSH
  session it has seen persist across checks. A connection that never logged in protects nobody.
- New software is judged by proof, not by its path. If it comes from a package in a signed
  repository, intact, it's only logged. If it can't prove that, it's confined: it keeps working,
  without network. Only signs of harm suspend it: a temporary or hidden path, a static-analysis hit,
  being started by a web server, or coming from an unknown login. Suspending on signs of harm is automatic;
  confining what merely cannot prove its origin needs `--enforce`.
- The safety brake gives each account, service or container its own quota: 10 actions on processes, 6 on services an
  hour, and 40 in all, of which one alone never counts for more than 8. Whoever uses up theirs stays contained, in one
  single containment you undo at once; the others keep their quota. Critical findings keep a reserve.
- An account can't be locked if it would leave nobody able to administer the server.
- If a threat comes back after its block expires, Arx doesn't re-block in a loop. It asks you; one with clear signs
  of harm is suspended again and held until you decide, and if someone resumes a held process (`kill -CONT`), it is
  suspended again.

Losing contact with our servers doesn't disarm Arx. Licensing fails open, degrading at
worst to the free tier.

## Requirements

- **Linux**, amd64 or arm64. Packages for Debian and Ubuntu (`.deb`) and for the RHEL family (`.rpm`: RHEL, Rocky,
  AlmaLinux, Fedora, Amazon Linux 2023), and signed APT and dnf repositories. Tested on Ubuntu 22.04 and 24.04,
  Debian 13 and Rocky Linux 9. EL8 is not supported.
- **systemd, cgroup v2 and nftables** for the full response. Run Arx on the host itself.
- **eBPF with BTF** for what the kernel itself refuses: Debian 12 and 13, Ubuntu 22.04 and 24.04 and Rocky 9 ship with it, and there is nothing to add at boot (on arm64, Linux 6.4 or later).

`sudo arx doctor` checks all of it and gives the one command that fixes what is missing.

## How it's built

Two layers, on purpose. A **fast, deterministic** layer of kernel sensors (the process connector, fanotify, NFLOG,
netlink, auditd, eBPF) and rules contains threats, with no network and no model involved. An optional **slow** layer,
a model using **your own API keys**, investigates and decides within the limits above. It's off the hot path,
receives telemetry marked as untrusted with secrets redacted, and everything in the table works without it. Details
in [docs/architecture.md](docs/architecture.md); how it was built, in [AI-USE.md](AI-USE.md).

Python standard library only, no pip dependencies. auditd is installed with it; it also uses osquery and Falco if you
already have them. The lifecycle is four words:

```
setup  →  recon  →  learn  →  guard
```

## When it alerts

[docs/runbook.md](docs/runbook.md): what each alert means, what Arx already did and what you decide.

[docs/custody.md](docs/custody.md): folders people can work with and only take out with two signatures.

## Removing it

```bash
sudo arx canaries list       # note any decoys you planted, then delete them
sudo arx unlock              # unlock any account you left locked
sudo arx proposals           # undo any applied change: arx proposals revert <id>
sudo arx authorize-upgrade --remove   # an account with «configure» allows the removal for 15 minutes
sudo apt purge arx           # also deletes /etc/arx and /var/lib/arx (its evidence and vault)
sudo arx uninstall && sudo dnf remove arx   # the same on RHEL, Rocky, Alma, Fedora and Amazon Linux
```

Removing the package gives the network back to everything Arx confined and takes its units, drop-ins
and nftables table with it (`apt remove`, and `dnf remove` on its own, keep the configuration and state).

Its auditd watch rules disappear on reboot. auditd itself stays installed; `sudo apt autoremove`
takes it away if nothing else needs it.

## Editions

| Edition | For | Availability |
|---------|-----|--------------|
| **Core** | The full defense above, on your own servers, the AI operator with your key, the Arx network's vaccines, and a console for up to 5 of them | **Free, available now** |
| **Pro** | Managed threat intelligence, advanced detections, curated self-testing of your own host | Planned, after Core's testing phase |
| **Business** | The console for any number of servers, collective defense (an Arx that is overwhelmed, or needs an action outside its own server, calls other Arx hosts and they respond), compliance reports, authorized assessment of your own fleet | Planned, after Pro |

**Core is defensive only. Paid tiers add authorized assessment of your own assets, with
scope enforced in code and human approval per exercise.**

## Reporting a vulnerability

Please report it privately through GitHub's **Report a vulnerability** (Security tab), not in a
public issue. See [`SECURITY.md`](SECURITY.md).

## License

Core is **source-available, not open source**: it's licensed under the Business Source
License 1.1, and you may use, modify and self-host it to defend systems you own or operate,
including inside a business, free of charge. Each version becomes Apache 2.0 four years
after its release. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).

Core stays free. If it defended your machine, you can fuel the roadmap with the **Sponsor**
button (pay what you want, one-time or monthly).

---

*Arx — the citadel keeps itself.*
