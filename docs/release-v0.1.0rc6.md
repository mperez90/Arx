# Arx v0.1.0rc6

The candidate for the decoy pilot, with everything planned for 0.1.0. rc5 contained an intrusion the moment the rules
confirmed it; rc6 eradicates it: the account, its processes, everything it left, its persistence and the channel to
its command-and-control server, on its own, without waiting for anyone. It also sees the whole server as one story,
brings the AI operator and accounts under one doctrine, and adds the defenses that had been left for 0.1.x. This is a
prerelease: `install.sh` keeps installing v0.0.9.2.

## A confirmed intrusion is eradicated, on its own

Found on our decoy server exposed to the internet: a bot got in with a weak password, Arx froze its programs, but its
crontab kept calling its command-and-control server every 30 minutes. When the rules confirm an intrusion (never a
model on its own), Arx now does all of this in the same step, with no approval:

- the account is locked (password and keys) and everything running under it is ended, its programs kept as evidence;
- **its command-and-control channel is cut**: the external addresses the account spoke to (Arx remembers, for 24
  hours and in memory, which account opened which new connection, from the headers only) and the IP addresses its own
  scripts name, blocked on the way out for 7 days. Never an address another account also uses (a mirror, a DNS
  server), DNS or NTP, nor a private or protected address;
- **everything it left** in `/tmp`, `/var/tmp` and `/dev/shm`, even what never ran, goes to quarantine; its crontab
  and `at` jobs too, and its user services stop running without a session;
- its source address is blocked, and a critical incident says what was done and how to undo each part.

If something of the account runs again after that (you unlocked it and the attacker came back, or a web shell is
exploited again on a service account), it is contained again. Everything is reversible except ending a process.

Measured with `lab/intrusion-lab.sh` between two cloud servers, no model and nobody answering: the decoy's bot (password
login, hidden program, `curl … | bash` to its server in cron, a dropped file it never ran) is eradicated **0.7 seconds
after its second step**, 11 seconds after it logs in, with its channel cut and everything it left in quarantine (20 of
20 checks). With the infection already on the server before Arx starts (our decoy's case after the upgrade), it is
eradicated 18 seconds after Arx starts.



## The story of an attack

- **One story, not loose alerts.** Each step of an intruder is tied to the account behind it (the one that logged in,
  the owner of the process, the login account behind a write or a session) and scored by its ATT&CK tactic: initial
  access, execution, persistence, privilege escalation, credential access, discovery, command and control, stealth,
  defense impairment, exfiltration, impact. Fixed, documented weights: a new login 25, a weak sign 10, a serious one 35,
  a critical one 45, one unambiguous on its own 60, and 10 more for each serious tactic beyond the first. At 60 points
  (85 for an administrator's account, with execution, command and control or impact) the whole story is contained.
  A single class of activity never confirms an intrusion unless it is unambiguous.
- **The story is the evidence.** It is captured as it happens: account, origin, audit session, the process tree from
  the login down (from the kernel), the program, the files changed, the connections. From 35 points it is recorded as
  one incident that grows; the containment carries it; `arx explain` of any step shows it; the AI operator receives it
  whole, with the score as Arx's own data and each step marked as text an attacker could have written.
- **Faster:** a login accepted by sshd, a failed `sudo` or `su`, and a session running something from `/tmp`,
  `/var/tmp` or `/dev/shm` (seen by `arx-gate`) wake Arx at once, at most once every 10 seconds per reason.
- **Measured** with `lab/intrusion-lab.sh` between two cloud servers, no model, nobody answering: the decoy's bot
  (password login, hidden program in `/var/tmp`, `curl … | bash` in cron) contained **3.1 seconds after its second
  step** (7 seconds after the login; 11 to 13 in rc5); intruder tools from another account, 2 seconds; a quieter bot
  with only a hidden program and an `@reboot` line, 8 seconds. 17 of 17 checks.

## The AI operator and accounts, under one doctrine

- **Shadow mode only for what is ambiguous.** What is plainly harm (the signs that hold a process, or an account story
  past its threshold) the operator decides from the first minute, within its levels. What is ambiguous it decides in
  shadow mode until its measured precision earns acting: 95 % or more in at least 30 labeled cases, or 14 days without
  a single disagreement and at least 5 decisions. Arx tells you, with a **Back to the shadow** button; if you send it
  back, it does not leave on its own again.
- **Accounts are judged by what they do after logging in, inside the operator.** The separate path where a model
  locked an account at 70 % on the login alone is gone. Every containment of an intrusion comes with **Unlock** (with
  your one-time code) and **Well done** buttons.
- **The right model for each decision.** Classifying what is minor uses a fast, cheap model; high incidents use the
  most capable one; critical ones too, reasoning as much as needed (`ai.reasoning`). Measured with Kimi on the decoy's
  case: `kimi-k3.1-pro-highspeed` answers in 1.7 s, `kimi-k3.1-pro` in 7.6 to 8.3 s; all four tested models called it
  a threat at 95-99 %. `arx setup` writes this split for Kimi; Kimi K3 now uses strict structured output. Kimi's K2
  series is retired at the end of 2026.

## Security and correctness fixes before the pilot

- Automatic actions never act on a path or a program an attacker chose: containment only removes a dropper the actor
  left in a place they can write (theirs, one link); a held process decided after 60 seconds ends only its own
  processes, never every process with that executable; removing a setuid bit or file capabilities never follows a
  user's link anywhere in the path, nor touches a file with other hard links. What the AI operator proposed follows
  its levels and is not decided after 60 seconds.
- Ten more from a code review: the shadow counts cases, not repeated entries; agreement with a benign verdict counts as
  agreement; `arx setup` rebuilds the per-role models when you change the provider's model and asks about the shadow
  from its real state; a failed unlock is reported as failed; `arx explain` shows a story incident.

## Defenses that were left for 0.1.x, now in 0.1.0

- **Floods braked on the host** (`flood`, on with `--enforce`): per-source limits in the kernel (new connections per
  second and concurrent connections, in its own nftables chain, never for private networks, the host's addresses, an
  authenticated SSH session or `flood.allow`), SYN cookies under pressure, and layer 7 from the web server's log. Each
  brake is reversible (`arx undo`). Measured on a cloud server: a flood of 213 new connections per second braked to 5,
  450 concurrent capped, an HTTP flood of 21,000 requests per second down to 22, and 219 of 219 legitimate requests
  served.
- **Run from a writable place, stopped before it runs** (`arx gate`): for services, containers and accounts without
  administration, with eBPF-LSM where the kernel has it and fanotify where it does not. Measured on Ubuntu 24.04,
  Debian 13 and Rocky 9.
- **Ransomware: the files back** (`arx recover`): read-only snapshots (btrfs, ZFS, LVM thin) or protected copies of
  the data roots, 24 hourly and 7 daily. After a containment, **Recover** brings back exactly what the encryptor
  touched and keeps the encrypted copies as evidence. Measured: 240 of 240 files on btrfs, ZFS, LVM thin and copies.
- **Nobody, not even root, stops Arx without your word** (`arx protect`): systemd refuses a manual stop; where the bpf
  LSM is active, no process outside Arx can signal, trace, freeze or kill it (`kill -9`, `pkill`, `systemctl stop` and
  `kill`, `cgroup.kill`, `cgroup.freeze`, `/proc/<pid>/mem`), and each attempt is a critical alert naming who tried.
  It leaves on a shutdown, an Arx update or your word. Measured on Debian 13 and Rocky 9.
- **Known vulnerabilities** (`arx vulns`): what is installed, compared locally with your distribution's advisories
  (OSV for Debian, Rocky and Alma; Ubuntu's OVAL), CISA's exploited list and EPSS. Nothing about the server is sent.
  Exploited and exposed is critical, with **Update** (your word) when the fix is in your repositories, checking the
  service and going back if it fails. Measured: Debian 13, 899 in installed packages, 25 on something listening, 7
  installable now, the same 7 apt offers.
- **A security review with your model** (`arx vulns review`, offered by `arx setup` once you give a key): the model
  reads only facts Arx verified and proposes only from a closed catalog that applies here; a risk with no verified
  fact behind it is not shown. Each proposal is applied with your word, checked and undone if it fails. Measured with
  Kimi K3.1 Pro on Debian 13: about 3 minutes and 0.08 USD; shown again for free while nothing changes.
- **What Arx did here, in public** (`arx metrics --public`, `--html`, `--from`): numbers and ATT&CK ids only, as a
  static page with no JavaScript and a strict CSP; a summary from another server is checked in full before it is
  drawn. It is what the decoys' live page will use.

## The Arx network: what a decoy confirms protects your server in minutes

- **Two channels, downloads only** (nothing about your server is sent), from `https://telemetry.adsyslabs.com/vaccines/`,
  signed with ASL's key: the reviewed one, once a day; and the decoys' one, every 15 minutes, with the address of an
  intruder or the hash of what it dropped, as soon as one of our decoys confirms it.
- Your host sets its own limits on the decoys' channel: single addresses and hashes only, at most 50, gone after 72
  hours, and never an address your server knows as legitimate (its own, an open SSH session, an origin you logged in
  from). `"vaccines_decoy": false` turns it off; `"vaccines_enabled": false`, both.

## Measured: ATT&CK coverage

[docs/attack-coverage.md](docs/attack-coverage.md): Atomic Red Team on Ubuntu 24.04, Debian 13 and Rocky Linux 9,
freshly built, with Arx in protect mode as a compromised service would run them. Of the tests that apply to Linux and
ran, detected with their technique: 39 of 84, 38 of 79 and 38 of 78; seen as another technique: 19, 20 and 19; not
alerted by design, each with its reason: 26, 21 and 21; **nothing seen: 0**. Two real gaps it found were fixed before
this release: the systemd journal deleted (`journalctl --vacuum-time=0`) or left in memory only (`Storage=none`), and a
kernel protection weakened again after it had been restored.

## Idle CPU

Measured on three cloud servers, 10 minutes after 3 of warm-up: 0.50-0.59 % of one core for the agent process and
0.55-0.66 % with the programs it runs; 52-75 MB. Two costs found with `arx profile` were removed (a disk check every
5 minutes that ran `lvs` on servers without LVM, and re-reading the whole firewall after changes that were Arx's own).

## Upgrading

- From rc5 or earlier: in-place upgrade. With Kimi, run `arx setup` again (or set `ai.models` and `ai.reasoning` in
  `/etc/arx/config.json`) to use the per-role models; without it, the provider's model is used for every role.
- An infection that was already on the server before the upgrade is judged like a new one: on our decoy, the bot that
  rc4 had only frozen is the first thing rc6 deals with.
- The vaccine channels open with this version (see above); they only download.
