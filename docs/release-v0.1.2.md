<!-- TODO-0.1.2: draft built from the notes of each track. Sections marked "TODO-0.1.2 pending merge" describe
     tracks not yet in release/0.1.2 (accounts, kernel cover, state, canaries, limits L1-L4): check them against the
     merged code, and fill in "Measured", before publishing. Remove every TODO-0.1.2 comment before the tag. -->
# Arx v0.1.2

Arx 0.1.2 is the result of an integral analysis of Arx: every part of it was audited as an attacker would, and the
findings are fixed here, each fix reviewed by two or three independent reviewers before it was merged. Everything in
the [0.1.0](release-v0.1.0.md), [0.1.1](release-v0.1.1.md) and [0.1.1.1](release-v0.1.1.1.md) notes stands. Arx Core
stays free; everything in these notes is in Core.

## In short

- **Root can no longer quietly get around Arx's accounts.** A second factor whose secret is not on the server (SSH and
  FIDO2 keys), one gate that checks every credential from memory, and removing Arx needs a permit even if the accounts
  file is deleted. Telegram and the console no longer act as the superadmin: what loosens, asked from a channel, is a
  request someone confirms from somewhere else.
- **Containment can no longer be turned against you.** A program cannot become untouchable by calling itself `sshd`;
  a forged SYN cannot block your resolver, your AI provider or your own address; a `who` line, an IP written in a
  file or any logged-in account no longer decide what Arx protects or cuts; a held process stays held; and Arx never
  opens, as root, a pipe or a device an attacker left where a file should be.
- **The AI operator has a hard daily cap and needs proof, not identity.** It only accepts changes to `/etc/hosts`, it
  can no longer confirm an intrusion on its own, and passwords and tokens are filtered out of everything it sees.
- **New coverage**: who asks the cloud metadata service for credentials, command-and-control beacons by their rhythm,
  DNS tunnels, container escapes, webshells in use, SSH tunnels, more persistence places, and a learned Landlock
  confinement as a proposal. With the kernel cover, a process that becomes root with no reason is stopped in under a
  millisecond.
- **The guard no longer goes blind in silence**: a full disk, a dead sensor thread or a broken detector is an alert,
  and the incident log rotates itself, sealed.
- **What you install is what we signed**: the installer verifies with Arx's key, the repositories cannot be frozen,
  the signing key leaves GitHub, and the packages are reproducible. The dnf repository installs again on RHEL 9 and
  Amazon Linux 2023.

## Before you upgrade from 0.1.1.1

Most servers upgrade with nothing to do. Read this list first; some steps change how you work with Arx.

<!-- TODO-0.1.2 pending merge: the accounts and channels steps (1-5) come from dev/0.1.2-cuentas, not merged yet. -->
1. **Check the accounts the gate took.** On its first start, Arx lists the accounts the gate took from `/etc/arx` (a
   high alert). If one of them is not yours: `sudo arx account remove <name>`.
2. **Enroll a key** for every account that can open self-protection or change the configuration:
   `sudo arx account key add` (an SSH key, or better a FIDO2 hardware key). Until then those accounts are as strong as
   before, not stronger.
3. **Telegram and the console lose the right to loosen** (`/unlock`, `/accept`, `/mode observe`, `/pause`, `/mute`
   and `/authorize`, except a pending action that only blocks) until you link each to a dedicated subadmin account. A
   chat linked to the superadmin or to an admin counts as not linked. Reading and hardening keep working.
   1. `sudo arx account invite telegram-ops --role subadmin --perms read,operate,decide`
   2. `sudo arx account enroll telegram-ops`
   3. `sudo arx account channel telegram telegram-ops`

   Even then, what loosens is a request you confirm from somewhere else (`sudo arx confirm <id>` on the server, the
   other channel, or `arx remote`). To go back to "the channel's code is enough": `sudo arx config set
   channels.loosen code`.
4. **The console screen asks for a second way in**: run `arx console passkey` or `arx console password` on the console
   host. The 6-digit code alone no longer opens it. Behind a reverse proxy, it must pass `Host`,
   `X-Forwarded-Proto: https` and `X-Forwarded-For` (manual, 11.15).
5. **Do not edit `/etc/arx/config.json`, the mode or the pause by hand.** It is now a critical alert, and a hand-set
   pause, observe mode or `channels.loosen code` does not count, until you run `sudo arx protect adopt` with your
   account. Use `arx config set`. Servers with accounts need at least 1 GB of RAM (each key check uses 128 MiB in the
   gate).
6. **dnf repository added by hand from the site** (`/etc/yum.repos.d/arx.repo` with `gpgkey=https://…`): run the
   installer once. That file trusts whatever key the site serves and does not move to the new signing key reliably; on
   Fedora and Amazon Linux dnf skips Arx's repository without a word, and the server stays on the version it has. The
   installer switches the file to the local key file and puts the old one back if dnf cannot use the new one:

   ```bash
   curl -fsSLO https://github.com/mperez90/Arx/releases/latest/download/install.sh
   sudo ARX_FROM=repo sh install.sh
   ```

   `arx doctor` warns while the old file is there. If you added the repository on RHEL 9 or Amazon Linux 2023 and
   `dnf install arx` failed, the same command fixes it. apt servers move to the new keyring by themselves.
7. **A local model on another machine over plain http** (Ollama, LM Studio) is no longer used: Arx now only talks http
   to a model on the server itself (loopback, or the server's own addresses such as Docker's bridge). Use https, or set
   `ai.local_insecure_http: true`. `arx doctor` says so, with the fix.
8. **On a host sealed with an earlier version**, the new network, container and web coverage learns what the host
   already does for 7 days from its first sweep after the upgrade, then lists once what it learned and alerts on what
   is new. High signals are never learned in silence (manual, 14.1).

The upgrade itself is the usual one: `sudo apt upgrade` / `sudo dnf upgrade` from the signed repository, or
`sudo sh install.sh`. It needs no permit.

Stopping the 0.1.1.1 gate during the upgrade is done with care: an older gate could stay stuck letting go of its
kernel hooks if someone was waiting for its answer at that moment (and `sudo` and `systemctl` with it). For the few
seconds of that stop, whatever the old gate was still deciding is **allowed**, as when the gate fails open: the
package answers "allow" for it. If 0.1.1.1's self-protection forbids that and the old gate stays stuck, only the
processes waiting for that gate's answer are stopped, never one waiting for another security product; their process
name, pid and cgroup are logged in `/var/lib/arx/gate-upgrade.jsonl`.

<!-- TODO-0.1.2 pending merge: dev/0.1.2-cuentas. Check every item against the merged code. -->
## Accounts and access: what root can no longer do quietly

The promise "nobody, not even root, stops Arx without an account" was weaker than it read. The second factor's
secret was on the server, everything outside the gate trusted files root can write, and deleting two files let anyone
uninstall Arx. All three are fixed, together with how the channels authenticate.

- **A second factor whose secret is not on the server.** The 6-digit code comes from a secret in
  `/etc/arx/secrets.json`: root can read it. Each account can now enroll **keys**, an SSH key (`ssh-ed25519`,
  `ecdsa-sha2-nistp256`) or a FIDO2 hardware key (`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`);
  the server stores only the public half. Once an account has a key, what is **critical** (opening self-protection,
  the configuration, managing accounts, removing or downgrading Arx) asks for its security key and a signature over a
  one-time challenge that says what it is for (`ssh-keygen -Y sign -n arx` on your own computer, or a FIDO2 key in
  your SSH agent after a touch). Arx never asks an agent to sign with a software key: an agent forwarded to the server
  would let its root sign too. A key enrolled with `--pin` must carry its PIN; a signature whose counter goes backwards
  is refused (a cloned key). What only loosens a block (unblock, undo, accept) keeps the code. Recovering an account
  with its 12 words removes its keys and says so. `accounts.require_key` (off by default) makes every account sign
  what is critical. The security key is stored with scrypt N=2^17 (128 MiB per guess); older hashes are upgraded on
  the next valid login.
- **The gate is the only one that checks credentials.** Every command outside the gate read `accounts.json` at that
  moment: root wrote an account into it and Arx accepted it without an alert. Now the gate checks every credential
  against the accounts it holds in memory, with one counter of used codes (a code is good once in total, not once per
  place) and its own count of failures. What is written by hand into `/etc/arx` authorizes nothing and revokes
  nothing. The gate gives back a one-time pass, held only in its memory, for 120 seconds, that process and that action;
  it no longer leaves while accounts govern the server. A change made with an account is announced to the gate, which
  takes only what that account may change. A gate restarted with different accounts is a critical alert, and Arx can
  no longer be stopped through it until an account with the `accounts` permission vouches for it
  (`sudo arx protect trust`); the witness compares the accounts, the configuration and the record of used codes across
  restarts.
- **Who is Arx, for its own protection.** Being in Arx's cgroup no longer makes a process Arx. Arx is the main process
  systemd names for the unit, with Arx's interpreter and arguments, started with the unit; a forged `MAINPID=` is a
  critical alert. What Arx launches is protected but cannot signal or trace the guard or the gate. Processes that are
  not Arx inside Arx's cgroups (a fork bomb that would use up its tasks) are killed by the gate.
- **Removing Arx needs a permit even if the accounts file is gone.** Deleting `accounts.json` and one line of the
  configuration made Arx believe it had no accounts, and `apt remove arx` went through. Whether the server is governed
  by accounts is now what the gate holds, and the 15-minute permit of `arx authorize-upgrade` lives in the gate's
  memory instead of a file signed with a key root could read. Upgrading still needs nothing.
- **Wrong codes on one channel no longer lock the account everywhere.** Failures count per account and per channel
  (per device for `arx remote`), with exponential backoff: three free tries, then 30 s, 1, 2, 4… up to 15 minutes. At
  most 100 failures in 30 days per remote channel; then that channel closes for that account and
  `sudo arx account reopen <name> <channel>` reopens it. The server's own terminal never closes.
- **A channel no longer acts as the superadmin.** A Telegram chat or a console with no account of its own only reads
  and hardens; what loosens, asked from a channel, is a request held in the gate's memory, shown to every channel and
  done when someone with that permission confirms it from somewhere else, within 10 minutes. The console no longer
  carries your code to loosen, and its screen opens with a passkey (WebAuthn with user verification) or a console key
  together with the code, never the code alone. Failed console logins count per client address (per /64 for IPv6).
- **A full disk no longer turns a one-time code into an any-time code.** A code whose use cannot be recorded is
  refused, and every Arx process also remembers used codes and failures in memory.

## Containment that cannot be turned against you

- **A program could become untouchable by calling itself `sshd`.** Protected daemons (sshd, systemd, journald, auditd,
  dbus, Arx…) were recognized by the name of their executable, which whoever runs it chooses: `cp encryptor
  /tmp/.x/sshd` was not stopped by the gate nor by the ransomware brake, and a dropper called `/tmp/.x/bash` was not
  quarantined. A protected daemon is now recognized by its identity: the system's own binary (or one running in its own
  systemd unit), owned by root, the very file that runs (same device and inode, so a container's `/usr/sbin/sshd` is
  not the host's), intact according to its package, and the process itself: running as root or as the daemon's system
  account, traced by nobody but root, with no code from a place an unprivileged user writes or from memory-only files.
  `LD_PRELOAD` on the intact sshd no longer makes a process untouchable. Without a package database the path checks
  alone decide, so Arx never locks you out by doubting your own sshd. `sshd-session` and `sshd-auth` (OpenSSH 9.8 and
  10) are covered.
- **A forged SYN could block whoever the attacker chose.** A scan is a dozen SYN packets, which anyone can send with
  someone else's address; a scan block dropped everything from it, replies included, so spoofing your DNS resolver,
  Telegram, the AI provider or your own address cut Arx off from them. Now what only has SYN evidence goes to its own
  set, whose rule drops only **new connections** from that address (a pure SYN that conntrack sees being born); replies
  and open connections keep flowing. A scan from an address that already completed connections with the server, or
  that it trusts, is only reported, and SYN-only findings are never sent to AbuseIPDB, CrowdSec or the indicators.
  Brute force, which needs a full handshake, keeps the full block.
- **One list of what Arx never blocks nor cuts**: the host's own addresses (IPv6 too), its gateways, its DNS resolvers
  (systemd-resolved's upstreams included), and the destinations Arx itself needs (Telegram and the webhook, the AI
  providers, the witnesses, the Arx network, the license server, export targets and the package mirrors), resolved at
  start and every hour, each kept for 24 hours after it was last seen. A block on an address that later resolves to
  one of them is lifted with an alert. Behind a load balancer, `arx config set load_balancers <CIDR>`.
- **Proof of a session comes from the kernel, not from `who`.** With `utempter` any local user can write a line with
  the administrator's address into utmp, and Arx believed it: the model's verdict could block that address, and a
  confirmed intrusion blocked it with no time limit. A session is now proven only by the kernel (the system's sshd
  holding an established connection) or by logind, cross-checked with `loginuid` and the audit session.
- **Only an administrator's session protects its address.** A bot that got in as `backup` and kept its session made its
  address untouchable. Administrators are decided per account, also for directory users (sssd, FreeIPA, AD): uid 0, the
  sudo, wheel and admin groups, the `pam_wheel` group, a doas rule, or a sudoers grant equivalent to root (`ALL` or a
  shell). `sudo docker`, `sudo systemctl` or `sudo vim` do not count (manual, 10.3).
- **What an attacker wrote in a file chose what Arx cut.** A confirmed intrusion cut every IP literal in the account's
  scripts and crontab: a `/tmp/u.sh` listing Telegram, the AI provider and the package mirror left the server without
  alerts, AI or updates. Now only destinations the kernel saw the account connect to are cut; the rest are listed in
  the report. A destination another account or a system service also uses is never cut. The command-and-control of a
  service account is cut too (a webshell inside php-fpm), while that service's connections from before the first
  signal are respected. Only a proven command-and-control server is cut with no time limit; anything else, for one day.
- **"No time limit" no longer means "forever, even without Arx".** What waits for your decision now carries a 7-day
  timeout in the firewall that Arx renews every day in one nftables transaction. If Arx stops running, it does not stay
  behind forever. `arx doctor` lists ufw blocks that would outlive Arx.
- **IPv4 seen through IPv6 sockets** (`::ffff:a.b.c.d`, sshd socket-activated on Ubuntu 22.10+) is normalized where it
  is read, so the administrator's session matches and a reverse shell's channel is cut in the IPv4 set.
- **The SSH port comes from sshd's effective configuration** (`sshd -T`, `sshd_config.d`, `ssh.socket`), plus what the
  system's sshd listens on. Arx used to read only the first file and protect port 22.
- **A vaccine never blocks someone this server trusts**: an address someone known logged in from, or one of the host's
  legitimate sources.
- **Arx no longer opens, as root, something an attacker put where a file should be.** Quarantine, restore, backups of
  watched files, the integrity read, `arx learn` and the copy of a dropped program read paths a user can write
  (`~/.bashrc`, `~/.ssh/authorized_keys`, `/tmp`). A pipe in place of `authorized_keys` hung the guard for good, a link
  to `/dev/zero` ran it out of memory, and a link to `/dev/watchdog` could reboot the server. Every such read now goes
  through one validated descriptor (opened with `O_PATH` without following links, checked to be a regular file on a
  real file system and the same inode, then reopened with a size cap); what Arx moves, removes or restores is resolved
  with `openat2` refusing every link on kernels 5.6+ (`arx doctor` says which). A link planted as persistence is
  quarantined as the link itself.
- **A held process stays held.** A suspension with clear signs of harm (a program running from memory, a miner, a
  `ptrace` attach, a reverse shell) was a `SIGSTOP` the same account could undo with `kill -CONT`. Now each held
  suspension gets its own frozen cell in a holding area (`arxconfine.slice/arxhold.service`); the cgroup freezer
  ignores every signal except the ones that kill. Held processes do not expire: `arx undo` thaws them back into their
  own cgroup and `arx authorize` ends them. Where there is no cgroup freezer (inside a container), the `SIGSTOP`
  remains and is re-applied on every sweep.
- **Never every process of a shared program.** A new executable with signs of harm suspended every process running
  that file, and `sshd-session` or `python3.12` were not on the protected list. Arx now acts on the processes it saw
  (pid, birth and program); never a process of Arx; and a program in a system directory is left without network rather
  than suspended whole.
- **Evidence no longer fills the disk.** One copy could be 1 GB, and the sweep after an intrusion could copy 4,000
  sparse files. A file taking more than 64 MB, or one that would take the vault over 2 GB, keeps only its hash and
  metadata; if it had to be removed, it is neutralized where it is (no permissions, owned by root) and never left
  runnable. New keys `vault.max_file_mb` (64) and `vault.quota_mb` (2048); `arx restore <id> --forget` frees an entry;
  `arx doctor` warns from 80 %.
- Smaller fixes: the gate stops an encryptor by pidfd, not by pid number; a confined service whose unit name has an
  escaped dash (`\x2d`) is confined again after a restart on systemd older than 254; SYN cookies can be turned on during
  a SYN flood (the unit now allows that one file); expiring blocks no longer holds the state lock while reverting them.

<!-- TODO-0.1.2 pending merge: dev/0.1.2-estado (03-H7, H8, H13; 04-M1, M2, M3, M7; 07-#7) may add items here. -->

## The AI operator

- **A hard daily cap on what the AI can spend.** High and critical incidents always went to the model, each up to 8
  questions to the strongest model, and nothing counted them. Now every query from every part of Arx goes through one
  counter, reserved before it goes out: by default 2 USD a day (models with a known price), 2 million tokens and 400
  queries (`ai.daily_usd`, `ai.daily_tokens`, `ai.daily_calls`). It can be raised, not removed. Low and medium
  incidents use at most 30 % of the day; the last 20 % is kept for critical ones. At most 3 high or critical incidents
  of one batch and 60 operator queries an hour; at most three judgements per kind of critical incident and account an
  hour, the next ones go to you citing the earlier one. When the cap is reached the deterministic defense goes on and
  Arx tells you which measure ran out and which setting raises it.
- **The provider's answer is bounded**: 8 MiB and a total time that also covers connecting and TLS, a redirect is never
  followed (it would have sent your API key to another host), and a local model is reached without the proxy.
- **Certainty counts proof, not identity.** Every dossier carries a process id, a user id or an address, and the
  operator added points for each: a packaged program could collect enough "facts" for free to be contained. A fact now
  counts only if it is about the incident's own process, program, file, account or address, and points the way of the
  verdict (harm, no package or a modified one, a suspicious static analysis, connections to a vaccine address or outside
  the learned egress profile, a story the rules confirmed…). Each kind counts once, evidence against lowers it, and the
  model's own confidence weighs 10 %. Sensors now pass on what they already knew, so real attacks (reverse shell,
  webshell, miner, scan, brute force, `ptrace` against sshd) stay within reach. When the AI only proposes, the alert says
  what and gives you `arx authorize ai…` and a button that asks for your code.
- **The AI hunter can no longer confirm an intrusion.** Its signal has a class of its own: it never counts towards the
  threshold of an administrator account or opens an attack story.
- **The AI only accepts changes to `/etc/hosts`.** Every other watched file (sudoers, PAM, SSH and `authorized_keys`,
  passwd/shadow, cron, systemd units, shell start-up files, package sources…) is only yours to accept, and the model is
  not even asked when all it could do is leave it to you. A critical integrity change with no author seen by audit
  escalates instead of being restored by the AI on its own.
- **Passwords and tokens no longer leave with a command line**: recognized by the option of the tool that carries them
  (mysql, sshpass, curl, redis-cli, docker login, ldapsearch, openssl…) and by name or known prefix (cloud, Git hosting,
  chat and payment tokens, JWT, private keys, `user:password` in a URL), before anything goes to the model, the chat,
  the alerts or the log. The data block sent to the model carries a random name per request, so nothing inside it can
  close it. Base64 is shown decoded and filtered.
- **Pending ids no longer collide**: unique, matched by the full fingerprint, and the AI only runs the pending item of
  its own case.

## Vaccines and the Arx network

The Arx network distributes vaccines: what one Arx learns from a real attack, validated by a jury of peers, is sent to
every Arx.

- **A compromised decoy key can do much less, for much less time.** A decoy package carries at most 5 vaccines, a
  server holds at most 500 live addresses from that channel, and a package "issued in the future" is refused. A
  withdrawal by the master key travels inside every package of the delegated channels, so it arrives in minutes, and a
  withdrawn vaccine is never applied again from any channel.
- **Never against what your server trusts, in every channel**, and never wider than a /24 (IPv4) or a /48 (IPv6).
- **A vaccine rule cannot hang Arx.** Rules are checked on the parsed expression with a bounded backtracking cost and
  run in a separate process with a CPU limit; a rule that runs out of time leaves the file without a verdict.
- **The beacon jury.** A periodic call home to a bare IP can be reported to the network carrying only the IP, port,
  period and tests, never from a container and never to a CDN. A case opens only when hosts from three different
  autonomous systems report the same destination; the reporters are never its jurors, at least two jurors must see the
  beacon on their own hosts, and any juror vetoes if one of its services uses that destination.
- The network relay only takes votes from jurors on the case's published panel with a recent heartbeat, at most 100 per
  network prefix a day.

## New coverage: network, containers, web and persistence

- **Who asks the cloud metadata service for credentials.** On the major clouds, 169.254.169.254 hands the machine's
  credentials to any process. Arx now sees every request to it (and its ECS, EKS and IPv6 siblings) with the account
  and, on Linux 5.13+, the service, session, cron job, container or pod. What used it while the baseline matured is
  learned by who and what; credentials asked by anyone else is a high alert and a step in that account's story. Arx
  proposes the command that requires IMDSv2 on AWS.
- **Command-and-control beacons by their rhythm.** The kernel counts new outbound TCP and QUIC connections per account,
  socket cgroup, destination and port; Arx tests them for regularity, periodicity and steady size (tolerating a 50 %
  jitter) and sees an implant that rotates among bare IPs. A beacon is a command-and-control step in that account's
  story, never contained on its own.
- **DNS tunnels and DNS over HTTPS**: many long, random-looking names under one domain, TXT/NULL queries or mostly
  NXDOMAIN, with a per-account limit in the kernel; mail blocklists, local zones and ACME/DMARC/DKIM names are exempt,
  data hidden behind those prefixes is not. A program that is not a browser or a packaged resolver talking to a public
  DoH/DoT resolver is reported once a day.
- **Container escapes**, for every runtime, read from the kernel: dangerous grants (privileged, the host's processes,
  network, `/run`, the runtime socket even under another name, the host's disk), escape tools run inside, a process
  already outside (the host's mount namespace, or one that left the container's cgroup), a cgroup `release_agent` set
  from inside. Critical and frozen with `--enforce` when something was dropped in that container. What is learned goes
  by image repository, so `helm upgrade` or Watchtower do not make it new again.
- **Webshells in use and pages with injected code.** Webshell code injected into an existing page is critical (taking
  the page out is your call). A request to a recent script with a webshell signature is a webshell in use: the script
  goes to quarantine and the caller is blocked, only if the kernel saw that address really connect to the web ports;
  never a CDN, a trusted proxy (`web.trusted_proxies`), an internal or metadata address.
- **Learned Landlock confinement, as a proposal.** For each network-facing service Arx has observed, `arx proposals`
  offers `landlock:<unit>`: run only its own programs, write only in its own directories, and on Linux 6.7+ listen and
  connect only on its ports, through a launcher that does not depend on Arx. Arx removes it by itself only with the
  kernel's own Landlock audit for that process (Linux 6.15+); below 6.15 it alerts and you decide. For interpreters it
  proposes `vm.memfd_noexec=2` or a `memfd_create` filter.
- **SSH as a tunnel and the 2025 proxies.** `ssh -R/-D/-w`, `ssh -N`, autossh and `dbclient`, recognized by the file
  even under another name, are tunnels: alerted and learned from a normal account, not stopped. A service account that
  opens SSH, or an account that reaches three internal machines over SSH in ten minutes, is a step in its story.
- **More persistence places, watched with meaning**: `~/.ssh/rc` and `/etc/ssh/sshrc`, Python `.pth` and
  `sitecustomize.py`, logrotate scripts, network hooks, `pam_env` and `environment.d`, polkit rules, the boot command
  line, BLS entries and grubenv (`init=`, `apparmor=0`, `systemd.debug_shell` are critical), `/etc/fstab` and git
  configuration that runs something. What a package manager wrote with the exact content it recorded is adopted
  silently. `arx verify-disk` reports them too.

<!-- TODO-0.1.2 pending merge: dev/0.1.2-cob-kernel. Check every item, the default modes and kernel.guard /
     kernel.strict against the merged code. -->
## Kernel cover: escalation, memory and wipers

- **Arx knows why each process is root, and stops the one that has no reason.** The process connector now reports
  every change of account. A process becomes root for a reason: a set-uid program of a package or learned in the
  baseline, a parent that was root, a service going back to the root it had, or it started before Arx. A change to
  root with none of those reasons is a local exploit: stopped by pidfd in under a millisecond, then frozen with what it
  launched, also without `--enforce`; `arx undo` releases it. `sudo -R` from someone who does not administer
  (CVE-2025-32463) is stopped the same way.
- **With the bpf LSM, the kernel refuses** becoming root through an abused capability to sessions that do not
  administer and to services, and taking a sensitive group (disk, docker, shadow, sudo…) or loading a BPF program to
  sessions that do not administer. Containers with their own user namespace are never touched. Reading the memory of
  sshd, sudo or key agents, writing a mounted disk and using another person's SSH agent are recorded;
  `kernel.strict: true` refuses them too.
- **Wipers.** Forty deletions in three folders within 20 seconds of other accounts' data, across data folders or under
  `/etc` and `/boot`, are frozen; system files turned into random bytes, zeros or emptied too.
- **Hidden in plain sight**: a mount over `/proc/<pid>` is critical, a new `hidepid=` high, `touch -r/-d/-t` from a
  service, cron or a non-administrator medium. Each BPF program load is recorded; programs the kernel lists by id but
  hides are critical. About fifty programs an intruder replaces are checked against their package every hour.

<!-- TODO-0.1.2 pending merge: canaries (idea A) and the limits phase (L1-L4) will add sections. -->

## Robustness: the guard no longer goes blind in silence

- **A full disk no longer kills Arx, and does not open a hole either.** With `/var/lib/arx` full, the first write
  outside a safety net killed the service, and systemd restarted it into the same death every 10 seconds, blind. Now
  the service keeps watching and acting. What protects (a one-use code, a failed-code counter, the Telegram offset, a
  one-use permit) is never written "softly": if it cannot be saved, the action is refused. What only remembers waits
  in memory, mirrored in `/run/arx`, and incidents wait in order (up to 256) until there is room. An account is still
  locked with the disk full, its record written first to `/run/arx`. Arx tells you once (`disk_full`, high), and warns
  before that (`disk_low`).
- **Sensor threads that die or hang are restarted, and said.** The exec, DNS, new-listener and new-connection watches
  and the SSH log follower have a heartbeat; the guard restarts what died, hung or lost its kernel subscription, and a
  second failure within an hour is a high `sensor_down` alert. A refused kernel subscription is no longer silent.
- **A broken detector is an alert, not a line in the journal**: three failures in six sweeps is a high
  `detector_failed`; a failure in one part of the sweep no longer skips the others. `arx doctor` has a `vitals` line and
  `arx status` a guard health line.
- **A damaged state file is not read as empty.** Arx sets it aside (`<file>.corrupt-<date>`), goes back to its `.bak`
  and tells you (`state_corrupt`, high). The accounts file is the exception: going back could revive a revoked key, so
  Arx authorizes nothing and tells you how to put the copy back.
- **The incident log rotates itself, sealed.** Past 32 MB, or at the change of month with more than 1 MB, it is set
  aside and the chain goes on in a new file that anchors the one before. `arx log verify` checks them as one chain; the
  12 newest are kept (`log_keep_files`); the retention writes a sealed record of what it removes, which the witness
  compares with its copy. `arx log verify` now always says which line numbers are no longer on the server, and an
  anchor that cannot be applied is an error, never a green check.
- **No more hangs on a lock**: the state lock is reentrant and waits at most 2 minutes, then says who holds it.

## Supply chain: what you install is what we signed

- **The dnf repository installs again on RHEL, Rocky and Alma 9 and Amazon Linux 2023.** Since 0.1.0 the `.rpm` was
  built by rpm 6 in its new format and signed only with the new kind of signature, which rpm 4.16 does not read:
  `dnf install arx` stopped with "not signed" and installed nothing. Nothing unsigned was ever installed. The `.rpm` is
  now built in the format every rpm since 4.14 reads, carries the classic signature, and is verified with EL9's rpm
  before anything is published.
- **The installer authenticates what it downloads.** `install.sh` compared the package with a `SHA256SUMS` from the
  same release, which whoever could change the release could change too. It now carries Arx's signing key and
  installs nothing until that key has verified it. By default it sets up the signed repository (`Signed-By`, priority
  so that nothing from it replaces a package of your system; for dnf, `gpgcheck`, `repo_gpgcheck` and the key as a
  local file); `ARX_FROM=release` installs the release package after its signed `SHA256SUMS.asc` verifies (`gpgv`, or
  `sqv` on Debian 13), and the `.rpm` signature is checked with `rpmkeys`. It never installs a release older than
  itself. Get it from the release (`releases/latest/download/install.sh`); it carries signed build provenance.
- **The APT repository cannot be frozen**: its `Release` expires (`Valid-Until`) and is signed again before then. dnf
  clients look for news every 6 hours and skip the repository with a warning if it does not answer.
- **Only `arx` comes from Arx's repository** (apt pinning, dnf `includepkgs=arx`).
- **The signing key leaves GitHub.** The repository key is now an offline primary key with one signing subkey per year,
  all published from the start; the build service holds only the current subkey, behind a mandatory human approval.
  The previous key co-signs the APT repository during a transition, and the package brings the new keyring. A revoked
  or expired subkey is never accepted; on RHEL-family servers the service keeps rpm's copy of the key in line, and
  `arx doctor` has a `repo_keys` line. The fingerprint is in the README and the manual (3.2).
- **Reproducible packages.** The same commit builds the same `arx.pyz`, `.deb` and unsigned `.rpm` byte for byte in a
  build container pinned by digest; every release is rebuilt and compared before it is published, and only after the
  RHEL suite, the attack labs and the installer lab on eight distributions pass.
- **Removing or downgrading Arx cannot be forced by slowing it down**: the permit check decides before it alerts, and
  on a server with accounts a check that does not answer within 20 seconds counts as refused. The dpkg hook gives up
  after 20 seconds if Arx does not answer; a denial still stops dpkg.

## Lighter

One pass over `/proc` per sweep shared by every detector (2,000 processes: 214 → 150 ms of CPU per sweep); the
established-connection count from the kernel's counter (8,000 connections: 24 → 0.09 ms); the baseline parsed only
when it changed; bursts of process or port events wake at most one sweep every 5 seconds, with a CPU budget for early
sweeps; who administers is worked out in its own thread instead of up to 5 seconds per logged-in account inside the
sweep.

## Fixed

- The gate could hang the server when it stopped or restarted (`arx protect on`, an upgrade): if someone was waiting
  for its answer to an open at that moment, the kernel let go of its hooks in an order that never finished, and
  `sudo` and `systemctl` hung behind it. It now answers everything pending and lets go in a safe order, also when
  killed. The gate no longer runs `sudo` either (it failed every 2 seconds): the guard tells it who administers.
- A license cache without a signature was accepted; it now needs its signature.
- `arx setup` could drop secrets created while it ran, which made a valid license look tampered with.
- `--json`, `--indicators` and `--public` output no longer carries terminal color codes.
- `arx setup --word-stdin` read the superadmin's key, not a word: it is now `--key-stdin` (the old name still works).
- logrotate's `copytruncate` raised a high `log_tamper` at every rotation; it is now recognized when the rotated copy
  holds what Arx had already read.
- Every `systemctl` call from the command line has a deadline: a stuck systemd no longer hangs `arx status`.
- `arx recon` reports the effective `PasswordAuthentication` and `PermitRootLogin`; root with a key only (the OpenSSH
  default) is low, not high.
- The snap takes its version from the code.

## Breaking changes

- A local model over plain http on another machine is refused until `ai.local_insecure_http: true` (step 7 above).
- <!-- TODO-0.1.2 pending merge: cuentas --> Telegram and the console no longer loosen with the channel's code alone;
  what loosens is a request confirmed elsewhere, unless `channels.loosen code` (step 3 above). The console screen needs
  a passkey or a console key with the code (step 4).
- <!-- TODO-0.1.2 pending merge: cuentas --> A hand edit of `config.json`, the mode or the pause does not count until
  `sudo arx protect adopt` (step 5).
- A scan with only SYN evidence blocks only new connections from that address, not everything.
- The gate's answer to a credential: `denied` for a wrong key or code, `used` for a code already used, `challenge` for
  a signature over a challenge it did not issue. Only `denied` counts as a failure. <!-- TODO-0.1.2 pending merge:
  cuentas -->
- `arx setup --word-stdin` is now `--key-stdin` (the old name still works).

## Known limits

- An account without a key still has a second factor root can compute; Arx says which accounts those are. Root can
  still restart the gate, and while it is down nothing protects Arx in the kernel; that restart is alerted.
  <!-- TODO-0.1.2 pending merge: cuentas -->
- Not seen by the new coverage: memfd in interpreters on Linux before 6.3 or with Docker or containerd installed; a
  process that enters all of the host's namespaces, leaves its container's cgroup and double-forks; a beacon with a
  70-90 % jitter, one that rotates its port or DNS names, or a single persistent connection; slow DNS tunnels.
- With Linux before 6.15, a service that Landlock breaks after an unattended update stays down until a person acts.
- Landlock does not limit reads, nor UDP before ABI 10, nor IP addresses (only ports).
- The secrets filter works by shape: a password with no name and no known tool is not recognized.
- A protected root daemon that maps memory-only code (memfd) loses protection by identity.

<!-- TODO-0.1.2 limits phase (L1-L4): several of these limits are being worked on; update this list after the merge. -->

## Measured

<!-- TODO-0.1.2: fill in with the final figures (suite, CI run with every lab, field lab on Ubuntu 24.04, Debian 13
     and Rocky 9, CPU at rest before and after). Figures known so far: suite 5,352 OK at cdc58b5; CI with every lab
     green on 49449346090. -->

## Thanks

<!-- TODO-0.1.2: confirm who to thank, by name, before publishing. -->
To the authors of the published research and the open-source tools this release learned from.
