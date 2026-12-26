<!-- TODO-0.1.2: every section is final for what is merged in release/0.1.2 (accounts and L3 included). Fill in the
     last lines of "Measured" (see the comment there) and remove every TODO-0.1.2 comment before the tag. -->
# Arx v0.1.2

Arx 0.1.2 is the result of an integral analysis of Arx: every part of it was audited as an attacker would, and the
findings are fixed here, each fix reviewed by two or three independent reviewers before it was merged, and then
taken further, to its root. Everything in the [0.1.0](release-v0.1.0.md), [0.1.1](release-v0.1.1.md) and
[0.1.1.1](release-v0.1.1.1.md) notes stands. Arx Core stays free; everything in these notes is in Core.

## In short

- **Root can no longer quietly get around Arx's accounts.** A second factor whose secret is not on the server (SSH and
  FIDO2 keys, asked for what is critical from the first account of a new install), codes whose secrets only the gate
  opens, one gate that checks every credential from memory, and removing Arx needs a permit even if the accounts file
  is deleted. Telegram and the console no longer act as the superadmin: what loosens, asked from a channel, is a
  request someone confirms from somewhere else.
- **Containment can no longer be turned against you.** A program cannot become untouchable by calling itself `sshd`;
  a forged SYN cannot block your resolver, your AI provider, your own address or a visitor of your public ports; a `who`
  line, an IP written in a file or any logged-in account no longer decide what Arx protects or cuts; a held process
  stays held; and Arx never opens, as root, a pipe or a device an attacker left where a file should be.
- **Arx's own state loses nothing and leaves nothing behind**: every action is written down before it is done, two
  processes writing at once no longer lose blocks, and a clock jump no longer lifts every block at once.
- **The kernel refuses the exploit, not only Arx**: a process that becomes root with no reason is stopped in under a
  millisecond, and with the bpf LSM the kernel itself refuses running a program from memory, a forged root credential,
  feeding a user's code to a set-uid program and reading memory with root.
- **The AI operator has a hard daily cap and needs proof, not identity.** It only accepts changes to `/etc/hosts`, it
  can no longer confirm an intrusion on its own, and passwords and tokens are filtered out of everything it sees, also
  when they have no known shape.
- **New coverage**: who asks the cloud metadata service for credentials, command-and-control beacons even with a 90 %
  jitter or over one long connection, slow DNS tunnels, container escapes, webshells in use, SSH tunnels by their
  protocol, more persistence places, a learned Landlock confinement as a proposal, and canaries whose use somewhere else
  comes back to you through the Arx network, from outside the server.
- **The guard no longer goes blind in silence**: a full disk, a dead or hung sensor thread or a broken detector is an
  alert, and the incident log rotates itself, sealed.
- **What you install is what we signed**: the installer verifies with Arx's key, the repositories cannot be frozen,
  the signing key leaves GitHub, and the packages are reproducible. The dnf repository installs again on RHEL 9 and
  Amazon Linux 2023.
- **What root rewrites no longer decides**: your packages are checked against what your distribution signed, the
  incident log is anchored off the server from its first minute, and vaccine withdrawals reach every Arx by two
  independent paths.

## Before you upgrade from 0.1.1.1

Most servers upgrade with nothing to do. Read this list first; some steps change how you work with Arx.

1. **Check the accounts the gate took.** On its first start, Arx lists the accounts the gate took from `/etc/arx` (a
   high alert). If one of them is not yours: `sudo arx account remove <name>`.
2. **Enroll a key** for every account that can open self-protection or change the configuration:
   `sudo arx account key add` (an SSH key, or better a FIDO2 hardware key). Until then those accounts are as strong as
   before, not stronger. To have your SSH agent sign with a FIDO2 key through sudo:
   `sudo --preserve-env=SSH_AUTH_SOCK arx …`. To make every account sign what is critical, as a new install does:
   `sudo arx config set accounts.require_key true` (refused while an account that can do something critical has no
   key).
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
   account. Use `arx config set`.
6. **With the gate down**, what loosens is refused and a new pause or observe mode is ignored until it is back; the
   message says what fixes it (`sudo systemctl start arx-gate`, `restart` if it runs but does not answer, or
   `sudo arx service install` if the unit is gone). If the gate was restarted with other accounts, an account from
   before the restart vouches for it: `sudo arx protect trust`.
7. **Memory**: each key check uses 128 MiB in the gate. Servers with accounts need at least 1 GB of RAM. A gate unit
   you customised by hand keeps its own `MemoryMax` and `TasksMax`, and the gate checks as many keys at a time as they
   allow.
8. **dnf repository added by hand from the site** (`/etc/yum.repos.d/arx.repo` with `gpgkey=https://…`): run the
   installer once. That file trusts whatever key the site serves and does not move to the new signing key reliably; on
   Fedora and Amazon Linux dnf skips Arx's repository without a word, and the server stays on the version it has. The
   installer switches the file to the local key file and puts the old one back if dnf cannot use the new one:

   ```bash
   curl -fsSLO https://github.com/mperez90/Arx/releases/latest/download/install.sh
   sudo ARX_FROM=repo sh install.sh
   ```

   `arx doctor` warns while the old file is there. If you added the repository on RHEL 9 or Amazon Linux 2023 and
   `dnf install arx` failed, the same command fixes it. apt servers move to the new keyring by themselves.
9. **A local model on another machine over plain http** (Ollama, LM Studio) is no longer used: Arx now only talks http
   to a model on the server itself (loopback, or the server's own addresses such as Docker's bridge). Use https, or set
   `ai.local_insecure_http: true`. `arx doctor` says so, with the fix.
10. **The kernel refuses, by default, where the bpf LSM is active** (Debian 13 and RHEL 9 have it; on Ubuntu add
    `bpf` to `lsm=` at boot: `sudo arx gate backend bpf-lsm` prints the exact list). `kernel.guard` is `enforce`: a
    service or a session that does not administer can no longer become root through an abused capability or run a
    program from memory, among the other refusals of the manual's sections 10.6 and 10.7. A program of a verified
    package, or one learned while the baseline matured, keeps working. If the kernel refuses something legitimate, open
    the window with an Arx account and run `sudo arx config set kernel.guard observe` (manual, 10.6).
11. **On a host sealed with an earlier version**, the new network, container and web coverage learns what the host
    already does for 7 days from its first sweep after the upgrade, then lists once what it learned and alerts on what
    is new. High signals are never learned in silence (manual, 14.1). Remote-management agents that run a shell when
    told to (configuration management, cloud agents, CI runners) look like an implant: towards a bare IP or an address
    with a bad reputation that is a high `c2_command`, never learned; accept it once with `arx accept`.
12. **Canaries**: `sudo arx canaries plant` adds one echo bait to each place that has decoys, and
    `sudo arx canaries echo` shows whether the echo works. A nightly backup that reads the canary key alerts: exclude
    `canary.keys` from it, or mark the backup program with `sudo arx canaries known-reader <program>`.
13. **Backups and antivirus**: the accounts' code secrets move from `/etc/arx/secrets.json` to
    `/var/lib/arx/gate-totp.json`, which only the gate opens, like the keys Arx signs with. A tool that walks
    `/var/lib` (restic, borg, rsnapshot, clamscan, AIDE…) raises a high alert the first time, with the exact line that
    excludes those files from it: exclude them (or, for the codes, accept the program with `arx accept`; until then,
    one reminder a week). A program of no package is critical once, and again only if it changes. For `rsync`, `tar`,
    `cp` and the like, what counts is the script that runs them; bare, they are critical each day. Backups do not need
    those files; after restoring on another server, the accounts enroll their code again. If `/etc` is kept in a
    repository (etckeeper), exclude `arx/secrets.json`.
14. **Witnesses before servers** (manual, 14.1): update the witnesses first. A server switches to the new derivation
    of the log seal's key only when all its witnesses announce they know it, so a server updated first keeps working
    and switches on its own later; `arx witness add` warns if you pair an older witness.
15. **The TPM**: where there is a TPM2, the gate seals its state with it. Before a firmware or Secure Boot change, run
    `sudo arx protect reseal`. Another program that opens the TPM, besides systemd, `crypttab` volumes, tpm2-abrmd and
    the like, is a high alert; `arx doctor` and `sudo arx service install` list them, and
    `sudo arx config set protect.tpm_strict true` makes the kernel deny them.
16. **Services in a slice of their own** (`Slice=web.slice`), with the gate in prevent mode: they have 7 days in which
    what they run from a writable place runs. What only root could have put there is learned; the rest is a high finding
    that waits for you. `sudo arx gate` lists it with the command that keeps each one. If an `arx gate allow --unit`
    was for a service of an nspawn system, write the path of its cgroup instead of its name (manual, 11.11).

The upgrade itself is the usual one: `sudo apt upgrade` / `sudo dnf upgrade` from the signed repository, or
`sudo sh install.sh`. It needs no permit.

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
  your SSH agent after a touch); with a software key you paste the signature. A key enrolled with `--pin` must carry
  its PIN; a signature whose counter goes backwards is refused (a cloned key). What only loosens a block (unblock,
  undo, accept) keeps the code. Recovering an account with its 12 words removes its keys and says so.
  `accounts.require_key` makes every account sign what is critical: on in a new install (the first key of each account
  goes in with its 6-digit code), and an upgraded server keeps what it had; turned on by hand, it is refused while an
  account that can do something critical has no key. The security key is stored with scrypt N=2^17 (128 MiB per
  guess); older hashes are upgraded on the next valid login.
- **The codes' secrets are the gate's alone.** The key each account's authenticator app uses moves from
  `/etc/arx/secrets.json` to the gate's own file, `/var/lib/arx/gate-totp.json`. With self-protection on and the bpf
  LSM, the kernel refuses to open it to every other process, and Arx tells you which program tried (a Python or Perl
  tool is known by its script and its package, not by the interpreter); that guard is
  pinned in the kernel, so it stays while the gate restarts, and a gate that comes back gets the secrets from the
  guard, which checks it first. The gate's memory never goes to swap, and where there is a TPM2 the file is encrypted
  with a key the TPM seals. A new key goes through `secrets.json` only until the gate takes it. Going back to a
  version before 0.1.2 with an account's permit hands that account's secret back, so that version can check it.
- **The gate is the only one that checks credentials.** Every command outside the gate read `accounts.json` at that
  moment: root wrote an account into it and Arx accepted it without an alert. Now the gate checks every credential
  against the accounts it holds in memory, with one counter of used codes (a code is good once in total, not once per
  place) and its own count of failures. What is written by hand into `/etc/arx` authorizes nothing and revokes
  nothing. The gate gives back a one-time pass, held only in its memory, for 120 seconds, that process and that
  action; it no longer leaves while accounts govern the server. A change made with an account is announced to the
  gate, which takes only what that account may change. A gate restarted with different accounts is a critical alert,
  and Arx can no longer be stopped through it until an account with the `accounts` permission that existed before the
  restart vouches for it (`sudo arx protect trust`), proving a credential the guard saw then; the witness compares the
  accounts, the configuration and the record of used codes across restarts.
- **Who is Arx, for its own protection.** Being in Arx's cgroup no longer makes a process Arx. Arx is the process
  systemd started with the unit (a child of PID 1, born when the unit started) that runs Arx's program and nothing
  else, checked against the packages of Arx and of Python; if systemd names another main process (a forged
  `MAINPID=`), that is a critical alert and the real guard keeps its protection. A setting that changes what the unit
  runs takes that away, and the alert names it; limits, priorities, restarts or a proxy do not.
  What Arx launches is protected but cannot signal or trace the guard or the gate. Processes that are not Arx inside
  Arx's cgroups (a fork bomb that would use up its tasks) are killed by the gate, and a command or drop-in added to
  Arx's units is an alert. The same identity decides what only Arx may do: read the kernel's memory to check its text,
  load the programs that need it, ask the kernel for Arx's own objects, open its baits without an event, and keep its
  channels (Telegram, the AI, the Arx network) open while an address they share is blocked, which applies to the
  sockets the guard itself opened.
- **Removing Arx needs a permit even if the accounts file is gone.** Deleting `accounts.json` and one line of the
  configuration made Arx believe it had no accounts, and `apt remove arx` went through. Whether the server is governed
  by accounts is now what the gate holds, and the 15-minute permit of `arx authorize-upgrade` lives in the gate's
  memory instead of a file signed with a key root could read. Upgrading still needs nothing.
- **Wrong codes on one channel no longer lock the account everywhere.** Failures count per account and per channel
  (per device for `arx remote`), with exponential backoff: three free tries (per account: the
  terminal and its devices share them), then 30 s, 1, 2, 4… up to 15 minutes. At
  most 100 failures in 30 days per remote channel; then that channel closes for that account and
  `sudo arx account reopen <name> <channel>` reopens it. The server's own terminal never closes. The gate decides which
  channel an attempt belongs to, by the process that asks.
- **A channel no longer acts as the superadmin.** A Telegram chat or a console with no account of its own only reads
  and hardens; what loosens, asked from a channel, is a request held in the gate's memory, shown to every channel and
  done when someone with that permission confirms it from somewhere else, within 10 minutes. The console no longer
  carries your code to loosen, and its screen opens with a passkey (WebAuthn with user verification) or a console key
  together with the code, never the code alone. Failed console logins count per client address (per /64 for IPv6).
- **A full disk no longer turns a one-time code into an any-time code.** A code whose use cannot be recorded is
  refused, and every Arx process also remembers used codes and failures in memory.
- Smaller fixes: an account name (or an export destination name) with a trailing newline was accepted, which could
  leave an unattended install with a superadmin nobody could type; a role handover and an emergency succession check
  again, when they take effect, that everyone involved is still an active admin; `/mute` in Telegram asks for the code
  also on servers that still use the authorization word; trying to remove Arx without a permit no longer restarts its
  gate.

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
  and open connections keep flowing. It never cuts new connections to the host's public ports, TCP or UDP, including
  the ones Docker publishes: they are learned (three or more networks in a week) or set with
  `sudo arx config set public_ports 80,443`. A scan from an address that already completed connections with the server,
  or that it trusts, is only reported, and nothing seen only by SYN leaves the host by any path (AbuseIPDB, CrowdSec,
  the indicators, the Arx network). Brute force, which needs a full handshake, keeps the full block.
- **One list of what Arx never blocks nor cuts**: the host's own addresses (IPv6 too), its gateways, its DNS resolvers
  (systemd-resolved's upstreams included), and the destinations Arx itself needs (Telegram and the webhook, the AI
  providers, the witnesses, the Arx network, the license server, export targets and the package mirrors), resolved at
  start and every hour, each kept for 24 hours after it was last seen. A block on an address that later resolves to
  one of them is lifted with an alert. Behind a load balancer, `arx config set load_balancers <CIDR>`.
- **Arx keeps its own channels.** Arx's own connections, marked by Arx's service from its own unit, pass every block
  Arx sets, also towards an address a command-and-control server shares (anycast, a CDN) or before Arx resolved its
  destinations. A command-and-control destination that other accounts or containers also use is cut for the
  attacker's account only, never left open.
- **Proof of a session comes from the kernel, not from `who`.** With `utempter` any local user can write a line with
  the administrator's address into utmp, and Arx believed it: the model's verdict could block that address, and a
  confirmed intrusion blocked it with no time limit. A session is now proven only by the kernel (the system's sshd
  holding an established connection) or by logind, cross-checked with `loginuid` and the audit session. A person who
  authorizes an account lock blocks its origin only if sshd or the kernel prove it.
- **Only an administrator's session protects its address.** A bot that got in as `backup` and kept its session made its
  address untouchable. Administrators are decided per account, also for directory users (sssd, FreeIPA, AD): uid 0, the
  sudo, wheel and admin groups, the `pam_wheel` group, a doas rule, or a sudo or doas grant that is root in practice:
  `ALL`, a shell, or a program whose documented options run a command, write or read a file of your choice, load code
  or obey `PAGER`/`EDITOR` (`sudo vim`, `sudo less /var/log/syslog`, `sudo find`, a script the account can rewrite),
  judged with the sudoers rules for fixed arguments, wildcards, `NOEXEC` and `SETENV`. A bounded command (restarting a
  service, a backup with fixed arguments) does not count (manual, 10.3). The list of what each program can do ships
  with Arx, built only from each program's own documentation, with every entry cited
  ([execcaps-evidence.md](execcaps-evidence.md)).
- **What an attacker wrote in a file chose what Arx cut.** A confirmed intrusion cut every IP literal in the account's
  scripts and crontab: a `/tmp/u.sh` listing Telegram, the AI provider and the package mirror left the server without
  alerts, AI or updates. Now only destinations the kernel saw the account connect to are cut; the rest are listed in
  the report. The command-and-control of a service account is cut too (a webshell inside php-fpm), while that service's
  connections from before the first signal are respected. Only a proven command-and-control server is cut with no time
  limit; anything else, for one day. Who completed connections with the server, its public ports and which account
  talked to which destination are kept on disk (bounded), so a restart of Arx forgets none of it.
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
  ignores every signal except the ones that kill. What a held process launches in the microsecond before its cell is
  ready goes into the cell too (the kernel marks it before it runs). Held processes do not expire: `arx undo` thaws
  them back into their own cgroup and `arx authorize` ends them. Where there is no cgroup freezer (inside a container),
  the `SIGSTOP` remains and is re-applied on every sweep.
- **Never every process of a shared program.** A new executable with signs of harm suspended every process running
  that file, and `sshd-session` or `python3.12` were not on the protected list. Arx now acts on the processes it saw
  (pid, birth and program); never a process of Arx; and a program in a system directory is left without network rather
  than suspended whole.
- **The safety brake is per actor, and an actor that uses up its quota stays contained.** The hourly quotas belonged to
  the whole server. Now each account, service or container has its own, and one alone never counts for more than 8 of the
  40 of the server. What an actor does past its quota goes into one single containment of its own, undone at once; with
  unequivocal signs, an ordinary account is frozen whole for an hour, and a container when whoever acts in it runs it.
  Never a service, root, an account that administers the server or one with an administration session open. The cap of
  three intrusions an hour counts accounts, not repetitions, and the next one is held in a reversible way meanwhile.
  `arx undo` lists that containment with everything it holds: release it whole, or one thing of it by its own id. What
  you release whole is only watched for a day; anything new from the same account is contained again.
- **An account is the same account everywhere in Arx**: in its session, its cron, its `at` jobs, its user timers and after
  `sudo` or `su`. The gate counts that way too: many programs denied to one account, service or container make one
  finding, they stay denied, and they never send the gate back to observing.
- **When an update breaks several services at once, the gate keeps preventing.** It used to go back to observing on the
  whole server until you ran `arx gate prevent`. Now it only watches the services that broke, when they are as their
  package left them, for an hour, and then prevents again by itself; the finding names the services and the packages that
  had just changed. A denial in the kernel (`bpf-lsm`) says which account it was, and the kernel and the gate follow the
  same list. A gate that had gone back to observing this way in an earlier version prevents again after the update.
- **Evidence no longer fills the disk.** One copy could be 1 GB, and the sweep after an intrusion could copy 4,000
  sparse files. A file taking more than 64 MB, or one that would take the vault over 2 GB, keeps only its hash and
  metadata in the vault. If it had to be removed, it now leaves its place without using one more byte of disk: into the
  vault on the same mount, through a reflink on Btrfs or XFS, or into a root-only `.arx-quarantine` folder at the root
  of its own mount; `arx restore` puts it back. Only what cannot be moved that way is neutralized where it is (no
  permissions, owned by root) and never left runnable. New keys `vault.max_file_mb` (64) and `vault.quota_mb` (2048);
  `arx restore <id> --forget` frees an entry; `arx doctor` warns from 80 %.
- Smaller fixes: the gate stops an encryptor by pidfd, not by pid number; a confined service whose unit name has an
  escaped dash (`\x2d`) is confined again after a restart on systemd older than 254; SYN cookies can be turned on during
  a SYN flood; expiring blocks no longer holds the state lock while reverting them.

## Arx's own state: nothing lost, nothing left behind

- **Two processes writing at once lost blocks.** Containment (an account lock, an intrusion's origin, a C2 cut) wrote
  its record without Arx's state lock, while `arx unblock`, Telegram and the console wrote with it: when both happened
  at once one of the two writes was lost (reproduced with two real processes: 17 of 40 new blocks survived and lifted
  ones came back). An account could stay locked by `usermod` while `arx unlock` answered "there was none", or a C2 cut
  could stay in the kernel with no record. Every change to the active blocks, the pending decisions, the findings, the
  brake and the repeat counter now reads and writes inside the lock, and a test checks it for every write. The same
  finding seen at once by two parts of Arx is now contained once.
- **"Do it, then write it down" is over.** A firewall element, a suspension (also the instant ones of the exec, gate
  and ransomware watchers), a confinement (whose drop-ins in /etc/systemd outlive a reboot), a ufw rule, a CPU limit or
  a package update reached the system before their record was written: if Arx died in between, something stayed done
  that Arx did not know how to undo. Now every action is written down first, as a small file of its own in
  `/run/arx/intents` (and on disk when it outlives a reboot), without waiting for any lock and with a little space kept
  in reserve for it; if Arx stops half-way it checks what is really there (the firewall, the account, the stopped
  process, the confinement, the frozen container, the CPU limit, the ufw rule, the package version) and registers it
  or forgets it. At start, anything Arx left in the system without a record is removed and reported; a ufw rule is only
  ever removed by Arx's own comment, so an administrator's identical rule stays. With nowhere to write at all, Arx only
  does what the kernel undoes by itself (a firewall element of at most 60 minutes) and says so.
- **A clock jump released every block at once.** Block expiries were wall-clock times. NTP correcting the clock in one
  step (also the first sync after booting with the clock months behind), or a virtual machine restored from a
  snapshot, moved them all: forward, every block expired in the same sweep and the safety brake emptied; backward,
  blocks lasted longer and the brake stayed tripped for hours; and a 72-hour jump completed an emergency succession
  with no veto. Arx now measures its safety time limits in **observed time** (the kernel's monotonic clock, carried
  across reboots; time with the machine off does not count): blocks, the brake, repeat offenders, what was seen, the
  emergency succession and learned exceptions. No jump, however large, chopped into small steps or made by two
  processes at once, ends a block early or makes it last longer; Arx tells you when the wall clock drifts away
  (`clock_jump`).
- **An address that was still blocked climbed the repeat ladder.** A blocked address that kept showing up in the log
  (late lines, sessions already open behind ufw) counted as a return in every sweep: 1 h, 6 h, 24 h, 7 days without
  having come back, and one more action of the brake each time. A block in force is now the same attack seen again; the
  ladder climbs when it expires and the address returns. A request with a time limit never shortens nor extends a
  block in force.
- **Validated before nft, in one place.** Since Python 3.9 an IPv6 address may carry a zone with any text, and nft
  accepts `;` between commands: an edited state file could slip a command into what Arx sends to nft. Everything that
  goes to nft now comes from a single strict function, without zones.

## The AI operator

- **A hard daily cap on what the AI can spend.** High and critical incidents always went to the model, each up to 8
  questions to the strongest model, and nothing counted them. Now every query from every part of Arx goes through one
  counter, reserved before it goes out: by default 2 USD a day (models with a known price), 2 million tokens and 400
  queries (`ai.daily_usd`, `ai.daily_tokens`, `ai.daily_calls`). It can be raised, not removed. Low and medium
  incidents use at most 30 % of the day; the last 20 % is kept for critical ones. At most 3 high or critical incidents
  of one batch and 60 operator queries an hour; at most three judgements per kind of critical incident and account an
  hour, the next ones go to you citing the earlier one. When the cap is reached the deterministic defense goes on and
  Arx tells you which measure ran out and which setting raises it.
- **The cap holds across processes.** A query in flight is reserved with a kernel lock its process holds, so the guard
  and `arx ai chat` together can no longer go one query past the cap; the tokens and dollars in flight count too, and a
  query whose process died before recording it is counted once, at its maximum cost. A query that cannot be recorded
  (a full disk) does not go out.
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
- **Passwords and tokens no longer leave with a command line**, before anything goes to the model, the chat, the
  alerts or the log. They are recognized by the option of the tool that carries them (mysql, sshpass, curl, redis-cli,
  docker login, ldapsearch, openssl…), by name or known prefix (cloud, Git hosting, chat and payment tokens, JWT,
  private keys, `user:password` in a URL, and 37 more key formats), and now also by their context: a random-looking
  value after a name or option such as `SMTP_KEY=`, `--auth`, `?sig=`, `X-Api-Key:` or `aws_secret_access_key`,
  what is piped to a tool that reads a password (`echo … | sudo -S`, `--password-stdin`, `passwd --stdin`, `kinit`),
  and a UUID used as a token. Addresses, paths, hashes, key fingerprints and ids are never hidden: on all the evidence
  of the field pilots, nothing that was not a secret changed. The data block sent to the model carries a random name per
  request, so nothing inside it can close it. Base64 is shown decoded and filtered.
- **What one actor causes uses at most its share of the AI**: a quarter of each daily and hourly cap, the reserve
  included, and a third of the automatic actions. Addresses count by network (/24, /48), and everything that comes from
  the network together uses at most half. Questions to the model, alerts and their buttons go by severity and by
  turns.
- **Pending ids no longer collide**: unique, matched by the full fingerprint, and the AI only runs the pending item of
  its own case. Items from before 0.1.2 whose short id was shared by two findings get their full fingerprint back from
  their own content, or from the sealed incident log.

## Vaccines and the Arx network

The Arx network distributes vaccines: what one Arx learns from a real attack, validated by a jury of peers, is sent to
every Arx.

- **A compromised decoy key can do much less, for much less time.** A decoy package carries at most 5 vaccines, a
  server holds at most 500 live addresses from that channel, and a package "issued in the future" is refused. A
  withdrawal by the master key travels inside every package of the delegated channels, so it arrives in minutes, and a
  withdrawn vaccine is never applied again from any channel.
- **Withdrawals by a second path, with an expiry.** The master key also publishes its signed list of withdrawals on
  the Arx network relay, and every Arx fetches it before the delegated channels. Once a host has seen a list with an
  expiry, the delegated channels wait for a current one before applying anything, and Arx says so once.
- **Never against what your server trusts, in every channel**, and never wider than a /24 (IPv4) or a /48 (IPv6).
- **A vaccine rule cannot hang Arx, nor leave a file without a verdict.** Rules are checked on the parsed expression
  and run in a separate process with a CPU limit, each with its own time. A rule that makes Python's regular
  expressions backtrack is answered by a linear-time automaton Arx carries (one pass, no backtracking, the same answer
  as Python's engine), and a slow rule never hides the others. A file that defeats both against a rule that runs fast
  on the server's own programs is reported as suspicious (crafted to evade it); a rule that is slow on ordinary files
  too stops applying on that server, with a medium alert. What one sweep's time did not reach is checked in the next.
- **The beacon jury.** A periodic call home to a bare IP can be reported to the network carrying only the IP, port,
  period and tests, never from a container and never to a CDN. A case opens only when hosts from three different
  autonomous systems report the same destination; the reporters are never its jurors, at least two jurors must see the
  beacon on their own hosts, and any juror vetoes if one of its services uses that destination. A juror's "I see this
  beacon too" carries the series it saw: everyone recomputes it, and it counts only if it was committed in that
  juror's heartbeats before the case existed.
- The network relay only takes votes on a panel the authority signed with a key the master key delegates, from jurors
  on that panel with a recent heartbeat, at most 100 per network prefix a day. Every limit of the relay (nodes,
  reports, samples, votes and canaries) is now a constant-cost counter: a flood can no longer exhaust the relay's
  daily database allowance and take the network down.

## Canaries with an external echo

- **A decoy now tells you when it is used somewhere else, from outside the server.** Until now a decoy only helped if
  Arx saw someone open it: an intruder who stopped auditd, reset access times or read a copy of the disk took it
  silently. Each place where `arx canaries plant` puts decoys now also gets one *echo bait*: S3-compatible storage
  credentials with their endpoint, a production `.env`, a Kubernetes config, an npm token or Git credentials, whose
  address exists only for it. When someone tries it from their own machine, the request reaches the Arx network relay,
  which seals it so only this server can open it; it comes back through the vaccine channel within minutes, as a
  `canary_echo` incident with its story: when the bait was planted, what Arx saw locally (*read on … by account alice
  with /usr/bin/cat*) or that it saw nothing, and *used from AS 64500 at 03:12 UTC with aws-cli*. If audit saw which
  account read the bait from a login session, that account's intrusion story gets the echo as a signal of its own, a
  serious one only when that session came from the same address as a suspicious access of that account; a service's
  reads are never pinned on an account.
- **What leaves your server**: a secret value per bait and the public key its echoes are sealed for. The token in the
  file cannot be turned back into that value, so whoever steals the file can neither register the bait nor recognise
  its echo. Not your server's identity, name or address, nor which baits belong together. The key the baits come from
  never leaves the server and, where there is a TPM, is sealed with it. Everything Arx keeps about an echo bait is
  encrypted with that key, and alerts name a bait by its id, never by its path: a copy of the disk, a backup or the
  event log does not tell anyone which files are baits (`arx canaries list` tells you).
- **Severity**: from a secret scanner or from anywhere else, critical, unless you mark that source as yours with
  `arx canaries trust <AS|CIDR>` (no wider than a /16, or a /32 in IPv6); from this server itself, low right after a
  local read of that bait, high otherwise; a DNS lookup only, high. One alert per episode. If the address has a
  connection open to your server, the alert says so and suggests `arx block <ip>` (new: the alert's **Block the source** button, from the terminal); Arx never blocks it on its own.
- **Arx tells you when the echo cannot work**: a stale channel, a missing or replaced key, a key kept on disk on a
  machine with a TPM, a flooded relay after a bait's first three uses (those always arrive), or a read of the key by
  anything but Arx: high the first time a program does it, then medium once per episode (a nightly backup is not a
  nightly alarm), and nothing for a program you mark with `arx canaries known-reader <path>`.
- **Arx is Arx by its process, not by its name**: what the command line does with the baits and their key is done by
  the guard, whose process is the only one Arx trusts; a root process calling itself `arx` is just another reader.
- **Nothing of yours is touched**: new files with names no tool loads by itself, owned by the home's owner, written
  only after the relay confirms their registration, never over an existing file, never through a link and never in a
  web root.
- New: `arx canaries echo`, `arx canaries rotate [--new-key]` (old baits keep listening for a year),
  `arx canaries trust <AS|CIDR>` and `arx canaries known-reader <path>`. `"canaries": {"echo": false}` turns it off;
  it is also off when the vaccines are.

## New coverage: network, containers, web and persistence

- **Who asks the cloud metadata service for credentials.** On the major clouds, 169.254.169.254 hands the machine's
  credentials to any process. Arx now sees every request to it (and its ECS, EKS and IPv6 siblings) with the account
  and, on Linux 5.13+, the service, session, cron job, container or pod. What used it while the baseline matured is
  learned by who and what; credentials asked by anyone else is a high alert and a step in that account's story. Arx
  proposes the command that requires IMDSv2 on AWS.
- **Command-and-control beacons, also the ones that hide.** The kernel counts new outbound TCP and QUIC connections
  per account, socket cgroup, destination and port; Arx tests them for regularity, periodicity and steady size. A
  jitter of up to 90 % is seen (the spread of the intervals is bounded even when the period is invisible); a beacon that
  rotates its port, its addresses or its DNS names is grouped by its logical destination (the address, the resolved
  domain or the network); and one that talks over a single long connection is read from the kernel's `tcp_info` every
  minute (TCP) or from its QUIC flow. A beacon is a command-and-control step in that account's story, high only towards
  a bare IP or a bad reputation, never contained on its own.
- **Every outgoing connection has someone looking at it.** Either the behavior profile of its service, which the kernel
  compares at the first packet, or the watchers of regular, long and persistent connections, which only leave out what a
  profile is really comparing at that moment: services still being observed and `systemctl --user` units are looked at
  like an account. Behavior profiles (network, programs, DNS, libraries) follow the real path of the cgroup, so the
  instances of a template (`postgresql@15-main` on Debian and Ubuntu) and services in a slice of their own have theirs,
  and the instances of a template share what they learn.
- **A destination talked to at every hour, and a day's worth of data.** Two medium alerts that act on nothing: whoever
  keeps talking to an unusual destination day and night, with no rhythm needed, and whoever sends to a destination in 24
  hours far more than on its highest day. What a server already did is learned for a week, one alert covers each
  service, and accepting a transfer accepts its size.
- **Each account has its own room in what Arx notes.** The kernel limits what it writes down per account, per service and
  for the whole server, so a flood from one does not hide the connections of the others, and Arx says who it was.
- **Implants with an ordinary rhythm.** A command that arrives and a shell started right after by the program that
  received it is reported (`c2_command`), towards a bare IP, over a lasting connection or to a new destination.
- **The DNS answers seen from boot.** A small process of its own (`arx-dnsearly.service`) starts before the network
  and listens to the DNS answers this host receives for as long as the host runs, hardened like the gate (no network
  of its own, no processes, a read-only system). The guard reads what it saw: a connection opened at boot, before the
  guard started, is judged with the DNS of that moment. It is protected like the guard (`systemctl stop` is refused;
  a shutdown, an Arx package operation or an account's window stop it), `arx doctor` reports it (`dns_boot`), and the
  packages install, refresh and remove it.
- **DNS tunnels and DNS over HTTPS**: many long, random-looking names under one domain, TXT/NULL queries or mostly
  NXDOMAIN, with a per-account limit in the kernel; mail blocklists, local zones and ACME/DMARC/DKIM names are exempt,
  data hidden behind those prefixes is not. A day of memory per account and domain counts the information hidden in
  new names, whatever the speed, and random-looking names spread over several domains add up per account; it survives a
  restart of Arx. A program that is not a browser or a packaged resolver talking to a public DoH/DoT resolver is
  reported once a day.
- **Container escapes**, for every runtime, read from the kernel: dangerous grants (privileged, the host's processes,
  network, `/run`, the runtime socket even under another name, the host's disk), escape tools run inside, a process
  already outside (the host's mount namespace, or one that left the container's cgroup), a cgroup `release_agent` set
  from inside. A process that ran inside a container keeps a kernel mark after leaving its cgroup, double-forking or
  entering every host namespace, so an escape to a host shell is critical even without a dropped binary. Critical and
  frozen with `--enforce` when something was dropped in that container or its image is new. What is learned goes by
  image repository, so `helm upgrade` or Watchtower do not make it new again.
- **Webshells in use and pages with injected code.** Webshell code injected into an existing page is critical (taking
  the page out is your call). A request to a recent script with a webshell signature is a webshell in use: the script
  goes to quarantine and the caller is blocked, only if the kernel saw that address really connect to the web ports;
  never a CDN, a trusted proxy (`web.trusted_proxies`), an internal or metadata address.
- **Hosting with an account per site** (a PHP-FPM pool each, cPanel, Plesk, a service with its own user). The accounts of
  the web and the roots it serves come from what runs and from the configuration it runs with, includes followed. In a
  site's account, a script counts as written by the web server when a process of its unit wrote it; what you upload by
  SFTP or FTP with that same account does not. A script with a webshell signature written by anything else of that account
  (a scheduled task, a deployment), new or over a page that was already there, is a high alert and is not moved. Every web
  root is gone through whole, however large, going on where the previous sweep left off.
- **Another program reading Arx's Telegram bot** (someone else has its token) is a high alert on every channel, with how
  to renew it. Readings now and then are added up over 7 days.
- **A webshell can no longer get a visitor blocked.** The kernel tells which process wrote each part of the access log,
  also after rotation and through memory mappings: lines written by anything but root or the web server itself block
  nobody and raise `web_log_forged`.
- **Learned Landlock confinement, as a proposal.** For each network-facing service Arx has observed, `arx proposals`
  offers `landlock:<unit>`: run only its own programs, write only in its own directories, read everything except the
  homes in `/home` and `/root` it does not use, and on Linux 6.7+ listen and connect only on its ports (UDP too with
  Landlock ABI 10; before that, and for IP addresses, Arx's outbound profile of the service), through a launcher that
  does not depend on Arx. If a confined service then fails to start, Arx never removes the confinement on a hunch: with
  the kernel's Landlock audit for that process (Linux 6.15+) it removes it once; below 6.15 it runs one trial start
  under the kernel's audit and widens the confinement only with what the service's package or root's configuration
  declares. nginx's pid file in `/run` no longer breaks its confinement. Arx also proposes `vm.memfd_noexec=2` (Linux
  6.3+ with no container runtime) or a `memfd_create` filter per service, which work without the bpf LSM.
- **SSH as a tunnel, by its protocol.** `ssh -R/-D/-w`, `ssh -N`, autossh and `dbclient` are tunnels: alerted and
  learned from a normal account, not stopped. A renamed, rebuilt or retouched SSH client is recognised by the first
  bytes it or its server sends, even split into pieces, and its tunnels by what they do (local listeners, extra
  connections). A service account that opens SSH, or an account that reaches three internal machines over SSH in ten
  minutes, is a step in its story.
- **More persistence places, watched with meaning**: `~/.ssh/rc` and `/etc/ssh/sshrc`, Python `.pth` and
  `sitecustomize.py`, logrotate scripts, network hooks, `pam_env` and `environment.d`, polkit rules, the boot command
  line, BLS entries and grubenv (`init=`, `apparmor=0`, `systemd.debug_shell` are critical), `/etc/fstab` and git
  configuration that runs something. What a package manager wrote with the exact content it recorded is adopted
  silently. `arx verify-disk` reports them too.
- **The modules every Python loads**: Arx works out where each Python of the server looks for modules, without running
  it, and tells what is new or changed there and no package installed. A `pip install` that Arx saw run is one medium
  alert for the whole installation; a loose file, bytecode that is not of its source, or packages that say pip installed
  them when no pip ran, are high. Changing the owner or the date of what was already there says nothing.

## The kernel cover: escalation, memory and wipers

- **Arx knows why each process is root, and stops the one that has no reason.** The process connector now reports
  every change of account, in any of the four uids and gids. A process becomes root for a reason the system gives: a
  set-uid program of a package or one learned in the baseline, a parent that was root when it was born, a service going
  back to the root it already had, or it started before Arx. A change to root with none of those reasons is a local
  exploit: stopped by pidfd in under a millisecond, then frozen with what it launched, children and grandchildren
  included, also without `--enforce`; `arx undo` releases it. The intruder who became root is still the account it came
  from: with one more sign, that account is contained. `sudo -R` from someone who does not administer (CVE-2025-32463)
  is stopped the same way.
- **The content of every program that gives privileges is checked on every run.** Set-uid and set-gid programs and
  files with capabilities, learned or not, are read the way the kernel reads them and compared with what their package
  installed or with the disk, never with a date. If it is another program, the alert is critical, the process of an
  account that does not administer is stopped, and Arx drops the file from the kernel's memory so that the next run
  reads the disk again. In `prevent` mode it is compared before it runs, for every account and in a thread of its own,
  and a program that does not match is refused to everybody, root included, until it matches. A package update is not an
  alert. `arx doctor` has a `privileged` line.
- **A set-uid program explains the root it got from its own load, and nothing else.** Arx follows the order of the
  kernel's notices: a root that comes after the program was loaded without its privileges, or that is not followed by
  the end of the load, has no reason and is stopped at once.
- **With the bpf LSM, the kernel refuses** becoming root through an abused capability to sessions that do not
  administer and to services (a capability learned in the baseline or installed by a verified package is let through),
  and taking a sensitive group (disk, docker, shadow, sudo…) or loading a BPF program to sessions that do not
  administer. Containers with their own user namespace are never touched. Reading the memory of sshd, sudo or key
  agents, writing a mounted disk and using another person's SSH agent are recorded; `kernel.strict: true` refuses them
  too. An SSH agent is recognised by who listens on its socket, whatever its path. Loosening any of it needs the window
  of an Arx account.
- **What systemd does when an account logs in is recognised by what it is.** A BPF load is decided where the kernel has
  just granted it, after its own checks of capabilities, user namespace and BPF token: what it does not grant loads
  nothing and is not an alarm. The login uid that systemd sets when it opens an account's session is recognised because
  systemd says which process that is, not by the name of a program.
- **Running a program from memory is refused in the kernel.** A file with no name (a memfd, an `O_TMPFILE`, a deleted
  file of /dev/shm) can no longer be executed, nor mapped as code the way `ld.so /proc/self/fd/N` does it, nor can a
  process rewrite its own code through `/proc/self/mem`, from a service or a session that does not administer, on any
  kernel with the bpf LSM, with or without Docker. Container runtimes still run their sealed copy of themselves, let
  through only if it is byte for byte a verified runtime (the kernel hashes it); a runtime nobody knew is learned the
  first time it runs its own sealed copy. JIT compilers and UPX map memory files shared and are not touched.
- **Set-uid programs cannot be fed a user's code.** A set-uid root program running for another account that maps code
  a non-root user can write is refused before that code runs: the common root of PwnKit, Looney Tunables and
  `sudo --chroot`, and of their future variants.
- **A credential changed in memory is caught in the same system call.** The kernel tracks, per thread, the identity it
  got through a legitimate path (fork, setuid, a set-uid program) and compares it on every fork, exec and file open: a
  root credential from nowhere (DirtyCred, an exploit's `commit_creds`) is refused and the process stopped. That
  tracking is pinned in the kernel, so a restart or an update of Arx leaves no gap; only Arx may remove it while it
  runs. When the check arms afresh, a process already running as root that nothing explains (no root parent, no
  set-uid program, no logged elevation) is reported, never stopped.
- **Memory with root.** A lockdown of Arx's own, per session class, without the side effects of kernel lockdown:
  `/proc/kcore`, `/dev/mem`, BPF that reads kernel memory (refused at load time, so cgroup and XDP programs are not
  affected) or writes into another process, and reading the swap. Other eBPF tools, bpftrace and systemd installed as
  packages keep working. With self-protection on, reading the kernel's memory from any session, an administrator's
  included, and hibernating need a window: `sudo arx protect modules unlock --minutes 10`, and repeat the command.
  Services started from a unit of a checked package, or accepted in the baseline, need nothing; anything else systemd
  starts (`systemd-run`, a new unit) follows the rule of a session, and the alert says what to do.
- **Wipers.** Forty deletions in three folders within 20 seconds, counted per process, session and account, of other
  accounts' data, across data folders or under `/etc` and `/boot`, are frozen when a session that does not administer
  does it, or root or a service with something that backs it up; root or a service alone is a high alert. Slow wipers
  (a few files a minute) are caught too. System files turned into random bytes, zeros or emptied are frozen, and a
  short format signature (DER, lzma, TZif…) no longer disguises one. Git objects, LUKS keys and credentials are not
  counted.
- **Valuable folders (optional).** `kernel.valuable` brakes, in the kernel, whoever deletes, renames, truncates or
  writes more than a budget of files per minute in the folders you name (only files with data not created
  in the last 10 minutes, also when a rename replaces them; a verified package manager does not count); past the
  budget, whoever writes through a shared memory mapping is stopped until resumed. It keeps their subfolders, hard
  links, the folder itself and the folders above it in place unless the session opened a window with an Arx account
  (new folders move freely), through the kernel's NFS server the account each client presents counts on its own, each
  new folder learns its own budget from a week of use (or takes the one you set), a session with an Arx account window is not braked, and it takes btrfs or ZFS snapshots
  every hour and when it brakes.
- **Hidden in plain sight.** A mount over `/proc/<pid>` is critical; a new `hidepid=` is high; `touch -r/-d/-t` from a
  service, cron or a session that does not administer is medium. Each BPF program load is recorded at once; programs the
  kernel opens by id but its own list skips are critical; non-packaged programs using io_uring are reported. Every hour,
  about fifty programs and libraries an intruder replaces are checked again against their package, without cache.
- `arx proposals` can propose turning io_uring off (never with PostgreSQL 18 on `io_method = io_uring`), closing user
  namespaces and `AllowAgentForwarding no`, only after 14 days of watching (30 to close user namespaces altogether) and
  only if nothing here used them.
- **Kernel lockdown, your choice.** It stays off by default; `arx proposals` now offers `boot:lockdown-integrity`
  where the boot line is GRUB that Arx can update (`update-grub` or `grubby`): it says what changes (`lockdown=integrity`
  from the next reboot), what stops working here (hibernation, kdump, tuned's processor tuning, tools that use
  `/dev/mem`, I/O ports or PCI registers, unsigned modules; never applied while one is loaded, and a high alert if one
  is installed for the next boot) and how to undo it (`arx proposals revert` and a reboot).
- **Kexec only with your window.** With self-protection on, a kernel for kexec is refused to everyone without a window
  of an Arx account: sessions, services, systemd-run units and containers. `sudo arx protect modules unlock --minutes
  10`, then `sudo systemctl kexec`. Normal reboots and soft-reboots need nothing. The window is good for the session that
  opens it, and a kexec kernel still loaded when it closes is unloaded (`--keep-kexec` keeps it).
- **Your distribution's kdump keeps working.** Arx recognizes the crash kernel its service loads by its packages
  and by the initramfs its own tool generated, and every load or unload of a crash kernel is recorded with its unit,
  program and files. After changing kdump's configuration, `sudo arx protect modules unlock --kdump` accepts it.
- **The same rules while the gate restarts.** Reading `/proc/kcore`, `/dev/mem` or the swap, kexec, hibernating and
  loading a module without a signature the kernel accepts are also judged by the programs Arx leaves pinned in the
  kernel. The swap needs a window from administrators and services too, except the system's own disk tools. A service or a
  container that starts loading BPF programs able to read the kernel's memory, or setting kernel or user probes, needs a
  window or your approval, except known agents from their packages. A program that already had the kernel's memory or the
  swap open is told, with its name, and what systemd opens for a unit is judged as that unit's. What the server already used when self-protection was turned on (such modules, such agents,
  hibernation) stays as it was; `sudo arx protect
  hibernate allow` lets a computer hibernate without a window, and `arx setup` asks it once on a laptop.
- **Two kernel settings Arx keeps.** Arx's kernel programs run with `kernel.ftrace_enabled` and `net.core.bpf_jit_enable`
  at 1. The gate sets them before it loads anything, checks every second that its programs answer, and with self-protection
  on the kernel accepts no other value. When one of them was off, the alert names the sysctl file or the kernel command line
  that sets it at start.
- **More of what surrounds Arx's processes.** The kernel also keeps their limits, priority, scheduling and `/proc` files,
  refuses following them with `perf`, and holds writes to `/proc/sysrq-trigger` for a window (the high availability services
  that were already running here only raise an alert). If a signal ends the gate outside a stop, it says so when it is back.
- **Modules the kernel loads on demand.** When the running kernel lacks your distribution's fix for a known flaw that is
  reached through a module this server does not use (AF_ALG, IPsec ESP, RxRPC, the ebtables snat target), `arx proposals`
  offers not to load it (`modblock:…`), with what stops working; `arx undo` takes it back, and once the kernel is updated
  it says so. If an account other than root makes the kernel load a module never seen on this server, the alert says who,
  with which program and through what, and via which service when one asked on its behalf.
- Smaller fixes: a file capability exemption can no longer be inherited by another file with the same inode number on
  btrfs, and it is in place from the first boot; transient units are counted with those of whoever asked for them; an
  administrator's root `strace` no longer removes an SSH session's protection; `systemctl stop '<pattern>'` is expanded
  the instant it runs; Docker inside Docker: the inner runc is let through only if it is as its image shipped it.

## Robustness: the guard no longer goes blind in silence

- **A full disk no longer kills Arx, and does not open a hole either.** With `/var/lib/arx` full, the first write
  outside a safety net killed the service, and systemd restarted it into the same death every 10 seconds, blind. Now
  the service keeps watching and acting. What protects (a one-use code, a failed-code counter, the Telegram offset, a
  one-use permit) is never written "softly": if it cannot be saved, the action is refused. What only remembers waits
  in memory, mirrored in `/run/arx` so a crash of the service and the `arx` commands see it, and incidents wait in order
  (up to 256, the most serious kept first) until there is room. An account is still locked with the disk full, its
  record written first. Arx tells you once per episode (`disk_full`, high), and warns before that (`disk_low`).
- **Sensor threads that die or hang are restarted, and said.** The exec, DNS, new-listener and new-connection watches
  and the SSH log follower have a heartbeat; the guard restarts what died, hung or lost its kernel subscription, and a
  second failure within an hour is a high `sensor_down` alert. A refused kernel subscription is no longer silent, and
  subscribing during a flood of DNS queries no longer fails.
- **A guard thread stuck in the kernel is freed.** Not even SIGKILL frees a process waiting on a FUSE daemon that read
  its request. Arx now watches its own threads: one stuck for a minute in a file system wait is reported with where it
  is stuck (`sensor_hung`); if a user's FUSE file system holds it, Arx aborts that FUSE connection (the thread comes
  back; the owner can mount it again); any other wait that can end and does not leads to an orderly restart of the
  guard.
- **A user's FUSE file system can no longer hold or fool Arx.** With `user_allow_other`, any user can mount a FUSE
  file system that root also enters, and its daemon chooses what root sees and can make it wait forever. Arx now
  recognises such a mount from the mount table, without asking its daemon, alerts when one appears, and `arx doctor`
  points at the setting.
- **A broken detector is an alert, not a line in the journal**: three failures in the last six sweeps is a high
  `detector_failed`, and three failed sweeps in a row go straight to your alert channels; a failure in one part of the
  sweep no longer skips the others, and what could not be looked at is not taken as gone. `arx doctor` has a `vitals`
  line and `arx status` a `guard health` line.
- **A damaged state file is not read as empty.** Arx sets it aside (`<file>.corrupt-<date>`), goes back to its `.bak`
  and tells you (`state_corrupt`, high). The accounts file is the exception: going back could revive a revoked key, so
  Arx authorizes nothing and tells you (critical) the date of the copy and what restoring it would change.
- **The incident log rotates itself, sealed.** Past 32 MB, or at the change of month with more than 1 MB, it is set
  aside and the chain goes on in a new file that anchors the one before. `arx log verify` checks them as one chain; the
  12 newest are kept (`log_keep_files`); the retention checks they are still chained and writes a sealed record of what
  it removes, which the witness compares with its copy. `arx log verify` now always says which line numbers are no
  longer on the server, and an anchor that cannot be applied is an error, never a green check.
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
- **The APT repository cannot be frozen**: its `Release` expires after 60 days (`Valid-Until`) and is signed again
  when fewer than 30 are left. dnf clients look for news every 6 hours and skip the repository with a warning if it
  does not answer.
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

## Trust: what root rewrites no longer decides

- **Package checksums are checked against what the distribution signed.** Until now Arx judged "this file is the one
  its package installed" with dpkg's `.md5sums` and status, and rpm's database: files root can rewrite. A replaced
  `sshd` with its checksum line rewritten looked intact, and a hand-built `.deb` with a Debian package's name and
  version counted as signed. Arx now verifies each package against the distribution's signed chain itself (InRelease →
  Packages → the `.deb` → its checksum list; for rpm, the signature over the installed header), with the repository
  keys it pinned. What changed without a package transaction, or differs from what the distribution signed for that
  version, is a critical alert (`manifest_tamper`, `manifest_mismatch`); a signed package replaced by an unsigned one
  is high. Keys added to apt's keyrings or rpm by hand that no verified package brought, `trusted=yes` sources, apt
  options that accept unsigned repositories and dnf repositories without `gpgcheck` are reported too. Arx checks the
  signatures itself, in pure Python: OpenPGP v4 and v6, rpm headers with several signatures, and Rocky Linux's
  post-quantum key (ML-DSA-87 with Ed448). Packages installed before Arx are checked too: Arx may download their
  `.deb` from your mirror in the background (up to 256 MiB a day). The result is sealed in the chained log, so
  rewriting or rolling back Arx's record of your packages is a critical alert. `arx doctor` has a `packages` line.
- **The incident log is anchored off the server from its first minute.** It has a public seal: a key that moves
  forward with every hour that had incidents and signs its close. Whoever holds the log's first public key can check
  everything certified, with no secret, even a witness paired months later: the history before pairing can no longer
  be rewritten unnoticed. Arx sends that public key and a checkpoint every 6 hours (hashes only) to the Arx network
  relay (`log.public_anchor`, on by default; `arx doctor` → `log_anchor`); `arx log anchor --public` shows it and
  `arx log verify --public ID:KEY` checks a log with it.
- **Releases can require the maintainer's hardware key, not only GitHub.** Once a maintainer key ships in a release,
  every later release carries a statement signed off GitHub with that FIDO2 key, checked by the build and by every Arx
  before it installs a new version over itself. A higher version the maintainer did not sign counts as going back (it
  needs a permit, `arx authorize-upgrade --to <version>`, and is a critical alert), and a forged one no longer makes
  the guard step aside.
- **Expiry is judged with a time that cannot be turned back**: the latest signed time Arx has verified. Expired
  signing subkeys leave rpm's keyring, and a system clock behind that time is reported (`clock_behind`).
- **Flooding the log with minor incidents no longer pushes out serious ones.** Old log files are compacted before
  anything is removed: their serious incidents and the log's own records are kept, sealed and verifiable
  (`log_keep_compact_mb`, 256 MiB).
- **With a TPM2, the gate's state is sealed to the machine and to a counter that only goes up**: restoring an old copy
  is detected, and every remote channel then waits the maximum. Arx talks to the TPM itself over encrypted sessions,
  what it seals also needs a value only the guard and the gate can read, and another program that opens the TPM is a
  high alert (`protect.tpm_strict` makes the kernel deny it). Before a firmware or Secure Boot change:
  `sudo arx protect reseal`.
- **With the bpf LSM, root can no longer create a cgroup inside Arx's units**; the list of `arx remote` devices is
  under the gate (a device added by hand only reads); and with the disk full and no gate, the command line can still
  authenticate.

## Lighter

- One pass over `/proc` per sweep shared by every detector (2,000 processes: 214 → 150 ms of CPU per sweep).
- The established-connection count from the kernel's counter (8,000 connections: 24 → 0.09 ms).
- One read of the firewall instead of one process per block: checking that every block is still in the kernel and
  renewing the long ones ran one `nft` process per block (200 blocks, about a second of CPU each time); each set that
  matters is now read once over netlink (never the meters an attacker can fill with forged SYN packets). Renewals and
  the actions themselves run without holding the state lock: the command line and Telegram no longer wait behind a
  30-second `daemon-reload`.
- `findings.json` has a ceiling (5,000 entries; what went away a month ago is forgotten too) and is written once per
  sweep instead of once per new finding.
- The baseline parsed only when it changed; bursts of process or port events wake at most one sweep every 5 seconds,
  with a CPU budget for early sweeps; who administers is worked out in its own thread instead of up to 5 seconds per
  logged-in account inside the sweep.

## Fixed

- The gate could hang the server when it stopped or restarted (`arx protect on`, an upgrade): if someone was waiting
  for its answer to an open at that moment, the kernel let go of its hooks in an order that never finished, and
  `sudo` and `systemctl` hung behind it. It now answers everything pending and lets go in a safe order, also when
  killed. The gate no longer runs `sudo` or any other program (the kernel refuses it any new process): the guard tells
  it who administers.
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
- A device enrolled with `arx remote` that connects from a network for the first time: Arx tells you once, with its name
  and the command that removes it.

## Breaking changes

- A local model over plain http on another machine is refused until `ai.local_insecure_http: true` (step 9 above).
- With the bpf LSM, `kernel.guard` is `enforce` by default: the kernel refuses what "The kernel cover" lists to
  services and sessions that do not administer (step 10 above).
- With self-protection on and the bpf LSM, restarting through kexec needs a window (`sudo arx protect modules unlock`),
  also for a service that loads the kernel on its own; so does loading a different crash kernel after boot.
- `sudo arx protect modules unlock` opens the window for the session that runs it: load from that same session.
- With self-protection on and the bpf LSM, bpftrace, bcc, trace-cmd, `perf probe`, drgn and crash run from a session, and
  hibernation, need that window too. Services are not affected.
- A scan with only SYN evidence blocks only new connections from that address, not everything, and never towards the
  host's public ports.
- A Landlock confinement proposed from now on also limits reads: the homes it was not seen using are out of reach.
  The proposal says so; `arx proposals revert` undoes it.
- An account whose sudo or doas grant is a shell escape (`sudo vim`, `sudo less`) now counts as an administrator.
- `arx setup --word-stdin` is now `--key-stdin` (the old name still works).
- Telegram and the console no longer loosen with the channel's code alone, and a channel linked to the superadmin or
  an admin only reads and hardens; what loosens is a request confirmed elsewhere, unless `channels.loosen code`
  (step 3 above). The console screen needs a passkey or a console key with the code (step 4).
- A hand edit of `config.json`, the mode or the pause does not count until `sudo arx protect adopt` (step 5).
- The gate's answer to a credential: `denied` for a wrong key or code, `used`
  for a code already used, `challenge` for a signature over a challenge it did not issue. Only `denied` counts as a
  failure.

## Measured

- An escalation to root with no reason is stopped in 0.15 to 0.9 ms (Debian 13).
- Two real processes writing the state at once: 17 of 40 new blocks survived before. The same miner and the same
  brute force seen at once by two parts of Arx: contained once in 50 of 50 rounds each.
- Reading the firewall with 64,925 meters: 0.00 s of CPU and 23 MiB (before: 0.5 to 1 s and 122 to 244 MiB).
- The secrets filter: 19 → 32 µs for a typical line; 0 changes on 2,975 strings of the field pilots' evidence.
- The vaccine rule automaton: the same answer as Python's engine on 19,000 random expressions; 6 MiB of adversarial
  input in 0.03 s.
- Upgrading from 0.1.1.1 with another security product on the host: 6 of 6 clean (before the fix, 3 of 12 rounds left
  the old gate stuck).
- The kernel shield as root: 318 tests on Debian 13 (6.12) and Rocky 9 (5.14). The network lab: 100/100 on
  Fedora 44 with SELinux enforcing (99/99 inside `arx.service`) and 91/91 on Rocky 9.
<!-- TODO-0.1.2 (after cuentas and L3): the suite and the CI run with every lab at the tagged commit; the field lab on
     Ubuntu 24.04, Debian 13 and Rocky 9; CPU at rest before and after. -->

## Thanks

To the authors of the published research and the open-source tools this release learned from.
