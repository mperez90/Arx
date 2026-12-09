# Arx v0.1.0rc5

Fifth release candidate of Arx 0.1.0. rc4 held the bot on our decoy; rc5 stops waiting for a person when the
evidence leaves no doubt. This is a prerelease: `install.sh` keeps installing v0.0.9.2.

## When the signals say intrusion, Arx contains it at once

The decoy's intrusion on December 8 was seen step by step: a new login, the bot's program 38 seconds later, its
crontab. Each step was a separate finding, and the serious responses (lock the account, remove the persistence)
waited for someone who wasn't there. A program suspended for an hour is not a defense when the attacker still has the
account.

- **The intrusion chain.** Each finding is tied to an account: the one that logged in, the owner of the process, the
  one whose crontab changed, the login account behind a write auditd saw or behind a session (it survives `sudo` and
  an exploit). Each one adds a class: access, execution, persistence, privilege escalation, evasion, impact. A normal
  or service account with two classes in 24 hours, one of them serious, or with one unambiguous signal, is an
  intrusion. The rules confirm it, never a model.
- **Contained at once:** every program involved is kept as evidence, the account is locked and its sessions closed
  (a service account isn't locked, since that would stop the service: its processes are ended), its persistence goes
  to quarantine or back from the vault, its source IPs are blocked, and one critical incident says how to undo each
  step (`arx unlock`, `arx restore`, `arx undo`).
- **Pending decisions don't wait forever:** what still waits for a word with strong signals from a normal or service
  account (ending a held program, removing its persistence, a setuid bit it planted) runs on its own after 60 seconds
  without an answer (`autonomy.decide_after_s`).
- **Guardrails:** never root; an administrator's account needs three classes including execution, or an unambiguous
  signal plus another class; at most 3 containments an hour. `"autonomy": {"mode": "assisted"}` makes everything wait
  for you again; without `--enforce` Arx only says what it would have done.
- **Measured:** `lab/intrusion-lab.sh` replays the decoy's intrusion against a server with Arx in `--enforce` and
  nobody answering, from a second server: contained on its own in 11 to 13 seconds (account locked, its 8 processes ended including the `curl … | bash` cron had just started, the bot's program kept and moved to quarantine, the crontab quarantined, the source IP blocked). Two intruder tools from another normal account: a renamed tunnel with chisel's arguments and linpeas, contained in 2 to 7 seconds; a quieter bot with only a hidden program and an `@reboot` line, 4 to 7 seconds; 16 of 16 checks.

## Intruder tools

What an intruder runs after getting in is now recognized by name and by the shape of its command line, so a renamed
binary with its usual arguments is still caught: tunnels and proxies (chisel, frp, gost, ngrok, ligolo, iodine,
dnscat…), scanners (masscan, zmap, nuclei…), brute forcers (hydra, medusa, ncrack, netexec…), privilege-escalation
kits (linpeas, pspy, linux-exploit-suggester, traitor…), credential stealers (mimipenguin, LaZagne), implants
(gsocket, mettle) and log wipers. From a normal account or a service: suspended with a copy of its program and held;
the unambiguous ones confirm an intrusion on their own. From an administrator's session: only told. A service already
there at the seal: left alone. nmap, tor and proxychains have uses of their own: a notice, and they count only with
another signal. Mapped to ATT&CK by category.

## Also

- A planted line that downloads code and runs it, or opens a channel out (`curl … | bash`, `base64 -d | sh`,
  `/dev/tcp`, `nc -e`, `socat … EXEC:`, `python -c … socket`), in cron, at, boot or shell files, motd or a systemd unit,
  is critical. RHEL crontabs are graded like Debian ones.
- An account outside sudoers trying `sudo` counts as privilege escalation.
- A held process that someone resumes with `kill -CONT` is suspended again; a held one that no longer exists closes
  its block. The alert no longer promises an automatic `SIGCONT` for a program it is going to hold.

## From a 24-hour soak of rc4 on Hetzner servers

- **A critical false positive is gone:** an automatic upgrade of `libc6` on Debian 13 raised "SUID set on ? by
  /usr/bin/dpkg". dpkg sets the bit with `fchmod` on its `.dpkg-new` file, which auditd reports without a path. The
  package manager itself, as root, inside an open transaction, is no longer reported for a pathless change; the final
  file is still judged by the SUID scan. Any other program, or outside a transaction, is still critical.
- **CPU at rest, measured on 2 vCPU cloud servers (cx23), 30 minutes:** Ubuntu 24.04 0.32 %, Rocky Linux 9 0.43 %,
  Debian 13 0.51 % of one core (rc4 on the same kind of server: 0.71 % on Rocky). What changed: exfiltration counters
  are read over netlink instead of running `nft` every minute; Arx's audit rules are checked every 5 minutes, and at
  once when auditd logs one of them being removed; a trust verdict already decided is not recomputed on every sweep
  after a library update; programs only Arx runs are found with one walk of `/proc` per sweep.
- The maintenance helpers no longer flood the journal with "Got notification message … reception only permitted for
  main PID" during package upgrades.

## Upgrading

- From rc4 or earlier: in-place upgrade. Nothing needs configuring: the intrusion chain is on with `--enforce`.
