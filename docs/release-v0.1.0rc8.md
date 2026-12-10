# Arx v0.1.0rc8

Four changes asked for after the decoy pilot, and what a second look at the decoy taught us. There was no public rc7:
its work (no inaction while Arx learns, a command-and-control channel cut with no time limit) ships here, together
with ransomware stopped in milliseconds and the first part of the rootkit detection. This is a prerelease:
`install.sh` keeps installing v0.0.9.2.

## Protected from minute zero

Until rc6 the guard refused to start without a sealed baseline: during the three days of learning a server had no
defense at all, and after sealing it only watched unless `--enforce` was set. Now:

- **What is unequivocal is contained from the moment Arx is installed,** with or without `--enforce` and while it
  learns: brute force, scans, floods, a confirmed intrusion, ransomware, a reverse shell, a program running from
  memory, a miner, a web shell, an intruder tool, a vaccine match, a command-and-control contact. What depends on
  "what is normal here" (a new program, port or destination) is learned first and offered later; `--enforce` now means
  "act on anomalies too". `--observe-only` turns everything off, for testing.
- **Day-0 triage (`arx triage`)**, run by `arx setup` before protecting: is this server already compromised? Processes,
  network, persistence, accounts, the access history, system binaries against their packages, the kernel and the
  rootkit cross-view. Nothing it flags is ever learned as normal.
- **Clean learning:** nothing tied to an unequivocal sign, or to an account with points in its story, enters the
  baseline. The guard samples by itself; `arx setup` ends with the service already running.

Measured with a fresh server, sealed nothing, a weak password open on purpose, and the decoy's own bot replayed: 25 of
25 checks, contained 10 seconds after it logged in, nothing of it learned.

## A command-and-control channel stays cut until you decide

A channel cut for 7 days came back after 7 days. The channel and the origin of a confirmed intrusion are now blocked
**with no time limit**, until someone keeps the block, makes it permanent or lifts it: `arx blocks`, the alert's three
buttons (Telegram, webhook, console), and a weekly reminder while anything waits. Permanent blocks survive a global
`arx undo`, a lost state and a reinstall. A reboot or a flush of the firewall does not give the channel back.
Updating from rc5 or rc6 converts the 7-day cuts they left into blocks waiting for your decision.

## Ransomware stopped before it touches a byte

- **Baits it reads first.** A hidden, valid-looking document in each data folder; on ext4 its name is chosen so the
  directory lists it first. The kernel waits for Arx before letting anyone open it (fanotify permission events): a
  process that opens a bait to write is denied and stopped before it writes a byte. A known reader (backups, antivirus
  from a package) goes on.
- **Destroyed formats, from the first file.** A separate process watches every closed write on the data file systems:
  a `.pdf` that no longer starts with `%PDF`, a `.docx` that is no longer a zip, scrambled from the first bytes. Two in
  ten seconds by the same process, or by processes of the same session, stop it, and the parent that spawns one
  process per file. Intermittent and header-only encryption included; `.gpg`, `.age` and the like are exempt.
- **Measured** with ten documented encryptor behaviours (full, header-only, by percentage, dot pattern, new file and
  delete, rename, many threads, one process per file, sorted, slow drip) over 400 documents in 10 folders: on ext4
  (Debian 13) **no document lost** in any of the ten; on XFS (Rocky 9), where no name can be listed first, 2 or 3 lost
  in nine of them and 11 in the fastest (header only). With restic, borg, rsync, tar, `grep -r`, git, SQLite and office
  saves running: no alert and nothing stopped.

## Rootkits and malware with root: the cross-view

A rootkit must lie the same way through many independent paths at once. Arx asks the same question through several of
them and looks for where they disagree: a kernel taint no visible module explains, ftrace hooks and kprobes on the
functions rootkits patch, BPF programs using helpers that rewrite user memory or override returns, BPF programs held
by a process but missing from the kernel's list, processes in a cgroup that `/proc` does not list, and ports that are
busy but listed by nobody. Light checks every sweep, medium every 5 minutes, the full port check at a random time every
2 to 4 hours. Measured with real samples: Diamorphine (kernel module) and bad-bpf (eBPF) alerted in 3 seconds,
libprocesshider (`LD_PRELOAD`) in 17; each seen through at least two independent channels. The guard's unit no longer
hides `/proc/kallsyms` from Arx (it could not resolve BPF helpers). More of this comes in rc9.

## What a second look at the decoy found

Validating the decoy before this release, we found a second account the bot had taken two days earlier: running as
`test`, it had tried passwords against the server's own private address and got into `backup` (a system account with
a shell and a password); hours later its operator logged in as `backup` from the same network and tried `sudo` with a
program dropped in `/var/tmp`. rc6 had eradicated `test` but never looked at `backup`. Fixed:

- **The history is judged on install and on update.** The last 14 days of SSH, `sudo` and `su` go through the same
  rule as live: a password guessed after a burst of failures, the escalation that followed, and the accounts that
  logged in from the origin of an intrusion. On the decoy's real journal it finds `backup` in 1.9 seconds. `arx triage`
  shows it under "history".
- **Siblings:** when an intrusion is confirmed, the accounts that logged in by password from its origin (same public
  address or its /24) are contained with it.
- **A guessed password is detected on SSH,** even when sshd writes the failures after the success (each failure is
  written after its delay); guessed from this very server, it is unequivocal.
- **Password guessing from inside** is pinned on the process, through its connections to our own sshd, and its
  account is contained; until now Arx protected its own address and did nothing.
- **A system account with a shell and a password is a door:** locking it closes its password (and the account if it
  has keys), so its service and its cron keep running. An account Arx locked that someone opens again outside
  `arx unlock` is locked again.
- **No more inaction with repeat offenders:** a source that came back after its block expired waited for a human with
  no block at all (29 pending on the decoy). It is now blocked again, for longer each time: 1 hour, 6 hours, 24 hours,
  7 days. Three addresses of the same network in a day block the whole network (24 hours, then 7 days), never a
  private one, one of yours or one someone known logged in from.
- **One act, one alert:** a program that changes several identity files (`useradd`, `install`) is one alert with its
  actions, not six.

Measured with `lab/inside-brute-lab.sh` on Debian 13: the burst pinned on the process, the bot's account contained and
its processes ended, the guessed system account's password closed with its cron still running, a whole network
blocked and lifted (10 of 10).

## Upgrading

From rc6: the service restarts with the package. On its first start it judges the access history once, converts the
7-day command-and-control cuts into blocks waiting for your decision (`arx blocks`), and retires the pending decisions
about network sources (they are now blocked again on their own).
