# Arx v0.1.0rc4

Fourth and last planned release candidate of Arx 0.1.0. It is what came out of measuring Arx against Atomic Red
Team's Linux tests and against a real intrusion on our internet-facing decoy, plus the documentation of 0.1.0. This is
a prerelease: `install.sh` keeps installing v0.0.9.2.

## A real intrusion, and what changed because of it

On December 8 a bot logged into our decoy server through a weak password (on purpose), dropped its program in
`/var/tmp/.update-logs`, and left persistence in cron: two scripts that restart it if it is not running, and
`curl … | bash` every 30 minutes. Arx 0.0.9.2 saw all of it and suspended the program within 38 seconds. Sixty minutes
later the suspension expired by design, Arx escalated to "your call", and, with nobody there to decide, the bot ran
for 19 hours (the decoy's firewall kept it from reaching anything).

- **A program suspended with clear signs of harm stays suspended until you decide.** That covers programs running from
  memory or after deleting their file, miners, `ptrace`, reverse shells, and droppers in a temporary or hidden place
  that static analysis flagged or that an unknown login started. When its hour is up, if the same process is still
  there, it stays stopped, the incident says so, and `arx authorize` offers to end it and keep its program as
  evidence. `arx undo` releases it. A stopped process costs nothing, and the bot's own `pgrep`-based persistence takes
  it as alive and does not start another.
- **What already escaped comes back under control:** a threat with those same signs that is still there after its
  block expired (or that escaped with an earlier version) is suspended again and held, instead of only being escalated.
  Upgrading the decoy, still running the bot from December 8, is the field test of this.
- **A download piped into an interpreter from cron or at** (`curl … | bash`, `base64 -d | sh`) is high and frozen at
  once.

## Measured with Atomic Red Team

Running Atomic Red Team's Linux tests as a compromised service (a transient systemd unit, as root) showed gaps that
are now closed:

- **Scripts read from world-writable places** (`sh /tmp/x.sh`, `python3 /dev/shm/x.py`) and **downloads piped into an
  interpreter** (`curl … | bash`, `bash <(curl …)`, `base64 -d | sh`), the usual way around exec blocking, are frozen
  the moment they start, with a copy of the script as evidence. Learned per service while it is observed
  (configuration agents that write scripts to `/tmp`), accepted with `arx accept`.
- **SUID/SGID and `ptrace` within a second**, from auditd as it writes, instead of on the next sweep (`ptrace` measured
  at 0.3 s). A SUID binary planted again at the same path alerts again at once.
- **File capabilities** (`setcap cap_setuid+ep /tmp/x`) are seen in `/tmp`, `/var/tmp` and `/dev/shm` too, and what
  `setcap` sets from a service is checked on the next sweep.
- **A one-off `systemd-run` unit reading `/etc/shadow` or keys** alerts (except a package manager's own).
- **auditd's own rules, configuration and plugins** are watched: a `never` or `exclude` rule, `-e 0`, logs written
  elsewhere or an active plugin that is not from the system are high.
- **ATT&CK v20:** ATT&CK v19 split Defense Evasion and revoked techniques Arx used (T1562.x, T1070.002); events now
  carry the current IDs, Sigma rules with old IDs are translated, and Wazuh rules carry both so older managers keep
  the mapping.
- Programs running from memory and miners started by a service wake the sweep at once (memory-only measured at 18 s
  before).

## Also fixed

- A watched path appearing for the first time no longer raises a false high "audit rules removed" alert.
- Idle CPU: audit rules the system cannot load are not retried every minute; exfiltration counters do not list the
  whole nftables table on every read (Rocky 9 at rest: 0.70 % → 0.31 % of a core).
- A critical container drift whose program ended between the sweep and the response still freezes the container.
- Arx never opens a device through a path an attacker chose (`O_PATH` first, `O_NOCTTY` on every read of such paths).
- `config.write_json` no longer takes a file with another mode or owner for its own.

## Documentation

README, architecture, tiers, runbook and both manuals were rewritten for 0.1.0; `SECURITY.md` now gives the scope for
an audit; `AI-USE.md` explains how Arx is built with AI; `lab/README.md` lists the 0.1.0 labs, including the new
execution lab and the AI operator flood test (a critical incident judged in 1.7 s with 1,000 low ones queued ahead).

## Upgrading

- From rc3 or earlier: in-place upgrade. From 0.0.9.2: the field upgrade of this candidate is being tested on our
  decoy and on Ubuntu, Debian and Rocky servers before 0.1.0.
- Nothing new needs configuring; suspensions already registered keep their old expiry.
