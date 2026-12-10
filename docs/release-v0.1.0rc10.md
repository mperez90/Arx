# Arx v0.1.0rc10

Rootkits that hide from everything, a view from outside the server, a check of the disk from outside it, and the AI
that looks for the stories the rules did not connect. This is a prerelease: `install.sh` keeps installing v0.0.9.2.

## Rootkits: more independent channels

A rootkit has to lie the same way through every path at once. rc10 adds paths a modern one does not cover:

- **Processes the kernel announced.** The kernel tells every listener of its process connector when a process starts
  and ends. One that started, never ended and that no list, signal or lookup admits exists is hidden. Singularity
  (kernels 6.x) hides a process from `/proc`, `cgroup.procs`, its parent's `children`, `kill`, `pidfd_open` and
  `getsid`; not from this.
- **Files read from the disk.** System folders (`/etc`, cron, systemd, `/root`, `.ssh`, `/tmp`, `/usr/bin`,
  `/lib/modules`, homes) read straight from the ext2/3/4 blocks, read-only and in pure Python, against what the
  system lists. A name on the disk that every program is told is not there is hidden from inside the kernel.
- **The kernel's own memory** (`/proc/kcore`): every entry of the system call table must point into the kernel's
  code; 26 functions that list processes, files or connections must not start with a jump (inline hooks), nor carry
  ftrace's call when ftrace's list does not show them (a hidden ftrace hook); and `/proc/kcore` taken away after it
  could be read in the same boot is itself an alert.
- **Ports through two kernel paths:** sock_diag against `/proc/net`, every 5 minutes.
- **Hidden processes contained:** moved to their own scope, cut from the network and frozen.

Measured on Hetzner lab servers: no false alarm on clean Ubuntu 24.04 (6.8), Debian 13 (6.12) and Rocky 9 (5.14),
also with legitimate ftrace tracing on; Diamorphine on Rocky 9: the system call table names the three calls it
replaced (62, 78, 217) and the disk read finds the files it hides; **Singularity on Debian 13: five critical alerts
through four independent channels in 10 seconds** (the hidden process, its hidden port, two hidden files, kcore
taken away), although it clears the taint mark, leaves the module lists and filters `/proc/kcore`,
`/proc/kallsyms`, `cgroup.procs` and sock_diag.

## The module guard: no kernel code without Arx knowing

Without breaking the modules Docker, iptables or a new disk load on their own:

- **Only signed modules:** the kernel's own signature check, required at runtime (`sig_enforce`, one-way until the next
  boot; Arx sets it again at every boot) when nothing on this kernel needs unsigned or foreign-signed modules (DKMS,
  NVIDIA, ZFS…). The distribution's modules, Docker's included, keep loading; every home-built module, every rootkit,
  is refused, and the kernel's line about it is a critical alert.
- **No kernel code from a session without your word** (bpf LSM, on `kernel_read_file` and `kernel_load_data`: Ubuntu
  and Debian load from the file, Rocky from memory): every module or kexec load is recorded with who and from where;
  from an interactive session it is refused unless you opened a window (`arx protect modules unlock 10m`); services
  and the kernel's own requests are not touched. Loosening it by editing the configuration does nothing.
- **Arx's BPF programs can't be taken:** nothing outside Arx gets a descriptor of them by id.

Measured on Debian 13 and Rocky 9; with «only signed» on, Docker installed and ran containers with egress, a published
port and its own network, and Singularity was refused by the kernel even from a service.

## The view from outside

Each beat now declares the TCP ports the server listens on (and those it forwards to containers). Every 6 hours or so
the witness calls all 65,535 from outside; a port that answers and is not declared is checked again after the next
beat and then alerted: a backdoor hidden from inside, or a forward Arx cannot see (`arx witness port-ok`). Only the
address the beat comes from is scanned, and only when the server has it on an interface (never a router behind NAT).
The server does not take its witness's calls for a scan.

**Isolation from the provider.** With the provider's token kept on the witness, never on the watched server, a
critical kernel rootkit reported through the sealed log can be answered with a cloud firewall that only lets your SSH
in, and a forensic snapshot. It asks first by default (`arx witness isolate <server> --now`), or does it on its own
with `--auto`. Hetzner Cloud: isolated in 13 s, undone in 10 s, each provider action waited for so the server is
never left without a firewall.

## `arx verify-disk`

From a rescue system or another machine, a server's disk read cold (GPT, MBR or a partition, never mounted): every
package file against the dpkg or rpm database, persistence no package installed (ld.so.preload, cron, systemd units,
authorized_keys, kernel and PAM modules, SUID/SGID files), and the manifest the healthy server wrote with
`--make-manifest`, kept off it. 30,000-65,000 package files in 8-17 s on Ubuntu 24.04, Debian 13 and Rocky 9.

## The AI hunter

Every 6 hours, with a model configured, the AI reads the whole server (72 hours of logins by account, open stories,
privileges, new outbound destinations, recent alerts) and proposes the stories the rules did not connect. Code checks
what it cites: at least two trusted facts of different kinds and the account named, or it stays as something to
watch. A verified story adds to that account's history (medium at most); the rules decide what to do. Run dry on the
real history of our internet-facing decoy, it found on its own the second compromised account that a previous
release had missed.

`arx ai key set openai|anthropic|kimi` stores your own key (asked without echo, or from standard input), adds the
provider to the fallback chain and tests it; the key is never shown, not even in a provider's error.

## What rc9 taught us on the internet-facing decoy

- **Locking an account now locks its Samba access too** (`smbpasswd -d`; `arx unlock` gives it back): Samba keeps its
  own passwords, and an infected PC could have reconnected.
- **Nothing is confined halfway through a package transaction:** a binary that comes out «unknown package» while dpkg or
  rpm holds its lock is judged again, as new, when the transaction ends (installing podman on Rocky 9 had confined
  NetworkManager-dispatcher). The lock is read from `/proc/locks`, not guessed from a process name.
- **Arx's own confinement drop-in is not reported as persistence** (systemd older than 254).
- **An administrator's configuration changes are not a «high» attack story** without execution, C2 or impact.
- **The AI operator doesn't spend on what is already settled** (a brute force or a scan already blocked): on the decoy
  that was most of its queries.
- **Stale pending decisions retire themselves:** a program that is neither on disk nor running, or an account Arx
  already contained (a deleted binary that still runs is kept).
- **CPU:** the flood allowlist in one nft transaction that keeps the block verification; admin accounts remembered
  while passwd, group and sudoers don't change; the hourly recovery copy skipped when nobody wrote (never more than two
  in a row, and never after lost events).
- **BPF map deletes now work.** The kernel requires everything after the key to be zero in a delete; with the value
  pointer set, every delete failed with EINVAL: a process Arx released stayed braked in the kernel up to 15 minutes,
  and self-protection kept protecting old pids.

## Blocks: ban and warn the network

The third state of a block without a time limit: permanent, plus a report other Arx servers can use for a preventive
block (what happened and why, nothing about this server). From the terminal (`arx blocks share`) or the alert's
button.

## Hardening

The security score now checks the three kernel settings that close the door to a kernel rootkit, and says why and
how: `lockdown=integrity`, `kernel.modules_disabled=1` after boot and the bpf LSM. Arx never applies them itself.

## Performance

On the decoy, the flood allowlist was rewritten with four `nft` processes and four ruleset generations, and every new
generation made Arx ask again for each block: now one transaction that keeps the verification. Admin accounts are
remembered while passwd, group and sudoers do not change (it was one `sudo -l` per account and per intrusion signal).
