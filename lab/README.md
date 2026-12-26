# Arx labs

**Purpose:** to test Arx for real. Install the package built from this tree on real systems (containers with
systemd, Lima virtual machines, the CI runner, disposable servers), run the real service, and measure what it does,
what it costs and what it breaks. Every lab prints PASS/FAIL per check.

The labs that reproduce attacks or evasions against Arx, and the regression tests of the security reviews, live in
a private repository with the same layout as this one. They are kept out of the public tree for the same reason
security fixes are disclosed once users can update. The CI of this repository runs them on its own pushes and on
every release tag (`lab/ci.sh` of that repository, put over the checkout by `scripts/ci_private_tests.py`).

**Rules of engagement:** only on disposable machines. Several labs run as root, change the firewall, stop services
or reboot the machine.

---

## Environments

- **Containers with systemd** (`lab/systemd/Dockerfile`, built only from the official `ubuntu:22.04` and Ubuntu
  packages): systemd as PID 1 in a privileged container. They share a kernel with Docker: no auditd and no real
  kernel reboot.
- **Lima** (Apple Virtualization): Ubuntu 24.04 (`arx-victim`), Debian 13 (`arx-deb13`), Rocky Linux 9 with SELinux
  enforcing (`arx-rocky9`) and a second machine (`arx-attacker`) to measure from outside.
- **The CI runner**: a GitHub-hosted VM with systemd, Docker and Podman (the field labs).

## The labs

| Lab | What it proves | Command |
|---|---|---|
| **systemd** (CI) | Real `.deb`, `arx setup` through the console, the unit and its hardening, journald, `kill -9`, reboot and nftables `flush`, `ufw` with existing `allow` rules, the model from the service (its answer is simulated), control from the chat with a fake Telegram | `bash lab/systemd-lab.sh` |
| **Normal day** | An ordinary sysadmin's day with `--enforce`: apt, services, logrotate, tmux, useradd, an in-house app, scp. It measures whether Arx gets in the way and how much noise it makes | `bash lab/normal-day.sh` |
| **Supply chain of Arx** (CI) | The `repos` and `release` jobs with throwaway keys, then `install.sh` and upgrades end to end in a clean container of each distribution, with real apt, dnf, gpgv, sqv and rpmkeys | `bash lab/chain-lab.sh <image>` |
| **Signed repositories** | APT and dnf repositories built and signed; a tampered `InRelease` or `repomd.xml` is rejected by its signature | `bash lab/repo-lab.sh` |
| **RPM** | Rocky 9 with SELinux enforcing: the `.rpm` built and installed with dnf, no false positives from dnf, the vault restores with the right label, auditd with `-e 2`, no AVC from Arx | `ARX_LIMA_VM=arx-rocky9 bash lab/rpm-lab.sh` |
| **install.sh in clean containers** | Ubuntu 24.04, 22.04 and Debian 13 without python3 or auditd: apt resolves the package and its dependencies in one step, with a clean output | `NEW_REF=HEAD bash lab/install-containers-lab.sh` |
| **Upgrades** | From an older version with a sealed baseline and the service running: nothing alerts that is not a real change; the package dance with the guard alive | `bash lab/upgrade-lab.sh` · `bash lab/r4-live-upgrade-lima.sh` · `bash lab/r4-upgrade-between-baselines.sh` |
| **Uninstall** (Lima) | Stopping Arx or editing its unit is reported; `apt purge arx` leaves no drop-in, pin, unit, nftables table, config or state, and what was confined gets its network back | `bash lab/uninstall-lab.sh` |
| **Uninstall with sshd confined** (Lima) | Removing Arx never leaves anyone out: new logins work, no drop-ins in `ssh@`/`sshd@`, no `inet arx` table | `bash lab/ssh-uninstall-lab.sh` |
| **Untrusted OpenSSH update** (Lima) | sshd loses outbound network but keeps DNS; an open session survives, new logins work, also after restarting sshd; accepting gives it all back | `bash lab/ssh-update-lab.sh` |
| **sshd configuration** (Lima) | An AuthorizedKeysCommand script inside a `Match Group` block, as with LDAP or sssd: Arx freezes no login; nor with `sshd -T` broken | `bash lab/sshd-config-lab.sh` |
| **Closing one SSH session** (Lima) | Arx closes exactly one real session: the listening sshd, the lab's own session and root's processes stay | `bash lab/session-close-lab.sh` |
| **Ephemeral exec identity** (Lima) | An independent netlink subscriber confirms 100 immediate execs and Arx attributes 100/100 with zero overflow or drops | `bash lab/ephemeral-exec-lab.sh` · `ARX_LIMA_VICTIM=arx-deb13` |
| **Maintenance memory** (Lima) | Real APT/dpkg helpers start in a sibling slice; a controlled 640 MiB helper is OOM-killed without killing Arx | `ARX_LIMA_VICTIM=arx-deb13 bash lab/maintenance-lab.sh` |
| **Self-protection on a host** (CI) | The real `.deb` on the machine itself (not in a container), `arx protect on` and a restart of arx-gate: the authenticator secrets stay guarded in the kernel and pinned, Arx is never refused its own files, killing the guard is refused and recorded, `arx doctor` is ✓ in `gate_secrets` and `self`, and the new log lines are sealed (`arx log verify`). It installs and removes Arx: only on a throwaway machine. In CI it has a runner of its own, and `lab/host-watch.sh` checks that the runner's own processes keep running and stay online | `sudo ARX_LAB_HOST=yes bash lab/protect-host-lab.sh` |
| **Gate restarts** (Lima) | 20 restarts of arx-gate while `sudo` and `cat /etc/shadow` keep opening files the gate holds, and 5 off→on cycles: none hangs. The kernel order it relies on: `sudo python3 lab/fanotify-order.py` | `bash lab/gate-restart-lab.sh` · `ARX_LIMA_VICTIM=cobk-d13` |
| **Gate upgrade from 0.1.1.1** (Lima) | The v0.1.1.1 release package upgraded to this tree's while files the old gate holds keep being opened: the preinst stops the old gate cleanly, nothing is left waiting | `bash lab/gate-upgrade-lab.sh` · `ARX_LIMA_VICTIM=cobk-d13` |
| **Going back to 0.1.1.1** (Lima) | One VM with the bpf LSM: this tree as 0.1.2rc90 with the authenticator secrets held by the gate; the account's downgrade permit puts them back into `secrets.json` (0600); a real `apt install` of the published 0.1.1.1 package, and the account's code works there | `bash lab/totp-downgrade-lab.sh` |
| **Exports and buttons** (Lima) | rsyslog over UDP, TCP and TLS, a signed HTTPS webhook, SMTP with TLS, a fake Telegram with buttons, node_exporter; a receiver restart loses nothing | `bash lab/export-lab.sh` |
| **Wazuh and CrowdSec** (CI) | Arx's rules in a real Wazuh manager (`wazuh-logtest`); a real CrowdSec as bouncer and watcher | `python3 lab/wazuh/check.py` · `python3 lab/crowdsec/check.py` |
| **Ransomware false positives** | What a server does every day with its data, with the baits in place: backups, copies, archives. No process stopped, no alert | `ARX_HOST="-F cfg server" bash lab/ransom-fp-lab.sh` |
| **Doctor** (Lima) | A healthy host is all ✓; each real fault (auditd stopped, rules deleted, service stopped, table deleted, a file of Arx altered…) shows in its own check with a fix | `ARX_LIMA_VICTIM=arx-victim bash lab/doctor-lab.sh` |
| **Chaos** (Lima) | Arx in `--enforce` under each fault (auditd down, dpkg locked, model and webhook down, clock jump, disk full): the service stays up, no traceback, `arx status` answers | `bash lab/chaos-lab.sh` |
| **Field** (CI) | A self-hoster's Docker server: install, learn and seal with containers running, then hours of ordinary activity with zero false alerts; the same inside an unprivileged LXD container | `bash lab/field-lab.sh` · `bash lab/field-lxc.sh` |
| **Costs at rest** (Lima) | Idle CPU, maintenance scopes and journal lines; CPU per thread and a cProfile of the sweep; memory over hours; event latency | `bash lab/idle-budget-lab.sh` · `bash lab/cpu-profile-lab.sh` · `bash lab/soak-memory.sh` · `bash lab/m5-latency-lab.sh` · `bash lab/observe-latency-lab.sh` · `bash lab/seen-ports-lab.sh` · `bash lab/scope-loglevel-lab.sh` |
| **Resolver and unit** (CI) | A DNS resolver that never answers never holds a thread of Arx; what only shows inside Arx's own systemd unit | `sudo python3 lab/lim-varios/dns_lab.py <repo>` · `sudo python3 lab/lim-varios/unit_lab.py <repo>` |
| **What the gate knows of Arx's units** (CI) | At rest the gate asks systemd three small questions and reads nothing whole; every start, stop, crash, drop-in, reload and re-exec of systemd is known on the next turn | `sudo python3 lab/lim-varios/gate_units_lab.py <repo>` |
| **Samba inside smbd** (CI) | On a real kernel with Samba: the kernel loads the probes, refused passwords count for the address that sent them, and only smbd's own refusals count | `sudo python3 lab/lim-varios/smbprobe_lab.py <repo>` |
| **execcaps** | Every citation of `execcaps_data.EVIDENCE` is still in the program's own documentation | `python3 lab/execcaps/verify.py` |

## Running

Each lab says at its top what it needs (Docker, a Lima VM by name, root on a disposable server) and how to run it.
The CI runs the chain lab, Wazuh and CrowdSec on every push; the systemd lab and the resolver and unit labs on every tag and on
`feat/` and `release/` branches; the field labs on their own branches (`lab/**`, `stress/**`).
