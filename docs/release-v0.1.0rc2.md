# Arx v0.1.0rc2

Second release candidate of Arx 0.1.0. On top of rc1's detection layer it brings the AI operator, tamper resistance
(an external witness and a sealed incident log), prevention before a program runs, and support for the Red Hat family
(RHEL, Rocky, Alma, Fedora, Amazon Linux) with signed APT and dnf repositories. The web console and the integrations
follow in the next candidates. This is a prerelease: `install.sh` keeps installing v0.0.9.2.

## Highlights

### The AI operator
- Every incident gets a structured verdict: what it is, what to do and why. The **certainty is computed by code**
  from what the detection proves and the trustworthy facts the model cites; the model's own confidence weighs little,
  and text an attacker could write (process names, paths, log lines) never raises it.
- Before deciding, it investigates with read-only tools: process tree, connections, file and package origin,
  sessions, recent logins and the history of the same behaviour.
- **Shadow mode by default:** it decides and records what it would have done while Arx acts as always. After some
  days, `arx ai` shows its record and precision and offers to let it act; it never does so on its own.
- Autonomy levels 0-3 per severity, with scope limits: anything irreversible only for critical findings with
  certainty of 85 or more; never root, the last administrator account, the SSH port, PID 1 or Arx itself.
- Everything it does on its own can be undone, and Arx remembers what you undid by behaviour fingerprint: the same
  behaviour coming back is reported, not acted on again.
- Real token accounting as each provider charges it, a cheap model to classify and a strong one to decide, a daily
  soft cap (above it only low and medium findings skip the model), and an alert on unusual spending.
- Optional anonymisation of account names, the host name and internal addresses before anything reaches the model.
- The chat (Telegram and terminal) knows the server's state and can look things up; whatever it reads goes to the
  model marked as data, not as instructions.

### Tamper resistance
- **Sealed incident log:** every line is chained and sealed with a key that moves forward every hour and is then
  forgotten. `arx log verify` checks it; `arx log anchor` gives you the key to keep somewhere else.
- **External witness:** another host (`arx witness install`, no root) receives a signed heartbeat every minute
  and the incident log as it is written. It alerts if the server goes silent, Arx stops without notice, the guard
  stops sweeping or the log chain breaks. A dead-man URL (healthchecks.io, Uptime Kuma…) is also supported.
- Declared maintenance pauses (with your word, at most 24 hours) so a planned stop is not an alarm.

### Prevention before a program runs
- **`arx-gate`**, a separate service, is asked by the kernel before each program runs from writable places (the
  shared tmpfs, `/tmp`, `/var/tmp`) and in containers of images you mark as immutable. In prevent mode a service or
  a container cannot run a file from those places unless you allowed it; known malicious hashes are denied anywhere
  it watches.
- It never marks system binaries, runs without a CPU cap and fails open in three ways. A storm of denials puts it
  back to observing by itself.
- It also records who opens the sensitive files (`/etc/shadow`, sudoers, SSH and cloud keys); the guard itself no
  longer holds those opens.
- `arx proposals` offers `NoExecPaths` for exposed services Arx has observed: the kernel's own block, reversible.

### Red Hat family
- Native reading of the rpm database (`rpmdb.sqlite`): file integrity against the package, signed origin by the
  keys of your enabled repositories, and the official copy of a package fetched and verified with `rpmkeys`.
- dnf, dnf5, PackageKit and rpm transactions are recognised (including the rpm audit plugin), so updates do not
  raise alarms; a process merely named like a package manager does not get that trust.
- **SELinux:** what Arx restores from its vault comes back with its owner, mode and SELinux label, in one atomic
  step. Weakening SELinux or AppArmor (`setenforce 0`, permissive domains, `aa-complain`, unloading profiles) is
  reported; `arx doctor` shows the mode and any denial for Arx itself.
- auditd rules are also written to `/etc/audit/rules.d/50-arx.rules`, so they survive an auditd restart and
  immutable mode (`-e 2`).
- Packages: `arx.noarch.rpm` (`dnf install`), and `install.sh` picks dnf on these systems.
- **Signed repositories:** `packaging/build-repos.sh` builds an APT repository (signed `InRelease`) and a dnf
  repository (signed packages and `repomd.xml`), and verifies itself.

## Upgrading from rc1

- In-place upgrade with `apt install ./arx_all.deb` (or `dnf install ./arx.noarch.rpm`). `arx-gate.service` is
  installed and started with the upgrade; exec prevention stays off until `arx gate on`.
- The AI operator starts in shadow mode. Without a model configured, nothing changes.

## Known limitations

- The gate is not a sandbox: an interpreter reading a script (`sh /tmp/x.sh`) or a library loaded with `LD_PRELOAD`
  is not an exec of that file (other sensors watch those).
- The signing key and hosting of the public repositories are being set up; until then, packages are on the GitHub
  release with checksums and build provenance (`gh attestation verify`).
- Field testing on VPSs (Ubuntu, Debian, Rocky) is scheduled for the final release; this candidate passed the CI
  matrix (Python 3.10-3.14 and Rocky 9, Alma 10, Fedora and Amazon Linux 2023 containers), the Docker, systemd,
  operator, witness, gate, RPM and repository labs, and the local VM labs.
