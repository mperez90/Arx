# Arx v0.1.0rc1

First release candidate of Arx 0.1.0. It adds the new detection layer of 0.1.0: containers, malicious execution,
persistence, authentication beyond SSH and faster network alerts. The operator AI, tamper resistance, RPM support,
the web console and the integrations follow in the next candidates. This is a prerelease: `install.sh` keeps
installing v0.0.9.2.

## Highlights

### Containers
- One classifier for Docker, Podman (rootful and rootless), containerd/CRI, CRI-O, nerdctl, LXC/Incus and
  systemd-nspawn. When Arx itself runs inside a container, that container is its host.
- In a user's delegated cgroup subtree, a name alone is not enough: a container must have its own user and mount
  namespaces and another root. Naming a scope `docker-<id>.scope` does not hide a process from Arx.
- Programs that came in the image are learned per image, not compared with the host's packages. A new image is an
  informational notice; what it runs in its first 15 minutes is learned.
- Drift: running a program that was not in the image (written to the container's writable layer, or run from a
  writable volume, bind mount, emptyDir or tmpfs) is reported, also for processes that end before the next sweep.
  From a temporary directory or with a known miner name it is critical.
- Response: a copy of the program is kept as evidence and nothing is deleted. A critical drift freezes the whole
  container (like `docker pause`, reversible); in Kubernetes the process is suspended and the container's network
  is cut. A process is never moved out of its container.
- Connections are read per network namespace, so a reverse shell inside a bridged container is seen and its channel
  is cut in `FORWARD`.

### Malicious execution
- Reverse shells are recognised by behaviour, whatever the interpreter: standard input and output on an outbound
  socket, or a terminal relay over one. Packaged remote-session agents (AWS SSM, Teleport) are not flagged.
- Programs running from memory (`memfd`) or from a deleted file; processes attaching to others with `ptrace`
  (with auditd).
- Web shells: a new script written by the web server into its own document root. With a web shell signature it is
  critical; in an upload directory it is high. Either way it is moved to quarantine (`arx restore` puts it back).
- Cryptominers by name or by command line. Sustained CPU alone is only a notice you can accept.
- Every containment is per process: a finding never extends to a shared program (a shell, an interpreter, a system
  daemon).

### Persistence and privileges
- Thirteen new watched groups: motd, PAM, udev, kernel module loading, at/anacron, `sshd_config`, NSS, initramfs,
  systemd user units, user shell start-up files, hosts and more.
- New SGID binaries and file capabilities (`setcap cap_setuid+ep python3` is a root backdoor without a SUID bit).
- Kernel modules: a new out-of-tree or unsigned module, or one hidden from the module list, is critical.

### Authentication
- SSH brute force on key-only servers (invalid users, pre-authentication disconnects, rejected keys).
- Failed `sudo` and `su`, read from the journal and only from the real binaries.
- Brute force against web basic authentication (401), vsftpd and Samba (JSON audit).

### Faster alerts
- New UDP listeners are seen within 2 seconds, like TCP.
- An outbound connection cut by a service's learned profile is reported within 2 seconds.

### Day to day
- `arx undo` lists everything Arx did on its own and undoes an incident with all its actions.
- `arx setup --answers` and `--word-stdin` for unattended installs.
- `arx learn --auto` uses a calendar timer and reports if it stalls; one number of learning days.
- The safety brake is per class and per origin (40 per hour overall), so it cannot be exhausted with cheap actions.

## Upgrading from 0.0.9.2

- Detections that are new in 0.1.0 adopt what is already running or present once, with a single notice. This
  covers programs running with their file deleted, drift in containers, kernel modules, SGID binaries and file
  capabilities. Nothing is suspended because Arx was upgraded. Anything critical (from `/tmp`, a known miner,
  memory-only programs) is never adopted.
- Restores and quarantine never follow links a user could have placed.

## Known limitations

- Execution inside containers is checked against the writable layer and the writable mounts. If the storage driver
  does not expose a readable writable layer (btrfs, zfs, fuse-overlayfs), new programs in such images are reported
  one level higher instead.
- PostgreSQL and MySQL authentication failures are not read: by default they do not log the client address.
- A script that already existed in a web root and is modified does not trigger the web shell check (integrity
  monitoring covers watched paths).
- Field testing on VPSs (Ubuntu, Debian, Rocky) is scheduled for the final release; this candidate passed the CI
  matrix (Python 3.10-3.14), the Docker, systemd and container labs, and the local VM labs.
