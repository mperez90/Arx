# Arx v0.0.9.2

Arx 0.0.9.2 fixes three problems that our CI labs found right after 0.0.9.1 was published. We recommend it for
everyone, and especially if Arx runs inside a privileged container (Docker `--privileged` or a privileged LXC
container), where opening a sensitive file such as `/etc/shadow` could hang. Nothing else changes: same features,
same settings, same systemd units.

## Fixes

- **In a privileged container, opening a sensitive file could hang.** This only happens where the kernel offers
  fanotify but not the process connector, which in practice means privileged Docker or LXC containers. There Arx
  stops its exec capture as it starts and starts its watch on sensitive files right after, and the new watch could
  get the same file descriptor number as the old one. The old watch's reader, not yet finished, could then take a
  permission request meant for the new watch and leave it unanswered.
  - From then on, one process opening a watched file (`/etc/shadow`, `/etc/sudoers`, SSH host keys, for example
    from `sudo`, a login or Arx's own sweep) was left waiting until the next process opened one: 35-77 seconds in
    our lab. When that wait was Arx's own sweep, detection was delayed too. It lasted until Arx was restarted.
  - It happened on some starts, not all: 5 of 9 in our lab. It also happens in 0.0.9.
  - Now a stopped watch keeps its descriptor number until its reader has finished, and the reader checks that the
    watch is still its own before reading. With the fix, 20 of 20 instrumented starts in our lab had their first
    sweep in 2-5 seconds.
  - Servers, VMs and unprivileged containers are not affected: on the first two the kernel offers the process
    connector, and in unprivileged containers it does not offer fanotify.
- **A port scan is caught within 30 seconds again.** Arx reads the kernel's scan tracker on every sweep, every 30
  seconds, over netlink and without starting any program, and answers the scan in that same sweep. Since 0.0.9 it
  read it once a minute, during a sweep, so the answer could take up to about 90 seconds.
- **Without systemd, SSH proposals are applied again.** On a host or container without systemd, newer OpenSSH
  renames its listening process (`sshd: /usr/sbin/sshd -D [listener] …`). Arx did not recognize that name, so
  `arx proposals apply` for an SSH setting could not reload sshd and left the setting as it was. Arx now recognizes
  it. A session process (`sshd: user [priv]`, `sshd-session`) still
  never receives the reload, and the executable and the process start time are still checked. Hosts with systemd
  were never affected.

## Performance

Measured the same way as for 0.0.9.1 (the whole `arx.service`, helpers included), on our two pilot servers after
upgrading them from 0.0.9.1:

| Where | Idle CPU (% of one core), 0.0.9.2, 30 min | 0.0.9.1, 27 h |
|---|---|---|
| Ubuntu 24.04 VPS, `--enforce` | 0.351 | 0.342 |
| Debian 13 VPS, observe | 0.243 | 0.238 |

- 30 minutes is a short window: read it as "no visible change", not as a new long-run figure. Reading the scan
  tracker on every sweep adds one netlink read every 30 seconds.
- Memory: 41-48 MB resident.
- In that time: no restart, no traceback in the journal and no alert of medium severity or higher.

## Upgrading

- From 0.0.9.1: install the package. The service restarts in the same mode with its baseline, findings and
  containment; there is nothing to configure.
- From 0.0.9: the same, and the [0.0.9.1 notes](https://github.com/mperez90/Arx/releases/tag/v0.0.9.1) apply
  too (new unit resource settings on upgrade, unless you edited a unit).

## Tested

The unit suite on Python 3.10-3.14, our CI labs (Docker, with and without systemd) and an upgrade from
0.0.9.1 on Ubuntu 24.04 and Debian 13 servers (amd64). The field and saturation labs in the 0.0.9.1 notes were not
repeated for this patch.
