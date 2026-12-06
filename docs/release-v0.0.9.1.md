# Arx v0.0.9.1

Arx 0.0.9.1 makes Core easier to live with, cheaper to run and harder to blind. Alerts now explain themselves,
related findings arrive as one incident, learning knows when it is done, and a known administrator key from a new
place is no longer treated as an intruder. Arx reacts to events instead of polling every 30 seconds, so a change to
critical configuration is seen within seconds, and a listener that opens and closes between two sweeps no longer goes
unseen. Idle CPU is **0.24-0.34 % of one core** on our pilot servers, from about 0.7 % in 0.0.9. A Docker host no
longer gets high alerts for its own deployments. And flooding the server no longer blinds Arx without anyone knowing:
Arx says when it is losing events and who is causing it. With `--enforce` it slows that source down.
`arx doctor` tells you, in one command, whether Arx is really protecting the server.

Everything here was tested on real Ubuntu 24.04 and Debian 13 servers in three pilots with scripted attacks:
24 hours of in-place upgrades, then two 12-hour runs. It was then measured for 27 hours of ordinary use, with no
false high or critical alert and no restart. It also ran in our field lab (Docker hosts on Ubuntu 22.04, 24.04 and
arm64, and an unprivileged LXC container) and in a saturation lab that pushes the host to its limits.

## Highlights

- **Hard to blind by exhausting the server.** Our saturation lab ran CPU, memory, disk, process-count and exec-storm
  pressure, in containers and as an unprivileged user. Arx stayed up through all of it and caught every planted
  threat, typically within 3 seconds.
  - Arx now gets more CPU and disk priority than an ordinary service. It keeps a 64 MB memory reserve and is almost
    the last process the kernel or systemd-oomd will kill. Its ceiling is unchanged (half a core, 512 MB), so it
    can never take the server for itself.
  - **If any sensor loses events, Arx raises a high alert.** In normal use no sensor loses a single one: 27 hours
    of normal use on two servers, about 46,000 programs each, lost none. The alert says which sensors lost events,
    how many, and who was using the CPU at that moment.
  - **Sustained kernel pressure (PSI) on CPU, memory or disk gets a medium alert.** It names who is using each
    resource.
  - **With `--enforce`, the source of a flood is slowed down, not killed.** That source can be an unprivileged
    user (all their sessions), a container or a transient unit. It is limited to 20 % of one core for 30 minutes
    with a runtime systemd property. The limit expires by itself, `arx unblock` lifts it, and a reboot clears it.
    - Arx never slows down a system service, root or an administrator (sudo, admin or wheel); those floods are only
      reported.
    - Slowing down has its own hourly limit, so an attacker cannot use up Arx's general safety brake with cheap
      actions first.
  - Unit changes like these reach existing installations on upgrade, unless you edited the unit (see Upgrading).
- **Alerts that explain themselves, and `arx explain`.** Every high or critical alert says what changed
  (a redacted diff), who changed it (process, package or login session, when auditd can tell), why it matters
  and the exact command to accept, revert or authorize it. `sudo arx explain <id>` shows the whole story of an
  incident: evidence, the model's analysis and verdict, actions taken, related incidents (same file or within
  ±5 minutes) and that finding's history. `--json` for machines. It only reads.
- **One incident per cause.** Findings with a common cause, such as a package upgrade or one login session,
  are grouped and sent as one alert. Several quick changes to the same critical file within a minute are one
  incident: an immediate alert, and one more when the burst ends if it got worse.
- **Learning that knows when it is done.** `sudo arx learn --auto` takes a sample every hour and seals the
  baseline by itself once it is mature and at least `--days` days old (3 by default).
  - If you already ran `arx service install`, the service waits for that seal and then starts guarding.
  - Mature means the samples span 24 hours, cover every part of the day, and the last three added nothing new.
    `arx status` shows how mature the baseline is.
  - While it matures, services that a verified package installs are adopted; nothing else is.
  - `arx learn --cancel` stops it without sealing.
- **Your own key from a new place is not an intruder.** A login from an origin Arx has not seen, with an SSH
  key or a CA certificate that the sealed `authorized_keys` (or the sealed `TrustedUserCAKeys`) already
  authorizes, is recorded as low, with the key's fingerprint, and shows in the daily summary. An unknown or
  newly added key, a password, or a log line Arx cannot read in full is still high.
- **Events instead of polling.**
  - A change in a watched configuration path wakes Arx at once (inotify).
  - The regular sweep is now a light check every 30 seconds, with a full sweep every 5 minutes as a safety net,
    and only when the event watchers are healthy.
  - SSH logins are followed with one long-lived `journalctl -f`.
  - Arx reads its own nftables sets over netlink instead of starting `nft`.
- **A listener that hides between sweeps is seen.** Every 2 seconds Arx asks the kernel for listening TCP sockets
  (sock_diag, what `ss` uses, filtered in the kernel). A port that opens and closes between two sweeps is reported
  with the process that owned it, even when that process was already running and started nothing new. In our
  pilots and labs, a bind shell open for only 3 seconds was reported within 0.3-12 seconds.
- **Docker deployments are not intrusions.** A port that Docker publishes for a container (`docker-proxy`), or
  that a host-network container opens, is reported as medium, with the container's name and image, and is never
  blocked. Before, it was a high alert, and with `--enforce` the port was blocked, breaking the deployment.
- **auditd keeps Arx's rules.** On every sweep Arx checks that its audit rules are still loaded and puts them
  back if they are not. A restart of auditd, which drops them, is a medium alert. Rules flushed while auditd
  keeps running, or auditd stopped, is a high alert. In one of our pilots a restart had left auditd without the
  rules, silently, for 11 hours.
- **`arx doctor`.** One read-only command checks the service and the age of its last sweep, the process and
  file watchers, auditd and its rules, the isolation of helpers, the baseline, Arx's own integrity, the model,
  the alert channels, the improvement program and the host (clock, disk, nftables, cgroup v2). Each problem
  comes with the command that fixes it. Exit code 0 / 1 / 2 (ok / warnings / failures), for cron or a monitor.
  `--model` and `--send-test` also exercise the model and the channels on purpose.
- **`arx profile`.** `sudo arx profile` measures where the running guard spends its CPU, inside the service and
  without restarting it. It reports by thread, by function and by each program Arx starts (with the function that
  started it). `--seconds N` sets the window; `--last` shows the last report.
- **A manual that walks you through Telegram from zero.** The manual (English and Spanish) now explains every
  `arx setup` question and, step by step, how to install Telegram, create your own bot, connect it, add the
  authenticator app and what each chat command does and answers.
- **Daily summary and quiet hours.** One message a day with what needs your decision first, then incidents,
  adoptions, baseline maturity and Arx's health. Optional quiet hours (`notify.quiet_hours = "22:00-07:00"`)
  hold everything that is not critical and send it as one digest when they end; critical alerts are always
  sent at once.

## Security

- **Capturing a new program never holds it back.** To know which program a short-lived process ran even after it
  exits, Arx uses fanotify. In 0.0.9 it asked the kernel to wait for Arx before letting each program start. On
  Ubuntu 24.04 x64 with kernel 7.0 (azure) that could leave the host unresponsive: 5 of 7 runs with it, 0 of 4
  without. Arx now only listens: it never holds an exec, and the kernel never waits for it. The cost is under Known
  limitations.
- **A reinfection is reported again.** A state finding (a critical file's content, a new SUID binary, a uid 0
  account, a listening port) that a sweep no longer sees is now recorded as gone. If the same thing comes back, even
  byte for byte identical, it is a new incident with its own alert. Before, Arx treated it as the incident it had
  already seen, and only auditd's per-write alert (high) said anything. In our 72-hour pilot, a sudoers grant planted,
  cleaned and planted again 16 hours later raised no critical alert.
- **A deletion is never named as the author of a change.** When auditd says who wrote a critical file, a process
  that deleted it is no longer reported as having written it. Arx also waits a moment (at most 3 seconds) for
  auditd to name the author of a change it has just seen. It never takes an author recorded before the baseline
  was sealed.
- **Signals never reach a reused PID.** Freezing, suspending or stopping a process is now done through a
  pidfd. If the process has exited and its PID was reused, the signal cannot reach the new process.
- **Flushing Arx's firewall table no longer leaves service profiles open for minutes.** If someone deletes Arx's
  nftables table on a host where something is blocked or confined, Arx puts back the blocks first. Until now it did
  not notice that the table had gone, and the sets that cut a watched service's unusual outbound traffic stayed
  missing for up to 5 minutes. They are now rebuilt in the same sweep.
- **A late model verdict on a finding you already accepted or dismissed does not act**, also when you accept
  it while the model is still answering.
- **SSH login lines count only if an sshd binary wrote them** (journald's `_EXE`), so a local program named
  `sshd` cannot forge an access.

## Fixes

- **A `systemctl restart` of Arx is not "Arx stopped".** After an update of Python, needrestart restarts Arx. That
  raised a critical "Arx stopped" alert on every such update. Arx now tells a restart (medium, nothing sent) from a
  real stop (still critical).
- **Installing the service before the baseline is sealed no longer leaves it restarting in a loop.** Before,
  `arx guard` exited without a sealed baseline. systemd retried it every 10 seconds until it gave up, and every
  failure raised a critical "Arx failure" alert. Then the revive timer started the cycle again every 15 minutes.
  Now the service is installed but waits, and sealing the baseline (by hand or by `--auto`) starts it.
  Reinstalling the service keeps what `learn --auto` sealed.
- **Holding back a service just updated from an unverified source is medium, not high.** The hold itself is
  unchanged.
- **A model analysis no longer delays the sweep.** The model is asked in its own thread: a three-minute answer
  does not hold up any detection.
- **Containment lifted after a verified update is lifted even if its record is missing.** A program confined
  for an untrusted update is released once the installed version is verified, also when the original finding
  was lost or its time window had passed. In the pilot, three such confinements stayed in place and kept Arx
  busier than it should have been.
- **Arx's own nftables changes no longer force a re-read of the kernel ruleset.**
- **Arx's egress-learning sets no longer grow on a busy host.** Entries for services that had exited could
  not be removed (`nft` cannot name a control group that no longer exists). They stayed until they expired
  after a day, and Arx's CPU grew with them, because each failed removal was retried one entry at a time. This
  also happens in 0.0.9. They are now removed over netlink, and every learned entry expires after an hour.
  In the pilot, this doubled CPU within a few hours on both servers.
- **Listening-socket owners are refreshed at once** when a new process takes over a socket.
- **An upgrade that starts watching new config groups adopts what is already in them** (one notice, no
  alert per file).
- A directory that starts being watched reports what it already contains (for example a drop-in in a new
  `*.d` directory).
- Each watched file is also tracked by inode, so a hard link cannot hide a change.
- `arx learn --cancel` on its own cancels automatic learning (it used to take a sample).
- **Lost your phone? `arx setup` gives you a new authenticator key.** With control from Telegram enabled, setup
  asks whether to keep the key already in your authenticator app; answering `n` creates and shows a new one, and
  the old one stops working. Before, the key was shown only once.
- **Installing the service again replaces a mode chosen from Telegram.** A `/mode` sent earlier from the chat
  kept overriding `arx service install [--enforce]` without saying so. What you ask for on the server now wins,
  and Arx says so.
- `arx doctor` reports a deleted canary as a warning with its path. It used to report the audit rules as broken and
  suggest a restart, which could not fix it.
- **Installing a service with apt no longer raises a high alert for its enable link.** When a package enables its
  own unit while it installs (`apt install nginx` creates `multi-user.target.wants/nginx.service`), the link is now
  taken as part of the package update. All of this must hold: the link points to a unit of the same name from a
  package of a signed repository, intact; the unit's `[Install]` section asks for exactly that target; and the link
  was created during that package's dpkg run. Enabling a unit by hand later is still a high alert. This also
  happened in 0.0.9.
- **A service that daemonizes no longer gets its port blocked by a timing accident.** nginx, for example, opens its
  port, forks and lets the first process exit. If Arx checked the port at that exact moment, the process that had
  just exited counted as unproven and the port of a freshly installed, verified nginx was blocked. A listener that
  is gone no longer counts; if none is left, the decision waits for the next sweep.

## Performance

The figures cover the whole `arx.service`, helpers included, measured the same way as for 0.0.9.

| Where | Idle CPU (% of one core) | 0.0.9 |
|---|---|---|
| Ubuntu 24.04 VPS, `--enforce`, 27 h of ordinary use | 0.342 | 0.74 |
| Debian 13 VPS, observe, 27 h of ordinary use | 0.238 | 0.68 |
| Field lab, Docker host, Ubuntu 24.04 x64, 4 h | 0.182 | lost the runner |
| Field lab, Docker host, Ubuntu 22.04, 4 h | 0.483 | 0.597 |
| Field lab, Docker host, Ubuntu 24.04 arm64, 4 h | 0.315 | — |
| Field lab, unprivileged LXC container, 4 h | 0.119 | 0.066 |

- CPU stays flat over time: it does not grow with the history Arx keeps.
- Detection of a critical configuration change: a few seconds (2.2 s median in our pilots), from up to 30 s.
- Memory: 37-58 MB resident, flat (field lab and pilots). The control group of `arx.service` can show up to
  about 95 MB, because it also counts file cache that the kernel reclaims.
- In an unprivileged LXC container Arx now uses more than in 0.0.9 (0.119 % against 0.066 % of one core). It is
  still very little; we are looking into it.
- Under load (saturation lab, Ubuntu 24.04 on amd64 and arm64, observe and `--enforce`):
  - With the CPU or the disk saturated by containers, Arx used 0.3-1.0 % of one core.
  - An exec storm of about 300-330 new programs per second puts Arx at its ceiling: 46 % of one core. It still saw
    them all.
  - Everything at once: 21-23 %.
  - In 27 of the 28 phases no sensor lost a single event. In the other, one event was lost, and Arx raised a high
    alert naming the source.
  - Arx never restarted, and the planted controls were detected within 0-3 seconds (a sudoers grant) and 3-9
    seconds (a 3-second listener).

## Upgrading

- From 0.0.9: install the package; the service restarts in the same mode with its baseline, findings and
  containment.
  - Findings already open are kept. Ones that are no longer present are marked gone at the first full sweep, so
    if they come back they are reported again.
- Arx's systemd units are rewritten with the new resource settings on upgrade, but only if they are still exactly
  as Arx sealed them. If you edited one, Arx leaves it alone and says so; `sudo arx service install` rewrites it.
- `arx learn --auto` is optional; sealing by hand works as before.

## Known limitations

- **A program that a service starts and that exits very quickly may be reported with less detail.** Arx learns of
  each new program from the kernel's process connector and from fanotify, which no longer holds the program back
  (see Security).
  - If the process exits before Arx reads its notice, Arx keeps its executable, unit and parent, when `/proc` still
    answers.
  - If `/proc` no longer answers, Arx still keeps it when the same process ran another program just before (a
    script that `exec`s its payload, for example). Otherwise nothing is kept, as before 0.0.9.
- **Without systemd, applying an SSH proposal does not take effect.** On a host or container without systemd,
  `arx proposals apply` for an SSH setting cannot reload sshd (newer OpenSSH renames its listening process and Arx
  does not recognize it), so it leaves the setting exactly as it was and says so. Nothing is weakened. Hosts with
  systemd are not affected. Fixed in the next version.
- **A flood that Arx cannot slow down can still make it lose events.** Examples are a system service, root or an
  administrator, or a host with many more cores than Arx's half a core. Arx says so (high), with who is using the
  CPU, and keeps working with what it still sees.
- **A burst that gets worse is fully reported when it ends.** Within one minute of quick changes to the same
  file, the first alert is immediate; if the content then becomes more dangerous, that is reported when the
  burst closes (up to 60 seconds later).
- **A state file flipping between two contents is reported on every flip** if the flips are more than a
  minute apart.
- **Authorship needs a working audit backend.** Attributing a change to who made it relies on auditd's file
  watches, which some virtualized guests and containers do not deliver. Detection works without it.
- **Containers: Docker only, and ports only.** Podman, rootless Docker and Kubernetes are treated like any other
  process. A program inside a container that Arx did not see while learning is listed as a new executable, with its
  path inside the container (low under system directories, medium elsewhere). Learn while your usual containers are
  running; `arx learn --auto` helps because it samples for days.
- **Inside a container** (Docker, LXC), the kernel belongs to the host, which limits what Arx can watch:
  - auditd cannot run there;
  - processes are checked on each sweep instead of followed from the kernel;
  - reads of sensitive files are not watched.

  Changes to configuration are still detected, and `arx doctor` lists what is missing.
- **Without journald**, Arx still reads `/var/log/auth.log` for brute force and log tampering, but never learns
  a login from a file.
- Platforms tested with this release: Ubuntu 24.04 and Debian 13 on amd64 (pilots and VMs), Ubuntu 22.04,
  Ubuntu 24.04 on amd64 and arm64, and an unprivileged LXC container (field lab).
