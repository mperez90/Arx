# Arx (0.1.2): stopping Arx's units from the package scripts (deb preinst and prerm, rpm pre and preun). Inlined by
# build-deb.sh and build-rpm.sh in place of their placeholder line: POSIX sh, no percent sign, no backquote.
# systemctl stop exits 0 also when a process refused the stop and keeps running (systemd gives up and calls the
# unit stopped): what counts is what is left, never that exit code.

# arx_unit_gone UNIT [CGROUP]: 0 if systemd does not have it running, it has no main process and nothing is left in its
# cgroup (nor in the cgroups below it); what cannot be read does not count as stopped. Its cgroup: the one systemd says
# (ControlGroup; once stopped it says nothing, so arx_stop_unit passes the one it read before), and the places a unit of
# Arx lives in (its own arx.slice, or system.slice when installed before it), on cgroup v2 and on the hybrid tree
arx_unit_gone() {
  arx_show=$(systemctl show -p ActiveState -p MainPID -p ControlGroup "$1" 2>/dev/null) || return 1
  arx_st=$(echo "$arx_show" | sed -n 's/^ActiveState=//p')
  arx_mp=$(echo "$arx_show" | sed -n 's/^MainPID=//p')
  arx_cg=${2:-$(echo "$arx_show" | sed -n 's/^ControlGroup=//p')}
  case "$arx_st" in active|activating|reloading|deactivating|"") return 1 ;; esac
  [ "$arx_mp" = 0 ] || return 1
  arx_cg=${arx_cg#/}
  for arx_d in ${arx_cg:+"/sys/fs/cgroup/$arx_cg" "/sys/fs/cgroup/unified/$arx_cg" "/sys/fs/cgroup/systemd/$arx_cg"} \
      "/sys/fs/cgroup/arx.slice/$1" "/sys/fs/cgroup/system.slice/$1" \
      "/sys/fs/cgroup/unified/arx.slice/$1" "/sys/fs/cgroup/unified/system.slice/$1" \
      "/sys/fs/cgroup/systemd/arx.slice/$1" "/sys/fs/cgroup/systemd/system.slice/$1"; do
    [ -d "$arx_d" ] || continue
    if [ -n "$(find "$arx_d" -name cgroup.procs -exec cat {} + 2>/dev/null)" ]; then
      return 1
    fi
  done
  return 0
}

# arx_cancel_maint_jobs: the jobs still queued of Arx's maintenance scopes (BindsTo= the guardian): with one of them
# queued, systemd refuses at once as destructive a transaction that stops the guardian. Cancelled: the scope is the
# guardian's own work and stops with it
arx_cancel_maint_jobs() {
  arx_jobs=$(systemctl list-jobs --no-legend 2>/dev/null | awk '$2 ~ /^arx-maint-.*[.]scope$/ {print $1}') || arx_jobs=""
  [ -z "$arx_jobs" ] || systemctl cancel $arx_jobs 2>/dev/null || true
}

# arx_stop_unit UNIT: stop it and say whether it really stopped. Under self-protection the unit refuses a manual stop
# (RefuseManualStop=yes, its drop-in), and the drop-in is never removed for this: the stop goes through a dependency, a
# transient unit that conflicts with it (systemd stops it as for any conflict, ExecStop and ExecStopPost included), and
# the running process decides as always (the package's window, vouched by the gate). Bounded in time.
arx_stop_unit() {
  arx_to=""; command -v timeout >/dev/null 2>&1 && arx_to="timeout -k 5 330"
  # its cgroup, before stopping it: afterwards systemd no longer says it, and a process that refused stays there
  arx_stop_cg=$(systemctl show -p ControlGroup --value "$1" 2>/dev/null) || arx_stop_cg=""
  if [ "$(systemctl show -p RefuseManualStop --value "$1" 2>/dev/null)" = yes ] && command -v systemd-run >/dev/null 2>&1
  then
    # A job of a unit bound to it (one of its maintenance scopes, BindsTo=) can be queued right then: systemd refuses the
    # transaction at once as destructive. That job ends in a moment: a refusal that came at once is tried again, a few
    # times, while the unit is still there (one that took its time is the unit's own answer)
    arx_try=0
    while :; do
      arx_cancel_maint_jobs
      arx_try=$((arx_try + 1)); arx_t0=$(cut -d. -f1 /proc/uptime 2>/dev/null || echo 0); arx_rc=0
      $arx_to systemd-run --quiet --wait --collect --unit="arx-pkg-stop-$$-$(echo "$1" | tr '.@' '--')" -p Type=oneshot \
        -p DefaultDependencies=no -p Conflicts="$1" -p After="$1" /bin/true 2>/dev/null || arx_rc=$?
      [ "$arx_rc" = 0 ] && break
      [ $(( $(cut -d. -f1 /proc/uptime 2>/dev/null || echo 0) - arx_t0 )) -ge 3 ] && break
      if [ "$arx_try" -ge 6 ]; then
        echo "arx: systemd refused at once, $arx_try times, the transaction that stops $1 (a job of a unit bound to it was queued)" >&2
        break
      fi
      arx_unit_gone "$1" "$arx_stop_cg" && break
      sleep 1
    done
  else
    $arx_to systemctl stop "$1" 2>/dev/null || true
  fi
  arx_unit_gone "$1" "$arx_stop_cg"
}
# Between the stop of the guardian and the one of the gate: the gate goes over who holds the set that guards the code
# secrets every 2 s, and two of its rounds give it time to know that the guardian left, whatever version is running. Then
# it leaves that set free for the gate that comes after. Without a set, or with the gate already stopped, no wait
arx_gate_settled() {
  [ "$(systemctl show -p ActiveState --value arx-gate.service 2>/dev/null)" = active ] || return 0
  for arx_set in /sys/fs/bpf/arx-sec-* /sys/fs/bpf/progs/who; do
    [ -e "$arx_set" ] || continue
    sleep 5
    return 0
  done
}

# From 0.1.3rc1 on the gate passes the set on through the guardian that comes after it: it stays in its place until the
# new guardian is registered in the set, and only then does it leave for the new one. So the set is never left without
# someone registered and alive, and each one is judged by the same checks as always
ARX_GATE_FOLLOWS=/run/arx/package-gate-follows
# arx_gate_has_set: 0 if a gate runs and there is a set to pass on
arx_gate_has_set() {
  [ "$(systemctl show -p ActiveState --value arx-gate.service 2>/dev/null)" = active ] || return 1
  for arx_set in /sys/fs/bpf/arx-sec-* /sys/fs/bpf/progs/who; do
    [ -e "$arx_set" ] && return 0
  done
  return 1
}
# arx_tree_opens: 0 once the files of the installed Arx can be replaced from this transaction. The package manager moves
# them one by one: with the first one refused, the package would be left half unpacked. It opens one of them for writing,
# without changing it, and waits a while for an upgrade that is still handing over
arx_tree_opens() {
  arx_n=0
  while :; do
    arx_shut=""
    for arx_f in /usr/lib/arx/arx.pyz /usr/lib/arx/keys/maintainers; do
      [ ! -f "$arx_f" ] || ( : >> "$arx_f" ) 2>/dev/null || arx_shut="$arx_f"
    done
    [ -n "$arx_shut" ] || return 0
    arx_n=$((arx_n + 1))
    [ "$arx_n" -lt 5 ] || break
    if [ "$arx_n" = 1 ]; then sleep 2; else sleep 10; fi
  done
  echo "arx: $arx_shut cannot be replaced yet: nothing was changed. If Arx was upgraded a moment ago, repeat this in five minutes; if it goes on, restart the server and repeat it" >&2
  return 1
}
# arx_gate_waits VERSION: 0 if the gate that runs is one of those (any version after 0.1.2) and there is a set to pass on
arx_gate_waits() {
  case "$1" in ""|0.0.*|0.1.0*|0.1.1*|0.1.2*) return 1 ;; esac
  arx_gate_has_set
}
# arx_registered guardian|gate|gate-runs: the installed Arx waits, with a limit, until that unit runs with one same main
# process and is registered in the set (gate-runs: only that it runs). What is missing goes to stderr. For the guardian,
# 4: it runs, and the gate that is there is not registered itself, so it has no set to pass on.
# arx_registered gate-leaves: 0 if the gate that runs would accept to stop right now (it works it out as the gate does)
arx_registered() {
  arx_to=""; command -v timeout >/dev/null 2>&1 && arx_to="timeout -k 5 150"
  ARX_PKG_SCRIPT=1 $arx_to /usr/bin/arx authorize-upgrade --check "$1"
}
# arx_gate_follow: the gate that stayed gives way to the new one, once the new guardian is registered. The marks go only
# with the new gate registered too. 1: the guardian is not there, and the gate was not asked to leave; 2: the guardian is
# there and the gate stays (it would not accept the stop now, so it was not asked; or it did not leave); 3: it left and the new one is not registered. Each one says on stderr what happened
arx_gate_follow() {
  arx_what=gate
  if [ "$(systemctl show -p ActiveState --value arx-gate.service 2>/dev/null)" = active ]; then
    arx_rc=0; arx_registered guardian || arx_rc=$?
    if [ "$arx_rc" = 4 ]; then
      arx_what=gate-runs
    elif [ "$arx_rc" != 0 ]; then
      echo "arx: the new guardian is not in place yet (above, what is missing): Arx's gate of the version before keeps running, with its protection, until it is" >&2
      return 1
    fi
    if ! arx_registered gate-leaves; then
      echo "arx: the new guardian is running; Arx's gate of the version before stays for now (above, why), with its protection, until the next boot or until it is restarted" >&2
      return 2
    fi
    if ! arx_stop_unit arx-gate.service; then
      echo "arx: the new guardian is running; Arx's gate of the version before did not leave and keeps running" >&2
      return 2
    fi
  fi
  systemctl start arx-gate.service 2>/dev/null || true
  systemctl start arx.service 2>/dev/null || true
  if ! arx_registered "$arx_what"; then
    echo "arx: Arx's gate of the version before left, and the new one is not in place (above, what is missing):  journalctl -u arx-gate" >&2
    return 3
  fi
  rm -f /run/arx/package-upgrade-active "$ARX_GATE_FOLLOWS"
  if [ "$arx_what" != gate ]; then
    echo "arx: the guardian and the gate are the new ones. The code secrets of the accounts were held for an earlier gate; what is left to do:  sudo arx protect status" >&2
  fi
}

# arx_stop_verdict: before stopping anything, what the running guardian will decide when this package asks
# it to stop (the installed Arx works it out the same way it does). 0: it will leave; 3: it will refuse (the reason, with
# the command that allows it, is already on stderr); anything else: it could not be told (the guardian decides)
arx_stop_verdict() {
  # an installed Arx older than 0.1.2 does not know this question: its guardian leaves for a newer version, and for
  # anything else it asks for the permit, which the check of the version already asked
  arx_help=$($T /usr/bin/arx authorize-upgrade --help 2>/dev/null) || arx_help=""
  case "$arx_help" in *upgrade,remove,stop*) ;; *) return 0 ;; esac
  arx_rc=0
  ARX_PKG_SCRIPT=1 $T /usr/bin/arx authorize-upgrade --check stop || arx_rc=$?
  if [ "$arx_rc" = 124 ] || [ "$arx_rc" = 137 ]; then
    if governed; then
      echo "arx: Arx did not say in 20 s whether it would stop for this package, and this server is governed by Arx accounts: refused (fix Arx: systemctl status arx)" >&2
      return 3
    fi
    return 1
  fi
  return "$arx_rc"
}

# B1 (0.1.2): a downgrade to an older Arx, with the permit of an account for THAT version already checked (and used) by
# the script that calls. The older version's own preinst cannot stop a unit that refuses a manual stop, so the
# installed one does it, in order and as an upgrade does: first the guardian and the DNS watch (while the gate is there
# to vouch for this transaction; with the mark that has the older version start its own guardian), then the gate (it
# decides: the permit used by this very transaction, and it seals that it left for it), and only with it gone are the
# self-protection drop-ins of the gate and of the DNS watch removed and systemd reloaded. If something does not
# leave, nothing else is touched and the transaction is refused: dpkg goes on after a failed prerm when the new
# package's prerm accepts «failed-upgrade», so this transaction is also marked, and the installed Arx refuses the older
# version's preinst (or pre) when it asks.
arx_downgrade_dropins="/etc/systemd/system/arx-gate.service.d/50-arx-protect.conf /etc/systemd/system/arx-dnsearly.service.d/50-arx-protect.conf"
# arx_refuse_downgrade MESSAGE: say it, and Arx's gate notes this transaction (its package manager, by pid and start
# time) in its pinned set, where nothing without the gate writes: the older version's preinst asks it and refuses
arx_refuse_downgrade() {
  echo "$1" >&2
  ARX_PKG_SCRIPT=1 $T /usr/bin/arx authorize-upgrade --mark-refused >/dev/null 2>&1 || true
  return 1
}
arx_leave_for_downgrade() {
  arx_to_v=${1:-<version>}
  if ! arx_unit_gone arx.service; then
    arx_rc=0; arx_stop_verdict || arx_rc=$?
    if [ "$arx_rc" = 3 ]; then
      arx_refuse_downgrade "arx: Arx's guardian does not stop for the downgrade to $arx_to_v (the reason is above): nothing was replaced"
      return 1
    fi
    mkdir -p /run/arx
    : > /run/arx/package-upgrade-active
    : > /run/arx/planned-stop
    if ! arx_stop_unit arx.service; then
      rm -f /run/arx/package-upgrade-active /run/arx/planned-stop
      arx_refuse_downgrade "arx: Arx's guardian did not stop for the downgrade to $arx_to_v and keeps running: nothing was replaced"
      return 1
    fi
  fi
  # the DNS watch decides like the guardian (the planned stop of this transaction, with the permit the gate holds): it
  # leaves while the gate is still there to answer for the permit, not after it
  if ! arx_unit_gone arx-dnsearly.service; then
    mkdir -p /run/arx
    : > /run/arx/planned-stop
    if ! arx_stop_unit arx-dnsearly.service; then
      rm -f /run/arx/planned-stop
      # it refused and is still in its cgroup with the unit «failed»: a new instance takes over from it (its lock),
      # with no second watch and no gap, and the unit is coherent again
      systemctl reset-failed arx-dnsearly.service 2>/dev/null || true
      systemctl start arx-dnsearly.service 2>/dev/null || true
      arx_refuse_downgrade "arx: Arx's DNS watch did not stop for the downgrade to $arx_to_v: nothing was replaced"
      return 1
    fi
  fi
  rm -f /run/arx/planned-stop
  if ! arx_unit_gone arx-gate.service && ! arx_stop_unit arx-gate.service; then
    # nothing is replaced: the DNS watch comes back now (the guardian, with the abort-upgrade, by its mark)
    systemctl start arx-dnsearly.service 2>/dev/null || true
    arx_refuse_downgrade "arx: Arx's gate did not leave for the downgrade to $arx_to_v: nothing was replaced. The permit for that version may have expired or was not used by this package manager:  sudo arx authorize-upgrade --to $arx_to_v"
    return 1
  fi
  arx_finish_downgrade "${1:-}" || { arx_refuse_downgrade "arx: nothing was replaced"; return 1; }
}
arx_downgrade_units="/etc/systemd/system/arx-dnsearly.service /etc/systemd/system/arx.slice /etc/systemd/system/arx-txwatch.timer /etc/systemd/system/arx-txwatch.service /etc/systemd/system/arx-codes-scrub.service /etc/systemd/system/arx-tpm-lock.service /etc/systemd/system/arx-early-custody.service"
# the kernel map where Arx writes down what it is about to contain when no file takes it: an older Arx never opens it
arx_intents_map=/sys/fs/bpf/arx-intents
# what the unit that runs early in the boot leaves for the gate when no gate took it
arx_early_pins="/sys/fs/bpf/arx-sec-tpm-half /sys/fs/bpf/arx-sec-tpm-half-prog /sys/fs/bpf/arx-sec-tpm-half-link /sys/fs/bpf/arx-sec-tpm-half-count /sys/fs/bpf/arx-sec-tpm-half-sysctl"
# arx_early_custody_gone: what is in custody is not closed at the next start by a version that is leaving, and what was
# closed that way in this one and no gate took goes too
arx_early_custody_gone() {
  rm -f /var/lib/arx/custody-boot.json /sys/fs/bpf/arx-early-custody/cu_* 2>/dev/null || true
  rmdir /sys/fs/bpf/arx-early-custody 2>/dev/null || true
}
# arx_unseal_units: what this script took out of the system also leaves the list of the units Arx sealed as its own. The
# older version would report each one as removed by someone, and this version, when it comes back, would do the same
# instead of writing it again. Whole or not at all: a new file, and then its name
arx_unseal_units() {
  arx_py=$(command -v python3 || true)
  [ -n "$arx_py" ] && [ -f /var/lib/arx/self.json ] || return 0
  "$arx_py" -I -S -c '
import json, os, sys
p = "/var/lib/arx/self.json"
with open(p, encoding="utf-8") as f:
    had, st = json.load(f), os.fstat(f.fileno())
now = {k: v for k, v in had.items() if k not in sys.argv[1:] or os.path.lexists(k)}
if now != had:
    t = p + ".unseal"
    with os.fdopen(os.open(t, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, st.st_mode & 0o777), "w") as f:
        json.dump(now, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(t, p)
' $arx_downgrade_units 2>/dev/null || true
}
# arx_forget_table: the older version writes Arx's nftables table with its own rules. What Arx noted about the table being
# whole is of the one that leaves, so when it comes back it reads the table as written by another version
arx_forget_table() {
  arx_py=$(command -v python3 || true)
  [ -n "$arx_py" ] && [ -f /var/lib/arx/nft_table.json ] || return 0
  "$arx_py" -I -S -c '
import json, os
p = "/var/lib/arx/nft_table.json"
with open(p, encoding="utf-8") as f:
    had, st = json.load(f), os.fstat(f.fileno())
if had.pop("tag", None) is not None:
    t = p + ".left"
    with os.fdopen(os.open(t, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, st.st_mode & 0o777), "w") as f:
        json.dump(had, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(t, p)
' 2>/dev/null || true
}
# arx_trim_groups VERSION: the baseline without what that older version does not watch (the groups of files added after it,
# and the units and drop-ins this script took out): it would report each of those files as deleted. This version, when it
# comes back, uses the baseline it sealed before leaving, which is whole
arx_trim_groups() {
  arx_py=$(command -v python3 || true)
  [ -n "$arx_py" ] && [ -n "${1:-}" ] && [ -f /var/lib/arx/baseline.json ] || return 0
  # shellcheck disable=SC2086
  "$arx_py" -I -S -c '
import json, os, re, sys
p = "/var/lib/arx/baseline.json"
added = {
    (0, 1, 0): "systemd_user motd pam pam_modules udev kmod_conf at_jobs anacron sshd_config nss initramfs "
               "user_shell_init hosts rpm_repos rpm_keys dnf_conf dnf_plugins cron_spool rc_local_rhel "
               "shell_init_rhel audit_conf",
    (0, 1, 2): "sshrc python_startup logrotate net_hooks pam_env polkit boot boot_menu fstab gitconfig "
               "net_ifupdown sysctl_conf unit_files",
    (0, 1, 3): "pam_modules_local",
}
to = sys.argv[1].rsplit(":", 1)[-1]
m = re.match(r"\d+(?:\.\d+)*", to)
if not m:
    sys.exit()
nums, early = tuple(map(int, m.group().split("."))), to[m.end():].startswith("~")
out = {g for since, names in added.items() if nums < since or (nums == since and early) for g in names.split()}
with open(p, encoding="utf-8") as f:
    base, st = json.load(f), os.fstat(f.fileno())
files, meta, gone = base.get("integrity_files"), base.get("meta"), set(sys.argv[2:])
if not isinstance(files, dict) or not isinstance(meta, dict):
    sys.exit()
keep = {k: v for k, v in files.items() if k not in gone and not (isinstance(v, dict) and v.get("g") in out)}
known = meta.get("integrity_groups")
left = [g for g in known if g not in out] if isinstance(known, list) else known
if len(keep) != len(files) or left != known:
    base["integrity_files"] = keep
    if left is not None:
        meta["integrity_groups"] = left
    t = p + ".left"
    with os.fdopen(os.open(t, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, st.st_mode & 0o777), "w") as f:
        json.dump(base, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(t, p)
' "$1" $arx_downgrade_dropins $arx_downgrade_units 2>/dev/null || true
}
# arx_finish_downgrade VERSION: what follows the gate leaving; idempotent, so the old postrm («upgrade <older>») finishes it when
# the prerm was cut halfway. With the gate still running nothing is touched (its drop-in stays while it lives).
arx_finish_downgrade() {
  arx_unit_gone arx-gate.service || return 0
  arx_left=""
  for arx_f in $arx_downgrade_dropins; do
    [ -e "$arx_f" ] && arx_left=1
  done
  if [ -n "$arx_left" ]; then
    rm -f $arx_downgrade_dropins
    systemctl daemon-reload 2>/dev/null || true
  fi
  if ! arx_unit_gone arx-dnsearly.service && ! arx_stop_unit arx-dnsearly.service; then
    echo "arx: Arx's DNS watch did not stop for the downgrade: it would keep running on the code being replaced" >&2
    return 1
  fi
  # an older Arx does not know the DNS watch: enabled, it would fail at every boot. Disabled here, and enabled again
  # when this version (or a newer one) comes back, if it was (the mark, in Arx's state)
  if [ "$(systemctl is-enabled arx-dnsearly.service 2>/dev/null)" = enabled ]; then
    mkdir -p /var/lib/arx
    : > /var/lib/arx/dnsearly-reenable
    systemctl disable arx-dnsearly.service 2>/dev/null || true
  fi
  # what the older version does not know stays out of the system: its purge would leave it (this version, when it comes
  # back, writes it again). The DNS watch's unit, Arx's own slice and the drop-in folders left empty
  systemctl disable --now arx-txwatch.timer 2>/dev/null || true
  systemctl disable --now arx-tpm-lock.service arx-early-custody.service 2>/dev/null || true
  rm -f $arx_downgrade_units
  rm -f "$arx_intents_map" $arx_early_pins 2>/dev/null || true
  arx_early_custody_gone
  arx_unseal_units
  arx_forget_table
  arx_trim_groups "${1:-}"
  for arx_d in /etc/systemd/system/arx-dnsearly.service.d /etc/systemd/system/arx-gate.service.d \
      /etc/systemd/system/arx.service.d /etc/systemd/system/arx.slice.d; do
    rmdir "$arx_d" 2>/dev/null || true
  done
  systemctl daemon-reload 2>/dev/null || true
  return 0
}

# arx_audit_rules_gone [DIR]: remove Arx's audit rules file, and its rules from what augenrules built with it (audit.rules,
# and audit.rules.prev, its copy of the version before). A copy that without them equals audit.rules is not needed and
# goes; anything of someone else stays. A file that augenrules did not write is left alone
arx_audit_rules_gone() {
  arx_ad=${1:-/etc/audit}
  rm -f "$arx_ad/rules.d/50-arx.rules"
  for arx_af in "$arx_ad/audit.rules" "$arx_ad/audit.rules.prev"; do
    [ -f "$arx_af" ] && [ ! -L "$arx_af" ] || continue
    head -n 1 "$arx_af" | grep -q '^## This file is automatically generated from ' || continue
    arx_at=$(mktemp "$arx_af.XXXXXX" 2>/dev/null) || continue
    if awk '
        { n = split($0, w, " ") }
        n > 2 && w[n-1] == "-k" && w[n] ~ /^arx[_-][a-z0-9_-]+$/ { held = 0; next }
        held { print line; held = 0 }
        n == 1 && w[1] == "-c" { line = $0; held = 1; next }
        { print }
        END { if (held) print line }' "$arx_af" > "$arx_at" && ! cmp -s "$arx_at" "$arx_af"; then
      if [ "$arx_af" = "$arx_ad/audit.rules.prev" ] && cmp -s "$arx_at" "$arx_ad/audit.rules"; then
        rm -f "$arx_af"
      else
        cat "$arx_at" > "$arx_af"   # in place: its mode, owner and label stay
      fi
    fi
    rm -f "$arx_at"
  done
  return 0
}
