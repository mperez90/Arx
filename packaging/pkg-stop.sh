# Arx (0.1.2): stopping Arx's units from the package scripts (deb preinst and prerm, rpm pre and preun). Inlined by
# build-deb.sh and build-rpm.sh in place of their placeholder line: POSIX sh, no percent sign, no backquote.
# systemctl stop exits 0 also when a process refused the stop and keeps running (systemd gives up and calls the
# unit stopped): what counts is what is left, never that exit code.

# arx_unit_gone UNIT: 0 if systemd does not have it running, it has no main process and nothing is left in its cgroup
# (nor in the cgroups below it); what cannot be read does not count as stopped
arx_unit_gone() {
  arx_show=$(systemctl show -p ActiveState -p MainPID "$1" 2>/dev/null) || return 1
  arx_st=$(echo "$arx_show" | sed -n 's/^ActiveState=//p')
  arx_mp=$(echo "$arx_show" | sed -n 's/^MainPID=//p')
  case "$arx_st" in active|activating|reloading|deactivating|"") return 1 ;; esac
  [ "$arx_mp" = 0 ] || return 1
  for arx_d in "/sys/fs/cgroup/system.slice/$1" "/sys/fs/cgroup/systemd/system.slice/$1"; do
    [ -d "$arx_d" ] || continue
    if [ -n "$(find "$arx_d" -name cgroup.procs -exec cat {} + 2>/dev/null)" ]; then
      return 1
    fi
  done
  return 0
}

# arx_stop_unit UNIT: stop it and say whether it really stopped. Under self-protection the unit refuses a manual stop
# (RefuseManualStop=yes, its drop-in), and the drop-in is never removed for this: the stop goes through a dependency, a
# transient unit that conflicts with it (systemd stops it as for any conflict, ExecStop and ExecStopPost included), and
# the running process decides as always (the package's window, vouched by the gate). Bounded in time.
arx_stop_unit() {
  arx_to=""; command -v timeout >/dev/null 2>&1 && arx_to="timeout -k 5 330"
  if [ "$(systemctl show -p RefuseManualStop --value "$1" 2>/dev/null)" = yes ] && command -v systemd-run >/dev/null 2>&1
  then
    $arx_to systemd-run --quiet --wait --collect --unit="arx-pkg-stop-$$-$(echo "$1" | tr '.@' '--')" -p Type=oneshot \
      -p DefaultDependencies=no -p Conflicts="$1" -p After="$1" /bin/true 2>/dev/null || true
  else
    $arx_to systemctl stop "$1" 2>/dev/null || true
  fi
  arx_unit_gone "$1"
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
