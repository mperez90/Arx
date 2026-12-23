# Arx (0.1.2): stopping Arx's units from the package scripts (deb preinst and prerm, rpm pre and preun). Inlined by
# build-deb.sh and build-rpm.sh in place of their placeholder line: POSIX sh, no percent sign, no backquote.
# systemctl stop exits 0 also when a process refused the stop and keeps running (systemd gives up and calls the
# unit stopped): what counts is what is left, never that exit code.
ARX_DROPINS_SAVED=/run/arx/pkg-dropins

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

# arx_stop_unit UNIT: stop it and say whether it really stopped
arx_stop_unit() {
  systemctl stop "$1" 2>/dev/null || true
  arx_unit_gone "$1"
}

# arx_dropin_off FILE: the self-protection drop-in, set aside (a copy in /run/arx) so that a stop can go through
arx_dropin_off() {
  [ -f "$1" ] || return 0
  mkdir -p "$ARX_DROPINS_SAVED"
  cp -p "$1" "$ARX_DROPINS_SAVED/$(basename "$(dirname "$1")")"
  rm -f "$1"
  systemctl daemon-reload 2>/dev/null || true
}

# arx_dropins_back: the drop-ins set aside, back where they were (an upgrade that does not go on leaves things as they
# were)
arx_dropins_back() {
  [ -d "$ARX_DROPINS_SAVED" ] || return 0
  for arx_f in "$ARX_DROPINS_SAVED"/*; do
    [ -f "$arx_f" ] || continue
    arx_t="/etc/systemd/system/$(basename "$arx_f")/50-arx-protect.conf"
    if [ ! -f "$arx_t" ]; then
      mkdir -p "$(dirname "$arx_t")"
      cp -p "$arx_f" "$arx_t"
    fi
  done
  rm -rf "$ARX_DROPINS_SAVED"
  systemctl daemon-reload 2>/dev/null || true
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
