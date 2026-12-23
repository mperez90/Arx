# Arx (0.1.2): upgrading from an Arx that does not seal its gate's state with the TPM yet, on a server governed by Arx
# accounts whose TPM already had an NV counter, the first gate of this version takes from the disk only what does not
# loosen it, and the accounts' codes work again once each account writes its 12 recovery words. That is said BEFORE
# anything is replaced: with a terminal the owner chooses; without one (unattended-upgrades) the upgrade does not go on
# and the installed Arx says it on its channels. Inlined by build-deb.sh and build-rpm.sh in place of their placeholder
# line (POSIX sh, no percent sign, no backquote); needs T and governed from the script that inlines it.
ARX_RECOVERY_WORDS="arx: after this upgrade the accounts' codes will not work until each account writes its 12 recovery words (sudo arx account recover <name>): this server's TPM already had a counter. Have the 12 words of each account at hand"

arx_tpm_precheck() {   # one word: counter, none, sealed or unknown (packaging/tpm-precheck.py, read only)
  $T python3 -I -c 'import base64,sys;exec(compile(base64.b64decode(sys.stdin.read()),"arx-tpm-precheck","exec"))' 2>/dev/null <<'ARXTPMCHECK' || echo unknown
@ARX_TPM_PRECHECK_B64@
ARXTPMCHECK
}

arx_has_tty() {
  [ "${DEBIAN_FRONTEND:-}" != noninteractive ] && (exec 3<>/dev/tty) 2>/dev/null
}

# arx_recovery_check: 0 to go on; 3 if the upgrade does not go on (the reason is on stderr)
arx_recovery_check() {
  governed || return 0
  [ -n "${ARX_UPGRADE_RECOVER:-}" ] && return 0
  arx_seen=$(arx_tpm_precheck | tail -n 1)
  [ "$arx_seen" = counter ] || return 0
  if arx_has_tty; then
    { echo "$ARX_RECOVERY_WORDS."; echo "Go on with the upgrade? [y/N]"; } >> /dev/tty
    arx_ans=""
    read -r arx_ans < /dev/tty || arx_ans=""
    case "$arx_ans" in y|Y|yes|Yes|YES|s|S|si|Si|SI) return 0 ;; esac
    echo "$ARX_RECOVERY_WORDS." >&2
    return 3
  fi
  # without a terminal: the installed Arx says it on its channels (still the one before: its zipapp is on the disk)
  $T python3 -I -c 'import sys; sys.path.insert(0, "/usr/lib/arx/arx.pyz"); from arx import notify; notify.send(sys.argv[1])' "Arx: $ARX_RECOVERY_WORDS." >/dev/null 2>&1 || true
  echo "$ARX_RECOVERY_WORDS. Upgrade it from a terminal, or without one with ARX_UPGRADE_RECOVER=1" >&2
  return 3
}
