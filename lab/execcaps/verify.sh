#!/usr/bin/env bash
# execcaps_data contra la documentación instalada, en una VM Lima Debian 13 propia (sala limpia, docs/execcaps-evidence.md).
#   bash lab/execcaps/verify.sh                 # todas las entradas: cada cita debe seguir en su página man / --help
#   bash lab/execcaps/verify.sh tar find vim    # solo esas
#   bash lab/execcaps/verify.sh --behave        # además, la muestra de comportamiento (behave.sh, como root en la VM)
#   ARX_EXECCAPS_VM=otra   nombre de la VM (por defecto exc-d13; se crea si no existe)
#   ARX_EXECCAPS_KEEP=1    no la para al acabar si la arrancó este script
# La VM lee el repositorio por el montaje de Lima (el home, en solo lectura). En un Linux con los paquetes ya puestos
# basta con: python3 -I lab/execcaps/verify.py
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 2
REPO=$PWD
VM=${ARX_EXECCAPS_VM:-exc-d13}
BEHAVE=0
[ "${1:-}" = "--behave" ] && { BEHAVE=1; shift; }
case "$REPO/" in "$HOME"/*) ;; *) echo "verify.sh: el repositorio debe estar bajo \$HOME (montaje de Lima)" >&2; exit 2 ;; esac
command -v limactl >/dev/null || { echo "verify.sh: hace falta limactl (Lima)" >&2; exit 2; }

# Los paquetes que traen las fuentes citadas (páginas man, manuales info, ayudas) y los programas de behave.sh
PKGS=(man-db manpages info install-info
      tar cpio zip unzip gzip bzip2 xz-utils zstd lz4 libarchive-tools
      vim vim-tiny nano emacs-nox ed less util-linux bsdextrautils sed gawk mawk original-awk mc
      perl perl-doc python3 python3-pip ruby rake php-cli lua5.1 lua5.3 lua5.4 tcl tcl8.6-doc expect busybox
      zsh ksh mksh tcsh fish nodejs npm
      git make cmake gcc strace ltrace gdb
      socat netcat-traditional ncat curl wget openssh-client rsync tnftp inetutils-telnet smbclient nmap tcpdump
      iptables iproute2 openvpn isc-dhcp-client openssl gnupg
      mariadb-client postgresql-client sqlite3
      dpkg apt aptitude rpm dnf zypper
      systemd systemd-container systemd-coredump cron at sudo passwd sensible-utils procps time numactl
      kmod e2fsprogs acl libcap2-bin xxd coreutils findutils diffutils grep patch tmux screen podman docker.io)

started=0
if ! limactl list -q 2>/dev/null | grep -qx "$VM"; then
  echo "▸ creando la VM $VM (Debian 13)"
  limactl create --name="$VM" --cpus=2 --memory=2 --disk=12 --tty=false template:debian-13 >/dev/null || exit 2
fi
if [ "$(limactl list --format '{{.Status}}' "$VM" 2>/dev/null)" != "Running" ]; then
  echo "▸ arrancando $VM"
  limactl start --tty=false "$VM" >/dev/null 2>&1 || exit 2
  started=1
fi
stop(){ [ "$started" = 1 ] && [ -z "${ARX_EXECCAPS_KEEP:-}" ] && { echo "▸ parando $VM"; limactl stop "$VM" >/dev/null 2>&1; }; }
trap stop EXIT

echo "▸ paquetes (${#PKGS[@]})"
limactl shell "$VM" -- sudo env DEBIAN_FRONTEND=noninteractive sh -c \
  'apt-get update -qq && apt-get install -y -q --no-install-recommends "$@" >/dev/null' sh "${PKGS[@]}" \
  || { echo "verify.sh: apt-get falló en $VM" >&2; exit 2; }

echo "▸ citas"
limactl shell "$VM" -- python3 -I "$REPO/lab/execcaps/verify.py" "$@"
rc=$?
if [ "$BEHAVE" = 1 ]; then
  echo "▸ comportamiento"
  limactl shell "$VM" -- sudo bash "$REPO/lab/execcaps/behave.sh" || rc=1
fi
exit $rc
