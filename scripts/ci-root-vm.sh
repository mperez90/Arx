#!/usr/bin/env bash
# Pruebas como root en una VM con KVM, dentro del runner de la CI, primero sin el LSM bpf activo y después con él: el
# sistema de la imagen que se pide, con el núcleo al día (el último de sus repositorios, tras reiniciar). Lo usan el trabajo «root» (la lista entera,
# en Debian 13) y el flujo de núcleos (kernels.yml: cada programa que Arx carga en el núcleo y lo que le pregunta, en
# cada imagen).
#
# Las imágenes son las cloud oficiales, fijadas por fecha y por su suma; lo que se actualiza viene de los repositorios
# firmados de la distribución. Las pruebas corren como root desde una sesión ssh (con loginuid, como en un servidor), con
# las cuentas de prueba creadas y la lista de saltos .github/skips/root.txt.
#
# Uso: scripts/ci-root-vm.sh <imagen> <directorio de trabajo> [argumentos de run_tests.py, p. ej. -k …]
# Imágenes: debian-13, debian-sid (Debian 13 con el núcleo de sid), debian-12, ubuntu-26.04, ubuntu-24.04, ubuntu-22.04,
# ubuntu-22.04-hybrid (la misma, con el árbol de cgroups híbrido: cgroup2 en /sys/fs/cgroup/unified), fedora, rocky-10
set -euo pipefail

PORT=2222

image=$1
work=$2
shift 2
case $image in
  debian-13 | debian-sid)
    IMG=debian-13-genericcloud-amd64-20261217-2695.qcow2
    URLS=("https://cloud.debian.org/images/cloud/trixie/20261217-2695/$IMG")
    SUM=sha512:95353a3ba8480eb3560ccbb6cff82738d9d0fb066cc30fff9ce8d6978468f8cb82d5b935b8f150d3f481f33dba62be6b2236e7a79111e33569762269867a2e42
    ;;
  debian-12)
    IMG=debian-12-genericcloud-amd64-20261217-2695.qcow2
    URLS=("https://cloud.debian.org/images/cloud/bookworm/20261217-2695/$IMG")
    SUM=sha512:13fdbdd402156a8ba32e985c5fdf25288d6be4e0adb24a99ae3201335d0ccc960cdb484dcb9378ed7706cf56f3294bba74a4e81e2def278f3e7881abbd16d368
    ;;
  ubuntu-22.04 | ubuntu-22.04-hybrid)
    IMG=ubuntu-22.04-server-cloudimg-amd64.img
    URLS=("https://cloud-images.ubuntu.com/releases/jammy/release-20261213/$IMG")
    SUM=sha256:3b788f8261b332ecda073aae2d3eed458b54a824479c045a4902bc4861932143
    ;;
  ubuntu-24.04)
    IMG=ubuntu-24.04-server-cloudimg-amd64.img
    URLS=("https://cloud-images.ubuntu.com/releases/noble/release-20261213/$IMG")
    SUM=sha256:ce8aacfc51dca2628edf87901336f21d0443bb9961d8523e727f33d76c2c77e2
    ;;
  ubuntu-26.04)
    IMG=ubuntu-26.04-server-cloudimg-amd64.img
    URLS=("https://cloud-images.ubuntu.com/releases/resolute/release-20261212/$IMG")
    SUM=sha256:3deac6366b7ab3a2f0c60e96292362ec707ea245c8a5d3cbdff02f5afaa6f1c0
    ;;
  fedora)
    IMG=Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2
    URLS=("https://dl.fedoraproject.org/pub/fedora/linux/releases/45/Cloud/x86_64/images/$IMG"
      "https://archives.fedoraproject.org/pub/archive/fedora/linux/releases/45/Cloud/x86_64/images/$IMG")
    SUM=sha256:50bdc5e70f6a24f540932d15411c1c6ae9fcfa40fb990d876d83c5cc823b2ad0
    ;;
  rocky-10)
    IMG=Rocky-10-GenericCloud-Base-10.3-20261112.0.x86_64.qcow2
    URLS=("https://dl.rockylinux.org/pub/rocky/10.3/images/x86_64/$IMG"
      "https://dl.rockylinux.org/vault/rocky/10.3/images/x86_64/$IMG")
    SUM=sha256:68eae06d402c8b19e7dca06e85bdc43a3476089afa3ee20d93d0d43cf9871e9e
    ;;
  *)
    echo "::error::imagen desconocida: $image"
    exit 2
    ;;
esac

repo=$(pwd)
mkdir -p "$work"
if [ ! -e /dev/kvm ]; then
  echo "::error::el runner no tiene /dev/kvm: la VM de las pruebas del LSM bpf no puede arrancar"
  exit 1
fi

got=0
for url in "${URLS[@]}"; do
  if curl -fsSL --retry 3 -o "$work/$IMG" "$url"; then
    got=1
    break
  fi
done
if [ "$got" != 1 ]; then
  echo "::error::la imagen de $image no está donde estaba: ${URLS[*]}"
  exit 1
fi
echo "${SUM#*:}  $work/$IMG" | "${SUM%%:*}sum" -c --quiet -
qemu-img create -q -f qcow2 -F qcow2 -b "$work/$IMG" "$work/disk.qcow2" 16G
ssh-keygen -q -t ed25519 -N "" -C arx-ci-root -f "$work/key"
cat >"$work/user-data" <<EOF
#cloud-config
users:
  - name: ci
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys: ["$(cat "$work/key.pub")"]
EOF
echo "instance-id: arx-ci-root" >"$work/meta-data"
cloud-localds "$work/seed.iso" "$work/user-data" "$work/meta-data"

sudo qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 6144 -display none -daemonize \
  -pidfile "$work/qemu.pid" -serial "file:$work/console.log" \
  -drive "file=$work/disk.qcow2,if=virtio" -drive "file=$work/seed.iso,if=virtio,format=raw,readonly=on" \
  -nic "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:$PORT-:22"
stop_vm() {
  sudo kill "$(sudo cat "$work/qemu.pid")" 2>/dev/null || true
}
trap stop_vm EXIT

# cada paso, con su hora: si uno se alarga, el registro dice cuál
step() {
  echo "── $(date -u +%H:%M:%S) $*"
}
# (una VM que deja de contestar corta la sesión en un minuto, no al acabar el plazo del trabajo)
vm() {
  ssh -q -p "$PORT" -i "$work/key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=10 \
    -o ServerAliveCountMax=6 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null ci@127.0.0.1 "$@"
}
boot_id() {
  vm 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null || true
}
# espera a un arranque distinto de $1 (vacío: el primero)
wait_boot() {
  local now
  for _ in $(seq 60); do
    now=$(boot_id)
    if [ -n "$now" ] && [ "$now" != "$1" ]; then
      return 0
    fi
    sleep 5
  done
  echo "::error::la VM no contestó por ssh en 5 minutos; lo último de su consola:"
  sudo tail -40 "$work/console.log"
  return 1
}
step "primer arranque de $image"
wait_boot ""
vm cloud-init status --wait >/dev/null || true
vm 'mkdir -p arx'
tar -C "$repo" --exclude=.git -cf - . | vm 'tar -C arx -xf -'

# el núcleo al día, el último que da la distribución
step "el sistema al día"
case $image in
  debian-* | ubuntu-*)
    vm 'sudo tee /etc/apt/apt.conf.d/99arx-ci >/dev/null' <<'EOF'
DPkg::Lock::Timeout "300";
Acquire::Retries "3";
EOF
    vm 'sudo apt-get update -qq'
    vm 'sudo DEBIAN_FRONTEND=noninteractive apt-get full-upgrade -y -q >/dev/null'
    ;;
  fedora | rocky-*)
    vm 'sudo dnf -y -q --refresh upgrade "kernel*" >/dev/null'
    ;;
esac
if [ "$image" = debian-sid ]; then
  vm 'sudo tee /etc/apt/sources.list.d/sid.sources >/dev/null' <<'EOF'
Types: deb
URIs: https://deb.debian.org/debian
Suites: sid
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
EOF
  printf 'Package: *\nPin: release n=sid\nPin-Priority: 100\n' | vm 'sudo tee /etc/apt/preferences.d/sid >/dev/null'
  vm 'sudo apt-get update -qq'
  vm 'sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q -t sid linux-image-cloud-amd64 >/dev/null'
fi

if [ "$image" = ubuntu-22.04-hybrid ]; then
  # shellcheck disable=SC2016  # la variable es de grub
  printf 'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX systemd.unified_cgroup_hierarchy=0"\n' |
    vm 'sudo tee /etc/default/grub.d/98-arx-ci.cfg >/dev/null'
  vm 'sudo update-grub >/dev/null 2>&1'
fi

# EL10 trae io_uring cerrado (kernel.io_uring_disabled=2): aquí, abierto, para que sus pruebas corran en ese núcleo.
if vm 'test -e /proc/sys/kernel/io_uring_disabled'; then
  echo 'kernel.io_uring_disabled = 0' | vm 'sudo tee /etc/sysctl.d/99-arx-ci.conf >/dev/null'
fi

# La lista entera dos veces en el mismo núcleo: sin bpf en lsm= (los programas van en la función del núcleo que llama a cada
# gancho, hookmode) y con él. Lo que es de un solo modo lo dice .github/skips/root.txt.
lsm_is() {   # la lista que se pide al arrancar ($1; vacía, la de serie), y a arrancar con ella
  if vm 'sudo sh -c "command -v update-grub" >/dev/null'; then   # (en Debian, /usr/sbin solo está en el PATH de root)
    # shellcheck disable=SC2016  # la variable es de grub
    printf 'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX%s"\n' "${1:+ lsm=$1}" | vm 'sudo tee /etc/default/grub.d/99-arx-ci.cfg >/dev/null'
    vm 'sudo update-grub >/dev/null 2>&1'
  elif [ -n "$1" ]; then
    vm "sudo grubby --update-kernel=ALL --args=lsm=$1"
  else
    vm 'sudo grubby --update-kernel=ALL --remove-args=lsm'
  fi
  step "reinicio (lsm=${1:-de serie})"
  local before
  before=$(boot_id)
  vm 'sudo systemctl reboot' || true      # (en Ubuntu, la sesión no se cierra al apagarse: la corta ServerAlive)
  wait_boot "$before"
}
# testigo: la VM es la que se pide (el núcleo más nuevo de los que tiene, BTF, una sesión con loginuid, y los programas
# deciden por donde toca, $1); si no, nada de lo de abajo vale
witness() {
  vm '. /etc/os-release; echo "$PRETTY_NAME"; uname -r; cat /sys/kernel/security/lsm; echo; python3 --version'
  vm 'test "$(ls /boot/vmlinuz-[0-9]* | sort -V | tail -1)" = "/boot/vmlinuz-$(uname -r)"'
  vm 'test -e /sys/kernel/btf/vmlinux'
  vm 'test "$(cat /proc/self/loginuid)" != 4294967295'
  vm 'cd arx/src && sudo env ARX_STATE_DIR=/var/tmp/arx-mode /usr/bin/python3 -c "from arx.modules import hookmode; print(hookmode.mode(), hookmode.why())"' | tee "$work/mode"
  grep -q "^$1 " "$work/mode"
  if [ "$image" = ubuntu-22.04-hybrid ]; then
    vm 'test "$(stat -f -c %T /sys/fs/cgroup /sys/fs/cgroup/unified | tr "\n" " ")" = "tmpfs cgroup2fs "'
  fi
}
own=$(vm 'cat /sys/kernel/security/lsm')
without=$(printf %s "$own" | tr , '\n' | grep -vx bpf | paste -sd, -)
if [ "$own" = "$without" ]; then
  with=$(vm 'cd arx/src && python3 -c "from arx.modules import bpflsm as b; print(b.recommended_lsm(b.lsm_list()))"')
  lsm_is ""
else
  with=""
  lsm_is "$without"
fi
witness fmodret

# Las imágenes de docker.io, primero de un espejo suyo sin cupo por dirección (la de un runner la comparten muchos) y, si
# no la tiene, de docker.io. Antes de instalar nada: docker lo lee al arrancar
vm 'sudo mkdir -p /etc/docker /etc/containers/registries.conf.d
  echo "{\"registry-mirrors\": [\"https://mirror.gcr.io\"]}" | sudo tee /etc/docker/daemon.json >/dev/null
  printf "[[registry]]\nprefix = \"docker.io\"\nlocation = \"docker.io\"\n[[registry.mirror]]\nlocation = \"mirror.gcr.io\"\n" |
    sudo tee /etc/containers/registries.conf.d/50-espejo.conf >/dev/null'

# setcap, los sistemas de ficheros que se prueban y un runtime de contenedores para arrancar uno de verdad (en el núcleo
# más viejo, también con Docker); donde corre todo el trabajo root, además lo que piden sus pruebas
case $image in
  debian-13) pkgs="runc util-linux openssh-client" ;;
  ubuntu-22.04*) pkgs="runc docker.io busybox-static" ;;
  debian-* | ubuntu-*) pkgs="runc" ;;
  fedora) pkgs="runc crun" ;;
  rocky-*) pkgs="crun" ;;
esac
case $image in
  debian-* | ubuntu-*)
    vm "sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q libcap2-bin e2fsprogs xfsprogs btrfs-progs nftables $pkgs >/dev/null"
    ;;
  *)
    vm "sudo dnf -y -q install libcap e2fsprogs xfsprogs nftables $pkgs >/dev/null"
    ;;
esac
vm 'sudo useradd -m arxlimk'
vm 'sudo useradd -m arxcobk'
# ARX_CI_CONTAINERS=1 (kernels.yml): lo que tenga la imagen para contenedores (docker, podman sin root, systemd-nspawn),
# para ver que arrancan con los programas de Arx cargados
if [ "${ARX_CI_CONTAINERS:-}" = 1 ]; then
  step "contenedores"
  case $image in
    debian-* | ubuntu-*)
      vm 'sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q docker.io podman uidmap dbus-user-session systemd-container >/dev/null'
      ;;
    fedora)
      vm 'sudo dnf -y -q install podman systemd-container moby-engine >/dev/null && sudo systemctl enable --now docker'
      ;;
    rocky-*)
      vm 'sudo dnf -y -q install podman systemd-container >/dev/null'
      ;;
  esac
  vm 'grep -q "^arxlimk:" /etc/subuid || echo "arxlimk:200000:65536" | sudo tee -a /etc/subuid /etc/subgid >/dev/null'
fi

args=$(printf '%q ' "$@")
rc=0
battery() {   # la lista entera; qué corrió ($1) va a ran.txt (scripts/ci_never_run.py)
  step "las pruebas ($1)"
  vm "cd arx || exit 1; sudo env ARX_TESTS_AS_ROOT=1 ARX_PRIVATE_TESTS=off ARX_TESTS_SKIPS=.github/skips/root.txt ARX_TESTS_RAN=/var/tmp/arx-ran-$1.txt /usr/bin/python3 scripts/run_tests.py $args" || rc=$?
  vm "sudo cat /var/tmp/arx-ran-$1.txt" >>"$work/ran.txt" || true
}
battery fmodret
lsm_is "$with"
witness lsm
battery lsm
exit "$rc"
