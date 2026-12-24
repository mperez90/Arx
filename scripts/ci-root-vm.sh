#!/usr/bin/env bash
# La parte del trabajo «root» de la CI que necesita el LSM bpf activo: el núcleo del runner (Ubuntu) no lo trae en
# lsm= y no se puede reiniciar, así que corre en una VM Debian 13 (bpf en lsm= y BTF de serie) con KVM, dentro del
# runner. La imagen va fijada por fecha y por su SHA512. Las pruebas corren como root desde una sesión ssh (con
# loginuid, como en un servidor), con las cuentas de prueba creadas y la lista de saltos .github/skips/root.txt.
#
# Uso: scripts/ci-root-vm.sh <directorio de trabajo> [argumentos de run_tests.py, p. ej. -k …]
set -euo pipefail

IMG=debian-13-genericcloud-amd64-20261217-2695.qcow2
IMG_URL=https://cloud.debian.org/images/cloud/trixie/20261217-2695/$IMG
IMG_SHA512=95353a3ba8480eb3560ccbb6cff82738d9d0fb066cc30fff9ce8d6978468f8cb82d5b935b8f150d3f481f33dba62be6b2236e7a79111e33569762269867a2e42
PORT=2222

work=$1
shift
repo=$(pwd)
mkdir -p "$work"
if [ ! -e /dev/kvm ]; then
  echo "::error::el runner no tiene /dev/kvm: la VM de las pruebas del LSM bpf no puede arrancar"
  exit 1
fi

curl -fsSL --retry 3 -o "$work/$IMG" "$IMG_URL"
echo "$IMG_SHA512  $work/$IMG" | sha512sum -c --quiet -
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

vm() {
  ssh -q -p "$PORT" -i "$work/key" -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null ci@127.0.0.1 "$@"
}
up=0
for _ in $(seq 60); do
  if vm true 2>/dev/null; then
    up=1
    break
  fi
  sleep 5
done
if [ "$up" != 1 ]; then
  echo "::error::la VM no contestó por ssh en 5 minutos; lo último de su consola:"
  sudo tail -40 "$work/console.log"
  exit 1
fi
vm cloud-init status --wait >/dev/null || true

# testigo: la VM es la que se pide (el LSM bpf activo, BTF y una sesión con loginuid); si no, nada de lo de abajo vale
vm 'tr , "\n" </sys/kernel/security/lsm | grep -qx bpf'
vm 'test -e /sys/kernel/btf/vmlinux'
vm 'test "$(cat /proc/self/loginuid)" != 4294967295'
vm 'cat /sys/kernel/security/lsm; echo; uname -r; python3 --version'

vm 'sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq'
vm 'sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q nftables libcap2-bin runc util-linux openssh-client >/dev/null'
vm 'sudo useradd -m arxlimk'
vm 'sudo useradd -m arxcobk'
vm 'mkdir -p arx'
tar -C "$repo" --exclude=.git -cf - . | vm 'tar -C arx -xf -'

args=$(printf '%q ' "$@")
vm "cd arx || exit 1; sudo env ARX_TESTS_AS_ROOT=1 ARX_PRIVATE_TESTS=off ARX_TESTS_SKIPS=.github/skips/root.txt /usr/bin/python3 scripts/run_tests.py $args"
