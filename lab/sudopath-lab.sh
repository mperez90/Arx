#!/usr/bin/env bash
# 0.1.2 · sudopath (revisión rev-sudopath): los programas del sistema, por su ruta en un PATH fijo, en una VM de verdad
# (Debian 13 de Lima):
#   · un proxy declarado en /etc/environment (tinyproxy, con la salida directa a 80/443 cortada para root): el gestor de
#     paquetes que lanza Arx (apt-get download, como trust) llega por él; sin él no llegaría;
#   · update-grub con el sistema en es_ES: Arx lo lanza con el idioma del sistema y el PATH de servicio de systemd;
#   · un sshd y un zfs falsos en /usr/local/sbin (delante en el PATH del servicio): Arx no los ejecuta nunca, y doctor
#     dice en una línea por programa lo que no usa de ahí y qué deja de hacer.
#   bash lab/sudopath-lab.sh                     # usa o crea la VM sp012-d13 (Debian 13 en caché)
#   ARX_LIMA_VICTIM=otra-d13 bash lab/sudopath-lab.sh
#   ARX_LAB_DELETE=1 bash lab/sudopath-lab.sh    # y la borra al terminar
set -uo pipefail
cd "$(dirname "$0")/.."
VM=${ARX_LIMA_VICTIM:-sp012-d13}
PASS=0; FAIL=0
step() { printf '\n▸ %s\n' "$1"; }
pass() { echo "  ✓ $1"; PASS=$((PASS + 1)); }
fail() { echo "  ✗ $1"; FAIL=$((FAIL + 1)); }
check() { local name=$1; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }
v() { limactl shell "$VM" sudo "$@"; }
vb() { limactl shell "$VM" sudo bash -c "$1"; }
# arxpy <código>: Python con el Arx instalado (el .pyz del paquete), como root y con el entorno del servicio
arxpy() { vb "cd /tmp && env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin ARX_LANG=es python3 -c 'import sys; sys.path.insert(0, \"/usr/lib/arx/arx.pyz\")
$1'"; }
cleanup() { [ "${ARX_LAB_DELETE:-0}" = 1 ] && limactl delete -f "$VM" >/dev/null 2>&1; true; }
trap cleanup EXIT

step "la VM ($VM, Debian 13)"
if ! limactl list -q 2>/dev/null | grep -qx "$VM"; then
  limactl create --name="$VM" --tty=false --cpus=2 --memory=2 --disk=10 template://debian-13 >/dev/null 2>&1 \
    || { echo "no se pudo crear la VM"; exit 2; }
fi
limactl list --format '{{.Status}}' "$VM" | grep -q Running || limactl start "$VM" >/dev/null 2>&1
check "la VM responde" v true

step "dependencias, este árbol y el paquete de Arx"
vb 'export DEBIAN_FRONTEND=noninteractive; apt-get -o DPkg::Lock::Timeout=300 update -qq >/dev/null 2>&1
    apt-get -o DPkg::Lock::Timeout=300 install -y -qq nftables auditd tinyproxy locales grub-common >/dev/null 2>&1
    systemctl enable --now auditd >/dev/null 2>&1; true'
vb "systemctl disable --now arx arx-gate arx-firewall 2>/dev/null; pkill -9 -f '[a]rx.pyz' 2>/dev/null
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 purge -y -qq arx >/dev/null 2>&1
    rm -rf /etc/arx /var/lib/arx /tmp/arxsrc; mkdir -p /tmp/arxsrc; true"
COPYFILE_DISABLE=1 tar --no-xattrs --no-mac-metadata -cf - src packaging 2>/dev/null | limactl shell "$VM" sudo tar xf - -C /tmp/arxsrc
check "paquete construido e instalado" vb "cd /tmp/arxsrc && packaging/build-deb.sh >/dev/null 2>&1 && \
    DEBIAN_FRONTEND=noninteractive dpkg -i ./dist/arx_all.deb >/dev/null 2>&1 && arx --version"

step "un proxy declarado en /etc/environment, y la salida directa a la red cortada (salvo para el proxy)"
vb 'set -e
  sed -i -E "s/^#?Port .*/Port 8888/; s/^#?Listen .*/Listen 127.0.0.1/" /etc/tinyproxy/tinyproxy.conf
  grep -q "^Listen 127.0.0.1" /etc/tinyproxy/tinyproxy.conf || echo "Listen 127.0.0.1" >> /etc/tinyproxy/tinyproxy.conf
  systemctl restart tinyproxy; : > /var/log/tinyproxy/tinyproxy.log || true
  sed -i "/_proxy=/Id" /etc/environment
  printf "http_proxy=\"http://127.0.0.1:8888\"\nhttps_proxy=\"http://127.0.0.1:8888\"\n" >> /etc/environment
  nft delete table inet sproxy 2>/dev/null || true
  nft add table inet sproxy
  nft add chain inet sproxy out "{ type filter hook output priority 0; }"
  nft add rule inet sproxy out meta skuid != tinyproxy tcp dport "{ 80, 443 }" drop'
# testigo: apt lo intentó y no llegó: se le agotó el plazo (124) o dice que no pudo
check "sin proxy, apt no llega a los espejos" vb "cd /tmp || exit 1; out=\$(timeout 20 apt-get -q -o Acquire::http::Proxy=false -o Acquire::https::Proxy=false download hello 2>&1); rc=\$?; [ \$rc = 124 ] || { [ \$rc != 0 ] && grep -qiE 'could not|unable|failed|timed out|temporary failure' <<<\"\$out\"; }"
vb "rm -rf /tmp/dl && mkdir -p /tmp/dl && chmod 777 /tmp/dl"
arxpy '
from arx import runcmd
from arx.modules import trust
print("env:", sorted(k for k in runcmd.query_env() if "proxy" in k.lower()))
rc, out = trust._run_in("/tmp/dl", ["apt-get", "-q", "download", "hello"], timeout=120)
print("rc:", rc)' > /tmp/sp-dl.out 2>&1
cat /tmp/sp-dl.out | sed "s/^/    /"
check "el gestor de paquetes que lanza Arx recibe el proxy del sistema" grep -q "http_proxy" /tmp/sp-dl.out
check "y llega por él (apt-get download, como trust)" vb "ls /tmp/dl/hello_*.deb >/dev/null 2>&1"
check "tinyproxy vio la petición" vb "grep -qi 'deb.debian.org\|CONNECT\|GET http' /var/log/tinyproxy/tinyproxy.log"
vb "nft delete table inet sproxy; sed -i '/_proxy=/Id' /etc/environment; true"

step "update-grub con el sistema en es_ES: lo lanza Arx con el idioma del sistema y el PATH de servicio"
# Los catálogos de grub-common de Debian 13 no traducen los títulos del menú en ningún idioma: lo que se comprueba es
# el entorno con que corre (un script de /etc/grub.d lo apunta en grub.cfg). Antes: LC_ALL=C y SYSTEM_PATH.
if vb "test -f /boot/grub/grub.cfg && command -v update-grub >/dev/null"; then
  vb 'sed -i "s/^# *es_ES.UTF-8/es_ES.UTF-8/" /etc/locale.gen; locale-gen >/dev/null 2>&1
      printf "LANG=es_ES.UTF-8\n" > /etc/default/locale
      printf "#!/bin/sh\necho \"# arx-lab LANG=\$LANG LC_ALL=\${LC_ALL:-ninguno} PATH=\$PATH\"\n" > /etc/grub.d/09_arxlab
      chmod 755 /etc/grub.d/09_arxlab'
  arxpy '
from arx.modules import bootlock
print("rc:", bootlock._cmd(["update-grub"], admin=True)[0])' > /tmp/sp-grub.out 2>&1
  cat /tmp/sp-grub.out | sed "s/^/    /"
  vb "grep '# arx-lab' /boot/grub/grub.cfg | sed 's/^/    /'"
  check "update-grub lanzado por Arx terminó bien" grep -q "rc: 0" /tmp/sp-grub.out
  check "con el idioma del sistema (LANG=es_ES.UTF-8) y sin LC_ALL=C" vb "grep -q '# arx-lab LANG=es_ES.UTF-8 LC_ALL=ninguno' /boot/grub/grub.cfg"
  check "y el PATH de servicio de systemd (los scripts de /etc/grub.d ven /usr/local)" vb "grep -q '# arx-lab .*PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin' /boot/grub/grub.cfg"
  vb 'rm -f /etc/grub.d/09_arxlab; printf "LANG=C.UTF-8\n" > /etc/default/locale; update-grub >/dev/null 2>&1; true'
else
  echo "  (esta imagen no arranca con GRUB: sin grub.cfg que regenerar)"
fi

step "un sshd y un zfs falsos en /usr/local/sbin: Arx no los ejecuta, y doctor lo dice"
vb 'for n in sshd zfs; do printf "#!/bin/sh\necho %s >> /tmp/sp-ran\nexit 0\n" "$n" > /usr/local/sbin/$n; chmod 755 /usr/local/sbin/$n; done
    rm -f /tmp/sp-ran'
arxpy '
from arx.modules import integrity, proposals, doctor
integrity._sshd_T()
print([n for n, w, e in doctor.outside_tools()])' > /tmp/sp-out.out 2>&1
cat /tmp/sp-out.out | sed "s/^/    /"
vb "env -i ARX_LANG=es PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin arx doctor > /tmp/sp-doctor.txt 2>&1; true"
check "doctor nombra el zfs de /usr/local/sbin (no hay uno del sistema)" vb "grep -q 'zfs está en /usr/local/sbin/zfs' /tmp/sp-doctor.txt"
# testigo: la salida de doctor está y nombra el zfs de fuera (la de arriba)
check "el sshd de fuera no cuenta: el del sistema está" vb "grep -q 'zfs está en' /tmp/sp-doctor.txt && ! grep -q 'sshd está en /usr/local' /tmp/sp-doctor.txt"
# testigo: doctor corrió (su salida no está vacía)
check "ningún programa falso de /usr/local/sbin se ejecutó" vb "test -s /tmp/sp-doctor.txt && test ! -e /tmp/sp-ran"
vb "grep -E 'zfs está|sshd está' /tmp/sp-doctor.txt | head -3 | sed 's/^/    /'; rm -f /usr/local/sbin/sshd /usr/local/sbin/zfs"

step "resultado"
echo "  $PASS ✓ · $FAIL ✗"
[ "$FAIL" -eq 0 ]
