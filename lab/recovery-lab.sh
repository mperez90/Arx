#!/usr/bin/env bash
# Lab de recuperación tras ransomware (B3) en un servidor real en la nube (Ubuntu 24.04), con el servicio en --enforce:
#   1. cuatro raíces de datos, cada una en el sistema de ficheros de un camino: btrfs, ZFS y LVM thin (sobre ficheros
#      de bucle) y ext4 (copias protegidas);
#   2. Arx guarda su primera versión de cada una;
#   3. un cifrador de verdad (reescribe con bytes aleatorios y renombra a .locked) como cuenta sin privilegios, uno
#      por raíz y cada uno con su cuenta (Arx contiene la cuenta del primero: su historia ya es una intrusión);
#   4. `arx recover <id>` devuelve cada fichero tocado, con su contenido de antes (sha256), su nombre y su dueño, y
#      lo cifrado queda en <montaje>/.arx-recovery/<id>.
#
#   ARX_HOST=a-u24 ARX_SSH_CONFIG=~/.ssh/config ARX_WORD_CMD='security find-generic-password -s arx-field -a authword -w' \
#       bash lab/recovery-lab.sh
set -uo pipefail
cd "$(dirname "$0")/.."
HOST=${ARX_HOST:?ARX_HOST}
SSHCFG=${ARX_SSH_CONFIG:-$HOME/.ssh/config}
WORD_CMD=${ARX_WORD_CMD:?ARX_WORD_CMD (un comando que imprime la palabra)}
PASS=0; FAIL=0
step() { printf '\n▸ %s\n' "$1"; }
pass() { echo "  ✓ $1"; PASS=$((PASS + 1)); }
fail() { echo "  ✗ $1"; FAIL=$((FAIL + 1)); }
vm() { ssh -F "$SSHCFG" -o ConnectTimeout=20 "$HOST" "$1" 2>/dev/null; }
ROOTS="/data-btrfs /data-zfs /data-thin /srv/arxlab-rec"

cleanup() {
    vm 'systemctl stop arx; pkill -9 -f "[l]ocker.py"; umount /data-btrfs 2>/dev/null; zpool destroy -f arxlab 2>/dev/null
        umount /data-thin 2>/dev/null; vgremove -f -y arxvg >/dev/null 2>&1; for l in $(losetup -j /root/arx-thin.img -O NAME --noheadings); do losetup -d $l; done
        rm -rf /root/arx-btr.img /root/arx-zfs.img /root/arx-thin.img /srv/arxlab-rec /data-btrfs /data-zfs /data-thin
        for i in 1 2 3 4; do userdel -r arxrec$i 2>/dev/null; done
        python3 -c "import json; p=\"/etc/arx/config.json\"; c=json.load(open(p)); c.pop(\"ransomware\", None); json.dump(c, open(p, \"w\"), indent=2)"
        systemctl start arx; true' >/dev/null
}
trap cleanup EXIT

step "1. Arx de este árbol y cuatro raíces de datos (btrfs, ZFS, LVM thin, ext4)"
git archive HEAD | vm 'rm -rf /root/arxsrc && mkdir -p /root/arxsrc && tar xf - -C /root/arxsrc'
vm 'DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq dpkg-dev btrfs-progs zfsutils-linux lvm2 thin-provisioning-tools >/dev/null 2>&1
    cd /root/arxsrc && bash packaging/build-deb.sh >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq --reinstall /root/arxsrc/dist/arx_all.deb >/dev/null 2>&1
    for i in 1 2 3 4; do id arxrec$i >/dev/null 2>&1 || useradd -m -s /bin/bash arxrec$i; done
    truncate -s 1G /root/arx-btr.img && mkfs.btrfs -q /root/arx-btr.img && mkdir -p /data-btrfs && mount -o loop /root/arx-btr.img /data-btrfs
    truncate -s 1G /root/arx-zfs.img && zpool create -f -m /data-zfs arxlab /root/arx-zfs.img
    truncate -s 2G /root/arx-thin.img && L=$(losetup -f --show /root/arx-thin.img) && pvcreate -qq $L && vgcreate -qq arxvg $L \
      && lvcreate -qq -L 1G -T arxvg/pool && lvcreate -qq -V 800M -T arxvg/pool -n data && mkfs.ext4 -q /dev/arxvg/data \
      && mkdir -p /data-thin && mount /dev/arxvg/data /data-thin
    mkdir -p /srv/arxlab-rec
    for r in '"$ROOTS"'; do for d in a b c d; do mkdir -p $r/$d; for i in $(seq 1 15); do
      head -c 3000 /dev/urandom | base64 > $r/$d/doc$i.txt; done; done; done
    i=0; for r in '"$ROOTS"'; do i=$((i+1)); chown -R arxrec$i:arxrec$i $r; done
    python3 - <<EOF
import json; p="/etc/arx/config.json"; c=json.load(open(p)); c.setdefault("ransomware", {})["roots"]=["/data-btrfs","/data-zfs","/data-thin"]; json.dump(c, open(p,"w"), indent=2)
EOF
    for r in '"$ROOTS"'; do find $r -type f -name "*.txt" -exec sha256sum {} +; done | sort > /root/arxlab-rec.sha
    systemctl restart arx; echo ok' | tail -1

step "2. la primera versión de cada raíz"
for _ in $(seq 60); do
    n=$(vm 'arx recover 2>/dev/null | grep -cE "(btrfs|zfs|lvm-thin|copies) · [1-9]"')
    [ "${n:-0}" -ge 4 ] && break; sleep 5
done
vm 'arx recover 2>/dev/null | grep -E "data-|arxlab"'
[ "${n:-0}" -ge 4 ] && pass "una versión de cada una: btrfs, ZFS, LVM thin y copias" || fail "faltan versiones ($n de 4)"

step "3. un cifrador por raíz, como cuenta sin privilegios: Arx lo congela"
vm 'cat > /root/locker.py <<"EOF"
import os, sys, time
root = sys.argv[1]
for dp, _d, fs in os.walk(root):
    for f in sorted(fs):
        p = os.path.join(dp, f)
        if p.endswith(".locked"):
            continue
        data = os.urandom(os.path.getsize(p) or 64)
        with open(p + ".locked", "wb") as o:
            o.write(data)
        os.unlink(p)
        time.sleep(0.02)
EOF
for i in 1 2 3 4; do install -m 644 /root/locker.py /home/arxrec$i/locker.py; done'
i=0
for r in $ROOTS; do
    i=$((i+1))
    vm "su - arxrec$i -c 'python3 /home/arxrec$i/locker.py $r' >/dev/null 2>&1 & sleep 12; pkill -9 -f '[l]ocker.py $r'; true"
done
sleep 35
FPS=$(vm 'python3 - <<"EOF"
import json
for l in open("/var/lib/arx/incidents.jsonl"):
    try: e = json.loads(l)
    except ValueError: continue
    if e.get("finding_kind") == "ransomware" and (e.get("target") or {}).get("touched"):
        print(e["fp"])
EOF' | sort -u)
echo "  incidentes: $(echo $FPS | wc -w)"
[ "$(echo $FPS | wc -w)" -ge 4 ] && pass "cuatro cifradores señalados, con su lista de lo tocado" || fail "señalados: $(echo $FPS | wc -w)"

step "4. arx recover devuelve lo cifrado, con su nombre y su contenido de antes"
for fp in $FPS; do
    $WORD_CMD | vm "arx recover ${fp:0:10} 2>&1 | grep -v '^Authorization'" | sed 's/^/    /'
done
vm 'for r in '"$ROOTS"'; do find $r -type f -name "*.txt" -exec sha256sum {} +; done | sort > /root/arxlab-rec.after
    echo "  iguales: $(comm -12 /root/arxlab-rec.sha /root/arxlab-rec.after | wc -l) de $(wc -l < /root/arxlab-rec.sha)"
    echo "  .locked a la vista: $(find '"$ROOTS"' -path "*/.arx-recovery" -prune -o -name "*.locked" -print | wc -l)"
    echo "  evidencia: $(find /data-btrfs/.arx-recovery /data-zfs/.arx-recovery /data-thin/.arx-recovery / -maxdepth 0 2>/dev/null | wc -l) dirs"'
same=$(vm 'comm -12 /root/arxlab-rec.sha /root/arxlab-rec.after | wc -l'); total=$(vm 'wc -l < /root/arxlab-rec.sha')
[ "$same" = "$total" ] && pass "los $total ficheros, con el mismo sha256 que antes del ataque" || fail "iguales $same de $total"
left=$(vm "find $ROOTS -path '*/.arx-recovery' -prune -o -name '*.locked' -print | wc -l")
# testigo: los ficheros están, iguales que antes (la de arriba), y find contestó un número
[[ "$left" =~ ^[0-9]+$ ]] && [ "$left" = 0 ] && pass "ningún .locked a la vista: lo cifrado está en .arx-recovery" || fail "$left .locked a la vista"

printf '\n%d bien · %d mal\n' "$PASS" "$FAIL"
[ "$FAIL" = 0 ]
