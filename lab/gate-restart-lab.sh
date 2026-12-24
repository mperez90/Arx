#!/usr/bin/env bash
# Lab de reinicios del gate con la autoprotección puesta (revisión 0.1.2, gatefix), en una VM de Lima con el LSM bpf
# (Debian 13). `arx protect on` dejaba la VM colgada: arx-gate no salía (un hilo en D en fsnotify_destroy_group) y
# desde ahí sudo y systemctl esperaban para siempre. Comprueba, con el paquete de este árbol:
#   1. el núcleo: por qué el grupo de permiso va el último (lab/fanotify-order.py) y que los grupos de Gate.open salen
#      limpios con SIGKILL y con SIGTERM aunque haya un permiso pendiente;
#   2. Arx en guardia (--enforce), gate observando, cebos puestos y `arx protect on`;
#   3. ARX_GATE_RESTARTS (20) × `systemctl restart arx-gate` mientras dos bucles abren lo que el gate retiene
#      (sudo lee /etc/sudoers, cat /etc/shadow): ninguno se cuelga y el gate vuelve cada vez;
#   4. ARX_GATE_PROTECT_CYCLES (5) × de «off» a «on» como una persona (`arx protect on` reinicia el guardián y después
#      el gate: el guardián recién arrancado abre /etc/shadow justo cuando el gate se va; lo que colgaba la VM);
#   5. el gate no lanza sudo: ni un «unable to open /etc/sudoers» en el diario desde que arrancó, y ningún proceso
#      hijo en su cgroup; y quién administra le llega del guardián (`arx protect` lo cuenta);
#   6. la VM sigue viva: sudo responde al momento.
# Si algo se cuelga, restart.py guarda las pilas y lo deshace matando a quien espera (no hace falta sudo para ello).
#   bash lab/gate-restart-lab.sh        ARX_LIMA_VICTIM=cobk-d13 bash lab/gate-restart-lab.sh
set -uo pipefail
cd "$(dirname "$0")/.."
VM=${ARX_LIMA_VICTIM:-cobk-d13}
RESTARTS=${ARX_GATE_RESTARTS:-20}
CYCLES=${ARX_GATE_PROTECT_CYCLES:-5}
ACCT=labadmin
KEY="una clave larga del laboratorio"
PASS=0; FAIL=0
step() { printf '\n▸ %s\n' "$1"; }
pass() { echo "  ✓ $1"; PASS=$((PASS + 1)); }
fail() { echo "  ✗ $1"; FAIL=$((FAIL + 1)); }
check() { local name=$1; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }
v() { limactl shell "$VM" sudo "$@"; }
vb() { limactl shell "$VM" sudo bash -c "$1"; }

limactl list --format '{{.Status}}' "$VM" 2>/dev/null | grep -q Running || limactl start "$VM" >/dev/null 2>&1
check "el LSM bpf está activo en $VM" vb "grep -q bpf /sys/kernel/security/lsm"

step "copia de este árbol en la VM"
vb "rm -rf /tmp/arxsrc /var/tmp/arxlab-gr; mkdir -p /tmp/arxsrc /var/tmp/arxlab-gr"
git archive HEAD src packaging lab/fanotify-order.py lab/gate-restart | limactl shell "$VM" sudo tar xf - -C /tmp/arxsrc
vb "cp /tmp/arxsrc/lab/gate-restart/* /var/tmp/arxlab-gr/"

step "1. el núcleo y los grupos del gate (como root, en un tmpfs propio)"
OUT=$(vb "cd /tmp/arxsrc && python3 lab/fanotify-order.py" 2>&1); echo "$OUT" | sed 's/^/  /'
check "fanotify-order: el orden del núcleo y los grupos de Gate.open" grep -q "fanotify-order: .* 0 fallos" <<<"$OUT"

step "2. Arx en guardia, gate observando y la autoprotección puesta"
# con la autoprotección de una pasada anterior, el guardián no se deja parar: la cuenta del lab la quita antes
vb "command -v arx >/dev/null && [ -e /etc/systemd/system/arx.service.d/50-arx-protect.conf ] && \
    bash /var/tmp/arxlab-gr/acct.sh protect off >/dev/null 2>&1; true"
vb 'systemctl disable --now arx arx-gate arx-firewall 2>/dev/null; pkill -9 -f "[a]rx.pyz" 2>/dev/null
  export DEBIAN_FRONTEND=noninteractive
  apt-get -o DPkg::Lock::Timeout=300 purge -y -qq arx >/dev/null 2>&1
  rm -rf /etc/arx /var/lib/arx /etc/ld.so.preload /etc/systemd/system/arx*.service /etc/systemd/system/arx*.timer \
    /etc/systemd/system/arx-maintenance.slice /etc/systemd/system/*.service.d/9[01]-arx-*.conf \
    /etc/systemd/system/arx.service.d /run/arx
  nft delete table inet arx 2>/dev/null; systemctl daemon-reload
  dpkg -s nftables auditd >/dev/null 2>&1 || apt-get -o DPkg::Lock::Timeout=300 install -y -qq nftables auditd >/dev/null 2>&1
  systemctl enable --now auditd >/dev/null 2>&1'
check "paquete de este árbol instalado" vb "cd /tmp/arxsrc && packaging/build-deb.sh >/dev/null 2>&1 && \
    DEBIAN_FRONTEND=noninteractive dpkg -i ./dist/arx_all.deb >/dev/null 2>&1"
limactl shell "$VM" sudo bash -c "umask 077; cat > /root/answers.json" <<JSON
{"lang": "en", "admin_name": "$ACCT", "admin_key": "$KEY", "require_key": false, "baseline_days": 1, "tier": "core",
 "min_sev": "high", "ip_response": "block"}
JSON
check "arx setup desatendido (superadmin del lab)" vb "arx setup --answers /root/answers.json >/dev/null 2>&1"
vb "rm -f /root/answers.json; arx recon >/dev/null 2>&1; arx learn >/dev/null 2>&1; arx learn >/dev/null 2>&1
    arx learn --seal >/dev/null 2>&1; arx canaries plant >/dev/null 2>&1; arx service install --enforce >/dev/null 2>&1"
check "arx gate on (observar)" vb "bash /var/tmp/arxlab-gr/acct.sh gate on >/dev/null 2>&1"
sleep 3
check "arx protect on" vb "arx protect on >/dev/null 2>&1"
# gatefix5: con ProtectSystem=strict, /run era de solo lectura en la unidad (desde L1) y el socket no se creaba
SOCK='import sys; sys.path.insert(0, "/usr/lib/arx/arx.pyz")
from arx.modules import selfprotect
sys.exit(0 if selfprotect.ask_gate({"op": "status"}) else 1)'
check "el gate contesta en /run/arx/gate.sock (la autoprotección y el canal del guardián)" \
    vb "for i in \$(seq 20); do python3 -c '$SOCK' && exit 0; sleep 1; done; exit 1"
check "guardián y gate activos, el núcleo protege" vb "sleep 5; systemctl is-active -q arx && systemctl is-active -q arx-gate \
    && arx protect | grep -q 'bpf-lsm: nobody outside Arx'"
T0=$(vb "date +%s")
T0=${T0%$'\r'}
[[ "$T0" =~ ^[0-9]+$ ]] || { echo "la marca de tiempo de la VM no es un instante ($T0)"; exit 2; }
G=$(v systemctl show -p MainPID --value arx-gate | tr -d '\r')
echo "  grupos fanotify del gate (fd: marcas de sistema de ficheros):"
vb "for f in /proc/$G/fd/*; do case \$(readlink \$f) in *fanotify*) n=\${f##*/}; \
    echo \"    fd \$n: \$(grep -c 'fanotify sdev' /proc/$G/fdinfo/\$n) sb, \$(grep -c 'fanotify ino' /proc/$G/fdinfo/\$n) inodos, \
\$(grep -m1 flags /proc/$G/fdinfo/\$n | tr -s '\t' ' ')\";; esac; done"
# testigo: el grupo de permiso se encontró (perm no vacío); el «= 0» de dentro es la máscara de FAN_NONBLOCK
check "el grupo de permiso (sin FAN_NONBLOCK) tiene el número más alto" vb "perm=; hi=0
    for f in /proc/$G/fd/*; do case \$(readlink \$f) in *fanotify*) n=\${f##*/}; [ \$n -gt \$hi ] && hi=\$n
      fl=\$(awk '/^flags/{print \$2; exit}' /proc/$G/fdinfo/\$n); [ \$(( 0\$fl & 04000 )) = 0 ] && perm=\$n;; esac; done
    [ -n \"\$perm\" ] && [ \"\$perm\" = \"\$hi\" ]"

step "3. $RESTARTS reinicios de arx-gate con la autoprotección puesta y aperturas retenidas a la vez"
OUT=$(v timeout 1800 python3 /var/tmp/arxlab-gr/restart.py restarts "$RESTARTS" --pressure 2>&1); echo "$OUT" | sed 's/^/  /'
check "$RESTARTS/$RESTARTS reinicios limpios, ninguno colgado" grep -q "RESULTADO restarts: $RESTARTS/$RESTARTS" <<<"$OUT"

step "4. $CYCLES veces de «off» a «on» (arx protect on reinicia el guardián y después el gate)"
OUT=$(v timeout 3000 python3 /var/tmp/arxlab-gr/restart.py protect "$CYCLES" 2>&1); echo "$OUT" | sed 's/^/  /'
check "$CYCLES/$CYCLES ciclos limpios, ninguno colgado" grep -q "RESULTADO protect: $CYCLES/$CYCLES" <<<"$OUT"

step "5. el gate no lanza procesos (ni sudo, ni zpool, ni dpkg-query) y sabe quién administra"
# solo lo que registró un sudo del cgroup del gate (la propia orden de esta consulta también sale en el registro de sudo)
N=$(vb "journalctl --no-pager -o cat --since @$T0 -t sudo _SYSTEMD_UNIT=arx-gate.service | grep -c 'unable to open'" \
    | tr -d '\r')
echo "  «unable to open /etc/sudoers» de un sudo lanzado por el gate: ${N:-?} desde el paso 2"
check "ninguno" test "${N:-1}" = 0
# gatefix3: ningún hijo del gate, nunca: su cgroup solo tiene al gate. Mirando cada 50 ms, en reposo y mientras alguien
# intenta cargar un módulo desde una sesión (el guardián de módulos lo niega y el gate lo apunta)
NOKIDS='G=$(systemctl show -p MainPID --value arx-gate); for i in $(seq 200); do
    for p in $(cat /sys/fs/cgroup/system.slice/arx-gate.service/cgroup.procs); do
      [ "$p" = "$G" ] || { echo "    hijo del gate: $p $(tr "\0" " " < /proc/$p/cmdline)"; exit 1; }; done; sleep 0.05; done; exit 0'
check "ningún hijo del gate (10 s mirando)" vb "$NOKIDS"
MOD=$(vb "for m in dummy loop vcan nlmon; do modinfo \$m >/dev/null 2>&1 && ! grep -q \"^\$m \" /proc/modules && { echo \$m; break; }; done" \
    | tr -d '\r')
echo "  módulo de prueba: ${MOD:-ninguno disponible}"
if [ -n "$MOD" ]; then
    # desde user.slice (como una sesión): el guardián de módulos lo niega en el núcleo y el gate lo apunta
    vb "systemctl stop arxlab-modprobe 2>/dev/null; systemctl reset-failed arxlab-modprobe 2>/dev/null
        systemd-run -q --unit=arxlab-modprobe --slice=user.slice sh -c 'sleep 1; for i in 1 2 3 4 5 6; do \
        modprobe $MOD; modprobe -r $MOD; sleep 0.5; done'"
    check "ningún hijo del gate mientras se intenta cargar $MOD" vb "$NOKIDS"
    vb "journalctl -u arxlab-modprobe --no-pager -o cat --since -2min | tail -2 | sed 's/^/    modprobe: /'; modprobe -r $MOD 2>/dev/null; true"
fi
# gatefix4: la barrera del núcleo (seccomp, en todos los hilos del gate de la unidad real), además de la de Python
check "la barrera del núcleo contra procesos nuevos está puesta en el gate (seccomp en todos sus hilos)" vb \
    "python3 -c 'import json, sys; st = json.load(open(\"/var/lib/arx/gate_state.json\")); \
print(\"    \", st.get(\"no_processes\")); sys.exit(0 if (st.get(\"no_processes\") or {}).get(\"kernel\") else 1)' && \
    G=\$(systemctl show -p MainPID --value arx-gate) && for t in /proc/\$G/task/*; do \
      grep -q 'Seccomp:[[:space:]]*2' \$t/status || exit 1; done"
R=$(vb "journalctl --no-pager -o cat --since @$T0 -u arx-gate | grep -c 'never runs processes'" | tr -d '\r')
echo "  intentos del gate de lanzar un proceso (rechazados): ${R:-?}"
check "ninguno: nada en el gate intenta lanzar un proceso" test "${R:-1}" = 0
# ZFS no está en la VM: la misma ruta del gate (discos montados con un montaje zfs en mountinfo), con el código del
# paquete instalado y la red de seguridad puesta: si intentara `zpool`, lo diría
ZFS='import sys; sys.path.insert(0, "/usr/lib/arx/arx.pyz")
from arx.modules import gate, kguard
gate._forbid_processes()
mi = "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n40 22 0:52 / /tank rw - zfs tank rw\n"
kguard.mounted_devs(mi, zfs_devices=[])
sys.exit(1 if gate._refused_where else 0)'
check "con ZFS montado, el gate no lanza zpool (los discos se los pasa el guardián)" vb "python3 -c '$ZFS'"
# una cuenta sin administración con su user-<uid>.slice: el guardián la comprueba (con sudo, que allí sí puede) y se lo
# dice al gate; el gate no pregunta a nadie
vb "useradd -m arxlabuser 2>/dev/null; systemd-run -q --uid=arxlabuser --unit=arxlab-session -p Slice=user-\$(id -u arxlabuser).slice sleep 600"
ACC='import json, sys; sys.path.insert(0, "/usr/lib/arx/arx.pyz")
from arx.modules import selfprotect
a = (selfprotect.ask_gate({"op": "status"}) or {}).get("kcover_accounts") or {}
print(json.dumps(a)); sys.exit(0 if a.get("from_guard") and a.get("nonadmins") else 1)'
check "quién administra le llega del guardián al gate, también quién no (hasta 3 min)" \
    vb "for i in \$(seq 60); do python3 -c '$ACC' >/tmp/arxlab-acc 2>&1 && { cat /tmp/arxlab-acc; exit 0; }; sleep 3; done; cat /tmp/arxlab-acc; exit 1"

step "6. la VM sigue viva"
check "sudo responde al momento" python3 -c "import subprocess, sys
sys.exit(subprocess.run(['limactl', 'shell', '$VM', 'sudo', 'true'], timeout=20).returncode)"
vb "systemctl stop arxlab-session 2>/dev/null; userdel -r arxlabuser 2>/dev/null; true"

echo
echo "gate-restart-lab: $PASS ok, $FAIL fallos"
[ "$FAIL" = 0 ]
