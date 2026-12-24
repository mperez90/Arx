# Víctima con systemd + atacante, con Arx instalado desde el .deb y como servicio: lo comparten
# lab/systemd-lab.sh y lab/normal-day.sh. Todo es efímero.
SUF=$$
NET=arxsd-$SUF
VIC=arxsdv-$SUF
ATT=arxsda-$SUF
# rc14: el superadmin del lab (lo crea `arx setup` desde un fichero de respuestas, como una instalación desatendida)
ACCT=labadmin
KEY="una clave larga del laboratorio"
LASTWIN=$(mktemp)
FAILED=0
cleanup() {
  rm -f "$LASTWIN"
  docker stop -t 2 "$VIC" "$ATT" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

step() { echo; echo "══ $1 ══"; }
# El DNS de un contenedor son reglas NAT en su firewall. `systemctl start nftables` hace `flush
# ruleset` y se las lleva: sin esto, apt y los nombres dejan de funcionar y el lab mide otra cosa.
docker_dns_save() { docker exec "$VIC" sh -c 'nft list table ip nat > /var/tmp/docker-dns.nft'; }
docker_dns_restore() { docker exec "$VIC" sh -c 'nft list table ip nat >/dev/null 2>&1 || nft -f /var/tmp/docker-dns.nft'; }
pass() { echo "[PASS] $1"; }
fail() { echo "[FAIL] $1"; FAILED=1; }
v() { docker exec "$VIC" "$@"; }
a() { docker exec "$ATT" "$@"; }
# check "<descripción>" <comando...>: PASS si el comando acaba en 0
check() { local d="$1"; shift; if "$@"; then pass "$d"; else fail "$d"; fi; }
# wait_for <segundos> <comando...>
wait_for() { local n="$1"; shift; local i; for i in $(seq "$n"); do "$@" && return 0; sleep 1; done; return 1; }
# rc14: un código NUEVO de la cuenta del lab. Cada código vale una sola vez (también entre la terminal y el chat, que
# es esa misma cuenta): si ya se usó el de esta ventana de 30 s, se espera a la siguiente. El código es el de la
# ventana que se apunta, no el de la hora en que corre Python: antes, llamado en el borde de una ventana, salía el de la
# siguiente sin apuntarla, el acode de después lo repetía y Arx lo rechazaba por usado («autorizado desde el chat, la
# llave plantada ya no está», lab de feat/0.1.2-lim-varios, run 49523152445). Arx acepta el de la ventana anterior.
acode() {
  local w last; w=$(( $(date +%s) / 30 )); last=$(cat "$LASTWIN" 2>/dev/null); last=${last:-0}
  if [ "$w" -le "$last" ]; then sleep $(( 30 - $(date +%s) % 30 + 1 )); w=$(( $(date +%s) / 30 )); fi
  echo "$w" > "$LASTWIN"
  vpy "import base64
from arx import totp
$(lab_secret_py "$ACCT")
print(totp._code(base64.b32decode(secret), $w))"
}
# 0.1.2 (revisión de L3): el secreto TOTP de una cuenta ya no está en secrets.json en cuanto el gate lo tiene (y con la
# autoprotección, solo el gate puede leer su fichero). El lab lo toma como lo haría la persona: del fichero de alta que
# deja `arx setup` (el superadmin) o del que el propio lab guardó al dar de alta a un subadmin (/root/lab-totp-<cuenta>)
lab_secret_py() {
  cat <<PY
import pathlib, re
from arx import config
_n = '$1'
secret = (config.load_secrets().get('accounts_totp') or {}).get(_n) or ''
_p = pathlib.Path('/root/lab-totp-' + _n)
if not secret and _p.exists():
    secret = _p.read_text().strip()
_e = config.config_dir() / ('enroll-' + _n + '.txt')
if not secret and _e.exists():
    _m = re.search(r'secret=([A-Z2-7]+)', _e.read_text())
    secret = _m.group(1) if _m else ''
PY
}
# Lo que pide una cuenta: su nombre (ARX_ACCOUNT), su clave y su código por stdin, como cualquier script sin terminal.
acct() {
  local c out; c=$(acode)
  out=$(printf '%s\n%s\n' "$KEY" "$c" | docker exec -i -e ARX_ACCOUNT="$ACCT" "$VIC" arx "$@" 2>/dev/null)
  printf '%s\n' "$out"
  # 0.1.2 (relevo de cuentas): «el gate no contesta» salió en la CI en sitios distintos y sin rastro; si vuelve, lo que
  # hace falta para entenderlo
  case "$out" in *"gate is not answering"*) gate_diag >&2 ;; esac
}
gate_diag() {
  echo "  · diagnóstico del gate ($(date -u +%T)):"
  docker exec "$VIC" bash -c 'systemctl show -p ActiveState,SubState,MainPID,NRestarts,ExecMainStartTimestampMonotonic arx-gate arx | tr "\n" " "; echo
    g=$(systemctl show -p MainPID --value arx-gate); echo "hilos del gate: $(ls /proc/$g/task 2>/dev/null | wc -l) · tareas: $(cat /sys/fs/cgroup/system.slice/arx-gate.service/pids.current 2>/dev/null)/$(cat /sys/fs/cgroup/system.slice/arx-gate.service/pids.max 2>/dev/null)"
    for t in /proc/$g/task/*; do echo "  $(cat $t/comm 2>/dev/null) $(cut -d" " -f3 $t/stat 2>/dev/null) $(cat $t/wchan 2>/dev/null)"; done | sort | uniq -c | head -20
    python3 -c "import sys, time; sys.path.insert(0, \"/usr/lib/arx/arx.pyz\"); from arx.modules import selfprotect as s
t = time.time(); r = s.ask_gate({\"op\": \"status\"}, timeout=10); print(\"status:\", bool(r), r and bool(r.get(\"accounts\")), round(time.time() - t, 2), \"s\")
s.forget_identity(); u = \"arx-gate.service\"; m = s._systemd_main(u)
print(\"identidad del gate vista por un cliente: MainPID\", m, \"comienzo\", m and s._stat(m) and s._stat(m)[1] / s._clk_tck(), \"tiempos\", s._unit_times(u), \"candidatos\", s._candidates(u), \"main\", s._main_pid(u), \"forged\", s._forged.get(u), \"duda\", s._ambiguous.get(u))"
    ls -la /run/arx/ 2>&1 | head -5
    journalctl -u arx-gate --no-pager -o short-monotonic -n 25 --since -10min' 2>&1 | sed 's/^/    /' | cut -c1-220
}
word() { acct "$@"; }   # los labs de antes de rc14 lo llamaban así

reaches() { a nc -z -w 3 victim "$1" 2>/dev/null; }
# Arx corre como root con el .deb: un trozo de Python con su mismo código
vpy() { docker exec -i "$VIC" python3 -c "import sys; sys.path.insert(0, '/usr/lib/arx/arx.pyz'); $1"; }
# alta12: lo que Arx deja en el sistema (unidades en marcha o fallidas, sus ficheros, directorios, bpffs, reglas de
# auditd cargadas, su tabla de nftables y el programa), para comparar antes de instalarlo y después de purgarlo
arx_traces() {
  v bash -c '{
    systemctl list-units --all --plain --no-legend "arx*" 2>/dev/null | awk "\$3 != \"inactive\" {print \"unit\", \$1, \$2, \$3, \$4}"
    find /etc/systemd/system /etc/audit /etc/dpkg /usr/lib/arx -name "*arx*" 2>/dev/null | sed "s/^/file /"
    ls -d /etc/arx /var/lib/arx /run/arx /usr/lib/arx 2>/dev/null | sed "s/^/dir /"
    ls /sys/fs/bpf 2>/dev/null | grep "^arx" | sed "s/^/bpffs /"
    if command -v auditctl >/dev/null 2>&1; then auditctl -l 2>/dev/null | grep -E "key=arx|-k arx" | sed "s/^/audit /"; fi
    nft list table inet arx >/dev/null 2>&1 && echo "nft table inet arx"
    command -v arx >/dev/null 2>&1 && echo "program arx"
  } | sort'
}
# Libera lo que caduca, como si hubiera pasado el techo de la reincidencia (7 días; la cuenta no caduca)
release() {
  vpy "from datetime import datetime, timedelta, timezone as t
from arx.modules import response as r
r.expire_blocks(now=datetime.now(t.utc) + timedelta(days=8))"
}
# Pizarra limpia entre escenarios: si no, el freno y "reaparece → decide tú" los mezclan
slate() {
  release
  vpy "from arx import config
from arx.modules import response as r
for path in (r._findings_path(), r._blocks_path(), r._actions_path(), r._pending_path()):
    config.write_json(path, {} if 'findings' in path.name else [])"
  v nft flush set inet arx scan4 2>/dev/null || true
  v nft flush set inet arx block_ipv4 2>/dev/null || true
  v nft flush set inet arx scan_block4 2>/dev/null || true
}
# la salida primero: con pipefail, `grep -q` puede cortar la tubería y dar fallo aunque la línea esté.
# 0.1.2 (03-H2): un escaneo (solo SYN) va a scan_block4, que corta sus conexiones nuevas; la fuerza bruta, a block_ipv4
in_block_set() {
  local out; out=$(v nft list set inet arx block_ipv4 2>/dev/null; v nft list set inet arx scan_block4 2>/dev/null)
  grep -q "$1" <<<"$out"
}
scan_clean() { v nft flush set inet arx scan4 2>/dev/null || true; }

lab_up() {
step "contenedores"
# el índice de apt, el del snapshot fijado con los digests (scripts/ci-apt), en la imagen y en el atacante
read -r -a APT_BUILD <<< "$(scripts/ci-apt build-args)"
read -r -a APT_ARGS <<< "$(scripts/ci-apt docker-args)"
APT_PIN=$(scripts/ci-apt prelude); export APT_PIN
docker build -q "${APT_BUILD[@]}" --build-arg APT_PIN -t arx-lab-systemd lab/systemd >/dev/null || exit 1
docker network create "$NET" >/dev/null
docker run -d --rm --name "$VIC" --privileged --cgroupns=host --pids-limit 4000 --memory 3g \
  --network "$NET" --network-alias victim \
  -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock \
  -v "$PWD":/src:ro arx-lab-systemd >/dev/null
docker run -d --rm --name "$ATT" --network "$NET" --network-alias attacker "${APT_ARGS[@]}" -e APT_PIN \
  -v "$PWD":/src:ro "$(scripts/ci-image ubuntu2204)" bash -c '
  export DEBIAN_FRONTEND=noninteractive
  sh -c "$APT_PIN" >>/tmp/setup.log 2>&1
  apt-get -o Acquire::Retries=5 update -qq >>/tmp/setup.log 2>&1
  apt-get -o Acquire::Retries=5 install -y -qq nmap netcat-openbsd sshpass curl procps python3 >>/tmp/setup.log 2>&1
  mkfifo /tmp/c2in
  (tail -f /tmp/c2in | nc -lk 4444 >/tmp/c2out 2>&1) &
  touch /ready; sleep infinity' >/dev/null
# el archivo de Ubuntu a veces tarda minutos (CI, 2026-12-09): más margen y, si no, su apt en vez de un fallo mudo
wait_for 600 a test -f /ready || { echo "el atacante no arrancó; su apt:"; a tail -25 /tmp/setup.log; exit 1; }
wait_for 60 bash -c "docker exec $VIC systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded'"
ATTACKER_IP=$(v python3 -c "import socket; print(socket.gethostbyname('attacker'))")
echo "atacante: $ATTACKER_IP · pid 1: $(v cat /proc/1/comm)"
# sshd admite contraseña y root tiene una: es la "otra cuenta de administración" que debe quedar
v bash -c 'echo root:arxlab | chpasswd; sed -i "s/^#\?PasswordAuthentication.*/PasswordAuthentication yes/" /etc/ssh/sshd_config; systemctl restart ssh
  useradd -m -s /bin/bash bob; echo bob:clave-bob | chpasswd
  for p in 9001 9002 9003 9004 9005 9006 9007 9008 9009 9010; do systemd-run --quiet --unit=senuelo-$p nc -k -l $p; done'

step "instalación real: .deb, setup por consola, recon, learn, seal, servicio"
# nftables habilitado con su configuración por defecto, que trae su propia `chain input` (B22)
docker_dns_save
v systemctl start nftables
docker_dns_restore
ARX_BEFORE=$(arx_traces)   # alta12: lo de Arx antes de instalarlo (al final, purgado, igual)
v bash -c 'rm -rf /build && mkdir /build && cp -r /src/src /src/packaging /build/ && cd /build && packaging/build-deb.sh 2>&1 | tail -1 && dpkg -i dist/arx_all.deb >/dev/null'
check "el paquete instala arx" v arx --version
# Sin proveedores LLM. rc14: desatendido, desde un fichero de respuestas 0600 con el superadmin; su autenticador y sus
# palabras quedan en un fichero 0600 que la persona recoge y borra (aquí lo lee el lab para calcular los códigos).
docker exec -i "$VIC" bash -c "umask 077; cat > /root/answers.json" <<JSON
{"lang": "en", "admin_name": "$ACCT", "admin_key": "$KEY", "require_key": false, "baseline_days": 1, "tier": "core",
 "min_sev": "high", "ip_response": "block"}
JSON
v arx setup --answers /root/answers.json >/dev/null 2>&1
check "arx setup deja la configuración" v test -s /etc/arx/config.json
check "y el superadmin, con su alta en un fichero 0600" v bash -c "test \"\$(stat -c %a /etc/arx/enroll-$ACCT.txt)\" = 600"
v rm -f /root/answers.json
# una llave legítima de root: lo que una autorización deberá poder restaurar si la alteran
v bash -c 'install -d -m 700 /root/.ssh; ssh-keygen -q -t ed25519 -N "" -f /root/.ssh/id_lab -C legitima; cat /root/.ssh/id_lab.pub > /root/.ssh/authorized_keys; chmod 600 /root/.ssh/authorized_keys'
v arx recon >/dev/null; v arx learn >/dev/null; v arx learn >/dev/null
v arx learn --seal | tail -3
check "con nftables habilitado, la tabla de Arx queda completa (B22)" bash -c "docker exec $VIC nft list chain inet arx input | grep -q @scan4"
v arx canaries plant >/dev/null
v arx service install --enforce | tail -1
check "el servicio queda activo" wait_for 10 v systemctl is-active -q arx
check "el unit lleva --enforce" v grep -q -- "guard --enforce" /etc/systemd/system/arx.service
}
