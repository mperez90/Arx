#!/usr/bin/env bash
# 0.1.3 · F2: the per-account action log (`arx users actions`) on a real VM (Debian 13 from Lima), with the package
# built from this tree. The scenarios are done by operator accounts that log in over SSH inside the VM (each login is
# its own audit session), so whatever Arx contains is them, never the lab's own user:
#   · labop2, inside the change window of the lab's Arx account (arx protect unlock from that same session): a cron
#     task, attributed to the Arx account;
#   · labop: a command with sudo, a package installed (apt-get), a new account (useradd), a service created and
#     enabled (systemctl enable --now), a cron task, then what an intruder does: an SSH key added to root, a program
#     from /tmp run as root and a port opened;
#   · each one must be in the log with the account that did it (through sudo) and its certainty; the audit watch
#     self-test says whether auditd's file watches fire in this VM: if they do, the cron task, the key and the unit
#     file are strong; if not, they are attributed to the session by the sudo command that names them (weak);
#   · the chain verifies, its head is anchored in the incident log, an edited line is caught (--verify and the incident
#     on the next write); retention and expiry orders answer;
#   · a flood from /tmp: labfl runs 3000 different programs from /tmp and, in the middle, sudo useradd: the account
#     is in the log, the runs past the quota are counted in one line, the flood is a finding; labop's own lines are
#     all there; a 64 MiB program with 120 hard links is read once;
#   · labfg, as root, changes the loginuid of its process to labop2's: that change is an action of labfg, and what runs
#     after it is weak, with its reason;
#   · cost: the guard's CPU at rest with the log on and off, an exec storm from a session with it on and off, the
#     collector's cost per sweep, and the size of what was written.
# Outputs go to $OUT (lab-out/actions next to this tree by default).
#   bash lab/actions-lab.sh                     # creates the VM f2-d13 if missing (Debian 13)
#   ARX_LIMA_VICTIM=other-d13 bash lab/actions-lab.sh
#   ARX_LAB_DELETE=1 bash lab/actions-lab.sh    # and deletes it at the end
#   ARX_LAB_REST_S=120 bash lab/actions-lab.sh  # shorter CPU windows (300 s each by default)
set -uo pipefail
cd "$(dirname "$0")/.."
VM=${ARX_LIMA_VICTIM:-f2-d13}
OUT=${ARX_LAB_OUT:-$PWD/lab-out/actions}
ACCT=labadmin
KEY="una clave larga del laboratorio"
REST_S=${ARX_LAB_REST_S:-300}
PASS=0; FAIL=0
mkdir -p "$OUT"
step() { printf '\n▸ %s\n' "$1"; }
pass() { echo "  ✓ $1"; PASS=$((PASS + 1)); }
fail() { echo "  ✗ $1"; FAIL=$((FAIL + 1)); }
check() { local name=$1; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }
v() { limactl shell "$VM" sudo "$@"; }
vb() { limactl shell "$VM" sudo bash -c "$1"; }
within() { local t=$1; shift; local end=$(( $(date +%s) + t )); while :; do "$@" 2>/dev/null && return 0
  [ "$(date +%s)" -ge "$end" ] && return 1; sleep 5; done; }
cleanup() { [ "${ARX_LAB_DELETE:-0}" = 1 ] && limactl delete -f "$VM" >/dev/null 2>&1; true; }
trap cleanup EXIT
# as <account> <script file in the VM>: a login of that account over SSH inside the VM, running the script
as() { vb "ssh -q -i /root/lab-$1-key -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            $1@127.0.0.1 bash -s < $2"; }
# the actions of an account, as JSON, in /root/acts-<account>.json of the VM
acts() { vb "arx users actions $1 --json > /root/acts-$1.json 2>/dev/null"; }
# has <account> <what> [python condition on `a`]: a recorded action (the condition travels in base64)
has() { v python3 /root/has.py "/root/acts-$1.json" "$2" "$(printf '%s' "${3:-True}" | base64 | tr -d '\n')"; }
waitfor() { local end=$(( $(date +%s) + ${4:-180} )); while :; do acts "$1"; has "$1" "$2" "${3:-True}" && return 0
  [ "$(date +%s)" -ge "$end" ] && return 1; sleep 5; done; }
# the guard's CPU, from /proc/<pid>/stat: "pid ticks hz"
cpu() { vb 'p=$(systemctl show -p MainPID --value arx); echo "$p $(awk "{print \$14+\$15}" /proc/$p/stat) $(getconf CLK_TCK)"'; }
pct() { python3 -c "import sys; a, b, s = sys.argv[1].split(), sys.argv[2].split(), float(sys.argv[3])
print(f'{(int(b[1]) - int(a[1])) / int(a[2]) / s * 100:.3f}' if a[0] == b[0] else '?')" "$1" "$2" "$3"; }
secs() { python3 -c "import sys; a, b = sys.argv[1].split(), sys.argv[2].split()
print(f'{(int(b[1]) - int(a[1])) / int(a[2]):.2f}' if a[0] == b[0] else '?')" "$1" "$2"; }
actions_on() { vb "python3 - <<'PY'
import json; p='/etc/arx/config.json'; c=json.load(open(p)); c.setdefault('actions', {})['enabled']=$1; json.dump(c, open(p,'w'))
PY"; }

step "the VM ($VM, Debian 13)"
if ! limactl list -q 2>/dev/null | grep -qx "$VM"; then
  limactl create --name="$VM" --tty=false --cpus=2 --memory=2 --disk=10 template://debian-13 >/dev/null 2>&1 \
    || { echo "could not create the VM"; exit 2; }
fi
limactl list --format '{{.Status}}' "$VM" | grep -q Running || limactl start "$VM" >/dev/null 2>&1
check "the VM answers" v true

step "dependencies, the operator accounts and this tree in the VM"
vb 'export DEBIAN_FRONTEND=noninteractive; apt-get -o DPkg::Lock::Timeout=300 update -qq >/dev/null 2>&1
    apt-get -o DPkg::Lock::Timeout=300 install -y -qq nftables auditd openssh-server acl >/dev/null 2>&1
    systemctl enable --now auditd ssh >/dev/null 2>&1
    install -d -m 700 /root/.ssh; touch /root/.ssh/authorized_keys; chmod 600 /root/.ssh/authorized_keys
    install -d -m 755 /etc/arxlab
    for u in labop labop2 labbench labfl labfg; do
      id $u >/dev/null 2>&1 || useradd -K SUB_UID_COUNT=0 -K SUB_GID_COUNT=0 -m -s /bin/bash $u
      echo "$u ALL=(ALL) NOPASSWD: ALL" > /etc/sudoers.d/80-$u; chmod 440 /etc/sudoers.d/80-$u
      [ -s /root/lab-$u-key ] || ssh-keygen -q -t ed25519 -N "" -C $u -f /root/lab-$u-key
      install -d -m 700 -o $u -g $u /home/$u/.ssh
      install -m 600 -o $u -g $u /root/lab-$u-key.pub /home/$u/.ssh/authorized_keys
    done
    [ -s /etc/arxlab/labf2.pub ] || ssh-keygen -q -t ed25519 -N "" -C labf2 -f /root/labf2-key
    cp /root/labf2-key.pub /etc/arxlab/labf2.pub; chmod 644 /etc/arxlab/labf2.pub
    visudo -c >/dev/null; true'
vb "rm -rf /tmp/arxsrc && mkdir -p /tmp/arxsrc"
COPYFILE_DISABLE=1 tar --no-xattrs --no-mac-metadata -cf - src packaging 2>/dev/null | limactl shell "$VM" sudo tar xf - -C /tmp/arxsrc
limactl shell "$VM" sudo tee /root/has.py >/dev/null <<'PY'
import base64, json, sys
d = json.load(open(sys.argv[1]))
cond = base64.b64decode(sys.argv[3]).decode()
sys.exit(0 if any(a.get("what") == sys.argv[2] and eval(cond, {}, {"a": a}) for a in d.get("actions", [])) else 1)
PY
check "python3, auditd and sshd" vb "command -v python3 >/dev/null && systemctl is-active -q auditd && systemctl is-active -q ssh"
printf 'true\n' | limactl shell "$VM" sudo tee /root/noop.sh >/dev/null
check "the operators log in over SSH" as labop /root/noop.sh

step "Arx: the package of this tree and an unattended arx setup (start guarding now)"
check "package built and installed" vb "cd /tmp/arxsrc && packaging/build-deb.sh >/dev/null 2>&1 && \
    DEBIAN_FRONTEND=noninteractive dpkg -i ./dist/arx_all.deb >/dev/null 2>&1 && arx --version"
limactl shell "$VM" sudo bash -c "umask 077; cat > /root/answers.json" <<JSON
{"lang": "es", "admin_name": "$ACCT", "admin_key": "$KEY", "require_key": false, "baseline_days": 1, "tier": "core",
 "min_sev": "high", "ip_response": "block", "start_now": "y"}
JSON
vb "arx setup --answers /root/answers.json > /root/setup.out 2>&1; rm -f /root/answers.json"
v cat /root/setup.out > "$OUT/setup.txt"
check "arx.service running" within 120 v systemctl is-active -q arx
check "the collector has looked at the files once (its starting point)" within 600 vb \
    "python3 -c 'import json,sys; sys.exit(0 if json.load(open(\"/var/lib/arx/actions-state.json\")).get(\"files_init\") else 1)'"
check "the dpkg lock is watched" within 120 vb "auditctl -l | grep -q 'dpkg/lock.*arx_pkg'"

step "labop2, inside the change window of the Arx account $ACCT (opened from its own session)"
CODE=$(limactl shell "$VM" sudo python3 -c "import base64, re, sys, time; sys.path.insert(0, '/usr/lib/arx/arx.pyz')
from arx import config, totp
s = (config.load_secrets().get('accounts_totp') or {}).get('$ACCT') or ''
e = config.config_dir() / 'enroll-$ACCT.txt'
if not s and e.exists():
    m = re.search(r'secret=([A-Z2-7]+)', e.read_text())
    s = m.group(1) if m else ''
print(totp._code(base64.b32decode(s), int(time.time() // 30)) if s else '')")
if [ -n "$CODE" ]; then
  printf '%s\n%s\n' "$KEY" "$CODE" | limactl shell "$VM" sudo bash -c 'umask 077; cat > /home/labop2/.unlock.in; chown labop2 /home/labop2/.unlock.in'
  limactl shell "$VM" sudo tee /root/scen-window.sh >/dev/null <<'SH'
sudo env ARX_ACCOUNT=labadmin arx protect unlock --minutes 3 < ~/.unlock.in > ~/unlock.out 2>&1; rm -f ~/.unlock.in
echo '0 3 * * * root /usr/bin/true' | sudo tee /etc/cron.d/labf2-window >/dev/null
sleep 2
SH
  as labop2 /root/scen-window.sh
  v cat /home/labop2/unlock.out > "$OUT/unlock.txt" 2>/dev/null
  check "the window opened" grep -qi "abiert\|open" "$OUT/unlock.txt"
  check "what labop2 did inside it is attributed to the Arx account $ACCT" waitfor labop2 task_create \
      "a['object']['path'] == '/etc/cron.d/labf2-window' and a['who'].get('arx_account') == '$ACCT' and 'arx_window' in a['why']"
else
  fail "the lab account's authenticator code could not be computed"
fi

step "labop: sudo, a package, an account, a service, cron; then a key to root, a program from /tmp, a port"
FP=$(vb "ssh-keygen -lf /etc/arxlab/labf2.pub | cut -d' ' -f2")
limactl shell "$VM" sudo tee /root/scen-op.sh >/dev/null <<'SH'
sudo id >/dev/null
sudo DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq sl >/dev/null 2>&1
sudo useradd -m -s /bin/bash labf2
printf '[Unit]\nDescription=labf2\n[Service]\nExecStart=/usr/bin/sleep infinity\n[Install]\nWantedBy=multi-user.target\n' | sudo tee /etc/systemd/system/labf2.service >/dev/null
sudo systemctl daemon-reload; sudo systemctl enable --now labf2 >/dev/null 2>&1
echo '*/5 * * * * root /usr/bin/true' | sudo tee /etc/cron.d/labf2 >/dev/null
sleep 3
cat /etc/arxlab/labf2.pub | sudo tee -a /root/.ssh/authorized_keys >/dev/null
cp /usr/bin/true /tmp/labf2-x; sudo /tmp/labf2-x
nohup python3 -m http.server 18765 >/dev/null 2>&1 &
sleep 6
SH
as labop /root/scen-op.sh
check "sudo: strong, by labop" waitfor labop sudo "a['certainty'] == 'strong' and 'useradd' in a['object']['command']"
check "package installed: sl, strong (labop's dpkg run)" waitfor labop package_install \
    "a['object']['package'] == 'sl' and a['certainty'] == 'strong' and 'package_run' in a['why']"
check "account created: labf2, strong (the account tool's own audit record)" waitfor labop account_create \
    "a['object']['account'] == 'labf2' and a['certainty'] == 'strong'"
check "unit enabled: strong (labop's systemctl names it; systemd writes the link)" waitfor labop service_enable \
    "a['object']['unit'] == 'labf2.service' and a['certainty'] == 'strong' and 'names_object' in a['why']"
# a write is strong with auditd's record of it (the kernel's identity at the write and the inode); where auditd's file
# watches do not fire (some kernels of virtual machines), the sudo command that names the file says who (weak)
WROTE="(a['certainty'] == 'strong' and 'kernel_audit' in a['why']) or 'near_command' in a['why']"
check "unit created: by labop (auditd, or the sudo command that names it)" waitfor labop service_create \
    "a['object']['unit'] == 'labf2.service' and ($WROTE)"
check "cron task: by labop" waitfor labop task_create "a['object']['path'] == '/etc/cron.d/labf2' and ($WROTE)"
check "SSH key added to root, by fingerprint: by labop" waitfor labop ssh_key_add "a['object']['fingerprint'] == '$FP' and ($WROTE)"
if has labop task_create "a['object']['path'] == '/etc/cron.d/labf2' and a['certainty'] == 'strong'"; then WATCHES=1
  echo "  (auditd's file watches fire here: the writes are strong)"
else WATCHES=0; echo "  (auditd's file watches do not fire here: the writes are attributed by the sudo command)"; fi
check "a program from /tmp run as root, however brief: strong (the kernel's record of the exec)" waitfor labop exec_file \
    "a['object']['path'] == '/tmp/labf2-x' and a['certainty'] == 'strong'"
check "no line says a package's own script was not from a package" bash -c "! limactl shell $VM sudo grep -q \
    '\"what\": \"exec_file\".*\"path\": \"/\(etc/update-motd.d\|var/lib/dpkg/info\)/' /var/lib/arx/actions.jsonl"
check "port 18765 opened: strong, by labop" waitfor labop port_open "a['object']['port'] == 18765 and a['certainty'] == 'strong'"
acts labop; v cat /root/acts-labop.json > "$OUT/actions-labop.json"
v env ARX_COLOR=never arx users actions labop > "$OUT/actions-labop.txt" 2>&1
v env ARX_COLOR=never arx users actions labop2 > "$OUT/actions-labop2.txt" 2>&1
v env ARX_COLOR=never arx users actions > "$OUT/actions-all.txt" 2>&1
cat "$OUT/actions-labop.txt"
check "every line names labop and its session" has labop sudo "a['who']['user'] == 'labop' and a['who']['ses'] is not None"
check "what sudo installed is in the name of whoever ran sudo, as root" has labop package_install \
    "a['who']['user'] == 'labop' and a['who'].get('euid') == 0"
check "the inventory card says how many actions" vb "env ARX_COLOR=never arx users --all 2>/dev/null | grep -q 'arx users actions labop'"
vb "python3 - <<'PY'
import json
for line in open('/var/lib/arx/incidents.jsonl', 'rb'):
    try:
        o = json.loads(line)
    except ValueError:
        continue
    if o.get('sev') in ('high', 'crit') or 'labop' in json.dumps(o):
        print(o.get('at'), o.get('sev'), o.get('kind'), str(o.get('detail'))[:150])
PY" > "$OUT/incidents-labop.txt" 2>&1
echo "  what Arx did about labop (its own detections): $(wc -l < "$OUT/incidents-labop.txt") incident line(s), in $OUT/incidents-labop.txt"

step "the chain: verify, anchors, an edited line"
check "arx users actions --verify: whole" v arx users actions --verify
check "the head is anchored in the incident log" within 1000 vb "grep -q '\"actions_anchor\"' /var/lib/arx/incidents.jsonl"
v arx users actions --verify --json > "$OUT/verify-ok.json" 2>&1
vb "sed -i '0,/\"sudo\"/s//\"SUDO\"/' /var/lib/arx/actions.jsonl"
check "an edited line: --verify fails" bash -c "! limactl shell $VM sudo arx users actions --verify >/dev/null 2>&1"
printf 'sudo id -u >/dev/null\n' | limactl shell "$VM" sudo tee /root/scen-bench.sh >/dev/null
as labbench /root/scen-bench.sh
check "and before the next anchor Arx notes it (incident actions_log_tamper)" within 1200 vb \
    "grep -q '\"actions_log_tamper\"' /var/lib/arx/incidents.jsonl"

step "a flood from /tmp, with an account created in the middle"
limactl shell "$VM" sudo tee /root/scen-flood.sh >/dev/null <<'SH'
mkdir -p /tmp/fl && for i in $(seq 3000); do cp /usr/bin/true /tmp/fl/x$i; done
for i in $(seq 1500); do /tmp/fl/x$i; done
sudo useradd -o -u 0 -g 0 -M -s /usr/sbin/nologin labbd
for i in $(seq 1501 3000); do /tmp/fl/x$i; done
SH
a=$(cpu); T0=$(date +%s); as labfl /root/scen-flood.sh; T1=$(date +%s); sleep 40; b=$(cpu); FLOOD=$(secs "$a" "$b")
echo "  guard CPU during 3000 runs from /tmp ($(( T1 - T0 )) s, and 40 s after): $FLOOD s"
check "the account created in the middle of the flood is there: labbd, by labfl" waitfor labfl account_create \
    "a['object']['account'] == 'labbd' and a['certainty'] == 'strong'"
check "the runs past the quota are counted in one line" waitfor labfl many "a['object']['n'] > 0"
check "the flood is a finding (actions_flood)" within 600 vb "grep -q '\"actions_flood\"' /var/lib/arx/incidents.jsonl"
acts labfl
check "at most the daily quota of runs is written one by one" vb "python3 - <<'PY'
import json, sys
d = json.load(open('/root/acts-labfl.json'))
n = sum(1 for a in d['actions'] if a['what'] == 'exec_file' and a['object']['path'].startswith('/tmp/fl/'))
print('  runs written one by one:', n)
sys.exit(0 if 0 < n <= 200 else 1)
PY"
check "labop's lines are all still there" waitfor labop package_install "a['object']['package'] == 'sl'"
limactl shell "$VM" sudo tee /root/scen-links.sh >/dev/null <<'SH'
mkdir -p /tmp/ln && cp /usr/bin/true /tmp/ln/big && truncate -s 64M /tmp/ln/big
for i in $(seq 120); do ln /tmp/ln/big /tmp/ln/l$i; done
for i in $(seq 120); do /tmp/ln/l$i; done
SH
a=$(cpu); as labbench /root/scen-links.sh; sleep 40; b=$(cpu); LINKS=$(secs "$a" "$b")
echo "  guard CPU for a 64 MiB program run through 120 hard links (and 40 s after): $LINKS s"

step "root changes the loginuid of its process to labop2's"
U2=$(vb "id -u labop2")
limactl shell "$VM" sudo tee /root/scen-forge.sh >/dev/null <<SH
cp /usr/bin/true /tmp/labf2-forged
sudo bash -c 'if echo $U2 > /proc/self/loginuid 2>/dev/null; then /tmp/labf2-forged; echo forged; else echo immutable; fi; sleep 2'
SH
FORGED=$(as labfg /root/scen-forge.sh)
if [ "$FORGED" = immutable ]; then
  pass "the loginuid is immutable in this VM: nobody can change it (nothing to steer)"
else
  check "the change of loginuid is an action of labfg" waitfor labfg loginuid_change "a['object']['to'] == 'labop2'"
  check "what runs after it is weak, and says why" waitfor labop2 exec_file \
      "a['object']['path'] == '/tmp/labf2-forged' and a['certainty'] == 'weak' and 'loginuid_changed' in a['why']"
fi

step "retention (decision 2): the orders"
v env ARX_COLOR=never arx users retention > "$OUT/retention.txt" 2>&1
check "arx users retention: 90 days" grep -q "90 días" "$OUT/retention.txt"
v env ARX_COLOR=never arx users expired > "$OUT/expired.txt" 2>&1 </dev/null
check "arx users expired: nothing has reached it" grep -q "ha llegado" "$OUT/expired.txt"

step "cost and volume"
limactl shell "$VM" sudo tee /root/scen-storm.sh >/dev/null <<'SH'
for i in $(seq 20000); do /usr/bin/true; done
cp /usr/bin/true /tmp/labbench-storm
for i in $(seq 2000); do /tmp/labbench-storm; done
SH
sleep 30
a=$(cpu); sleep "$REST_S"; b=$(cpu); ON=$(pct "$a" "$b" "$REST_S")
echo "  guard CPU at rest, log on: $ON %"
a=$(cpu); T0=$(date +%s); as labbench /root/scen-storm.sh; T1=$(date +%s); sleep 5; b=$(cpu); STORM=$(secs "$a" "$b")
echo "  guard CPU during 22000 session execs ($(( T1 - T0 )) s), log on: $STORM s"
actions_on False
sleep 45
a=$(cpu); sleep "$REST_S"; b=$(cpu); OFF=$(pct "$a" "$b" "$REST_S")
echo "  guard CPU at rest, log off: $OFF %"
a=$(cpu); T0=$(date +%s); as labbench /root/scen-storm.sh; T1=$(date +%s); sleep 5; b=$(cpu); STORM_OFF=$(secs "$a" "$b")
echo "  guard CPU during 22000 session execs ($(( T1 - T0 )) s), log off: $STORM_OFF s"
actions_on True
vb 'cd /var/lib/arx; n=$(cat actions*.jsonl | wc -l); b=$(cat actions*.jsonl | wc -c)
    echo "lines=$n bytes=$b avg=$(( b / (n > 0 ? n : 1) )) state=$(stat -c %s actions-state.json) vault=$(du -sb actions-vault | cut -f1) vault_files=$(ls actions-vault | wc -l) chain=$(stat -c %s actions-chain.json)"' \
    | tee "$OUT/volume.txt"
vb "python3 - <<'PY'
import json, collections
c = collections.Counter(); b = collections.Counter()
for line in open('/var/lib/arx/actions.jsonl', 'rb'):
    try:
        o = json.loads(line)
    except ValueError:
        continue
    k = o.get('what') or o.get('kind'); c[k] += 1; b[k] += len(line)
for k in sorted(c):
    print(f'{k:20} {c[k]:4} lines {b[k] // max(1, c[k]):5} B/line')
PY" | tee -a "$OUT/volume.txt"
# the collector's own cost per sweep, on a copy of the real state (nothing of the real one changes)
vb "rm -rf /root/f2cost && cp -a /var/lib/arx /root/f2cost && ARX_STATE_DIR=/root/f2cost python3 - <<'PY'
import sys, time
sys.path.insert(0, '/usr/lib/arx/arx.pyz')
from arx.modules import actionlog
t = []
for i in range(20):
    a = time.process_time(); actionlog.collect(); t.append(time.process_time() - a)
t.sort()
print(f'collect per sweep (CPU): median {t[10]*1000:.1f} ms, max {t[-1]*1000:.1f} ms')
PY
rm -rf /root/f2cost" | tee -a "$OUT/volume.txt"
echo "rest_on=$ON rest_off=$OFF storm_on_s=$STORM storm_off_s=$STORM_OFF flood_s=$FLOOD links_s=$LINKS watches=$WATCHES rest_s=$REST_S" | tee -a "$OUT/volume.txt"

printf '\n%d passed, %d failed (outputs in %s)\n' "$PASS" "$FAIL" "$OUT"
[ "$FAIL" -eq 0 ]
