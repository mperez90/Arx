#!/usr/bin/env bash
# 0.1.3 · F3: containing an account (`arx users contain`) on a real VM (Debian 13 from Lima), with the package built
# from this tree. The account to contain is an operator account that logs in over SSH inside the VM, never the lab's
# own user, so the lab never locks itself out:
#   · labop does what an intruder does with sudo: an account of its own (labf3, with an SSH key), a cron task and an
#     enabled service (persistence), itself into the sudo group, linger on, and a process left running in its session;
#   · the plan lists each item and changes nothing; root, a system account and the account of whoever asks are refused
#     or marked, never in the plan by default;
#   · applied with the lab's Arx account (key and code): labop is frozen, locked, its keys in the vault, out of sudo
#     and of its sudoers drop-in, linger off, and it cannot log in; each item is in arx undo;
#   · labf3 (the account the intruder made): locked and its keys in the vault;
#   · undone: everything is back and labop logs in again.
# Outputs go to $OUT (lab-out/contain next to this tree by default).
#   bash lab/contain-lab.sh                     # creates the VM f3-d13 if missing (Debian 13)
#   ARX_LIMA_VICTIM=other-d13 bash lab/contain-lab.sh
#   ARX_LAB_DELETE=1 bash lab/contain-lab.sh    # and deletes it at the end
set -uo pipefail
cd "$(dirname "$0")/.."
VM=${ARX_LIMA_VICTIM:-f3-d13}
OUT=${ARX_LAB_OUT:-$PWD/lab-out/contain}
ACCT=labadmin
KEY="una clave larga del laboratorio"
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
as() { vb "ssh -q -i /root/lab-$1-key -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            -o ConnectTimeout=10 $1@127.0.0.1 bash -s < $2"; }
# the code of the lab's Arx account now (a code is good once: each use waits for the next one)
LAST_STEP=0
code() { local now; while :; do now=$(( $(date +%s) / 30 )); [ "$now" -gt "$LAST_STEP" ] && break; sleep 2; done
  LAST_STEP=$now
  limactl shell "$VM" sudo python3 -c "import base64, re, sys, time; sys.path.insert(0, '/usr/lib/arx/arx.pyz')
from arx import config, totp
s = (config.load_secrets().get('accounts_totp') or {}).get('$ACCT') or ''
e = config.config_dir() / 'enroll-$ACCT.txt'
if not s and e.exists():
    m = re.search(r'secret=([A-Z2-7]+)', e.read_text())
    s = m.group(1) if m else ''
print(totp._code(base64.b32decode(s), int(time.time() // 30)) if s else '')"; }
# arx with the lab's Arx account answering (its key, then its code)
arx_as() { local c; c=$(code); printf '%s\n%s\n' "$KEY" "$c" | limactl shell "$VM" sudo env ARX_ACCOUNT=$ACCT ARX_COLOR=never arx "$@"; }
plan() { vb "arx users contain $1 --json > /root/plan-$1.json 2>/dev/null; true"; }
item() { v python3 -c "import json, sys; d = json.load(open('/root/plan-$1.json'))
i = [x for x in d.get('items', []) if x['id'] == sys.argv[1]]
sys.exit(0 if i and eval(sys.argv[2], {}, {'i': i[0]}) else 1)" "$2" "${3:-True}"; }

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
    for u in labop labop2; do
      id $u >/dev/null 2>&1 || useradd -K SUB_UID_COUNT=0 -K SUB_GID_COUNT=0 -m -s /bin/bash $u
      echo "$u ALL=(ALL) NOPASSWD: ALL" > /etc/sudoers.d/80-$u; chmod 440 /etc/sudoers.d/80-$u
      [ -s /root/lab-$u-key ] || ssh-keygen -q -t ed25519 -N "" -C $u -f /root/lab-$u-key
      install -d -m 700 -o $u -g $u /home/$u/.ssh
      install -m 600 -o $u -g $u /root/lab-$u-key.pub /home/$u/.ssh/authorized_keys
    done
    [ -s /root/labf3-key ] || ssh-keygen -q -t ed25519 -N "" -C labf3 -f /root/labf3-key
    install -d -m 755 /etc/arxlab; cp /root/labf3-key.pub /etc/arxlab/labf3.pub; chmod 644 /etc/arxlab/labf3.pub
    visudo -c >/dev/null; true'
vb "rm -rf /tmp/arxsrc && mkdir -p /tmp/arxsrc"
COPYFILE_DISABLE=1 tar --no-xattrs --no-mac-metadata -cf - src packaging 2>/dev/null | limactl shell "$VM" sudo tar xf - -C /tmp/arxsrc
printf 'true\n' | limactl shell "$VM" sudo tee /root/noop.sh >/dev/null
check "the operators log in over SSH" as labop /root/noop.sh

step "Arx: the package of this tree and an unattended arx setup (start guarding now)"
check "package built and installed" vb "cd /tmp/arxsrc && packaging/build-deb.sh >/dev/null 2>&1 && \
    DEBIAN_FRONTEND=noninteractive dpkg -i ./dist/arx_all.deb >/dev/null 2>&1 && arx --version"
if ! vb "test -s /etc/arx/config.json"; then
  limactl shell "$VM" sudo bash -c "umask 077; cat > /root/answers.json" <<JSON
{"lang": "es", "admin_name": "$ACCT", "admin_key": "$KEY", "require_key": false, "baseline_days": 1, "tier": "core",
 "min_sev": "high", "ip_response": "block", "start_now": "y"}
JSON
  vb "arx setup --answers /root/answers.json > /root/setup.out 2>&1; rm -f /root/answers.json"
fi
vb "systemctl restart arx"
check "arx.service running" within 120 v systemctl is-active -q arx
has_code() { [ -n "$(code)" ]; }
check "the lab's Arx account has its code" has_code
LAST_STEP=0
v env ARX_COLOR=never arx config get kernel.guard > "$OUT/mode.txt" 2>&1
echo "  kernel.guard: $(tr -d '\n' < "$OUT/mode.txt")"

step "labop does what an intruder does with sudo"
limactl shell "$VM" sudo tee /root/scen-intruder.sh >/dev/null <<'SH'
sudo useradd -m -s /bin/bash labf3
sudo install -d -m 700 -o labf3 -g labf3 /home/labf3/.ssh
sudo install -m 600 -o labf3 -g labf3 /etc/arxlab/labf3.pub /home/labf3/.ssh/authorized_keys
echo '*/7 * * * * root /usr/bin/true' | sudo tee /etc/cron.d/labf3 >/dev/null
printf '[Unit]\nDescription=labf3\n[Service]\nExecStart=/usr/bin/sleep infinity\n[Install]\nWantedBy=multi-user.target\n' | sudo tee /etc/systemd/system/labf3.service >/dev/null
sudo systemctl daemon-reload; sudo systemctl enable --now labf3 >/dev/null 2>&1
sudo gpasswd -a labop sudo >/dev/null
sudo loginctl enable-linger labop
nohup sleep 100000 >/dev/null 2>&1 &
sleep 2
SH
as labop /root/scen-intruder.sh
UID_OP=$(vb "id -u labop")
check "its process runs in its session" vb "pgrep -u labop -x sleep >/dev/null"

step "the plan: each item, nothing changed"
plan labop
v cat /root/plan-labop.json > "$OUT/plan-labop.json"
v env ARX_COLOR=never arx users contain labop > "$OUT/plan-labop.txt" 2>&1
cat "$OUT/plan-labop.txt"
by_default() { local ok=0 i; for i in freeze lock keys:/home/labop/.ssh/authorized_keys group:sudo \
    sudoers:/etc/sudoers.d/80-labop linger; do item labop "$i" "i['default']" || { echo "    missing: $i"; ok=1; }; done
  return $ok; }
check "freeze, lock, its keys, the sudo group, its sudoers drop-in and linger, by default" by_default
check "ending its processes is listed, never by default" item labop kill "not i['default']"
check "the plan changed nothing" vb "passwd -S labop | grep -q ' P ' && id -nG labop | grep -qw sudo && \
    test -f /home/labop/.ssh/authorized_keys && test -f /etc/sudoers.d/80-labop && test -f /var/lib/systemd/linger/labop"
check "root is never contained" bash -c "! limactl shell $VM sudo arx users contain root >/dev/null 2>&1"
check "a system account that cannot log in, neither" bash -c "! limactl shell $VM sudo arx users contain www-data >/dev/null 2>&1"
ME=$(limactl shell "$VM" whoami)
plan "$ME"
check "the account of whoever asks: marked, not in the plan by default" item "$ME" lock "i['danger'] and not i['default']"

step "contain labop (with the lab's Arx account)"
arx_as users contain labop --apply --yes > "$OUT/apply-labop.txt" 2>&1
cat "$OUT/apply-labop.txt"
check "its session is frozen" vb "grep -qx 1 /sys/fs/cgroup/user.slice/user-$UID_OP.slice/cgroup.freeze"
check "its password is locked and the account expired" vb "passwd -S labop | grep -q ' L ' && \
    chage -l labop | grep -i 'account expires' | grep -vq never"
check "its keys are in the vault, not on the disk" vb "! test -e /home/labop/.ssh/authorized_keys"
check "out of the sudo group" vb "! id -nG labop | grep -qw sudo"
check "its sudoers drop-in is in the vault and sudo still parses" vb "! test -e /etc/sudoers.d/80-labop && visudo -c >/dev/null"
check "linger off" vb "! test -e /var/lib/systemd/linger/labop"
no_login() { ! as labop /root/noop.sh; }
check "it cannot log in" no_login
v env ARX_COLOR=never arx undo > "$OUT/undo-list.txt" 2>&1
check "the items are in arx undo" grep -q "labop" "$OUT/undo-list.txt"
check "the containment is in the incident log" vb "grep -q '\"account_contained\"' /var/lib/arx/incidents.jsonl"

step "labf3, the account the intruder made: locked and its keys in the vault"
arx_as users contain labf3 --apply --yes --items lock,keys > "$OUT/apply-labf3.txt" 2>&1
cat "$OUT/apply-labf3.txt"
check "labf3 locked" vb "passwd -S labf3 | grep -q ' L '"
check "its keys in the vault" vb "! test -e /home/labf3/.ssh/authorized_keys"

step "undo"
arx_as users contain labop --undo > "$OUT/undo-labop.txt" 2>&1
cat "$OUT/undo-labop.txt"
check "unfrozen" vb "grep -qx 0 /sys/fs/cgroup/user.slice/user-$UID_OP.slice/cgroup.freeze"
check "unlocked" vb "passwd -S labop | grep -q ' P '"
check "its keys back" vb "test -s /home/labop/.ssh/authorized_keys"
check "back in sudo" vb "id -nG labop | grep -qw sudo"
check "its sudoers drop-in back" vb "test -f /etc/sudoers.d/80-labop && visudo -c >/dev/null"
check "linger back" vb "test -e /var/lib/systemd/linger/labop"
check "it logs in again" within 60 as labop /root/noop.sh
check "the release is in the incident log" vb "grep -q '\"account_released\"' /var/lib/arx/incidents.jsonl"
vb "python3 - <<'PY'
import json
for line in open('/var/lib/arx/incidents.jsonl', 'rb'):
    try:
        o = json.loads(line)
    except ValueError:
        continue
    if 'labop' in json.dumps(o) or 'labf3' in json.dumps(o):
        print(o.get('at'), o.get('sev'), o.get('kind'), str(o.get('detail'))[:160])
PY" > "$OUT/incidents.txt" 2>&1

printf '\n%d passed, %d failed (outputs in %s)\n' "$PASS" "$FAIL" "$OUT"
[ "$FAIL" -eq 0 ]
