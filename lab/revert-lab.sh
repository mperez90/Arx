#!/usr/bin/env bash
# 0.1.3 · F4: reverting what an account did (`arx users revert`) on a real VM (Debian 13 from Lima), with the package
# built from this tree. The scenarios of §8, done by an operator account over SSH inside the VM (never the lab's user):
#   · labop, with sudo: an account of its own (labf4), a «miner» installed from a local package, a cron task and an
#     enabled service (persistence), an SSH key added to root, a port opened, a change to sudoers;
#   · after Arx's account action log recorded them: the plan lists each one, marks what is strong, changes nothing;
#   · contained first (F3), then reverted with the lab's Arx account: the package is gone (with the package manager), the
#     cron task and the unit in the vault, the key out of root's file, the port closed, sudoers back, labf4 locked;
#   · undone: everything is back as labop left it.
# Outputs go to $OUT (lab-out/revert next to this tree by default).
#   bash lab/revert-lab.sh                      # creates the VM f4-d13 if missing (Debian 13)
#   ARX_LIMA_VICTIM=other-d13 bash lab/revert-lab.sh
#   ARX_LAB_DELETE=1 bash lab/revert-lab.sh     # and deletes it at the end
set -uo pipefail
cd "$(dirname "$0")/.."
VM=${ARX_LIMA_VICTIM:-f4-d13}
OUT=${ARX_LAB_OUT:-$PWD/lab-out/revert}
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
plan() { vb "arx users revert $1 --json > /root/rplan-$1.json 2>/dev/null; true"; }
# has_item <what> [python condition on `i`]: an item of the revert plan of labop
has_item() { v python3 -c "import json, sys; d = json.load(open('/root/rplan-labop.json'))
sys.exit(0 if any(i['what'] == sys.argv[1] and eval(sys.argv[2], {}, {'i': i}) for i in d.get('items', [])) else 1)" "$1" "${2:-True}"; }
waititem() { local end=$(( $(date +%s) + 240 )); while :; do plan labop; has_item "$@" && return 0
  [ "$(date +%s)" -ge "$end" ] && return 1; sleep 10; done; }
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

step "labop does what an intruder does with sudo (§8)"
vb 'mkdir -p /root/miner/DEBIAN /root/miner/usr/local/bin && printf "#!/bin/sh\nsleep 1\n" > /root/miner/usr/local/bin/labminer &&
    chmod 755 /root/miner/usr/local/bin/labminer &&
    printf "Package: labminer\nVersion: 1.0\nArchitecture: all\nMaintainer: lab <lab@example.org>\nDescription: lab\n" > /root/miner/DEBIAN/control &&
    dpkg-deb --build /root/miner /tmp/labminer.deb >/dev/null && chmod 644 /tmp/labminer.deb'
FP=$(vb "ssh-keygen -lf /etc/arxlab/labf3.pub | cut -d' ' -f2")
limactl shell "$VM" sudo tee /root/scen-intruder.sh >/dev/null <<'SH'
sudo useradd -m -s /bin/bash labf4
sudo DEBIAN_FRONTEND=noninteractive dpkg -i /tmp/labminer.deb >/dev/null 2>&1
echo '*/9 * * * * root /usr/local/bin/labminer' | sudo tee /etc/cron.d/labf4 >/dev/null
printf '[Unit]\nDescription=labf4\n[Service]\nExecStart=/usr/bin/sleep infinity\n[Install]\nWantedBy=multi-user.target\n' | sudo tee /etc/systemd/system/labf4.service >/dev/null
sudo systemctl daemon-reload; sudo systemctl enable --now labf4 >/dev/null 2>&1
sleep 3
cat /etc/arxlab/labf3.pub | sudo tee -a /root/.ssh/authorized_keys >/dev/null
echo 'labop ALL=(ALL) NOPASSWD: /usr/bin/id' | sudo tee /etc/sudoers.d/85-labf4 >/dev/null
nohup python3 -m http.server 18766 >/dev/null 2>&1 &
sleep 6
SH
as labop /root/scen-intruder.sh
logged_all() { waititem package_install "i['object'].get('package') == 'labminer'" && waititem task_create &&
  waititem service_create && waititem ssh_key_add "i['object'].get('fingerprint') == '$FP'" && waititem port_open &&
  waititem sudo_change; }
check "the action log has the package, the task, the unit, the key, the port and sudoers" logged_all
v env ARX_COLOR=never arx users revert labop > "$OUT/plan-labop.txt" 2>&1
cat "$OUT/plan-labop.txt"
check "the plan changed nothing" vb "dpkg -s labminer >/dev/null 2>&1 && test -f /etc/cron.d/labf4 && systemctl is-enabled -q labf4"

step "contain labop first (F3), then revert what it did"
arx_as users contain labop --apply --yes > "$OUT/contain.txt" 2>&1
arx_as users revert labop --apply --yes > "$OUT/revert.txt" 2>&1
cat "$OUT/revert.txt"
check "the miner is gone, with the package manager" bash -c "! limactl shell $VM sudo dpkg -s labminer >/dev/null 2>&1"
check "the cron task is in the vault" vb "! test -e /etc/cron.d/labf4"
check "the unit is disabled, stopped and in the vault" vb "! systemctl is-active -q labf4 && ! test -e /etc/systemd/system/labf4.service"
check "the key is out of root's file" bash -c "! limactl shell $VM sudo grep -q \"$(vb "cut -d' ' -f2 /etc/arxlab/labf3.pub")\" /root/.ssh/authorized_keys"
check "nothing listens on 18766" bash -c "! limactl shell $VM sudo ss -ltn | grep -q ':18766 '"
check "sudoers: the drop-in it made is in the vault and sudo parses" vb "! test -e /etc/sudoers.d/85-labf4 && visudo -c >/dev/null"
check "labf4, the account it made, is locked" vb "passwd -S labf4 | grep -q ' L '"
check "each step is in arx undo" bash -c "limactl shell $VM sudo env ARX_COLOR=never arx undo 2>&1 | grep -q labop"

step "undo the revert"
arx_as users revert labop --undo > "$OUT/undo.txt" 2>&1
cat "$OUT/undo.txt"
check "the miner is back" vb "dpkg -s labminer >/dev/null 2>&1"
check "the cron task and the unit are back" vb "test -f /etc/cron.d/labf4 && test -f /etc/systemd/system/labf4.service && systemctl is-enabled -q labf4"
check "the key is back" vb "grep -q \"$(vb "cut -d' ' -f2 /etc/arxlab/labf3.pub")\" /root/.ssh/authorized_keys"
check "sudoers drop-in back and sudo parses" vb "test -f /etc/sudoers.d/85-labf4 && visudo -c >/dev/null"
check "labf4 unlocked" vb "passwd -S labf4 | grep -q ' P \| NP '"
arx_as users contain labop --undo > "$OUT/contain-undo.txt" 2>&1

printf '\n%d passed, %d failed (outputs in %s)\n' "$PASS" "$FAIL" "$OUT"
[ "$FAIL" -eq 0 ]
