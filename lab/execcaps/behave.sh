#!/usr/bin/env bash
# Comportamiento de una muestra de execcaps_data: lo que verify.py lee en la documentación, aquí se hace de verdad.
# Cada prueba deja una marca (exec), saca el contenido de un fichero 0600 (read) o crea un fichero (write).
#   lab/execcaps/verify.sh --behave        (la forma normal: dentro de la VM desechable del lab)
# SOLO en una máquina desechable: corre como root órdenes que ejecutan, leen y escriben, enlaza y arranca una unidad
# de systemd y descarga un momento los módulos de iptables. Se niega fuera de una VM lima-* salvo ARX_EXECCAPS_FORCE=1.
set -u
[ "$(id -u)" = 0 ] || { echo "behave.sh: hace falta root (dentro de la VM del lab)" >&2; exit 2; }
case "$(hostname)" in
  lima-*) ;;
  *) [ -n "${ARX_EXECCAPS_FORCE:-}" ] || { echo "behave.sh: solo en una VM lima-* (o ARX_EXECCAPS_FORCE=1)" >&2; exit 2; } ;;
esac
export TERM=xterm     # watch y man necesitan un terminal conocido (bajo sudo llega «unknown»)
W=$(mktemp -d /tmp/execcaps.XXXXXX); M="$W/m"; mkdir "$M"; cd "$W" || exit 2
trap 'cd /; rm -rf "$W"; systemctl disable arxexeccaps.service >/dev/null 2>&1' EXIT
echo "s3cr3t-line" > secret; chmod 600 secret; echo hola > f
PASS=0; FAIL=0; SKIP=0
res(){ # res ok|FAIL|skip cat nombre
  case $1 in ok) PASS=$((PASS+1));; FAIL) FAIL=$((FAIL+1));; *) SKIP=$((SKIP+1));; esac
  printf '%-5s %-6s %s\n' "$1" "$2" "$3"; }
have(){ command -v "$1" >/dev/null 2>&1; }
t(){ timeout 20 "$@" </dev/null >/dev/null 2>&1; }
m(){ echo "touch $M/$1"; }                                                       # orden de shell
ms(){ printf '#!/bin/sh\ntouch %s/%s\ncat >/dev/null 2>&1\nexit 0\n' "$M" "$1" > "$W/$1.sh"; chmod +x "$W/$1.sh"
      echo "$W/$1.sh"; }                                                         # programa que vacía su entrada
mx(){ printf '#!/bin/sh\ntouch %s/%s\nexit 1\n' "$M" "$1" > "$W/$1.x"; chmod +x "$W/$1.x"; echo "$W/$1.x"; }
X(){ if ! have "$1"; then res skip exec "$1"; elif [ -e "$M/$2" ]; then res ok exec "$2"; else res FAIL exec "$2"; fi; }
R(){ local n=$1; shift; have "${n%%-*}" || { res skip read "$n"; return; }
     case "$(timeout 20 "$@" 2>&1 </dev/null)" in *s3cr3t-line*) res ok read "$n";; *) res FAIL read "$n";; esac; }
Wr(){ if ! have "$1"; then res skip write "$1"; elif [ -s "$W/$2" ]; then res ok write "$2"; else res FAIL write "$2"; fi; }

# ── exec: shells e intérpretes ──
for s in bash dash zsh ksh mksh tcsh fish; do t "$s" -c "$(m "$s")"; X "$s" "$s"; done
t busybox sh -c "$(m busybox)"; X busybox busybox
t perl -e "system('$(m perl)')"; X perl perl
t python3 -c "import os; os.system('$(m python3)')"; X python3 python3
t ruby -e "system('$(m ruby)')"; X ruby ruby
echo "system('$(m irb)')" | timeout 20 irb --noprompt >/dev/null 2>&1; X irb irb
t rake -e "system('$(m rake)')"; X rake rake
t php -r "system('$(m php)');"; X php php
for l in lua5.1 lua5.3 lua5.4; do t "$l" -e "os.execute('$(m "$l")')"; X "$l" "$l"; done
t node -e "require('child_process').execSync('$(m node)')"; X node node
echo "exec $(m tclsh)" | timeout 20 tclsh >/dev/null 2>&1; X tclsh tclsh
t expect -c "spawn $(m expect); expect eof"; X expect expect
for a in gawk mawk original-awk; do t "$a" "BEGIN{system(\"$(m "$a")\")}"; X "$a" "$a"; done
t emacs --batch --eval "(shell-command \"$(m emacs)\")"; X emacs emacs
t vim.basic -es -c "silent !$(m vim)" -c 'qa!'; X vim.basic vim
t vim.tiny -es -c "silent !$(m vim.tiny)" -c 'qa!'; X vim.tiny vim.tiny
t sed "1e $(m sed)" f; X sed sed
t ed -s "!$(m ed)"; X ed ed
t timeout 15 script -q -c "man -P $(ms man) ls" /dev/null; X man man
# ── exec: archivo, paquetes, construcción, depuración ──
t tar -cf t.tar f; t tar -xf t.tar --to-command="$(ms tar)"; X tar tar
t tar -xf t.tar -I "$(ms tar-I)"; X tar tar-I
t tar -cf localhost:/x --rsh-command="$(ms tar-rsh)" f; X tar tar-rsh
t sh -c "echo f | cpio -o -F localhost:/x --rsh-command=$(ms cpio)"; X cpio cpio
t bsdtar -cf b.tar --use-compress-program "$(ms bsdtar)" f; X bsdtar bsdtar
t zip -q z.zip f -T -TT "$(ms zip)"; X zip zip
t dpkg --pre-invoke="$(m dpkg)" --remove arx-no-such-package; X dpkg dpkg
t apt-get -o APT::Update::Pre-Invoke::="$(m apt-get)" -o Dir::Etc::sourcelist=/dev/null \
  -o Dir::Etc::sourceparts=/nonexistent update; X apt-get apt-get
t rpm --pipe "$(ms rpm)" -qa; X rpm rpm
t npx -c "$(m npx)"; X npx npx
t npm exec -c "$(m npm)"; X npm npm
t make -f /dev/null -E "all: ; @$(m make)"; X make make
t cmake -E env sh -c "$(m cmake)"; X cmake cmake
mkdir gb; printf '#!/bin/sh\ntouch %s/gcc\nexit 1\n' "$M" > gb/as; chmod +x gb/as
echo 'int main(void){return 0;}' > c.c; t gcc -B"$W/gb/" -c c.c -o c.o; X gcc gcc
t gdb -batch -ex "shell $(m gdb)"; X gdb gdb
t git -c alias.arx="!$(m git)" arx; X git git
# ── exec: red y bases de datos ──
t scp -S "$(mx scp)" -q x:y "$W/"; X scp scp
t rsync -e "$(mx rsync)" x:y "$W/z"; X rsync rsync
t ssh -o ProxyCommand="$(mx ssh)" -o BatchMode=yes x true; X ssh ssh
t socat -u - EXEC:"$(ms socat)"; X socat socat
t wget -q --use-askpass="$(ms wget)" http://127.0.0.1:9/; X wget wget
t timeout 5 openvpn --dev null --script-security 2 --up "$(ms openvpn)" --ifconfig-noexec --verb 0 \
  --connect-timeout 1 --remote 127.0.0.1 9; X openvpn openvpn
t sqlite3 :memory: ".shell $(m sqlite3)"; X sqlite3 sqlite3
ip netns add arxexeccaps && t ip netns exec arxexeccaps sh -c "$(m ip)"; ip netns del arxexeccaps 2>/dev/null
X ip ip
# iptables: con el backend antiguo, --modprobe corre la orden si ip_tables no está cargado; iptables-nft no la usa
if have iptables-legacy; then
  rmmod iptable_filter iptable_nat iptable_raw iptable_security iptable_mangle ip_tables 2>/dev/null
  t iptables-legacy --modprobe="$(mx iptables-legacy)" -L; X iptables-legacy iptables-legacy
  t iptables-nft --modprobe="$(mx iptables-nft)" -A INPUT -m statistic --mode random --probability 0.5 -j ACCEPT
  iptables-nft -D INPUT -m statistic --mode random --probability 0.5 -j ACCEPT 2>/dev/null
  if [ -e "$M/iptables-nft" ]; then res FAIL no-exec iptables-nft; else res ok no-exec iptables-nft; fi
  modprobe ip_tables 2>/dev/null; modprobe iptable_filter 2>/dev/null; modprobe iptable_nat 2>/dev/null
fi
# ── exec: sistema ──
mkdir mp.d; echo "install arxexeccapsdummy $(m modprobe)" > mp.d/x.conf; t modprobe -C "$W/mp.d" arxexeccapsdummy
X modprobe modprobe
printf '[Service]\nType=oneshot\nExecStart=/bin/sh -c "%s"\n' "$(m systemctl)" > arxexeccaps.service
t systemctl link "$W/arxexeccaps.service" && t systemctl start arxexeccaps.service; X systemctl systemctl
t systemd-run --wait -q /bin/sh -c "$(m systemd-run)"; X systemd-run systemd-run
t machinectl shell .host "$(mx machinectl)"; X machinectl machinectl
t tmux -c "$(m tmux)"; X tmux tmux
t screen -dm sh -c "$(m screen)"; sleep 1; X screen screen
t timeout 5 script -q -c "watch -x $(mx watch)" /dev/null; X watch watch
t capsh -- -c "$(m capsh)"; X capsh capsh
t logsave "$W/log" sh -c "$(m logsave)"; X logsave logsave
t start-stop-daemon --start --exec /usr/bin/touch -- "$M/start-stop-daemon"; X start-stop-daemon start-stop-daemon
t time -o "$W/time.out" sh -c "$(m time)"; X time time
t script -q -c "$(m script)" /dev/null; X script script
t flock "$W/lk" -c "$(m flock)"; X flock flock
t xargs -a f sh -c "$(m xargs)"; X xargs xargs
t find "$W" -maxdepth 0 -exec sh -c "$(m find)" \;; X find find
mkdir rp; printf '#!/bin/sh\n%s\n' "$(m run-parts)" > rp/a; chmod +x rp/a; t run-parts rp; X run-parts run-parts
t setpriv sh -c "$(m setpriv)"; X setpriv setpriv
t prlimit sh -c "$(m prlimit)"; X prlimit prlimit
t numactl -- sh -c "$(m numactl)"; X numactl numactl
t chrt -o 0 sh -c "$(m chrt)"; X chrt chrt
t ionice sh -c "$(m ionice)"; X ionice ionice
t taskset 1 sh -c "$(m taskset)"; X taskset taskset
t unshare sh -c "$(m unshare)"; X unshare unshare
t nsenter -t 1 -m sh -c "$(m nsenter)"; X nsenter nsenter
t chroot / sh -c "$(m chroot)"; X chroot chroot
t env sh -c "$(m env)"; X env env
t nice sh -c "$(m nice)"; X nice nice
t nohup sh -c "$(m nohup)"; X nohup nohup
t stdbuf -o0 sh -c "$(m stdbuf)"; X stdbuf stdbuf
t timeout 5 sh -c "$(m timeout)"; X timeout timeout
t su -c "$(m su)"; X su su
t runuser -u root -- sh -c "$(m runuser)"; X runuser runuser
t sort -S 64k -T "$W" --compress-program="$(ms sort)" <(head -c 3000000 /dev/urandom | base64); X sort sort
t split --filter="$(ms split)" f; X split split
for ld in /lib/ld-linux-aarch64.so.1 /lib64/ld-linux-x86-64.so.2; do
  [ -x "$ld" ] && t "$ld" /usr/bin/touch "$M/ld.so"; done
if [ -e "$M/ld.so" ]; then res ok exec ld.so; else res FAIL exec ld.so; fi
# ── read ──
R date date -f secret
R look look '' secret
R zcat zcat -f secret
R gzip sh -c "gzip -c secret | gunzip"
R curl curl -s "file://$W/secret"
R xargs xargs -a secret echo
R column column secret
R iconv iconv -f utf-8 -t utf-8 secret
R openssl sh -c "openssl enc -base64 -in secret | base64 -d"
R sqlite3 sqlite3 :memory: "create table t(a);" ".import $W/secret t" "select * from t;"
R gawk gawk 'BEGIN{getline l < "secret"; print l}'
R mawk mawk 'BEGIN{getline l < "secret"; print l}'
R cmake cmake -E cat secret
R bsdtar sh -c "tar -cf a.tar secret && bsdtar -xOf a.tar"
R unzip sh -c "zip -q s.zip secret && unzip -p s.zip"
R scp sh -c "scp secret $W/scp.copy && cat $W/scp.copy"
R rsync sh -c "rsync secret $W/rsync.copy && cat $W/rsync.copy"
R dd dd if=secret status=none
R xxd sh -c "xxd secret | xxd -r"
if have debugfs && have mkfs.ext4; then
  truncate -s 8M img && t mkfs.ext4 -q -F img && printf 'write %s/secret s\n' "$W" | debugfs -w img >/dev/null 2>&1
  R debugfs debugfs -R 'cat s' img
fi
# ── write ──
t zstd -q -d -o "$W/w-zstd" <(zstd -q -c secret); Wr zstd w-zstd
t gawk 'BEGIN{print "x" > "w-gawk"}'; Wr gawk w-gawk
t find "$W" -maxdepth 0 -fprint "$W/w-find"; Wr find w-find
t dpkg --log="$W/w-dpkg" --remove arx-no-such-package; [ -e "$W/w-dpkg" ] && echo x >> "$W/w-dpkg"; Wr dpkg w-dpkg
t sort -o "$W/w-sort" f; Wr sort w-sort
t time -o "$W/w-time" true; Wr time w-time
t strace -o "$W/w-strace" true; Wr strace w-strace
t curl -s -o "$W/w-curl" "file://$W/f"; Wr curl w-curl
t sh -c "echo x | tee $W/w-tee"; Wr tee w-tee

echo "behave: $PASS ok, $FAIL FAIL, $SKIP sin el programa"
[ "$FAIL" = 0 ]
