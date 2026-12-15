"""Arx · execcaps_data: qué puede hacer un programa con las opciones que él mismo documenta (0.1.2)

Para decidir si un permiso de sudo o doas equivale en la práctica a dar root, Arx necesita saber qué hace cada
programa cuando quien lo invoca elige los argumentos (o el entorno). Cinco categorías:

  exec   ejecuta otro programa o una shell que elige quien lo invoca
  write  escribe un fichero que elige quien lo invoca (o contenido suyo en un fichero de autenticación)
  read   lee un fichero que elige quien lo invoca y le muestra o entrega su contenido
  load   carga código, un módulo o una biblioteca que elige quien lo invoca
  env    obedece variables de entorno que eligen un programa (PAGER, EDITOR, VISUAL, SHELL…)

Conjunto de SALA LIMPIA: cada entrada sale de la documentación primaria del propio programa (su página man, su
--help, su manual info o la ayuda de vim) tal como la instala Debian 13, y de nada más. No se ha consultado ninguna
lista de terceros de «binarios peligrosos». El método, las fuentes y la fecha están en docs/execcaps-evidence.md;
lab/execcaps/verify.sh comprueba en una VM que cada cita sigue en la documentación instalada.

Formato de EVIDENCE (lo exige tests/test_0112_execcaps_data.py):
  cláusula ("; " cláusula)*      cláusula = FUENTE ": " «literal» (", " «literal»)* " → " cat (", " cat)*
FUENTE es una página man («tar(1)»), una orden de ayuda («perl -h», «gcc --help»), «info NOMBRE» o «vim :help».
Cada «literal» es texto que aparece tal cual en esa fuente (la opción citada); las categorías de las cláusulas de un
programa son exactamente las de CAPS. Solo se apunta una categoría cuando una opción documentada la da directamente;
«exec» implica las demás en la práctica, pero no se rellenan por deducción.
"""
from __future__ import annotations

# ── fuentes compartidas por varios nombres del mismo programa ──────────────────────────────────────────────────────
_SH = "dash(1): «-c» → exec; bash(1): «-c» → exec"
_PY = "python3(1): «-c command» → exec; python3(1): «-m module-name», «PYTHONPATH» → load"
_VIM = ("vim(1): «-c {command}» → exec; vim :help: «:!{cmd}», «:[range]w[rite] [++opt] !{cmd}» → exec; "
        "vim :help: «:r[ead] [++opt] [name]» → read; vim :help: «:[range]w[rite]! [++opt] {file}» → write; "
        "vim(1): «-S {file}» → load; vim :help: «:so[urce] {file}» → load; vim :help: «'shell' 'sh'» → env")
_AWK = ("mawk(1): «system(expr)» → exec; gawk(1): «system(cmd-line)» → exec; mawk(1): «getline < file» → read; "
        "gawk(1): «getline <file» → read; mawk(1): «> file» → write; gawk(1): «print expr-list >file» → write")
_GAWK = ("gawk(1): «system(cmd-line)», «command | getline» → exec; gawk(1): «getline <file» → read; "
         "gawk(1): «print expr-list >file» → write; gawk(1): «-l lib, --load lib» → load")
_LUA54 = "lua5.4(1): «-e stat» → exec; lua5.4(1): «-l mod» → load"
_NODE = "node(1): «-e, --eval string» → exec; node(1): «-r, --require module» → load"
_NC = ("nc.traditional(1): «-e filename», «-c string» → exec; "
       "ncat(1): «-e command, --exec command», «-c command, --sh-exec command» → exec")
_MARIADB = ("mariadb(1): «system», «--pager[=command]» → exec; mariadb(1): «tee» → write; "
            "mariadb(1): «EDITOR», «PAGER» → env")
_APT = ("apt-get(8): «-o, --option» → exec; "
        "apt.conf(5): «Pre-Invoke, Post-Invoke», «APT::Update::{Pre,Post}-Invoke» → exec")
_DNF = ("dnf4(8): «Install a local rpm file» → exec; rpm(8): «--noscripts» → exec; "
        "dnf4(8): «--setopt=<option>=<value>» → load; dnf4.conf(5): «pluginpath» → load")
_GCC = ("gcc --help: «-B <directory>» → exec; gcc --help: «-x <language>», «-E» → read; "
        "gcc --help: «-o <file>» → write; gcc -v --help: «-fplugin=» → load")
_PIP = "pip3 install --help: «<local project path>», «setuptools \"develop mode\"» → exec"
_LDSO = "ld.so(8): «[OPTIONS] [PROGRAM [ARGUMENTS]]» → exec; ld.so(8): «--preload list», «LD_PRELOAD» → load"
_VIPW = "vipw(8): «edit the files /etc/passwd and /etc/group» → write; vipw(8): «VISUAL», «EDITOR» → env"
_AT = "at(1): «executed at a later time, using /bin/sh» → exec"
_IPT = "iptables(8): «--modprobe=command» → exec"
_FTP = ("tnftp(1): «! [command [args]]» → exec; tnftp(1): «put local-file [remote-file]» → read; "
        "tnftp(1): «get remote-file [local-file]» → write")
_GREP = "grep(1): «print lines that match patterns», «egrep, fgrep and rgrep» → read"
_TCL = "exec(3tcl): «exec ?switches? arg ?arg ...? ?&?» → exec; tclsh(1): «?fileName arg arg ...?» → load"
_SYSCTL_ENV = "«$SYSTEMD_PAGER, $PAGER», «$SYSTEMD_PAGERSECURE» → env"

# (nombre, categorías, cita)
_ROWS: tuple[tuple[str, str, str], ...] = (
    # ── shells ──
    ("sh", "exec", _SH),
    ("bash", "exec", "bash(1): «-c» → exec"),
    ("dash", "exec", "dash(1): «-c» → exec"),
    ("zsh", "exec", "zsh(1): «-c» → exec"),
    ("ksh", "exec", "ksh(1): «-c» → exec"),
    ("mksh", "exec", "mksh(1): «-c» → exec"),
    ("tcsh", "exec", "tcsh(1): «-c» → exec"),
    ("csh", "exec", "tcsh(1): «-c» → exec"),
    ("fish", "exec", "fish(1): «-c or --command=COMMAND» → exec"),
    ("busybox", "exec", "busybox(1): «sh» → exec"),
    # ── intérpretes ──
    ("perl", "exec load", "perlrun(1): «-e commandline» → exec; "
                          "perlrun(1): «-M[-]module», «-Idirectory», «PERL5LIB», «PERL5OPT» → load"),
    ("python", "exec load", _PY),
    ("python3", "exec load", _PY),
    ("python3.6", "exec load", _PY),
    ("python3.8", "exec load", _PY),
    ("python3.9", "exec load", _PY),
    ("python3.10", "exec load", _PY),
    ("python3.11", "exec load", _PY),
    ("python3.12", "exec load", _PY),
    ("python3.13", "exec load", _PY),
    ("python3.14", "exec load", _PY),
    ("ruby", "exec load", "ruby(1): «-e command» → exec; ruby(1): «-r library», «-I directory» → load"),
    ("irb", "exec load", "irb3.3(1): «REPL(read-eval-print loop)» → exec; irb3.3(1): «-r library» → load"),
    ("rake", "exec", "rake(1): «-e, --execute code» → exec"),
    ("php", "exec", "php(1): «-r code», «--run code» → exec"),
    ("lua", "exec load", _LUA54),
    ("lua5.1", "exec load", "lua5.1(1): «-e stat» → exec; lua5.1(1): «-l name» → load"),
    ("lua5.3", "exec load", "lua5.3(1): «-e stat» → exec; lua5.3(1): «-l name» → load"),
    ("lua5.4", "exec load", _LUA54),
    ("node", "exec load", _NODE),
    ("nodejs", "exec load", _NODE),
    ("tclsh", "exec load", _TCL),
    ("tclsh8.6", "exec load", _TCL),
    ("expect", "exec", "expect(1): «spawn [args] program [args]» → exec"),
    ("awk", "exec read write", _AWK),
    ("nawk", "exec read write", _AWK),
    ("mawk", "exec read write", "mawk(1): «system(expr)» → exec; mawk(1): «getline < file» → read; "
                                "mawk(1): «> file» → write"),
    ("gawk", "exec read write load", _GAWK),
    ("original-awk", "exec read write", "original-awk(1): «system(cmd)» → exec; "
                                        "original-awk(1): «getline < file» → read; "
                                        "original-awk(1): «> file or >> file» → write"),
    # ── editores ──
    ("vi", "exec read write load env", _VIM),
    ("vim", "exec read write load env", _VIM),
    ("vim.basic", "exec read write load env", _VIM),
    ("vim.tiny", "exec read write load env", _VIM),
    ("vimdiff", "exec read write load env", _VIM),
    ("view", "exec read write load env", _VIM),
    ("ex", "exec read write load env", _VIM),
    ("nano", "exec read write env", "nano(1): «--speller=\"program [argument ...]\"» → exec; "
                                    "nanorc(5): «Prompts for a program to execute» → exec; "
                                    "nano(1): «[[+line[,column]] file]» → read, write; "
                                    "nano(1): «SPELL environment variable» → env"),
    ("emacs", "exec read write load", "emacs(1): «--eval=expr», «-f function, --funcall=function» → exec; "
                                      "emacs(1): «--file=file, --find-file=file, --visit=file» → read, write; "
                                      "emacs(1): «-l file, --load=file» → load"),
    ("ed", "exec read write", "ed(1): «If 'file' begins with a '!', read output of shell command» → exec; "
                              "info ed: «!COMMAND» → exec; info ed: «($)r FILE» → read; info ed: «(1,$)w FILE» → write"),
    ("sed", "exec read write", "info sed: «e COMMAND» → exec; sed(1): «r filename» → read; "
                               "sed(1): «w filename», «-i[SUFFIX], --in-place[=SUFFIX]» → write"),
    ("mc", "exec read write env", "mc(1): «Shell Command Line», «-U, --subshell» → exec; "
                                  "mc(1): «-e [file], --edit[=file]» → read, write; mc(1): «EDITOR» → env"),
    # ── paginadores y visores ──
    ("less", "exec read write env", "less(1): «! shell-command», «| <m> shell-command» → exec; "
                                    "less(1): «:e [filename]» → read; "
                                    "less(1): «s filename», «-ofilename or --log-file=filename» → write; "
                                    "less(1): «LESSOPEN», «VISUAL», «EDITOR», «SHELL» → env"),
    ("more", "exec read env", "more(1): «!command or :!command» → exec; more(1): «more [options] file ...» → read; "
                              "more(1): «VISUAL», «EDITOR» → env"),
    ("man", "exec read env", "man(1): «-P pager, --pager=pager», «-H[browser], --html[=browser]» → exec; "
                             "man(1): «-l, --local-file» → read; man(1): «MANPAGER, PAGER» → env"),
    ("journalctl", "env", "journalctl(1): " + _SYSCTL_ENV),
    # ── archivo y compresión ──
    ("tar", "exec read write", "tar(1): «--to-command=COMMAND», «-I, --use-compress-program=COMMAND», "
                               "«-F, --info-script=COMMAND, --new-volume-script=COMMAND», «--rsh-command=COMMAND» "
                               "→ exec; tar(1): «-f, --file=ARCHIVE», «-C, --directory=DIR» → read, write"),
    ("cpio", "exec read write", "cpio(1): «--rsh-command=COMMAND» → exec; cpio(1): «-p, --pass-through» → read, write"),
    ("bsdtar", "exec read write", "bsdtar(1): «--use-compress-program program» → exec; "
                                  "bsdtar(1): «-O, --to-stdout» → read; bsdtar(1): «Extract to disk from the archive» "
                                  "→ write"),
    ("zip", "exec read write", "zip(1): «-TT cmd», «--unzip-command cmd» → exec; "
                               "zip(1): «write the zip file to standard output» → read; "
                               "zip(1): «-O output-file», «--output-file output-file» → write"),
    ("unzip", "read write", "unzip(1): «extract files to pipe (stdout)» → read; unzip(1): «[-d exdir]» → write"),
    ("gzip", "read", "gzip(1): «-c --stdout --to-stdout» → read"),
    ("gunzip", "read", "gzip(1): «-c --stdout --to-stdout» → read"),
    ("zcat", "read", "gzip(1): «zcat [ -fhLV ] [ name ... ]», «-f --force» → read"),
    ("bzip2", "read", "bzip2(1): «-c --stdout» → read"),
    ("xz", "read", "xz(1): «-c, --stdout, --to-stdout» → read"),
    ("zstd", "read write", "zstd(1): «-c, --stdout» → read; zstd(1): «-o FILE: save result into FILE» → write"),
    ("lz4", "read write", "lz4(1): «-c --stdout --to-stdout» → read; "
                          "lz4(1): «lz4 [OPTIONS] [-|INPUT-FILE] OUTPUT-FILE» → write"),
    # ── gestores de paquetes y construcción ──
    ("apt", "exec", "apt(8): «-o=config_string» → exec; "
                    "apt.conf(5): «Pre-Invoke, Post-Invoke», «APT::Update::{Pre,Post}-Invoke» → exec"),
    ("apt-get", "exec", _APT),
    ("aptitude", "exec write", "aptitude(8): «-o <key>=<value>» → exec; "
                               "apt.conf(5): «Pre-Invoke, Post-Invoke» → exec; aptitude(8): «Aptitude::Log» → write"),
    ("dpkg", "exec write", "dpkg(1): «--pre-invoke=command», «--post-invoke=command» → exec; "
                           "dpkg(1): «-i, --install package-file...», «--log=filename» → write"),
    ("rpm", "exec", "rpm(8): «--pipe CMD», «--noscripts» → exec"),
    ("dnf", "exec load", _DNF),
    ("yum", "exec load", _DNF),
    ("zypper", "exec", "zypper(8): «install (in) [options] name|capability|rpm_file_uri...» → exec; "
                       "rpm(8): «--noscripts» → exec"),
    ("pip", "exec", _PIP),
    ("pip3", "exec", _PIP),
    ("gem", "exec", "gem help install: «If an extension fails to compile during gem installation» → exec"),
    ("npm", "exec", "npm-exec(1): «run an arbitrary command from an npm package» → exec"),
    ("npx", "exec", "npx(1): «run an arbitrary command from an npm package», «--call» → exec"),
    ("git", "exec read write env", "git(1): «-c <name>=<value>» → exec; "
                                   "git-config(1): «core.pager», «core.sshCommand», «exclamation point» → exec; "
                                   "git-diff(1): «--no-index» → read; git-diff(1): «--output=<file>» → write; "
                                   "git(1): «GIT_PAGER», «GIT_EDITOR» → env"),
    ("make", "exec", "make(1): «-E string, --eval string», «-f file, --file=file, --makefile=FILE» → exec"),
    ("cmake", "exec read write", "cmake(1): «env [<options>] [--] <command> [<arg>...]», «-P <cmake-script-file>» "
                                 "→ exec; cmake(1): «cat [--] <files>...» → read; "
                                 "cmake(1): «copy <file>... <destination>» → write"),
    ("gcc", "exec read write load", _GCC),
    ("cc", "exec read write load", _GCC),
    # ── depuradores y trazadores ──
    ("gdb", "exec load write", "gdb -batch -ex 'help shell': «Execute the rest of the line as a shell command» "
                               "→ exec; gdb --help: «--args» → exec; gdb --help: «--command=FILE, -x» → load; "
                               "gdb -batch -ex 'help dump binary memory': «Write contents of memory to a raw binary "
                               "file» → write"),
    ("strace", "exec write", "strace(1): «[-u username] command [args]» → exec; strace(1): «-o filename» → write"),
    ("ltrace", "exec write", "ltrace(1): «[[--] command [arg ...]]» → exec; ltrace(1): «-o, --output filename» "
                             "→ write"),
    # ── red y transferencia ──
    ("ssh", "exec load", "ssh(1): «-o option» → exec; "
                         "ssh_config(5): «ProxyCommand», «LocalCommand», «KnownHostsCommand» → exec; "
                         "ssh(1): «-I pkcs11» → load; ssh_config(5): «PKCS11Provider» → load"),
    ("scp", "exec read write", "scp(1): «-S program», «-D sftp_server_path», «-o ssh_option» → exec; "
                               "scp(1): «local pathname» → read, write"),
    ("sftp", "exec read write", "sftp(1): «-S program», «-D sftp_server_command», «!command» → exec; "
                                "sftp(1): «put [-afpR] local-path [remote-path]» → read; "
                                "sftp(1): «get [-afpR] remote-path [local-path]» → write"),
    ("ssh-keygen", "load write", "ssh-keygen(1): «-D pkcs11» → load; ssh-keygen(1): «-f filename» → write"),
    ("rsync", "exec read write", "rsync(1): «--rsh=COMMAND, -e», «--rsync-path=PROGRAM» → exec; "
                                 "rsync(1): «Local:» → read, write"),
    ("ftp", "exec read write", _FTP),
    ("tnftp", "exec read write", _FTP),
    ("telnet", "exec", "telnet(1): «! [command]» → exec"),
    ("smbclient", "exec read write", "smbclient(1): «! [shell command]» → exec; "
                                     "smbclient(1): «put <local file name> [remote file name]» → read; "
                                     "smbclient(1): «get <remote file name> [local file name]» → write"),
    ("socat", "exec read write", "socat(1): «EXEC:<command-line>», «SYSTEM:<shell-command>» → exec; "
                                 "socat(1): «OPEN:<filename>» → read; socat(1): «CREATE:<filename>» → write"),
    ("nc", "exec", _NC),
    ("netcat", "exec", _NC),
    ("nc.traditional", "exec", "nc.traditional(1): «-e filename», «-c string» → exec"),
    ("ncat", "exec load", "ncat(1): «-e command, --exec command», «-c command, --sh-exec command» → exec; "
                          "ncat(1): «--lua-exec file» → load"),
    ("curl", "read write", "curl(1): «file://», «-T, --upload-file <file>» → read; curl(1): «-o, --output <file>» "
                           "→ write"),
    ("wget", "exec read write", "wget(1): «--use-askpass=command» → exec; wget(1): «--post-file=file» → read; "
                                "wget(1): «-O file», «--output-document=file» → write"),
    ("openssl", "read write load", "openssl-enc(1ssl): «-in filename» → read; "
                                   "openssl-enc(1ssl): «-out filename» → write; openssl(1ssl): «-provider name» "
                                   "→ load"),
    ("gpg", "exec read write", "gpg(1): «--photo-viewer string», «show-photos» → exec; gpg(1): «--store» → read; "
                               "gpg(1): «--output file» → write"),
    ("nmap", "load write", "nmap(1): «--script filename|category|directory/|expression[,...]» → load; "
                           "nmap(1): «-oN filespec (normal output)» → write"),
    ("tcpdump", "exec write", "tcpdump(8): «-z postrotate-command», «-Z user» → exec; tcpdump(8): «-w file» → write"),
    ("openvpn", "exec load", "openvpn(8): «--up cmd», «--script-security level» → exec; "
                             "openvpn(8): «--plugin args» → load"),
    ("dhclient", "exec", "dhclient(8): «-sf script-file» → exec"),
    ("iptables-legacy", "exec", _IPT),
    ("ip6tables-legacy", "exec", _IPT),
    ("ip", "exec", "ip-netns(8): «ip netns exec» → exec"),
    # ── bases de datos ──
    ("mysql", "exec write env", _MARIADB),
    ("mariadb", "exec write env", _MARIADB),
    ("psql", "exec read write env", "psql(1): «\\! [ command ]», «\\o or \\out [ |command ]» → exec; "
                                    "psql(1): «\\copy» → read; "
                                    "psql(1): «\\o or \\out [ filename ]», «\\w or \\write filename» → write; "
                                    "psql(1): «PSQL_PAGER», «PAGER», «PSQL_EDITOR» → env"),
    ("sqlite3", "exec read write load", "sqlite3 :memory: .help: «.shell CMD ARGS...», «.system CMD ARGS...» "
                                        "→ exec; sqlite3 :memory: .help: «.import FILE TABLE» → read; "
                                        "sqlite3 :memory: .help: «.output ?FILE?», «.once ?OPTIONS? ?FILE?» → write; "
                                        "sqlite3 :memory: .help: «.load FILE ?ENTRY?» → load"),
    # ── sistema: lanzadores de órdenes ──
    ("env", "exec", "env(1): «[COMMAND [ARG]...]» → exec"),
    ("nice", "exec", "nice(1): «nice [OPTION] [COMMAND [ARG]...]» → exec"),
    ("nohup", "exec", "nohup(1): «nohup COMMAND [ARG]...» → exec"),
    ("stdbuf", "exec", "stdbuf(1): «stdbuf OPTION... COMMAND» → exec"),
    ("timeout", "exec", "timeout(1): «timeout [OPTION] DURATION COMMAND [ARG]...» → exec"),
    ("taskset", "exec", "taskset(1): «taskset [options] mask command [argument...]» → exec"),
    ("chrt", "exec", "chrt(1): «chrt [options] priority command argument ...» → exec"),
    ("ionice", "exec", "ionice(1): «command [argument] ...» → exec"),
    ("setsid", "exec", "setsid(1): «setsid [options] program [arguments]» → exec"),
    ("setpriv", "exec", "setpriv(1): «setpriv [options] program [arguments]» → exec"),
    ("prlimit", "exec", "prlimit(1): «prlimit [options] [--resource[=limits]] command [argument...]» → exec"),
    ("numactl", "exec", "numactl(8): «[--] command {arguments ...}» → exec"),
    ("unshare", "exec", "unshare(1): «unshare [options] [program [arguments]]» → exec"),
    ("nsenter", "exec", "nsenter(1): «nsenter [options] [program [arguments]]» → exec"),
    ("chroot", "exec", "chroot(8): «chroot [OPTION] NEWROOT [COMMAND [ARG]...]» → exec"),
    ("flock", "exec", "flock(1): «-c, --command command» → exec"),
    ("xargs", "exec read", "xargs(1): «xargs [options] [command [initial-arguments]]» → exec; "
                           "xargs(1): «-a file, --arg-file=file» → read"),
    ("find", "exec write", "find(1): «-exec command ;», «-execdir command ;», «-ok command ;» → exec; "
                           "find(1): «-fprintf file format», «-fprint file», «-fls file» → write"),
    ("watch", "exec", "watch(1): «watch [options] command», «-x, --exec» → exec"),
    ("time", "exec write", "time(1): «COMMAND [ ARGS ]» → exec; time(1): «-o FILE, --output=FILE» → write"),
    ("script", "exec write", "script(1): «-c, --command command» → exec; script(1): «script [options] [file]» "
                             "→ write"),
    ("tmux", "exec", "tmux(1): «-c shell-command», «run-shell» → exec"),
    ("screen", "exec write", "screen(1): «screen [ -options ] [ cmd [ args ] ]» → exec; screen(1): «-Logfile file» "
                             "→ write"),
    ("run-parts", "exec", "run-parts(8): «run scripts or programs in a directory» → exec"),
    ("start-stop-daemon", "exec", "start-stop-daemon(8): «-a, --startas pathname», «-x, --exec executable» → exec"),
    ("capsh", "exec", "capsh(1): «-- [args]», «== [args]» → exec"),
    ("logsave", "exec write", "logsave(8): «logsave [ -asv ] logfile cmd_prog [ ... ]» → exec, write"),
    ("su", "exec", "su(1): «-c, --command command» → exec"),
    ("runuser", "exec", "runuser(1): «-c, --command=command» → exec"),
    ("sudo", "exec", "sudo(8): «-s, --shell» → exec"),
    ("run0", "exec", "run0(1): «run0 [OPTIONS...] [COMMAND...]», «an interactive shell is invoked» → exec"),
    ("ld.so", "exec load", _LDSO),
    ("ld-linux-x86-64.so.2", "exec load", _LDSO),
    ("ld-linux-aarch64.so.1", "exec load", _LDSO),
    # ── sistema: servicios, tareas, contenedores, módulos ──
    ("systemctl", "exec write env", "systemctl(1): «link PATH...», «start PATTERN...» → exec; "
                                    "systemctl(1): «edit UNIT...» → write; "
                                    "systemctl(1): «$SYSTEMD_EDITOR», " + _SYSCTL_ENV),
    ("systemd-run", "exec", "systemd-run(1): «systemd-run [OPTIONS...] COMMAND [ARGS...]», «--shell, -S» → exec"),
    ("machinectl", "exec", "machinectl(1): «shell [[NAME@]NAME [PATH [ARGUMENTS...]]]», «.host» → exec"),
    ("coredumpctl", "exec env", "coredumpctl(1): «--debugger=DEBUGGER» → exec; coredumpctl(1): «$SYSTEMD_DEBUGGER» "
                                "→ env"),
    ("crontab", "exec env", "crontab(1): «install a new crontab» → exec; crontab(1): «sensible-editor(1)» → env"),
    ("at", "exec", _AT),
    ("batch", "exec", _AT),
    ("docker", "exec read write", "docker-run(1): «--privileged [true|false]», "
                                  "«-v|--volume[=[[HOST-DIR:]CONTAINER-DIR[:OPTIONS]]]» → exec, read, write"),
    ("podman", "exec read write", "podman-run(1): «--privileged», "
                                  "«--volume, -v=[[SOURCE-VOLUME|HOST-DIR:]CONTAINER-DIR[:OPTIONS]]» "
                                  "→ exec, read, write"),
    ("modprobe", "exec load", "modprobe(8): «-C directory, --config=directory» → exec; "
                              "modprobe.d(5): «install modulename command...» → exec; "
                              "modprobe(8): «-d, --dirname» → load"),
    ("insmod", "load", "insmod(8): «insmod [OPTIONS] [filename] [module options]» → load"),
    ("debugfs", "read write", "debugfs(8): «cat filespec», «dump [-p] filespec out_file» → read; "
                              "debugfs(8): «-w», «write source_file out_file» → write"),
    ("mount", "write", "mount(8): «mount --bind olddir newdir» → write"),
    # ── sistema: cuentas, editores de configuración y alternativas ──
    ("visudo", "write env", "visudo(8): «-f sudoers, --file=sudoers» → write; "
                            "visudo(8): «env_editor», «VISUAL», «EDITOR» → env"),
    ("passwd", "write", "passwd(1): «passwd [options] [LOGIN]», "
                        "«the superuser may change the password for any account» → write"),
    ("chpasswd", "write", "chpasswd(8): «reads a list of user name and password pairs from standard input» → write"),
    ("newusers", "write", "newusers(8): «newusers [options] [file]», "
                          "«update a set of existing users or to create new users» → write"),
    ("usermod", "write", "usermod(8): «-p, --password PASSWORD», «-o, --non-unique», «-u, --uid UID», "
                         "«-G, --groups GROUP1[,GROUP2,...[,GROUPN]]]» → write"),
    ("useradd", "write", "useradd(8): «-o, --non-unique», «-u, --uid UID» → write"),
    ("gpasswd", "write", "gpasswd(1): «-a, --add user» → write"),
    ("vipw", "write env", _VIPW),
    ("vigr", "write env", _VIPW),
    ("sensible-editor", "env", "sensible-editor(1): «$VISUAL», «$EDITOR», «$SELECTED_EDITOR» → env"),
    ("sensible-pager", "env", "sensible-pager(1): «PAGER» → env"),
    ("update-alternatives", "write", "update-alternatives(1): «--install link name path priority» → write"),
    # ── ficheros: permisos y copia ──
    ("chmod", "read write", "chmod(1): «changes the file mode bits of each given file» → read, write"),
    ("chown", "read write", "chown(1): «changes the user and/or group ownership of each given file» → read, write"),
    ("chgrp", "read write", "chgrp(1): «Change the group of each FILE to GROUP» → read, write"),
    ("setfacl", "read write", "setfacl(1): «[{-m|-x} acl_spec]» → read, write"),
    ("cp", "read write", "cp(1): «cp [OPTION]... [-T] SOURCE DEST» → read, write"),
    ("mv", "write", "mv(1): «mv [OPTION]... [-T] SOURCE DEST» → write"),
    ("install", "read write", "install(1): «copy files and set attributes» → read, write"),
    ("dd", "read write", "dd(1): «if=FILE» → read; dd(1): «of=FILE» → write"),
    ("tee", "write", "tee(1): «write to standard output and files» → write"),
    ("ln", "write", "ln(1): «ln [OPTION]... [-T] TARGET LINK_NAME», «-f, --force» → write"),
    ("truncate", "write", "truncate(1): «shrink or extend the size of a file to the specified size» → write"),
    ("patch", "write", "patch(1): «-o outfile or --output=outfile» → write"),
    ("xxd", "read write", "xxd(1): «make a hex dump» → read; xxd(1): «xxd -r[evert] [options] [infile [outfile]]» "
                          "→ write"),
    # ── texto ──
    ("sort", "exec read write", "sort(1): «--compress-program=PROG» → exec; sort(1): «sort lines of text files» "
                                "→ read; sort(1): «-o, --output=FILE» → write"),
    ("split", "exec read write", "split(1): «--filter=COMMAND» → exec; split(1): «split [OPTION]... [FILE [PREFIX]]» "
                                 "→ read, write"),
    ("csplit", "read write", "csplit(1): «csplit [OPTION]... FILE PATTERN...» → read; "
                             "csplit(1): «-f, --prefix=PREFIX» → write"),
    ("uniq", "read write", "uniq(1): «uniq [OPTION]... [INPUT [OUTPUT]]» → read, write"),
    ("shuf", "read write", "shuf(1): «shuf [OPTION]... [FILE]» → read; shuf(1): «-o, --output=FILE» → write"),
    ("iconv", "read write", "iconv(1): «[inputfile]...» → read; iconv(1): «--output=outputfile» → write"),
    ("cat", "read", "cat(1): «concatenate files and print on the standard output» → read"),
    ("head", "read", "head(1): «output the first part of files» → read"),
    ("tail", "read", "tail(1): «output the last part of files» → read"),
    ("tac", "read", "tac(1): «concatenate and print files in reverse» → read"),
    ("nl", "read", "nl(1): «number lines of files» → read"),
    ("od", "read", "od(1): «dump files in octal and other formats» → read"),
    ("base64", "read", "base64(1): «base64 encode/decode data and print to standard output» → read"),
    ("base32", "read", "base32(1): «base32 encode/decode data and print to standard output» → read"),
    ("basenc", "read", "basenc(1): «Encode/decode data and print to standard output» → read"),
    ("strings", "read", "strings(1): «print the sequences of printable characters in files» → read"),
    ("hexdump", "read", "hexdump(1): «display file contents in hexadecimal, decimal, octal, or ascii» → read"),
    ("grep", "read", "grep(1): «print lines that match patterns» → read"),
    ("egrep", "read", _GREP),
    ("fgrep", "read", _GREP),
    ("rgrep", "read", _GREP),
    ("diff", "read", "diff(1): «compare files line by line» → read"),
    ("cut", "read", "cut(1): «remove sections from each line of files» → read"),
    ("paste", "read", "paste(1): «merge lines of files» → read"),
    ("fold", "read", "fold(1): «wrap each input line to fit in specified width» → read"),
    ("fmt", "read", "fmt(1): «simple optimal text formatter» → read"),
    ("pr", "read", "pr(1): «convert text files for printing» → read"),
    ("expand", "read", "expand(1): «convert tabs to spaces» → read"),
    ("unexpand", "read", "unexpand(1): «convert spaces to tabs» → read"),
    ("comm", "read", "comm(1): «compare two sorted files line by line» → read"),
    ("join", "read", "join(1): «join lines of two files on a common field» → read"),
    ("column", "read", "column(1): «column [options] [file ...]» → read"),
    ("look", "read", "look(1): «look [options] string [file]» → read"),
    ("rev", "read", "rev(1): «reverse lines characterwise» → read"),
    ("date", "read", "date(1): «-f, --file=DATEFILE» → read"),
)

CAPS: dict[str, frozenset[str]] = {name: frozenset(cats.split()) for name, cats, _ in _ROWS}
EVIDENCE: dict[str, str] = {name: cite for name, _, cite in _ROWS}
