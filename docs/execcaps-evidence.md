# Program capabilities dataset: clean-room evidence

`src/arx/modules/execcaps_data.py` tells Arx what a program can do when the person invoking it chooses its
arguments (or its environment). Arx uses it to decide whether a sudo or doas rule is, in practice, the same as
handing out root. This document records how the dataset was built, from which sources, and how to re-check it.

- **Built:** 2026-12-15, for Arx 0.1.2.
- **Size:** 224 program names, 427 cited clauses, 200 distinct primary sources.
- **Verified:** every clause found in the documentation installed on Debian 13; 119 behavioural checks passed.

## Why a clean room

Arx is licensed under the Business Source License 1.1. Well-known community lists of "dangerous binaries" are
GPL-3.0 and cannot be copied, translated or used as the basis of a dataset shipped with Arx. To avoid any derived
work, this dataset was built under clean-room rules:

- **Not consulted:** no third-party lists of exploitable binaries (not their website, their repository, copies,
  or lists derived from them), and no existing Arx file that might hold such data. No web search was made for
  them.
- **Consulted, and nothing else:** the program's own primary documentation, as installed by the distribution:
  its man page, the output of its `--help` (or `-h`, or its built-in help command), its GNU info manual, or
  vim's built-in help. Every entry cites the exact option and the source.
- **Checked by running:** a sample of entries was then exercised on a throwaway VM to confirm that the documented
  option behaves as documented (see [Behavioural checks](#behavioural-checks)).

## Categories

| Category | Meaning |
|---|---|
| `exec` | runs another program, or a shell, chosen by the invoker |
| `write` | writes a file chosen by the invoker (or the invoker's content into an authentication database) |
| `read` | reads a file chosen by the invoker and shows or hands over its contents |
| `load` | loads code, a module or a library chosen by the invoker |
| `env` | obeys environment variables that choose a program (`PAGER`, `EDITOR`, `VISUAL`, `SHELL`, ...) |

A category is recorded only when a documented option gives it directly. `exec` implies the others in practice,
but they are not filled in by deduction. Changing permissions or ownership of a chosen file (`chmod`, `chown`,
`chgrp`, `setfacl`) is recorded as `read` and `write`, because that is its effect.

## Citation format

`EVIDENCE[name]` is one or more clauses separated by `; `:

```
SOURCE: «literal», «literal» → category, category
```

- `SOURCE` is a man page (`tar(1)`, `openssl-enc(1ssl)`), a help command (`gcc --help`, `pip3 install --help`,
  `gem help install`, `sqlite3 :memory: .help`, `gdb -batch -ex 'help shell'`), `info NAME`, or `vim :help`.
- Each `«literal»` is text that appears verbatim in that source: the option or command being cited.
- The union of the categories of a program's clauses is exactly `CAPS[name]`. The unit test
  `tests/test_0112_execcaps_data.py` enforces the grammar, the allowed source forms, and this equality, so no
  category can exist without a citation.

Example: `tar(1): «--to-command=COMMAND», «-I, --use-compress-program=COMMAND» → exec; tar(1):
«-f, --file=ARCHIVE», «-C, --directory=DIR» → read, write`.

## Method

1. **Candidate list.** Programs commonly found on Debian, Ubuntu and RHEL servers, by family: shells,
   interpreters, editors, pagers, archive and compression tools, package managers and build tools, debuggers and
   tracers, network and transfer clients, database clients, process launchers, service and container managers,
   account tools, file permission and copy tools, and text utilities.
2. **Reading the documentation.** For each candidate, its documentation was rendered on a Debian 13 VM and read for
   options that run a program, write or read a chosen file, load chosen code, or honour a program-selecting
   environment variable. Man pages were rendered as plain ASCII without hyphenation or justification
   (`MANWIDTH=4000 LC_ALL=C man -E ascii --nh --nj -P cat SECTION PAGE`).
3. **Recording.** The option was copied verbatim as the literal, with the source and the category it grants.
4. **Automatic verification.** `lab/execcaps/verify.py` re-renders every cited source and checks that every literal
   is present (as a whole token, after whitespace normalisation). Result: 427 of 427 clauses found, 0 missing,
   0 sources absent.
5. **Behavioural checks.** `lab/execcaps/behave.sh` exercised a sample as root on the same VM (below).
6. **Corrections from steps 4 and 5** are listed under [Decisions](#decisions).

### Environment

- Debian GNU/Linux 13 (trixie), arm64, kernel 6.12.111+deb13-cloud-arm64, a dedicated Lima VM (`exc-d13`).
- man-db 2.13.1-1, groff-base 1.23.0-9.
- Package versions of every source are listed in [Sources](#sources).

## Decisions

- **`journalctl` is `env` only.** journalctl(1) and systemctl(1) document `$SYSTEMD_PAGERSECURE`: under sudo the
  pager runs in secure mode (`LESSSECURE=1`) unless the variable is kept, so the pager is not an `exec` path by
  default. Only the variables are recorded. `systemctl` keeps `exec` through `link PATH...` plus
  `start PATTERN...` (checked on the VM) and `write` through `edit UNIT...`.
- **Plain `iptables` and `ip6tables` are not listed.** iptables(8) documents `--modprobe=command`. On the VM it ran
  the chosen program with the legacy backend (when `ip_tables` was not loaded) and never with the nf_tables
  backend, which is the default on current Debian, Ubuntu and RHEL releases. Only `iptables-legacy` and
  `ip6tables-legacy` are listed.
- **`nc` and `netcat` are listed with `exec`; `nc.openbsd` is not.** On RHEL `nc` is ncat (`--exec`,
  `--sh-exec`); on Debian it may be netcat-traditional (`-e`, `-c`). nc.openbsd(1) documents neither, so it is
  absent. Rule applied: a plain name gets a capability if its default implementation has it on at least one
  supported target distribution.
- **Restricted variants are not listed:** `rvim`, `rview` (vim(1): "It will not be possible to start shell
  commands"), and likewise `rbash`, `red` and `rnano`, which were not evaluated.
- **`awk` and `nawk`** carry only what mawk(1) and gawk(1) both document (`exec`, `read`, `write`); `load`
  (`-l lib`) is recorded for `gawk` only.
- **Interpreters** carry `exec` (code given on the command line) and `load` (modules or library paths); `read` and
  `write` are not padded in.
- **`pip`, `pip3` and `gem`** are `exec` because installing a local project or gem builds it, and the build runs the
  package's own code: pip3 install --help documents installing from a `<local project path>`, and gem help install
  documents extensions that "compile during gem installation". This is the one place where the citation shows the
  mechanism rather than spelling out "runs code".
- **Account tools** (`passwd`, `chpasswd`, `newusers`, `usermod`, `useradd`, `gpasswd`, `vipw`, `vigr`) are `write`:
  they write the invoker's content into the authentication database.
- **Not included for now:** programs whose dangerous options are documented only on upstream web pages, not in the
  installed documentation (for example `load_module` and `LoadModule` in nginx and Apache httpd), and programs not
  verified on the VM (`logrotate`, `service`, `kubectl`, configuration managers). They need their own clean-room
  pass.

### Naming across distributions

The data is keyed by program name; the sources were read on Debian 13, where some pages carry other names:
`dnf4(8)` and `dnf4.conf(5)` (RHEL: `dnf(8)`, `dnf.conf(5)`; `yum` is dnf on RHEL 8+), `openssl(1ssl)` (RHEL:
`openssl(1ossl)`), `irb3.3(1)` and `gem3.3(1)` (versioned on Debian), `lua5.4(1)` (RHEL: `lua(1)`). On RHEL, `sh`
is bash and `csh` is tcsh; both have `-c`. The `python3.x` and `ld-linux-*` names share the `python3(1)` and
`ld.so(8)` citations.

## Behavioural checks

`lab/execcaps/behave.sh` ran as root on the VM: 119 checks, 0 failures. Each check leaves a marker (exec), prints
the contents of a mode 0600 file (read), or creates a file (write).

- **exec (89):** bash, dash, zsh, ksh, mksh, tcsh, fish, busybox, perl, python3, ruby, irb, rake, php, lua5.1,
  lua5.3, lua5.4, node, tclsh, expect, gawk, mawk, original-awk, emacs, vim, vim.tiny, sed, ed, man, tar (three
  options), cpio, bsdtar, zip, dpkg, apt-get, rpm, npx, npm, make, cmake, gcc, gdb, git, scp, rsync, ssh, socat,
  wget, openvpn, sqlite3, ip, iptables-legacy, modprobe, systemctl, systemd-run, machinectl, tmux, screen, watch,
  capsh, logsave, start-stop-daemon, time, script, flock, xargs, find, run-parts, setpriv, prlimit, numactl, chrt,
  ionice, taskset, unshare, nsenter, chroot, env, nice, nohup, stdbuf, timeout, su, runuser, sort, split, ld.so.
- **read (20):** date, look, zcat, gzip, curl, xargs, column, iconv, openssl, sqlite3, gawk, mawk, cmake, bsdtar,
  unzip, scp, rsync, dd, xxd, debugfs.
- **write (9):** zstd, gawk, find, dpkg, sort, time, strace, curl, tee.
- **negative (1):** iptables-nft does not run the `--modprobe` program (hence the decision above).

## Reproducing

```
bash lab/execcaps/verify.sh            # creates/starts the exc-d13 Lima VM, installs the packages, checks citations
bash lab/execcaps/verify.sh --behave   # also runs behave.sh as root inside the VM
bash lab/execcaps/verify.sh tar vim    # only some entries
python3 -I lab/execcaps/verify.py      # on any Linux host that already has the packages
```

`verify.py` exits non-zero if a literal is missing from a source that is present; a source that is not installed
on the host is reported separately. Run it after a distribution upgrade: a removed option shows up as `FAIL`.

## History

The verifier came first (`92a82b0`). The data, already checked in full with it, was then committed in four parts,
one per family of programs; each commit message lists, for every entry, its categories and its sources with the
Debian package version they were read from:

- `d2a9b0a`: shells, interpreters, editors, pagers.
- `b836cb2`: archive and compression, package managers and build tools, debuggers and tracers.
- `c3274de`: network and transfer, database clients.
- `d9fdcc4`: process launchers, services and containers, accounts, file permissions and copy, text utilities.

The behavioural sample followed (`0c57c20`), and then this document.

## Sources

Every source cited, with the Debian 13 package (and version) that installed it.

| Debian 13 package (version) | Sources cited |
|---|---|
| acl 2.3.2-2+b1 | setfacl(1) |
| apt 3.0.4 | apt(8), apt-get(8), apt.conf(5) |
| aptitude-common 0.8.13-7 | aptitude(8) |
| at 3.2.5-2.2 | at(1) |
| bash 5.2.37-2+b10 | bash(1) |
| binutils-common 2.44-3 | strings(1) |
| bsdextrautils 2.41.5-0+deb13u1 | column(1), hexdump(1), look(1) |
| bsdutils 1:2.41.5-0+deb13u1 | script(1) |
| busybox 1:1.37.0-6+b9 | busybox(1) |
| bzip2 1.0.8-6 | bzip2(1) |
| cmake 3.31.6-2 | cmake(1) |
| coreutils 9.7-3 | base32(1), base64(1), basenc(1), cat(1), chgrp(1), chmod(1), chown(1), chroot(8), comm(1), cp(1), csplit(1), cut(1), date(1), dd(1), env(1), expand(1), fmt(1), fold(1), head(1), install(1), join(1), ln(1), mv(1), nice(1), nl(1), nohup(1), od(1), paste(1), pr(1), shuf(1), sort(1), split(1), stdbuf(1), tac(1), tail(1), tee(1), timeout(1), truncate(1), unexpand(1), uniq(1) |
| cpio 2.15+dfsg-2 | cpio(1) |
| cron 3.0pl1-197 | crontab(1) |
| curl 8.14.1-2+deb13u7 | curl(1) |
| dash 0.5.12-12 | dash(1) |
| debianutils 5.23.2 | run-parts(8) |
| diffutils 1:3.10-4 | diff(1) |
| dnf 4.23.0-1 | dnf4(8) |
| dnf-data 4.23.0-1 | dnf4.conf(5) |
| docker.io 26.1.5+dfsg1-9+deb13u1+b1 | docker-run(1) |
| dpkg 1.22.22 | dpkg(1), start-stop-daemon(8), update-alternatives(1) |
| e2fsprogs 1.47.2-3+b12 | debugfs(8) |
| ed 1.21.1-1 | ed(1), info ed |
| emacs-common 1:30.1+1-6+deb13u2 | emacs(1) |
| expect 5.45.4-4 | expect(1) |
| findutils 4.10.0-3 | find(1), xargs(1) |
| fish-common 4.0.2-1 | fish(1) |
| gawk 1:5.2.1-2+b2 | gawk(1) |
| gcc-14-aarch64-linux-gnu 14.2.0-19 | gcc --help, gcc -v --help |
| gdb 16.3-1 | gdb --help, gdb -batch -ex 'help dump binary memory', gdb -batch -ex 'help shell' |
| git-man 1:2.47.3-0+deb13u1 | git(1), git-config(1), git-diff(1) |
| gpg 2.4.7-21+deb13u1+b5 | gpg(1) |
| grep 3.11-4+b1 | grep(1) |
| gzip 1.13-1+deb13u1 | gzip(1) |
| inetutils-telnet 2:2.6-3+deb13u3 | telnet(1) |
| iproute2 6.15.0-1 | ip-netns(8) |
| iptables 1.8.11-2 | iptables(8) |
| isc-dhcp-client 4.4.3-P1-8 | dhclient(8) |
| kmod 34.2-2 | insmod(8), modprobe(8), modprobe.d(5) |
| ksh93u+m 1.0.10-2 | ksh(1) |
| less 668-1 | less(1) |
| libarchive-tools 3.7.4-4+deb13u1 | bsdtar(1) |
| libcap2-bin 1:2.75-10+deb13u1+b3 | capsh(1) |
| logsave 1.47.2-3+b12 | logsave(8) |
| ltrace 0.7.91~git20230705.8eabf68-4 | ltrace(1) |
| lua5.1 5.1.5-11 | lua5.1(1) |
| lua5.3 5.3.6-2+b4 | lua5.3(1) |
| lua5.4 5.4.7-1+b2 | lua5.4(1) |
| lz4 1.10.0-4 | lz4(1) |
| make 4.4.1-2 | make(1) |
| man-db 2.13.1-1 | man(1) |
| manpages 6.9.1-1 | iconv(1), ld.so(8) |
| mariadb-client-core 1:11.8.9+ds-0+deb13u1 | mariadb(1) |
| mawk 1.3.4.20250131-1 | mawk(1) |
| mc-data 3:4.8.33-1+deb13u1 | mc(1) |
| mksh 59c-41+b2 | mksh(1) |
| mount 2.41.5-0+deb13u1 | mount(8) |
| nano 8.4-1+deb13u1 | nano(1), nanorc(5) |
| ncat 7.95+dfsg-3 | ncat(1) |
| netcat-traditional 1.10-50 | nc.traditional(1) |
| nmap 7.95+dfsg-3 | nmap(1) |
| nodejs 20.19.2+dfsg-1+deb13u3 | node(1) |
| npm 9.2.0~ds1-3 | npm-exec(1), npx(1) |
| numactl 2.0.19-1 | numactl(8) |
| openssh-client 1:10.0p1-7+deb13u4 | scp(1), sftp(1), ssh(1), ssh-keygen(1), ssh_config(5) |
| openssl 3.5.10-1~deb13u1 | openssl(1ssl), openssl-enc(1ssl) |
| openvpn 2.6.14-1+deb13u4 | openvpn(8) |
| original-awk 2025-01-16-1 | original-awk(1) |
| passwd 1:4.17.4-2+deb13u1 | chpasswd(8), gpasswd(1), newusers(8), passwd(1), useradd(8), usermod(8), vipw(8) |
| patch 2.8-2+deb13u1 | patch(1) |
| perl-doc 5.40.1-6+deb13u1 | perlrun(1) |
| php8.4-cli 8.4.28-1~deb13u1 | php(1) |
| podman 5.4.2+ds1-2+b2 | podman-run(1) |
| postgresql-client-17 17.12-0+deb13u1 | psql(1) |
| procps 2:4.0.4-9 | watch(1) |
| python3-pip 25.1.1+dfsg-1 | pip3 install --help |
| python3.13-minimal 3.13.5-2+deb13u5 | python3(1) |
| rake 13.2.1-1 | rake(1) |
| rpm 4.20.1+dfsg-3 | rpm(8) |
| rsync 3.5.0+ds1-0+deb13u2 | rsync(1) |
| ruby-rubygems 3.6.7-2 | gem help install |
| ruby3.3 3.3.14-0+deb13u1 | irb3.3(1), ruby(1) |
| screen 4.9.1-3 | screen(1) |
| sed 4.9-2+deb13u1 | info sed, sed(1) |
| sensible-utils 0.0.25 | sensible-editor(1), sensible-pager(1) |
| smbclient 2:4.22.11+dfsg-0+deb13u2 | smbclient(1) |
| socat 1.8.0.3-1+deb13u1 | socat(1) |
| sqlite3 3.46.1-7+deb13u2 | sqlite3 :memory: .help |
| strace 6.13+ds-1 | strace(1) |
| sudo 1.9.16p2-3+deb13u5 | sudo(8), visudo(8) |
| systemd 257.13-1~deb13u1 | journalctl(1), run0(1), systemctl(1), systemd-run(1) |
| systemd-container 257.13-1~deb13u1 | machinectl(1) |
| systemd-coredump 257.13-1~deb13u1 | coredumpctl(1) |
| tar 1.35+dfsg-3.1 | tar(1) |
| tcl8.6 8.6.16+dfsg-1 | tclsh(1) |
| tcl8.6-doc 8.6.16+dfsg-1 | exec(3tcl) |
| tcpdump 4.99.5-2 | tcpdump(8) |
| tcsh 6.24.13-2+b1 | tcsh(1) |
| time 1.9-0.2+b1 | time(1) |
| tmux 3.5a-3 | tmux(1) |
| tnftp 20230507-2+b2 | tnftp(1) |
| unzip 6.0-29+deb13u1 | unzip(1) |
| util-linux 2.41.5-0+deb13u1 | chrt(1), flock(1), ionice(1), more(1), nsenter(1), prlimit(1), rev(1), runuser(1), setpriv(1), setsid(1), su(1), taskset(1), unshare(1) |
| vim-common 2:9.1.1230-2+deb13u2 | vim(1) |
| vim-runtime 2:9.1.1230-2+deb13u2 | vim :help |
| wget 1.25.0-2 | wget(1) |
| xxd 2:9.1.1230-2+deb13u2 | xxd(1) |
| xz-utils 5.8.1-1+deb13u2 | xz(1) |
| zip 3.0-15+deb13u1 | zip(1) |
| zsh-common 5.9-8 | zsh(1) |
| zstd 1.5.7+dfsg-1+deb13u1 | zstd(1) |
| zypper 1.14.89-1 | zypper(8) |
