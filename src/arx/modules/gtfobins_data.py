"""Arx · datos de GTFOBins para decidir si una concesión de sudo o doas equivale a root (0.1.2 · límites, L4-5).

Generado con tools/gtfobins/refresh.py desde GTFOBins acd5246 2026-05-27 (https://gtfobins.github.io). Solo nombres de
programas y categorías (hechos), sin ningún fragmento de su código. No editar a mano: regenerar.
"""

# con el contexto sudo, una función que da root (directa o heredada)
SUDO_ROOT = frozenset({
    "R", "aa-exec", "ab", "acr", "ansible-playbook", "ansible-test", "aoss", "apt", "apt-get", "aptitude",
    "arch-nspawn", "aria2c", "arj", "ash", "asterisk", "at", "autoconf", "autoheader", "autoreconf", "awk", "aws",
    "bash", "bashbug", "batcat", "bconsole", "bee", "borg", "bpftrace", "bundle", "bundler", "busctl", "busybox",
    "byebug", "c89", "c99", "cabal", "capsh", "cargo", "cc", "cdist", "certbot", "chattr", "check_by_ssh",
    "check_log", "check_ssl_cert", "chmod", "choom", "chown", "chroot", "chrt", "clisp", "cmake", "cobc", "code",
    "codex", "composer", "cowsay", "cowthink", "cp", "cpan", "cpio", "cpulimit", "crash", "crontab", "csh", "csplit",
    "csvtool", "ctr", "curl", "dash", "dc", "dd", "debugfs", "dhclient", "distcc", "dmesg", "dmsetup", "dnf",
    "dnsmasq", "doas", "docker", "dos2unix", "dosbox", "dotnet", "dpkg", "dstat", "dvips", "easy_install", "easyrsa",
    "eb", "ed", "elvish", "emacs", "enscript", "env", "ex", "exiftool", "expect", "facter", "fail2ban-client",
    "fastfetch", "ffmpeg", "find", "finger", "firejail", "fish", "flock", "forge", "ftp", "fzf", "g++", "gawk",
    "gcc", "gcloud", "gdb", "gem", "genie", "getent", "ghc", "ghci", "gimp", "ginsh", "git", "gnuplot", "go", "grc",
    "gtester", "guile", "hashcat", "hg", "hping3", "iconv", "iftop", "install", "ionice", "ip", "iptables-save",
    "irb", "ispell", "java", "jjs", "joe", "journalctl", "jrunscript", "jshell", "jtag", "julia", "knife", "ksh",
    "ksu", "kubectl", "latex", "latexmk", "ld.so", "ldconfig", "less", "lftp", "ln", "loginctl", "logrotate",
    "logsave", "ltrace", "lua", "lualatex", "luatex", "lwp-download", "lxd", "m4", "mail", "make", "man", "mawk",
    "minicom", "more", "mosh-server", "mount", "msfconsole", "msgfilter", "multitime", "mv", "mypy", "mysql", "nano",
    "nawk", "nc", "ncdu", "ncftp", "needrestart", "neofetch", "nginx", "nice", "nmap", "node", "nohup", "npm",
    "nroff", "nsenter", "nvim", "octave", "opencode", "openssl", "openvpn", "openvt", "opkg", "pandoc", "passwd",
    "pdb", "pdflatex", "pdftex", "perf", "perl", "perlbug", "pexec", "pg", "php", "pic", "pico", "pidstat", "pip",
    "pipx", "pkexec", "pkg", "plymouth", "podman", "poetry", "posh", "procmail", "pry", "psftp", "psql", "puppet",
    "pwsh", "python", "rake", "ranger", "rc", "red", "redis", "restic", "rlwrap", "rpm", "rpmdb", "rpmquery",
    "rpmverify", "rsync", "rsyslogd", "rtorrent", "ruby", "run-mailcap", "run-parts", "runscript", "rustc",
    "rustdoc", "rustup", "rview", "rvim", "sash", "scanmem", "scp", "screen", "script", "scrot", "sed", "service",
    "setarch", "setcap", "setfacl", "setlock", "sftp", "sg", "shred", "shuf", "slsh", "smbclient", "snap", "socat",
    "socket", "softlimit", "sort", "split", "sqlite3", "sqlmap", "ssh", "ssh-agent", "ssh-copy-id", "ssh-keygen",
    "sshfs", "sshpass", "sshuttle", "start-stop-daemon", "stdbuf", "strace", "su", "sudo", "sysctl", "systemctl",
    "systemd-resolve", "systemd-run", "tar", "task", "taskset", "tasksh", "tclsh", "tcpdump", "tcsh", "tdbtool",
    "tee", "telnet", "tex", "tftp", "time", "timedatectl", "timeout", "tmate", "tmux", "top", "torify", "torsocks",
    "tsc", "tshark", "unshare", "unsquashfs", "unzip", "update-alternatives", "uv", "vagrant", "valgrind",
    "varnishncsa", "vi", "view", "vigr", "vim", "vimdiff", "vipw", "virsh", "volatility", "watch", "wg-quick",
    "wget", "whois", "wireshark", "wish", "xargs", "xdg-user-dir", "xdotool", "xelatex", "xetex", "xxd", "yarn",
    "yash", "yt-dlp", "yum", "zathura", "zic", "zip", "zless", "zsh", "zypper",
})

# de ellos, los que lo consiguen por sí mismos, sin ejecutar otro programa ni heredar de otro (siguen valiendo con NOEXEC)
SUDO_NOEXEC = frozenset({
    "ab", "aria2c", "arj", "ash", "awk", "bash", "c89", "c99", "cc", "check_log", "code", "cp", "cpio", "csh",
    "csplit", "csvtool", "curl", "dash", "dd", "docker", "dos2unix", "dosbox", "ed", "elvish", "emacs", "exiftool",
    "ffmpeg", "find", "finger", "ftp", "g++", "gawk", "gcc", "gdb", "git", "go", "gtester", "hashcat", "iconv",
    "iptables-save", "jjs", "jrunscript", "jshell", "julia", "ksh", "latex", "ldconfig", "less", "logrotate",
    "ltrace", "lua", "lwp-download", "make", "mawk", "mv", "mypy", "mysql", "nano", "nawk", "nc", "nginx", "nmap",
    "node", "octave", "openssl", "pandoc", "pdflatex", "perl", "php", "pico", "puppet", "pwsh", "python", "red",
    "redis", "rlwrap", "ruby", "rustc", "rustdoc", "scp", "screen", "script", "sed", "sftp", "shred", "shuf",
    "smbclient", "socat", "sort", "split", "sqlite3", "ssh", "ssh-copy-id", "ssh-keygen", "strace", "tar", "tclsh",
    "tcpdump", "tcsh", "tee", "tftp", "tsc", "update-alternatives", "varnishncsa", "vi", "virsh", "wget", "whois",
    "wireshark", "xelatex", "xxd", "yum", "zsh",
})

# y los que tienen una vía por una variable de entorno (con SETENV o !env_reset)
SUDO_ENV = frozenset({
    "apt", "apt-get", "aptitude", "aws", "bash", "batcat", "bundle", "bundler", "busctl", "cargo", "cowsay",
    "cowthink", "cpan", "crash", "dmesg", "dpkg", "eb", "exiftool", "gcloud", "git", "journalctl", "ksh", "latexmk",
    "less", "man", "needrestart", "perl", "psql", "restic", "run-mailcap", "rustc", "systemctl", "systemd-resolve",
    "timedatectl", "zless", "zsh",
})

