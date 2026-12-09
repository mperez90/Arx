"""Arx · ttp: las herramientas de quien entra en un servidor Linux, por su nombre y por sus argumentos (0.1.0).

Tras entrar, un intruso hace casi siempre lo mismo: abre un túnel o un proxy para volver y moverse (chisel, frp, gost,
ngrok, ligolo), busca cómo hacerse root (linpeas, pspy, linux-exploit-suggester), roba credenciales (mimipenguin,
LaZagne), deja un acceso remoto (gsocket, mettle), escanea o prueba contraseñas desde tu servidor contra otros
(masscan, zmap, hydra) y borra sus huellas. Ninguna cuenta normal ni ningún servicio hace eso en un servidor.

Los nombres se cambian; los argumentos, mucho menos: `kworker client 203.0.113.9:8000 R:socks` sigue siendo chisel. Por
eso cada categoría reconoce también la forma de su línea de órdenes. Quién lo ejecuta lo decide `sensors`: una cuenta
de administración que audita su propio servidor es otra cosa (se avisa, no se actúa).

Solo funciones puras: sin /proc ni red, para probarlas con cualquier línea de órdenes.
"""
from __future__ import annotations

import os
import re

from arx.i18n import tr

# categoría → (gravedad, técnicas ATT&CK, ¿inequívoca? (por sí sola confirma una intrusión de una cuenta normal), qué es)
CATEGORIES: dict[str, tuple[str, tuple[str, ...], bool, str]] = {
    "tunnel": ("high", ("T1572", "T1090"), False,
               "a tunnel or proxy: a way in and out that goes around the firewall"),
    "scanner": ("high", ("T1046",), False, "a network scanner: looking for more victims from your server"),
    "brute": ("high", ("T1110",), True, "a password brute forcer"),
    "privesc_kit": ("high", ("T1068", "T1082"), True, "a privilege-escalation kit: looking for a way to become root"),
    "cred_theft": ("crit", ("T1003",), True, "a credential stealer"),
    "implant": ("crit", ("T1219", "T1105"), True, "a remote-access implant"),
    "log_wiper": ("crit", ("T1685.006",), True, "a log wiper: erasing the traces"),
}


def _names(*alts: str) -> re.Pattern:
    return re.compile(r"^(?:" + "|".join(alts) + r")$", re.I)


# Por el nombre del programa (o del script que ejecuta un intérprete)
_BY_NAME: tuple[tuple[str, re.Pattern, bool], ...] = (   # (categoría, nombres, ¿débil?)
    ("tunnel", _names(r"chisel(?:[_-][\w.-]+)?", r"frp[cs](?:[_-][\w.-]+)?", r"ngrok", r"gost(?:[_-][\w.-]+)?",
                      r"ligolo(?:-ng)?(?:[_-]?(?:agent|proxy))?(?:[_-][\w.-]+)?", r"revsocks", r"rathole", r"bore",
                      r"iodined?", r"dnscat2?", r"ptunnel(?:-ng)?", r"microsocks", r"3proxy", r"sshuttle", r"reGeorg",
                      r"neo-?reGeorg", r"suo5"), False),
    # con usos legítimos: solo con otra señal. socat, solo como relé (por sus argumentos): por su nombre lo usan servicios
    ("tunnel", _names(r"proxychains4?", r"tor"), True),
    ("scanner", _names(r"masscan", r"zmap", r"zgrab2?", r"naabu", r"rustscan", r"fscan(?:[_-][\w.-]+)?", r"nuclei",
                       r"sqlmap(?:\.py)?", r"gobuster", r"ffuf", r"feroxbuster", r"dirb", r"dirsearch(?:\.py)?",
                       r"nikto(?:\.pl)?", r"wpscan"), False),
    ("scanner", _names(r"nmap"), True),
    ("brute", _names(r"hydra", r"thc-hydra", r"medusa", r"ncrack", r"patator(?:\.py)?", r"crackmapexec", r"netexec",
                     r"nxc", r"kerbrute", r"hashcat(?:\.bin)?", r"john", r"sshpass-brute", r"brutespray"), False),
    ("privesc_kit", _names(r"linpeas(?:[_\w.-]*)?", r"linenum(?:\.sh)?", r"lse\.sh", r"les\.sh",
                           r"linux-exploit-suggester(?:-2)?(?:\.sh|\.pl)?", r"pspy(?:32|64)?s?",
                           r"traitor(?:-[\w.-]+)?", r"deepce(?:\.sh)?", r"unix-privesc-check", r"suid3num(?:\.py)?",
                           r"beroot(?:\.py)?", r"peass(?:-ng)?", r"gtfonow(?:\.py)?"), False),
    ("cred_theft", _names(r"mimipenguin(?:\.sh|\.py)?", r"lazagne(?:\.py)?", r"3snake", r"swap_digger(?:\.sh)?",
                          r"sshlog-?keylogger"), False),
    ("implant", _names(r"gs-netcat", r"gsocket[d]?", r"gs-sftp", r"gs-mount", r"gs-full-pipe", r"tshd", r"mettle",
                       r"merlinagent", r"pupyx?(?:86|64)?", r"kaiten", r"sliver-client"), False),
    ("log_wiper", _names(r"logcleaner", r"mig-logcleaner", r"zap2?", r"zapper", r"wtmpclean", r"utmpclean",
                         r"lastlog-?wiper", r"logwiper"), False),
)

# Por la forma de la línea de órdenes, sea cual sea el nombre
_BY_ARGS: tuple[tuple[str, re.Pattern, bool], ...] = (
    ("tunnel", re.compile(r"\sclient\s+(?:--\S+\s+)*\S+:\d+\s+(?:\S+\s+)*R?:?(?:socks|\d+:\S+:\d+|R:)", re.I), False),
    ("tunnel", re.compile(r"\sserver\s+(?:.*\s)?--reverse\b", re.I), False),                      # chisel server
    # gost: escucha en «-L socks5://:1080» (sin host, o 0.0.0.0/[::]) y encadena con «-F relay+tls://host:puerto»;
    # «curl -L http://host/…» no es eso: un host con nombre detrás de -L no cuenta
    ("tunnel", re.compile(r"\s-L\s*=?\s*(?:(?:socks[45]?|ss|ssu|relay|rtcp|rudp|https?2?|tcp|udp|tls|mtls|ws|wss|kcp|"
                          r"quic|sni|red|redu|tun|tap)(?:\+\w+)*://)?(?:[^@\s/]*@)?(?:0\.0\.0\.0|\[::\])?:\d+(?:[/\s]|$)",
                          re.I), False),
    ("tunnel", re.compile(r"\s-F\s*=?\s*(?:socks[45]?|ss|relay|kcp|quic|mtls|http2|wss?|tls)(?:\+\w+)*://"
                          r"(?:[^@\s/]*@)?[^\s/]+:\d+(?:\s|$)", re.I), False),
    ("tunnel", re.compile(r"\s-c\s+\S*frp[cs]?\.(?:ini|toml|ya?ml|json)\b", re.I), False),          # frpc -c frpc.toml
    ("tunnel", re.compile(r"\s-connect\s+\S+:\d+\b.*\s-ignore-cert\b|\s-ignore-cert\b.*\s-connect\s", re.I), False),
    ("tunnel", re.compile(r"\b(?:TCP|TCP4|TCP6)-LISTEN:\d+\S*\s+(?:TCP|TCP4|TCP6|SOCKS4A?|OPENSSL):", re.I), True),
    ("scanner", re.compile(r"^(?=.*\s--rate[= ]\d{3,}\b)(?=.*\s-p\s*\d)", re.I), False),          # masscan
    # hydra: usuario(s), contraseña(s) y servicio://destino; medusa: … -M ssh. «docker run -p 6379:6379 … redis://» no
    ("brute", re.compile(r"^(?=.*\s-[lL]\s+\S)(?=.*\s-[pP]\s+\S).*\b(?:ssh|ftp|rdp|smb|mysql|postgres|telnet|vnc|"
                         r"redis)://", re.I), False),
    ("brute", re.compile(r"^(?=.*\s-[uU]\s+\S)(?=.*\s-[pP]\s+\S).*\s-M\s+(?:ssh|ftp|rdp|smbnt|mysql|postgres|telnet|"
                         r"vnc|redis)\b", re.I), False),
    ("log_wiper", re.compile(r"\b(?:shred|wipe|srm|truncate\s+-s\s*0)\b[^|;&]*\s/var/log/"
                             r"|>\s*/var/log/(?:wtmp|btmp|lastlog|utmp|auth\.log|secure|syslog|messages)\b"
                             r"|\bln\s+-sf?\s+/dev/null\s+\S*\.bash_history\b", re.I), False),
    ("implant", re.compile(r"\s-u\s+(?:tcp|tls|http|https)://\S+:\d+\b.*\bmettle\b|\bGS_SECRET=", re.I), False),
)

INTERPRETERS = re.compile(r"^(?:ba|da|z|k|mk|a)?sh$|^python[0-9.]*$|^perl[0-9.]*$|^ruby[0-9.]*$|^php[0-9.]*$|^node$")
MAX_CMD = 4096


def classify(exe: str, argv: list[str] | str) -> dict | None:
    """{category, sev, techniques, unambiguous, weak, name, why} si `exe` con esa línea de órdenes es una herramienta de
    intruso, o None. `argv` es la lista de argumentos (o la línea ya unida)."""
    args = argv if isinstance(argv, list) else str(argv or "").split()
    cmd = " ".join(str(a) for a in args)[:MAX_CMD]
    names = [os.path.basename(str(exe or ""))]
    if args and os.path.basename(str(args[0])) not in names:   # renombrado en disco, con su nombre en argv[0]
        names.append(os.path.basename(str(args[0])))
    # bash linpeas.sh, python3 lazagne.py all: el script que ejecuta el intérprete cuenta como el programa
    if any(INTERPRETERS.match(n) for n in names):
        names += [os.path.basename(a) for a in args[1:4] if a and not a.startswith("-")]
    for cat, rx, weak in _BY_NAME:
        for name in names:
            if name and rx.match(name):
                return _hit(cat, name, weak, tr("it is {what} ({name})", what=tr(CATEGORIES[cat][3]), name=name))
    for cat, rx, weak in _BY_ARGS:
        if rx.search(" " + cmd):
            return _hit(cat, names[0], weak, tr("its command line is that of {what}", what=tr(CATEGORIES[cat][3])))
    return None


def _hit(cat: str, name: str, weak: bool, why: str) -> dict:
    sev, techs, unambiguous, _what = CATEGORIES[cat]
    return {"category": cat, "sev": "med" if weak else sev, "techniques": list(techs),
            "unambiguous": unambiguous and not weak, "weak": weak, "name": name, "why": why}
