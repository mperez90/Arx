"""Arx · secretreads: qué programa intentó leer lo que solo lee el gate, y cuándo volver a decirlo.

Una copia de seguridad, un antivirus o un comprobador de integridad recorren /var/lib y tropiezan con los ficheros que el
núcleo solo deja abrir al gate (los secretos de los códigos de las cuentas y la llave de lo que se sella en el TPM). El
núcleo lo niega siempre. Aquí se decide quién fue y si hay algo que decir.

Quién fue lo dice el núcleo en el momento de negarlo (readerlog): la clave del ejecutable, su comm, dónde empiezan sus
argumentos y qué guion corre, atestiguado en su exec (execscript), y lo mismo de los cuatro procesos de encima. De /proc se
lee solo lo que el núcleo no da (la línea de órdenes y el entorno), y solo si es todavía la misma imagen; si no cuadra,
manda lo del núcleo. El programa es:
  · un guion de Python, Perl, Ruby, de shell, Node, PHP, .NET o Java (su .jar): el guion (borg, rsnapshot,
    /root/copia.sh), no el intérprete. Nunca lo que va detrás de un -c;
  · una orden general (cat, cp, zgrep, y también rsync, tar o rclone): el guion que la lanzó, más la orden. Suelta,
    ninguno;
  · lo demás, su ejecutable (restic, un agente).
Un guion que el núcleo no atestigua (`python3 /ruta`, `java -jar`) solo lo dice su línea de órdenes, que cada proceso escribe
como quiere: si lo lanzó un guion atestiguado, el programa es ese guion; si no, se dice cuál parece y no se puede aceptar.
Lo que cargue código de otro (LD_PRELOAD, perl -I, python -W con una clase, un .pth con un import…) forma parte de quién es,
y también los módulos que hay junto a un guion de Python, que es donde Python los busca primero.

Es «de su paquete» si lo instaló un paquete de un repositorio firmado, sigue como lo instaló, su intérprete también, y no
carga código de otro. Lo que lanza un guion se le atribuye solo si los ficheros que se le dieron (su configuración) son de
root y nadie más puede escribirlos.

Qué se dice (el elemento, `item`, es el programa con la versión de su paquete o su resumen, lo que lo acompaña y el
fichero que quiso leer):
  · un programa de su paquete: alto la primera vez, con la línea exacta para excluir esos ficheros (si es una herramienta
    conocida; si no, los ficheros), y un recordatorio por semana mientras nadie lo excluya ni lo acepte;
  · un programa que no es de ningún paquete, o ya no es como lo instaló: crítico una vez; otra, solo si cambia;
  · lo que no se puede reconocer (una orden general suelta, un proceso del que el núcleo no dijo quién era): crítico, uno
    por día;
  · lo que alguien con cuenta aceptó (arx accept): nada, mientras el programa y su paquete no cambien. Se sigue contando
    (`summary`, y arx doctor lo dice). Se acepta para los secretos de los códigos; las llaves propias de Arx (la de lo que
    sella en el TPM), nunca: de esas se excluye el fichero.
"""
from __future__ import annotations

import hashlib
import os
import re
import time

from arx import config
from arx.i18n import tr
from arx.modules import vitals

SET = "secret_readers"             # el conjunto de la base donde queda lo aceptado
CODES_FILE, KEY_FILE = "gate-totp.json", "tpm-auth.key"
REMIND_S = 7 * 86400
KEEP = 64
STORE = "secret-readers.json"
MAX_SCRIPT = 300
MAX_FILES = 16                     # ficheros que se miran de la línea de órdenes de un guion
MAX_VALUE = 200
MAX_ENV = 4 << 20                  # lo que se lee del entorno de un proceso
MAX_MODULES = 2048                 # lo que Python puede cargar del directorio de un guion
MAX_PTH = 1024                     # los .pth de cada carpeta de Python
MAX_NODE = 8192                    # y lo que puede cargar Node: sus paquetes van en muchos ficheros
PHOTO_S = 3.0                      # lo que se tarda por minuto en mirar qué rodeaba a cada guion en el momento (_photo)
PER_MINUTE = 60                    # programas que se reconocen por minuto
SPEND_S = 20.0                     # y lo que se tarda en ello, también por minuto
NEAR_S = 10.0                      # lo que se tarda en comprobar lo que hay junto a un guion
HASH_LIMIT = 1024 * 1024 * 1024
MARKS = (253, 251)                 # bpflsm.SECRET_MARK y ARXFILE_MARK

TOOLS = frozenset({
    "restic", "rustic", "borg", "borgbackup", "borgmatic", "attic", "rsync", "rclone", "duplicity", "duply",
    "rdiff-backup", "rsnapshot", "kopia", "bup", "dirvish", "backintime", "backupninja", "snapraid",
    "proxmox-backup-client", "bacula-fd", "bareos-fd", "urbackupclientbackend", "urbackupclientb", "tar", "bsdtar",
    "cpio", "dar", "zip", "tarsnap", "burp", "zbackup", "obnam", "casync", "amandad", "dump", "xfsdump", "7z", "7za",
    "7zz", "clamscan", "clamdscan", "clamd", "clamonacc", "aide", "tripwire", "samhain", "rkhunter", "chkrootkit", "lynis",
    "osqueryd", "wazuh-syscheckd", "ossec-syscheckd", "auditbeat", "sosreport", "sos",
    "veeamagent", "veeamservice", "dsmc", "cohesity_agent", "acronis_agent", "mbagent", "cbagentd", "falcon-sensor",
    "mdatp", "wdavdaemon", "sophos-spl", "savscan", "esets_daemon", "bdsec", "f-secure", "fsav",
})
# Estas copian lo que se les diga: por sí solas no dicen de quién es la copia. Lo dice el guion que las lanza
COPIERS = frozenset({"rsync", "tar", "bsdtar", "cpio", "dar", "zip", "7z", "7za", "7zz", "rclone", "dump", "xfsdump"})
# leen lo que les pida quien está al otro lado, o son muchas órdenes en una; no están en /usr/bin
_GENERAL = frozenset({"sftp-server", "sshd-session", "sshd-auth", "sshd", "scp", "coreutils", "busybox", "toybox"})
# órdenes que solo lanzan otra: por ellas se sigue subiendo hasta el guion
_WRAPPERS = frozenset({"sudo", "doas", "su", "runuser", "setpriv", "nice", "ionice", "chrt", "taskset", "timeout", "flock",
                       "env", "setsid", "nohup", "stdbuf", "chronic", "xargs", "find", "time", "systemd-inhibit",
                       "systemd-cat"})
# La línea exacta de cada una para saltarse un fichero ({path}, su ruta; {name}, su nombre; {re}, la ruta como expresión
# regular), y dónde va. Las que casan por el nombre lo hacen a cualquier profundidad, sea cual sea la raíz de la copia; si
# otro programa puede tener un fichero con ese nombre, {name} lleva también el directorio (_match). kopia ({deep}) y 7z
# ({wild}) solo casan un directorio a cualquier profundidad con un comodín
_ARGS = {**dict.fromkeys(("restic", "borg", "borgbackup", "attic", "duplicity", "rdiff-backup"), "--exclude {path}"),
         **dict.fromkeys(("rsync", "tar", "bsdtar"), "--exclude={name}"), "rclone": "--exclude {name}",
         "bup": "--exclude={path}", "zip": "-x '*/{name}'", "7z": "'-xr!{wild}'", "7za": "'-xr!{wild}'",
         "7zz": "'-xr!{wild}'", "clamscan": "--exclude='^{re}$'",
         "kopia": "kopia policy set --global --add-ignore {deep}"}
_LINES = {"borgmatic": ("- {path}", "exclude_patterns"), "duply": ("- {path}", "~/.duply/<profile>/exclude"),
          "rsnapshot": ("exclude\t{name}", "/etc/rsnapshot.conf"),
          "bacula-fd": ("File = {path}", "FileSet → Exclude"), "bareos-fd": ("File = {path}", "FileSet → Exclude"),
          "clamd": ("ExcludePath ^{re}$", "clamd.conf"), "clamdscan": ("ExcludePath ^{re}$", "clamd.conf"),
          "aide": ("!{re}$", "aide.conf"),
          "tripwire": ("!{path} ;", "twpol.txt"), "samhain": ("file = {path}", "samhainrc → [IgnoreAll]"),
          "wazuh-syscheckd": ("<ignore>{path}</ignore>", "ossec.conf → <syscheck>"),
          "ossec-syscheckd": ("<ignore>{path}</ignore>", "ossec.conf → <syscheck>")}
# La configuración de siempre de los que lanzan órdenes: si está, tiene que ser de root como la que se les dé
_CONFIGS = {"rsnapshot": ("/etc/rsnapshot.conf",), "borgmatic": ("/etc/borgmatic/config.yaml", "/etc/borgmatic.d"),
            "backupninja": ("/etc/backupninja.conf", "/etc/backup.d"), "duply": ("/etc/duply",)}
_COMMAND_DIRS = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/")

# ── intérpretes: qué es el guion, y qué opciones cargan código de otro ───────────────────────────────────────────────
_LANGS = tuple((lang, re.compile(rx)) for lang, rx in (
    ("sh", r"r?bash|sh|dash|zsh|[mo]?ksh(?:93)?|ash|yash"),
    ("python", r"(?:platform-)?python[0-9.]*|pypy[0-9.]*"), ("perl", r"perl[0-9.]*"), ("ruby", r"ruby[0-9.]*"),
    ("java", r"java"), ("node", r"node(?:js)?"), ("php", r"php[0-9.]*"), ("mono", r"mono(?:-sgen)?[0-9.]*"),
    ("dotnet", r"dotnet"), ("lua", r"lua(?:jit)?[0-9.]*"), ("tcl", r"tclsh[0-9.]*"),
    # el cargador dinámico y los que corren cualquier cosa de muchas maneras: nunca se sabe qué programa son
    ("any", r"ld(?:-[\w.+-]+|64)?\.so(?:\.[0-9.]+)?|[gmn]?awk|gdb|fish|expect|wish[0-9.]*|guile[0-9.]*|Rscript|julia|deno|bun|"
            r"jshell|groovy|scala|erl|beam\.smp|qemu-\w+(?:-static)?")))
# opciones que no cargan nada: sueltas, y las que llevan detrás un valor
_PLAIN = {"sh": r"[-+][abefhklmnptuvxBCEHPT]+|--(?:login|norc|noprofile|posix)", "python": r"-[uBEsSIOPqbdv]+",
          "perl": r"-[wWXtTU]+|-C\w*", "ruby": r"-[wUv]|-W[0-2]?|--disable=gems|-E[\w:-]+",
          "node": r"--(?:no-)?(?:warnings|deprecation|enable-source-maps|expose-gc)|--max[-_]old[-_]space[-_]size=\d+",
          "php": r"-[qnH]", "mono": r"--(?:debug|server|desktop|gc=\w+)|-O=[\w,-]+", "lua": r"-E"}
_VALUED = {"sh": r"[-+][abefhklmnptuvxBCEHPT]*[oO]"}
# código en la línea de órdenes, o un módulo por su nombre: no hay guion
_INLINE = {"sh": r"-[A-Za-z]*c[A-Za-z]*", "python": r"-[uBEsSIOPqbdv]*[cm].*", "perl": r"-[A-Za-z0-9]*[eE].*",
           "ruby": r"-[a-zA-Z]*e.*", "node": r"-[ep]|--eval.*|--print.*", "php": r"-[rBRFE].*", "lua": r"-e.*"}
# cargan código (o lo que diga su valor, que va pegado o detrás)
_CODE = {"python": ("-W", "-X"), "perl": ("-I", "-M", "-m"), "ruby": ("-I", "-r"),
         "node": ("--require", "--import", "--loader", "--experimental-loader", "-r"), "php": ("-c", "-d", "-z"),
         "lua": ("-l",)}
# (acción:mensaje:clase:módulo:línea; la clase, con un punto, es de un módulo que se importa)
_WARNING = r"\w*(?::[^:,]*(?::\w*(?::[^:,]*(?::\d*)?)?)?)?"
_HARMLESS = {("python", "-W"): _WARNING,
             ("python", "-X"): r"(?:dev|utf8(?:=[01])?|faulthandler|importtime|no_debug_ranges|tracemalloc(?:=\d+)?)"}
_JAVA_PLAIN = re.compile(r"-server|-client|-X(?:m[snx]|ss)\d+[kKmMgGtT]?|-Xrs|-Xshare:\w+|-esa|-XX:[+-]\w+|"
                         r"-XX:\w+=[\d.]+[kKmMgGtT%]?|--add-(?:opens|exports|modules)=[\w./,=-]+|"
                         r"--enable-native-access=[\w.,-]+")
_CONF_OPTION = frozenset({"-c", "-C", "-f", "--config", "--config-file", "--conf", "--configuration", "--cfg", "--file"})
# lo del entorno que carga código, además de lo de execwatch: en cualquier programa
_ENV = frozenset({"JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "CLASSPATH", "MONO_PATH", "MONO_CONFIG",
                  "MONO_ENV_OPTIONS", "DOTNET_STARTUP_HOOKS", "DOTNET_ADDITIONAL_DEPS", "CORECLR_PROFILER_PATH",
                  "PERL5DB", "PYTHONPYCACHEPREFIX", "PYTHONUSERBASE", "PYTHONWARNINGS", "TAR_OPTIONS", "GCONV_PATH",
                  "OPENSSL_CONF", "OPENSSL_MODULES", "OPENSSL_ENGINES",
                  # las bibliotecas que cargan módulos por su cuenta, en cualquier programa que las use
                  "SASL_PATH", "GIO_EXTRA_MODULES", "GIO_MODULE_DIR", "GTK_PATH", "GTK_MODULES", "GTK_EXE_PREFIX",
                  "GDK_PIXBUF_MODULE_FILE", "QT_PLUGIN_PATH", "QT_QPA_PLATFORM_PLUGIN_PATH", "GST_PLUGIN_PATH",
                  "GST_PLUGIN_SYSTEM_PATH", "GST_PLUGIN_SCANNER", "KRB5_CONFIG", "KRB5_KDC_PROFILE", "ODBCINI",
                  "ODBCSYSINI", "ODBCINSTINI", "PKCS11_MODULE_PATH", "XTABLES_LIBDIR", "LIBVIRT_DRIVER_DIR"})
# y lo que empieza como lo de un intérprete (en el suyo; lo del cargador y lo de OpenSSL, en todos), mientras no se sepa
# que no carga nada: {lenguaje: (cómo empieza, lo que no carga nada)}
_OWN_ENV = {lang: (re.compile(starts), re.compile(plain)) for lang, starts, plain in (
    (None, r"LD_|OPENSSL_|GCONV_",
     r"LD_(?:BIND_NOT|BIND_NOW|DEBUG|DEBUG_OUTPUT|DYNAMIC_WEAK|HWCAP_MASK|SHOW_AUXV|VERBOSE|WARN)|"
     r"OPENSSL_(?:\w+cap|ENABLE_\w+|FORCE_FIPS_MODE|MALLOC_\w+|TRACE)"),
    ("sh", r"BASH_|ZDOTDIR|FPATH", r"BASH_(?:COMPAT|SILENCE_\w+|XTRACEFD)"),
    ("python", r"PYTHON",
     r"PYTHON(?:ASYNCIODEBUG|CASEOK|COERCECLOCALE|DEBUG|DEVMODE|DONTWRITEBYTECODE|FAULTHANDLER|HASHSEED|"
     r"INTMAXSTRDIGITS|IOENCODING|LEGACY\w+|MALLOC|MALLOCSTATS|NODEBUGRANGES|NOUSERSITE|OPTIMIZE|PERFSUPPORT|"
     r"PROFILEIMPORTTIME|SAFEPATH|TRACEMALLOC|UNBUFFERED|UTF8|VERBOSE|WARNDEFAULTENCODING)|"
     r"PYTHON_(?:BASIC_REPL|COLORS|CPU_COUNT|FROZEN_MODULES|GIL|HISTORY|JIT|(?:\w+_)?(?:VERSION|SHA256|URL))"),
    ("perl", r"PERL",
     r"PERL_(?:BADLANG|DESTRUCT_LEVEL|DL_NONLAZY|HASH_SEED|HASH_SEED_DEBUG|LOCAL_LIB_ROOT|MB_OPT|MEM_LOG|MM_OPT|"
     r"PERTURB_KEYS|RAND_SEED|SIGNALS|UNICODE)"),
    ("ruby", r"RUBY|GEM_|BUNDLE_", r"RUBY_(?:FIBER_\w+|GC_\w+|MAX_CPU|THREAD_\w+|VERSION|YJIT_ENABLE)"),
    ("java", r"_?JAVA_|JDK_", r"JAVA_(?:ARGS|BIN|HOME|OPTS|VENDOR|VERSION)|JDK_HOME"),
    ("node", r"NODE_",
     r"NODE_(?:DEBUG|DEBUG_NATIVE|DISABLE_COLORS|ENV|EXTRA_CA_CERTS|NO_WARNINGS|PENDING_DEPRECATION|REPL_\w+|"
     r"TLS_REJECT_UNAUTHORIZED|V8_COVERAGE|VERSION)"),
    ("php", r"PHP", r"PHP_(?:CLI_SERVER_WORKERS|FCGI_\w+|INI_DIR|MEMORY_LIMIT|SHA256|URL|VERSION)"),
    ("lua", r"LUA_", r"LUA_VERSION"), ("tcl", r"TCL", r"TCL_VERSION"),
    ("mono", r"MONO_", r"MONO_(?:GC_PARAMS|IOMAP|LOG_\w+|THREADS_PER_CPU|TLS_PROVIDER)"),
    ("dotnet", r"DOTNET_|CORECLR_|COMPlus_|ASPNETCORE_",
     r"DOTNET_(?:CLI_\w+|EnableDiagnostics\w*|GC\w+|GENERATE_\w+|NOLOGO|PRINT_\w+|RUNNING_IN_CONTAINERS?|"
     r"SKIP_\w+|SYSTEM_GLOBALIZATION\w*|Tiered\w+|USE_POLLING\w*|VERSION|gc\w+)|"
     r"ASPNETCORE_(?:ENVIRONMENT|HTTPS?_PORTS|URLS|VERSION)"))}

# y de lo que carga código, lo que se dice con palabras (el nombre de un módulo) y no con una lista de rutas
_WORDS = frozenset({"-M", "-m", "-r", "-W", "-X", "-d", "-z", "-l", "--require", "--import", "--loader", "PS4", "SHELLOPTS",
                    "--experimental-loader", "BASHOPTS", "PERL5OPT", "RUBYOPT", "PERL5DB", "LUA_INIT",
                    "DOTNET_ADDITIONAL_DEPS", "PYTHONWARNINGS", "GTK_MODULES"})


def _lang(exe: str) -> str | None:
    """De qué lenguaje es el intérprete («any»: corre cualquier cosa); None si es un programa por sí mismo."""
    base = os.path.basename(exe)
    return next((lang for lang, rx in _LANGS if rx.fullmatch(base)), None)


def parse(exe: str, argv: list, cwd: str | None = None) -> dict:
    """Qué corre ese proceso, por su línea de órdenes: {} si es su propio programa; si es un intérprete, {lang} y el
    `script` (con `code`: las opciones que cargan código de otro; `files`: los ficheros que se le dieron), o `inline` si
    es código en la línea. Sin ninguno de los dos no se sabe (una consola, una opción que no se conoce)."""
    lang = _lang(exe)
    if lang is None:
        return {}
    args, out = [a for a in argv if isinstance(a, str)][1:], {"lang": lang}
    if lang == "any":
        return out
    if lang == "java":
        return {**out, **_java(args, cwd)}
    code, i = {}, 0
    while i < len(args):
        a = args[i]
        if a == "--" or (lang == "php" and a == "-f") or (lang == "dotnet" and a == "exec"):
            i += 1
            break
        if not a.startswith(("-", "+")):
            break
        opt = next((o for o in _CODE.get(lang, ()) if a == o or a.startswith(o + "=" * o.startswith("--"))), None)
        if opt:
            value = a[len(opt):].removeprefix("=") if a != opt else (args[i + 1] if i + 1 < len(args) else "")
            if not re.fullmatch(_HARMLESS.get((lang, opt), r"(?!)"), value):
                code[opt] = f"{code[opt]},{value}" if opt in code else value
            i += 2 if a == opt else 1
        elif re.fullmatch(_VALUED.get(lang, r"(?!)"), a):
            i += 2
        elif re.fullmatch(_INLINE.get(lang, r"(?!)"), a):
            return {**out, "inline": True}
        elif re.fullmatch(_PLAIN.get(lang, r"(?!)"), a):
            i += 1
            if lang == "python" and re.search("[IP]", a):
                out["alone"] = True        # no busca módulos en el directorio del guion
        else:
            return out
    script = _abs(args[i], cwd) if i < len(args) else None
    if script is None or (lang in ("dotnet", "mono") and not script.lower().endswith((".dll", ".exe"))):
        return out
    return {**out, "script": script, **({"code": code} if code else {}), "files": _files(args[i + 1:], cwd)}


def _abs(path: str, cwd: str | None) -> str | None:
    """La ruta entera de un guion o de un fichero; None si no se sabe o no es un fichero de verdad (/dev/fd/63)."""
    if not path or path == "-" or (not path.startswith("/") and not cwd):
        return None
    path = os.path.normpath(os.path.join(cwd or "/", path))
    return None if path.startswith(("/dev/", "/proc/")) or len(path) > MAX_SCRIPT else path


def _java(args: list, cwd: str | None) -> dict:
    """`java -jar X.jar`, o la clase de un classpath: sus .jar. Lo que cargue código de otra manera, no se sabe."""
    code, jars, i = {}, [], 0
    while i < len(args) and args[i].startswith("-"):
        a = args[i]
        if a in ("-jar", "-cp", "-classpath", "--class-path"):
            value = args[i + 1] if i + 1 < len(args) else ""
            jars = [_abs(x, cwd) for x in ([value] if a == "-jar" else value.split(":"))]
            i += 2
            if a == "-jar":
                break
        elif a.startswith("-D"):
            name, _, value = a[2:].partition("=")
            if name.startswith(("java.", "jdk.", "sun.", "javax.")):
                code[f"-D{name}"] = value
            i += 1
        elif _JAVA_PLAIN.fullmatch(a):
            i += 1
        else:
            return {}
    main = args[i] if "-jar" not in args[:i] and i < len(args) else None
    if not jars or None in jars or len(jars) > MAX_FILES or not ("-jar" in args[:i] or main):
        return {}
    return {"script": jars[0], **({"code": code} if code else {}), **({"jars": jars[1:]} if jars[1:] else {}),
            **({"main": main} if main else {}), "files": []}


def _files(args: list, cwd: str | None) -> list:
    """Los ficheros que nombra lo que va detrás del guion: [[«c», ruta]…] los que se le dan como configuración, y [«p»,
    ruta] los demás que parecen una ruta."""
    out, i = [], 0
    while i < len(args):
        a = args[i]
        opt, eq, value = a.partition("=")
        if a in _CONF_OPTION:
            out.append(["c", args[i + 1] if i + 1 < len(args) else ""])
            i += 1
        elif eq and opt.startswith("-") and (opt in _CONF_OPTION or "/" in value):
            out.append(["c" if opt in _CONF_OPTION else "p", value])
        elif a[:2] in _CONF_OPTION and "/" in a[2:]:
            out.append(["c", a[2:]])
        elif "/" in a and not a.startswith("-"):
            out.append(["p", a])
        i += 1
    # «-c 5» no es un fichero: sin barra ni punto, solo cuenta si lo hay
    return [[k if "/" in v or "." in v else "p", _abs(v, cwd)] for k, v in out[:MAX_FILES + 1]]


# ── en el gate: quién es, mientras el proceso sigue ahí (sin abrir nada suyo ni lanzar nada) ─────────────────────────
def _image(pid: int) -> int | None:
    """Dónde empiezan los argumentos de ese proceso (mm->arg_start, campo 48 de /proc/<pid>/stat): cambia en cada exec."""
    try:
        with open(f"/proc/{int(pid)}/stat", "rb") as f:
            return int(f.read().rsplit(b")", 1)[1].split()[45])
    except (OSError, ValueError, IndexError):
        return None


def _fixed(pid: int, args: int) -> bool:
    """¿Corre con las direcciones fijas (ADDR_NO_RANDOMIZE, o randomize_va_space a 0)? Entonces dos exec pueden dar el
    mismo arg_start, y no dice nada."""
    try:
        with open("/proc/sys/kernel/randomize_va_space", "rb") as f:
            if f.read().strip() == b"0":
                return True
    except OSError:
        pass
    try:
        with open(f"/proc/{int(pid)}/personality", "rb") as f:
            return bool(int(f.read(), 16) & 0x0040000)
    except (OSError, ValueError):   # no se deja leer: con direcciones fijas la pila acaba justo en su tope
        return any(0 < top - args < 8 << 20 for top in (0x7FFFFFFFF000, 1 << 48, 0xFFFFE000, 1 << 32))


def _line(pid: int, args: int) -> tuple | None:
    """(ejecutable, argumentos, directorio) de ese proceso, si es todavía la imagen que vio el núcleo; None si no."""
    from arx.modules import selfprotect
    if not args or _image(pid) != args or _fixed(pid, args):
        return None
    got = selfprotect._exe_argv(pid)
    if got is None:
        return None
    try:
        cwd = os.readlink(f"/proc/{int(pid)}/cwd")
    except OSError:
        cwd = None
    return got[0], got[1], cwd


def _loads(name: str, value: str, lang: str | None) -> bool:
    """¿Esa variable carga código de otro en un programa de ese lenguaje (None: en uno que no es un intérprete)?"""
    from arx.modules import execwatch
    if name == "PYTHONWARNINGS":
        return not re.fullmatch(rf"{_WARNING}(?:,{_WARNING})*", value)
    if name in execwatch._INJECT_ENV or name in _ENV or name.startswith("BASH_FUNC_"):
        return True
    return any(starts.match(name) and not plain.fullmatch(name) for starts, plain in
               (_OWN_ENV[k] for k in {None, lang} if k in _OWN_ENV))


def _env(pid: int, lang: str | None = None) -> dict[str, str]:
    """Lo que lleva en su entorno que cargue código de otro: {nombre: valor}. Lo que no se ve entero no vale para
    reconocerlo (un valor más largo de lo que admite `_values`)."""
    unseen = {"environ": "?" * (MAX_VALUE + 1)}
    try:
        with open(f"/proc/{int(pid)}/environ", "rb") as f:
            data = f.read(MAX_ENV + 1)
    except OSError:
        return unseen
    out = {}
    for var in data.split(b"\0"):
        name, eq, value = var.decode("utf-8", "replace").partition("=")
        if eq and value and _loads(name, value, lang):
            out[name[:60]] = value[:MAX_VALUE + 1]
    return unseen if len(data) > MAX_ENV or len(out) > MAX_FILES else dict(sorted(out.items()))


def _named(pid: int, comm: str, names) -> bool:
    """¿Se llama así ese proceso, o alguno de sus hilos? (el comm que vio el núcleo es el del hilo que lo intentó)"""
    if comm in {os.path.basename(str(n))[:15] for n in names if n}:
        return True
    try:
        for tid in os.listdir(f"/proc/{int(pid)}/task")[:512]:
            with open(f"/proc/{int(pid)}/task/{tid}/comm", "rb") as f:
                if f.read().rstrip(b"\n").decode("utf-8", "replace") == comm:
                    return True
    except OSError:
        pass
    return False


def _told_what(script: str) -> bool:
    """¿Un guion de /usr/bin o /usr/sbin que no es de los conocidos (zgrep, ldd…)? Lee lo que se le diga, como cat."""
    return script.startswith(_COMMAND_DIRS) and os.path.basename(script).lower() not in TOOLS


def _attested(line: tuple | None, said: dict, scripts) -> dict | None:
    """El guion que el núcleo atestiguó (`said`), como lo da parse: {lang, script, code, files, told}. Su ruta es la que diga
    la línea de órdenes o la del exec, la que sea de verdad ese fichero; si ya no lo es ninguna (se actualizó, se borró), la
    del exec. Lo que cargue de otro lo dice su primera línea. None si no se sabe cuál es: su intérprete es otro guion, o lo
    apuntado no salió de su exec sino de su línea de órdenes (SEED: ya corría), que no atestigua nada."""
    from arx.modules import execscript
    if said["flags"] & (execscript.CHAIN | execscript.SEED):
        return None
    exe, argv, cwd = line or ("", [], None)
    p, name = parse(exe, argv, cwd), scripts.name(said) if scripts is not None else None
    ran = _abs(name, cwd) if name else None
    path = next((x for x in (p.get("script"), ran) if x and execscript.is_it(x, said)), None)
    same, path = path is not None, path or (ran if name and name.startswith("/") else None)
    head = execscript.shebang(path) if path else []
    if not head:
        return None
    env = os.path.basename(head[0]) == "env"
    runs = exe or ("" if env else head[0])
    lang = _lang(runs) or (_lang(head[1].split()[0]) if env and len(head) > 1 else None)
    if lang in (None, "any"):
        return None
    given = parse(runs, [runs, *head[1:], path], cwd) if len(head) > 1 and not env else {}
    return {"lang": lang, "script": path, **{k: given[k] for k in ("code", "alone") if given.get(k)},
            # con otra línea de órdenes que la suya, lo que se le dio no se sabe
            "files": p["files"] if p.get("script") == path and "files" in p else [["c", None]],
            "told": {"key": said["key"].hex(), "at": _wall(said["at"]), "same": same}}


def _wall(ns: int, clock: float | None = None) -> float:
    """La hora de pared de ese instante de un reloj del núcleo (el monótono; `clock`: lo que marca ahora otro)."""
    return time.time() - max(0.0, (time.monotonic() if clock is None else clock) - ns / 1e9)


def _own_script(line: tuple, said: dict | None, scripts) -> dict | None:
    """El guion atestiguado que corre ese proceso; None si no hay. Lo que puso en marcha un exec de otro guion (VIA) es ese
    mismo guion si su primera línea va por env, y si no, un programa que el guion lanzó."""
    from arx.modules import execscript
    got = _attested(line, said, scripts) if said is not None else None
    if got is None or not said["flags"] & execscript.VIA:
        return got
    return got if os.path.basename(execscript.shebang(got["script"])[0]) == "env" \
        and parse(*line).get("script") == got["script"] else None


def look(rec: dict, scripts=None) -> dict:
    """Lo que hace falta para reconocer después el programa que intentó leer (`rec`: lo que apuntó el núcleo): su
    ejecutable, su guion y lo que cargue de otro, y el guion que lanzó esa orden. `gone`: ya no estaba, o era otro.
    `scripts`: el registro de guiones (execscript.Scripts), si este núcleo lo admite; si no, `mute`."""
    from arx.modules import execscript, kshield
    pid, out = rec["pid"], {"kexe": rec["exe"].hex(), "born": _wall(rec["birth"], kshield.boottime_ns() / 1e9),
                            **({} if scripts is not None else {"mute": True})}
    here, said = _line(pid, rec["args"]), rec.get("script")
    me = parse(*here) if here else {}
    if here and me.get("lang") != "any":
        own = _own_script(here, said, scripts)
        if own is None and said is not None and said["flags"] & execscript.SEED:
            out["before"] = True           # ya corría: solo se sabe lo que dice su línea de órdenes
        elif own is None and said is not None and not said["flags"] & execscript.VIA:
            out["odd"] = True              # corre un guion, y no se sabe cuál
        me = own or me
    env = _env(pid, me.get("lang")) if here else {}
    if here and _image(pid) != rec["args"]:
        here, me = None, {}                # hizo otro exec mientras se miraba: lo leído no es suyo
    if here is None:
        out["gone"] = True
    else:
        out["exe"] = here[0]
        if not _named(pid, rec["comm"], (here[0], here[1][0] if here[1] else None, me.get("script"))):
            out["odd"] = True
        out.update({k: me[k] for k in ("lang", "script", "inline", "code", "jars", "main", "alone", "told") if k in me})
        if env:
            out["env"] = env
            out["cwd"] = here[2]
        if me.get("lang") == "python" and here[1] and here[1][0].startswith("/"):
            out["argv0"] = here[1][0][:MAX_SCRIPT]
    if here is None or not me or me.get("inline") or me["lang"] == "any" or _told_what(me.get("script") or "") \
            or "told" not in me:
        by = _launcher(rec["above"], out.get("exe"), scripts) or _started_by(rec, here, scripts)
        if by:
            out["by"] = {**by, **_photo(by, rec.get("uid"))}
    out.update(_photo(out, rec.get("uid")))
    return out


_photos: dict = {"at": 0.0, "spent": 0.0}


def _photo(p: dict, uid) -> dict:
    """{photo}: cómo estaba, en el momento del intento, lo que su guion puede cargar. Al reconocerlo después, si ya no está
    así, no se puede decir que es el mismo. {} si su guion no carga nada de alrededor; None si no dio tiempo a mirarlo."""
    from arx.modules import fsworker
    if not _loads_around(p):
        return {}
    now = time.monotonic()
    if not 0 <= now - _photos["at"] < 60.0:
        _photos.update(at=now, spent=0.0)
    if _photos["spent"] > PHOTO_S:
        return {"photo": None}
    got = fsworker.photo(p["script"], p["lang"], *_around(p, uid))
    _photos["spent"] += time.monotonic() - now
    return {"photo": got}


def _loads_around(p: dict) -> bool:
    return bool(p.get("script")) and p.get("lang") in ("python", "node") and not p.get("alone")


def _around(p: dict, uid) -> tuple[list[str], int]:
    """Dónde más busca su intérprete, y hasta cuántos ficheros se miran."""
    return ([], MAX_MODULES) if p["lang"] == "python" else (_node_homes(str(p.get("exe") or ""), uid), MAX_NODE)


def _launcher(above: list, exe: str | None, scripts=None) -> dict | None:
    """El guion que lanzó esa orden, subiendo por los procesos que apuntó el núcleo: por las shells de un -c, por las
    órdenes que solo lanzan otra (también los guiones de /usr/bin: zgrep) y por la misma orden (rsync lanza otro rsync).
    Una consola, un programa cualquiera o un proceso que ya no es el que era cortan el camino."""
    from arx.modules import selfprotect
    for pid, args, said in above:
        line = _line(pid, args)
        if line is None:
            return None
        p = _own_script(line, said, scripts) or parse(*line)
        if p.get("script") and not _told_what(p["script"]):
            got = {"exe": line[0], "exe_id": selfprotect._exe_ident(pid, line[0]), "env": _env(pid, p["lang"]),
                   "cwd": line[2],
                   **{k: p[k] for k in ("lang", "script", "code", "files", "jars", "main", "alone", "told") if k in p}}
            if p["lang"] == "python" and line[1][0].startswith("/"):
                got["argv0"] = line[1][0][:MAX_SCRIPT]
            return got if _image(pid) == args else None
        if p.get("script") or (p.get("inline") and p["lang"] == "sh"):
            continue
        base = os.path.basename(line[0])
        if p or not (line[0] == exe or (base in _WRAPPERS and line[0].startswith(_COMMAND_DIRS))):
            return None
    return None


def _started_by(rec: dict, line: tuple | None, scripts) -> dict | None:
    """El guion que hizo el exec de ese programa (VIA), aunque ya no esté: el `exec java -jar …` de una shell."""
    from arx.modules import execscript
    said = rec.get("script")
    got = _attested(None, said, scripts) if said is not None and said["flags"] & execscript.VIA else None
    if got is None or _told_what(got["script"]) or os.path.basename(execscript.shebang(got["script"])[0]) == "env":
        return None
    given = parse(*line).get("files", _files(line[1][1:], line[2])) if line else [["c", None]]
    return {**got, "exe": os.path.realpath(execscript.shebang(got["script"])[0]), "via": True, "files": given, "env": {},
            "cwd": line[2] if line else None}


# ── en el guardián: de qué paquete es, y si hay algo que decir ───────────────────────────────────────────────────────
def _signed(path: str) -> str | None:
    """El paquete (de un repositorio firmado) que instaló ese fichero, si sigue como lo instaló; si no, None. De un enlace el
    gestor de paquetes no guarda resumen: vale si lo puso un paquete así y lo que hay al final es de otro (el de ese final es
    el que se dice), también un fichero de configuración sin cambiar. NoAnswer si el gestor de paquetes no contesta."""
    from arx.modules import fsworker, provenance
    if not provenance.available():
        return None
    pkg = provenance.package_of(path)
    if not pkg or not provenance.signed_origin(pkg)[0]:
        return None
    ok = provenance.intact(path, pkg)
    if ok is not None:
        return pkg if ok else None
    real = fsworker.realpath(path)
    of = provenance.package_of(real) if real else None
    if not of or not provenance.signed_origin(of)[0]:
        return None
    ok = provenance.intact(real, of) if real != path else None
    return of if (provenance.conffile_intact(real, of) if ok is None else ok) else None


def _sig(path: str) -> list | None:
    from arx.modules import fsworker
    st = fsworker.stat(path)
    return [st["dev"], st["ino"], st["size"], st["mtime_ns"], st["ctime_ns"]] if st else None


def _sum(path: str) -> str | None:
    from arx.modules import fsworker
    got = fsworker.file_hash(path, "sha256", limit=HASH_LIMIT, follow=True)
    return got["hex"] if got and got.get("hex") else None


def _only_root(path: str) -> bool:
    """¿Es de root, él y cada directorio hasta la raíz, y nadie más puede escribirlos (tampoco en /tmp)? Lo que no existe,
    por lo que hay encima: nadie más puede ponerlo ahí."""
    from arx.modules import fsworker
    there = [st for _p, st, _why in fsworker.chain(path) or () if st]
    return bool(there) and all(st["uid"] == 0 and not st["mode"] & 0o022 for st in there)


def _general(exe: str) -> bool:
    """¿Una orden que lee lo que se le diga (cat, cp, rsync, el git de git-core)? Por sí sola no es ningún programa."""
    base = os.path.basename(exe)
    if base.lower() in COPIERS or base in _GENERAL:
        return True
    if base.lower() in TOOLS:
        return False
    return exe.startswith(_COMMAND_DIRS) or any(os.path.lexists(d + base) for d in _COMMAND_DIRS)


def _command(comm: str, key: str) -> str | None:
    """La orden de /usr/bin o /usr/sbin que se llama así y es el ejecutable que vio el núcleo (el proceso ya no está)."""
    from arx.modules import kshield
    names = {comm} | {t for t in TOOLS if t[:15] == comm}
    for path in sorted(d + n for d in _COMMAND_DIRS[:2] for n in names if n and "/" not in n and n not in (".", "..")):
        got = kshield.exe_key_of(path)
        if got is not None and got.hex() == key:
            return os.path.realpath(path)
    return None


def _lib_dirs(exe: str, argv0: str | None, uid) -> list[str]:
    """Dónde tiene ese Python su biblioteca estándar y los paquetes instalados (con `python3*` si no se sabe la versión)."""
    m = re.search(r"([0-9]+\.[0-9]+t?)$", os.path.basename(exe))
    py = f"python{m.group(1) if m else '3*'}"
    dirs = ["/usr/lib/python3/dist-packages"]
    prefixes = {"/usr", "/usr/local"} | {os.path.dirname(os.path.dirname(p)) for p in (exe, argv0) if p}
    for prefix in sorted({p.rstrip("/") for p in prefixes}):
        dirs += [f"{prefix}/{lib}/{py}{sub}" for lib in ("lib", "lib64")
                 for sub in ("", "/lib-dynload", "/site-packages", "/dist-packages")]
        if prefix not in ("/usr", "/usr/local"):      # el Python de Debian los busca también en el de un entorno
            dirs += [f"{prefix}/local/lib/{py}/dist-packages", f"{prefix}/lib/python3/dist-packages"]
    try:
        import pwd
        dirs.append(f"{pwd.getpwuid(int(uid)).pw_dir}/.local/lib/{py}/site-packages")
    except (KeyError, ValueError, TypeError, OverflowError):
        pass
    return dirs


def _site_code(exe: str, argv0: str | None, uid) -> list[str] | None:
    """Los ficheros que ese Python ejecuta al arrancar sin que nadie se los nombre: sitecustomize.py, usercustomize.py y
    los .pth con una línea «import». None si son más de los que se miran."""
    from arx.modules import fsworker
    out = []
    for d in _lib_dirs(exe, argv0, uid):
        out += fsworker.glob(f"{d}/[su][is][te][er]customize.py") or []
        found = fsworker.glob(f"{d}/*.pth", MAX_PTH)
        if found is not None and fsworker.was_cut(found):
            return None
        for path in found or []:
            got = fsworker.read(path, 1 << 16)
            if got is None or any(ln.lstrip().startswith((b"import ", b"import\t")) for ln in got[1].split(b"\n")):
                out.append(path)
    return sorted(set(out))


def _values(code: dict, cwd: str | None) -> list[str] | None:
    """Lo que carga código de otro, para el elemento: [«LD_PRELOAD=/opt/x.so#resumen»…]. None si nombra un fichero o un
    directorio que alguien que no es root puede cambiar, o que no se puede comprobar."""
    from arx.modules import fsworker
    out = []
    for name, value in sorted(code.items()):
        if len(value) > MAX_VALUE:
            return None
        sums = ""
        words = name in _WORDS or name.endswith("OPTIONS") or name.startswith("BASH_FUNC_")
        for part in re.split(r"[:,;=\s]" if not words else r"[:,;=\s]+", value):
            if words and "/" not in part:
                continue                   # el nombre de un módulo, una opción
            if words and part.startswith("-"):
                part = part[part.index("/"):]    # -I/ruta
            path = _abs(part or ".", cwd)  # un nombre vacío en la lista es el directorio de trabajo
            if path is None or not _only_root(path):
                return None
            st = fsworker.stat(path)
            if st and st["mode"] & 0o170000 == 0o100000:
                got = _sum(path)
                if got is None:
                    return None
                sums += f"#{got[:16]}"
        out.append(f"{name}={value}{sums}")
    return out


def _settings(prog: dict, tried: float) -> list[str] | None:
    """Los ficheros de configuración que se le dieron a ese guion, si los ficheros que se le nombran (y su configuración
    de siempre) son de root y nadie más los escribe, y ninguno cambió después del intento. None si no."""
    from arx.modules import fsworker
    named = [tuple(x) for x in prog.get("files") or []]
    if len(named) > MAX_FILES:
        return None
    usual = [("p", p) for p in _CONFIGS.get(os.path.basename(str(prog.get("script"))), ())]
    out = []
    for kind, path in named + usual:
        st = fsworker.stat(path) if path else None
        if st is None:
            if kind == "c":
                return None
            continue
        folder, given = st["mode"] & 0o170000 == 0o040000, kind == "c" or (kind, path) in usual
        if folder and not given:
            continue                       # lo que copia, no lo que le dice qué hacer
        if not _only_root(path) or (given and not folder and st["ctime_ns"] / 1e9 > tried):
            return None
        if kind == "c":
            out.append(path)
    return out


def _nobody() -> dict:
    return {"path": None, "tool": None, "pkg": None, "id": None}


def identify(e: dict) -> dict:
    """{path, tool, pkg, id…}: el programa que intentó leer, su paquete si es de verdad lo que ese paquete instaló, y con
    qué nombre se recuerda y se acepta. Sin `id`, no se pudo reconocer (`loose`: la orden general que era)."""
    from arx.modules import exeid, fsworker, fusefence, kshield, pkgdb, selfprotect
    key = str(e.get("kexe") or "")
    if not key or e.get("odd"):
        return _nobody()                   # el núcleo no dijo quién era, o lo que se ve no es lo que él vio
    exe = str(e.get("exe") or _command(str(e.get("comm") or ""), key) or "")
    seen = kshield.exe_key_of(exe) if exe.startswith("/") and fusefence.risky(exe) is None else None
    if seen is None or seen.hex() != key:
        return _nobody()
    by = e.get("by") if isinstance(e.get("by"), dict) else None
    lang, own, prog, commands = _lang(exe), str(e.get("script") or ""), e, []
    if lang == "any" or e.get("inline") or (_told_what(own) if own else not lang and _general(exe)) \
            or (own and not e.get("told") and by and by.get("told")):
        if by is None:
            return {**_nobody(), "loose": own or exe}
        prog, commands = by, [exe] + ([own, *(e.get("jars") or [])] if own else [])
    elif (lang and not own) or e.get("gone"):
        return _nobody()
    runner, script = str(prog.get("exe") or exe), str(prog.get("script") or "")
    if commands and not prog.get("via") and not selfprotect._same_exe(runner, prog.get("exe_id")):
        return _nobody()
    tried = _num(e.get("tried"), _num(e.get("at")))
    path = script or runner
    parts = [path, *(prog.get("jars") or [])]
    told = prog.get("told") if isinstance(prog.get("told"), dict) else None
    now = kshield.exe_key_of(path) if told else None
    renewed = told is not None and (now is None or now.hex() != told.get("key"))   # ya no es el fichero que se ejecutó
    until = time.monotonic() + max(1.0, SPEND_S - _asked["spent"])     # lo que queda de este minuto: espera el barrido
    near: list = []                        # lo que Python o Node pueden cargar por cada guion: [[ruta, firma, resumen]…]
    for x in (e, prog) if prog is not e else (e,):
        if not _loads_around(x) or not (s := str(x["script"])):
            continue
        left, (homes, most) = until - time.monotonic(), _around(x, e.get("uid"))
        got = fsworker.modules(s, most, left, tried) if x["lang"] == "python" else fsworker.node_modules(s, homes, most, left)
        if not got and got != []:
            return {**_nobody(), **({"crowd": s} if got is False else {})}
        if "photo" in x and (not x["photo"] or fsworker.photo(s, x["lang"], homes, most) != x["photo"]):
            return {**_nobody(), "moved": s}
        near += got
    # todo se lee después: si algo cambió desde el intento (o, de lo que solo dice la línea de órdenes, desde que el
    # proceso empezó), lo que hay ya no es lo que corría. Del guion atestiguado, si es el mismo fichero (`renewed`)
    since = [(p, tried) for p in parts[1 if told else 0:]] + [(p, min(tried, _num(e.get("born")))) for p in commands[1:]]
    if any(s is None or s[4] / 1e9 > at for s, at in ((_sig(p), at) for p, at in since)):
        return _nobody()
    code = _values({**(prog.get("code") or {}), **(prog.get("env") or {}), **(e.get("env") or {}), **(e.get("code") or {})},
                   prog.get("cwd"))
    conf = _settings(prog, tried) if commands else []
    if code is None or conf is None:
        return _nobody()
    tail = "".join(f"|{x}" for x in ([prog["main"]] if prog.get("main") else [])
                   + [os.path.basename(c) for c in commands[1:2] or commands[:1]] + conf + code)
    end = f"|{CODES_FILE if e.get('codes') else KEY_FILE}"
    tool = next((t for t in (os.path.basename(p).lower() for p in (path, *commands)) if t in TOOLS), None)
    if script and not told:                # solo lo dice su línea de órdenes
        return {**_nobody(), "path": path, "tool": tool, "hand": True} if _only_root(path) and not code else _nobody()
    runs = ([runner] if script else []) + commands                 # su intérprete, y la orden que lanzó
    sites = [_site_code(p, prog.get("argv0"), e.get("uid")) for p in {runner, exe} if _lang(p) == "python"]
    if None in sites:
        return _nobody()
    site = sorted({f for one in sites for f in one})
    around = hashlib.sha256(repr([[_sig(p) for p in (*parts, *runs, *site)], near]).encode()).hexdigest()[:32]
    out = {"path": path, "tool": tool, "tail": tail, "around": around}
    try:
        pkgdb.owners([m[0] for m in near])                         # de una vez: _signed los pregunta de uno en uno
        began, others = time.monotonic(), []
        for m in near:                                             # lo que puso un paquete, y sigue como lo puso, no cuenta
            if time.monotonic() > min(began + NEAR_S, until):
                return {**_nobody(), "crowd": path}
            if not _signed(m[0]):
                others.append(m)
        near = others
        loose = [p for p in (*runs, *site) if not _signed(p)]
        owners = {_signed(p) for p in parts} if not loose and not code else {None}
        pkg = next(iter(owners)) if len(owners) == 1 else None
        strange = [m[0] for m in near] if pkg else []
        pkg = None if strange else pkg
        ver = pkgdb.version_of(pkg) if pkg else None
        if renewed and not (pkg and exeid.changed_since(pkg, _num(told.get("at")))):
            return _nobody()
    except Exception as _err:  # noqa: BLE001 - el gestor no contesta (una actualización en marcha): lo ya comprobado
        vitals.swallowed("secretreads.identify", _err)
        for item, r in _load().items() if not renewed else ():
            if r.get("around") == around and r.get("path") == path and r.get("tail") == tail and item.endswith(end):
                return {**out, "pkg": r.get("pkg"), "id": item}
        return _nobody()
    if any(m[2] is None for m in near):
        return _nobody()                   # no se deja leer
    if any(m[1][4] / 1e9 > tried for m in near):
        return {**_nobody(), "moved": path}                        # cambió desde el intento
    if pkg:
        return {**out, "pkg": pkg, "id": f"{path}|{pkg}={ver or '?'}{tail}{end}"}
    sums = [_sum(p) for p in (*parts, *loose)]
    if None in sums:
        return _nobody()
    others = "".join(f"|{p}#{h[:16]}" for p, h in list(zip((*parts, *loose), sums))[1:])
    if near:
        others += f"|+{hashlib.sha256(repr([[p, h] for p, _s, h in near]).encode()).hexdigest()[:16]}"
    return {**out, "pkg": None, "id": f"{path}|sha256:{sums[0][:32]}{tail}{others}{end}",
            "with": [p for p in loose if p in site] + code + strange, "near": 0 if strange else len(near),
            "unread": sum(h.startswith(fsworker.UNKNOWN) for _p, _s, h in near)}


def _node_homes(exe: str, uid) -> list[str]:
    """Dónde busca Node, además de los `node_modules` del guion hacia arriba: los de la cuenta y el que va con él."""
    import pwd
    try:
        home = pwd.getpwuid(int(uid)).pw_dir
    except (KeyError, ValueError, TypeError, OverflowError):
        home = ""
    return ([f"{home}/.node_modules", f"{home}/.node_libraries"] if home.startswith("/") else []) + \
        [os.path.join(os.path.dirname(os.path.dirname(exe)), "lib", "node")]


def _load() -> dict:
    d = config.read_json(config.state_dir() / STORE, {})
    d = d.get("readers") if isinstance(d, dict) else None
    return {k: v for k, v in d.items() if isinstance(v, dict)} if isinstance(d, dict) else {}


def _num(v, default: float = 0.0) -> float:
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else default


def _observed() -> list:
    """[época, segundos] del tiempo que Arx ha visto pasar (obstime): el reloj de pared no adelanta ni calla un aviso."""
    from arx import obstime
    now = obstime.now()
    return [str(now[0]), float(now[1])] if now else ["", time.time()]


def _note(who: dict, at: float, n: int) -> str:
    """Apunta el intento de ese programa; devuelve qué recordatorio toca: el día en que se le vio la primera vez y cuántas
    semanas hace. Uno que se olvidó (caben KEEP) empieza de nuevo, con otro día: se vuelve a decir."""
    now = _observed()
    with config.locked("secret_readers"):
        d = _load()
        r = d.get(who["id"]) or {"n": 0}
        first = r.get("first")
        if not (isinstance(first, list) and len(first) == 2 and first[0] == now[0] and 0 <= _num(first[1], -1) <= now[1]):
            first = now
        d[who["id"]] = {"first": first, "last": max(_num(r.get("last")), at), "n": int(_num(r.get("n"))) + n,
                        **{k: who[k] for k in ("path", "pkg", "tail", "around")}}
        ok = accepted() if len(d) > KEEP else set()
        for old in sorted((k for k in d if k != who["id"]), key=lambda k: (k in ok, _num(d[k].get("last")))
                          )[:max(0, len(d) - KEEP)]:
            d.pop(old)
        config.write_json(config.state_dir() / STORE, {"readers": d}, soft=True)
    # el recordatorio es del programa: lo primero que se le vio, quisiera lo que quisiera leer
    prog = _program(who["id"])
    for k, r in d.items():
        f = r.get("first")
        if _program(k) == prog and isinstance(f, list) and len(f) == 2 and f[0] == first[0] and \
                _num(f[1], first[1]) < first[1]:
            first = f
    return f"{first[0][:6]}{int(first[1]) // 86400}.{int(now[1] - first[1]) // REMIND_S}"


def _program(item: str) -> str:
    """El programa de un elemento, sin el fichero que quiso leer (lo que va en el aviso: uno por programa)."""
    head, _, last = str(item).rpartition("|")
    return head if head and last in (CODES_FILE, KEY_FILE) else str(item)


def accepted() -> set[str]:
    from arx.modules import baseline
    return set((((baseline.load() or {}).get("sets") or {}).get(SET)) or ())


def summary() -> list[dict]:
    """Los programas aceptados que siguen intentándolo: [{path, n, last}]."""
    ok = accepted()
    return [{"path": r.get("path"), "n": int(_num(r.get("n"))), "last": _num(r.get("last"))}
            for item, r in sorted(_load().items()) if item in ok]


def summary_line() -> str:
    """Lo mismo, en una frase para `arx doctor`; vacía si no hay ninguno."""
    got = [tr("{path} ({n} time(s), last {at})", path=r["path"], n=r["n"],
              at=time.strftime("%Y-%m-%d", time.gmtime(r["last"]))) for r in summary()]
    return tr("refused without an alert, to the programs you accepted: {who}", who=", ".join(got[:4])) if got else ""


def guarded_files() -> list[str]:
    """Los ficheros que el núcleo solo deja abrir al gate: los de la misma lista con que el gate los guarda (statefile,
    kernel_guarded), estén ya o no (uno que se cree mañana también va en la exclusión). Los de un nombre con parte
    variable, con «*»."""
    from arx import statefile
    base = config.state_dir()
    names = sorted({e.name.replace("{}", "*") for e in statefile._ENTRIES if e.kernel_guarded})
    return [str(base / n) for n in names or [CODES_FILE]]


def own_keys() -> dict[str, int]:
    """{nombre: inodo} de las llaves propias de Arx que hay ahora: la del TPM y las que firman (gatesign)."""
    from arx.modules import gatesign
    out = {}
    for name in (KEY_FILE, *gatesign.KEY_FILES):
        try:
            out[name] = os.lstat(config.state_dir() / name).st_ino
        except OSError:
            continue
    return out


def _which_key(e: dict) -> str | None:
    """Qué llave de Arx quiso leer: la que apuntó el gate en el momento, o la que tiene ahora ese inodo. None: ninguna de
    ellas, o ya no se sabe cuál."""
    from arx.modules import gatesign
    if e.get("file") in (KEY_FILE, *gatesign.KEY_FILES):
        return e["file"]
    if e.get("sig") == MARKS[1]:           # el núcleo pone esa marca en un solo fichero
        return KEY_FILE
    ino = e.get("target")
    return next((n for n, i in own_keys().items() if i == ino), None) if isinstance(ino, int) and ino > 0 else None


def _match(path: str) -> str:
    """Con qué lo reconoce una herramienta que casa por el nombre: el nombre solo, si solo Arx llama así a un fichero; si
    no (otro programa puede tener su node.key), también su directorio."""
    name = os.path.basename(path)
    return name if name.startswith((CODES_FILE, KEY_FILE)) else f"{os.path.basename(os.path.dirname(path))}/{name}"


LEAVING_MAX = 8            # lo que se le niega a un guardián que se va, como mucho; por encima, el aviso de siempre


def _names_every_reader() -> bool:
    """¿Apunta este núcleo a todo el que abre lo guardado sin ser Arx? Lo dice el estado del gate; si no contesta, no."""
    from arx.modules import selfprotect
    st = selfprotect.gate_status()
    reads = (st or {}).get("kernel_reads")
    return isinstance(reads, dict) and "secret_reader_who" not in reads


def _left_by_guard(events: list[dict]) -> tuple[list[dict], list[dict]]:
    """(lo que queda por juzgar, hallazgos informativos). Al actualizar, el gate reescribe uno de sus ficheros mientras el
    guardián anterior termina; la vigía de cambios de este recibe un descriptor de cada fichero que se escribe, y el núcleo no
    le deja ese. Si el gate ya no lo tiene por su guardián, lo cuenta como un intento.

    Se reconoce por lo que apunta el núcleo: quien no está registrado como Arx deja su nombre al abrir (`tried`), y un
    guardián lo está. Además tiene que ser el número de un guardián de antes, a esa hora, y pocas veces."""
    from arx.modules import canaryops
    per: dict = {}
    for e in events:
        per.setdefault(e.get("sender"), []).append(e)
    quiet = {pid: es for pid, es in per.items()
             if type(pid) is int and sum(int(_num(e.get("n"), 1.0)) or 1 for e in es) <= LEAVING_MAX
             and all(e.get("sig") == MARKS[0] and not e.get("tried") and not e.get("kexe") and _num(e.get("uid"), -1) == 0
                     and canaryops.guard_was(pid, e.get("at")) for e in es)}
    if not quiet or not _names_every_reader():
        return events, []
    out = [{"sev": "info", "kind": "self_secrets_read",
            "detail": tr("the kernel did not let Arx's previous guard (pid {pid}) open a file that only Arx's gate reads, while "
                         "it was ending ({n} time(s))", pid=pid, n=sum(int(_num(e.get("n"), 1.0)) or 1 for e in es)),
            "why": tr("the guard is told of each file that changes, and the gate had just written that one: nothing was read"),
            "target": {"pid": pid}, "fp_key": f"self_secrets_read|guard|{pid}|{int(_num(es[0].get('at')))}"}
           for pid, es in quiet.items()]
    return [e for e in events if e.get("sender") not in quiet], out


def findings(events: list[dict]) -> list[dict]:
    """Los avisos de una tanda de intentos (FP, copias: borg, restic, rsnapshot recorren /var/lib/arx y tropiezan con
    todos): uno por programa, con todos los ficheros que quiso leer y cuántas veces; el elemento que se acepta, el de
    los códigos si lo hay."""
    events, out = _left_by_guard(events)
    groups, known = {}, {}
    for e in events:                       # primero, reconocer cada proceso una vez (el primero de sus intentos que se deje)
        k = _process_key(e)
        if (k in known and known[k].get("id")) or not e.get("kexe"):
            continue
        if not _in_time():
            break
        began = time.monotonic()
        who = identify({**e, "codes": e.get("codes") if "codes" in e else e.get("sig") == MARKS[0]})
        _asked["spent"] += time.monotonic() - began
        if who.get("id") or k not in known:
            known[k] = who
    for e in events:
        f = _finding(e, known)
        if not f:
            continue
        m = f.pop("_merge", None)
        if f["fp_key"] not in groups:
            groups[f["fp_key"]] = (f, [])
            out.append(f)
        else:
            kept = groups[f["fp_key"]][0]
            for k in ("set", "item"):              # lo que se acepta (los códigos) no se pierde al juntar
                if k in f and k not in kept:
                    kept[k] = f[k]
        if m:
            groups[f["fp_key"]][1].append(m)
    for f, ms in groups.values():
        files = list(dict.fromkeys(str(m["file"]) for m in ms))
        if not files:
            continue
        m0, n, listed = ms[0], sum(int(m["n"]) for m in ms), ", ".join(files)
        f["target"] = {**(f.get("target") or {}), "files": files}     # uno que no estaba se dice otra vez (response)
        if len(ms) < 2:
            continue
        if m0["form"] == "read":
            f["detail"] = tr("the kernel did not let {tool} ({path}, pid {pid}) read {file}, which only Arx's gate reads "
                             "({n} time(s))", tool=m0["tool"], path=m0["path"], pid=m0["pid"], file=listed, n=n)
            keys = next((m["why_keys"] for m in ms if not m["codes"] and m.get("why_keys")), None)
            if keys and len(files) > 1:            # con una llave de Arx no vale aceptarlo: solo excluirlas
                f["why"] = keys
        else:
            f["detail"] = tr("the kernel stopped {comm} (pid {pid}, uid {uid}) when it tried to {what} ({n} time(s))",
                             comm=m0["comm"], pid=m0["pid"], uid=m0["uid"],
                             what=m0["what"] if len(files) < 2 else
                             tr("read {files}, which only Arx's gate opens",
                                files=", ".join(os.path.basename(x) for x in files)), n=n)
            if len(files) < 2:
                continue
            f["why"] = tr("only Arx's gate opens the secrets of the accounts' codes and the keys Arx signs with") + \
                f["why"][f["why"].find(". "):] if ". " in f["why"] else \
                tr("only Arx's gate opens the secrets of the accounts' codes and the keys Arx signs with")
    return out


def exclusion(tool: str | None, files: list[str]) -> str:
    """La línea exacta para que esa herramienta se salte esos ficheros (y dónde va); la lista de ficheros si no se sabe."""
    form, where = (_ARGS[tool], None) if tool in _ARGS else _LINES.get(tool or "", (None, None))
    if form is None:
        return ", ".join(files)
    one = []
    for p in files:
        name = _match(p)
        above, _, last = name.rpartition("/")
        one.append(form.format(path=p, name=name, re=re.escape(p).replace(r"\-", "-").replace(r"\*", ".*"),
                               deep=f"'**/{name}'" if above else name, wild=f"{above[:-1]}?/{last}" if above else name))
    if where is None:
        return (" && " if tool == "kopia" else " ").join(one)
    return f"{'  ·  '.join(one)}   ({where})"


def _called_like_a_tool(e: dict) -> str | None:
    """El nombre de una de esas herramientas, si el proceso o su ejecutable se llaman así (no dice que lo sea)."""
    for name in (os.path.basename(str(e.get("exe") or "")), str(e.get("comm") or "")):
        base = name.split(" ")[0].lower()
        if base in TOOLS:
            return base
    return None


_asked: dict = {"at": 0.0, "n": 0, "spent": 0.0}


def _in_time(now: float | None = None) -> bool:
    """Reconocer a uno lee ficheros y pregunta al gestor de paquetes: hasta PER_MINUTE por minuto, y SPEND_S en total. Los que
    pasen de ahí van como los que no se reconocen."""
    now = time.monotonic() if now is None else now
    if not 0 <= now - _asked["at"] < 60.0:
        _asked.update(at=now, n=0, spent=0.0)
    _asked["n"] += 1
    return _asked["n"] <= PER_MINUTE and _asked["spent"] <= SPEND_S


def finding(e: dict) -> dict | None:
    """El aviso de un intento de leer lo que solo lee el gate; None si alguien con cuenta aceptó ese programa."""
    f = _finding(e)
    if f:
        f.pop("_merge", None)
    return f


def _process_key(e: dict) -> tuple:
    """El proceso de un intento (su número, su ejecutable según el núcleo, cuándo nació y su cuenta)."""
    return (e.get("sender"), e.get("kexe"), e.get("born"), e.get("uid"))


def _as_this(who: dict, e: dict) -> dict:
    """Lo reconocido de ese proceso en otro intento, con el fichero de este (los códigos o una llave)."""
    if not who.get("id"):
        return who
    return {**who, "id": f"{_program(who['id'])}|{CODES_FILE if e.get('codes') else KEY_FILE}"}


def _finding(e: dict, known: dict | None = None) -> dict | None:
    """finding, con lo que hace falta para juntar los de un mismo programa (`_merge`, lo quita findings). `known`: lo
    ya reconocido de cada proceso en la tanda (un intento que no llegó a reconocerse por el presupuesto, o en el que el
    gestor de paquetes no contestó, es del mismo programa que otro del mismo proceso)."""
    key = None if e.get("codes") else _which_key(e)
    if "codes" not in e:                   # de un gate anterior: la marca y el inodo dicen qué fichero es
        e = {**e, "codes": e.get("sig") == MARKS[0] and key is None}
    who, began = _nobody(), time.monotonic()
    seen = (known or {}).get(_process_key(e))
    if seen is not None:
        who = _as_this(seen, e)
    elif _in_time():
        who = identify(e)
        _asked["spent"] += time.monotonic() - began
        if known is not None:
            known[_process_key(e)] = who
    at, n = _num(e.get("at")), int(_num(e.get("n"), 1.0)) or 1
    codes = bool(e["codes"])
    when = _note(who, at, n) if who["id"] else ""
    if who["id"] and codes and who["id"] in accepted():
        return None
    files = guarded_files()
    target = {"pid": e.get("sender"), "exe": e.get("exe"), "comm": e.get("comm"),
              **({"script": who["path"]} if who["path"] and who["path"] != e.get("exe") else {}),
              **({"package": who["pkg"]} if who["pkg"] else {})}
    # las llaves propias de Arx no se aceptan para nadie: se excluye el fichero
    take = {"set": SET, "item": who["id"]} if who["id"] and codes else {}
    what = str(config.state_dir() / (CODES_FILE if codes else key)) if codes or key else tr("a key of Arx")
    signs = not codes and key != KEY_FILE
    if who["id"] and who["pkg"]:
        name = who["tool"] or os.path.basename(who["path"])
        head = (tr("{tool} (package {pkg}) walks /var/lib to back it up or scan it, and backups never carry those "
                   "files (after restoring on another server, the accounts enrol their codes again). To exclude "
                   "them:  {line}", tool=name, pkg=who["pkg"], line=exclusion(who["tool"], files))
                if who["tool"] else
                tr("{tool} is a program of the package {pkg}. If it walks /var/lib, exclude from it:  {line}",
                   tool=name, pkg=who["pkg"], line=exclusion(None, files)))
        keys_why = head + "  · " + tr("Until it is excluded, a reminder a week: a key of Arx is not accepted for any "
                                      "program. If {tool} is not yours, treat it as an attempt", tool=name)
        return {"sev": "high", "kind": "self_secrets_read", **take,
                "detail": tr("the kernel did not let {tool} ({path}, pid {pid}) read {file}, which only Arx's gate reads "
                             "({n} time(s))", tool=name, path=who["path"], pid=e.get("sender"), file=what, n=n),
                "why": head + "  · " + tr("Or accept it (arx accept): the kernel keeps refusing it and Arx stops telling "
                                          "you while the program and its package do not change. Until then, a reminder a "
                                          "week. If {tool} is not yours, treat it as an attempt", tool=name)
                if codes else keys_why,
                "target": target, "fp_key": f"self_secrets_read|{_program(who['id'])}|{when}",
                "_merge": {"form": "read", "tool": name, "path": who["path"], "pid": e.get("sender"), "file": what,
                           "n": n, "codes": codes, "why_keys": keys_why}}
    if who.get("hand"):
        name = who["tool"] or os.path.basename(who["path"])
        return {"sev": "high", "kind": "self_secrets_read",
                "detail": tr("the kernel did not let {tool} ({path}, pid {pid}) read {file}, which only Arx's gate reads "
                             "({n} time(s))", tool=name, path=who["path"], pid=e.get("sender"), file=what, n=n),
                "why": (tr("this kernel does not tell which script each process runs (arx doctor says why), and a command "
                           "line says whatever its process wants: it cannot be accepted. If it is yours, exclude from it:  "
                           "{line}", line=exclusion(who["tool"], files)) if e.get("mute") else
                        tr("only its command line says that it is {path}, and a process writes there whatever it wants. If "
                           "it is yours, exclude from it:  {line}", path=who["path"],
                           line=exclusion(who["tool"], files))
                        + (tr("  · It was already running when Arx began to note which script each process runs. If it is "
                              "run by its path, restart it and accept the next warning") if codes and e.get("before") else
                           tr("  · To be able to accept it, run it by its path (its first line `#!` and the interpreter, "
                              "and chmod +x), or from a script that is run that way: the kernel then says which one it is")
                           if codes else "")),
                "target": target,
                "fp_key": f"self_secrets_read|hand|{who['path']}|{e.get('kexe')}|{e.get('uid')}|{int(at) // 86400}",
                "_merge": {"form": "read", "tool": name, "path": who["path"], "pid": e.get("sender"), "file": what,
                           "n": n, "codes": codes}}
    tried = (tr("read the secrets of the Arx accounts' codes") if codes else
             tr("read Arx's signing key {name}", name=key) if signs and key else
             tr("read one of the keys Arx signs with") if signs else
             tr("read the key that unlocks what Arx seals in the TPM"))
    out = {"sev": "crit", "kind": "self_tamper", **take,
           "detail": tr("the kernel stopped {comm} (pid {pid}, uid {uid}) when it tried to {what} ({n} time(s))",
                        comm=e.get("comm") or "?", pid=e.get("sender"),
                        uid=e.get("uid") if e.get("uid") is not None else "?",
                        what=tried, n=n),
           "why": tr("only Arx's gate reads the secrets of the accounts' codes") if codes else
           tr("only Arx's gate opens the keys Arx signs with (heartbeats, the network, the incident log)") if signs else
           tr("only Arx reads the key of what it seals in the TPM"),
           "target": target,
           # uno por programa (FP, copias): lo que quiso leer va todo en el mismo aviso (findings)
           "fp_key": (f"self_tamper|reader|{_program(who['id'])}" if who["id"] else
                      # por la clave del ejecutable que vio el núcleo: el nombre lo pone cada proceso
                      f"self_tamper|kernel|{e.get('kexe') or e.get('exe') or e.get('comm')}|{e.get('uid')}|"
                      f"{int(at) // 86400}"),
           "_merge": {"form": "stop", "comm": e.get("comm") or "?", "pid": e.get("sender"),
                      "uid": e.get("uid") if e.get("uid") is not None else "?",
                      "file": what if codes or key else tr("a key of Arx"), "what": tried, "n": n, "codes": codes}}
    if who["id"]:
        line = exclusion(who["tool"], files)
        out["why"] += ". " + (tr("It was {path}, which is not as a signed package installed it. If it is yours, exclude "
                                 "from it:  {line}  · Or accept it (arx accept): it is told again only if it changes",
                                 path=who["path"], line=line) if codes else
                              tr("It was {path}, which is not as a signed package installed it. If it is yours, exclude "
                                 "from it:  {line}", path=who["path"], line=line))
        if who.get("with"):
            out["why"] += "  · " + tr("It runs with code of others: {what}", what=", ".join(who["with"])[:300])
        if who.get("near") and codes:
            out["why"] += "  · " + tr("The modules it can load from around it ({n}) count as part of it: a change in any "
                                       "of them is told again. If it does not use them, put it in a directory of its own",
                                       n=who["near"])
        if who.get("unread") and codes:
            out["why"] += "  · " + tr("{n} of the files next to it are bytecode of a Python version Arx does not know: it "
                                       "cannot tell whether Python made them from their source, so they count as they are, "
                                       "and it is told again when Python writes them again", n=who["unread"])
    elif who.get("moved"):
        out["why"] += ". " + tr("It says it was {path}, and what it can load from around it is not as it was at that moment, "
                                "or there was no time to look: Arx cannot say it is the same program", path=who["moved"])
    elif who.get("crowd"):
        out["why"] += ". " + tr("It says it was {path}, and around it there are more modules than Arx compares: "
                                "put it in a directory of its own and you will be able to accept it", path=who["crowd"])
    elif named := _called_like_a_tool({**e, "exe": who.get("loose") or e.get("exe")}):
        if os.path.basename(who.get("loose") or "").lower() == named:
            out["why"] += ". " + tr("{tool} reads whatever it is told, and nothing says whose copy this is. If it is "
                                    "yours, exclude the files from it:  {line}  · Run from a script of yours, the script "
                                    "is what Arx recognises (and what you can accept)", tool=named,
                                    line=exclusion(named, files))
        else:
            out["why"] += ". " + tr("It is called {tool}, like a backup or antivirus tool, but its executable is not the "
                                    "one of a signed package, or it could not be checked: if it is yours, exclude {path} "
                                    "from it", tool=named, path=", ".join(files))
    return out
