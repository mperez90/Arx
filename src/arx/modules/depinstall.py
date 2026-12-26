"""Arx · depinstall — what an install of dependencies does besides installing (0.1.3)

`npm ci`, `pip install`, `cargo build` or `composer install` run code of hundreds of packages with the account of whoever
types it. Their work is known: they download from the registries, unpack, compile and write in the project. This module
follows everything that descends from one of those tools and keeps three things about each package:

  · which credentials it opened that are not the project's nor the tool's own (npm reads ~/.npmrc: a script of a package
    does not have to);
  · whether it wrote where things start by themselves: cron, systemd, the shell's start files, authorized_keys;
  · which destinations it talked to that neither the registries nor the usual build downloads are.

One of them alone is medium at most (or a note, for a new destination, said once and learned). A chain is high: credentials of two
kinds, credentials and then a connection, or something left to start by itself together with either of the others.

How it knows. The process connector tells every fork and exec: the tool is recognised by its command line at exec, and
the mark passes from parent to child in the same notification (born.tag), so a script that lives a millisecond has it.
The package comes from what each tool gives its scripts: npm_package_name, the directory pip unpacks in, CARGO_PKG_NAME.
The files are watched with a notification group of its own (fanotify, nobody waits), whose marks only exist while an
install is running. Without installs, the cost is reading one name per exec. What runs in a container is not followed: a
build container has no credentials of this server, and what it leaves goes with it.

`npm run`, `npx`, `uv run`, `cargo run` and the like start the project's own program: there, only what the
tool marks as part of an install (or a build script) counts.
"""
from __future__ import annotations

import collections
import ctypes
import ipaddress
import os
import re
import select
import stat
import threading
import time

from arx.i18n import tr
from arx.modules import born, fanfd
from arx.redact import printable
from arx.modules.procnames import RPM_FRONTENDS

SET = "dep_installs"
TAIL_S = 600                  # lo que se sigue mirando después de acabar la instalación
TREE_MAX_S = 24 * 3600        # y mientras viva algo que dejó corriendo un paquete, hasta esto
TREES_MAX = 64
QUEUE_MAX, PENDING_MAX = 512, 4096
SETTLE_S = 0.5
CHAIN_SLACK_S = 10            # curl abre el fichero después de decir adónde va
EVIDENCE_MAX = 16             # por paquete y clase
PATHS_MAX = 2048
IDLE_MS = 20_000
LINK_NAMES = 4
LINKS_MAX = 16
REST, REST_MAX_S = 9, 2.0     # lo que se descansa entre volcados de sockets: tantas veces lo que costó el último

_NODE, _PY = ("npm", "npx", "pnpm", "yarn", "bun", "corepack"), ("pip", "uv", "poetry", "pipenv", "pdm", "pipx")
_CANDIDATE = re.compile(r"^(?:node(?:js)?|npm|npx|pnpx?|yarn(?:pkg)?|corepack|bunx?|pip[\d.]*|python[\d.]*|uvx?|poetry|pipenv|pdm|"
                        r"pipx|composer(?:\.phar)?|php[\d.]*|bundler?[\d.]*|ruby[\d.]*|gem[\d.]*|cargo|rake)$")
_INTERPRETER = re.compile(r"^(?:node(?:js)?|python[\d.]*|php[\d.]*|ruby[\d.]*|env|sh|bash|dash)$")
_SCRIPTS = (
    (re.compile(r"^npm(?:-cli\.js)?$"), "npm"), (re.compile(r"^npx(?:-cli\.js)?$"), "npx"),
    (re.compile(r"^pn(?:pm|px|)(?:\.c?js)?$"), "pnpm"), (re.compile(r"^yarn(?:pkg)?(?:-[\w.]+)?(?:\.c?js)?$"), "yarn"),
    (re.compile(r"^corepack(?:\.c?js)?$"), "corepack"), (re.compile(r"^bunx?$"), "bun"),
    (re.compile(r"^pip[\d.]*$|^__env_pip__\.zip$|^pip-[\w.]+\.whl$"), "pip"), (re.compile(r"^uvx?$"), "uv"),
    (re.compile(r"^poetry$"), "poetry"), (re.compile(r"^pipenv$"), "pipenv"), (re.compile(r"^pdm$"), "pdm"),
    (re.compile(r"^pipx$"), "pipx"), (re.compile(r"^composer(?:\.phar)?$"), "composer"),
    (re.compile(r"^bundler?[\d.]*$"), "bundle"), (re.compile(r"^gem[\d.]*$"), "gem"), (re.compile(r"^cargo$"), "cargo"),
)
_VERBS = {
    "npm": {"install", "i", "in", "ins", "isntall", "add", "ci", "clean-install", "ic", "install-clean", "update", "up", "upgrade", "rebuild",
            "rb", "it", "cit", "install-test", "install-ci-test", "dedupe", "ddp"},
    "pnpm": {"install", "i", "add", "update", "up", "upgrade", "rebuild", "rb", "import", "fetch", "deploy"},
    "yarn": {"install", "add", "up", "upgrade", "rebuild", "import", "dedupe"},
    "bun": {"install", "i", "add", "a", "update"},
    "pip": {"install", "wheel", "download"}, "uv": {"sync", "add", "install", "lock", "compile"},
    "poetry": {"install", "add", "update", "sync", "lock"}, "pipenv": {"install", "sync", "update", "lock"},
    "pdm": {"install", "add", "sync", "update", "lock"}, "pipx": {"install", "upgrade", "upgrade-all", "inject", "reinstall"},
    "composer": {"install", "i", "update", "u", "upgrade", "require", "r", "create-project", "reinstall"},
    "bundle": {"install", "i", "update", "add", "pristine"}, "gem": {"install", "i", "update", "pristine"},
    "cargo": {"build", "b", "install", "check", "c", "clippy", "doc", "fetch", "add", "update"},
}
# sin verbo, yarn y bundle instalan; los demás enseñan su ayuda
_BARE = {"yarn", "bundle"}
_LOOSE = {"run", "run-script", "exec", "x", "dlx", "start", "test", "t", "bench", "r", "rum", "create", "init", "runx", "tool"}
_INSTALL_EVENTS = {"preinstall", "install", "postinstall", "prepare", "prepublish", "preprepare", "postprepare", "dependencies"}
# un gestor del sistema tiene su propio detector (los guiones de mantenimiento): ahí se corta la herencia
_SYSTEM_PM = {"apt", "apt-get", "aptitude", "dpkg", *RPM_FRONTENDS, "rpm", "zypper", "apk", "pacman", "snap", "flatpak"}
_COMPILERS = {"cc", "cc1", "cc1plus", "c++", "gcc", "g++", "clang", "clang++", "as", "ld", "ld.bfd", "ld.gold", "ld.lld", "lld", "collect2", "make",
              "gmake", "ninja", "cmake", "ar", "ranlib", "strip", "ccache", "sccache", "lto1", "lto-wrapper"}

_EXTRA = ("/.npmrc", "/.yarnrc.yml", "/.pypirc", "/.netrc", "/.git-credentials", "/.config/git/credentials", "/.config/gh/hosts.yml",
          "/.config/gcloud/credentials.db", "/.config/gcloud/access_tokens.db",
          "/.config/gcloud/application_default_credentials.json", "/.azure/msal_token_cache.*", "/.azure/accessTokens.json",
          "/.cargo/credentials", "/.cargo/credentials.toml", "/.config/composer/auth.json", "/.composer/auth.json",
          "/.gem/credentials", "/.config/containers/auth.json", "/.config/hcloud/cli.toml", "/.pgpass", "/.my.cnf",
          "/.vault-token", "/.terraform.d/credentials.tfrc.json", "/.env", "/*/.env")
_SITES = ("/var/www/.env", "/var/www/*/.env", "/var/www/*/*/.env", "/srv/*/.env", "/srv/*/*/.env", "/opt/*/.env", "/opt/*/*/.env")
_FAMILY = (
    (re.compile(r"/\.ssh/|^/etc/ssh/"), "ssh"), (re.compile(r"/\.aws/"), "aws"), (re.compile(r"/gcloud/"), "gcp"),
    (re.compile(r"/\.azure/"), "azure"), (re.compile(r"/\.kube/"), "kube"),
    (re.compile(r"/\.docker/|/containers/auth\.json$"), "docker"), (re.compile(r"/\.npmrc$|/\.yarnrc\.yml$"), "npm"),
    (re.compile(r"/\.pypirc$"), "pypi"), (re.compile(r"/\.netrc$"), "netrc"),
    (re.compile(r"/\.git-credentials$|/git/credentials$|/gh/hosts\.yml$"), "git"), (re.compile(r"/\.cargo/"), "cargo"),
    (re.compile(r"composer/auth\.json$"), "composer"), (re.compile(r"/\.gem/"), "gem"), (re.compile(r"/\.gnupg/"), "gnupg"),
    (re.compile(r"/\.env$"), "env"), (re.compile(r"^/etc/g?shadow$|^/etc/sudoers"), "accounts"),
    (re.compile(r"/\.bitcoin/|/\.ethereum/"), "wallet"), (re.compile(r"^/etc/ssl/private/"), "tls"),
)
# lo que cada herramienta lee para hacer su trabajo
_OWN = {**dict.fromkeys(_NODE, {"npm", "netrc", "git"}), **dict.fromkeys(_PY, {"pypi", "netrc", "git"}),
        "composer": {"composer", "netrc", "git"}, "bundle": {"gem", "netrc", "git"}, "gem": {"gem", "netrc", "git"},
        "cargo": {"cargo", "netrc", "git"}}
_HELPERS = ((re.compile(r"^(?:git|git-.*|gh)$"), {"git", "netrc"}), (re.compile(r"^(?:ssh|ssh-.*|scp|sftp)$"), {"ssh"}),
            (re.compile(r"^(?:sudo|su|doas|unix_chkpwd|sudo-rs)$"), {"accounts"}), (re.compile(r"^gpg"), {"gnupg"}))

_START_FILES = {".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile", ".zshrc", ".zshenv", ".zprofile", ".zlogin",
                ".pam_environment", ".xprofile", ".xsessionrc"}
_SSH_FILES = {"authorized_keys", "authorized_keys2", "rc", "config", "environment"}
_ETC_FILES = {"crontab", "anacrontab", "ld.so.preload", "rc.local", "profile", "bash.bashrc", "bashrc", "environment", "inittab"}
_ANY = None                   # cualquier fichero de ese directorio
_START_DIRS = {
    "/etc": _ETC_FILES, "/etc/cron.d": _ANY, "/etc/cron.hourly": _ANY, "/etc/cron.daily": _ANY, "/etc/cron.weekly": _ANY,
    "/etc/cron.monthly": _ANY, "/var/spool/cron": _ANY, "/var/spool/cron/crontabs": _ANY, "/var/spool/cron/tabs": _ANY,
    "/etc/systemd/system": _ANY, "/usr/lib/systemd/system": _ANY, "/usr/local/lib/systemd/system": _ANY,
    "/run/systemd/system": _ANY, "/etc/systemd/user": _ANY, "/etc/profile.d": _ANY, "/etc/init.d": _ANY,
    "/etc/udev/rules.d": _ANY, "/etc/update-motd.d": _ANY,
}
_HOME_DIRS = {"": _START_FILES, "/.ssh": _SSH_FILES, "/.config/systemd/user": _ANY, "/.config/autostart": _ANY,
              "/.local/share/systemd/user": _ANY}
# por donde se llega a ellos: si nace uno de estos, se mira también dentro
_ON_THE_WAY = {"/.config": {"systemd", "autostart"}, "/.config/systemd": {"user"}, "/.local/share": {"systemd"},
               "/.local/share/systemd": {"user"}, "": {".ssh", ".config"}}

# de dónde se descarga al instalar o al compilar (y lo que cuelga de ellos)
USUAL = (
    # los registros
    "npmjs.org", "npmjs.com", "yarnpkg.com", "npmmirror.com", "jsr.io", "pypi.org", "pythonhosted.org", "python.org", "packagist.org",
    "getcomposer.org", "rubygems.org", "ruby-lang.org", "crates.io", "rust-lang.org", "astral.sh", "pytorch.org", "piwheels.org",
    "anaconda.org", "conda.io", "nodejs.org", "bun.sh", "deno.land", "pnpm.io", "golang.org", "goproxy.io", "maven.org", "gradle.org",
    # las forjas y sus almacenes
    "github.com", "githubusercontent.com", "github.io", "gitlab.com", "bitbucket.org", "codeberg.org", "sourceforge.net", "gnu.org", "debian.org", "ubuntu.com",
    "fedoraproject.org", "jsdelivr.net", "unpkg.com", "cloudflarestorage.com",
    # los binarios que descargan los paquetes al instalarse
    "googleapis.com", "electronjs.org", "playwright.dev", "azureedge.net", "cypress.io", "sentry-cdn.com", "sentry.io", "prisma.sh",
    "mongodb.org", "mongodb.com", "ngrok.com", "nvidia.com", "huggingface.co", "swc.rs", "nextjs.org", "vercel.com", "sigstore.dev", "socket.dev",
    "opencollective.com", "apple.com", "visualstudio.com", "microsoft.com",
)

_CN_FAN = {"NOTIF": 0x0, "CLOEXEC": 0x1, "NONBLOCK": 0x2, "DFID_NAME": 0xC00}
FAN_OPEN, FAN_CLOSE_WRITE, FAN_MOVED_TO, FAN_CREATE = 0x20, 0x8, 0x80, 0x100
FAN_EVENT_ON_CHILD, FAN_ONDIR = 0x08000000, 0x40000000
FAN_MARK_ADD, AT_FDCWD = 0x1, -100

_lock = threading.Lock()
_trees: dict[int, dict] = {}
_next = [0]
_conns: collections.deque = collections.deque(maxlen=QUEUE_MAX)
_pending: collections.deque = collections.deque(maxlen=PENDING_MAX)
_worker: dict = {"thread": None, "pipe": None, "remark": False, "rest": 0.0}
_state = {"mode": "off", "marks": 0, "dirs": 0, "events": 0, "errors": 0, "unplaced": 0}
PROC = "/proc"


# ── qué se está ejecutando ───────────────────────────────────────────────────
def _read(pid: int, what: str, limit: int = 65536) -> bytes:
    try:
        with open(f"{PROC}/{pid}/{what}", "rb") as f:
            return f.read(limit)
    except OSError:
        return b""


def _comm(pid: int) -> str:
    return _read(pid, "comm", 64).decode("utf-8", "surrogateescape").rstrip("\n")


def _argv(pid: int) -> list[str]:
    raw = _read(pid, "cmdline", 16384).decode("utf-8", "surrogateescape")
    argv = raw.rstrip("\0").split("\0") if raw.strip("\0") else []
    return argv[0].split(" ") if len(argv) == 1 else argv       # npm cambia su título por «npm ci»


def _env(pid: int) -> dict[str, str]:
    out = {}
    for item in _read(pid, "environ", 262144).split(b"\0"):
        k, sep, v = item.partition(b"=")
        if sep and k.startswith((b"npm_", b"CARGO_PKG_", b"INIT_CWD", b"BUILD_WORKSPACE")):
            out[k.decode("utf-8", "surrogateescape")] = v.decode("utf-8", "surrogateescape")
    return out


def _cwd(pid: int) -> str:
    try:
        return os.readlink(f"{PROC}/{pid}/cwd").removesuffix(" (deleted)")
    except OSError:
        return ""


def classify(argv: list[str]) -> tuple[str, bool, str] | None:
    """(herramienta, ¿instala?, su guion o programa) de una línea de órdenes; None si no es ninguna de ellas."""
    if not argv or not argv[0]:
        return None
    args, path = list(argv), argv[0]
    base = os.path.basename(path)
    for _ in range(3):
        if not _INTERPRETER.match(base):
            break
        args, module = args[1:], None
        while args and args[0].startswith("-"):
            flag = args.pop(0)
            if flag == "-m" and base.startswith("python") and args:
                module = args.pop(0)
                break
            if flag in ("-c", "-e", "-r", "--eval", "-p"):
                return None
            if flag in ("-W", "-X", "-d", "--require", "--import", "-I") and base.startswith(("node", "php")) and args:
                args.pop(0)
        if module is not None:
            path, args = module.split(".")[0], [module, *args]
        elif args:
            path = args[0]
        else:
            return None
        base = os.path.basename(path.rstrip("/"))
        if base in ("pip", "__main__.py") and ("/pip" in path or "__env_pip__" in path):
            base = "pip"
    tool = next((t for rx, t in _SCRIPTS if rx.match(base)), None)
    if tool is None:
        return None
    if base in ("npx", "npx-cli.js", "pnpx", "uvx", "bunx", "corepack", "corepack.js", "corepack.cjs"):
        return tool, False, path
    words = [a for a in args[1:] if a and not a.startswith("-") and not a.startswith("+")]
    if not words:
        return tool, tool in _BARE and not any(a in ("--version", "-v", "--help", "-h") for a in args[1:]), path
    if words[0] not in _VERBS.get(tool, ()) and words[0] in _LOOSE and words[:2] not in (["tool", "install"], ["tool", "upgrade"]):
        return tool, False, path
    # un valor suelto delante del verbo es de una opción (`npm --prefix web ci`)
    return tool, any(w in _VERBS.get(tool, ()) for w in words[:3]), path


def _home_like(path: str) -> bool:
    return path in ("/", "/root", "") or os.path.dirname(path) in ("/home", "/")


def _trusted_tool(path: str, tree: dict) -> bool:
    """Una herramienta lanzada por el guion de un paquete: ¿es la instalada, o un fichero con su nombre que trae el paquete?"""
    if not path.startswith("/"):
        return "/" not in path       # por su nombre, del PATH del guion: se comprueba el programa aparte
    if path.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")) or (not _home_like(tree["cwd"]) and path.startswith(tree["cwd"].rstrip("/") + "/")):
        return False
    return "/node_modules/" not in path.replace("/lib/node_modules/", "/", 1)


_PIP_DIR = re.compile(r"/pip-(?:install|req-build|wheel|modern-metadata)-[\w-]+(?:/([\w.-]+?)_[0-9a-f]{32})?(?:/|$)")
_UV_DIR = re.compile(r"/(?:sdists|builds)-v\d+/(?:.*/)?(?:pypi|index/[0-9a-f]+|url|git)/([\w.-]+)/([\w.+-]+)")
_GEM_DIR = re.compile(r"/gems/([\w.-]+)-(\d[\w.]*)(?:/|$)")
_CRATE_DIR = re.compile(r"/registry/src/[^/]+/([\w-]+)-(\d[\w.+-]*)(?:/|$)")
_VENDOR_DIR = re.compile(r"/vendor/([\w.-]+/[\w.-]+)(?:/|$)")
_NODE_DIR = re.compile(r"^.*/node_modules/((?:@[\w.-]+/)?[\w.-]+)(?:/|$)")


def package(tool: str, comm: str, env: dict, cwd: str) -> tuple[bool, str]:
    """(¿es código de un paquete?, «nombre versión» si se sabe) de un proceso que desciende de `tool`."""
    if tool in _NODE:
        if env.get("npm_lifecycle_event") in _INSTALL_EVENTS:
            name = env.get("npm_package_name") or ""
            m = None if name else _NODE_DIR.match(cwd + "/")
            return True, f"{name or (m.group(1) if m else '')} {env.get('npm_package_version') or ''}".strip()
        return False, ""
    if tool == "cargo":
        if comm.startswith("build-script") or comm == "rustc":
            return True, f"{env.get('CARGO_PKG_NAME') or ''} {env.get('CARGO_PKG_VERSION') or ''}".strip()
        return False, ""
    if tool in _PY:
        m = _UV_DIR.search(cwd)
        if m:
            return True, f"{m.group(1)} {m.group(2)}"
        m = _PIP_DIR.search(cwd + "/")
        return (True, m.group(1) or "") if m else (False, "")
    if tool in ("gem", "bundle"):
        m = _GEM_DIR.search(cwd + "/")
        return (True, f"{m.group(1)} {m.group(2)}") if m else (False, "")
    if tool == "composer":
        m = _VENDOR_DIR.search(cwd + "/")
        return (True, m.group(1)) if m else (False, "")
    return False, ""


def _boxed(pid: int) -> bool:
    """¿En un contenedor? Por su cgroup, o porque ve otros procesos y otro árbol de ficheros que este servidor."""
    from arx.modules import containers
    if containers.identify(_read(pid, "cgroup", 8192).decode("utf-8", "replace")):
        return True
    try:
        return all(os.readlink(f"{PROC}/{pid}/ns/{ns}") != os.readlink(f"{PROC}/self/ns/{ns}") for ns in ("pid", "mnt"))
    except OSError:
        return False


def _uid(pid: int) -> int | None:
    try:
        return os.stat(f"{PROC}/{pid}").st_uid
    except OSError:
        return None


def _active(t: dict, now: float) -> bool:
    """Con un `npm start` de un servicio no hay nada que mirar hasta que la herramienta marque algo como instalación."""
    return t["install"] or now - t["script_at"] < TAIL_S


def live() -> bool:
    now = time.time()
    return any(_active(t, now) for t in list(_trees.values()))


def observe_exec(pid: int, now: float | None = None, comm: str | None = None) -> None:
    """Del lector de netlink, en cada exec (el aviso de quién nació de quién ya se apuntó en `born`)."""
    comm = _comm(pid) if comm is None else comm
    if not comm:
        return
    rec = born.tag_of(pid) if _trees else None
    if rec is None:
        if _CANDIDATE.match(comm):
            _begin(pid, comm, time.time() if now is None else now)
        return
    if comm in _SYSTEM_PM:
        born.tag(pid, None)
        return
    if comm in _COMPILERS and (rec["script"] or rec["tree"]["install"]):
        born.tag(pid, {**rec, "comm": comm})
        return
    tree, new = rec["tree"], {**rec, "comm": comm}
    if _CANDIDATE.match(comm):
        got = classify(_argv(pid))
        if got and (not rec["script"] or (_trusted_tool(got[2], tree) and _real_program(pid, tree))):
            new.update(tool=got[0], script=False)      # la herramienta de dentro, con lo suyo; el paquete, el que la lanzó
            if got[1] and not tree["install"]:
                _begin(pid, comm, time.time() if now is None else now)
                return
            born.tag(pid, new)
            return
    if comm in ("curl", "wget"):
        named = _urls(_argv(pid))
    else:
        named = ()
    script, name = package(rec["tool"], comm, _env(pid) if rec["tool"] in (*_NODE, "cargo") else {}, _cwd(pid))
    if script:
        new.update(script=True, pkg=name or rec["pkg"])
        quiet = not _active(tree, time.time() if now is None else now)
        tree["script_at"] = time.time() if now is None else now
        if quiet:
            _arm()
    born.tag(pid, new)
    for host in named:               # una descarga puede durar menos que la lectura de sus conexiones
        connected(pid, host, time.time() if now is None else now, True)


def _urls(argv: list[str]) -> set[str]:
    """Los servidores que nombra una orden de curl o wget."""
    out = set()
    for a in argv[1:]:
        m = re.match(r"^(?:--url=)?(?:https?|ftp)://(?:[^/@\s]*@)?(\[[0-9a-fA-F:.]+\]|[\w.-]+)", a)
        if m:
            host = m.group(1).strip("[]").lower().rstrip(".")
            if _is_ip(host):
                if _outside(host):
                    out.add(host)
            elif "." in host:
                out.add(host)
    return out


def _real_program(pid: int, tree: dict) -> bool:
    try:
        return _trusted_tool(os.readlink(f"{PROC}/{pid}/exe"), tree)
    except OSError:
        return False


def _begin(pid: int, comm: str, now: float) -> None:
    got = classify(_argv(pid))
    if got is None or _boxed(pid):
        return
    with _lock:
        if len(_trees) >= TREES_MAX:
            _trees.pop(min(_trees, key=lambda k: (_active(_trees[k], now), _trees[k]["at"])))
        _next[0] += 1
        env = _env(pid)
        tree = {"id": _next[0], "tool": got[0], "install": got[1], "cwd": env.get("INIT_CWD") or _cwd(pid), "at": now, "root": pid, "script_at": 0.0,
                "end": None, "uid": _uid(pid), "ev": {}}
        _trees[tree["id"]] = tree
    born.tag(pid, {"tree": tree, "tool": got[0], "script": False, "pkg": "", "comm": comm})
    if got[1]:
        _arm()


def observe_exit(pid: int, now: float | None = None) -> None:
    if not _trees:
        return
    for t in list(_trees.values()):
        if t["root"] == pid and t["end"] is None:
            t["end"] = time.time() if now is None else now


def on_conn(uid: int | None, daddr: str, port: int) -> None:
    """De netnew, una conexión nueva hacia fuera. Solo se guarda si la cuenta tiene una instalación en marcha."""
    if not _trees or port == 53:
        return
    now = time.time()
    if any(_active(t, now) and (uid is None or t["uid"] in (uid, 0)) for t in list(_trees.values())):
        _conns.append((str(daddr), port, now))
        _poke()


# ── lo que hizo cada paquete ─────────────────────────────────────────────────
def family(path: str) -> str | None:
    return next((f for rx, f in _FAMILY if rx.search(path)), None)


def _through_links(path: str, before: float) -> str:
    """Adónde llega `path` por enlaces que ya estaban en ese momento, o "" si alguno es de después."""
    todo, at, jumps = [p for p in reversed(path.split("/")) if p], "", 0
    while todo:
        part = todo.pop()
        if part in (".", ".."):
            at = os.path.dirname(at).rstrip("/") if part == ".." else at
            continue
        try:
            st = os.lstat(f"{at}/{part}")
            if not stat.S_ISLNK(st.st_mode):
                at = f"{at}/{part}"
                continue
            jumps += 1
            if st.st_ctime > before or jumps > LINKS_MAX:
                return ""
            to = os.readlink(f"{at}/{part}")
        except OSError:
            return ""
        at = "" if to.startswith("/") else at
        todo += [p for p in reversed(to.split("/")) if p]
    return at


def _of_the_project(path: str, fam: str, cwd: str, since: float = 0.0) -> bool:
    """El .env y el .npmrc del proyecto, o del repositorio del que cuelga, son suyos. También el que comparten sus entregas, si el
    enlace estaba antes de empezar la instalación (`since`)."""
    if fam not in ("env", "npm") or not cwd:
        return False
    if path in {_through_links(f"{cwd}/{n}", since) for n in ((".env",) if fam == "env" else (".npmrc", ".yarnrc.yml"))}:
        return True
    d = os.path.dirname(path)
    if d == cwd:
        return True
    if _home_like(cwd):
        return False
    return d.startswith(cwd.rstrip("/") + "/") or (not _home_like(d) and cwd.startswith(d.rstrip("/") + "/"))


def _counts(rec: dict) -> bool:
    """Con `npm run` o `cargo run`, el programa del proyecto no es una instalación: solo lo que la herramienta marca."""
    return rec["tree"]["install"] or rec["script"]


def _evidence(rec: dict, kind: str, what: str, pid: int, now: float) -> None:
    with _lock:
        ev = rec["tree"]["ev"].setdefault(rec["pkg"], {"tool": rec["tree"]["tool"], "cred": {}, "start": {}, "dest": {}, "net": {}, "pid": pid,
                                                  "script": False})
        ev["script"] = ev["script"] or rec["script"]
        box = ev[kind]
        if what not in box and len(box) < EVIDENCE_MAX:
            box[what] = now
            ev["pid"], ev["comm"] = pid, rec["comm"]
        elif kind in ("net", "dest") and what in box:
            box[what] = now
        first = kind in ("cred", "start") and len(box) == 1 and box.get(what) == now
    _state["events"] += 1
    if first:
        from arx.modules import execwatch
        wake = execwatch._state.get("wake")
        if wake:
            wake("exec")


def opened(pid: int, path: str, now: float | None = None) -> bool:
    """Un proceso abrió una de las credenciales marcadas. ¿Cuenta?"""
    rec = born.tag_of(pid)
    fam = family(path)
    if rec is None or fam is None or not _counts(rec):
        return False
    own = set() if rec["script"] else _OWN.get(rec["tool"], set())
    own = own.union(*(fams for rx, fams in _HELPERS if rx.match(rec["comm"])))
    if fam in own or _of_the_project(path, fam, rec["tree"]["cwd"], rec["tree"]["at"]):
        return False
    _evidence(rec, "cred", path, pid, time.time() if now is None else now)
    return True


def _starts(d: str, name: str) -> bool:
    """¿Es un sitio de los que arrancan solos?"""
    if name.endswith((".swp", "~")) or name.startswith(".#"):
        return False
    names = _START_DIRS.get(d, False)
    if names is False:
        m = re.match(r"^(/root|/home/[^/]+)(/.*)?$", d)
        names = _HOME_DIRS.get(m.group(2) or "", False) if m else False
    return names is _ANY or (names is not False and name in names)


def wrote(pid: int, d: str, name: str, now: float | None = None) -> bool:
    rec = born.tag_of(pid)
    if rec is None or not _counts(rec) or not _starts(d, name):
        return False
    if name.startswith("tmp.") and "/cron" in d:      # el borrador de crontab(1), que luego cambia de nombre
        return False
    _evidence(rec, "start", f"{d}/{name}", pid, time.time() if now is None else now)
    return True


def usual(name: str) -> bool:
    return any(name == u or name.endswith("." + u) for u in USUAL)


def _later(fn, *args) -> None:
    """El aviso del fichero puede llegar antes que el de quién nació de quién: se mira un momento después."""
    _pending.append((time.monotonic(), fn, args))


def _settle(everything: bool = False) -> None:
    while _pending and (everything or time.monotonic() - _pending[0][0] >= SETTLE_S):
        _, fn, args = _pending.popleft()
        fn(*args)


def _outside(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip.split("%")[0]).is_global
    except ValueError:
        return False


def connected(pid: int, name: str, now: float, asked: bool = False) -> None:
    """`asked`: la orden misma decía el destino. Una dirección de la que no se vio el nombre no se sabe si es la de un
    registro: sola no se dice, y detrás de una credencial cuenta."""
    rec = born.tag_of(pid)
    if rec is None or not _counts(rec):
        return
    known = usual(name) or (_is_ip(name) and not asked)
    if rec["script"] or _is_ip(name):
        _evidence(rec, "net", name, pid, now)      # también lo habitual: solo pesa detrás de una credencial
    if not known:
        _evidence(rec, "dest", name, pid, now)


def _place(conns: set[tuple[str, int]]) -> dict[tuple[str, int], int]:
    """{(IP, puerto): proceso marcado que tiene ese socket}. Lo que falta ya no está, o es de otro."""
    from arx.modules import flowwatch
    inodes = {f"socket:[{s['inode']}]": (s.get("dst"), s.get("dport")) for s in flowwatch.dump_tcp(1.0, states=flowwatch.TCP_OPEN) or ()
              if s.get("inode") and (s.get("dst"), s.get("dport")) in conns}
    out: dict[tuple[str, int], int] = {}
    for pid in born.tagged() if inodes else ():
        try:
            for fd in os.listdir(f"{PROC}/{pid}/fd")[:1024]:
                to = inodes.get(os.readlink(f"{PROC}/{pid}/fd/{fd}"))
                if to:
                    out.setdefault(to, pid)
        except OSError:
            continue
    return out


def _drain_conns() -> None:
    """Lo que esperaba, de una vez: un solo volcado de sockets. Después se descansa según lo que costó, y lo que llegue entretanto va
    junto en el siguiente."""
    from arx.modules import beacon
    if not _conns or time.monotonic() < _worker["rest"]:
        return
    batch = [_conns.popleft() for _ in range(len(_conns))]
    batch = [c for c in batch if _outside(c[0])]
    if not batch:
        return
    began = time.monotonic()
    owner = _place({(ip, port) for ip, port, _at in batch})
    for ip, port, at in batch:
        pid = owner.get((ip, port))
        if pid is None:
            _state["unplaced"] += 1
            continue
        connected(pid, beacon._dest_name(ip), at)
    done = time.monotonic()
    _worker["rest"] = done + min(REST_MAX_S, (done - began) * REST)


# ── el hilo: solo mientras hay una instalación ───────────────────────────────
def _homes(suffixes) -> list[str]:
    return [h + s for h in ("/root", "/home/*") for s in suffixes]


def _secrets() -> list[str]:
    from arx.modules import filewatch
    return _some([*filewatch.sensitive_files(), *filewatch.matching((*_homes(_EXTRA), *_SITES), "depinstall._secrets")],
                 "depinstall._secrets")


def _start_places() -> list[str]:
    from arx.modules import filewatch
    out = sorted(d for d in _START_DIRS if os.path.isdir(d) and not os.path.islink(d))
    return _some([*out, *filewatch.matching(_homes((*_HOME_DIRS, *(w for w in _ON_THE_WAY if w))),
                                            "depinstall._start_places", stat.S_ISDIR)], "depinstall._start_places")


def _some(paths: list[str], where: str) -> list[str]:
    """Las que se pueden vigilar a la vez; si no caben todas, queda dicho."""
    from arx.modules import vitals
    out = list(dict.fromkeys(paths))
    if len(out) > PATHS_MAX:
        vitals.counted(where, OverflowError(f"{len(out)} > {PATHS_MAX}"))
    return out[:PATHS_MAX]


def _libc():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
    libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]
    libc.name_to_handle_at.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_int]
    return libc


def _handle(libc, path: str) -> bytes | None:
    buf, mnt = ctypes.create_string_buffer(8 + 128), ctypes.c_int(0)
    buf[0:4] = (128).to_bytes(4, "little")
    if libc.name_to_handle_at(AT_FDCWD, os.fsencode(path), buf, ctypes.byref(mnt), 0) != 0:
        return None
    return buf.raw[:8 + int.from_bytes(buf.raw[:4], "little")]


class _Groups:
    """Los dos grupos de aviso: quién abre una credencial, y quién crea algo donde se arranca solo."""

    def __init__(self) -> None:
        self.libc = _libc()
        flags = _CN_FAN["NOTIF"] | _CN_FAN["CLOEXEC"] | _CN_FAN["NONBLOCK"]
        self.files = self.libc.fanotify_init(flags, os.O_RDONLY | getattr(os, "O_LARGEFILE", 0) | os.O_CLOEXEC)
        self.dirs = self.libc.fanotify_init(flags | _CN_FAN["DFID_NAME"], os.O_RDONLY)
        self.by_handle: dict[bytes, str] = {}

    def mark(self) -> None:
        n = 0
        if self.files >= 0:
            for p in _secrets():
                n += self.libc.fanotify_mark(self.files, FAN_MARK_ADD, FAN_OPEN, AT_FDCWD, os.fsencode(p)) == 0
        _state["marks"] = n
        for d in _start_places():
            self.mark_dir(d)
        _state["dirs"] = len(self.by_handle)

    def mark_dir(self, d: str) -> None:
        if self.dirs < 0:                              # antes de 5.9: el fichero ya escrito, por su descriptor
            if self.files >= 0 and d not in self.by_handle.values() and self.libc.fanotify_mark(
                    self.files, FAN_MARK_ADD, FAN_CLOSE_WRITE | FAN_EVENT_ON_CHILD, AT_FDCWD, os.fsencode(d)) == 0:
                self.by_handle[os.fsencode(d)] = d
            return
        h = _handle(self.libc, d)
        if h and self.libc.fanotify_mark(self.dirs, FAN_MARK_ADD, FAN_CLOSE_WRITE | FAN_MOVED_TO | FAN_CREATE | FAN_EVENT_ON_CHILD | FAN_ONDIR,
                                         AT_FDCWD, os.fsencode(d)) == 0:
            self.by_handle[h] = d

    def read_files(self) -> None:
        from arx.modules import filewatch
        data, _ = fanfd.read(self.files)
        for mask, efd, pid in filewatch.parse(data):
            if efd < 0:
                continue
            try:
                path = os.readlink(f"/proc/self/fd/{efd}")
            except OSError:
                path = ""
            finally:
                os.close(efd)
            if mask & FAN_CLOSE_WRITE:
                _later(wrote, pid, *os.path.split(path), time.time())
            elif path:
                _later(opened, pid, path, time.time())

    def read_dirs(self) -> None:
        from arx.modules import ransomware
        for mask, pid, key, name in ransomware.parse_fid(os.read(self.dirs, 65536)):
            d = self.by_handle.get(key[8:]) if key else None
            if d is None or not name:
                continue
            name = os.fsdecode(name)
            if mask & FAN_ONDIR:
                self.new_dir(pid, d, name)
            else:
                _later(wrote, pid, d, name, time.time())

    def new_dir(self, pid: int, d: str, name: str) -> None:
        """Nació un directorio de camino a uno de los que arrancan solos: se marca, y lo que ya tenga es de quien lo creó."""
        full = f"{d}/{name}"
        m = re.match(r"^(?:/root|/home/[^/]+)(/.*)?$", d)
        if m is None or name not in _ON_THE_WAY.get(m.group(1) or "", ()):
            return
        self.mark_dir(full)
        try:
            with os.scandir(full) as it:
                inside = [(e.name, e.is_dir(follow_symlinks=False)) for _, e in zip(range(64), it, strict=False)]
        except OSError:
            return
        for n, is_dir in inside:
            if is_dir:
                self.new_dir(pid, full, n)
            else:
                _later(wrote, pid, full, n, time.time())

    def close(self) -> None:
        for fd in (self.files, self.dirs):
            if fd >= 0:
                os.close(fd)


def _poke() -> None:
    with _lock:                                        # el hilo la suelta con él antes de cerrarla
        p = _worker["pipe"]
        if p is not None:
            try:
                os.write(p[1], b"x")
            except OSError:                            # llena: ya tiene por qué despertar
                pass


def _arm() -> None:
    with _lock:
        _worker["remark"] = True
        if _worker["thread"] is None:
            try:
                r, w = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
            except (OSError, AttributeError):          # sin Linux no hay nada que mirar
                return
            t = threading.Thread(target=_work, args=((r, w),), name="arx-depinstall", daemon=True)
            _worker.update(thread=t, pipe=(r, w))
            try:
                t.start()
            except RuntimeError:
                _worker.update(thread=None, pipe=None)
                os.close(r)
                os.close(w)
            return
    _poke()


def expire(now: float) -> None:
    running = {r["tree"]["id"] for r in born.tagged().values() if r["script"]} if _trees else set()
    for k, t in list(_trees.items()):
        if t["end"] is None and _uid(t["root"]) is None:      # su salida no llegó
            t["end"] = now
        if k in running:
            t["script_at"] = now
        if t["end"] is None or now - t["end"] < TAIL_S:
            continue
        if k in running and now - t["at"] < TREE_MAX_S:
            continue
        with _lock:
            if t["ev"]:
                _done.append(t)
            _trees.pop(k, None)


_done: collections.deque = collections.deque(maxlen=TREES_MAX)


def _nap() -> int:
    """Milisegundos hasta lo próximo que hay que hacer si nadie avisa."""
    if _conns:
        return max(1, min(int(SETTLE_S * 1000), int((_worker["rest"] - time.monotonic()) * 1000) + 1))
    return int(SETTLE_S * 1000) if _pending else IDLE_MS


def _work(pipe: tuple[int, int]) -> None:
    from arx.modules import vitals
    groups = None
    try:
        groups = _Groups()
        _state["mode"] = "full" if groups.files >= 0 and groups.dirs >= 0 else "partial" if groups.files >= 0 else "unavailable"
        poll = select.poll()
        for fd in (pipe[0], groups.files, groups.dirs):
            if fd >= 0:
                poll.register(fd, select.POLLIN)
        checked = 0.0
        while True:
            try:
                if _worker["remark"]:
                    _worker["remark"] = False
                    groups.mark()
                for fd, _ev in poll.poll(_nap()):
                    try:
                        if fd == pipe[0]:
                            os.read(fd, 4096)
                        elif fd == groups.files:
                            groups.read_files()
                        else:
                            groups.read_dirs()
                    except BlockingIOError:
                        continue
                _settle()
                _drain_conns()
                now = time.time()
                if now - checked >= 20 or now < checked:
                    checked = now
                    expire(now)
                    with _lock:
                        if not live() and not _worker["remark"] and not _pending:
                            _worker.update(thread=None, pipe=None)
                            return
            except Exception as err:  # noqa: BLE001 - se cuenta, y la instalación que está en marcha se sigue mirando
                vitals.swallowed("depinstall._work", err)
                _state["errors"] += 1
                time.sleep(1)
    except Exception as err:  # noqa: BLE001 - lo que falle aquí se cuenta y se vuelve a intentar con la instalación siguiente
        vitals.swallowed("depinstall._work", err)
        _state["errors"] += 1
        with _lock:
            _worker.update(thread=None, pipe=None)
    finally:
        _state["mode"] = "off"
        if groups is not None:
            groups.close()
        os.close(pipe[0])
        os.close(pipe[1])


def status() -> dict:
    return {**_state, "installs": len(_trees)}


# ── qué se dice ──────────────────────────────────────────────────────────────
def _show(text: str, limit: int) -> str:
    return printable(text)[:limit]


def _list(paths) -> str:
    paths = [_show(p, 120) for p in paths]
    more = len(paths) - LINK_NAMES
    return ", ".join(paths[:LINK_NAMES]) + (f" (+{more})" if more > 0 else "")


def _to_its_cloud(tree: dict, ev: dict, fams: dict[str, str], first: float, now: float) -> tuple[set[str], bool]:
    """(las credenciales de una nube con las que la herramienta entró en el registro de paquetes de esa nube, ¿falta verlo?). Solo si las
    leyó la herramienta y no el código de un paquete, y si no fue a ningún otro sitio."""
    mine = {f for f in fams if f in _CLOUDS}
    if ev.get("script") or not mine:
        return set(), False
    there = {d for d, at in {**ev["net"], **ev["dest"]}.items() if at >= first - CHAIN_SLACK_S and not _registry(d)}
    if not all(any(_CLOUDS[f][1].search(d) for f in mine) for d in there):
        return set(), False
    used = {f for f in mine if any(_CLOUDS[f][0].search(d) for d in there)}
    return used, used != mine and tree["end"] is None and now - first < TAIL_S


def judge(tree: dict, pkg: str, ev: dict, known: set[str], now: float | None = None) -> tuple[list[dict], set[str]]:
    """(hallazgos, destinos que se aprenden) de lo que hizo un paquete en una instalación."""
    tool, name = ev["tool"], pkg.split(" ")[0]
    ctx = f"{tool}|{name}"
    fams: dict[str, str] = {}
    for p in sorted(ev["cred"]):
        if f"{ctx}|{family(p)}" not in known:
            fams.setdefault(family(p) or "?", p)
    start = [p for p in sorted(ev["start"]) if f"{ctx}|{p}" not in known]
    odd = {d for d in ev["dest"] if f"dest|{tool}|{_dest_key(d)}" not in known}
    first = min((ev["cred"][p] for p in ev["cred"] if family(p) in fams), default=None)
    if first is not None:
        used, wait = _to_its_cloud(tree, ev, fams, first, time.time() if now is None else now)
        fams = {f: p for f, p in fams.items() if f not in used and not (wait and f in _CLOUDS)}
        first = min((ev["cred"][p] for p in ev["cred"] if family(p) in fams), default=None)
    # el registro de la herramienta no; cualquier otro sitio detrás de una credencial, sí, aunque sea de los habituales. De la herramienta
    # misma no se sabe si una dirección sin nombre es la de su registro
    after = sorted(d for d, at in {**ev["net"], **ev["dest"]}.items() if first is not None and at >= first - CHAIN_SLACK_S
                   and not _registry(d) and (ev.get("script") or d in ev["dest"]))
    target = {"pid": ev.get("pid"), "tool": tool, "package": _show(pkg, 120), "project": _show(tree["cwd"], 200)}
    who = tr("the package {pkg}, in an install with {tool}", pkg=_show(pkg, 120), tool=tool) if pkg else tr(
        "a program started by an install with {tool}", tool=tool)
    where = tr(" (project {dir})", dir=_show(tree["cwd"], 200)) if tree["cwd"] else ""
    out: list[dict] = []
    if fams:
        high = len(fams) >= 2 or bool(start) or bool(after)
        detail = tr("{who}{where} read credentials that are not the project's: {files}", who=who, where=where, files=_list(
            p for p in sorted(ev["cred"]) if family(p) in fams))
        if start:
            detail += tr(", and left something that starts by itself: {files}", files=_list(start))
        if after:
            detail += tr(", and then connected to {dest}", dest=_list(after))
        item = " + ".join(f"{ctx}|{x}" for x in [*sorted(fams), *start])
        out.append({"sev": "high" if high else "med", "kind": "dep_install_secrets", "set": SET, "item": item, "detail": detail,
                    "why": tr("installing dependencies runs their code with the account that installs them, and none of it needs "
                              "those files: a package that reads them can be a hijacked one"),
                    "target": {**target, "path": fams[sorted(fams)[0]]},
                    "fp_key": f"dep_install_secrets|{item}|{'+' if after else ''}"})
    elif start:
        item = " + ".join(f"{ctx}|{p}" for p in start)
        out.append({"sev": "high" if odd else "med", "kind": "dep_install_persist", "set": SET, "item": item,
                    "detail": tr("{who}{where} left something that starts by itself: {files}", who=who, where=where, files=_list(start)) + (
                        tr(", and connected to {dest}", dest=_list(sorted(odd))) if odd else ""),
                    "why": tr("a dependency is used by the project that asks for it; it has no reason to start with the server or with "
                              "a login"),
                    "target": {**target, "path": start[0]}, "fp_key": f"dep_install_persist|{item}|{'+' if odd else ''}"})
    learn = {f"dest|{tool}|{_dest_key(d)}" for d in odd}
    if odd and not out:
        item = " + ".join(sorted(learn))
        out.append({"sev": "low", "kind": "dep_install_dest", "set": SET, "item": item,
                    "detail": tr("{who}{where} connected to a destination that {tool} did not use here: {dest}", who=who, where=where,
                                 tool=tool, dest=_list(sorted(odd))),
                    "why": tr("some packages download their binaries when they are installed; it is said once and becomes known"),
                    "target": {**target, "dest": sorted(odd)[0]}, "fp_key": f"dep_install_dest|{item}"})
    return out, learn


def joined(evs: dict) -> dict:
    """Un proceso que vivió menos que la lectura de su entorno no dice de qué paquete es: si en la instalación solo
    otro hizo algo, lo suyo va con él."""
    if "" not in evs or len(evs) != 2:
        return evs
    name = next(p for p in evs if p)
    ours, loose = evs[name], evs[""]
    return {name: {**ours, "script": ours.get("script") or loose.get("script"), **{k: {**loose[k], **ours[k]} for k in ("cred", "start", "dest", "net")}}}


def _dest_key(dest: str) -> str:
    """Sin nombre, la dirección de un reparto cambia cada vez: se aprende que esa herramienta va a direcciones sueltas."""
    return "ip" if _is_ip(dest) else dest


def _is_ip(x: str) -> bool:
    try:
        ipaddress.ip_address(x.split("%")[0])
        return True
    except ValueError:
        return False


_REGISTRIES = USUAL[:USUAL.index("github.com")]


# {nube: (sus registros de paquetes, y además lo que se le pregunta para entrar en ellos)}
# CodeArtifact manda a buscar cada paquete a un cubo de S3 suyo, uno por región (la tabla de su guía, «Create the Amazon S3 gateway
# endpoint»). El par entero: un cubo con ese nombre y otra cuenta es de cualquiera
_AWS_ASSETS = {
    "us-east-1": "193858265520", "us-east-2": "250872398865", "us-west-2": "787052242323", "eu-west-1": "438097961670",
    "eu-west-2": "247805302724", "eu-west-3": "762466490029", "eu-north-1": "611884512288", "eu-south-1": "484130244270",
    "eu-central-1": "769407342218", "ap-northeast-1": "660291247815", "ap-southeast-1": "421485864821",
    "ap-southeast-2": "860415559748", "ap-south-1": "681137435769",
}
_CLOUDS = {
    "gcp": (re.compile(r"(^|\.)pkg\.dev$"), re.compile(r"(^|\.)pkg\.dev$|^(?:oauth2|sts|iamcredentials|artifactregistry)\.googleapis\.com$")),
    "aws": (re.compile(r"\.d\.codeartifact\.[a-z0-9-]+\.amazonaws\.com$"),
            re.compile(r"\.d\.codeartifact\.[a-z0-9-]+\.amazonaws\.com$|^(?:(?:codeartifact|sts|sso|oidc|portal\.sso)\.[a-z0-9-]+|sts)\.amazonaws\.com$|^(?:"
                       + "|".join(rf"assets-{n}-{r}\.s3\.{r}" for r, n in _AWS_ASSETS.items()) + r")\.amazonaws\.com$")),
}


def _registry(name: str) -> bool:
    return any(name == u or name.endswith("." + u) for u in _REGISTRIES)


def sweep(base: dict, sets: dict) -> list[dict]:
    from arx.modules import baseline
    stored = sets.get(SET)
    if stored is None:
        baseline.adopt_items(SET, [])
    known, out, learn = set(stored or ()), [], set()
    if _trees and _worker["thread"] is None:
        expire(time.time())
    learning = not (base.get("meta") or {}).get("sealed")
    with _lock:
        work = [(t, pkg, ev) for t in [*_done, *_trees.values()] for pkg, ev in joined(
            {p: {k: (dict(v) if isinstance(v, dict) else v) for k, v in e.items()} for p, e in t["ev"].items()}).items()]
        _done.clear()
    for tree, pkg, ev in work:
        found, new = judge(tree, pkg, ev, known)
        learn |= new
        out += [f for f in found if not (learning and f["kind"] == "dep_install_dest")]
    if learn - known:
        baseline.update_items(SET, add=sorted(learn - known), remove=[])
    return out
