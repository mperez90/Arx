"""0.1.3 · Qué contiene lo que arranca el servidor: el initrd, el núcleo, GRUB y la partición EFI.

Todo eso corre antes que Arx, y no lo comprueba nadie más: `dpkg -V` mira los paquetes instalados, no la copia que quedó
dentro de un initrd. Aquí se abre cada imagen y se compara cada fichero con el del paquete que lo puso (sus resúmenes,
con la base que sella `pkgseal`). Lo que genera la herramienta que hace el initrd (listas de módulos, órdenes, la caché
de bibliotecas) se reconoce por su forma. Lo que es del administrador (un gancho, dropbear con sus claves, cryptsetup,
un módulo de DKMS) se aprende la primera vez y no se vuelve a preguntar por ello.

Aquí se mira y se dice de quién es cada cosa; `bootcheck` decide cuándo se mira, lo sella y juzga los cambios. Este módulo
corre en un proceso aparte, dentro del slice de mantenimiento.

`scan` no sabe si lee el sistema en marcha o el disco de otro desde el rescate: recibe una raíz (`Tree`), y `arx
verify-disk` le pasa la suya."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import stat as stat_
import subprocess
import sys
import tempfile

from arx import runcmd
from arx.modules import bootimg

ESP_DIRS = ("/boot/efi", "/efi")
ESP_FILES_MAX = 2000
SMALL_MAX = 64 * 1024 * 1024
IMAGE_MAX = 512 * 1024 * 1024          # una imagen unificada lleva el núcleo y el initrd
SHOWN = 12
SOURCES = ("/etc/initramfs-tools", "/etc/dropbear", "/etc/dropbear-initramfs", "/etc/dracut.conf.d",
           "/usr/share/initramfs-tools", "/usr/lib/dracut/modules.d", "/usr/local/bin", "/usr/local/sbin",
           "/usr/local/lib", "/etc/systemd", "/etc/udev", "/etc/modprobe.d")
SOURCES_MAX = 6000
OSSL_MAX = 4 * 1024 * 1024             # lo que puede ocupar un openssl.cnf con todo lo que incluye y repite


# ---- la raíz que se mira -----------------------------------------------------------------------------------------------

class Tree:
    """El sistema en marcha, o uno montado bajo `prefix` (sus enlaces no salen de ahí)."""

    def __init__(self, prefix: str = ""):
        self.prefix = prefix.rstrip("/")

    def real(self, path: str, follow: bool = True) -> str:
        if not self.prefix:
            return path
        todo, done, links = [p for p in path.split("/") if p], [], 0
        while todo:
            part = todo.pop(0)
            if part == ".":
                continue
            if part == "..":
                done = done[:-1]
                continue
            here = self.prefix + "/" + "/".join([*done, part])
            if todo or follow:
                try:
                    target = os.readlink(here)
                except OSError:
                    target = None
                if target is not None:
                    links += 1
                    if links > 40:
                        raise OSError("too many links")
                    if target.startswith("/"):
                        done = []
                    todo = [p for p in target.split("/") if p] + todo
                    continue
            done.append(part)
        return self.prefix + "/" + "/".join(done)

    def st(self, path: str, follow: bool = True):
        try:
            return os.stat(self.real(path, follow), follow_symlinks=follow and not self.prefix)
        except (OSError, ValueError):
            return None

    def open(self, path: str):
        return open(self.real(path), "rb", buffering=0)

    def read(self, path: str, limit: int = SMALL_MAX) -> bytes | None:
        try:
            fd = os.open(self.real(path), os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
            with os.fdopen(fd, "rb") as fh:
                if not stat_.S_ISREG(os.fstat(fd).st_mode):
                    return None
                data = fh.read(limit + 1)
        except (OSError, ValueError):
            return None
        return data if len(data) <= limit else None

    def names(self, path: str) -> list[str]:
        try:
            return sorted(os.listdir(self.real(path)))
        except (OSError, ValueError):
            return []

    def link(self, path: str) -> str | None:
        try:
            return os.readlink(self.real(path, follow=False))
        except bootimg.DAMAGED:
            return None

    def rpmdb(self):
        """Las cabeceras de la base de rpm, una a una; None si no hay."""
        from arx.modules import rpmdb
        path = next((d for d in (f"{d}/{rpmdb.DB_NAME}" for d in rpmdb.DB_DIRS) if self.st(d)), None)
        return None if path is None else rpm_rows(self.real(path))

    @contextlib.contextmanager
    def folder(self, path: str):
        """Esa carpeta, donde la pueda abrir un programa de este sistema."""
        yield self.real(path)

    def files(self, top: str, limit: int) -> list[str]:
        """Los ficheros normales bajo `top`, sin seguir enlaces."""
        out, todo = [], [top.rstrip("/")]
        while todo and len(out) < limit:
            here = todo.pop()
            for name in self.names(here):
                st = self.st(f"{here}/{name}", follow=False)
                if st is None:
                    continue
                if stat_.S_ISDIR(st.st_mode):
                    todo.append(f"{here}/{name}")
                elif stat_.S_ISREG(st.st_mode):
                    out.append(f"{here}/{name}")
        return sorted(out)


def rpm_rows(path: str):
    from arx.modules import rpmdb
    con = rpmdb._connect(path)
    try:
        for (blob,) in con.execute("SELECT blob FROM Packages"):
            try:
                yield rpmdb.Header(blob)
            except (rpmdb.HeaderError, ValueError):
                continue
    finally:
        con.close()


def _sig(st) -> str:
    return f"{st.st_size}:{st.st_mtime_ns}:{st.st_ctime_ns}"


# ---- qué se mira -------------------------------------------------------------------------------------------------------

_INITRD = re.compile(r"^(initrd|initramfs)([.-].*)?$")
_KERNEL = re.compile(r"^(vmlinuz|vmlinux|linux|bzImage|Image)([.-].*)?$")
_BACKUP = re.compile(r"(\.(old|bak|dpkg-(old|new|tmp|bak)|new|sha\d*|hmac|sig|asc)|~)$")
_GRUB_LOAD = re.compile(rb"^\s*(linux|linuxefi|linux16|initrd|initrdefi|initrd16|chainloader|module2?|multiboot2?)\s+(.+)$",
                        re.M)
_BLS_LOAD = re.compile(rb"^\s*(linux|initrd|efi)\s+(\S+)\s*$", re.M)


def boot_set(tree: Tree, without: tuple = ()) -> dict[str, dict]:
    """{ruta: {"t": clase, "sig": …}}: initrds, núcleos, lo de la partición EFI, la configuración de GRUB y sus módulos.
    Solo `stat` y los ficheros de configuración, que son pequeños."""
    out: dict[str, dict] = {}

    def away(path: str) -> bool:
        return any(path == d or path.startswith(d + "/") for d in without)

    def names(folder: str) -> list[str]:
        return [] if away(folder) else tree.names(folder)

    def add(path: str, kind: str) -> None:
        st = tree.st(path)
        if st is not None and stat_.S_ISREG(st.st_mode) and st.st_size and path not in out:
            out[path] = {"t": kind, "sig": _sig(st), "at": max(st.st_mtime, st.st_ctime), "m": st.st_mtime}

    cited: set[str] = set()
    for cfg in ("/boot/grub/grub.cfg", "/boot/grub2/grub.cfg"):
        data = None if away(cfg) else tree.read(cfg, 8 * 1024 * 1024)
        if data is not None:
            add(cfg, "grubcfg")
            for _cmd, args in _GRUB_LOAD.findall(data):
                cited.update(_cited(args.split()))
    tops = [d for d in ("/boot", *ESP_DIRS) if names(d)]
    for top in tops:
        for name in names(f"{top}/loader/entries"):
            if name.endswith(".conf"):
                for _cmd, arg in _BLS_LOAD.findall(tree.read(f"{top}/loader/entries/{name}", 1 << 20) or b""):
                    cited.update(_cited([arg]))
    for path in sorted(cited):
        for full in (path, "/boot" + path, *(d + path for d in ESP_DIRS)):
            if not away(full) and (st := tree.st(full)) is not None and stat_.S_ISREG(st.st_mode):
                base = full.rsplit("/", 1)[-1]
                add(full, "efi" if base.lower().endswith(".efi") else
                    "initrd" if _INITRD.match(base) or "init" in base or "ucode" in base else "kernel")
                break
    for folder in ("/boot", *(f"/boot/{n}" for n in names("/boot") if re.fullmatch(r"[0-9a-f]{32}", n))):
        subs = [folder] if folder == "/boot" else [f"{folder}/{n}" for n in names(folder)]
        for sub in subs:
            for name in names(sub):
                if _BACKUP.search(name) or "kdump" in name or name.startswith("."):
                    continue
                full = f"{sub}/{name}"
                if tree.link(full) is not None:
                    continue
                if _INITRD.match(name):
                    add(full, "initrd")
                elif _KERNEL.match(name):
                    add(full, "kernel")
    for top in ESP_DIRS:
        if names(top):
            for full in tree.files(top, ESP_FILES_MAX) if names(top) else ():
                low = full.lower()
                if low.endswith(".efi") or full.rsplit("/", 1)[-1] == "grubenv":
                    if low.endswith(".efi"):
                        add(full, "efi")
                elif low.endswith("grub.cfg"):
                    add(full, "espcfg")
                elif _INITRD.match(full.rsplit("/", 1)[-1]):
                    add(full, "initrd")
                elif _KERNEL.match(full.rsplit("/", 1)[-1]):
                    add(full, "kernel")
    for top in ("/boot/grub", "/boot/grub2"):
        for name in names(top):
            if re.fullmatch(r"[a-z0-9_]+-(efi|pc|xen|ieee1275|emu|coreboot|multiboot|qemu)", name):
                sigs, at, m = [], 0.0, 0.0
                for f in names(f"{top}/{name}"):
                    st = tree.st(f"{top}/{name}/{f}")
                    if st is not None and stat_.S_ISREG(st.st_mode):
                        if f.endswith(".efi"):
                            add(f"{top}/{name}/{f}", "efi")
                            continue
                        sigs.append(f"{f}:{_sig(st)}")
                        at, m = max(at, st.st_mtime, st.st_ctime), max(m, st.st_mtime)
                if sigs:
                    out[f"{top}/{name}"] = {"t": "grubdir", "at": at, "m": m,
                                            "sig": hashlib.sha256("\n".join(sigs).encode("utf-8", "surrogateescape")).hexdigest()[:32]}
    return out


def _cited(words: list[bytes]) -> list[str]:
    out = []
    for w in words:
        text = os.fsdecode(w.strip(b"\"'"))
        text = re.sub(r"^\([^)]*\)", "", re.sub(r"^\$\{?root\}?|^\(\$root\)", "", text))
        if text.startswith("/") and "$" not in text and len(text) < 1024:
            out.append("/" + bootimg.clean(text))
    return out


# ---- qué dicen los paquetes ----------------------------------------------------------------------------------------------

_TOPS = ("bin", "sbin", "lib", "lib32", "lib64", "libx32")
_SONAME = re.compile(rb"^(.+?\.so\.\d+|lib[\w+.-]+?-(?=\d[\w.+~^-]*\.so$))")     # libz.so.1, libsystemd-shared-257.so


def canon(path: str) -> str:
    """La misma ruta para /bin/x, /usr/bin/x y /usr/sbin/x: los sistemas y las imágenes no las unen igual."""
    p = path.strip("/")
    if p.split("/", 1)[0] in _TOPS:
        p = "usr/" + p
    return "usr/bin/" + p[9:] if p.startswith("usr/sbin/") else p


class Index:
    """Lo que dicen los paquetes de unos resúmenes y unas rutas: una sola pasada por su base."""

    def __init__(self, tree: Tree, digests: set[str], paths: set[str], bases: set[str]):
        self.tree = tree
        self.digest: dict[str, list[tuple[str, str]]] = {}
        self.path: dict[str, tuple[str, str, str]] = {}      # ruta canónica -> (ruta, resumen, paquete)
        self.base: dict[str, list[tuple[str, str, str]]] = {}
        self.conf: set[str] = set()                          # rutas canónicas que el paquete da para editarlas
        self.family: dict[str, str] = {}                     # raíz del soname -> paquete
        self._time: dict[str, float] = {}
        self._digests = {d.encode("ascii") for d in digests}
        self._paths, self._bases = paths, {os.fsencode(b) for b in bases}
        self._names = {os.fsencode(p.rsplit("/", 1)[-1]) for p in paths}
        self._roots = {m.group(1) for n in self._names if (m := _SONAME.match(n))}
        self.known = False
        self.dictated = _dictated(tree)
        self.cuts = _cuts(tree)
        for hook in {*(d[0] for d in self.dictated.values()), *(c[0] for cuts in self.cuts.values() for c in cuts)}:
            self._names.add(os.fsencode(hook.rsplit("/", 1)[-1]))
            self._paths = self._paths | {canon(hook)}
        rows = tree.rpmdb()
        if rows is not None:
            self._rpm(rows)
        if tree.names("/var/lib/dpkg/info"):
            self._dpkg()

    def _add(self, path: bytes, digest: bytes, pkg: str, conf: bool = False) -> None:
        base = path.rsplit(b"/", 1)[-1]
        hit = digest in self._digests
        if hit or base in self._names or base in self._bases:
            text = "/" + os.fsdecode(path).lstrip("/")
            dig = digest.decode("latin-1")
            if hit and len(self.digest.setdefault(dig, [])) < 64:
                self.digest[dig].append((text, pkg))
            if canon(text) in self._paths:
                self.path[canon(text)] = (text, dig, pkg)
                if conf:
                    self.conf.add(canon(text))
            if base in self._bases:
                self.base.setdefault(os.fsdecode(base), []).append((text, dig, pkg))
        if b".so" in base and (m := _SONAME.match(base)) and m.group(1) in self._roots:
            self.family[os.fsdecode(m.group(1))] = pkg

    def _dpkg(self) -> None:
        for name in self.tree.names("/var/lib/dpkg/info"):
            if name.endswith(".md5sums"):
                self.known = True
                for line in (self.tree.read(f"/var/lib/dpkg/info/{name}") or b"").split(b"\n"):
                    if len(line) > 34:
                        self._add(line[34:], line[:32], name[:-8])
        pkg, conf = "", False
        for line in (self.tree.read("/var/lib/dpkg/status", 256 * 1024 * 1024) or b"").split(b"\n"):
            if line.startswith(b"Package: "):
                pkg, conf = line[9:].decode("utf-8", "replace"), False
            elif line.startswith(b"Conffiles:"):
                conf = True
            elif conf and line.startswith(b" /"):
                parts = line.strip().split(b" ")
                if len(parts) >= 2 and len(parts[1]) == 32:
                    self._add(parts[0], parts[1], pkg, True)
            elif not line.startswith(b" "):
                conf = False

    def _rpm(self, rows) -> None:
        for h in rows:
            try:
                files, pkg = h.files(), h.name
                if h.digest_algo() not in ("md5", "sha256"):
                    continue
                self._time[pkg] = max(self._time.get(pkg, 0.0), float(h.int("INSTALLTIME") or 0))
            except (ValueError, TypeError, KeyError):
                continue
            self.known = True
            for f in files:
                if f.digest and stat_.S_ISREG(f.mode):
                    self._add(os.fsencode(f.path), f.digest.encode("ascii"), pkg, bool(f.flags & 1))

    def installed(self, pkg: str) -> float:
        if pkg not in self._time:
            t = 0.0
            for name in (pkg, *(f"{pkg}:{a}" for a in ("amd64", "arm64", "i386", "armhf"))):
                if (st := self.tree.st(f"/var/lib/dpkg/info/{name}.list")) is not None:
                    t = st.st_mtime
                    break
            self._time[pkg] = t
        return self._time[pkg]


# ---- lo que genera la herramienta que hace la imagen --------------------------------------------------------------------

_ASSIGN = re.compile(r"""^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=("[^"$`\\]*"|'[^']*'|[^\s$`;&|<>()"'\\]*)\s*$""")
_NEVER_SET = re.compile(r"^(PATH|IFS|ENV|BASH_ENV|SHELLOPTS|PS4|init|LD_.*|PYTHON.*)$")
_ORDER = re.compile(r'^(/scripts/[\w./+-]+ "\$@"|\[ -e /conf/param\.conf \] && \. /conf/param\.conf)$')
_MODLIST = re.compile(r"^(#.*|alias .*|softdep .*|weakdep .*|[\w./+-]+\.ko[\w.]*:.*|[\w./+,-]+|[\w-]+ [\w./:-]+ [bc]\d+:\d+)$")
_HARMLESS_PROBE = re.compile(r"^\s*(#.*|blacklist\s.*|options\s.*|alias\s.*|softdep\s.*|weakdep\s.*|)$")
_LOCKED = re.compile(r"^[^:]+:(\*|!|!!|!\*|!unprovisioned|x)?:")


# lo que `setupcon --setup-dir` deja para el initrd (así lo pide dracut en Debian y Ubuntu): su cabecera, una orden de consola por
# línea, con cada argumento entre comillas y los ficheros en /etc/console-setup, y su final
_SETUPCON = (["#!/bin/sh", "# A micro-version of setupcon with static configuration."],
             ["mkdir /run/console-setup", ">/run/console-setup/keymap_loaded", "exit 0", ""])
_CONSOLE = re.compile(r"(kbd_mode|loadkeys|setfont|stty|fbset|printf|consolechars|charset)"
                      r"( '((?!/)[^']*|/etc/console-setup/[\w.+-]+|/dev/(vc/)?\w+)'| [<>] '/dev/(vc/)?\w+')* *")


def _lines(data: bytes) -> list[str]:
    return data.decode("utf-8", "replace").split("\n")


def _assigns(data: bytes) -> bool:
    for line in _lines(data):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = _ASSIGN.match(line)
        if not m or _NEVER_SET.match(m.group(1)):
            return False
    return True


_OSSL_WORD = re.compile(r"""\\(.)|(["'])((?:\\.|(?!\2).)*)(?:\2|$)|\$(?:\{([^}]*)\}|\(([^)]*)\)|((?:\w+::)?\w+))|(\#.*)|(.)""", re.S)
_OSSL_ESC = {"n": "\n", "r": "\r", "t": "\t", "b": "\b"}


def _ossl_conf(data: bytes, read, names, out: dict | None = None, section: str = "default", depth: int = 0,
               left: list[int] | None = None):
    """Un openssl.cnf como lo lee OpenSSL: {(sección, nombre): valor}, con sus `.include` y sus variables puestos.
    ValueError si crece más de OSSL_MAX."""
    out, left = {} if out is None else out, left or [OSSL_MAX]

    def spend(n: int) -> None:
        left[0] -= n
        if left[0] < 0:
            raise ValueError("an openssl.cnf grows too large")
    spend(len(data) + 1024)

    def plain(text: str) -> str:
        return re.sub(r"\\(.)", lambda e: _OSSL_ESC.get(e.group(1), e.group(1)), text, flags=re.S)

    def value(text: str) -> str:
        done = []                                      # lo de dentro de comillas o escapado no se recorta
        for m in _OSSL_WORD.finditer(text.strip()):
            var = m.group(4) or m.group(5) or m.group(6)
            if m.group(7) is not None:
                while done and done[-1] in (" ", "\t"):
                    done.pop()
                break
            if var is not None:
                sec, _, name = var.rpartition("::")
                spend(len(out.get((sec or section, name)) or out.get(("default", name)) or ""))
                done.append(out.get((sec or section, name), out.get(("default", name), "") if not sec else ""))
            elif m.group(2) is not None:
                done.append(plain(m.group(3)))
            else:
                done.append(plain(m.group()))
        return "".join(done)
    for line in re.sub(r"\\\r?\n", "", data.decode("utf-8", "replace")).split("\n"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if m := re.match(r"\.include\s*(?:=\s*|\s)(.+)$", line):
            path = value(m.group(1))
            inside = names(path)
            for f in [f"{path}/{n}" for n in sorted(inside) if n.endswith((".cnf", ".conf"))] if inside else [path]:
                if depth < 8 and (more := read(f)) is not None:
                    section = _ossl_conf(more, read, names, out, section, depth + 1, left)[1]
        elif m := re.match(r"\[\s*([^\]]*?)\s*\]", line):
            section = m.group(1)
        elif "=" in line and not line.startswith("."):
            name, _, text = line.partition("=")
            sec, _, name = name.strip().rpartition("::")
            out[(sec or section, name)] = value(text)
    return out, section


def _ossl_flat(tree: Tree, m) -> bool | None:
    """dracut mete el openssl.cnf del servidor en un solo fichero (ossl-config): ¿dice lo mismo que el de aquí?
    None: no es uno de esos."""
    if not m.data or not (at := re.match(rb"# This configuration file was lin\w+ and expanded from (/[\w./-]+)\n", m.data)):
        return None
    live = tree.read(os.fsdecode(at.group(1)))
    try:
        return live is not None and _ossl_conf(live, tree.read, tree.names)[0] == \
            _ossl_conf(m.data, lambda _p: None, lambda _p: [])[0]
    except ValueError:
        return False


def generated(path: str, data: bytes | None, live) -> bool:
    """¿Es de lo que escribe la propia herramienta (initramfs-tools, dracut), y dice solo lo que ella pone? `live(ruta)`:
    el contenido de un fichero del sistema."""
    if data is None:
        return False
    if not data:
        return True
    base = path.rsplit("/", 1)[-1]
    if base == "early_cpio":
        return data.strip() == b"1"
    if re.fullmatch(r"scripts/[\w-]+/ORDER", path):
        return all(not ln or _ORDER.match(ln) for ln in _lines(data))
    if re.fullmatch(r"(conf/(arch|initramfs|param)\.conf|conf/conf\.d/[\w.+-]+|etc/conf\.d/[\w.+-]+)", path):
        return _assigns(data)
    if re.fullmatch(r"(usr/)?lib/modules/[^/]+/modules\.[\w.]+", path):
        if base.endswith(".bin"):
            return data[:4] == b"\xb0\x07\xf4\x57"
        return all(not ln or _MODLIST.match(ln) for ln in _lines(data))
    if path == "conf/modules":
        # «módulo opciones»: initramfs-tools deja un espacio detrás del que no lleva opciones
        conf = {" ".join(ln.split()) for ln in _lines(live("/etc/initramfs-tools/modules") or b"")}
        return all(_MODLIST.match(ln) or re.match(r"^([\w-]+( [\w.=,:-]+)*)?$", ln.strip()) or " ".join(ln.split()) in conf
                   for ln in _lines(data))
    if re.fullmatch(r"(etc|(usr/)?lib)/modprobe\.d/[\w.+-]+", path):
        return all(_HARMLESS_PROBE.match(ln) for ln in _lines(data))
    if path in ("bin/setupcon", "usr/bin/setupcon"):
        got, (head, tail) = _lines(data), _SETUPCON
        return got[:2] == head and got[-4:] == tail and all(_CONSOLE.fullmatch(ln) for ln in got[2:-4])
    if path == "etc/ld.so.cache":
        return data.startswith((b"ld.so-1.7.0", b"glibc-ld.so.cache1.1"))
    if path in ("etc/initrd-release", "usr/lib/initrd-release", "etc/os-release", "usr/lib/os-release"):
        return all(not ln or re.match(r"^[A-Z_0-9]+=", ln) for ln in _lines(data))
    if path in ("etc/passwd", "etc/shadow", "etc/group", "etc/gshadow"):
        return _accounts(path, data, live)
    if re.fullmatch(r"(usr/)?lib/dracut/[\w.-]+", path) and not base.endswith(".sh"):
        return all(re.fullmatch(r"[\w ./:=+,@'\"~%-]*", ln) for ln in _lines(data))
    if re.fullmatch(r"etc/cmdline\.d/[\w.+-]+\.conf", path):
        return not re.search(rb"\b(init|rdinit|rd\.break|systemd\.(debug-shell|unit|wants|run))\b", data)
    if re.fullmatch(r"(var/)?(usr/)?lib/dracut/hooks/emergency/80-[\w\\.-]+\.sh", path):
        return all(re.fullmatch(r"(\[ -e \S+ \] \|\| )?warn \"[^\"$`]*\"|", ln) for ln in _lines(data))
    if re.fullmatch(r"(var/)?(usr/)?lib/dracut/hooks/initqueue/finished/devexists-[\w\\.-]+\.sh", path):
        return all(re.fullmatch(r"\[ -e \"?[\w/\\.:+-]+\"? \]|", ln) for ln in _lines(data))
    return False


def _accounts(path: str, data: bytes, live) -> bool:
    """Las cuentas de la imagen: las del sistema tal cual, o sin contraseña con que entrar."""
    here = set(_lines(live("/" + path) or b""))
    names = {ln.split(":", 1)[0]: ln.split(":") for ln in here}
    for line in _lines(data):
        if not line or line in here:
            continue
        f = line.split(":")
        if path in ("etc/group", "etc/gshadow"):
            continue
        if not _LOCKED.match(line):
            return False
        if path == "etc/passwd" and len(f) >= 4 and f[2] in ("0", "00") and f[0] != "root" and f[0] not in names:
            return False
    return True


_CODE = re.compile(r"^(init$|scripts/|hooks/|conf/|etc/conf\.d/|(usr/)?lib/firmware/|kernel/x86/)|/(modprobe\.d|rules\.d|modules-load\.d|"
                   r"systemd/system|systemd/system-generators|dracut/hooks)/|\.(sh|ko|ko\.\w+|so|rules|service|socket|mod)$|"
                   r"\.so\.")
_KEYS = re.compile(r"(^|/)(authorized_keys\d*|passwd|shadow|sudoers|ld\.so\.preload)$")


def is_code(m) -> bool:
    """¿Es algo que se ejecuta, se carga o decide quién entra? Lo demás son datos."""
    return bool(m.elf or m.head[:2] in (b"#!", b"MZ") or (m.mode & 0o111 and m.size) or _CODE.search(m.path)
                or _KEYS.search(m.path))


_ANY_NAME = ("/usr/lib/dracut/", "/usr/share/initramfs-tools/", "/usr/lib/klibc/", "/lib/klibc/", "/usr/lib/grub/",
             "/usr/lib/shim/", "/usr/lib/systemd/boot/", "/usr/share/dracut/")


_MANY_NAMES = ("/busybox", "/coreutils", "/toybox", "/kmod", "/udevadm", "/systemctl", "/lvm", "/dropbearmulti")


def _same_name(member: str, src: str) -> bool:
    if src.startswith(_ANY_NAME) or src.endswith(_MANY_NAMES):
        return True
    a, b = member.rsplit("/", 1)[-1], src.rsplit("/", 1)[-1]
    a2 = re.sub(r"^\d\d-?", "", a)
    return b in (a, a2) or canon(member) == canon(src) or re.sub(r"\.(xz|zst|gz)$", "", b) == a \
        or (".so" in a and a.split(".so")[0] == b.split(".so")[0])


def _early(m) -> bool:
    """El microcódigo de delante: la herramienta lo junta en un solo fichero, y es el procesador el que comprueba quién
    lo firmó antes de aceptarlo."""
    return m.path in ("kernel/x86/microcode/GenuineIntel.bin", "kernel/x86/microcode/AuthenticAMD.bin") and (
        m.head[:4] == b"\x01\0\0\0" or m.head[:4] == b"DMA\0")


# lo que un guion de initramfs-tools o un módulo de dracut escribe entero en la imagen, al pie de la letra:
# cat >"${DESTDIR}/etc/x.conf" <<EOF … EOF · { echo "…"; echo "…"; } > "${initdir}/$systemdsystemunitdir/x.d/y.conf"
_HOOKS, _MODULES = "/usr/share/initramfs-tools/hooks", "/usr/lib/dracut/modules.d"
_UNITS = b"$systemdsystemunitdir/"
_INTO = rb'''"?\$(?:\{(?:DESTDIR|initdir)\}|DESTDIR|initdir)"?/((?:\$systemdsystemunitdir/)?[\w./@+-]+)"?'''
_DICTATED = re.compile(rb"^[ \t]*cat[ \t]*>[ \t]*" + _INTO + rb"""[ \t]*<<[ \t]*(['"]?)(\w+)\2[ \t]*\n(.*?)^\3$""", re.M | re.S)
_ECHOED = re.compile(rb"""^[ \t]*\{[ \t]*\n((?:[ \t]*echo[ \t]+"(?!-)[^"$`\\\n]*"[ \t]*\n)+)[ \t]*\}[ \t]*>[ \t]*""" + _INTO
                     + rb"[ \t]*$", re.M)


def _sums(data: bytes) -> tuple[str, str]:
    return hashlib.md5(data, usedforsecurity=False).hexdigest(), hashlib.sha256(data).hexdigest()


def _dictated(tree: Tree) -> dict[str, tuple[str, tuple[str, str], str]]:
    """{ruta canónica en la imagen: (guion, sus resúmenes, sha256 de lo que escribe)}. Lo que depende de una variable o de
    una orden no se sabe de antemano: no está."""
    out = {}
    for script in (*(f"{_HOOKS}/{n}" for n in tree.names(_HOOKS)),
                   *(f"{_MODULES}/{n}/module-setup.sh" for n in tree.names(_MODULES))):
        data = tree.read(script) or b""
        told = [(m.group(1), m.group(4)) for m in _DICTATED.finditer(data)
                if m.group(2) or not re.search(rb"[$`\\]", m.group(4))]
        told += [(m.group(2), b"".join(ln.split(b'"')[1] + b"\n" for ln in m.group(1).split(b"\n") if b'"' in ln))
                 for m in _ECHOED.finditer(data)]
        for path, text in told:
            path = path.replace(_UNITS, b"usr/lib/systemd/system/")
            out[canon(os.fsdecode(path))] = (script, _sums(data), hashlib.sha256(text).hexdigest())
    return out


# las líneas que un módulo de dracut quita de una copia en la imagen: sed -i '/ExecStartPre=.../d' "${initdir}$dir/x.service"
_CUT = re.compile(rb"""^[ \t]*sed[ \t]+-i[ \t]+'/((?:\\[/.]|[\w \t.:=@%,+^$-])+)/d'[ \t]*(?:\\\n[ \t]*)?"""
                  rb""""?\$(?:\{initdir\}|initdir)"?[\w./${}-]*/([\w@.-]+)"?[ \t]*$""", re.M)


def _cuts(tree: Tree) -> dict[str, list[tuple[str, tuple[str, str], re.Pattern]]]:
    """{nombre del fichero: [(guion, sus resúmenes, las líneas que quita)]}. Solo las expresiones que dicen lo mismo aquí
    que en sed: letras, «.», «^» y «$»."""
    out: dict[str, list] = {}
    for name in tree.names(_MODULES):
        data = tree.read(setup := f"{_MODULES}/{name}/module-setup.sh") or b""
        for m in _CUT.finditer(data):
            line = re.compile(m.group(1).replace(b"\\/", b"/").replace(b"+", b"\\+"))
            out.setdefault(os.fsdecode(m.group(2)), []).append((setup, _sums(data), line))
    return out


# ---- abrir cada imagen --------------------------------------------------------------------------------------------------

def _member(path: str, data: bytes, mode: int = 0o100644) -> bootimg.Member:
    m = bootimg.Member(path, mode, len(data), None, False)
    m.md5, m.sha256 = hashlib.md5(data, usedforsecurity=False).hexdigest(), hashlib.sha256(data).hexdigest()
    m.head, m.data = data[:64], data if len(data) <= bootimg.KEEP_FILE and data[:4] != b"\x7fELF" else None
    return m


def _hash(tree: Tree, path: str) -> tuple[str, str, bytes] | None:
    md5, sha, head = hashlib.md5(usedforsecurity=False), hashlib.sha256(), b""
    try:
        with tree.open(path) as fh:
            while piece := fh.read(1 << 20):
                head = head or piece[:64]
                md5.update(piece)
                sha.update(piece)
    except bootimg.DAMAGED:
        return None
    return md5.hexdigest(), sha.hexdigest(), head


def _plain_sha(tree: Tree, path: str, size: int, tools: dict) -> str | None:
    """El sha256 de ese fichero comprimido una vez descomprimido, si da `size` bytes."""
    sha, left = hashlib.sha256(), size
    try:
        with tree.open(path) as fh:
            for piece in bootimg.plain(path, lambda n: fh.read(n) or b"", tools):
                sha.update(piece)
                left -= len(piece)
                if left < 0:
                    return None
    except bootimg.DAMAGED:
        return None
    return None if left else sha.hexdigest()


class _Image:
    def __init__(self, path: str, what: dict):
        self.path, self.kind, self.what = path, what["t"], what
        self.members: list[bootimg.Member] = []
        self.links: list[str] = []
        self.sha256, self.error = "", ""
        self.unified = False


def _open_image(tree: Tree, img: _Image, tools: dict, keep: bootimg._Keep) -> None:
    if img.kind == "grubdir":
        for name in tree.names(img.path):
            data = None if name.endswith(".efi") else tree.read(f"{img.path}/{name}")
            if data is not None:
                img.members.append(_member(f"{img.path[1:]}/{name}", data))
        img.sha256 = hashlib.sha256("\n".join(f"{m.path} {m.sha256}" for m in img.members).encode("utf-8", "surrogateescape")).hexdigest()
        return
    if img.kind == "initrd":
        sha, failed = hashlib.sha256(), []
        with tree.open(img.path) as fh:
            def read(n):
                try:
                    data = fh.read(n) or b""
                except bootimg.DAMAGED as exc:
                    failed.append(exc)
                    raise
                sha.update(data)
                return data
            _unpack(img, bootimg.Src(read), tools, keep)
            while not failed and read(1 << 20):
                pass
        if failed:                 # no es la imagen la que está mal: no se pudo leer, y su resumen no vale
            raise failed[0]
        img.sha256 = sha.hexdigest()
        return
    if img.kind == "kernel":
        got = _hash(tree, img.path)
        if got is None:
            img.error = "unreadable"
            return
        m = bootimg.Member(img.path[1:], 0o100755, img.what.get("n", 1), None, False)
        m.md5, m.sha256, m.head = got
        img.members.append(m)
        img.sha256 = got[1]
        return
    data = tree.read(img.path, IMAGE_MAX)
    if data is None:
        img.error = "unreadable or too large"
        return
    whole = _member(img.path[1:], data, 0o100755 if img.kind == "efi" else 0o100644)
    img.sha256 = whole.sha256
    img.members.append(whole)
    if img.kind != "efi":
        whole.data = data
        return
    secs = bootimg.pe_sections(data)
    if secs is None:
        return
    if (mods := bootimg.grub_modules(secs.get("mods", b""))) is not None:
        whole.link = "grub"
        for i, (kind, blob) in enumerate(mods):
            name = (bootimg.elf_name(blob) or str(i)) + ".mod" if kind == "module" else kind
            img.members.append(_member(f"<grub>/{name}", blob))
    elif ".linux" in secs:
        whole.link, img.unified = "uki", True
        img.members.append(_member("<uki>/vmlinuz", secs[".linux"], 0o100755))
        for name in (".cmdline", ".ucode", ".text"):
            if name in secs:
                img.members.append(_member(f"<uki>/{name[1:]}", secs[name], 0o100755 if name == ".text" else 0o100644))
        for name in secs:
            if name.endswith("'"):
                img.members.append(_member(f"<uki>/{name[1:]}", secs[name], 0o100755))
        if ".initrd" in secs:
            _unpack(img, bootimg.over(secs[".initrd"]), tools, keep)


def _unpack(img: _Image, src: bootimg.Src, tools: dict, keep: bootimg._Keep) -> None:
    try:
        for m in bootimg.members(src, tools, keep=keep):
            if stat_.S_ISREG(m.mode):
                img.members.append(m)
            elif stat_.S_ISLNK(m.mode):
                img.links.append(f"{m.path} -> {m.link}")
            elif not stat_.S_ISDIR(m.mode):
                img.links.append(f"{m.path} {m.mode:o}")
    except bootimg.Unreadable as exc:
        img.error = str(exc)
    except bootimg.DAMAGED as exc:
        img.error = f"it is damaged ({type(exc).__name__})"


@contextlib.contextmanager
def _stream(tree: Tree, img: _Image):
    """El initrd de esa imagen, otra vez desde el principio."""
    if img.unified:
        secs = bootimg.pe_sections(tree.read(img.path, IMAGE_MAX) or b"") or {}
        yield bootimg.over(secs.get(".initrd", b""))
        return
    with tree.open(img.path) as fh:
        yield bootimg.Src(lambda n: fh.read(n) or b"")


def _refill(tree: Tree, img: _Image, idx: Index, tools: dict) -> None:
    """El contenido que hace falta para juzgar y no cupo al abrir las imágenes: se lee ahora, para esta sola."""
    lack: dict[tuple[str, str], list] = {}
    for m in img.members:
        if m.data is None and _inside(img, m) and bootimg.keeps(m) and not _hits(idx, m):
            lack.setdefault((m.path, m.sha256), []).append(m)
    if not lack:
        return
    left = bootimg.KEEP_TOTAL
    with _stream(tree, img) as src:
        for path, data in _bodies(src, tools, {p for p, _s in lack}):
            here = lack.get((path, hashlib.sha256(data).hexdigest()), ())
            if here and len(data) <= left:
                left -= len(data)
                for m in here:
                    m.data = data


# ---- juzgar lo de dentro --------------------------------------------------------------------------------------------------

def norm(path: str) -> str:
    """El nombre con el que se recuerda un fichero de dentro: sin la versión del núcleo, que cambia en cada
    actualización, ni el nombre al azar que initramfs-tools da a la carpeta de root."""
    p = re.sub(r"(^|/)lib/modules/[^/]+/", r"\1lib/modules/*/", path)
    p = re.sub(r"^(boot/(?:.*/)?)?(vmlinuz|vmlinux|linux|Image)([.-][^/]*)?$", r"\1\2", p)
    return re.sub(r"^root-\w+/", "root/", p)


def ident(path: str, sha256: str) -> str:
    return hashlib.sha256(os.fsencode(f"{norm(path)}\0{sha256}")).hexdigest()[:24]


def _owner_paths(img: _Image, m: bootimg.Member) -> list[str]:
    """Dónde estaría, en un paquete, el fichero del que esto es copia."""
    base = m.path.rsplit("/", 1)[-1]
    if img.kind == "kernel":
        ver = base.partition("-")[2]
        return ["/" + m.path, f"/lib/modules/{ver}/vmlinuz", f"/usr/lib/modules/{ver}/vmlinuz"]
    if img.kind == "grubdir":
        return [f"/usr/lib/grub/{img.path.rsplit('/', 1)[-1]}/{base}"]
    if m.path.startswith("<"):
        return []
    return ["/" + m.path]


class _Sources:
    """Lo que el administrador tiene en el servidor y puede haber entrado en la imagen con otro nombre."""

    def __init__(self, tree: Tree, sizes: set[int]):
        self.by_sha: dict[str, str] = {}
        seen = 0
        for top in SOURCES:
            for path in tree.files(top, SOURCES_MAX):
                seen += 1
                if seen > SOURCES_MAX:
                    return
                st = tree.st(path)
                if st is not None and 0 < st.st_size <= SMALL_MAX and st.st_size in sizes:
                    if (got := _hash(tree, path)) is not None:
                        self.by_sha.setdefault(got[1], path)


def _hits(idx: Index, m: bootimg.Member) -> list[tuple[str, str]]:
    return [*idx.digest.get(m.md5, ()), *idx.digest.get(m.sha256, ())]


def _unpacked(tree: Tree, idx: Index, m: bootimg.Member, tools: dict) -> str | None:
    """Un módulo o un firmware que en el sistema está comprimido y aquí no: el paquete, si es el mismo."""
    for ext in (".zst", ".xz", ".gz"):
        hit = idx.path.get(canon(m.path + ext))
        if hit is None:
            continue
        got = _hash(tree, hit[0])
        if got is None or hit[1] not in got[:2]:
            return None
        return hit[2] if _plain_sha(tree, hit[0], m.size, tools) == m.sha256 else None
    return None


def _inside(img: _Image, m) -> bool:
    """¿Es de un initrd, suelto o el que lleva dentro una imagen unificada?"""
    return img.kind == "initrd" or img.unified and m is not img.members[0] and not m.path.startswith("<")


def _judge(tree: Tree, img: _Image, idx: Index, tools: dict, sources) -> list[dict]:
    """Un veredicto por fichero:
      pkg       el de un paquete, tal cual                 gen       lo escribe la herramienta, y es lo que ella pone
      renamed   el de un paquete, con otro nombre          derived   el de un paquete, sin símbolos (falta mirarlo)
      own       el que hay en el servidor, de nadie        old       de una versión anterior del paquete
      tampered  el paquete puso otro ahí                   alien     código que no es de nadie
      data      un dato que no es de nadie"""
    out = []
    for m in img.members:
        v = {"p": m.path, "sha": m.sha256, "id": ident(m.path, m.sha256), "n": m.size}
        out.append(v)
        try:
            v["v"] = _verdict(tree, img, idx, m, tools, sources, v)
        except bootimg._ODD:                     # no se sabe leer: no es de nadie
            v["v"] = "alien" if is_code(m) else "data"
        if m.link in ("grub", "uki") and v["v"] in ("pkg", "renamed"):
            break                                # entero, el del paquete: lo de dentro también lo es
    return out


def _verdict(tree: Tree, img: _Image, idx: Index, m, tools: dict, sources, v: dict) -> str:
    built = img.what.get("m") or 0.0

    def live(path):
        return tree.read(path, bootimg.KEEP_MODULES)

    hits = _hits(idx, m)
    if m.size == 0 and not m.data:
        return "gen"
    if hits:
        good = next((h for h in hits if not _inside(img, m)
                     or _same_name(m.path, h[0])), None)
        v.update(pkg=(good or hits[0])[1], src=(good or hits[0])[0])
        return "pkg" if good or not is_code(m) else "renamed"
    if _inside(img, m) and (_early(m) or generated(m.path, m.data, live)
                            or m.path.endswith("/hwdb.bin") and m.head[:8] == b"KSLPHHRH"):
        return "gen"
    if _inside(img, m) and (told := idx.dictated.get(canon(m.path))) is not None:
        by = idx.path.get(canon(told[0]))              # el guion, tal cual lo puso su paquete
        if by is not None and by[1] in told[1]:
            if m.sha256 == told[2]:
                return "gen"
            if idx.installed(by[2]) > built:           # la imagen se hizo con el guion de antes
                v.update(pkg=by[2], src=by[0])
                if idx.installed(by[2]) > (img.what.get("at") or 0.0):
                    v["late"] = True
                return "old"
    if _inside(img, m) and (same := _ossl_flat(tree, m)) is not None:
        return "gen" if same else "data"
    if img.kind in ("espcfg", "grubcfg"):
        return "gen" if _grub_cfg(tree, img.kind, m.data) else "alien"
    if m.path.startswith("<grub>/") and not m.path.endswith(".mod"):
        return "gen" if _grub_part(m) else "data"
    if m.link in ("grub", "uki"):          # el conjunto: se juzga por sus partes, y lo que sobra, por la receta
        if (owner := idx.path.get(canon(m.path)) or _by_base(idx, m)) is not None:
            v.update(pkg=owner[2], src=owner[0], old=idx.installed(owner[2]) > built,
                     same=canon(owner[0]) == canon(m.path))
        return "whole"
    if img.kind == "grubdir" and m.path.endswith("/load.cfg"):
        return "gen" if _grub_cfg(tree, "espcfg", m.data) else "alien"
    if img.kind == "grubdir" and m.path.endswith("/core.img"):
        return "opaque"
    if (pkg := _unpacked(tree, idx, m, tools)) is not None:
        v["pkg"] = pkg
        return "pkg"
    owner = next((idx.path[c] for p in _owner_paths(img, m) if (c := canon(p)) in idx.path), None)
    if owner is None and img.kind == "efi":
        owner = _by_base(idx, m)
    if owner is not None:
        v["pkg"], v["src"] = owner[2], owner[0]
    if m.elf and owner is not None and _inside(img, m):
        v["digest"] = owner[1]
        return "derived"
    return _whose(tree, img, idx, m, owner, built, sources, tools, v)


def _trimmed(whole: bytes | None, digest: str, part: bytes | None) -> bool:
    """¿Es el fichero del paquete con alguna línea de menos? (dracut quita de las reglas de udev las que montan el RAID
    por su cuenta)"""
    if whole is None or part is None or digest not in (hashlib.md5(whole, usedforsecurity=False).hexdigest(),
                                                       hashlib.sha256(whole).hexdigest()):
        return False
    lines = iter(whole.split(b"\n"))
    return all(any(ln == other for other in lines) for ln in part.split(b"\n"))


def _cut_down(tree: Tree, idx: Index, owner, m) -> bool:
    """¿Es el fichero del paquete sin las líneas que le quita un módulo de dracut, y nada más? El módulo, tal cual lo puso
    su paquete."""
    cuts = [line for setup, sums, line in idx.cuts.get(m.path.rsplit("/", 1)[-1], ())
            if (by := idx.path.get(canon(setup))) is not None and by[1] in sums]
    if not cuts or m.data is None or (whole := tree.read(owner[0])) is None or owner[1] not in _sums(whole):
        return False
    return m.data == b"\n".join(ln for ln in whole.split(b"\n") if not any(cut.search(ln) for cut in cuts))


def _by_base(idx: Index, m):
    """El fichero de paquete del que se copia un ejecutable de la partición EFI (grubx64.efi.signed → grubx64.efi)."""
    base = m.path.rsplit("/", 1)[-1].lower()
    return next((r for b, rows in idx.base.items() for r in rows if b.lower() in (base, base + ".signed")), None)


def _here(tree: Tree, m, tools: dict) -> list | None:
    """[ruta, fecha] del fichero del servidor del que este es copia, tal cual o descomprimido (un módulo de DKMS)."""
    for ext in ("", ".zst", ".xz", ".gz"):
        path = f"/{m.path}{ext}"
        st = tree.st(path)
        if st is None or not stat_.S_ISREG(st.st_mode):
            continue
        if ext:
            same = st.st_size <= SMALL_MAX and _plain_sha(tree, path, m.size, tools) == m.sha256
        else:
            same = st.st_size == m.size and (_hash(tree, path) or ("", ""))[1] == m.sha256
        if same:
            return [path, max(st.st_mtime, st.st_ctime)]
    return None


def _whose(tree: Tree, img: _Image, idx: Index, m, owner, built: float, sources, tools: dict, v: dict) -> str:
    if _inside(img, m) and (live := _here(tree, m, tools)) is not None:
        v["live"] = live
        return "own" if is_code(m) else "data"
    if (src := sources().by_sha.get(m.sha256)) is not None:
        if (st := tree.st(src)) is not None:
            v["live"] = [src, max(st.st_mtime, st.st_ctime)]
        return "own" if is_code(m) else "data"
    placed = img.what.get("at") or 0.0

    def late(pkg: str) -> str:
        """De otra versión de su paquete: ¿se puso aquí la imagen antes de instalarse la de ahora, o después?"""
        if idx.installed(pkg) > placed:
            v["late"] = True
        return "old"
    if owner is not None:
        if m.path.endswith(".rules") and _trimmed(tree.read(owner[0]), owner[1], m.data):
            return "gen"
        if _inside(img, m) and _cut_down(tree, idx, owner, m):
            return "gen"
        if idx.installed(owner[2]) > built:
            return late(owner[2])
        if canon(owner[0]) in idx.conf and (st := tree.st(owner[0])) is not None and (
                max(st.st_mtime, st.st_ctime) > built or owner[1] not in (_hash(tree, owner[0]) or ())[:2]):
            v.pop("pkg", None)
            return "own" if is_code(m) else "data"          # el administrador lo edita, y la imagen lleva otra edición
        return "tampered"
    root = _SONAME.match(os.fsencode(m.path.rsplit("/", 1)[-1]))
    if root and (pkg := idx.family.get(os.fsdecode(root.group(1)))) and idx.installed(pkg) > built:
        return late(pkg)
    if img.kind == "kernel":
        return "own"
    return "alien" if is_code(m) else "data"


def _derived(tree: Tree, idx: Index, img: _Image, verdicts: list[dict], tools: dict, sources) -> None:
    """Segunda vuelta, solo si hace falta: dracut quita los símbolos a los ejecutables que mete, así que se compara lo
    que cargan en memoria con lo que carga el del paquete, que tiene que estar intacto en el servidor."""
    want = {v["p"]: v for v in verdicts if v["v"] == "derived"}
    if not want:
        return
    mine: dict[str, str | None] = {}
    bodies = {p for p, v in want.items() if (st := tree.st(v["src"])) is not None and v["n"] <= st.st_size + 65536}
    with _stream(tree, img) as src:
        for path, data in _bodies(src, tools, bodies) if bodies else ():
            mine[path] = bootimg.loaded(data)
    byname = {m.path: m for m in img.members}
    for path, v in want.items():
        digest, data = v.pop("digest"), None
        got = _hash(tree, v["src"])
        if got is not None and digest in got[:2]:
            data = tree.read(v["src"])
        if data is not None and mine.get(path) and bootimg.loaded(data) == mine[path]:
            v["v"] = "pkg"
        else:
            v["v"] = _whose(tree, img, idx, byname[path], (v["src"], digest, v["pkg"]), img.what.get("m") or 0.0, sources,
                            tools, v)


def _bodies(src, tools: dict, want: set[str]):
    """(ruta, contenido) de los ficheros pedidos, uno cada vez, hasta donde se deje leer."""
    try:
        for m in bootimg.members(src, tools, keep=bootimg._Keep(want)):
            if m.path in want and m.data is not None:
                data, m.data = m.data, None
                yield m.path, data
    except bootimg.Unreadable:
        return


# ---- GRUB ---------------------------------------------------------------------------------------------------------------

_STUB = re.compile(r"""^\s*(search(\.fs_uuid|\.file|\.fs_label)?(\s+--?[\w=-]+(\s+dev\b)?)*(\s+[\w./:-]+)*
                       |set\s+(prefix|root)=\(?['"]?\(?\$?\{?[\w,./-]+\}?\)?['"]?\)?['"]?[\w./@-]*['"]?
                       |configfile\s+['"]?\$\{?prefix\}?/grub\.cfg['"]?|export\s+\$?prefix|insmod\s+\w+
                       |if\s+\[\s+-[ef]\s+['"]?[\w()$/.{}-]+['"]?\s+\];?(\s*then)?|then|else|fi|normal|\#.*|)\s*$""", re.X)
_SECTION = re.compile(r"^### (BEGIN|END) /etc/grub\.d/([\w.+-]+) ###$")


def _grub_cfg(tree: Tree, kind: str, data: bytes | None) -> bool:
    """El de la partición EFI solo busca el de /boot y se lo pasa; el de /boot, todo entre las marcas de grub-mkconfig
    y cada trozo de un guion que existe."""
    if data is None:
        return False
    if kind == "espcfg" and b"### BEGIN /etc/grub.d/" not in data:
        return all(_STUB.match(ln) for ln in _lines(data))
    here = set(tree.names("/etc/grub.d"))
    inside = None
    for line in _lines(data):
        m = _SECTION.match(line)
        if m and m.group(1) == "BEGIN":
            if inside is not None or m.group(2) not in here:
                return False
            inside = m.group(2)
        elif m:
            if inside != m.group(2):
                return False
            inside = None
        elif inside is None and line.strip() and not line.startswith("#"):
            return False
    return inside is None


def _grub_part(m) -> bool:
    """Lo que grub-install mete junto a los módulos: dónde está /boot, y nada más."""
    name, data = m.path[7:], (m.data or b"").rstrip(b"\0")
    if name == "prefix":
        return bool(re.fullmatch(rb"(\([\w,./-]*\))?/[\w./@-]*", data))
    if name == "config":
        return all(_STUB.match(ln) for ln in _lines(data))
    return name == "disable_shim_lock"


def _remade(tree: Tree, img: _Image, tools: dict) -> bool:
    """Rehace la imagen de GRUB con sus mismos módulos, su configuración y su prefijo, y compara lo que se ejecuta."""
    mk = tools.get("grub-mkimage") or tools.get("grub2-mkimage")
    if not mk:
        return False
    data = tree.read(img.path) or b""
    mine = bootimg.pe_sections(data) or {}
    parts = bootimg.grub_modules(mine.get("mods", b"")) or []
    machine = int.from_bytes(data[(at := int.from_bytes(data[0x3C:0x40], "little")) + 4:at + 6], "little")
    plat = {0x8664: "x86_64-efi", 0xAA64: "arm64-efi", 0x14C: "i386-efi"}.get(machine)
    names = [bootimg.elf_name(b) for k, b in parts if k == "module"]
    prefix = next((b.split(b"\0", 1)[0] for k, b in parts if k == "prefix"), None)
    if not plat or prefix is None or any(n is None or n.startswith("-") for n in names):
        return False
    argv = ["-p", os.fsdecode(prefix)]
    config = next((b.rstrip(b"\0") for k, b in parts if k == "config"), None)
    if any(k == "disable_shim_lock" for k, _b in parts):
        argv.append("--disable-shim-lock")
    try:
        # ficheros y no tuberías: mira el tamaño de la configuración, y desde la 2.12 sincroniza lo que escribe
        with tree.folder(f"/usr/lib/grub/{plat}") as mods, tempfile.TemporaryFile(prefix="arx-boot-") as conf, \
                tempfile.TemporaryFile(prefix="arx-boot-") as out:
            if config is not None:
                conf.write(config)
                conf.flush()
                argv += ["-c", f"/dev/fd/{conf.fileno()}"]
            got = runcmd.run([mk, "-O", plat, "-d", mods, *argv, *names], timeout=120, stdout=out,
                             stderr=subprocess.DEVNULL, pass_fds=(conf.fileno(),),
                             env={"PATH": runcmd.SYSTEM_PATH, "LC_ALL": "C"})
            out.seek(0)
            remade = out.read()
    except (OSError, subprocess.SubprocessError):
        return False
    new = bootimg.pe_sections(remade) if got.returncode == 0 else None
    return bool(new) and all(new.get(n) == mine.get(n) for n in {*new, *mine} - {".sbat"})


# ---- la pasada ------------------------------------------------------------------------------------------------------------

def _failed(img: _Image, exc: BaseException) -> None:
    """No se pudo leer esa imagen: las demás siguen. Sin resumen, quien la pidió vuelve a intentarlo."""
    img.error, img.sha256 = f"unreadable ({getattr(exc, 'strerror', None) or type(exc).__name__})", ""


def _verdicts(tree: Tree, img: _Image, idx: Index, tools: dict, sources) -> list[dict]:
    """El veredicto de cada fichero de esa imagen, y el del conjunto."""
    _refill(tree, img, idx, tools)
    out = _judge(tree, img, idx, tools, sources)
    _derived(tree, idx, img, out, tools, sources)
    whole = next((v for v in out if v["v"] == "whole"), None)
    if whole is not None:
        stub = next((v for v in out if v["p"] == "<uki>/text"), None)
        if stub is None:
            whole["v"] = "old" if whole.get("old") else "tampered" if whole.get("same") else \
                "gen" if _remade(tree, img, tools) else "opaque"
        else:
            whole["v"] = "gen"
            stub["v"] = "gen" if _systemd_stub(tree, stub["sha"]) else "alien"
    return out


def scan(tree: Tree, req: dict) -> dict:
    """{"set": {ruta: {t, sig, at}}, "images": {ruta: {...}}}. `req`: {"tools": {nombre: ruta}, "skip": {ruta: sig}}.
    De cada imagen, solo lo que no es de un paquete o generado, y qué paquetes se usaron."""
    tools, skip = req.get("tools") or {}, req.get("skip") or {}
    what, keep = boot_set(tree), bootimg._Keep()
    images = []
    for path, w in what.items():
        if skip.get(path) == w["sig"]:
            continue
        img = _Image(path, w)
        try:
            _open_image(tree, img, tools, keep)
        except bootimg.DAMAGED as exc:
            _failed(img, exc)
        images.append(img)
    out = {"set": what, "images": {}}
    if not images:
        return out
    digests, paths, bases = set(), set(), set()
    for img in images:
        for m in img.members:
            digests.update((m.md5, m.sha256))
            for p in _owner_paths(img, m):
                paths.update(canon(p + ext) for ext in ("", ".xz", ".zst", ".gz"))
            if img.kind == "efi":
                b = m.path.rsplit("/", 1)[-1]
                bases.update((b, b + ".signed", b.lower(), b.lower() + ".signed"))
    idx = Index(tree, digests, paths, bases)
    sizes = {m.size for img in images for m in img.members if not _hits(idx, m)}
    cache: list[_Sources] = []

    def sources():
        if not cache:
            cache.append(_Sources(tree, sizes))
        return cache[0]
    for img in images:
        try:
            verdicts = _verdicts(tree, img, idx, tools, sources)
        except bootimg.DAMAGED as exc:
            _failed(img, exc)
            verdicts = []
        for m in img.members:
            m.data = None
        pkgs: dict[str, dict] = {}
        for v in sorted(verdicts, key=lambda v: v["p"]):
            if v.get("pkg") and v["v"] in ("pkg", "renamed"):
                seen = pkgs.setdefault(v["pkg"], {"p": [], "h": hashlib.sha256()})
                seen["h"].update(v["id"].encode())
                if len(seen["p"]) < SHOWN:
                    seen["p"].append(v["p"])
        pkgs = {k: {"p": w["p"], "id": w["h"].hexdigest()[:24]} for k, w in pkgs.items()}
        links = hashlib.sha256("\n".join(sorted(img.links)).encode("utf-8", "surrogateescape")).hexdigest()
        out["images"][img.path] = {
            "t": img.kind, "sig": img.what["sig"], "at": img.what["at"], "m": img.what["m"], "sha256": img.sha256,
            "error": img.error, "files": len(img.members), "links": links, "pkgs": pkgs, "base": idx.known,
            "items": [v for v in verdicts if v["v"] not in ("pkg", "gen")]}
    # una copia de una imagen, o la unificada que se hizo con ella, tiene otra fecha: lo mismo dice lo mismo
    every = [i for img in out["images"].values() for i in img["items"]]
    old = {i["id"]: i for i in every if i["v"] == "old"}
    for i in every:
        if i["v"] in ("tampered", "alien") and i["id"] in old:
            i["v"] = "old"
            if old[i["id"]].get("late"):
                i["late"] = True
    return out


def _systemd_stub(tree: Tree, sha: str) -> bool:
    top = "/usr/lib/systemd/boot/efi"
    for name in tree.names(top):
        if name.endswith(".stub"):
            secs = bootimg.pe_sections(tree.read(f"{top}/{name}") or b"") or {}
            if ".text" in secs and hashlib.sha256(secs[".text"]).hexdigest() == sha:
                return True
    return False


def _serve() -> None:
    """El proceso aparte: la petición por la entrada, el resultado por la salida."""
    os.nice(10)
    req = json.load(sys.stdin)
    json.dump(scan(Tree(), req), sys.stdout)
