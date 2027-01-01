"""Arx · procedencia: ¿de dónde viene este programa? (decisión D, 2026-11-05)

Se decide por pruebas, no por la ruta. Un proceso queda *verificado* solo si se demuestra todo:
  · su binario es de un paquete (`dpkg-query -S`) y sigue intacto (md5 que guardó dpkg);
  · ese paquete vino de un repositorio firmado, no de un .deb suelto ni de uno `trusted=yes`;
  · lo arranca systemd con un unit del mismo paquete de origen, sin drop-ins que cambien qué se
    ejecuta ni como quién;
  · si el binario es un intérprete, el script también es de ese paquete.
Lo verificado solo avisa. Lo demás se contiene: lo que da señales de daño se suspende, y lo que no,
se confina sin red saliente para que siga funcionando (decisión E, en response).

Lo que hace un paquete firmado lo juzga el perfil de comportamiento, no la procedencia.
"""
from __future__ import annotations

import glob
import os
import re
import stat as stat_mod
import subprocess
import time

from arx import config, runcmd
from arx.i18n import tr
from arx.modules import maintenance, pkgdb, statsig, sweepcache
from arx.textio import textlines

DPKG_INFO = "/var/lib/dpkg/info"
# Lo que depende de apt (origen firmado) se guarda mientras no cambie el estado de apt (`_apt_generation`): con solo
# 300 s, un hallazgo pendiente volvía a preguntar `apt-cache policy` cada 5 min (piloto A: 12 scopes/h en u24 por
# polkitd). CACHE_S queda como tope por si algo que no se mira cambiara.
CACHE_S = 3600
APT_STATE = ("/var/lib/apt/lists", "/etc/apt/sources.list", "/etc/apt/sources.list.d", "/etc/apt/preferences",
             "/etc/apt/preferences.d", "/etc/apt/trusted.gpg", "/etc/apt/trusted.gpg.d", "/etc/apt/keyrings")
# W9: en un host rpm, lo que cambia la respuesta de la procedencia es la base de rpm y la configuración de dnf
# (repositorios, sus llaves y sus variables): un repositorio nuevo o una llave importada no deben servir respuestas viejas
RPM_STATE = ("/etc/yum.repos.d", "/etc/distro.repos.d", "/usr/share/dnf5/repos.d", "/etc/dnf/repos.override.d",
             "/usr/share/dnf5/repos.override.d", "/etc/pki/rpm-gpg", "/usr/share/dnf5/vars.d", "/etc/dnf/vars", "/etc/yum/vars",
             "/etc/dnf/dnf.conf", "/etc/yum.conf")
MAX_HASH_BYTES = 1024 * 1024 * 1024
# El código real de un intérprete está en el script: verificar `python3` no dice nada del programa.
_INTERPRETER_RE = re.compile(r"^(?:python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|node(?:js)?|php[0-9.]*|"
                             r"php-fpm[0-9.]*|java|bash|sh|dash|zsh|ksh|lua[0-9.]*|tclsh[0-9.]*|"
                             r"Rscript|pwsh|busybox)$")
# Lo que cambia qué se ejecuta, con qué entorno, como quién o con qué poderes. Relajar el aislamiento
# (`NoNewPrivileges=no`, `ProtectProc=`) no cambia el programa: es lo que hace LXC con TODOS los servicios
# (zzz-lxc-service.conf), y contarlo bloqueaba cualquier servicio nuevo en un contenedor (medido en Incus).
# Una asignación vacía solo vuelve al valor por defecto: tampoco cuenta.
_RISKY_DROPIN_KEYS = re.compile(r"^\s*(?:Exec[A-Za-z]*|Environment(?:File)?|User|Group|DynamicUser|"
                                r"WorkingDirectory|RootDirectory|RootImage|BindPaths|"
                                r"BindReadOnlyPaths|SupplementaryGroups|AmbientCapabilities|"
                                r"CapabilityBoundingSet)\s*=\s*\S", re.M)
_UNIT_RE = re.compile(r"^[A-Za-z0-9@_.:\\-]{1,200}\.service$")
_SUSPECT_DIRS = ("/tmp/", "/dev/shm/", "/var/tmp/", "/run/user/")
# Quien atiende la red: un programa desconocido que nace de ellos es la firma de una webshell.
# python/ruby/perl son los servidores de aplicación más comunes (Flask, Django, Rails): sin ellos,
# un servicio web servido por python nunca recibe veredicto webshell (B52, prueba real F2).
_NET_USERS = {"www-data", "nginx", "apache", "http", "httpd", "nobody", "tomcat", "jetty", "caddy",
              "lighttpd", "nginx-unit", "php-fpm"}
_NET_PARENT_RE = re.compile(r"^(?:nginx|apache2|httpd|lighttpd|caddy|php-fpm[0-9.]*|php[0-9.]*|"
                            r"uwsgi|gunicorn|tomcat[0-9]*|java|node|unitd|haproxy|postgres|"
                            r"mysqld|mariadbd|redis-server|mongod|python[0-9.]*|ruby[0-9.]*|perl[0-9.]*)$")

_cache: dict = {}


def _apt_generation() -> str | None:
    """La identidad del estado de apt, leída una vez por barrido (cada `_cached` de cada hallazgo la pedía de nuevo: unos
    cuantos `stat` y un `listdir` por llamada, M5.4); fuera de un barrido, siempre. None si no se puede asegurar."""
    return sweepcache.memo(("apt", "generation"), _apt_generation_now)


def _apt_generation_now() -> str | None:
    """Identidad del estado del que depende la respuesta de apt: la base de dpkg, las listas descargadas (`apt update`
    las reemplaza) y cada fichero de fuentes, preferencias y claves (editar uno en su sitio no cambia su directorio).
    None si no se puede asegurar: entonces no se reutiliza nada."""
    dpkg = pkgdb.generation()
    if dpkg is None:
        return None
    parts = [dpkg]
    for top in (RPM_STATE if pkgdb.backend() == "rpm" else APT_STATE):
        entries = [top]
        if top != "/var/lib/apt/lists" and os.path.isdir(top):
            try:
                entries += sorted(os.path.join(top, n) for n in os.listdir(top))
            except OSError:
                return None
        for path in entries:
            try:
                s = statsig.stamp(os.stat(path))
            except FileNotFoundError:
                parts.append(f"{path}:-")
                continue
            except OSError:
                return None
            if s is None:  # apt acaba de escribir: hasta que se asiente no hay generación (nada se guarda)
                return None
            parts.append(f"{path}:{s}")
    return "|".join(parts)


def _cached(key, fn):
    now, gen = time.monotonic(), _apt_generation()
    hit = _cache.get(key)
    if hit and gen is not None and hit[2] == gen and 0 <= now - hit[0] < CACHE_S:
        return hit[1]
    value = fn()
    _cache[key] = (now, value, gen)
    return value


def clear_cache() -> None:
    _cache.clear()
    pkgdb.clear()


NoAnswer = maintenance.NoAnswer  # ver maintenance.NoAnswer


def _q(argv: list[str], timeout: int = 10, strict: bool = False, ok: tuple = (0,)) -> str | None:
    """Salida de un comando del sistema, siempre en inglés (se analiza) y sin shell.

    Con `strict`, un código fuera de `ok` o la falta de respuesta lanzan NoAnswer en vez de devolver None."""
    try:
        r = runcmd.run(argv, capture_output=True, text=True, errors="replace", timeout=timeout,
                            env={"LC_ALL": "C", "LANG": "C"}, via="maintenance")
    except (maintenance.MaintenanceUnavailable, subprocess.TimeoutExpired) as e:
        if strict:
            raise NoAnswer(f"{os.path.basename(argv[0])}: {e}") from e
        return None
    except OSError:
        return None
    if r.returncode in ok:
        return r.stdout or ""
    if strict:
        raise NoAnswer(f"{os.path.basename(argv[0])} exited {r.returncode}")
    return None


def available() -> bool:
    """¿Hay una base de paquetes contra la que probar algo? Sin ella, nada queda verificado. W9: también rpm
    (rpmdb.sqlite, leída en proceso)."""
    if pkgdb.backend() == "rpm":
        return True
    return bool(runcmd.tool("dpkg-query") and runcmd.tool("apt-cache") and os.path.isdir(DPKG_INFO))


_variants = pkgdb.variants  # la misma ruta antes y después de la fusión de /usr


def package_of(path: str) -> str | None:
    """Paquete dueño de un fichero (`nginx`, o `libc6:arm64` en multiarch). None si no es de nadie.

    Sale de `pkgdb`: una llamada a dpkg por lote y por cambio de dpkg, no una por fichero cada 5 minutos.
    Sin respuesta de dpkg lanza NoAnswer: no es «de ningún paquete», ni se guarda."""
    return pkgdb.owner(path)


def _md5_file(path: str) -> str | None:
    """El md5 que guarda dpkg, del contenido de `path`, por el trabajador desechable (revisión L4, A1: la ruta puede
    venir de un incidente; nunca se lee en un hilo de Arx ni se llega al demonio de un FUSE de usuario)."""
    from arx.modules import fsworker
    got = fsworker.file_hash(path, "md5", limit=MAX_HASH_BYTES, follow=True)
    return got.get("hex") if got and not got.get("too_big") else None


_multiarch: dict = {}   # "kept": (carpeta, su firma, {paquete: [ficheros]})


def _with_arch(name: str) -> list[str]:
    """Los `paquete:arquitectura.md5sums` de ese paquete. La carpeta de dpkg se lista cuando cambia: quien pone, quita o
    renombra algo en ella le cambia la fecha."""
    folder = DPKG_INFO
    try:
        sig = statsig.sig(os.stat(folder))   # antes de listarla
    except OSError:
        return []
    kept = _multiarch.get("kept")
    if kept is None or kept[0] != folder or kept[1] != sig:
        found: dict[str, list[str]] = {}
        for f in glob.glob(f"{glob.escape(folder)}/*:*.md5sums"):
            found.setdefault(os.path.basename(f).partition(":")[0], []).append(f)
        kept = _multiarch["kept"] = (folder, sig, found)
    return kept[2].get(name, [])


def _md5sums_files(pkg: str) -> list[str]:
    """Los `.md5sums` que dpkg puede haber guardado para el paquete (con y sin arquitectura)."""
    name, _, arch = pkg.partition(":")
    return [f"{DPKG_INFO}/{name}:{arch}.md5sums", f"{DPKG_INFO}/{name}.md5sums"] if arch else \
        [f"{DPKG_INFO}/{name}.md5sums", *_with_arch(name)]


_MD5_RE = re.compile(r"^[0-9a-f]{32}$")
PKG_ROOT = "/"


def verify_package(pkg: str, root: str | None = None) -> tuple[list[str], list[str]] | None:
    """(ficheros cambiados, ficheros que faltan) del paquete, contra el `.md5sums` que guardó dpkg y sin lanzar nada.

    Es lo que `dpkg --verify` da por alerta (el md5 distinto y `missing`), sin el scope de systemd que cada llamada
    abre. Rutas absolutas. None si no se puede PROBAR (sin `.md5sums`, uno que no es el sellado, una línea que dpkg no
    escribiría, un fichero que no es regular o no se puede leer): eso nunca es «limpio». En un host rpm, contra los
    digests de la cabecera firmada (como `rpm -V`, en proceso). El porqué, en `verify_package_why`."""
    return verify_package_why(pkg, root)[0]


def verify_package_why(pkg: str, root: str | None = None) -> tuple[tuple[list[str], list[str]] | None, str | None]:
    """(lo de `verify_package`, por qué no se pudo probar): None si se probó; «unverified» si el manifiesto o la cabecera
    están pero no son lo verificado (un `.md5sums` que no es el que Arx selló, una cabecera sin firma comprobada: los
    escribe root, y `dpkg --verify` o `rpm -V` leerían eso mismo); «unconfirmed» si el sello está por confirmar (lo dice
    pkgseal, que verifica todo de nuevo); «unreadable» si la base no se pudo leer. En rpm, el
    de Arx de una versión sin declaración firmada: «self_unsigned» (ver rpmtrust)."""
    if pkgdb.backend() == "rpm":
        from arx.modules import rpmtrust
        return rpmtrust.verify_package_why(pkg, root="" if not root or root == "/" else root.rstrip("/"))
    root = root or PKG_ROOT
    try:
        sums = next(s for s in _md5sums_files(pkg) if os.path.isfile(s))
        if (root in ("/", PKG_ROOT)) and _sealed_manifest(pkg, sums) is False:
            # 0.1.2 (L3-1): un manifiesto que no es el sellado no prueba nada. Con el sello por confirmar no se sabe aún
            if _seal_unconfirmed():
                return None, "unconfirmed"
            if _sealed_manifest(pkg, sums) is False:   # el guardián pudo acabar de sellar entre las dos preguntas
                return None, "unverified"
        with open(sums, encoding="utf-8", errors="replace", newline="\n") as f:
            lines = textlines(f.read())
    except (StopIteration, OSError):
        return None, "unreadable"
    from arx.modules import aptchain
    parsed = aptchain.parse_md5sums("\n".join(lines))   # revisión A2: el único lector, estricto
    if not parsed:
        return None, "unreadable"
    try:
        div = pkgdb.diversions() if root in ("/", PKG_ROOT) else {}
    except pkgdb.NoAnswer:
        return None, "unreadable"
    changed, missing, checked = [], [], 0
    for rel, digest in parsed.items():
        there = (lambda p: bool(at := os.path.join(root, p.lstrip("/"))) and os.path.lexists(at))
        rel = pkgdb.placed("/" + rel, pkg, div, there).lstrip("/")
        path = os.path.join(root, rel)
        if not os.path.lexists(path):
            missing.append("/" + rel)
        elif (current := _md5_file(path)) is None:
            return None, "unreadable"
        elif current != digest:
            changed.append("/" + rel)
        checked += 1
    return ((changed, missing), None) if checked else (None, "unreadable")


# La prueba de integridad (el md5 del fichero contra el `.md5sums` del paquete) de un hallazgo que se repite barrido tras barrido
# se guarda mientras ni el fichero ni el `.md5sums` cambien: 4,4 ms por hallazgo permanente y barrido (B78-b, P6). Solo lo
# definitivo (intacto / cambiado): lo que no se pudo probar se vuelve a intentar siempre.
INTACT_TTL_S = 600
INTACT_MAX = 512
_intact_cache: dict[tuple, tuple[float, tuple, bool]] = {}


def _file_signature(path: str) -> tuple | None:
    """Identidad del fichero: inodo, tamaño, mtime y ctime (un `touch -r` devuelve el mtime, no el ctime) y a dónde apunta."""
    from arx.modules import fsworker
    st, real = fsworker.stat(path), fsworker.realpath(path)
    if not st or real is None:
        return None
    if st["ctime_ns"] >= statsig._clock() - statsig.RACY_NS:
        return None   # recién cambiado: sin firma (statsig)
    return ((st["dev"], st["ino"], st["size"], st["mtime_ns"], st["ctime_ns"]), real)


def _intact_remember(key: tuple, signature: tuple, value: bool) -> None:
    if key not in _intact_cache and len(_intact_cache) >= INTACT_MAX:
        _intact_cache.pop(next(iter(_intact_cache)))  # lo más antiguo se olvida y se prueba otra vez
    _intact_cache[key] = (time.monotonic(), signature, value)


def intact(path: str, pkg: str) -> bool | None:
    """¿El fichero es el que instaló dpkg (o rpm)? None si no guardó su resumen (no se puede probar)."""
    key = (path, pkg)
    rpm = pkgdb.backend() == "rpm"
    sums = (pkgdb.generation(),) if rpm else tuple(_file_signature(f) for f in _md5sums_files(pkg))
    signature = (_file_signature(path), sums, _seal_generation(), None if rpm else pkgdb._diversions_sig())
    hit = _intact_cache.get(key)
    if hit and hit[1] == signature and signature[0] is not None and 0 <= time.monotonic() - hit[0] < INTACT_TTL_S:
        return hit[2]
    value = _intact_uncached(path, pkg)
    if value is not None and signature[0] is not None and not statsig.racy(signature):
        _intact_remember(key, signature, value)
    else:
        _intact_cache.pop(key, None)
    return value


def _sealed_manifest(pkg: str, sums_path: str | None) -> bool | None:
    """0.1.2 · lim-confianza (L3-1): ¿el `.md5sums` es el que Arx selló y verificó contra la firma? (pkgseal)"""
    try:
        from arx.modules import pkgseal
        return pkgseal.manifest_ok(pkg, sums_path)
    except Exception:  # noqa: BLE001 - sin sello legible, como antes
        return None


def _seal_unconfirmed() -> bool:
    try:
        from arx.modules import pkgseal
        return pkgseal.unconfirmed()
    except Exception:  # noqa: BLE001 - sin poder saberlo, no lo explica
        return False


def _seal_generation():
    try:
        return os.stat(config.state_dir() / "pkgseal.json").st_mtime_ns
    except (OSError, ValueError):
        return None


def conffile_intact(path: str, pkg: str) -> bool | None:
    """Revisión O5: ¿un fichero de configuración (conffile) es el que trajo el paquete? md5sums no los lista: dpkg guarda
    su resumen en su estado (`dpkg-query -W -f='${Conffiles}'`). None si no es un conffile de ese paquete.
    0.1.2 (L3-1): ese estado lo escribe root; solo vale si sus Conffiles son los que Arx selló.
    El gate, que no lanza procesos, lee ese estado él mismo."""
    import subprocess
    from arx.modules import pkgseal
    try:
        if pkgseal.conffiles_ok(pkg) is False:
            return None
    except Exception:  # noqa: BLE001
        pass
    if pkgdb.NO_PROCESSES:
        said = (pkgseal._status_for(pkg) or {}).get("conffiles") or {}
        try:
            want = next((said[n] for n in pkgdb.names(path, pkg) if n in said), None)
        except pkgdb.NoAnswer:
            return None
        current = _md5_file(path) if want else None
        return None if current is None else current == want
    try:
        r = runcmd.run(["dpkg-query", "-W", "-f=${Conffiles}\n", pkg], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    try:
        wanted = set(pkgdb.names(path, pkg))
    except pkgdb.NoAnswer:
        return None
    for line in textlines(r.stdout):
        f = line.split()
        if len(f) >= 2 and f[0] in wanted:
            if "obsolete" in f[2:]:
                return None
            current = _md5_file(path)
            return None if current is None else current == f[1]
    return None


def expected_digests(path: str, pkg: str) -> set[tuple[str, str]] | None:
    """{(algoritmo, resumen)} que el paquete dice de ese fichero, para quien ya tiene su contenido leído (privcontent);
    None si no lo dice o no se puede probar (las mismas condiciones que `intact`)."""
    if pkgdb.backend() == "rpm":
        from arx.modules import rpmtrust
        return rpmtrust.expected_digests(path, pkg, _variants)
    from arx.modules import aptchain
    try:
        wanted = [p.lstrip("/") for p in pkgdb.names(path, pkg)]
    except pkgdb.NoAnswer:
        return None
    for s in _md5sums_files(pkg):
        if os.path.isfile(s) and _sealed_manifest(pkg, s) is False:
            return None   # 0.1.2 (L3-1): reescrito o fabricado: con él no se prueba nada
        try:
            with open(s, encoding="utf-8", errors="replace", newline="\n") as f:
                parsed = aptchain.parse_md5sums(f.read())   # revisión A2: el único lector, estricto
        except OSError:
            continue
        if parsed is None:
            return None
        found = {("md5", parsed[rel]) for rel in wanted if rel in parsed}
        if found:
            return found
    return None


def _intact_uncached(path: str, pkg: str) -> bool | None:
    if pkgdb.backend() == "rpm":
        from arx.modules import rpmtrust
        return rpmtrust.intact(path, pkg, _variants)
    want = expected_digests(path, pkg)
    current = _md5_file(path) if want else None
    return None if current is None else ("md5", current) in want


def _trusted_yes_urls() -> list[str]:
    """Repositorios sin firma (`trusted=yes`): lo que venga de ellos no cuenta como firmado."""
    urls = []
    for f in ["/etc/apt/sources.list", *glob.glob("/etc/apt/sources.list.d/*.list")]:
        try:
            with open(f, encoding="utf-8", errors="replace", newline="\n") as f:
                for line in f:
                    m = re.match(r"^\s*deb(?:-src)?\s+\[([^\]]*)\]\s+(\S+)", line)
                    if m and re.search(r"trusted\s*=\s*yes", m.group(1)):
                        urls.append(m.group(2).rstrip("/"))
        except OSError:
            continue
    for f in glob.glob("/etc/apt/sources.list.d/*.sources"):
        try:
            with open(f, encoding="utf-8", errors="replace", newline="\n") as fh:
                text = fh.read()
        except OSError:
            continue
        for stanza in re.split(r"\n\s*\n", text):
            if re.search(r"^Trusted:\s*yes", stanza, re.M | re.I):
                m = re.search(r"^URIs:\s*(.+)$", stanza, re.M | re.I)
                urls += [u.rstrip("/") for u in (m.group(1).split() if m else [])]
    return urls


# 0.1.2 (gatepin): arx-gate no lanza procesos (pkgdb.NO_PROCESSES). Lo que diría `apt-cache policy` de los paquetes que
# le importan (los dueños de los ejecutables que pasan por el TPM, tpmusers) lo pregunta el guardián y se lo manda por el
# socket (kcover_state). Habla de la versión instalada: en el gate vale mientras la lista de dpkg de ese paquete sea la
# misma que cuando llegó (dpkg la reescribe al instalar otra versión: _pkg_mark); sin ella, TOLD_TTL_S
TOLD_TTL_S = 3600.0
TOLD_MAX = 64
_told: dict = {"at": None, "pkgs": {}, "marks": {}}


def _pkg_mark(pkg: str) -> list | None:
    """Lo instalado de ese paquete, sin procesos: el fichero de su lista de dpkg ([nombre, inodo, mtime en ns, tamaño]),
    mirado por fsworker. None si no está o no se puede mirar."""
    from arx.modules import fsworker
    found = fsworker.glob(os.path.join(pkgdb.INFO_DIR, glob.escape(pkg) + ":*.list"), limit=8) or []
    names = [pkg] + sorted(os.path.basename(p)[:-len(".list")] for p in found)
    for name in names:
        st = fsworker.stat(os.path.join(pkgdb.INFO_DIR, name + ".list"))
        if isinstance(st, dict) and st.get("ino") is not None:
            return [name, st["ino"], st.get("mtime_ns"), st.get("size")]
    return None


def tell_origins(pkgs: dict, marks: dict | None = None) -> None:
    """En el gate: lo que dijo el guardián, {paquete: ¿la versión instalada la sirve un repositorio firmado?}. `marks`:
    las de cuando se dijo (lo guardado en el estado del gate); sin ellas, las de ahora. Se suma a lo dicho antes (lo de
    un paquete que no viene esta vez sigue valiendo mientras su lista de dpkg sea la misma): un guardián que a mitad de
    una transacción no pudo preguntar por uno no borra lo que se sabía de él."""
    got = {str(k): bool(v) for k, v in list((pkgs or {}).items())[:TOLD_MAX]
           if isinstance(k, str) and isinstance(v, bool)}
    new_marks = {k: (list(marks[k]) if isinstance(marks, dict) and isinstance(marks.get(k), list)
                     else _pkg_mark(k)) for k in got}
    keep = [k for k in _told["pkgs"] if k not in got][:max(0, TOLD_MAX - len(got))]
    _told["pkgs"] = {**{k: _told["pkgs"][k] for k in keep}, **got}
    _told["marks"] = {**{k: _told["marks"].get(k) for k in keep}, **new_marks}
    _told["at"] = time.monotonic()


def told_record() -> dict:
    """Lo dicho, para guardarlo en el estado del gate."""
    return {"pkgs": dict(_told["pkgs"]), "marks": {k: v for k, v in _told["marks"].items() if v is not None}}


def restore_told(rec) -> None:
    """Lo guardado por el gate anterior: solo los paquetes cuya lista de dpkg sigue siendo la misma."""
    if not isinstance(rec, dict) or not isinstance(rec.get("pkgs"), dict) or not isinstance(rec.get("marks"), dict):
        return
    keep = {k: v for k, v in rec["pkgs"].items()
            if isinstance(rec["marks"].get(k), list) and _pkg_mark(k) == list(rec["marks"][k])}
    if keep:
        tell_origins(keep, rec["marks"])


def _told_origin(pkg: str) -> tuple[bool, str] | None:
    at = _told["at"]
    if at is None or pkg not in _told["pkgs"]:
        return None
    mark = _told["marks"].get(pkg)
    if mark is not None:
        if _pkg_mark(pkg) != mark:
            return None              # otra versión instalada desde que lo dijo: hasta que lo vuelva a decir, no se sabe
    elif not 0 <= time.monotonic() - at <= TOLD_TTL_S:
        return None
    if _told["pkgs"][pkg]:
        return True, tr("served by a signed repository (as Arx's guardian found)")
    return False, tr("the installed version is not served by a signed repository")


def origin_unknown(pkg: str) -> bool:
    """En el gate: ¿todavía no se sabe si la versión instalada la sirve un repositorio firmado? (ni el sello de pkgseal
    ni el guardián lo han dicho para la versión de ahora)"""
    if not pkgdb.NO_PROCESSES or pkgdb.backend() == "rpm":
        return False
    try:
        from arx.modules import pkgseal
        sealed = pkgseal.origin(pkg)
    except Exception:  # noqa: BLE001
        sealed = None
    if sealed in ("signed", "launchpad", "mismatch", "local"):
        return False
    return _told_origin(pkg.partition(":")[0]) is None


def _from_the_start(pkg: str) -> bool:
    try:
        from arx.modules import pkgseal
        return pkgseal.from_the_start(pkg)
    except Exception:  # noqa: BLE001 - sin sello legible no hay desde cuándo
        return False


def _pending_upgrade() -> str:
    return tr("the same package that was here when Arx sealed this host; its repository already serves a newer version")


DPKG_JOURNAL = "/var/lib/dpkg/updates"


def _journal_open() -> bool:
    """¿Tiene dpkg cambios apuntados que aún no pasó a `status`? apt solo lee ese fichero: mientras tanto dice que no está
    instalado lo que dpkg acaba de poner."""
    try:
        return any(n.isdigit() for n in os.listdir(DPKG_JOURNAL))
    except OSError:
        return False


def signed_origin(pkg: str, installed_only: bool = False) -> tuple[bool, str]:
    """¿El paquete instalado vino de un repositorio firmado? (sí/no, de dónde).

    `installed_only`: solo cuenta si la versión INSTALADA está en un repositorio firmado. Sin esa exigencia,
    un `.deb` local con el nombre de un paquete que algún repositorio sirve pasaría por firmado (HZ#7 de Q);
    para aceptar un cambio de configuración sin alerta, eso no basta. La que ya estaba al sellar este host y sigue
    igual también cuenta (pkgseal.from_the_start): es la de una actualización pendiente.

    Que el repo ya no liste la versión instalada (publicó una más nueva y este host aún no actualiza)
    NO la convierte en un .deb suelto: apt verificó su firma cuando la instaló (B43, prueba real F2:
    openssh-server quedó en «suelto» 0,00 para siempre tras un `apt update`, y su confinamiento expulsó
    sesiones de administración). Suelto es lo que ningún repositorio firmado sirve en ninguna versión.

    En un host rpm: la firma de la cabecera instalada, con una llave de un repositorio habilitado con gpgcheck."""
    if pkgdb.backend() == "rpm":
        from arx.modules import rpmtrust
        return _cached(("origin", pkg, installed_only), lambda: rpmtrust.signed_origin(pkg, installed_only))

    # 0.1.2 · lim-confianza (L3-1): que la versión instalada exista en un índice firmado no prueba que lo instalado sea
    # ESE paquete (un .deb fabricado con su nombre y su versión pasaba). Lo verificado contra la firma manda.
    try:
        from arx.modules import pkgseal
        sealed = pkgseal.origin(pkg)
    except Exception:  # noqa: BLE001
        sealed = None
    if sealed == "signed":
        return True, tr("verified against the distribution's signature")
    if sealed == "launchpad":   # Ubuntu de antes de Arx que ningún índice firmado conserva: Canonical por TLS
        return True, tr("verified against the checksum Launchpad (Canonical) publishes over TLS")
    if sealed == "mismatch":
        return False, tr("what is installed is not what the distribution signed for that version")
    if sealed == "local" and installed_only:
        # «local»: su nombre está en un índice firmado, esta versión no. Si es la que ya había al sellar este host y sigue
        # igual, lo que tiene es una actualización pendiente (dpkg, passwd…), no es un .deb suelto que alguien metió
        return (True, _pending_upgrade()) if _from_the_start(pkg) else \
            (False, tr("the installed version is not served by a signed repository"))
    if pkgdb.NO_PROCESSES:
        # H18 (campo rc3): el gate no lanza procesos (ni `apt-cache policy`). Lo que dijo el guardián (tell_origins)
        # vale; si no ha dicho nada y el sello de los paquetes (lo hace el guardián, en segundo plano) aún no lo
        # verificó, no cuenta todavía como firmado. No se guarda en caché: la vez siguiente puede saberse
        told = _told_origin(pkg.partition(":")[0]) if installed_only else None
        return told if told is not None else \
            (False, tr("not verified against the signature yet (the guard does it in the background)"))
    # «local» sin installed_only: que el índice ya no liste la versión instalada (salió una más nueva) no la hace suelta
    # (B43); lo decide la tabla de apt como siempre (lo vio el laboratorio de CI con un openssh-server sin actualizar)

    def look():
        writing = _journal_open()
        out = _q(["apt-cache", "policy", pkg.partition(":")[0]], strict=True)
        if not out:
            return False, tr("apt does not know this package")
        installed_src, any_src, inside, present = [], [], False, False
        for line in textlines(out):
            if line.startswith(" *** "):
                inside = present = True
                continue
            if re.match(r"^ {2,6}\S", line):
                inside = False  # otra versión de la tabla: la instalada quedó atrás
            m = re.match(r"^ {8}\s*-?\d+\s+(\S+)", line)
            if not m:
                continue
            any_src.append(m.group(1))
            if inside:
                installed_src.append(m.group(1))
        unsigned = _trusted_yes_urls()
        is_signed = lambda s: s != "/var/lib/dpkg/status" and not any(
            s.rstrip("/").startswith(u) for u in unsigned)
        signed = [s for s in installed_src if is_signed(s)]
        if signed:
            return True, signed[0]
        if installed_only:
            if not present and any(is_signed(s) for s in any_src) and (writing or _journal_open()):
                raise NoAnswer("dpkg is still writing its database")
            if any(is_signed(s) for s in any_src) and _from_the_start(pkg):
                return True, _pending_upgrade()
            return False, tr("the installed version is not served by a signed repository")
        if any(is_signed(s) for s in any_src):
            return True, tr("signed repository; the installed version is no longer listed "
                            "(an upgrade is pending)")
        if not any(s != "/var/lib/dpkg/status" for s in any_src):
            return False, tr("installed from a local package, not from a repository")
        return False, tr("its repository is marked trusted=yes: apt does not check its signature")
    return _cached(("origin", pkg, installed_only), look)


def source_package(pkg: str) -> str:
    found = pkgdb.lookup(pkg)
    return (found.source if found else "") or pkg.partition(":")[0]


def unit_of(pid: int) -> tuple[str, str] | None:
    """(ruta de cgroup del unit, nombre) si el proceso es de un servicio del sistema."""
    try:
        with open(f"/proc/{pid}/cgroup", encoding="utf-8", newline="\n") as f:
            line = next((ln for ln in f if ln.startswith("0::")), "")
    except OSError:
        return None
    return unit_from_cgroup(line.strip()[3:])


def system_root(cgroup_of_pid1: str | None = None) -> str:
    """Raíz de cgroups de este sistema: la del PID 1, que nadie puede mover. En un host es "".

    En un contenedor que comparte el árbol del host (`--cgroupns=host`) los servicios cuelgan de
    `…/docker-<id>.scope/`: anclarse aquí permite probarlos sin abrir la puerta a que un usuario se
    fabrique un cgroup llamado `system.slice/…` bajo su propia sesión."""
    if cgroup_of_pid1 is None:
        try:
            with open("/proc/1/cgroup", encoding="utf-8", newline="\n") as f:
                cgroup_of_pid1 = next((ln.strip()[3:] for ln in f if ln.startswith("0::")), "")
        except OSError:
            return ""
    path = cgroup_of_pid1.strip("/")
    parent, _, last = path.rpartition("/")
    if last == "init.scope":
        return parent
    return "" if path in ("", "init.scope") else path


def unit_from_cgroup(path: str, root: str | None = None) -> tuple[str, str] | None:
    root = system_root() if root is None else root
    path = path.strip("/")
    if root:
        if not path.startswith(root + "/"):
            return None  # fuera de este sistema
        rel = path[len(root) + 1:]
    else:
        rel = path
    parts = rel.split("/")
    if not parts or parts[0] not in ("system.slice", "arx.slice"):
        return None  # un servicio de usuario, una sesión o un contenedor no son servicios del sistema
    for i, comp in enumerate(parts):
        if comp.endswith(".service"):
            if not all(p.endswith(".slice") for p in parts[:i]):
                return None
            return "/".join(([root] if root else []) + parts[:i + 1]), comp
    return None


def _unit_files(unit: str) -> tuple[str | None, list[str]]:
    out = _q(["systemctl", "show", "-p", "FragmentPath", "-p", "DropInPaths", unit]) or ""
    frag, drops = None, []
    for line in textlines(out):
        key, _, value = line.partition("=")
        if key == "FragmentPath" and value:
            frag = value
        elif key == "DropInPaths":
            drops = value.split()
    return frag, drops


_ARX_CONFINE_DROPIN = re.compile(r"\A# Arx: confined without outbound network until you decide \(arx accept\)\.\n"
                                 r"\[Service\]\nExecStartPre=-/[\w/.-]+/nft add element inet arx confined[2-6] "
                                 r"'\{ \"[A-Za-z0-9@_.:\\/-]+\" \}'\n\Z")
_ARX_NFTSET_DROPIN = re.compile(r"\A# Arx: confined without outbound network until you decide \(arx accept\)\.\n"
                                r"\[Service\]\nNFTSet=cgroup:inet:arx:confined[2-6]\n\Z")


def _is_arx_dropin(path: str, text: str) -> bool:
    """Los de Arx se reconocen por su contenido exacto: un nombre parecido no basta para colarse."""
    from arx.modules import profile  # perezoso: profile importa este módulo
    name, unit = os.path.basename(path), os.path.basename(os.path.dirname(path))[:-2]
    if name == profile.DROPIN:
        want = profile.dropin_text(str(profile._files_dir() / f"{unit}.nft"))
        # el formato sin «+» lo escribió Arx ≤0.0.8rc2 (B55): sigue siendo de Arx hasta el re-pin
        return text == want or text == want.replace("ExecStartPre=-+", "ExecStartPre=-")
    if name == "90-arx-nftset.conf":   # el mismo confinamiento con systemd ≥ 254 (response.confinement)
        return bool(_ARX_NFTSET_DROPIN.match(text))
    if name == "90-arx-custody.conf":   # un servicio que lee lo que está en custodia (custodyready)
        from arx.modules import custodyready
        return custodyready.is_own(path, text)
    return name == "90-arx-confine.conf" and bool(_ARX_CONFINE_DROPIN.match(text))


def _risky_dropins(drops: list[str]) -> list[str]:
    """Drop-ins que cambian qué se ejecuta. Los de Arx (`systemctl set-property`) no cuentan."""
    bad = []
    for d in drops:
        if "/system.control/" in d:
            continue
        try:
            with open(d, encoding="utf-8", errors="replace", newline="\n") as fh:
                text = fh.read()
        except OSError:
            bad.append(d)  # sin poder leerlo, no se da por bueno
            continue
        if _RISKY_DROPIN_KEYS.search(text) and package_of(d) is None and not _is_arx_dropin(d, text):
            bad.append(d)
    return bad


def _exe(pid: int) -> str | None:
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return None


def _argv(pid: int) -> list[str]:
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return f.read().decode("utf-8", "replace").split("\0")[:-1]
    except OSError:
        return []


def _script(pid: int) -> str | None:
    """El fichero que ejecuta un intérprete: el primer argumento que no es una opción."""
    args = _argv(pid)[1:]
    for i, a in enumerate(args):
        if a in ("-m", "-c", "-e", "-E", "--eval", "-r"):
            return None  # código en línea o un módulo: no hay fichero que probar
        if a.startswith("-"):
            continue
        if not a.startswith("/"):
            try:
                a = os.path.join(os.readlink(f"/proc/{pid}/cwd"), a)
            except OSError:
                return None
        from arx.modules import fsworker   # revisión L4 (A1): la ruta sale de la línea de órdenes de otro
        st = fsworker.stat(a)
        return a if st and stat_mod.S_ISREG(st["mode"]) else None
    return None


def verify_file(path: str, deep: bool = False) -> dict:
    """¿Este binario es de un paquete firmado y está intacto? No dice nada de quién lo ejecuta."""
    from arx.modules import snapwrote
    if got := snapwrote.verified(path):
        return got
    if not available():
        return {"verified": False, "reason": tr("no package database to check it against")}
    pkg = package_of(path)
    if not pkg:
        return {"verified": False, "reason": tr("it does not belong to any package")}
    ok = intact(path, pkg)
    if ok is False:
        return {"verified": False, "package": pkg, "reason": tr("changed since its package installed it")}
    if ok is None:
        return {"verified": False, "package": pkg, "reason": tr("dpkg has no checksum for it: it cannot be proven intact")}
    signed, where = signed_origin(pkg)
    if not signed:
        return {"verified": False, "package": pkg, "reason": where}
    from arx.modules import trust  # perezoso: trust importa este módulo
    # sin esperar: si las pruebas de confianza aún no están, manda la procedencia, y el resultado llega
    # por la vigilancia del servicio (que confina lo que no pase)
    t = trust.assess_async(pkg, deep=deep)
    if t["state"] == "done" and not t["trusted"]:  # firmado pero envenenado: lo decide la confianza por capas
        return {"verified": False, "package": pkg, "origin": where, "trust": t["score"], "reason": t["reason"]}
    return {"verified": True, "package": pkg, "origin": where, "trust": t.get("score"),
            "reason": tr("package {pkg} from a signed repository, intact", pkg=pkg)}


def init_script(frag: str | None) -> str | None:
    """El guion de /etc/init.d que envuelve una unidad escrita por systemd al arrancar. Esa unidad no es de ningún paquete: lo
    es su guion. None si no es una de esas o si lanza algo más que ese guion."""
    from arx.modules import fsworker, knownunits
    if not frag or not frag.startswith(f"{knownunits.RUNTIME}/generator.late/"):
        return None
    got = fsworker.read(frag, 65536)
    script = knownunits._script_of(got[1].decode("utf-8", "replace")) if got else None
    st = fsworker.stat(script, follow=False) if script else None
    return script if st and stat_mod.S_ISREG(st["mode"]) else None


def unit_package(frag: str | None) -> str | None:
    """El paquete que trae una unidad: el de su fichero o, si la escribió systemd a partir de un guion de arranque, el de ese
    guion, que tiene que estar como lo trajo."""
    if not frag:
        return None
    if pkg := package_of(frag):
        return pkg
    script = init_script(frag)
    pkg = package_of(script) if script else None
    return pkg if pkg and (intact(script, pkg) is True or conffile_intact(script, pkg) is True) else None


def verify_process(pid: int) -> dict:
    """La prueba completa para un proceso que atiende la red: paquete, firma, integridad y unit."""
    exe = _exe(pid)
    if not exe:
        return {"verified": False, "gone": True, "reason": tr("the process is gone or cannot be read")}
    from arx.modules import exeid
    if exe.endswith(" (deleted)") and exeid.of(pid, exe) not in (exeid.COPY, exeid.UPDATED):
        return {"verified": False, "reason": tr("its executable was deleted from disk")}
    exe = exe.removesuffix(" (deleted)")
    base = exeid.verify(pid, exe, deep=True)  # atiende la red: la prueba completa, también contra el repositorio
    if not base["verified"]:
        return base
    pkg = base["package"]
    if base.get("snap"):
        return _verify_snap(pid, exe, base)
    origin_src = source_package(pkg)
    if _INTERPRETER_RE.match(os.path.basename(exe)):
        script = _script(pid)
        spkg = package_of(script) if script else None
        if not script or not spkg:
            return {**base, "verified": False,
                    "reason": tr("an interpreter running code that is not from any package")}
        sv = verify_file(script)
        if not sv["verified"]:
            return {**sv, "verified": False}
        pkg, origin_src = spkg, source_package(spkg)
    unit = unit_of(pid)
    if not unit:
        return {**base, "verified": False, "reason": tr("not started by a system service")}
    cg_path, name = unit
    frag, drops = _unit_files(name)
    upkg = unit_package(frag)
    if not upkg and (script := init_script(frag)) and package_of(script):
        return {**base, "verified": False, "unit": name,
                "reason": tr("its start script {path} is not as its package shipped it", path=script)}
    if not upkg:
        return {**base, "verified": False, "unit": name,
                "reason": tr("its unit {unit} is not from any package", unit=name)}
    if source_package(upkg) != origin_src:
        return {**base, "verified": False, "unit": name,
                "reason": tr("its unit and its binary come from different packages")}
    bad = _risky_dropins(drops)
    if bad:
        return {**base, "verified": False, "unit": name,
                "reason": tr("a drop-in changes what {unit} runs: {path}", unit=name, path=bad[0])}
    return {**base, "unit": name, "cgroup": cg_path,
            "reason": tr("{unit} from package {pkg}, signed repository, intact", unit=name, pkg=pkg)}


def _verify_snap(pid: int, exe: str, base: dict) -> dict:
    """Lo que falta por probar de un programa de un snap de fiar: que lo que interpreta también lo sea, y que lo arrancó el
    servicio de ese snap."""
    from arx.modules import snapwrote
    if _INTERPRETER_RE.match(os.path.basename(exe)) and not snapwrote.runs(pid, _script(pid)):
        return {**base, "verified": False, "reason": tr("an interpreter running code that is not from any package")}
    unit = unit_of(pid)
    if not unit:
        return {**base, "verified": False, "reason": tr("not started by a system service")}
    cg_path, name = unit
    seller, snap = snapwrote.serves(pid, name)
    if not snapwrote.trusted(seller):
        return {**base, "verified": False, "unit": name,
                "reason": tr("its unit {unit} is not from any package", unit=name) if not snap else
                tr("its unit and its binary come from different packages")}
    return {**base, "unit": name, "cgroup": cg_path, "package": f"snap:{snap}", "snap": snap, "origin": seller.user}


# ── señales de daño: deciden entre suspender y confinar ──────────────────────
def _exists(path: str) -> bool:
    """¿Sigue el fichero ahí? La ruta es la del ejecutable de otro: se mira en el trabajador con plazo (A1)."""
    from arx.modules import fsworker
    return fsworker.stat(path) is not None


def _user_of(pid: int) -> str | None:
    import pwd
    try:
        return pwd.getpwuid(os.stat(f"/proc/{pid}").st_uid).pw_name
    except (OSError, KeyError):
        return None


def _ppid(pid: int) -> int | None:
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            raw = f.read().decode("utf-8", "replace")
        return int(raw.rsplit(")", 1)[1].split()[1])
    except (OSError, IndexError, ValueError):
        return None


def _login_user(pid: int) -> str | None:
    import pwd
    try:
        with open(f"/proc/{pid}/loginuid", newline="\n") as f:
            uid = int(f.read().strip())
        return None if uid == 4294967295 else pwd.getpwuid(uid).pw_name
    except (OSError, ValueError, KeyError):
        return None


# Los accesos nuevos del barrido en curso: un programa que aparece en el mismo barrido que el acceso que lo trajo aún
# no encuentra ese acceso registrado (señuelo, laboratorio de intrusión: el binario del bot salía «sin sesión
# desconocida» y no quedaba retenido). guard los fija antes de preparar los hallazgos y los limpia después.
_batch_logins: frozenset = frozenset()


def set_batch_logins(users) -> None:
    global _batch_logins
    _batch_logins = frozenset(u for u in users or () if isinstance(u, str) and u)


def _from_web_server(pid: int) -> bool:
    """¿Corre en la unidad de un servidor web o de PHP, con la cuenta que sea (un pool por sitio)?"""
    from arx.modules import response, webworkers
    return webworkers.serves(response._cgroup_of(pid))


def _engine_update(exe: str, pids: list[int]) -> dict | None:
    from arx.modules import engineup
    return engineup.update_of(exe, pids)


def _engine_part(exe: str, pids: list[int]) -> dict | None:
    from arx.modules import engineup
    return engineup.part_of(exe, pids)


def _only_unread(f: dict) -> bool:
    """¿La única señal es que no dio tiempo a leer el fichero entero? El programa de k3s pasa de 200 MB: de uno con su
    origen probado eso no dice nada."""
    hits = [h.get("rule") for h in (f.get("sandbox") or {}).get("hits") or []]
    return hits == ["analysis-budget"] and f["harm"] == [tr("static analysis flagged it")]


def _said_of_update(up: dict) -> str:
    at = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(up["at"]))
    who = tr("the work window {id} of {account}", id=up["window"], account=up["account"]) if up.get("window") \
        else tr("the login session of {account}", account=up["account"])
    return tr("{wrapper} was replaced on {at} from {who}, and the engine took its new program out of it. It keeps its network. "
              "If this update was yours, accept the new program with the arx accept command of this alert; if not, someone "
              "is using that account", wrapper=up["wrapper"], at=at, who=who)


def _runs_its_unit(pid: int, exe: str) -> bool:
    from arx.modules import boxpkg
    try:
        return bool(boxpkg.runs_its_unit(pid, exe))
    except (OSError, ValueError):
        return False


def harm_signals(exe: str, pids: list[int], finding: dict, births: dict | None = None, boxed: bool = False) -> list[str]:
    """Lo que hace pensar en daño local, más allá de la red: con cualquiera de estas, se suspende.

    `births` ({pid: nacimiento}): los pids de un evento ya pasado (el exec que vio el vigilante). Solo cuenta lo que
    sigue siendo ESE proceso: si el número ya es de otro, lo que diga /proc de él (otro programa, su padre, su cuenta)
    no es del que se juzga (en el runner de la CI, un 4242 vivo de verdad daba «su fichero se borró mientras corre»)."""
    # `boxed`: corren dentro de un contenedor; esa ruta en el host es otro fichero, o ninguno
    from arx.modules import procsig, response  # perezoso: response importa este módulo

    signals = []
    if exe.startswith(_SUSPECT_DIRS):
        signals.append(tr("runs from a temporary directory"))
    if any(part.startswith(".") for part in exe.split("/") if part):
        signals.append(tr("hidden path"))
    if (finding.get("sandbox") or {}).get("verdict") in ("malicious", "suspicious"):
        signals.append(tr("static analysis flagged it"))
    live = [p for p in pids if _exe(p) and (births is None or (births.get(p) is not None
                                                               and procsig.birth_of(p) == births.get(p)))]
    if any((_exe(p) or "").endswith(" (deleted)") for p in live) or (live and not boxed and not _exists(exe)):
        signals.append(tr("its file was deleted while it runs"))
    for p in live:
        if boxed and _runs_its_unit(p, exe):
            continue      # el nginx de un contenedor, con la cuenta y el padre de cualquier nginx
        parent = _ppid(p)
        pexe = os.path.basename((_exe(parent) or "").removesuffix(" (deleted)")) if parent else ""
        if _user_of(p) in _NET_USERS or _NET_PARENT_RE.match(pexe) or _from_web_server(p):
            signals.append(tr("started by a network service (webshell pattern)"))
            break
    flagged = {str(e.get("item", "")).partition("@")[0]
               for e in response.load_findings().values()
               if e.get("kind") == "login_users" and not e.get("human_cleared")} | _batch_logins
    if any(_login_user(p) in flagged for p in live):
        signals.append(tr("comes from a session the baseline does not know"))
    return signals


# ── enriquecer un hallazgo ───────────────────────────────────────────────────
def _listener_pids(proto: str, port: int, exposed: object = None) -> list[int]:
    """Quién escucha en ese puerto. Con `exposed`, solo quien lo hace con ese alcance: en el 68 el cliente DHCP del
    sistema escucha en su interfaz y otro servicio puede escuchar en todas, y son dos entradas distintas de la base."""
    from arx.modules import recon
    pids, same = [], []
    for p in recon.collect_ports():
        local = str(p.get("local", ""))
        if p.get("proto") == proto and local.rsplit(":", 1)[-1] == str(port):
            found = [int(x) for x in re.findall(r"pid=(\d+)", str(p.get("process", "")))]
            pids += found
            same += found if exposed and p.get("exposed") == exposed else []
    return list(dict.fromkeys(same or pids))


def _enrich_boxed(f: dict, exe: str, found: list) -> dict:
    """Un programa nuevo que solo corre dentro de contenedores de sistema: se dice en cuál y se juzga por lo que hace (el
    fichero de esa ruta en el host es otro). Lo que se pueda contener, por proceso."""
    from arx.modules import containers
    boxes = {b["id"]: b for _p, _b, b in found}
    label = containers.labelled(next(iter(boxes.values())))
    f["container"] = label
    more = f" (+{len(boxes) - 1})" if len(boxes) > 1 else ""
    f["detail"] = tr("{detail} · container {container}", detail=f.get("detail", ""),
                     container=containers.describe(label) + more)
    births = {str(p): born for p, born, _box in found}
    f["target"] = {**(f.get("target") or {}), "pids": [p for p, _b, _box in found], "births": births}
    reason = tr("it runs inside a container with a system of its own: its packages are not this host's")
    f["provenance"] = {"verified": False, "reason": reason}
    f["harm"] = harm_signals(exe, [p for p, _b, _box in found], f, {p: b for p, b, _box in found}, boxed=True)
    if f["harm"]:
        f["sev"] = "high"
    elif f.get("sev") == "low":
        f["sev"] = "med"
    f["why"] = f"{f.get('why', '')} · " + ("; ".join(f["harm"]) or reason)
    return f


def enrich(finding: dict) -> dict:
    """Añade al hallazgo `provenance` (y para un ejecutable, `harm`). Nunca lanza.

    Sin estos campos, response se comporta como antes: contener todo lo nuevo.
    """
    kind = finding.get("kind")
    target = finding.get("target") or {}
    f = dict(finding)
    if kind == "listen_ports" and target.get("port") and not target.get("gone"):  # lo que ya cerró trae lo suyo
        pids = _listener_pids(str(target.get("proto", "tcp")), int(target["port"]), target.get("exposed"))
        if not pids:
            f["provenance"] = {"verified": False, "reason": tr("no owning process found")}
            return f
        from arx.modules import containers
        box = containers.of_pids(pids)
        if box:  # un despliegue (docker run -p, compose up), no un programa que abre un puerto por su cuenta
            f["container"] = box
            f["sev"] = "med"
            f["detail"] = tr("{detail} · container {container}", detail=f.get("detail", ""),
                             container=containers.describe(box))
            extra = [tr("privileged") if box.get("privileged") else "",
                     tr("host network") if box.get("host_network") else ""]
            f["why"] = f"{f.get('why', '')} · " + tr(
                "published by the Docker daemon for a container ({flags}): alerted, not blocked",
                flags=", ".join(x for x in extra if x) or tr("bridge network"))
            f["provenance"] = {"verified": False, "reason": tr("a container port"), "pids": pids}
            return f
        # Todos los que escuchan deben probarlo, salvo el que ya no está: un servicio que se demoniza (nginx con
        # `daemon on`) abre el puerto, se bifurca y el primero termina. Con el vigía de puertos cada 2 s, la lista
        # podía traer ese pid y el puerto de un nginx recién instalado quedaba bloqueado (lima-lab, Debian 13,
        # 0.0.9.1). Si no queda ninguno, se decide en otro barrido, nunca «sin probar».
        results = [r for r in (verify_process(p) for p in pids) if not r.get("gone")]
        if not results:
            raise NoAnswer("every process listening on the port exited while it was being checked")
        bad = next((r for r in results if not r["verified"]), None)
        f["provenance"] = {**(bad or results[0]), "pids": pids}
        f["why"] = f"{f.get('why', '')} · {f['provenance']['reason']}"
        if target.get("proto", "tcp") == "tcp":
            from arx.modules import portwatch
            f["target"] = dict(target)
            portwatch.say_opener(f, portwatch.opener_of(int(target["port"]), pids))
        return f
    if kind in ("executables", "processes"):
        exe = str(target.get("exe") or target.get("process") or "")
        if not exe.startswith("/"):
            return f
        from arx.modules import response
        pids = [p for p in response._pids_for_exe(exe) if p > 1 and p != os.getpid()]
        from arx.modules import containers, exeid, sensors
        # el que se vio pudo ser del host y haber salido ya: solo es del contenedor si la pasada no lo vio en el host
        if not pids and sensors.only_in_systems(exe) and (found := containers.in_systems(exe)):
            return _enrich_boxed(f, exe, found)
        odd = next((p for p in pids if exeid.another(p, exe)), None)   # uno que corre otra cosa con esa ruta
        prov = verify_file(exe) if odd is None else exeid.verify(odd, exe)
        f["provenance"] = prov
        if prov["verified"]:
            return f
        f["harm"] = harm_signals(exe, pids, f)
        plain = not f["harm"] or _only_unread(f)
        up = _engine_update(exe, pids) if plain else None
        part = _engine_part(exe, pids) if plain and not up else None
        if up:
            f["harm"], f["engine_update"], f["sev"] = [], up, "high"
            f["detail"] = tr("the engine of this node, {unit}, was updated and now runs a new program: {exe}. Programs that "
                             "came with it: {n}", unit=up["unit"], exe=exe, n=len(up["parts"]))
            f["why"] = _said_of_update(up)
        elif part:
            f["harm"], f["engine_part"], f["why"] = [], part["exe"], _said_of_update(part)
        elif f["harm"]:
            f["sev"] = "high"
            f["why"] = f"{f.get('why', '')} · " + "; ".join(f["harm"])
        elif f.get("sev") == "low":
            # en un directorio del sistema, pero de ningún paquete: la ruta ya no basta para fiarse
            f["sev"] = "med"
            f["why"] = f"{f.get('why', '')} · {prov['reason']}"
    return f
