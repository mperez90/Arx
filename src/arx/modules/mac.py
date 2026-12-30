"""Arx · mac: que SELinux y AppArmor sigan defendiendo (W9, 0.1.0)

Desactivar el control de acceso obligatorio es lo primero que hace quien quiere que la política no le estorbe, y casi
nunca hace ruido:
  · SELinux: `setenforce 0` (todo pasa a permissive al instante), SELINUX=permissive o disabled en /etc/selinux/config
    (al siguiente arranque) o, lo más sigiloso, `semanage permissive -a httpd_t`: el modo global sigue en enforcing y
    solo ese servicio queda sin política.
  · AppArmor: un perfil que pasa de enforce a complain (`aa-complain`) o que se descarga (`aa-disable`).

El estado se expresa en ítems del conjunto `mac` de la base: «selinux:<modo>», «selinux-config:<modo>»,
«selinux-permissive:<tipo>», «apparmor:<modo>:<perfil>». Un debilitamiento es lo que no estaba al sellar (ni se
aceptó después): un modo que deja de ser enforcing, un dominio nuevo en permissive, un perfil que estaba en enforce y
ya no. Lo legítimo que desaparece no avisa: el perfil de un programa que ya no existe (se desinstaló) o el de un snap
(van y vienen con cada snap).
"""
from __future__ import annotations

import glob
import os
import re

from arx.i18n import tr
from arx.modules import selinux
from arx.textio import textlines

SELINUX_CONFIG = "/etc/selinux/config"
SELINUX_STORES = ("/var/lib/selinux/{t}/active/modules", "/etc/selinux/{t}/active/modules")
APPARMOR_PROFILES = "/sys/kernel/security/apparmor/profiles"
_STRONG = ("enforce", "kill")             # lo que defiende
_WEAK = ("complain", "unconfined", "prompt")
MAX_PROFILES = 5000
MAX_DOMAINS = 2000


def selinux_config(path: str | None = None) -> tuple[str | None, str]:
    """(SELINUX=, SELINUXTYPE=) del fichero que manda en el arranque siguiente."""
    mode, ptype = None, "targeted"
    try:
        with open(path or SELINUX_CONFIG, encoding="utf-8", errors="replace", newline="\n") as f:
            for line in f:
                k, sep, v = line.strip().partition("=")
                v = v.strip().strip('"').lower()
                if not sep or not v:
                    continue
                if k.strip() == "SELINUX" and v in ("enforcing", "permissive", "disabled"):
                    mode = v
                elif k.strip() == "SELINUXTYPE" and v.replace("_", "").replace("-", "").isalnum():
                    ptype = v
    except OSError:
        pass
    return mode, ptype


def permissive_domains(ptype: str = "targeted") -> set[str]:
    """Los dominios puestos en permissive con semanage (módulos «permissive_<tipo>» de la política activa)."""
    out: set[str] = set()
    for store in SELINUX_STORES:
        for p in glob.glob(os.path.join(store.format(t=ptype), "*", "permissive_*"))[:MAX_DOMAINS]:
            name = os.path.basename(p)[len("permissive_"):]
            if name and name.replace("_", "").isalnum():
                out.add(name)
    return out


def apparmor_profiles(path: str | None = None) -> dict[str, str] | None:
    """{perfil: modo} de los perfiles cargados, o None si AppArmor no está (o no se puede leer)."""
    try:
        with open(path or APPARMOR_PROFILES, encoding="utf-8", errors="replace", newline="\n") as f:
            lines = textlines(f.read(4 << 20))
    except OSError:
        return None
    out: dict[str, str] = {}
    for line in lines[:MAX_PROFILES]:
        name, sep, mode = line.rstrip().rpartition(" (")
        if sep and mode.endswith(")") and name:
            out[name] = mode[:-1]
    return out


def state() -> list[str]:
    """Los ítems del estado de ahora (lo que se sella y se compara)."""
    items: set[str] = set()
    mode = selinux.mode()
    cfg, ptype = selinux_config()
    if mode != "disabled" or cfg:
        items.add(f"selinux:{mode}")
    if cfg:
        items.add(f"selinux-config:{cfg}")
    if mode != "disabled":
        items |= {f"selinux-permissive:{d}" for d in permissive_domains(ptype)}
    profiles = apparmor_profiles()
    if profiles is not None:  # AppArmor está (aunque sin perfiles: aa-teardown los descarga todos)
        items.add("apparmor-present")
    for name, m in (profiles or {}).items():
        items.add(f"apparmor:{m}:{name}")
    return sorted(items)


UNLOAD_MANY = 5   # más perfiles descargados de golpe: un solo aviso (aa-teardown, systemctl stop apparmor)


def _snap(name: str) -> bool:
    return name.startswith(("snap.", "snap-update-ns.")) or "/snap/" in name


def _gone_program(name: str) -> bool:
    """¿Es el perfil de un programa que ya no está? (desinstalado: su perfil se va con él)"""
    return name.startswith("/") and not os.path.exists(name)


# Incus y LXD cargan un perfil por instancia y por red (y uno de un solo uso para desempaquetar cada imagen) y lo retiran
# al pararlas: «incus-web1_</var/lib/incus>», «incus_dnsmasq-incusbr0_</var/lib/incus>», «incus_archive-<uuid>»
_INSTANCE = re.compile(r"(incus|lxd)(?:_([a-z]+))?-([^/<>]+?)(_</[^<>]*>)?")
CGROUPS, NETS, RUN = "/sys/fs/cgroup", "/sys/class/net", "/run"
# dónde deja LXD el pid de sus máquinas virtuales (Incus, en RUN); el del snap, en sus propios directorios
LXD_LOGS = ("/var/log/lxd", "/var/snap/lxd/common/lxd/logs")


def _gone_instance(name: str) -> bool:
    """¿Es el perfil de una instancia, una red o una tarea de Incus o LXD que ya no está en marcha? Si sigue, su perfil
    no tenía por qué irse."""
    m = _INSTANCE.fullmatch(name)
    if m is None:
        return False
    engine, task, who, where = m.groups()
    if who in (".", "..") or (where is None and task is None):
        return False
    if task == "dnsmasq":
        return not os.path.exists(f"{NETS}/{who}")
    if task is not None:
        return True
    return not (_has_cgroup(f"{CGROUPS}/lxc.payload.{who}") or _has_cgroup(f"{CGROUPS}/systemd/lxc.payload.{who}")
                or any(os.path.exists(f"{d}/{who}/qemu.pid") for d in (f"{RUN}/{engine}", *LXD_LOGS)))


# el perfil de serie de cada motor de contenedores no está en /etc/apparmor.d: lo carga el motor al lanzar uno, y tras
# arrancar la máquina no vuelve hasta el siguiente (Podman 5.4 en Debian 13, «containers-default-0.62.2»)
_ENGINE = re.compile(r"(containers-default|docker-default|cri-containerd\.apparmor\.d|crio-default|nerdctl-default)"
                     r"(?:-[0-9][0-9A-Za-z.+~-]*)?")


def _idle_engine(name: str, loaded: dict[str, str]) -> bool:
    """¿Es el perfil de serie de un motor sin contenedores en marcha, o que ya carga el de otra versión suya?"""
    m = _ENGINE.fullmatch(name)
    if m is None:
        return False
    for other, mode in loaded.items():
        n = _ENGINE.fullmatch(other)
        if n is not None and n.group(1) == m.group(1) and mode in _STRONG:
            return True
    from arx.modules import containers
    return not containers.any_running()


def _has_cgroup(path: str) -> bool:
    """¿Está ese cgroup, visto en la copia del árbol? Si no se puede saber, se da por presente: el aviso no se calla."""
    from arx.modules import selfprotect
    try:
        selfprotect._cg_stat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return True


def detect(known, now: list[str] | None = None) -> list[dict]:
    known = set(known or ())
    now_items = set(state() if now is None else now)
    out: list[dict] = []
    was_enforcing = "selinux:enforcing" in known or "selinux-config:enforcing" in known
    for mode in ("permissive", "disabled"):
        item = f"selinux:{mode}"
        if item in now_items and item not in known and was_enforcing:
            out.append(_finding("crit", item, tr("SELinux is no longer enforcing: it is {mode} now", mode=mode),
                                tr("with SELinux in permissive the policy only logs: nothing it would deny is "
                                   "denied. setenforce 0 is the first thing an intruder tries; it lasts until reboot")))
        item = f"selinux-config:{mode}"
        if item in now_items and item not in known and "selinux-config:enforcing" in known:
            out.append(_finding("high", item,
                                tr("/etc/selinux/config now says SELINUX={mode}: from the next boot", mode=mode),
                                tr("the next reboot starts without SELinux enforcing; nobody legitimate changes it "
                                   "without saying so")))
    for item in sorted(i for i in now_items - known if i.startswith("selinux-permissive:")):
        dom = item.split(":", 1)[1]
        out.append(_finding("high", item, tr("SELinux domain {domain} was made permissive", domain=dom),
                            tr("semanage permissive leaves one service without policy while the rest keeps "
                               "enforcing: it does not show in getenforce")))
    profiles = {i.split(":", 2)[2]: i.split(":", 2)[1] for i in now_items if i.startswith("apparmor:")}
    # presente = su lista se puede leer, aunque esté vacía (si no, descargarlos TODOS no avisaba)
    have_aa = "apparmor-present" in now_items or any(i.startswith("apparmor:") for i in now_items)
    if "apparmor-present" in known and not have_aa and "apparmor-off" not in known:
        out.append(_finding("high", "apparmor-off", tr("AppArmor is no longer active"),
                            tr("no profile confines anything (the system started without it, or its filesystem "
                               "is gone)")))
    unloaded: list[str] = []
    for item in sorted(i for i in known if i.startswith("apparmor:")):
        _, was, name = item.split(":", 2)
        if was not in _STRONG:
            continue
        cur = profiles.get(name)
        if cur in _STRONG:
            continue
        if cur in _WEAK:
            new = f"apparmor:{cur}:{name}"
            if new not in known:
                out.append(_finding("high", new, tr("AppArmor profile {name} went from {was} to {mode}", name=name,
                                                    was=was, mode=cur),
                                    tr("in complain mode the profile only logs: the program it confines can do "
                                       "anything its user can")))
        elif cur is None and have_aa and not _snap(name) and not _gone_program(name) \
                and not _gone_instance(name) and not _idle_engine(name, profiles):
            if f"apparmor-unloaded:{name}" not in known:
                unloaded.append(name)
    if len(unloaded) > UNLOAD_MANY and "apparmor-teardown" not in known:
        out.append(_finding("high", "apparmor-teardown",
                            tr("{n} AppArmor profiles were unloaded at once: {names}", n=len(unloaded),
                               names=", ".join(unloaded[:5])),
                            tr("unloading every profile (aa-teardown, systemctl stop apparmor) leaves every program "
                               "it confined unconfined")))
    elif len(unloaded) <= UNLOAD_MANY:
        for name in unloaded:
            out.append(_finding("med", f"apparmor-unloaded:{name}", tr("AppArmor profile {name} was unloaded",
                                                                       name=name),
                                tr("its program is still there and now runs unconfined (aa-disable, or "
                                   "apparmor_parser -R)")))
    return out


def strengthened(known, now: list[str]) -> tuple[list[str], list[str]]:
    """A4 (campo, Rocky 9): sellado con SELinux en permissive y puesto después en enforcing, `setenforce 0` no avisaba:
    la base seguía diciendo permissive. Lo que defiende más que lo aprendido se adopta, y lo más débil que sustituye
    sale de la base. (ítems que añadir, ítems que retirar)"""
    known, now_set = set(known or ()), set(now or ())
    add, retire = [], []

    def swap(strong: str, weak: list[str]) -> None:
        if strong in now_set and strong not in known:
            add.append(strong)
            retire.extend(w for w in weak if w in known)
    swap("selinux:enforcing", ["selinux:permissive", "selinux:disabled"])
    swap("selinux-config:enforcing", ["selinux-config:permissive", "selinux-config:disabled"])
    swap("apparmor-present", ["apparmor-off", "apparmor-teardown"])
    for item in sorted(now_set - known):
        if item.startswith("apparmor:") and item.split(":", 2)[1] in _STRONG:
            name = item.split(":", 2)[2]
            add.append(item)
            retire.extend(k for k in known if k == f"apparmor-unloaded:{name}" or (
                k.startswith("apparmor:") and k.split(":", 2)[2] == name and k.split(":", 2)[1] in _WEAK))
    if "selinux:enforcing" in now_set:   # un dominio que dejó de ser permissive: si vuelve a serlo, avisa
        retire.extend(k for k in known if k.startswith("selinux-permissive:") and k not in now_set)
    return add, sorted(set(retire))


def _finding(sev: str, item: str, detail: str, why: str) -> dict:
    return {"sev": sev, "kind": "mac_weakened", "detail": detail, "why": why,
            "target": {"item": item}, "set": "mac", "item": item, "fp_key": f"mac_weakened|{item}"}


def summary() -> str:
    """Una línea para `arx doctor` y `arx status`."""
    mode = selinux.mode()
    cfg, ptype = selinux_config()
    parts = []
    if mode != "disabled":
        doms = permissive_domains(ptype)
        parts.append(tr("SELinux {mode} ({ptype})", mode=mode, ptype=ptype)
                     + (tr(" · {n} permissive domain(s)", n=len(doms)) if doms else ""))
    aa = apparmor_profiles()
    if aa:
        enf = sum(1 for m in aa.values() if m in _STRONG)
        parts.append(tr("AppArmor: {enf} profile(s) enforcing, {other} not", enf=enf, other=len(aa) - enf))
    return " · ".join(parts) if parts else tr("neither SELinux nor AppArmor is active")
