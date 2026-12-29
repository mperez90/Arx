"""Arx · hardening — cuánto cuesta entrar en este servidor, de 0 a 100, y qué hacer para subirlo (W6, 0.1.0).

Al estilo de Lynis o de los benchmarks de CIS, pero corto y accionable: cada comprobación tiene un peso, dice por qué
importa y trae su arreglo en un comando. Las que Arx puede aplicar y deshacer solo (parámetros del kernel por
sysctl, SSH, NoExecPaths) son propuestas de `arx proposals`; las demás, el comando para ti.

  · Puntuación = peso de lo que está bien ÷ peso de lo que aplica aquí × 100. Lo que no se puede comprobar en este
    host (no hay sshd, no es Linux) no cuenta ni a favor ni en contra.
  · Algunas valen a medias (el gate en observación vale menos que en prevención).
  · Solo lectura y barato: ficheros de /proc y /sys, `sshd -T`, el cortafuegos del equipo (con plazo). Nada se cambia aquí.
"""
from __future__ import annotations

import glob
import os
import re
import time

from arx import config, runcmd
from arx.i18n import tr
from arx.textio import kernel_set, textlines

SYSCTL_DROPIN = "/etc/sysctl.d/90-arx-hardening.conf"
PROC_SYS = "/proc/sys"
CMD_TIMEOUT_S = 5

# clave sysctl → (valor bueno, comparación, peso, título, por qué)
SYSCTLS = {
    "kernel.yama.ptrace_scope": ("1", ">=", 4, "only a parent process can be traced (ptrace)",
                                 "stops a compromised process from reading the memory (keys, passwords) of others"),
    "kernel.kptr_restrict": ("1", ">=", 3, "kernel addresses hidden from normal users",
                             "kernel exploits need those addresses"),
    "kernel.dmesg_restrict": ("1", ">=", 3, "the kernel log only for root",
                              "it leaks addresses and hardware details useful to an exploit"),
    "kernel.unprivileged_bpf_disabled": ("1", ">=", 3, "no eBPF for normal users",
                                         "unprivileged eBPF has been a frequent way to root"),
    "fs.suid_dumpable": ("0", "==", 2, "no core dumps of setuid programs",
                         "a dump of a privileged program can contain secrets"),
    "fs.protected_symlinks": ("1", ">=", 2, "no following other users' links in shared directories",
                              "classic /tmp link attacks"),
    "fs.protected_hardlinks": ("1", ">=", 2, "no hard links to files you do not own",
                               "classic privilege escalation through hard links"),
    "fs.protected_fifos": ("1", ">=", 1, "protected FIFOs in shared directories", "spoofing in /tmp"),
    "fs.protected_regular": ("1", ">=", 1, "protected files in shared directories", "spoofing in /tmp"),
    "net.ipv4.tcp_syncookies": ("1", "==", 2, "SYN cookies on", "keeps a SYN flood from filling the queue"),
    "net.ipv4.conf.all.accept_redirects": ("0", "==", 2, "ICMP redirects ignored",
                                           "an attacker on the network could reroute traffic"),
    "net.ipv4.conf.all.accept_source_route": ("0", "==", 1, "source-routed packets refused",
                                              "lets a sender choose the path of its packets"),
}
WEAK_SSH = re.compile(r"(^|,)(diffie-hellman-group1-sha1|diffie-hellman-group-exchange-sha1|diffie-hellman-group14-sha1|"
                      r"3des-cbc|aes(128|192|256)-cbc|blowfish-cbc|arcfour\w*|hmac-md5\w*|hmac-sha1(-96)?|"
                      r"umac-64@openssh\.com)(,|$)")


def _read(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            return f.read().strip()
    except OSError:
        return None


def _sysctl_path(key: str) -> str:
    return os.path.join(PROC_SYS, *key.split("."))


def sysctl(key: str) -> str | None:
    return _read(_sysctl_path(key))


def _good(value: str | None, want: str, op: str) -> bool | None:
    if value is None:
        return None
    try:
        v, w = int(value.split()[0]), int(want)
    except (ValueError, IndexError):
        return None
    return v >= w if op == ">=" else v == w


def _run(argv: list[str]) -> str | None:
    return runcmd.output(argv, timeout=CMD_TIMEOUT_S, need_binary=True)


def _item(id_: str, weight: int, ok, title: str, why: str, fix: str = "", proposal: str | None = None,
          group: str = "system") -> dict:
    """`ok`: True/False, una fracción 0-1, o None (no aplica aquí)."""
    if isinstance(ok, bool):
        got = 1.0 if ok else 0.0
    elif ok is None:
        got = None
    else:
        got = max(0.0, min(1.0, float(ok)))
    return {"id": id_, "weight": weight, "got": got, "title": title, "why": why, "fix": fix, "proposal": proposal,
            "group": group}


# ── SSH ──────────────────────────────────────────────────────────────────────
def _ssh(eff: dict | None) -> list[dict]:
    if eff is None:
        return [_item("ssh", 0, None, tr("SSH"), "", group="ssh")]
    pw = eff.get("passwordauthentication")
    kbd = eff.get("kbdinteractiveauthentication") or eff.get("challengeresponseauthentication")
    root = eff.get("permitrootlogin")
    algos = ",".join(eff.get(k, "") for k in ("kexalgorithms", "ciphers", "macs"))
    return [
        _item("ssh-password", 10, pw == "no" and kbd != "yes", tr("SSH only with keys, no passwords"),
              tr("a weak or stolen password is enough to get in, and brute force never stops"),
              "arx proposals apply ssh-no-password", "ssh-no-password", "ssh"),
        _item("ssh-root", 8, root in ("no", "without-password", "prohibit-password", "forced-commands-only"),
              tr("root cannot log in over SSH with a password"),
              tr("root is the account every attacker tries first"),
              "arx proposals apply ssh-root-key-only", "ssh-root-key-only", "ssh"),
        _item("ssh-algorithms", 4, not WEAK_SSH.search(algos.replace(" ", "")), tr("no weak SSH algorithms"),
              tr("SHA-1 key exchange, CBC ciphers and MD5/SHA-1 MACs can be attacked"),
              tr("remove them from KexAlgorithms, Ciphers and MACs (sshd -T shows what is in use)"), group="ssh"),
    ]


# ── cortafuegos ──────────────────────────────────────────────────────────────
def firewall_default_deny(ruleset: str | None) -> bool | None:
    """¿Alguna tabla que no sea la de Arx filtra la entrada por defecto (policy drop o un drop/reject final)?"""
    if ruleset is None:
        return None
    table = chain = None
    hook_input = False
    for raw in textlines(ruleset):
        line = raw.strip()
        if line.startswith("table "):
            table, chain, hook_input = line.split("{")[0].strip(), None, False
            continue
        if line.startswith("chain "):
            chain, hook_input = line, False
            continue
        if table is None or table.endswith(" arx"):
            continue
        if "hook input" in line:
            hook_input = True
            if "policy drop" in line:
                return True
            continue
        if hook_input and chain and (line == "drop" or line.startswith("reject")):
            return True
    return False


def _firewall() -> dict:
    from arx.modules import nftrules
    ok = firewall_default_deny(nftrules.host_listing())
    if ok is None and os.path.exists("/etc/ufw/ufw.conf"):
        ok = bool(re.search(r"^\s*ENABLED\s*=\s*yes", _read("/etc/ufw/ufw.conf") or "", re.M))
    return _item("firewall", 10, ok, tr("inbound traffic denied by default"),
                 tr("every service that starts listening is reachable from the internet until someone notices"),
                 tr("ufw default deny incoming && ufw allow <your ports> && ufw enable  ·  or firewalld"))


# ── actualizaciones ──────────────────────────────────────────────────────────
def _updates() -> dict:
    if os.path.isdir("/etc/apt"):
        conf = " ".join(_read(p) or "" for p in glob.glob("/etc/apt/apt.conf.d/*"))
        ok = bool(runcmd.tool("unattended-upgrade")) and bool(
            re.search(r'APT::Periodic::Unattended-Upgrade\s+"(1|always)"', conf))
        fix = "apt install unattended-upgrades && dpkg-reconfigure -plow unattended-upgrades"
    elif os.path.exists("/etc/dnf/dnf.conf") or os.path.exists("/usr/bin/dnf"):
        ok = any(glob.glob(f"/etc/systemd/system/timers.target.wants/{t}")
                 for t in ("dnf-automatic*.timer", "dnf5-automatic*.timer"))
        fix = "dnf install dnf-automatic && systemctl enable --now dnf-automatic-install.timer"
    else:
        return _item("updates", 8, None, tr("security updates applied automatically"), "")
    return _item("updates", 8, ok, tr("security updates applied automatically"),
                 tr("most intrusions use a vulnerability that already had a patch"), fix)


# ── control de acceso obligatorio ────────────────────────────────────────────
def _mac() -> dict:
    from arx.modules import mac, selinux
    mode = selinux.mode()
    if mode == "enforcing":
        ok = 1.0
    elif mode == "permissive":
        ok = 0.2
    else:
        prof = mac.apparmor_profiles() or {}
        if not prof:
            ok = 0.0
        else:
            enforced = sum(1 for m in prof.values() if m == "enforce")
            ok = 1.0 if enforced >= max(1, len(prof) // 2) else 0.5
    return _item("mac", 8, ok, tr("SELinux enforcing or AppArmor confining"),
                 tr("it limits what a compromised service can touch"),
                 "setenforce 1 (and SELINUX=enforcing)  ·  aa-enforce /etc/apparmor.d/*")


# ── kernel ───────────────────────────────────────────────────────────────────
def _decides(lsms: list[str]) -> bool | None:
    """¿Puede decidir en el núcleo un programa de Arx? None si no se sabe (sin la lista, o sin root en el otro modo)."""
    from arx.modules import hookmode
    if not lsms[0]:
        return None
    return True if "bpf" in lsms or hookmode.decides() else None if hookmode.unasked() else False


def _sysctls() -> list[dict]:
    out = []
    for key, (want, op, weight, title, why) in SYSCTLS.items():
        out.append(_item(f"sysctl:{key}", weight, _good(sysctl(key), want, op), tr(title), tr(why),
                         f"arx proposals apply sysctl:{key}", f"sysctl:{key}", "kernel"))
    from arx.modules import bootlock
    sig = _read("/sys/module/module/parameters/sig_enforce")
    lock = _read(bootlock.LOCKDOWN) or ""
    signed = None if sig is None and not lock else (sig == "Y" or "[integrity]" in lock or "[confidentiality]" in lock)
    out.append(_item("module-signatures", 2, signed, tr("only signed kernel modules load"),
                     tr("a rootkit usually arrives as a kernel module"),
                     tr("boot with module.sig_enforce=1 (or lockdown=integrity)"), group="kernel"))
    # rc10: lo que cierra la puerta a un rootkit de núcleo, con su porqué. Decisión 0.1.2: Arx no lo activa de serie
    # (es del arranque y algo deja de funcionar); donde sabe escribir la línea de arranque, es una propuesta (bootlock)
    locked = None if not lock else ("[integrity]" in lock or "[confidentiality]" in lock)
    offered = locked is False and any(p["id"] == bootlock.PID for p in _quiet_list(bootlock.proposals))
    out.append(_item("kernel-lockdown", 2, locked, tr("kernel lockdown (integrity)"),
                     tr("even root cannot write kernel memory, load unsigned code or use bpf_probe_write_user (what "
                        "eBPF rootkits use to lie to programs)"),
                     tr("arx proposals apply {pid} (read first what it changes in: arx proposals; it takes effect "
                        "after a reboot)", pid=bootlock.PID) if offered else
                     tr("boot with lockdown=integrity (check that your modules are signed first)"),
                     bootlock.PID if offered else None, group="kernel"))
    mods = sysctl("kernel.modules_disabled")
    out.append(_item("modules-disabled", 1, None if mods is None else mods == "1",
                     tr("no new kernel modules until the next boot"),
                     tr("after boot, nobody (root included) can load a module: no kernel rootkit, also no new driver "
                        "until you reboot"),
                     tr("once everything is loaded: sysctl -w kernel.modules_disabled=1 (one-way until reboot; put it "
                        "in a unit that runs after systemd-modules-load)"), group="kernel"))
    lsms = (_read("/sys/kernel/security/lsm") or "").split(",")
    out.append(_item("bpf-lsm", 2, _decides(lsms), tr("Arx's programs can decide in the kernel"),
                     tr("it lets Arx stop in the kernel what it stopped for ransomware (no byte more, even if "
                        "someone resumes it) and refuse to be killed without your word"),
                     tr("add bpf to the lsm= list on the kernel command line: this kernel takes them no other way"),
                     group="kernel"))
    from arx.modules import kdoors   # 0.1.2: fallos conocidos del núcleo en marcha que se alcanzan por un módulo
    try:
        doors = kdoors.score_item()
    except Exception:  # noqa: BLE001 - lo que no se puede comprobar no cuenta
        doors = None
    if doors:
        out.append(_item("kernel-doors", 6, doors["ok"], tr("no known kernel flaw within any account's reach"),
                         tr("a local flaw of the kernel turns any account, or a compromised service, into root"),
                         doors["fix"], doors["proposal"], group="kernel"))
    return out


def _quiet_list(fn) -> list:
    try:
        return fn() or []
    except Exception:  # noqa: BLE001 - una propuesta que no se puede calcular no tumba la puntuación
        return []


# ── montajes ─────────────────────────────────────────────────────────────────
def _mount_opts() -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for line in textlines((_read("/proc/mounts") or "")):
        parts = line.split()
        if len(parts) >= 4:
            out[parts[1]] = set(parts[3].split(","))
    return out


def _mounts(gate_prevent: bool) -> list[dict]:
    m = _mount_opts()
    if not m:
        return []
    out = []
    for path, weight in (("/tmp", 3), ("/dev/shm", 3)):
        ok = "noexec" in m.get(path, set()) or gate_prevent
        out.append(_item(f"noexec:{path}", weight, ok, tr("nothing runs from {p}", p=path),
                         tr("downloaded malware runs from there"),
                         tr("mount {p} with noexec (fstab or a systemd override)  ·  or the gate in prevent mode:  "
                            "arx gate prevent", p=path), group="system"))
    return out


# ── el propio Arx ────────────────────────────────────────────────────────────
def _arx() -> tuple[list[dict], bool]:
    from arx import export, notify
    from arx.modules import baseline, gate, guard, noexec, sensors, witness
    out = []
    enforce = guard.mode_seen()
    out.append(_item("arx-enforce", 8, None if enforce is None else bool(enforce),
                     tr("Arx contains on its own (--enforce)"),
                     tr("observing only, an attack is recorded but not stopped"),
                     "arx service install --enforce", group="arx"))
    base = baseline.load()
    out.append(_item("arx-baseline", 5, bool(base and base.get("meta", {}).get("sealed")),
                     tr("Arx's baseline is sealed"), tr("without it, Arx cannot tell new from normal"),
                     "arx learn --auto", group="arx"))
    try:
        ws = witness.status()
        wok = bool(ws.get("targets") or (ws.get("deadman") or {}).get("url"))
    except Exception:  # noqa: BLE001
        wok = False
    out.append(_item("arx-witness", 6, wok, tr("someone outside notices if Arx is stopped"),
                     tr("an attacker with root stops Arx first"), "arx witness add …  ·  arx witness deadman <url>",
                     group="arx"))
    try:
        g = gate.status().get("effective")
    except Exception:  # noqa: BLE001
        g = None
    prevent = g == "prevent"
    out.append(_item("arx-gate", 5, 1.0 if prevent else 0.4 if g == "observe" else 0.0,
                     tr("the gate stops services running files from writable places"),
                     tr("it stops a payload before it runs, not after"), "arx gate on  →  arx gate prevent",
                     group="arx"))
    reach = bool(notify.channels()) or bool(export.status())
    out.append(_item("arx-alerts", 4, reach, tr("Arx's alerts reach a person or a SIEM"),
                     tr("an alert nobody reads protects nothing"),
                     "arx setup (Telegram)  ·  arx export add …", group="arx"))
    av = sensors.available()
    out.append(_item("auditd", 5, bool(av.get("auditd")), tr("auditd records who changes what"),
                     tr("without it, Arx cannot say which process wrote a file"),
                     "apt install auditd  ·  dnf install audit", group="arx"))
    try:
        props = noexec.proposals()
    except Exception:  # noqa: BLE001
        props = []
    out.append(_item("noexec-services", 4, not props, tr("exposed services cannot run files from /tmp"),
                     tr("a web exploit usually drops its payload in /tmp and runs it"),
                     f"arx proposals apply {props[0]['id']}" if props else "",
                     props[0]["id"] if props else None, "arx"))
    return out, prevent


# ── la puntuación ────────────────────────────────────────────────────────────
def checks() -> list[dict]:
    from arx.modules import proposals
    arx_items, prevent = _arx()
    items = _ssh(proposals._sshd_effective()) + [_firewall(), _updates(), _mac()] + _sysctls() + \
        _mounts(prevent) + arx_items
    return [i for i in items if i["weight"]]


def score(items: list[dict] | None = None) -> dict:
    items = checks() if items is None else items
    applicable = [i for i in items if i["got"] is not None]
    total = sum(i["weight"] for i in applicable)
    got = sum(i["weight"] * i["got"] for i in applicable)
    todo = sorted((i for i in applicable if i["got"] < 1.0),
                  key=lambda i: (-(i["weight"] * (1 - i["got"])), i["id"]))
    for i in todo:
        i["gain"] = round(100 * i["weight"] * (1 - i["got"]) / total) if total else 0
    return {"score": round(100 * got / total) if total else None, "max": 100, "todo": todo,
            "checked": len(applicable), "at": time.time()}


# ── propuestas sysctl (Arx las aplica y las deshace) ─────────────────────────
def _state_path():
    return config.state_dir() / "hardening.json"


def _dropin_text(applied: dict) -> str:
    lines = ["# Arx: kernel hardening you approved (arx proposals). Undo: arx proposals revert sysctl:<key>"]
    # el de kexec solo baja: volver a escribir el mismo valor da error, y con «-» no se cuenta como fallo
    lines += [f"{'-' if k == KEXEC_LIMIT else ''}{k} = {v['value']}" for k, v in sorted(applied.items())]
    return "\n".join(lines) + "\n"


def sysctl_proposals() -> list[dict]:
    out = []
    applied = (config.read_json(_state_path(), {}) or {}).get("sysctl") or {}
    for key, (want, op, _w, title, why) in SYSCTLS.items():
        cur = sysctl(key)
        if key in applied or _good(cur, want, op) is not False:
            continue
        out.append({"id": f"sysctl:{key}", "kind": "hardening", "title": tr(title),
                    "why": tr("{why} (now {cur}, proposed {want})", why=tr(why), cur=cur, want=want)})
    for key, (want, title, why) in _conditional().items():   # 0.1.2: solo si nada de este servidor lo usó en días
        if key in applied:
            continue
        out.append({"id": f"sysctl:{key}", "kind": "hardening", "title": tr(title),
                    "why": tr("{why} (now {cur}, proposed {want})", why=tr(why), cur=sysctl(key), want=want)})
    return out


def _conditional() -> dict:
    """0.1.2 · cobertura-kernel (H1, H11): io_uring y espacios de nombres de usuario, propuestos por lo observado. Y el
    reinicio por kexec, donde el núcleo lo sabe cerrar (Linux 6.3) y aquí nada lo usa."""
    out = _kexec_limit()
    try:
        from arx.modules import kcover
        out.update(kcover.conditional_sysctls())
    except Exception:  # noqa: BLE001 - una propuesta que no se puede calcular no esconde las demás
        pass
    return out


KEXEC_LIMIT = "kernel.kexec_load_limit_reboot"
KEXEC_LOADED = "/sys/kernel/kexec_loaded"
KEXEC_DEFAULT = "/etc/default/kexec"      # kexec-tools de Debian y Ubuntu: LOAD_KEXEC=true, cada reinicio por kexec


def _kexec_limit() -> dict:
    cur = sysctl(KEXEC_LIMIT)
    if cur in (None, "0") or _read(KEXEC_LOADED) == "1" or \
            re.search(r"^\s*LOAD_KEXEC\s*=\s*\"?true", _read(KEXEC_DEFAULT) or "", re.M | re.I):
        return {}
    return {KEXEC_LIMIT: ("0", "no restart through kexec",
                          "kexec swaps the running kernel for another without going through the firmware; nothing here "
                          "uses it. Crash dumps (kdump) and normal reboots stay the same, and until the next reboot "
                          "not even a window reopens it")}


def sysctl_applied() -> list[str]:
    return [f"sysctl:{k}" for k in ((config.read_json(_state_path(), {}) or {}).get("sysctl") or {})]


def _write_sysctl(key: str, value: str) -> bool:
    try:
        kernel_set(_sysctl_path(key), value)
        return sysctl(key) == value
    except OSError:
        return False


def _save_dropin(applied: dict) -> None:
    from arx.modules import integrity
    if applied:
        owner = (0, 0) if hasattr(os, "geteuid") and os.geteuid() == 0 else None
        integrity.place_own(SYSCTL_DROPIN, _dropin_text(applied), 0o644, owner)
    else:
        integrity.retire_own(SYSCTL_DROPIN)   # antes de borrar: su desaparición no es un aviso
        try:
            os.unlink(SYSCTL_DROPIN)
        except FileNotFoundError:
            pass


def apply_sysctl(pid: str) -> str:
    from arx.modules import response
    key = pid.removeprefix("sysctl:")
    extra = _conditional().get(key) if key not in SYSCTLS else None
    if key not in SYSCTLS and extra is None:
        return tr("unknown proposal {pid}", pid=pid)
    want = SYSCTLS[key][0] if key in SYSCTLS else extra[0]
    before = sysctl(key)
    if before is None:
        return tr("not applied: this kernel has no {key}", key=key)
    with config.locked("hardening"):
        st = config.read_json(_state_path(), {}) or {}
        applied = st.setdefault("sysctl", {})
        if not _write_sysctl(key, want):
            return tr("not applied: the kernel did not take {key} = {v}. It was left as it was", key=key, v=want)
        applied[key] = {"value": want, "before": before, "at": time.time()}
        try:
            _save_dropin(applied)
        except OSError:
            _write_sysctl(key, before)
            applied.pop(key, None)
            return tr("not applied: could not write {f}. It was left as it was", f=SYSCTL_DROPIN)
        config.write_json(_state_path(), st)
    response.record({"kind": "proposal_applied", "detail": f"{key} = {want}", "result": SYSCTL_DROPIN})
    return tr("done: {key} = {v} now and after every reboot. Undo with:  arx proposals revert {pid}",
              key=key, v=want, pid=pid)


def revert_sysctl(pid: str) -> str:
    from arx.modules import response
    key = pid.removeprefix("sysctl:")
    with config.locked("hardening"):
        st = config.read_json(_state_path(), {}) or {}
        applied = st.get("sysctl") or {}
        e = applied.pop(key, None)
        if e is None:
            return tr("proposal {pid} is not applied", pid=pid)
        _save_dropin(applied)
        back = _write_sysctl(key, str(e.get("before")))
        config.write_json(_state_path(), st)
    response.record({"kind": "proposal_reverted", "detail": f"{key} = {e.get('before')}"})
    if not back and key == KEXEC_LIMIT:
        return tr("undone: {key} goes back to {v} on the next reboot (the running kernel only lowers it)", key=key,
                  v=e.get("before"))
    return tr("undone: {key} back to {v}", key=key, v=e.get("before"))


# ── «esto habría bloqueado hoy» (modo observación) ───────────────────────────
TAIL_BYTES = 4 * 1024 * 1024


def would_have_blocked(hours: float = 24, now: float | None = None) -> dict:
    """Lo que Arx habría contenido (y el gate denegado) en las últimas `hours` si estuviera en modo protección."""
    import json
    from datetime import datetime, timezone
    from arx.modules import response
    now = time.time() if now is None else now
    out = {"contain": 0, "gate": 0, "examples": []}
    try:
        with open(response._incidents_path(), "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - TAIL_BYTES))
            data = textlines(f.read().decode("utf-8", "replace"))
    except OSError:
        return out
    for line in data:
        try:
            e = json.loads(line)
            at = datetime.fromisoformat(e["at"]).astimezone(timezone.utc).timestamp()
        except (ValueError, KeyError, TypeError):
            continue
        if now - at > hours * 3600 or e.get("kind") != "incident":
            continue
        if e.get("would_act"):
            out["contain"] += 1
        elif e.get("finding_kind") == "gate_would_deny":
            out["gate"] += 1
        else:
            continue
        if len(out["examples"]) < 5:
            out["examples"].append(str(e.get("detail") or "")[:120])
    return out


def would_have_blocked_text(hours: float = 24) -> str | None:
    """Una línea para el resumen del día y `arx status`; None si no hubo nada."""
    from arx.redact import printable
    w = would_have_blocked(hours)
    if not (w["contain"] or w["gate"]):
        return None
    text = tr("In protect mode, today Arx would have contained {c} and the gate denied {g}:", c=w["contain"],
              g=w["gate"])
    return text + "".join(f"\n  · {printable(x)}" for x in w["examples"]) + \
        tr("\nTo act instead of only watching:  arx service install --enforce  ·  arx gate prevent")
