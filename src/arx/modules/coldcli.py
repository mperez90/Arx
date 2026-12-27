"""0.1.3 (A19) · `arx witness audit SERVIDOR`: la auditoría del disco de un servidor desde el testigo, a mano o a su hora.

Los permisos, repartidos: lo que es del testigo lo toca un proceso aparte que ya es su usuario (`_as_witness`); la orden, si es
de root, conserva los suyos solo para lo que los pide (la configuración con las órdenes del anfitrión y el disco)."""
from __future__ import annotations

import json
import os
import re
import shlex
import sys
import time
from pathlib import Path

from arx import config
from arx.i18n import tr
from arx.modules import coldaudit, coldsource
from arx.modules.coldaudit import AuditError
from arx.redact import printable

UNIT = "/etc/systemd/system/arx-witness-audit.service"
TIMER = "/etc/systemd/system/arx-witness-audit.timer"
CONFIRM_S = 900.0


def register(s) -> None:
    p = s.add_parser("audit", help=tr("check the disk of a server from here, without counting on it, against what it says of "
                                      "itself: the last result, --disk, --fetch, --hetzner, --now, --reboot, --off"))
    p.add_argument("server", nargs="?", help=tr("host name or agent id"))
    p.add_argument("--disk", metavar="PATH", help=tr("check this image, device or volume of the server now"))
    p.add_argument("--fetch", metavar="ORDER", help=tr("an order of this machine that makes a copy of its disk and prints the "
                                                       "path (kept for the next times)"))
    p.add_argument("--undo", metavar="ORDER", help=tr("the order that removes that copy (it gets the path)"))
    p.add_argument("--hetzner", type=int, metavar="SERVER_ID", help=tr("take the copy at Hetzner Cloud: a snapshot read in a "
                                                                       "temporary server (it costs money: it says how much)"))
    p.add_argument("--from", dest="frm", action="append", default=[], metavar="CIDR",
                   help=tr("the address this witness reaches the internet from"))
    p.add_argument("--yes", action="store_true", help=tr("accept that cost"))
    p.add_argument("--weekly", action="store_true", help=tr("audit it every week"))
    p.add_argument("--auto", action="store_true", help=tr("audit it when it warns about its kernel (default: only the order)"))
    p.add_argument("--now", action="store_true", help=tr("audit it now, the way it is set up"))
    p.add_argument("--off", action="store_true", help=tr("forget how to reach its disk"))
    p.add_argument("--reboot", action="store_true", help=tr("restart it from outside after a clean audit"))
    p.add_argument("--hard", action="store_true", help=tr("with --reboot: a reset, if it ignores the orderly one"))
    p.add_argument("--reboot-with", dest="reboot_with", metavar="ORDER", help=tr("the order of this machine that restarts it"))
    p.add_argument("--json", action="store_true")
    p.add_argument("--due", action="store_true", help=tr("what its timer runs: the audits whose time has come"))


# ── cada cosa con sus permisos ───────────────────────────────────────────────
def _as_witness(fn, *args):
    """`fn(base, *args)` como el usuario del testigo, en un proceso aparte si hay permisos que soltar. Devuelve su JSON."""
    from arx.modules import witness_server as ws
    base = ws.base_dir()
    if getattr(os, "geteuid", lambda: 1)() != 0:
        return fn(base, *args)
    r, w = os.pipe()
    sys.stdout.flush()
    pid = os.fork()
    if pid == 0:
        code = 1
        try:
            os.close(r)
            ws.drop_privileges(base)
            try:
                out = [True, fn(base, *args)]
            except (AuditError, OSError, ValueError, config.LockTimeout) as e:
                out = [False, str(e) or type(e).__name__]
            sys.stdout.flush()
            with os.fdopen(w, "w", encoding="ascii") as f:
                f.write(json.dumps(out))
            code = 0
        finally:
            os._exit(code)
    os.close(w)
    with os.fdopen(r, "r", encoding="ascii", newline="\n") as f:
        text = f.read(coldsource.BODY_MAX)
    os.waitpid(pid, 0)
    try:
        good, out = json.loads(text)
    except ValueError:
        raise AuditError(tr("the audit was cut")) from None
    if not good:
        raise AuditError(str(out))
    return out


def _who(base: Path, which: str) -> dict:
    from arx.modules import witness_server as ws
    a = ws.find_agent(which, base)
    if a is None or not re.fullmatch(r"[\w-]{4,64}", str(a.get("id")), re.A):
        raise AuditError(tr("No single server with that name or id (arx witness agents)."))
    host = re.sub(r"[^\w.-]", "-", str(a.get("host") or a["id"]), flags=re.A)[:64]
    return {"id": a["id"], "host": host.lstrip("-") or a["id"], "boot": (a.get("last") or {}).get("boot_id")}


def way(row: dict) -> str:
    return tr("Hetzner server {n}", n=row["hetzner"]) if row.get("hetzner") else tr("the order {o}", o=printable(row["fetch"])[:80]) \
        if row.get("fetch") else ""


def _plan(base: Path, aid: str, row: dict) -> None:
    """El servicio no lee la configuración de root: lo que necesita para redactar un aviso."""
    with coldaudit.edit(base, aid) as st:
        st["plan"] = {"ready": bool(way(row)), "auto": bool(row.get("auto")), "weekly": bool(row.get("weekly"))}


def _audit(base: Path, aid: str, row: dict, helper, how: str, loud: bool) -> dict:
    if helper is None:
        from arx.modules import coldcloud
        helper = coldcloud.Cloud(base, aid, row["hetzner"], row["from"])
    return coldaudit.perform(base, aid, helper, how, say=(lambda t: print(t, flush=True)) if loud else lambda _t: None)


def audit(aid: str, host: str, row: dict, how: str, disk: str | None = None, loud: bool = True) -> dict:
    """Una auditoría entera, con el disco de donde diga `disk` o la configuración."""
    src = coldsource.Disk(disk) if disk else coldsource.Fetch(aid, host, row["fetch"], row.get("undo")) if row.get("fetch") else None
    if src is None and not row.get("hetzner"):
        raise AuditError(tr("say where its disk is: --disk PATH, --fetch ORDER or --hetzner SERVER_ID"))
    helper = coldsource.Helper(src) if src else None
    try:
        return _as_witness(_audit, aid, row, helper, how, loud)
    finally:
        if helper:
            helper.close()


# ── a su hora ────────────────────────────────────────────────────────────────
def _timer(on: bool) -> None:
    from arx.modules import integrity, service, treeops
    if not (sys.platform.startswith("linux") and os.geteuid() == 0 and service._systemd_available()):
        if on:
            print(tr("  ⚠ no systemd here: run  arx witness audit --due  every few minutes for the ones on their own"))
        return
    if on:
        texts = {UNIT: "[Unit]\nDescription=Arx - audits of the disks of the servers this witness watches\n\n[Service]\n"
                                 f"Type=oneshot\nExecStart={service._default_exec()} witness audit --due\nTimeoutStartSec=infinity\n",
                 TIMER: "[Unit]\nDescription=Arx - every 5 minutes, the disk audits whose time has come\n\n[Timer]\n"
                                  "OnCalendar=*:0/5\n\n[Install]\nWantedBy=timers.target\n"}
        for p, text in texts.items():
            service.write_unit(p, text)
            integrity.register_own(p, text)      # el guardián de este equipo, si lo hay, sabe de quién son
        service.systemctl("daemon-reload")
        service.systemctl("enable", "--now", "arx-witness-audit.timer")
    elif os.path.exists(TIMER):
        service.systemctl("disable", "--now", "arx-witness-audit.timer")
        for p in (TIMER, UNIT):
            treeops.remove(p)
            integrity.forget_own(p)
        service.systemctl("daemon-reload")


def due() -> int:
    """Lo que toca: deshacer copias de una auditoría cortada y hacer las que cumplieron su plazo o pidió un aviso."""
    code = 0
    for aid, bad in coldsource.collect():
        if bad:
            print(f"{aid}: {bad}")
            code = 1
    for aid in coldsource.servers():
        row = coldsource.settings(aid)
        if not (row.get("weekly") or row.get("auto")):
            continue
        try:
            how = _as_witness(coldaudit.due, aid, bool(row.get("weekly")), bool(row.get("auto")))
            if how:
                res = audit(aid, _as_witness(_who, aid)["host"], row, how, loud=False)
                print(f"{aid}: {res['verdict']}")
        except (AuditError, OSError, ValueError) as e:
            print(f"{aid}: {printable(str(e))[:300]}")
            code = 1
    return code


# ── reiniciar desde fuera ────────────────────────────────────────────────────
def _may_restart(base: Path, aid: str) -> None:
    last = coldaudit.load(base, aid).get("last") or {}
    if last.get("verdict") not in ("clean", "incomplete") or time.time() - float(last.get("at") or 0) > coldaudit.RECENT_S:
        raise AuditError(tr("a restart leaves it in a known state only if its disk was checked first and nothing is left to "
                            "review: audit it now, then restart it"))


def _restart(base: Path, aid: str, boot: str | None, sid: int | None, hard: bool, helper, text: str | None) -> str:
    with coldaudit.edit(base, aid) as st:       # apuntado antes: el arranque nuevo puede llegar enseguida
        st["restart"] = {"at": time.time(), "from": boot}
        (st.get("last") or {}).pop("restart", None)
    try:
        if text:
            helper.order(text)
        else:
            from arx.modules import coldcloud
            coldcloud.restart(base, int(sid or 0), hard)
    except AuditError:
        with coldaudit.edit(base, aid) as st:
            st.pop("restart", None)
        raise
    print(tr("✓ restart asked for. Waiting for its first beat …"), flush=True)
    end = time.time() + CONFIRM_S
    while time.time() < end:
        st = coldaudit.load(base, aid)
        if said := (st.get("last") or {}).get("restart"):
            return said
        time.sleep(coldaudit.POLL_S)
    return tr("no beat from a new start yet: this witness tells you when it comes, or if it does not")


def restart(who: dict, row: dict, hard: bool) -> str:
    _as_witness(_may_restart, who["id"])
    text = row.get("reboot")
    if not text and not row.get("hetzner"):
        raise AuditError(tr("say how to restart it: arx witness audit {h} --reboot-with ORDER (or --hetzner SERVER_ID)",
                            h=who["host"]))
    helper = coldsource.Helper(coldsource.Disk("")) if text else None
    try:
        return _as_witness(_restart, who["id"], who["boot"], row.get("hetzner"), hard, helper, text)
    finally:
        if helper:
            helper.close()


# ── la orden ─────────────────────────────────────────────────────────────────
def _setup(who: dict, args) -> bool:
    """Guarda cómo se llega a su disco. False si falta algo por aceptar."""
    aid, new = who["id"], {}
    for text in (args.fetch, args.undo, args.reboot_with):
        try:
            if text is not None and not shlex.split(text):
                raise ValueError(tr("empty"))
        except ValueError as e:
            raise AuditError(tr("the order {o} is not well written: {e}", o=printable(text)[:120], e=e)) from None
    if args.hetzner:
        import ipaddress
        from arx.modules import coldcloud
        frm = [str(ipaddress.ip_network(x, strict=False)) for x in args.frm] or \
            [x for x in (_as_witness(_known_address, aid) or coldcloud.own_address(),) if x]
        if not frm:
            raise AuditError(tr("say from which address this witness reaches the internet: --from CIDR"))
        print(_as_witness(coldcloud.estimate, args.hetzner))
        if not args.yes:
            print(tr("Nothing changed. To accept it, the same order with --yes"))
            return False
        new = {"hetzner": args.hetzner, "from": frm, "fetch": None, "undo": None}
    elif args.fetch:
        if not args.undo:
            print(tr("  ⚠ without --undo the copies stay there: this witness cannot remove them"))
        new = {"fetch": args.fetch, "undo": args.undo, "hetzner": None, "from": None}
    if new or args.weekly or args.auto:
        new |= {"weekly": args.weekly, "auto": args.auto}
    if args.reboot_with:
        new["reboot"] = args.reboot_with
    if (args.weekly or args.auto) and not way({**coldsource.settings(aid), **new}):
        raise AuditError(tr("to do it on its own, say where its disk is: --fetch ORDER or --hetzner SERVER_ID"))
    row = coldsource.configure(aid, **new)
    _as_witness(_plan, aid, row)
    _refresh_timer()
    print(_settings(who["host"], row))
    return True


def _refresh_timer() -> None:
    _timer(any(r.get("weekly") or r.get("auto") or r.get("fetch") for r in map(coldsource.settings, coldsource.servers())))


def _known_address(base: Path, aid: str) -> str | None:
    from arx.modules import isolate
    ips = (isolate.load(base).get(aid) or {}).get("witness_ips") or []
    return str(ips[0]) if ips else None


def _settings(host: str, row: dict) -> str:
    when = [w for w, on in ((tr("every week"), row.get("weekly")), (tr("when it warns about its kernel"), row.get("auto"))) if on]
    return tr("✓ {h}: disk from {w}; {t}", h=host, w=way(row) or tr("the path you give with --disk"),
              t=", ".join(when) or tr("only when you ask for it"))


def _last(base: Path, aid: str) -> dict | None:
    return coldaudit.load(base, aid).get("last")


def run(args) -> int:
    try:
        return _run(args)
    except config.LockTimeout:
        print(tr("Could not: {e}", e=tr("another audit of this server is running")))
    except (AuditError, OSError, ValueError) as e:
        print(tr("Could not: {e}", e=printable(str(e))[:600]))
    return 1


def _run(args) -> int:
    if args.due:
        return due()
    if not args.server:
        raise AuditError(tr("which server? arx witness audit SERVER (the ones there are: arx witness agents)"))
    who = _as_witness(_who, args.server)
    aid, host = who["id"], who["host"]
    if args.off:
        coldsource.configure(aid, **dict.fromkeys(coldsource.settings(aid)))
        _as_witness(_plan, aid, {})
        _refresh_timer()
        print(tr("✓ {h}: its disk is no longer audited from here", h=host))
        return 0
    if args.hetzner or args.fetch or args.weekly or args.auto or args.reboot_with:
        if not _setup(who, args):
            return 1
        if not (args.now or args.disk or args.reboot):
            return 0
    row = coldsource.settings(aid)
    if args.reboot:
        print(restart(who, row, args.hard))
        return 0
    if args.disk or args.now:
        res = audit(aid, host, row, tr("by hand"), disk=args.disk, loud=not args.json)
    elif not (res := _as_witness(_last, aid)):
        print(tr("No audit of the disk of {h} yet. Now, with an image or volume of it: arx witness audit {h} --disk PATH", h=host))
        if way(row):
            print(_settings(host, row))
        return 0
    print(json.dumps(res, indent=1, ensure_ascii=False) if args.json else coldaudit.report(res, host))
    return {"clean": 0, "lies": 2}.get(res["verdict"], 1)
