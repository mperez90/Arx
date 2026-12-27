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
                                      "itself: the last result, --disk, --fetch, --hetzner, --now, --accept, --reboot, --off"))
    p.add_argument("server", nargs="?", help=tr("host name or agent id"))
    p.add_argument("--disk", metavar="PATH", help=tr("check this image, device or volume of the server now"))
    p.add_argument("--fetch", metavar="ORDER", help=tr("an order of this machine that makes a copy of its disk and prints the "
                                                       "path (kept for the next times)"))
    p.add_argument("--undo", metavar="ORDER", help=tr("the order that removes that copy (it gets the path)"))
    p.add_argument("--hetzner", type=int, metavar="SERVER_ID", help=tr("take the copy at Hetzner Cloud: a snapshot read in a "
                                                                       "temporary server (it costs money: it says how much)"))
    p.add_argument("--from", dest="frm", action="append", default=[], metavar="CIDR",
                   help=tr("the address this witness reaches the internet from"))
    p.add_argument("--yes", action="store_true", help=tr("accept what the order says before doing it: the cost, the "
                                                              "restart, the changes"))
    p.add_argument("--weekly", action="store_true", help=tr("audit it every week"))
    p.add_argument("--auto", action="store_true", help=tr("audit it when it warns about its kernel (default: only the order)"))
    p.add_argument("--now", action="store_true", help=tr("audit it now, the way it is set up"))
    p.add_argument("--off", action="store_true", help=tr("forget how to reach its disk"))
    p.add_argument("--reboot", action="store_true", help=tr("restart it from outside after an audit (it asks for --yes)"))
    p.add_argument("--accept", metavar="AUDIT", help=tr("the changes of that audit are yours (its identifier): it shows them and "
                                                        "asks for --yes"))
    p.add_argument("--path", action="append", default=[], metavar="PATH", help=tr("with --accept: only this file (repeatable)"))
    p.add_argument("--withdraw", action="append", default=[], metavar="PATH",
                   help=tr("this file is no longer accepted (it asks for --yes)"))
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


def _agree(args, text: str) -> bool:
    """Dice lo que va a pasar (lo que cuesta, un reinicio) y no sigue sin `--yes`. El único sitio donde se acepta algo."""
    print(text)
    if not args.yes:
        print(tr("Nothing changed. To accept it, the same order with --yes"))
    return bool(args.yes)


def _spending(row: dict) -> list | None:
    """Lo que cuesta dinero de esa configuración: [servidor del proveedor, cada semana, con cada aviso]."""
    return [row["hetzner"], bool(row.get("weekly")), bool(row.get("auto"))] if row.get("hetzner") else None


def _covered(row: dict) -> bool:
    """¿Se aceptó ya un gasto que incluye el de esa configuración?"""
    want, had = _spending(row), row.get("agreed")
    return want is None or isinstance(had, list) and len(had) == 3 and had[0] == want[0] and \
        all(b or not a for a, b in zip(want[1:], had[1:]))


def _save(args, aid: str, new: dict) -> dict | None:
    """Guarda la configuración de un servidor. Todas las opciones pasan por aquí: si gastan más de lo aceptado, se dice cuánto
    y no se guarda sin aceptarlo (None)."""
    row = {**coldsource.settings(aid), **new}
    if not _covered(row):
        from arx.modules import coldcloud
        if not _agree(args, _as_witness(coldcloud.estimate, *_spending(row))):
            return None
    row = coldsource.configure(aid, **new, agreed=_spending(row))
    _as_witness(_plan, aid, row)
    _refresh_timer()
    return row


def _plan(base: Path, aid: str, row: dict) -> None:
    """El servicio no lee la configuración de root: lo que necesita para redactar un aviso."""
    with coldaudit.edit(base, aid) as st:
        st["plan"] = {"ready": bool(way(row)), "auto": bool(row.get("auto")), "weekly": bool(row.get("weekly"))}


def _audit(base: Path, aid: str, row: dict, helper, how: str, loud: bool, repeats: bool) -> dict:
    if helper is None:
        from arx.modules import coldcloud
        helper = coldcloud.Cloud(base, aid, row["hetzner"], row["from"])
    return coldaudit.perform(base, aid, helper, how, say=(lambda t: print(t, flush=True)) if loud else lambda _t: None,
                             repeats=repeats)


def audit(aid: str, host: str, row: dict, how: str, disk: str | None = None, loud: bool = True) -> dict:
    """Una auditoría entera, con el disco de donde diga `disk` o la configuración."""
    src = coldsource.Disk(disk) if disk else coldsource.Fetch(aid, host, row["fetch"], row.get("undo")) if row.get("fetch") else None
    if src is None and not row.get("hetzner"):
        raise AuditError(tr("say where its disk is: --disk PATH, --fetch ORDER or --hetzner SERVER_ID"))
    if src is None and not _covered(row):
        raise AuditError(tr("what it costs has not been accepted yet: arx witness audit {h} --hetzner {n} --yes", h=host,
                            n=row["hetzner"]))
    helper = coldsource.Helper(src) if src else None
    try:
        return _as_witness(_audit, aid, row, helper, how, loud, not disk)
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
        if not way(row):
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
def _may_restart(base: Path, aid: str) -> dict:
    """La auditoría en la que se apoya un reinicio: {verdict, at, n (cosas que revisar)}."""
    last = coldaudit.load(base, aid).get("last") or {}
    if last.get("verdict") == "lies":
        raise AuditError(tr("its last audit found it lying: a restart does not fix that. Take it off the network and reinstall it "
                            "from a copy you trust"))
    if last.get("verdict") not in ("clean", "incomplete", "review") or \
            time.time() - float(last.get("at") or 0) > coldaudit.RECENT_S:
        raise AuditError(tr("a restart leaves it in a known state only if its disk was checked first: audit it now, then "
                            "restart it"))
    return {"verdict": last["verdict"], "at": last["at"], "n": len(coldaudit._open(coldaudit.load(base, aid)))}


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


def restart(who: dict, row: dict, args) -> str | None:
    """Reinicia el servidor desde fuera. None si falta aceptarlo."""
    last, hard = _as_witness(_may_restart, who["id"]), args.hard
    text = row.get("reboot")
    if not text and not row.get("hetzner"):
        raise AuditError(tr("say how to restart it: arx witness audit {h} --reboot-with ORDER (or --hetzner SERVER_ID)",
                            h=who["host"]))
    said = [tr("{h} is going to be restarted now, with {w}", h=who["host"], w=tr("the order {o}", o=printable(text)[:80]) if text
               else tr("Hetzner server {n}", n=row["hetzner"])),
            tr("its last audit, on {d}: {v}", d=coldaudit.day(last["at"]), v=coldaudit.words(last["verdict"]))]
    if last["n"]:
        said.append(tr("⚠ {n} things of that audit are to be checked: what starts with the server starts again", n=last["n"]))
    if hard and not text:
        said.append(tr("⚠ a reset cuts it off as if the power went: what is not yet written to its disk is lost"))
    if not _agree(args, "\n".join(said)):
        return None
    helper = coldsource.Helper(coldsource.Disk("")) if text else None
    try:
        return _as_witness(_restart, who["id"], who["boot"], row.get("hetzner"), hard, helper, text)
    finally:
        if helper:
            helper.close()


# ── aceptar y retirar ────────────────────────────────────────────────────────
def _decides(action: str) -> str | None:
    """Quién lo decide: con cuentas en este testigo, la suya con su segundo factor; si no, el usuario del sistema."""
    from arx import accounts
    from arx.modules import contain
    if accounts.exist() or accounts.gate_state() != "none" or config.load_config().get("auth_word"):
        who = accounts.authorize("decide", action)
        if who != "word":
            return who
    me = contain.requester()
    uid = me.get("loginuid") if me.get("loginuid") is not None else getattr(os, "getuid", lambda: 0)()
    return tr("{user} (uid {uid})", user=me.get("user") or ("root" if uid == 0 else "?"), uid=uid)


def accept(who: dict, args) -> int:
    """Lo dudoso de esa auditoría es de su dueño: lo enseña entero y, con `--yes`, lo deja aceptado."""
    aid, host, rid = who["id"], who["host"], args.accept
    got = _as_witness(coldaudit.offer, aid, rid, args.path)
    said = [tr("changes on the disk of {h}, from its audit of {d}:", h=host, d=coldaudit.day(got["at"]))]
    for r in got["rows"]:
        said += [f"  · {coldaudit.line(r)}", *(f"      {x}" for x in coldaudit.seals(r))]
    if got["bad"]:
        said += [tr("not read or not compared in full, so these are not accepted:"), *(f"  · {coldaudit.line(r)}" for r in got["bad"])]
    said.append(tr("Accept only what you know who changed and why: it counts for these files as they are now, on this server"))
    if not _agree(args, "\n".join(said)):
        return 1
    keys = [*dict.fromkeys(map(coldaudit.akey, got["rows"]))]
    by = _decides(f"witness audit {host} --accept {rid[:32]} ({len(keys)})")
    if not by:
        return 1
    n = _as_witness(coldaudit.accept, aid, host, rid, keys, by)
    print(tr("✓ {n} accepted by {who}. The next audit no longer asks about them", n=n, who=printable(by)))
    return 0


def withdraw(who: dict, args) -> int:
    aid, host = who["id"], who["host"]
    said = [tr("no longer accepted on {h}:", h=host)]
    for e in _as_witness(coldaudit.accepted, aid, args.withdraw):
        said.append(tr("    · {p}: {who}, {d}", p=printable(e["path"])[:200], who=printable(e["by"])[:80], d=coldaudit.day(e["at"])))
    if not _agree(args, "\n".join(said)):
        return 1
    by = _decides(f"witness audit {host} --withdraw ({len(said) - 1})")
    if not by:
        return 1
    n = _as_witness(coldaudit.withdraw, aid, host, args.withdraw, by)
    print(tr("✓ {n} withdrawn by {who}. The next audit asks about them again", n=n, who=printable(by)))
    return 0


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
    row = _save(args, aid, new)
    if row is None:
        return False
    print(_settings(who["host"], row))
    return True


def _refresh_timer() -> None:
    _timer(any(way(r) for r in map(coldsource.settings, coldsource.servers())))


def _known_address(base: Path, aid: str) -> str | None:
    from arx.modules import isolate
    ips = (isolate.load(base).get(aid) or {}).get("witness_ips") or []
    return str(ips[0]) if ips else None


def _settings(host: str, row: dict) -> str:
    when = [w for w, on in ((tr("every week"), row.get("weekly")), (tr("when it warns about its kernel"), row.get("auto"))) if on]
    return tr("✓ {h}: disk from {w}; {t}", h=host, w=way(row) or tr("the path you give with --disk"),
              t=", ".join(when) or tr("only when you ask for it"))


def _last(base: Path, aid: str) -> dict | None:
    st = coldaudit.load(base, aid)
    return {**st["last"], "acceptances": st.get("accepted") or []} if st.get("last") else None


def _image(base: Path, aid: str) -> dict | None:
    return coldaudit.load(base, aid).get("image")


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
    setup = args.hetzner or args.fetch or args.weekly or args.auto or args.reboot_with
    alone = [o for o, on in (("--accept", args.accept is not None), ("--withdraw", args.withdraw), ("--reboot", args.reboot)) if on]
    if alone and (len(alone) > 1 or setup or args.now or args.disk or args.off):       # un --yes acepta una sola cosa
        raise AuditError(tr("{o} goes in an order of its own", o=alone[0]))
    if args.path and args.accept is None:
        raise AuditError(tr("--path goes with --accept"))
    if args.accept is not None:
        return accept(who, args)
    if args.withdraw:
        return withdraw(who, args)
    if args.off:
        coldsource.configure(aid, **dict.fromkeys(coldsource.settings(aid)))
        _as_witness(_plan, aid, {})
        _refresh_timer()
        print(tr("✓ {h}: its disk is no longer audited from here", h=host))
        if img := _as_witness(_image, aid):
            print(tr("  ⚠ the snapshot {n} of its disk is still kept at the provider and is paid for until you delete it",
                     n=img.get("id")))
        return 0
    if args.reboot:
        said = restart(who, coldsource.settings(aid), args)
        print(said or "", end="\n" if said else "")
        return 0 if said else 1
    if setup:
        if not _setup(who, args):
            return 1
        if not (args.now or args.disk):
            return 0
    row = coldsource.settings(aid)
    if args.disk or args.now:
        res = audit(aid, host, row, tr("by hand"), disk=args.disk, loud=not args.json)
    elif not (res := _as_witness(_last, aid)):
        print(tr("No audit of the disk of {h} yet. Now, with an image or volume of it: arx witness audit {h} --disk PATH", h=host))
        if way(row):
            print(_settings(host, row))
        return 0
    print(json.dumps(res, indent=1, ensure_ascii=False) if args.json else coldaudit.report(res, host))
    return {"clean": 0, "lies": 2}.get(res["verdict"], 1)
