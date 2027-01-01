#!/usr/bin/env python3
"""Arx — punto de entrada de consola (sin UI).

Ciclo de arranque:  install → setup → recon → learn → guard

    arx setup    Wizard (lado usuario): proveedores LLM + orden de fallback
                 (OpenAI→Anthropic→KIMI), palabra de autorización (solo hash),
                 alcance / fuera-de-límites, licencia, ventana de baseline.
    arx recon    Reconocimiento inicial profundo: hardware, SO, paquetes,
                 servicios/puertos, usuarios/sudo/SUID/cron, contenedores, red y
                 alcance. Produce inventario + superficie + plan de defensa a medida.
    arx learn    Ventana de baseline: aprende "lo normal" de TODO (software,
                 hardware, red, usuarios, horarios). Conservador (aprender > bloquear)
                 y con chequeo de integridad de arranque (no aprender a un atacante
                 como normal).
    arx guard    Operativo 24/7: sensores + canarios + respuesta por niveles
                 (Tier 0/1 auto reversible · Tier 2 humano). Detección = anomalía
                 sobre la base + integridad + señuelos + sensores. El motor LLM solo
                 se consulta ante hallazgos nuevos. Chat por consola.
    arx accept   Incorporar a la base un cambio legítimo que Arx marcó como anómalo.
"""
from __future__ import annotations

import argparse
import atexit
import gc
import os
import sys
import threading
import time

from arx import __version__, term
from arx.redact import printable
from arx.i18n import N_, tr
from arx.textio import textlines, textread


def cmd_setup(args: argparse.Namespace) -> int:
    from arx.modules import setup
    return setup.run(show_only=args.show, answers=getattr(args, "answers", None),
                     key_stdin=getattr(args, "key_stdin", False), start_over=getattr(args, "start_over", False))


def cmd_recon(args: argparse.Namespace) -> int:
    from arx.modules import recon  # import perezoso: no cargar colectores en otros comandos
    return recon.run(json_path=args.json_path, save=not args.no_save)


def cmd_learn(args: argparse.Namespace) -> int:
    from arx.modules import baseline
    if getattr(args, "auto_tick", False):  # lo ejecuta el temporizador (M3)
        return baseline.auto_tick()
    if getattr(args, "cancel", False):  # `arx learn --cancel` a secas también cancela: nunca toma una muestra
        return baseline.auto_cancel()
    if getattr(args, "close_upgrade_window", False):
        # 0.1.2 · cobertura-red (ronda 3, lab de campo): cerrar ya la ventana de 7 días. Con una cuenta de Arx siempre,
        # nunca sin ella (la palabra de antes de las cuentas no basta)
        from arx import accounts
        if not accounts.exist():
            print(tr("This needs an Arx account (create the first one with:  arx account init <name>)."))
            return 1
        who = accounts.authorize("decide", "close the 7-day learning window of the 0.1.2 coverage")
        if not who:
            return 1
        return baseline.close_cobred_window(by=who)
    # rc14: sobre una base sellada, aprender absorbe lo que cambió y volver a sellar guarda como buenas las copias de
    # los ficheros críticos de ahora: afloja (decide). 0.1.2 (base-firmada): si un gate firma lo que decide (o lo firmaba
    # y ahora calla), siempre: aprender sin sellar también cambia lo que Arx da por normal. El primer aprendizaje, antes
    # de que haya gate, no pide nada. Una sola petición: el pase de `learn --auto` vale para lo que apunta
    from arx import stateseal
    from arx.modules import service
    units = getattr(args, "auto", False) and service.needs_account()
    sealed = baseline.is_sealed(baseline.load())
    if getattr(args, "auto", False) and sealed:   # no cambia lo que Arx da por normal: no pide autorización
        return baseline.auto_already_sealed()
    if units:   # escribe unidades de Arx: configure. Ese pase cubre también lo que se apunta
        if not _account_ok("configure", "learn --auto"):
            return 1
    elif not args.status and (sealed or stateseal.governs()) \
            and not _account_ok("decide", "learn on a sealed baseline" if sealed else "learn"):
        return 1
    if getattr(args, "auto", False):
        return baseline.auto_start(days=args.days)
    return baseline.run(samples=args.samples, interval=args.interval,
                        seal=args.seal, status=args.status,
                        include_history=getattr(args, "include_history", False))


def cmd_guard(args: argparse.Namespace) -> int:
    from arx.modules import guard
    return guard.run(once=args.once, interval=args.interval, chat=args.chat, enforce=args.enforce,
                     verbose=args.verbose)


def _authorized(perm: str, action: str) -> bool:
    """rc14: una cuenta con el permiso, su clave y su código; sin cuentas todavía, la palabra de siempre."""
    from arx import accounts
    return accounts.authorize(perm, action) is not None


def _account_ok(perm: str, action: str) -> str | None:
    """rc14: lo que antes no pedía la palabra (root en la terminal bastaba) y el diseño de cuentas sí cuenta como
    crítico (§6): con cuentas, una con ese permiso; sin ellas, como siempre. Devuelve quién (la cuenta, o «root» sin
    cuentas), o None."""
    from arx import accounts
    if not accounts.governed():   # 0.1.2 (01-H3): el disco o, si lo borraron, la foto del gate
        return "root"
    who = accounts.authorize(perm, action)
    if who:   # 0.1.3 (F3, I5): the session it authorized from is bound to that Arx account (only ever to protect it)
        from arx.modules import contain
        contain.bind(who)
    return who


def cmd_canaries(args: argparse.Namespace) -> int:
    from arx.modules import canaries
    if args.caction == "baits":   # rc8: los cebos contra ransomware
        from arx.modules import ransomcanary
        if args.bait_action in ("place", "remove") and not _is_root():
            print(tr("This needs root:  sudo arx canaries baits {a}", a=args.bait_action))
            return 1
        if args.bait_action == "remove":   # aflojar: con tu palabra
            if not _authorized("configure", "canaries baits remove"):
                return 1
        if args.bait_action == "place" and not _account_ok("configure", "canaries baits place"):
            return 1
        return ransomcanary.run_cli(args.bait_action)
    if args.caction in ("echo", "rotate", "trust", "known-reader", "own-zone") and not _is_root():   # canarios: de root
        print(tr("This needs root:  sudo arx canaries {a}", a=args.caction))
        return 1
    if args.caction == "trust":   # H16: rebaja de crítico a medio lo que venga de ese origen: aflojar, con tu palabra
        if not _authorized("configure", "canaries trust"):
            return 1
        from arx.modules import canaryecho
        if not canaryecho.trust(args.source):
            print(tr("Not an AS number (AS123) or a network (203.0.113.0/24): {v}", v=args.source))
            return 1
        print(tr("✓ echoes from {v} will be medium, not critical (a scanner of yours)", v=args.source))
        return 0
    if args.caction == "known-reader":   # T4: un respaldo tuyo que lee la llave de los cebos: deja de avisar (aflojar)
        if not _authorized("configure", "canaries known-reader"):
            return 1
        from arx.modules import canaryecho
        if not canaryecho.known_reader(args.program):
            print(tr("Give the program's full path:  sudo arx canaries known-reader /usr/bin/restic"))
            return 1
        print(tr("✓ reads of the canary key by {v} will not alert (exclude canary.keys from its backups anyway)",
                 v=args.program))
        return 0
    if args.caction == "own-zone" and args.zone:   # B67: cambia adónde llegan los usos de los cebos: con tu palabra
        from arx.modules import canaryecho, ownecho
        zone = args.zone.strip().rstrip(".").lower().removeprefix("*.")
        if zone != "off" and not canaryecho.valid_zone(zone):
            print(tr("Not a domain name: {v}", v=args.zone))
            return 1
        if not _authorized("configure", "canaries own-zone"):
            return 1
        if zone != "off" and (rc := canaries.run("own-zone", zone=zone)):
            print(tr("Nothing changed: baits only get a name that works."))
            return rc
        ownecho.save_zone(None if zone == "off" else zone)
        print(tr("✓ new baits no longer carry a name of your domain (the old ones keep listening)") if zone == "off" else
              tr("✓ new baits carry a name under {zone}", zone=zone))
        return canaries.run("rotate")
    return canaries.run(args.caction, locations=getattr(args, "in_dirs", None),
                        new_key=bool(getattr(args, "new_key", False)))


def _is_root() -> bool:
    import os
    return hasattr(os, "geteuid") and os.geteuid() == 0


def cmd_scan(args: argparse.Namespace) -> int:
    from arx.modules import sandbox  # análisis estático: nunca ejecuta el fichero
    return sandbox.run(args.path)


def cmd_forensics(args: argparse.Namespace) -> int:
    from arx.modules import forensics
    if args.indicators:
        return forensics.print_indicators(since=args.since)
    return forensics.run(verify_path=args.verify, since=args.since)


def cmd_service(args: argparse.Namespace) -> int:
    import os

    from arx.modules import service
    # rc14: quitar el servicio es apagar Arx; reinstalarlo cambia su modo: «configure». Quitarlo con el permiso de
    # desinstalación (el prerm del paquete) no vuelve a preguntar
    if args.saction == "uninstall":
        from arx.modules import upgrade_permit
        if upgrade_permit.governed() and not upgrade_permit.permitted("remove") \
                and not _account_ok("configure", "service uninstall"):
            return 1
    # con cuentas en el servidor y el servicio sin instalar, quien las comprueba va primero (service.gate_first)
    if args.saction == "install":
        first = not os.path.exists("/etc/systemd/system/arx.service") \
            and service.gate_first(getattr(args, "exec_path", None))
        if (first or os.path.exists("/etc/systemd/system/arx.service")) \
                and not _account_ok("configure", "service install"):
            if first:
                print(tr("The service was not installed. Arx's gate, which checks the accounts, keeps running. To "
                         "finish:  {cmd}", cmd="sudo arx service install" + (" --enforce" if getattr(args, "enforce", False) else "")))
            return 1
    if args.saction == "refresh-maintenance" and service.needs_account() \
            and not _account_ok("configure", "service refresh-maintenance"):   # vuelve a escribir las unidades
        return 1
    return service.run(args.saction, exec_start=getattr(args, "exec_path", None),
                       enforce=getattr(args, "enforce", False))


def cmd_accept(args: argparse.Namespace) -> int:
    from arx.modules import response

    if getattr(args, "egress_seen", False):   # M1: la siembra única, dada por vista por una cuenta
        from arx.modules import selfnet
        ok, msg = selfnet.accept_egress(None)
        print(msg)
        return 0 if ok else 1
    if args.fp is None:
        open_ = list(response.acceptable_findings().items())
        if not open_:
            print(tr("No baseline findings waiting to be accepted."))
            return 0
        print(tr("Findings you can accept as normal (they are added to the baseline):"))
        for fp, e in sorted(open_, key=lambda x: x[1].get("last_seen", ""), reverse=True)[:30]:
            print(tr("  {fp}  {detail}   (seen {seen}×, last {v})",
                     fp=fp, detail=e.get('detail'), seen=e.get('seen'), v=e.get('last_seen', '')[:16]))
        print(tr("\nAccept one with:  arx accept <id>"))
        return 0
    st = response.load_findings()
    egress = st.get(args.fp) if isinstance(st.get(args.fp), dict) else {}
    if egress.get("set") == "egress_hosts":
        # M1: un servidor de salida del sistema entre los que Arx nunca corta: lo anota el gate en su estado sellado,
        # con un pase de esa orden exacta; después, la base lo aprende como cualquier aceptado
        from arx.modules import selfnet
        ok, msg = selfnet.accept_egress(egress.get("item"))
        print(msg)
        if not ok:
            return 1
    who = _account_ok("decide", f"accept {args.fp}")   # rc14: aceptar es aflojar
    if not who:
        return 1
    msg = response.accept(args.fp, "dir" if getattr(args, "dir", False) else
                          "children" if getattr(args, "children", False) else None, by=who)
    if msg is None:
        print(tr("No acceptable finding with id '{fp}'. List them:  arx accept", fp=args.fp))
        return 1
    print(msg)
    return 0 if msg.startswith("✓") else 1


def cmd_config(args: argparse.Namespace) -> int:
    from arx.modules import config_cli
    return config_cli.run(args)


def cmd_account(args: argparse.Namespace) -> int:
    from arx import accounts, accounts_cli
    try:
        return accounts_cli.run(args)
    except accounts.BaseRefused as e:
        print("⚠ " + str(e))
        return 1


def cmd_pause(args: argparse.Namespace) -> int:
    """rc14: una pausa de mantenimiento con plazo (máximo 4 h): Arx mira y contiene lo inequívoco, no actúa sobre lo
    que solo es nuevo, y vuelve solo."""
    from arx import accounts
    from arx.modules import pause
    if not _is_root():
        print(tr("This needs root:  sudo arx pause <time>"))
        return 1
    if not args.duration:
        print(pause.status_line() or tr("Arx is not paused. Pause it for maintenance:  sudo arx pause 2h "
                                        "--reason \"…\"  (5 min to 4 h; it resumes on its own)"))
        return 0
    secs = pause.parse(args.duration)
    if secs is None:
        print(tr("⚠ Say how long, between 5 minutes and 4 hours: 30m, 90m, 2h, 4h"))
        return 1
    who = accounts.authorize("maintain", "pause")
    if who is None:
        return 1
    ok, msg = pause.start(secs, args.reason or "", by=who if who != "word" else "cli")
    print(msg)
    return 0 if ok else 1


def cmd_authorize_upgrade(args: argparse.Namespace) -> int:
    """rc14: bajar de versión o quitar Arx, con el permiso de una cuenta («configure»), 15 min. `--check` es para los
    scripts del paquete (sin preguntas: sale 0 si se puede)."""
    if args.check == "step":   # el gancho de dpkg, antes de cada operación. Desde arx.pyz no llega aquí: arx.launch
        from arx import pkgstep
        return pkgstep.run()
    from arx import accounts
    from arx.modules import pkgopened
    from arx.modules import upgrade_permit as up
    if not _is_root():
        print(tr("This needs root:  sudo arx authorize-upgrade …"))
        return 1
    if getattr(args, "mark_refused", False):
        return 0 if up.mark_refused() else 1   # B1: que el gate anote la transacción cuya bajada no apartó a Arx
    if args.check == "scripts":
        # 0.1.3: el gancho de dpkg, cuando hay guiones de paquetes posteriores a la última mirada. Avisa y no decide
        import sys
        from arx.modules import pkgseal
        for f in pkgseal.hook_scripts():
            up._record(f["kind"], f["sev"], f["detail"], target=f["target"])
            up._say("⚠ Arx: " + f["detail"] + ". " + f["why"], True)
            print("arx: " + f["detail"], file=sys.stderr)
        return 0
    if args.check in ("guardian", "gate", "gate-runs"):
        # 0.1.3: el guion del paquete, al relevar al gate: ¿está en marcha y consta en el conjunto? Espera por dentro.
        # 4: el guardián está, y el gate que hay no consta: no tiene nada que pasar («gate-runs»: que siga en marcha)
        import sys
        from arx.modules import selfprotect
        missing = selfprotect.wait_registered("arx.service" if args.check == "guardian" else "arx-gate.service",
                                              in_set=args.check != "gate-runs")
        if missing == selfprotect.NOT_HELD:
            return 4
        if missing:
            print("arx: " + missing, file=sys.stderr)
        return 1 if missing else 0
    if args.check == "gate-leaves":
        # 0.1.3: antes de pedir al gate que se vaya, lo que contestaría: lo que va a negar no se le pide
        import sys
        from arx.modules import selfprotect
        why = selfprotect.gate_would_stay()
        if why:
            print("arx: " + why, file=sys.stderr)
        return 1 if why else 0
    if args.check == "stop":
        # 0.1.2: lo que decidiría el guardián en marcha si el paquete que se instala ahora le pidiera parar (el preinst
        # y el %pre lo preguntan antes de parar nada). 3 = lo negaría; 1 = no se pudo saber (el paquete sigue y el
        # guardián decide al pararlo)
        import sys
        from arx import config
        from arx.modules import selfprotect
        try:
            why = selfprotect.StopPolicy(config.load_config()).package_verdict(background=True)
        except Exception as e:  # noqa: BLE001
            print(tr("arx: could not ask whether Arx would let this package stop it ({name})", name=type(e).__name__),
                  file=sys.stderr)
            return 1
        if why:
            print(why, file=sys.stderr)
            return 3
        return 0
    if args.check == "upgrade" and not args.to and not getattr(args, "file", None):
        # B1: el %triggerprein del .rpm no sabe qué versión se instala: la del paquete que tiene abierto el gestor de
        # paquetes (leída del paquete, no de su nombre). Cada una se comprueba como siempre; se imprimen en la salida.
        # Sin poder leerla, como hasta ahora: con cuentas, negado
        import sys
        try:
            found = up.transaction_packages(strict=True) or up.asking_packages()
        except ValueError:
            found = []
        for path, v in found:
            ok, msg = up.check("upgrade", v, background=True, path=path)
            if msg:
                print(msg, file=sys.stderr)
            if not ok:
                return 3
        if found:
            print(" ".join(v for _p, v in found))
            return 0
    if args.check:
        import sys
        path, snap = getattr(args, "file", None), None
        if args.check == "opened":      # el prerm: lo que dpkg ha sacado del paquete, contra lo que dejó pasar el gancho
            ok, msg = pkgopened.control(path or "/var/lib/dpkg/tmp.ci")
        elif args.check == "after":     # el postinst: solo registra y avisa
            from arx import __version__
            for line in pkgopened.after(version=__version__):
                print("arx: " + line, file=sys.stderr)
            return 0
        else:
            if args.check == "upgrade" and path and (snap := up.snapshot(path)) is not None:
                # la versión y la firma, de una sola lectura del fichero: lo que se apunta es lo que se miró
                path = snap.path
                args.to = up._package_version(path) or args.to
            ok, msg = up.check(args.check, args.to, background=True,   # S-H3: decide antes de avisar
                               path=path)                              # L3-5: y si es el que firmó el mantenedor
            if ok and snap is not None and snap.kind == "deb":
                try:
                    pkgopened.approve(snap, args.to)
                except Exception:  # noqa: BLE001 - sin apuntarlo, el prerm lo vuelve a decidir
                    pass
        if msg:
            print(msg, file=sys.stderr)
        return 0 if ok else 3   # 3 = negado: lo único que hace abortar al paquete (un Arx roto no bloquea quitarlo)
    if bool(args.remove) == bool(args.to):
        print(tr("Say what to allow:  --to <older version>  or  --remove"))
        return 1
    if not accounts.governed():
        if args.to and up.valid_version(args.to) and not up.is_downgrade(args.to):
            # revisión M5: una versión mayor que el mantenedor no firmó se niega por defecto también sin cuentas
            ok, msg = up.issue_root_unsigned(args.to)
            print(msg)
            return 0 if ok else 1
        print(tr("Without Arx accounts no permit is needed (create the superadmin:  sudo arx account init <name>)."))
        return 0
    def notice(signer: str) -> None:   # alta12: quién se queda fuera, en cuanto se sabe quién firma y antes de firmar
        if args.to and (text := up.downgrade_notice(args.to, signer=signer)):
            print(text)
    started = False
    if args.remove and accounts.gate_state() == "silent":
        from arx.modules import gate
        started = gate.bring_back()   # con el servicio ya quitado a mano, nadie podía comprobar la cuenta ni dar el permiso
    # verificación S5/C7: quien firma ve si permite quitar Arx o a qué versión volver, y el gate lo compara
    creds = accounts.authorize_creds("configure", "authorize-upgrade --remove" if args.remove
                                     else f"authorize-upgrade --to {args.to}", on_name=notice)
    if creds is None:
        if started:
            print(tr("ℹ Arx's gate, started for this, is still running: repeat the command to go on removing Arx"))
        return 1
    ok, msg = up.issue("remove" if args.remove else "downgrade", args.to, creds)
    print(msg if ok else "⚠ " + msg)
    return 0 if ok else 1


def cmd_uninstall(args: argparse.Namespace) -> int:
    """alta12: quitar Arx y todo lo que guarda, en orden (arx.modules.uninstall)."""
    from arx.modules import uninstall
    return uninstall.run(package=bool(args.package))


def cmd_confirm(args: argparse.Namespace) -> int:
    """0.1.2 (01-M2): lo que se pidió desde un canal (Telegram, la consola) y afloja se confirma aquí, con una cuenta."""
    from arx.modules import confirm
    if not _is_root():
        print(tr("This needs root:  sudo arx confirm …"))
        return 1
    return confirm.run_cli(args.id, discard=bool(args.discard))


def cmd_resume(_args: argparse.Namespace) -> int:
    from arx.modules import pause
    if not _is_root():
        print(tr("This needs root:  sudo arx resume"))
        return 1
    ok, msg = pause.end("cli")
    print(msg)
    return 0 if ok else 1


def cmd_remote(args: argparse.Namespace) -> int:
    from arx import accounts
    from arx.modules import remote
    try:
        return remote.run(args)
    except accounts.BaseRefused as e:
        print("⚠ " + str(e))
        return 1


def cmd_notify(args: argparse.Namespace) -> int:
    from arx import notify

    chans = notify.channels()
    if not chans:
        print(tr("No alert channels configured. Run:  arx setup  (step 6)"))
        return 1
    from arx.modules import destkeys
    if "telegram" in chans and not destkeys.account_for("operate", "notify test", [notify.BOT_TOKEN]):
        return 1
    res = notify.send(tr("Alert test: if you can read this, Arx can reach you. ✓"))
    for ch, r in res.items():
        print(f"  {ch:<9} " + (tr("kept: the guardian sends it") if r == notify.WAITING else r))
    return 0 if all(r == "ok" for r in res.values()) else 1


def _status_data() -> dict:
    """Lo mismo que `arx status`, para quien quiera construir algo encima (sin UI propia)."""

    from arx import config, notify, telemetry
    from arx import license as lic
    from arx.modules import (baseline, canaries, guard, profile, proposals, ransomcanary, response, service,
                             vaccines, webroots)

    cfg = config.load_config()
    base = baseline.load()
    tier, why = lic.effective_tier()
    svc = None
    if service._systemd_available():
        svc = service.systemctl("is-active", "arx", capture_output=True, text=True).stdout.strip()
    return {"version": __version__, "configured": bool(cfg), "license": {"tier": tier, "why": why},
            "baseline": {"sealed": bool(base and base["meta"].get("sealed")),
                         "samples": base["meta"].get("samples", 0) if base else 0},
            "service": svc, "alerts": notify.channels(cfg),
            "canaries": {"active": len(canaries._load().get("canaries", [])), "fired": canaries.fired()},
            "ransom_baits": ransomcanary.summary(),
            "blocks": len(response._load_blocks()), "breaker_tripped": response.breaker_tripped(),
            "findings": len(response.load_findings()), "enforce": guard.mode_seen(),
            "vaccines": len(vaccines._load().get("applied") or {}), "proposals": len(proposals.all_proposals()),
            "pending": [{"id": p["id"], "sev": p.get("sev"), "detail": p.get("detail")}
                        for p in response.list_pending()],
            "locked_accounts": response.locked_accounts(), "quarantine": len(response.list_quarantine()),
            "observation": profile.summary(), "watch": guard.watch_status(),
            "telemetry": telemetry.consent(cfg), "pause": _pause_info(), "accounts": _accounts_info(cfg),
            "samba": _samba_info(), "logins": _logins_info(), "pkg_keys_waiting": _waiting_keys(), "web_laps": dict(webroots.slow_laps())}


def _samba_info() -> dict | None:
    """T7: si los rechazos de Samba se cuentan dentro de smbd, cómo, y si no, por qué (traducido)."""
    from arx.modules import smbprobe, smbwatch
    if not smbwatch.served():
        return None
    st = smbprobe.status()
    return {"inside_smbd": bool(st.get("active")), "mode": st.get("mode") if st.get("active") else None,
            "text": smbprobe.mode_text(st) if st.get("active") else smbprobe.why_text(st)}


def _logins_info() -> dict | None:
    """El libro de accesos (B50): lo que cuadra, lo que no y lo que no se pudo comprobar, por regla."""
    from arx.modules import accessbook
    return accessbook.status() or None


def _pause_info() -> dict | None:
    from arx.modules import pause
    p = pause.active()
    return {"until": p.get("until"), "by": p.get("by"), "reason": p.get("reason")} if p else None


def _accounts_info(cfg: dict | None) -> dict:
    from arx import accounts
    d = accounts.load()["accounts"]
    return {"count": len(d), "superadmin": accounts.owner(), "word_only": not d and bool((cfg or {}).get("auth_word"))}


def _quiet_lines(fn) -> list[str]:
    try:
        return list(fn())
    except Exception:  # noqa: BLE001 - un estado que no se puede leer no tumba `arx status`
        return []


def _waiting_keys() -> list[str]:
    try:
        from arx.modules import pkgseal
        return sorted((pkgseal.load().get("keyring_wait") or {}).keys())
    except Exception:  # noqa: BLE001
        return []


def cmd_status(args: argparse.Namespace) -> int:
    import json
    from datetime import datetime, timedelta, timezone

    from arx import config
    from arx import license as lic
    from arx.modules import baseline, canaries, response, service

    if getattr(args, "json", False):
        print(json.dumps(_status_data(), ensure_ascii=False, indent=1))
        return 0
    cfg = config.load_config()
    print(tr("\n▸ Arx: status"))
    from arx.modules import selfprotect as _sp
    if _sp.package_half_installed():   # corte 1: dpkg lo deja a medio instalar; la salida, aquí
        print(tr("  package        ✗ half installed after a package transaction died. Fix:  {cmd}",
                 cmd=_sp.repair_command()))
    print(tr("  configured     {v}", v=tr("yes") if cfg else tr("no  (arx setup)")))
    if cfg:
        print(tr("  providers      {v}", v=', '.join(cfg.get('providers', {})) or tr("none")))
        from arx.ai import health   # B106: un proveedor que no contesta se ve aquí, no solo en el doctor
        for prov, st in health.failing(cfg):
            print(tr("  AI provider    ✗ {v}", v=health.describe(prov, st)))
        if health.down(cfg):
            print(tr("  AI             ✗ no provider answers: no hunts, verdicts or pending decisions (rules go on)  "
                     "⚠ arx doctor"))
        from arx import accounts as _acc
        n_acc = len(_acc.load()["accounts"])
        if n_acc:   # rc14: quién gobierna Arx aquí
            print(tr("  accounts       {n} · superadmin {o}  (arx account)", n=n_acc, o=_acc.owner() or "?"))
            if (adv := _acc.require_key_advice()):   # alta12 (5): se propone, nunca se pone solo
                print("                 ⚠ " + adv)
            from arx.modules import selfprotect as _sp
            if (line := _sp.unvouched_text()):
                print(line)
        else:
            print(tr("  auth word      {v}", v=tr("configured") if cfg.get('auth_word') else 'NO'))
    from arx.modules import selfnet as _sn
    if (line := _sn.seeded_text()):   # M1: la siembra única de los servidores de salida, hasta que una cuenta la mire
        print(line)
    base = baseline.load()
    if not base:
        print(tr("  baseline       missing  (arx learn)"))
    else:
        m = base["meta"]
        estado = tr("sealed") if m.get("sealed") else tr("learning")
        print(tr("  baseline       {estado} ({samples} samples)",
                 estado=estado, samples=m.get('samples', 0)))
        mt = baseline.maturity(base)  # M3: madurez del aprendizaje
        if m.get("sealed_immature"):
            print(tr("  maturity       ⚠ sealed immature ({pct} %)", pct=mt["pct"]))
        elif not m.get("sealed") and not mt["mature"]:
            print(tr("  maturity       {pct} %  (missing: {missing})",
                     pct=mt["pct"], missing="; ".join(mt["missing"])))
    tier, why = lic.effective_tier()
    print(tr("  license        {tier}  ({why})", tier=tier, why=why))
    if service._systemd_available():
        r = service.systemctl("is-active", "arx", capture_output=True, text=True)
        print(tr("  service        {v}", v=r.stdout.strip() or tr("inactive")))
    else:
        print(tr("  service        (systemd not available here)"))
    cs = canaries._load().get("canaries", [])
    print(tr("  canaries       {n} active, {n2} triggered", n=len(cs), n2=canaries.fired()))
    from arx.modules import ransomcanary
    rb = ransomcanary.summary()
    if rb["baits"] or not rb["enabled"]:
        print(tr("  ransom baits   {n} in your data folders · {first} first in their folder", n=rb["baits"],
                 first=rb["first"]) if rb["enabled"] else tr("  ransom baits   off  (arx canaries baits place)"))
    if rb["away"]:
        print(tr("                 {n} more in a disk or folder that is not here now", n=rb["away"]))
    gst = config.read_json(config.state_dir() / "gate_state.json", {}) or {}
    from arx.modules import gate as _gate
    zc = _gate.cover_short(gst.get("cover") or {}) if isinstance(gst, dict) else None
    if zc:   # zonas: /tmp y /var/tmp de la raíz, en el núcleo o por marcas
        print(tr("  root zones     {v}", v=zc))
    brake = (gst.get("brake") or {}) if isinstance(gst, dict) else {}
    if brake.get("on") or brake.get("why"):   # rc9: el freno del núcleo para lo parado por ransomware
        print(tr("  kernel brake   on (bpf-lsm, {n} hooks) · {d} writes denied", n=len(brake.get("hooks") or []),
                 d=brake.get("denied", 0)) if brake.get("on") else
              tr("  kernel brake   not available: {why}", why=str(brake.get("why") or "—")[:120]))
    burst = (gst.get("burst") or {}) if isinstance(gst, dict) else {}
    if burst.get("on") or burst.get("why"):   # 0.1.3: quien reescribe o borra deprisa espera a que se mire
        print(tr("  burst guard    on (bpf-lsm) · {n} looks · {w} watched · longest wait {ms} ms", n=burst.get("asked", 0),
                 w=burst.get("watch", 0), ms=burst.get("slowest_ms", 0)) if burst.get("on") else
              tr("  burst guard    not available: {why}", why=str(burst.get("why") or "—")[:120]))
        if gone := (burst.get("bare") or 0) + (burst.get("lost") or 0):      # `lost`: lo que ni se llegó a leer, como poco
            print(tr("                 at least {n} files changed or deleted before Arx could copy them", n=gone)
                  if burst.get("lost") else
                  tr("                 {n} files changed or deleted before Arx could copy them", n=gone))
        if burst.get("refused"):
            print(tr("                 {n} operations asked for through io_uring not done: Arx could not look in time",
                     n=burst["refused"]))
    still = (gst.get("still") or {}) if isinstance(gst, dict) else {}
    if still.get("on") or still.get("why"):   # resumeguard: lo que Arx paró sigue parado hasta que lo suelte
        print(tr("  kept stopped   on · {d} attempts to resume denied", d=still.get("denied", 0)) if still.get("on") else
              tr("  kept stopped   not in the kernel: {why}", why=str(still.get("why") or "—")[:120]))
    from arx.modules import smbwatch
    if smbwatch.served():   # T7 (quinta revisión de detección): si los rechazos de Samba se cuentan dentro de smbd
        from arx.modules import smbprobe
        sp = smbprobe.status()
        print(tr("  samba          refusals counted inside smbd: {mode}", mode=smbprobe.mode_text(sp))
              if sp.get("active") else
              tr("  samba          refusals counted on the network only: {why}  ·  arx doctor",
                 why=smbprobe.why_text(sp)))
    from arx.modules import accessbook as _book   # 0.1.3 · B50: lo que cuadra de cada acceso y lo que no se pudo mirar
    for line in _quiet_lines(_book.lines):
        print(f"  {tr('logins'):<15}{line}")
    from arx.modules import pkgseal as _pkgseal   # rev-pkgtofu2: una llave que espera a su paquete, al momento
    for line in _quiet_lines(_pkgseal.waiting_lines):
        print("  " + line)
    from arx.modules import telegram as _tg   # T1-b, T1-e: un grupo desde el que no manda nadie, y quién pidió mandar
    for line in _quiet_lines(lambda: _tg.status_lines(cfg)):
        print("  ⚠ " + line)
    from arx.modules import webroots as _webroots
    for root, took in _webroots.slow_laps():
        print(tr("  web roots      {root}: going through all of it takes {h} h", root=root, h=f"{took / 3600:.1f}"))
    print(tr("  T1 blocks      {n} active", n=len(response._load_blocks()))
          + (tr("   ⚠ SAFETY BRAKE active") if response.breaker_tripped() else ""))
    if (mig := response.migration_problem()):   # R3: los sets de bloqueo de antes, sin su techo
        print(tr("                 ⚠ the block sets could not be rebuilt with their element ceiling: {error}  ·  "
                 "arx doctor", error=str(mig.get("error") or "?")[:160]))
    for q in response.exhausted_quotas():   # B3: también los cupos propios de la red
        if q.get("quota") != "total":
            print(tr("                 ⚠ hourly quota used up: {quota} ({n} of {limit})", quota=response.quota_text(q),
                     n=q["n"], limit=q["limit"]))
    pend = sum(e["n"] for e in response.pending_decisions())
    if pend:   # rc7: lo que una intrusión dejó bloqueado sin plazo y espera tu decisión
        print(tr("  decisions      {n} block(s) with no time limit wait for you   ⚠ arx blocks", n=pend))
    from arx import notify
    from arx.modules import guard, profile, proposals, vaccines
    seen = guard.mode_seen()
    observe_only = bool((config.load_config() or {}).get("observe_only"))
    print(tr("  mode           {v}",
             v=tr("has not run yet") if seen is None else tr("observe only (observe_only): nothing automatic")
             if observe_only else tr("protect (--enforce)") if seen else tr("observe (the unequivocal is still contained)")))
    from arx.modules import pause as _pause
    if (pl := _pause.status_line()):
        print("  " + pl)
    from arx import accounts as _accounts
    if (aw := _accounts.warning(cfg)):
        print("\n".join("  " + line for line in textlines(aw)))   # 0.1.2 (O16): cada aviso con su sangría
    watch = guard.watch_status()
    if watch:
        process = watch.get("process") or {}
        capture = process.get("capture") or {}
        print(tr("  process watch  {mode} · exec identity: {capture}",
                 mode=process.get("mode") or tr("unknown"),
                 capture=tr(capture.get("mode") or "unavailable")))
        print(tr("  capture stats  {captured} captured · {dropped} dropped · {overflow} overflow(s)",
                 captured=capture.get("captured", 0), dropped=capture.get("dropped", 0),
                 overflow=capture.get("overflow", 0)))
        print(tr("  sensitive files {mode}", mode=tr((watch.get("sensitive_files") or {}).get("mode", "unavailable"))))
        if watch.get("vitals"):   # 0.1.2 (04-A1/A2/A3): sensores, detectores, barridos y disco del guardián
            from arx.modules import vitals
            try:   # 05-B R7: lo que el gate apartó sin decir nada (lo publica en su estado)
                from arx.modules import gate
                gate_now = gate.status()
            except Exception:  # noqa: BLE001 - sin el estado del gate, solo lo del guardián
                gate_now = {}
            gate_silenced = gate_now.get("silenced")
            from arx.modules import ftguard
            for line in ftguard.status_lines(gate_now):
                print(line)
            # la memoria, leída ahora de su cgroup (ahogado, el guardián escribe tarde)
            print(tr("  guard health   {v}", v=vitals.summary(vitals.with_live_memory(watch.get("vitals")),
                                                              gate_silenced)))
            from arx.modules import netcover
            if rules := netcover.rules_problem(watch):
                print(f"  {rules}")
    else:
        print(tr("  watch status   not reported by the guard"))
    print(tr("  alerts         {v}", v=', '.join(notify.channels(cfg)) or tr("none  (arx setup)")))
    from arx.modules import witness
    wst = witness.status()
    if wst["targets"]:
        import time as _t
        oks = [t.get("last_ok") for t in wst["targets"] if isinstance(t.get("last_ok"), (int, float))]
        age = int(_t.time() - max(oks)) if oks else None
        print(tr("  witness        {n} · last beat accepted {v}", n=len(wst["targets"]),
                 v=tr("{s} s ago", s=age) if age is not None else tr("never")))
    else:
        print(tr("  witness        none  (arx witness add: someone outside notices if Arx is stopped)"))
    from arx.modules import witness_cli
    print("  " + tr("relay          {v}", v=witness_cli.relay_line()))
    print(tr("  vaccines       {n} applied", n=len(vaccines._load().get('applied') or {})))
    from arx import telemetry
    print(tr("  improvement    {v}", v=tr("joined (arx telemetry show)") if telemetry.enabled(cfg)
             else tr("not joined (arx telemetry)")))
    obs = profile.summary()
    print(tr("  observation    {observing} services being learned · {watching} watched",
             observing=obs["observing"], watching=obs["watching"]))
    props = proposals.all_proposals()
    if props:
        print(tr("  proposals      {n}   ·  review them: arx proposals", n=len(props)))
    from arx.modules import guard as _guard, hardening
    if _guard.mode_seen() is False and (would := hardening.would_have_blocked_text()):
        print("\n" + would)
    print(tr("  findings       {n} known  ·  accept legitimate changes: arx accept",
             n=len(response.load_findings())))
    pend = response.list_pending()
    print(tr("  Tier 2 pending {n}", n=len(pend)) + (tr("   ⚠ use: arx authorize") if pend else ""))
    locked = response.locked_accounts()
    waiting = [a for a in locked if not a.get("kept_by")]
    kept = [a for a in locked if a.get("kept_by")]
    if waiting:
        print(tr("  locked accts   {v}   ⚠ your call: arx unlock",
                 v=', '.join(term.user(a['user']) for a in waiting)))
    if kept:
        print(tr("  locked accts   {v}   (kept locked by decision)", v=', '.join(term.user(a['user']) for a in kept)))
    if (cfg or {}).get("providers"):   # rc13: la IA y lo que espera a una persona
        from arx.ai import pendings
        ps = pendings.settings(cfg)
        cut = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(timespec="seconds")
        recent = [r for r in pendings.records(100) if str(r.get("at", "")) >= cut]
        print(tr("  AI on pending  {mode} · {n} analyzed in 24 h · {w} waiting more than {h} h   (arx ai pending)",
                 mode=ps["mode"], n=len(recent), w=len(pendings.collect(cfg)), h=int(ps["after_h"])))
    recent, internal = recent_incidents(config.state_dir() / "incidents.jsonl")
    if recent:
        print(tr("  recent incidents:"))
        for e in recent:
            print(f"    {str(e.get('at', ''))[:19]}  {printable(e.get('detail') or e.get('kind'))}")
    if internal:
        print(tr("    (and Arx's own records of the last 24 h: {what})",
                 what=", ".join(f"{tr(label)} ×{n}" for label, n in sorted(internal.items()))))
    print()
    return 0


# H19 (campo rc3): lo que Arx anota de sí mismo (cada cierre de época del sello público, unos 170 al día en el servidor
# de pruebas, el sello de los paquetes, las vacunas) llenaba «incidentes recientes»: va aparte, contado
INTERNAL_KINDS = {"log_epoch": N_("public seal of the log"), "pkg_manifest_sealed": N_("package seal"),
                  "boot_sealed": N_("what starts this server"),
                  "coldref_sealed": N_("list for the witness"),
                  "maintainers_pinned": N_("maintainer keys"), "maintainers_rotated": N_("maintainer keys"),
                  "log_rotated": N_("log rotation"), "log_compacted": N_("log compaction"),
                  "log_keep_rule": N_("log retention rule"), "log_seal_bound": N_("log seal"),
                  "log_seal_gap": N_("log seal"),
                  "vaccine_applied": N_("vaccines"), "valuable_budget_sealed": N_("valuable trees' budgets")}
RECENT_TAIL_BYTES = 512 * 1024


def recent_incidents(path, n: int = 5, now: float | None = None) -> tuple[list[dict], dict[str, int]]:
    """(los `n` últimos incidentes, {etiqueta de lo interno: cuántos en 24 h}), del final del registro (no entero)."""
    import json
    import os
    from datetime import datetime, timezone
    now = time.time() if now is None else now
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - RECENT_TAIL_BYTES))
            data = f.read()
    except OSError:
        return [], {}
    lines = textlines(data.decode("utf-8", "replace"))[1 if size > RECENT_TAIL_BYTES else 0:]
    shown: list[dict] = []
    internal: dict[str, int] = {}
    cut = datetime.fromtimestamp(now - 86400, timezone.utc).isoformat(timespec="seconds")
    for line in reversed(lines):
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if not isinstance(e, dict):
            continue
        label = INTERNAL_KINDS.get(str(e.get("kind")))
        if label is not None:
            if str(e.get("at", "")) >= cut:
                internal[label] = internal.get(label, 0) + 1
        elif len(shown) < n:
            shown.append(e)
    return list(reversed(shown)), internal


def cmd_authorize(args: argparse.Namespace) -> int:

    from arx.modules import response

    pend = response.list_pending()
    if args.pending_id is None:
        if not pend:
            print(tr("No pending Tier 2 actions."))
            return 0
        print(tr("Pending Tier 2 actions (they need your authorization word):"))
        for p in pend:  # detalle y remedio llevan nombres que pudo escribir un atacante: ni un ESC a la terminal
            print(f"  {p['id']}  [{p['sev']}] {printable(p['detail'])}")
            print(f"          → {printable(p['remediation'])}")
        print(tr("\nAuthorize one with:  arx authorize <id>"))
        return 0
    item = next((p for p in pend if p["id"] == args.pending_id), None)
    if item is None:
        print(tr("No pending action with id '{pending_id}'.", pending_id=printable(args.pending_id)))
        return 1
    # lo que vas a autorizar, antes de pedirte nada
    print(f"  [{item['sev']}] {printable(item['detail'])}")
    print(f"  → {printable(item['remediation'])}")
    lockout = bool(getattr(args, "accept_lockout", False))
    if lockout:   # rc4 (puertas): bloquear la cuenta aunque pueda ser la última que puede entrar
        print(tr("  ⚠ With --accept-lockout the account is locked even if nobody else can get in: then only your "
                 "provider's console will."))
    if not _authorized("decide", "authorize --accept-lockout" if lockout else "authorize"):
        return 1
    item = response.authorize_pending(args.pending_id, accept_lockout=lockout)
    print(tr("✓ Authorized: {detail}", detail=printable(item['detail'])))
    print(tr("  Remediation: {remediation}", remediation=printable(item['remediation'])))
    print(tr("  Executed:    {executed}", executed=printable(item.get('executed', '—'))))
    return 0


def cmd_block(args: argparse.Namespace) -> int:
    """«Bloquear el origen» desde la terminal, igual que el botón del aviso: endurece, así que no pide cuenta, y pasa por
    las mismas salvaguardas (response.block_source). Levantarlo sí la pide:  arx unblock."""
    from arx.modules import response

    if not _is_root():
        print(tr("This needs root:  sudo arx block {ip}", ip=printable(args.ip)))
        return 1
    ok, msg = response.block_source(args.ip, "terminal")
    print(("✓ " if ok else "⚠ ") + printable(msg))
    if ok:
        print(tr("  To lift it:  arx unblock {ip}", ip=printable(args.ip)))
    return 0 if ok else 1


def cmd_unblock(args: argparse.Namespace) -> int:

    from arx.modules import response

    if args.query is None:
        blocks = response.active_blocks()
        if not blocks:
            print(tr("No temporary blocks in force."))
            return 0
        print(tr("Temporary blocks in force (they lift on their own at expiry):"))
        for b in blocks:
            print(tr("  {fp}  {detail}  ·  {until}", fp=str(b.get("fp"))[:10],
                     detail=b.get("detail"), until=response._until(b)))
        print(tr("\nLift one now with:  arx unblock <ip|fp>"))
        return 0
    if not _authorized("decide", "unblock"):
        return 1
    ok, msg = response.unblock(args.query)
    print(("✓ " if ok else "⚠ ") + msg)
    return 0 if ok else 1


def cmd_unlock(args: argparse.Namespace) -> int:

    from arx.modules import response

    locked = response.locked_accounts()
    if args.user is None:
        if not locked:
            print(tr("No accounts locked by Arx."))
            return 0
        print(tr("Accounts locked by Arx (they do not unlock on their own):"))
        for a in locked:
            print(tr("  {user}  since {v} UTC  ·  {detail}",
                     user=term.user(a['user']), v=str(a['since'])[:16], detail=a['detail'])
                  + (tr("  ·  kept locked by decision of {by}", by=a["kept_by"]) if a.get("kept_by") else ""))
        print(tr("\nUnlock one with:  arx unlock <account>"))
        return 0
    if not any(a["user"] == args.user for a in locked):
        print(tr("Arx has not locked account '{user}'.", user=args.user))
        return 1
    if not _authorized("decide", "unlock"):
        return 1
    done = response.unlock_account(args.user)
    if response.revert_failed(done):
        print(tr("⚠ {done}. The account stays locked.", done=done))
        return 1
    print(tr("✓ Account '{user}' unlocked: {done}", user=term.user(args.user), done=done))
    print(tr("  If this was legitimate access, to stop further alerts:  arx accept"))
    return 0


# lo que se espera a que el guardián lo quite: el aviso lo despierta, y su barrido acaba lo que tuviera a medias
DROP_WAIT_S = 90.0


def _drop_versions(root: str, name: str) -> int:
    """`arx recover --drop`: quitar versiones de recuperación. La cuenta lo autoriza y lo hace el guardián."""
    from arx.modules import recovery
    from arx.redact import printable
    root = os.path.abspath(root)

    def left() -> list[str]:
        return [v["name"] for v in recovery.versions(root) if name in ("all", v["name"])]
    want = left()
    if not want:
        have = [v["name"] for v in recovery.versions(root)]
        print(tr("Arx keeps no such version of {root}. It keeps: {names}", root=printable(root),
                 names=", ".join(have) or tr("none")))
        return 1
    print(tr("These recovery versions of {root} will be gone for good: {names}", root=printable(root), names=", ".join(want)))
    if not _authorized("decide", "recover"):
        return 1
    why = recovery.ask_drop(root, name)
    if why == recovery.BUSY:
        print(tr("Arx is making a version right now: run it again in a minute."))
        return 1
    if why:
        print(tr("The gate did not authorize it ({why}).", why=printable(why)))
        return 1
    end = time.monotonic() + DROP_WAIT_S
    while (rest := [n for n in left() if n in want]) and time.monotonic() < end:
        time.sleep(1)
    if rest:
        print(tr("Not removed yet: {names}. Arx's guardian removes them; look again in a minute with: arx recover",
                 names=", ".join(rest)))
        return 1
    print(tr("Removed: {names}", names=", ".join(want)))
    return 0


def cmd_recover(args: argparse.Namespace) -> int:
    """B3: lo que cifró un ransomware, de vuelta desde la última versión de antes (palabra: sobrescribe ficheros)."""
    from arx import config
    from arx.modules import ransomware, recovery, response
    from arx.redact import printable
    cfg = config.load_config()
    if getattr(args, "drop", None):
        return _drop_versions(*args.drop)
    if not args.ref:
        rows = recovery.status(ransomware.data_roots(cfg))
        if not rows:
            print(tr("No data roots on this server."))
            return 0
        print(tr("Versions kept for ransomware recovery (24 hourly, one a day for 7 days):"))
        for r in rows:
            last = time.strftime("%Y-%m-%d %H:%M", time.gmtime(r["last"])) if r.get("last") else "—"
            print(tr("  {root}  {kind} · {n} version(s) · last {last} UTC{same}{err}", root=printable(r["root"]),
                     kind=r.get("kind") or tr("none"), n=r["versions"], last=last,
                     same=tr(" · no changes since then (checked {at} UTC)",
                             at=time.strftime("%Y-%m-%d %H:%M", time.gmtime(r["checked"]))) if r.get("checked") else "",
                     err=tr(" · ⚠ {e}", e=printable(r["error"])) if r.get("error") else ""))
        print(tr("\nAfter a ransomware alert:  arx recover <id>"))
        return 0
    found = recovery.find_incident(args.ref)
    if not found:
        print(tr("No ransomware incident with id {target}.", target=printable(args.ref)))
        return 1
    if not _authorized("decide", "recover"):
        return 1
    res = recovery.recover(found[0], found[1], cfg)
    response.record({"kind": "ransomware_recovered", "sev": "info", "detail": recovery.summary_text(res),
                     "by": "operator", "ref": found[0],
                     "result": {k: v for k, v in res.items() if k not in ("missing_paths", "hourly", "no_version")}})
    print(("✓ " if res.get("ok") else "⚠ ") + recovery.summary_text(res))
    for h in res.get("hourly") or []:
        print(tr("    from the version of {at} UTC (nothing written after it): {p}",
                 at=time.strftime("%Y-%m-%d %H:%M", time.gmtime(h["at"])), p=printable(h["path"])))
    if (left := (res.get("hourly_n") or 0) - len(res.get("hourly") or [])) > 0:
        print(tr("    … and {n} more from an hourly version", n=left))
    for p in res.get("missing_paths") or []:
        print(tr("    not brought back, there is no version from before: {p}", p=printable(p))
              if p in (res.get("no_version") or []) else tr("    not brought back: {p}", p=printable(p)))
    if (left := (res.get("missing") or 0) - len(res.get("missing_paths") or [])) > 0:
        print(tr("    … and {n} more not brought back", n=left))
    return 0 if res.get("ok") else 1


def cmd_restore(args: argparse.Namespace) -> int:

    from arx.modules import response
    from arx.redact import printable

    items = response.list_quarantine()
    if args.qid is None:
        if not items:
            print(tr("The quarantine is empty."))
            return 0
        print(tr("Quarantined files (evidence preserved, 0600, root only):"))
        for q in items:
            if q.get("link") is not None:   # 0.1.2: un enlace en cuarentena (su destino nunca se abrió)
                what = tr("link to {v}", v=printable(str(q["link"])))
            elif q.get("sha256"):
                what = tr("sha256 {v}…", v=str(q["sha256"])[:16])
            else:
                what = tr("no full hash (too large)")
            print(tr("  {v}\n      from {v2}  ·  {v3} UTC  ·  {what}",
                     v=printable(q['id']), v2=printable(q['origin']), v3=str(q['at'])[:16], what=what))
            if q.get("renamed_to"):   # 0.1.2: no cupo: apartado en su sitio con un nombre que su lector ignora
                print(tr("      did not fit in the vault: renamed in place to {v}, with no permissions and owned by "
                         "root (restore puts it back)", v=printable(str(q["renamed_to"]).rsplit("/", 1)[-1])))
            elif q.get("unlinked"):   # 0.1.2: no cupo, tenía otros nombres: este se quitó y el inodo, inerte
                print(tr("      did not fit in the vault: that name was removed, and the file (it has other names) was "
                         "left with no permissions and owned by root (restore puts it back)"))
            elif q.get("neutralized"):   # 0.1.2: no cupo y había que retirarlo: sin permisos y de root, en su sitio
                print(tr("      did not fit in the vault: left where it is with no permissions and owned by root "
                         "(restore gives them back)"))
            elif q.get("hash_only"):   # 0.1.2 (03-H11): no cupo en el vault; el fichero sigue donde estaba
                print(tr("      only its hash and metadata: too large or the vault was full; the file was not moved"))
            elif q.get("copy"):
                print(tr("      evidence copy only: nothing was removed, nothing to put back"))
        print(tr("\nPut one back with:  arx restore <id>   ·   free its space:  arx restore <id> --forget"))
        return 0
    if not any(q["id"] == args.qid for q in items):
        print(tr("Nothing in quarantine with id '{v}'.", v=printable(args.qid)))
        return 1
    if not _authorized("decide", "restore"):
        return 1
    if getattr(args, "forget", False):   # 0.1.2: liberar sitio en el vault (lo olvidado ya no vuelve)
        done = response.forget_quarantined(args.qid)
        print(("✓ " if done else "⚠ ") + str(done))
        return 0 if done else 1
    done = response.restore_quarantined(args.qid, by_hand=True)
    ok = response.restore_done(done)
    print(("✓ " if ok else "⚠ ") + str(done))
    return 0 if ok else 1


def cmd_undo(args: argparse.Namespace) -> int:
    """W0 (0.1.0): un solo comando para deshacer lo que Arx hizo por su cuenta (bloqueos, confinamientos, cuentas,
    cuarentena). Sin argumento lo lista; con uno, lo deshace con tu palabra: deshacer es aflojar."""

    from arx.modules import response
    from arx.redact import printable

    from arx.modules import kdoors
    if args.ref is not None and kdoors.owns(args.ref):   # 0.1.2: lo que aprobaste en arx proposals (pide su permiso)
        from arx.modules import proposals
        return proposals.run("revert", args.ref)
    if args.ref is None:
        items = response.undoable()
        mine = kdoors.applied()
        if mine:
            print(tr("What you approved in arx proposals, undone the same way:"))
            for pid in mine:
                print(f"  {pid}")
        if not items and mine:
            return 0
        if not items:
            print(tr("Arx has nothing in force that can be undone."))
            return 0
        print(tr("What Arx did on its own and is still in force:"))
        names = {"block": tr("block"), "confinement": tr("confinement"), "account": tr("account locked"),
                 "quarantine": tr("quarantine")}
        for it in items:
            until = tr("until you decide") if not it.get("until") else tr("until {t} UTC", t=str(it["until"])[11:16])
            print(tr("  {id}  {kind:<14} {detail}  ·  {until}", id=printable(it["id"]), kind=names[it["kind"]],
                     detail=printable(str(it.get("detail") or "")), until=until))
            for m in (it.get("holds") or [])[:12]:
                print(f"      · {printable(m['id'])}  {printable(str(m.get('detail') or ''))}")
        print(tr("\nUndo one with:  arx undo <id>"))
        return 0
    if not _authorized("decide", "undo"):
        return 1
    ok, msg = response.undo(args.ref)
    print(("✓ " if ok else "⚠ ") + msg)
    return 0 if ok else 1


def cmd_blocks(args: argparse.Namespace) -> int:
    """rc7: lo que una intrusión confirmada dejó bloqueado sin plazo (su C2, su origen). A los 7 días volverían: espera
    a que decidas. Mantener y hacer permanente endurecen (sin palabra); levantar afloja (con tu palabra)."""
    from arx import config
    from arx.modules import response
    from arx.redact import printable

    if args.what is None:
        names = {"pending": tr("waiting for you"), "kept": tr("kept"), "permanent": tr("permanent")}
        rows = [b for b in response._load_blocks() if b.get("decision") in response.BLOCK_DECISIONS]
        if not rows:
            print(tr("Nothing is blocked with no time limit."))
            return 0
        print(tr("Blocked with no time limit (an intrusion's command-and-control server and origin):"))
        for b in sorted(rows, key=lambda b: (str(b.get("group") or ""), str(b.get("applied_at") or ""))):
            print(tr("  {id}  {state:<16} {group}  {detail}  ·  since {since}",
                     id=printable(str(b.get("fp") or "")[:10]), state=names[b["decision"]],
                     group=printable(str(b.get("group") or "—")), detail=printable(str(b.get("detail") or "")),
                     since=printable(str(b.get("applied_at") or "")[:16])))
        print(tr("\nDecide by id, IP, IP:port or a whole intrusion (intrusion:<account>):\n"
                 "  arx blocks keep <ref>        keep it blocked with no time limit (no more reminders)\n"
                 "  arx blocks permanent <ref>   permanent: it comes back even if the block registry is lost\n"
                 "  arx blocks share <ref>       permanent, and reported to the Arx network (--preview: see it first)\n"
                 "  arx blocks lift <ref>        lift it (asks for your word)"))
        return 0
    if not args.ref:
        print(tr("Say which one:  arx blocks  lists them"))
        return 1
    if args.what == "share" and getattr(args, "preview", False):
        from arx.modules import peers
        print(peers.preview_text(config.load_config() or {},
                                 response._decidable_matches(args.ref, response._load_blocks())))
        return 0
    if args.what in ("keep", "permanent", "share"):
        ok, msg = response.decide_blocks(args.ref, {"keep": "kept", "permanent": "permanent",
                                                    "share": "shared"}[args.what], "terminal")
        print(("✓ " if ok else "⚠ ") + msg)
        return 0 if ok else 1
    if not _authorized("decide", "blocks"):
        return 1
    ok, msg = response.lift_blocks(args.ref, "terminal")
    print(("✓ " if ok else "⚠ ") + msg)
    return 0 if ok else 1


def cmd_triage(args: argparse.Namespace) -> int:
    from arx.modules import triage
    return triage.run_cli(as_json=args.json)


def cmd_users(args: argparse.Namespace) -> int:
    """0.1.3 (F1): quién puede entrar o actuar en el servidor, con su nivel de peligro y sus señales (solo lectura)."""
    from arx.modules import users
    ua = getattr(args, "uaction", None)
    if ua == "explain":
        return users.explain_cli(args.account, ai=not args.no_ai, as_json=getattr(args, "json", False))
    if ua == "contain":   # 0.1.3 (F3): contain an account, after seeing the list, everything reversible
        from arx.modules import contain
        return contain.cli(args.account, do_apply=args.apply, items=args.items, yes=args.yes,
                           accept_lockout=args.accept_lockout, undo=args.undo, as_json=getattr(args, "json", False),
                           authorize=_account_ok)
    if ua == "revert":   # 0.1.3 (F4): undo what an account did, item by item, after seeing the list
        from arx.modules import revert
        return revert.cli(args.account, do_apply=args.apply, items=args.items, yes=args.yes, undo=args.undo,
                          since=args.since, as_json=getattr(args, "json", False),
                          authorize=_account_ok,
                          accept_others=args.accept_others, accept_system=args.accept_system,
                          accept_lockout=args.accept_lockout)
    if ua in ("actions", "retention", "expired"):   # 0.1.3 (F2): what each account did, and its retention
        from arx.modules import actionlog
        if ua == "actions" and args.verify:
            return actionlog.verify_cli(as_json=getattr(args, "json", False))
        if ua == "actions":
            return actionlog.actions_cli(args.account, days=args.days, as_json=getattr(args, "json", False))
        if ua == "retention":
            return actionlog.retention_cli(args.days)
        return actionlog.expired_cli(args.choice, to=args.to, output=args.output,
                                     authorize=_account_ok)
    return users.run_cli(as_json=getattr(args, "json", False), show_all=args.all)


def cmd_report(args: argparse.Namespace) -> int:
    """0.1.3 (F1): el informe de lo que Arx encuentra en el servidor y de lo que está limpio (solo lectura)."""
    from arx.modules import report
    return report.run_cli(fmt=args.format, output=args.output, ai=not args.no_ai)


def cmd_ai(args: argparse.Namespace) -> int:
    from arx.ai import cli as ai_cli
    return ai_cli.run(args)


def cmd_yara(args: argparse.Namespace) -> int:
    from arx.modules import yara_cli
    return yara_cli.run(args)


def cmd_sigma(args: argparse.Namespace) -> int:
    from arx.modules import sigma_cli
    return sigma_cli.run(args)


def cmd_intel(args: argparse.Namespace) -> int:
    from arx.modules import intel_cli
    return intel_cli.run(args)


def cmd_export(args: argparse.Namespace) -> int:
    from arx.export import cli as export_cli
    return export_cli.run(args)


def cmd_console(args: argparse.Namespace) -> int:
    from arx.console import cli as console_cli
    return console_cli.run(args)


def cmd_witness(args: argparse.Namespace) -> int:
    from arx.modules import witness_cli
    return witness_cli.run(args)


def cmd_vulns(args: argparse.Namespace) -> int:
    from arx.modules import vulns
    return vulns.run_cli(args)


def cmd_protect(args: argparse.Namespace) -> int:
    from arx.modules import selfprotect
    return selfprotect.run(args)


def cmd_gate(args: argparse.Namespace) -> int:
    from arx.modules import gate_cli
    return gate_cli.run(args)


def cmd_log(args: argparse.Namespace) -> int:
    from arx.modules import witness_cli
    return witness_cli.run_log(args)


def cmd_explain(args: argparse.Namespace) -> int:
    """M1: explica un incidente (solo lectura) con su evidencia, el modelo, las acciones, lo relacionado y su
    historial. `--json` para máquinas."""
    import json
    import sys

    from arx import config
    from arx.modules import explain

    path = config.state_dir() / "incidents.jsonl"
    incidents = []
    try:
        for line in textlines(textread(path, encoding="utf-8", errors="replace")):
            try:
                incidents.append(json.loads(line))
            except ValueError:
                continue
    except OSError:
        pass
    if getattr(args, "fp", None) is None:
        recent = [e for e in incidents if e.get("kind") == "incident"][-15:]
        if not recent:
            print(tr("No incidents to explain yet."))
            return 0
        print(tr("Recent incidents (explain one with:  arx explain <id>):"))
        for e in recent:
            fp = str(e.get("fp") or e.get("pending_id") or "?")[:10]
            print(f"  {fp}  [{e.get('sev', '?')}] {explain.safe_term(str(e.get('detail', ''))[:80])}")
        return 0
    inc, err = explain.find(incidents, args.fp)
    if err:
        print(err)
        return 1
    inc = explain.with_operator(inc, incidents)
    if getattr(args, "json", False):
        raw = sys.stdout._raw if isinstance(sys.stdout, term.Painter) else sys.stdout
        raw.write(json.dumps(explain.render_json(inc, incidents), ensure_ascii=False, indent=1) + "\n")
        return 0
    print(explain.render(inc, incidents))  # term.install ya pinta rutas/órdenes/usuarios
    return 0


def cmd_vaccines(args: argparse.Namespace) -> int:
    from arx.modules import vaccines
    if args.vaction == "remove" and not _account_ok("decide", "vaccines remove"):   # rc14: quitar una vacuna afloja
        return 1
    return vaccines.run(args.vaction or "list", getattr(args, "vid", None))


def cmd_network(args: argparse.Namespace) -> int:
    from arx.modules import peers
    if args.naction in ("join", "leave") and not _account_ok("configure", f"network {args.naction}"):
        return 1
    return peers.cli([a for a in (args.naction or "status", getattr(args, "ref", None)) if a])


def cmd_proposals(args: argparse.Namespace) -> int:
    from arx.modules import proposals
    return proposals.run(args.paction or "list", getattr(args, "pid", None))


def cmd_metrics(args: argparse.Namespace) -> int:
    from arx.modules import metrics
    if getattr(args, "public", False) or getattr(args, "html", None) or getattr(args, "from_file", None):
        from arx.modules import publicpage   # D1: lo que Arx hizo aquí, para enseñarlo en público
        return publicpage.run_cli(args.days or 30, args.html, args.from_file, args.title or "")
    return metrics.run(days=args.days or 7, as_json=args.json)


def cmd_profile(args: argparse.Namespace) -> int:
    from arx.modules import selfprofile
    if args.last:
        return selfprofile.print_last(gate=args.gate)
    return selfprofile.run_cli(args.seconds, wait=not args.no_wait, gate=args.gate, memory=args.memory)


def cmd_verify_disk(args: argparse.Namespace) -> int:
    from arx.modules import verifydisk
    return verifydisk.run(args.device, args.manifest, args.make_manifest, args.json, args.view)


def cmd_doctor(args: argparse.Namespace) -> int:
    from arx import config, notify
    from arx.modules import destkeys, doctor
    want = [*(destkeys.ai_entries(config.load_config()) if args.model else []), *([notify.BOT_TOKEN] if args.send_test else [])]
    if want:   # una sola cuenta para lo que esta orden prueba de verdad
        action = ("doctor model send-test" if args.model else "doctor send-test") if args.send_test else "doctor model"
        destkeys.account_for("operate", action, want, optional=True)
    return doctor.run(as_json=args.json, model=args.model, send_test=args.send_test, network=args.network,
                      **({"no_key": True} if args.model and destkeys.none_usable(config.load_config()) else {}))


def cmd_fleet(args: argparse.Namespace) -> int:
    from arx.modules import fleet

    if args.faction == "enroll" and not _account_ok("configure", "fleet enroll"):
        return 1
    if args.faction == "enroll":
        from arx import config
        token = config.read_secret(tr("Enrollment token (shown as ***): "), getattr(args, "token_stdin", False))
        if not token:
            print(tr("No enrollment token: copy it from the console and type it when asked."))
            return 1
        r = fleet.enroll(args.console, token)
        if r.get("ok"):
            print(tr("✓ Host enrolled in the console. agent_id: {agent_id}", agent_id=r['agent_id']))
            return 0
        print(tr("Could not enroll: {reason}", reason=r.get('reason')))
        return 1
    if args.faction == "sync":
        r = fleet.sync()
        if r.get("ok"):
            print(tr("✓ Synced with the console ({events} incidents sent).",
                     events=r.get('events', 0)))
            return 0
        print(tr("Could not sync: {reason}", reason=r.get('reason')))
        return 1
    # status
    st = fleet._load()
    print(tr("\n▸ Arx: fleet"))
    print(tr("  available      {v}",
             v=tr("yes (Business)") if fleet.enabled() else tr("no (requires a Business license)")))
    print(tr("  enrolled       {v}", v=tr("yes") if st.get('agent_id') else 'no'))
    if st.get("agent_id"):
        print(tr("  console        {console_url}", console_url=st.get('console_url')))
        print(f"  agent_id       {st.get('agent_id')}")
    print()
    return 0


def cmd_license(args: argparse.Namespace) -> int:
    import platform
    import socket

    from arx import config
    from arx import license as lic

    if args.laction in ("activate", "deactivate") and not _account_ok("configure", f"license {args.laction}"):
        return 1
    if args.laction == "activate":
        key = config.read_secret(tr("License key (shown as ***): "), getattr(args, "key_stdin", False))
        if not key:
            print(tr("No license key: type the key you bought when asked."))
            return 1
        res = lic.activate(key, socket.gethostname(), platform.platform(), __version__)
        if not res.get("ok"):
            print(tr("Could not activate:"), res.get("reason", tr("unknown error")))
            return 1
        lic.validate()  # primera validación → puebla la caché y el tier
        tier, why = lic.effective_tier()
        print(tr("✓ License activated on this server. Tier: {tier} ({why})", tier=tier, why=why))
        return 0

    if args.laction == "deactivate":
        r = lic.deactivate()
        if r.get("ok"):
            print(tr("✓ Activation released (in Polar and locally). Reinstall and reactivate with "
                     "the same key."))
            return 0
        print(f"⚠ {r.get('reason')}")
        return 1

    # status
    st = lic.load()
    if not st.get("key"):
        print(tr("No license: Arx runs as Core (free). Activate with:  arx license activate  (it asks for the key)"))
        return 0
    tier, why = lic.effective_tier()
    cache = st.get("cache", {})
    print(tr("\n▸ Arx license"))
    print(tr("  key             {v}", v=config.redact(st['key'])))
    print(tr("  activated       {v}", v=tr("yes") if st.get('activation_id') else 'no'))
    print(tr("  effective tier  {tier}  ({why})", tier=tier, why=why))
    if cache.get("expires_at"):
        print(tr("  expires         {expires_at}", expires_at=cache['expires_at']))
    if cache.get("last_validated_at"):
        print(tr("  last validated {last_validated_at}",
                 last_validated_at=cache['last_validated_at']))
    print()
    return 0


def cmd_shell(args: argparse.Namespace) -> int:
    from arx import shell
    return shell.run()


def cmd_telemetry(args: argparse.Namespace) -> int:
    from arx import telemetry
    if args.taction in ("enable", "disable") and not _account_ok("configure", f"telemetry {args.taction}"):
        return 1
    return telemetry.run(args.taction or "status")


# los módulos que añaden sus propios comandos, y cuáles. Cargarlos todos cuesta más que muchos comandos: una orden que ya
# dice cuál quiere carga solo el suyo (test_core_cli comprueba esta tabla)
COMMANDS_OF = {"arx.ai.cli": ("ai",), "arx.modules.workwin": ("window",), "arx.modules.config_cli": ("config",),
               "arx.modules.custody_cli": ("custody",),
               "arx.modules.remote": ("remote",), "arx.accounts_cli": ("account",),
               "arx.modules.witness_cli": ("witness", "log"), "arx.modules.gate_cli": ("gate",),
               "arx.modules.selfprotect": ("protect",), "arx.modules.vulns": ("vulns",), "arx.export.cli": ("export",),
               "arx.modules.intel_cli": ("intel",), "arx.modules.sigma_cli": ("sigma",), "arx.modules.yara_cli": ("yara",),
               "arx.console.cli": ("console",)}


def build_parser(only: str | None = None) -> argparse.ArgumentParser:
    """El analizador de la línea de órdenes. Con `only`, de los módulos de COMMANDS_OF solo el de ese comando (ninguno si
    es de los de aquí): la ayuda general, un comando que no existe o un error los necesitan todos (sin `only`)."""
    import importlib

    def add(*modules: str) -> None:
        for m in modules:
            if only is None or only in COMMANDS_OF[m]:
                importlib.import_module(m).register(sub)
    p = argparse.ArgumentParser(prog="arx", description=tr("Arx: active and reactive defense"))
    p.add_argument("--version", action="version", version=f"Arx {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    p_setup = sub.add_parser("setup", help=tr("configuration wizard (user side)"))
    p_setup.add_argument("--show", action="store_true",
                         help=tr("show the current configuration (secrets redacted)"))
    p_setup.add_argument("--answers", metavar=tr("FILE"),
                         help=tr("take the answers from a JSON file instead of asking (unattended install)"))
    # 07-#9 (revisión 0.1.2): desde rc14 lo que llega por la entrada estándar es la CLAVE del superadmin, no la
    # palabra; el nombre de antes sigue valiendo (oculto) para no romper los scripts que ya lo usan
    p_setup.add_argument("--key-stdin", dest="key_stdin", action="store_true",
                         help=tr("with --answers: read the superadmin's key (\"admin_key\") from standard input"))
    p_setup.add_argument("--word-stdin", dest="key_stdin", action="store_true", help=argparse.SUPPRESS)
    p_setup.add_argument("--start-over", dest="start_over", action="store_true",
                         help=tr("this server had Arx accounts and nobody has the superadmin's 12 words: start over "
                                 "(critical, told on every channel)"))
    p_recon = sub.add_parser("recon", help=tr("deep initial reconnaissance of the system"))
    p_recon.add_argument("--json", dest="json_path", metavar=tr("PATH"),
                         help=tr("path of the JSON inventory (default: Arx state dir)"))
    p_recon.add_argument("--no-save", action="store_true",
                         help=tr("only print to the console, do not write the JSON"))
    p_learn = sub.add_parser("learn", help=tr("baseline learning window"))
    p_learn.add_argument("--samples", type=int, default=1, help=tr("number of snapshots to take in this "
                                                                   "run"))
    p_learn.add_argument("--interval", type=int, default=0, help=tr("seconds between snapshots"))
    p_learn.add_argument("--seal", action="store_true", help=tr("seal the baseline (end of learning)"))
    p_learn.add_argument("--status", action="store_true", help=tr("show the state of the learned baseline"))
    p_learn.add_argument("--auto", action="store_true",
                         help=tr("learn by itself: a sample every hour, seal when mature (M3)"))
    p_learn.add_argument("--days", type=int, default=None,
                         help=tr("minimum days before --auto seals (default: the one set in arx setup, or 3)"))
    p_learn.add_argument("--cancel", action="store_true", help=tr("stop --auto without sealing"))
    p_learn.add_argument("--include-history", action="store_true",
                         help=tr("also learn the SSH accesses of the 30 days before learning started"))
    p_learn.add_argument("--auto-tick", action="store_true", help=argparse.SUPPRESS)  # interno: lo corre el timer
    p_learn.add_argument("--close-upgrade-window", action="store_true",
                         help=tr("end now the 7-day learning window of the 0.1.2 coverage (needs an Arx account)"))
    p_guard = sub.add_parser("guard", help=tr("operating mode: watch, detect, respond"))
    p_guard.add_argument("--once", action="store_true", help=tr("a single sweep and exit (cron/tests)"))
    p_guard.add_argument("--interval", type=int, default=30, help=tr("seconds between sweeps"))
    p_guard.add_argument("--chat", action="store_true", help=tr("open a console channel with Arx"))
    p_guard.add_argument("--enforce", action="store_true", help=tr("apply Tier 1 remediations (automatic, "
                                                                   "reversible)"))
    p_guard.add_argument("--verbose", action="store_true", help=tr("show every finding on each sweep"))
    p_scan = sub.add_parser("scan", help=tr("static analysis of a file (is it malicious?)"))
    p_scan.add_argument("path", help=tr("path of the file to analyze (it is not executed)"))
    p_for = sub.add_parser("forensics", help=tr("post-incident forensic report (sealed)"))
    p_for.add_argument("--since", help=tr("only incidents since this ISO timestamp (UTC)"))
    p_for.add_argument("--verify", help=tr("verify the seal of a saved report"))
    p_for.add_argument("--indicators", action="store_true",
                       help=tr("only public IPs, hashes and attack types, nothing about this host: "
                               "safe to share"))
    p_st = sub.add_parser("status", help=tr("overall Arx status (at a glance)"))
    p_st.add_argument("--json", action="store_true", help=tr("as JSON, for scripts"))
    p_auth = sub.add_parser("authorize", help=tr("view/approve pending Tier 2 actions"))
    p_auth.add_argument("pending_id", nargs="?", help=tr("id to authorize (no id: list pending)"))
    p_auth.add_argument("--accept-lockout", action="store_true",
                        help=tr("lock the account even if it could be the last one that can get in"))
    add("arx.ai.cli", "arx.modules.workwin", "arx.modules.custody_cli", "arx.modules.config_cli", "arx.modules.remote",
        "arx.accounts_cli")
    p_pause = sub.add_parser("pause", help=tr("a maintenance pause, 5 min to 4 h: Arx keeps watching and still contains "
                                              "the unequivocal, does not act on what is only new, and resumes on "
                                              "its own"))
    p_pause.add_argument("duration", nargs="?", help=tr("30m, 90m, 2h… (without it: is Arx paused?)"))
    p_pause.add_argument("--reason", default="", help=tr("what you are doing (it goes in the alert and the sealed log)"))
    sub.add_parser("resume", help=tr("end the maintenance pause now"))
    p_conf = sub.add_parser("confirm", help=tr("confirm (with an account) what was asked from Telegram or the console "
                                               "and loosens; without an id, what is waiting"))
    p_conf.add_argument("id", nargs="?", help=tr("the id of the request"))
    p_conf.add_argument("--discard", action="store_true", help=tr("discard it instead (asks for nothing)"))
    p_aup = sub.add_parser("authorize-upgrade", help=tr("allow going back to an older Arx or removing it, for 15 min "
                                                        "(an account with «configure»; upgrading needs nothing)"))
    p_aup.add_argument("--to", default=None, help=tr("the exact older version to go back to, or the installed one to "
                                                      "install it again"))
    p_aup.add_argument("--remove", action="store_true", help=tr("allow removing Arx"))
    p_aup.add_argument("--check", choices=["upgrade", "remove", "stop", "scripts", "step", "opened", "after", "guardian",
                                             "gate", "gate-runs", "gate-leaves"], default=None,
                       help=tr("for the package scripts: exit 0 if it is allowed"))
    p_aup.add_argument("--file", default=None, help=argparse.SUPPRESS)   # L3-5: el paquete que se va a instalar
    p_aup.add_argument("--mark-refused", action="store_true", help=argparse.SUPPRESS)   # B1: el prerm de una bajada
    p_uni = sub.add_parser("uninstall", help=tr("remove Arx's configuration, accounts, state and TPM counter (with the "
                                                "permit of  arx authorize-upgrade --remove ), before removing the "
                                                "package"))
    p_uni.add_argument("--package", action="store_true", help=argparse.SUPPRESS)   # el gancho de dpkg en un purge
    add("arx.modules.witness_cli", "arx.modules.gate_cli", "arx.modules.selfprotect", "arx.modules.vulns", "arx.export.cli",
        "arx.modules.intel_cli", "arx.modules.sigma_cli", "arx.modules.yara_cli", "arx.console.cli")
    p_undo = sub.add_parser("undo", help=tr("list or undo what Arx did on its own (blocks, confinements, "
                                            "accounts, quarantine)"))
    p_undo.add_argument("ref", nargs="?", default=None, help=tr("id, IP or account (see arx undo)"))
    p_tri = sub.add_parser("triage", help=tr("is this server already compromised? A one-time check that needs no "
                                             "baseline (processes, network, persistence, accounts, binaries, kernel)"))
    p_tri.add_argument("--json", action="store_true", help=tr("the findings as JSON"))
    # 0.1.3 (F1): el inventario de cuentas y el informe (solo lectura)
    p_users = sub.add_parser("users", help=tr("who can log in or act on this server, how much harm each account could "
                                              "do and what looks suspicious (nothing is changed)"))
    p_users.add_argument("--json", action="store_true", help=tr("machine-readable output"))
    p_users.add_argument("--all", action="store_true", help=tr("also the accounts that cannot log in or act"))
    usub = p_users.add_subparsers(dest="uaction")
    p_ue = usub.add_parser("explain", help=tr("one account in depth: what it can do, its timeline, what does not fit "
                                              "and a recommendation (with your AI if there is one)"))
    p_ue.add_argument("account", help=tr("the account name"))
    p_ue.add_argument("--no-ai", action="store_true", help=tr("Arx's template, without asking the AI"))
    p_ue.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help=tr("machine-readable output"))
    # 0.1.3 (F3): contain an account
    p_uc = usub.add_parser("contain", help=tr("contain an account: freeze its sessions, lock it, take its SSH keys, "
                                              "groups and sudo rules away, block where it logs in from; shows the "
                                              "list first and everything can be undone"))
    p_uc.add_argument("account", help=tr("the account name"))
    p_uc.add_argument("--apply", action="store_true", help=tr("do it (asks for your Arx account); without it, only "
                                                              "the list"))
    p_uc.add_argument("--items", default=None, metavar="ID,ID", help=tr("only these items of the list (their id or "
                                                                        "their kind)"))
    p_uc.add_argument("--yes", action="store_true", help=tr("do not ask for the confirmation (the Arx account, yes)"))
    p_uc.add_argument("--accept-lockout", action="store_true",
                      help=tr("also what could lock you out (the last administrator, your own account), if named"))
    p_uc.add_argument("--undo", action="store_true", help=tr("put back what is still in force of its containment"))
    p_uc.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help=tr("machine-readable output"))
    p_ur2 = usub.add_parser("revert", help=tr("undo what an account did, item by item: the list first; only what is "
                                              "attributed with certainty is marked, and each step can be undone"))
    p_ur2.add_argument("account", help=tr("the account name"))
    p_ur2.add_argument("--apply", action="store_true", help=tr("do it (asks for your Arx account); without it, only "
                                                               "the list"))
    p_ur2.add_argument("--items", default=None, metavar="ID,ID", help=tr("only these items of the list (their id)"))
    p_ur2.add_argument("--since", default=None, metavar="YYYY-MM-DD", help=tr("only what it did from that day"))
    p_ur2.add_argument("--yes", action="store_true", help=tr("do not ask for the confirmation (the Arx account, yes)"))
    p_ur2.add_argument("--undo", action="store_true", help=tr("put back what was reverted and is still in force"))
    p_ur2.add_argument("--accept-others", action="store_true",
                       help=tr("also what affects another account (its key, group, password or lock), if named"))
    p_ur2.add_argument("--accept-system", action="store_true",
                       help=tr("also what changes the system (a package, a unit, sudoers, a system file), if named"))
    p_ur2.add_argument("--accept-lockout", action="store_true",
                       help=tr("also what could leave nobody who administers and can get in, if named"))
    p_ur2.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help=tr("machine-readable output"))
    # 0.1.3 (F2): the per-account action log
    p_ua = usub.add_parser("actions", help=tr("what an account did on this server, with how sure Arx is (strong or "
                                              "weak); without an account, a line per account"))
    p_ua.add_argument("account", nargs="?", default=None, help=tr("the account name"))
    p_ua.add_argument("--days", type=int, default=None, metavar="N", help=tr("only the last N days"))
    p_ua.add_argument("--verify", action="store_true", help=tr("check that the log is whole: its chain, its files "
                                                               "and its anchors in the incident log"))
    p_ua.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help=tr("machine-readable output"))
    p_ur = usub.add_parser("retention", help=tr("how many days the action log keeps (90 by default), and changing it"))
    p_ur.add_argument("--days", type=int, default=None, metavar="N", help=tr("keep N days (with your Arx account)"))
    p_ux = usub.add_parser("expired", help=tr("what reached the retention: delete it, export it to a file or send "
                                              "it by mail (Arx asks for the address)"))
    p_ux.add_argument("choice", nargs="?", choices=["delete", "export", "mail"], default=None)
    p_ux.add_argument("--to", default=None, metavar=tr("ADDRESS"), help=tr("mail: the address to send it to"))
    p_ux.add_argument("-o", "--output", default=None, metavar=tr("FILE"), help=tr("export: the file to write (0600)"))
    p_rep = sub.add_parser("report", help=tr("what Arx finds on this server: intrusions, miners, backdoors, rootkits, "
                                             "files no package installed, ports and accounts, and what is clean"))
    p_rep.add_argument("--format", choices=["text", "md", "json", "pdf"], default="text",
                       help=tr("text (default), md, json or pdf"))
    p_rep.add_argument("-o", "--output", metavar=tr("FILE"), help=tr("write it to a file (0600) instead of the screen"))
    p_rep.add_argument("--no-ai", action="store_true", help=tr("Arx's template, without asking the AI"))
    p_blk = sub.add_parser("blocks", help=tr("what an intrusion left blocked with no time limit: keep it, make it "
                                             "permanent or lift it"))
    p_blk.add_argument("what", nargs="?", choices=["keep", "permanent", "share", "lift"], default=None)
    p_blk.add_argument("--preview", action="store_true", help=tr("share: show what would be sent, send nothing"))
    p_blk.add_argument("ref", nargs="?", default=None, help=tr("id, IP, IP:port or intrusion:<account> (see arx blocks)"))
    p_unl = sub.add_parser("unlock", help=tr("view/unlock accounts locked by Arx"))
    p_unl.add_argument("user", nargs="?", help=tr("account to unlock (no account: list locked)"))
    p_bip = sub.add_parser("block", help=tr("block an IP address now, with an expiry (no account needed: it hardens)"))
    p_bip.add_argument("ip", help=tr("the IP address (never yours, this server's or one marked out-of-bounds)"))
    p_unb = sub.add_parser("unblock", help=tr("view/lift a temporary block (IP, port) before it expires"))
    p_unb.add_argument("query", nargs="?", help=tr("exact IP or finding id (empty: list blocks in force)"))
    p_rec = sub.add_parser("recover", help=tr("bring back what ransomware encrypted, from the last version before "
                                              "it (no id: the versions kept)"))
    p_rec.add_argument("ref", nargs="?", help=tr("ransomware incident id"))
    p_rec.add_argument("--drop", nargs=2, metavar=(tr("FOLDER"), tr("VERSION")),
                       help=tr("remove a version that Arx keeps of that folder, or all of them (all). Also "
                               "when ZFS answers «dataset is busy» to zfs destroy or zfs rollback"))
    p_res = sub.add_parser("restore", help=tr("view/put back quarantined files"))
    p_res.add_argument("qid", nargs="?", help=tr("file id (no id: list the quarantine)"))
    p_res.add_argument("--forget", action="store_true",
                       help=tr("remove that entry and its copy from the vault (frees space; it can no longer be put "
                               "back)"))
    p_exp = sub.add_parser("explain", help=tr("explain an incident: evidence, model, actions, related, history"))
    p_exp.add_argument("fp", nargs="?", help=tr("incident or pending id (prefixes ok; empty: list recent)"))
    p_exp.add_argument("--json", action="store_true", help=tr("machine-readable output"))
    p_vac = sub.add_parser("vaccines", help=tr("signed vaccines: what other Arx hosts learned"))
    vsub = p_vac.add_subparsers(dest="vaction")
    vsub.add_parser("list", help=tr("show applied and rejected vaccines"))
    vsub.add_parser("update", help=tr("check for new vaccines now"))
    p_vr = vsub.add_parser("remove", help=tr("remove a vaccine from this host"))
    p_vr.add_argument("vid", help=tr("vaccine id"))
    p_net = sub.add_parser("network", help=tr("the Arx network: report to and judge for other Arx hosts (peer jury)"))
    nsub = p_net.add_subparsers(dest="naction")
    nsub.add_parser("status", help=tr("participation, AI, network size and this host's reports"))
    nsub.add_parser("join", help=tr("report and judge as a peer (needs an AI provider)"))
    nsub.add_parser("leave", help=tr("stop reporting and judging (still receive what the network approves)"))
    nsub.add_parser("sync", help=tr("one round now: beat, pending reports, panels and the network channel"))
    nsub.add_parser("reviews", help=tr("the cases this host judged"))
    p_np = nsub.add_parser("preview", help=tr("exactly what would be reported for a block (nothing is sent)"))
    p_np.add_argument("ref", help=tr("block id, IP or intrusion:<account>"))
    p_pro = sub.add_parser("proposals", help=tr("what Arx proposes you change (nothing applies on "
                                                "its own)"))
    psub = p_pro.add_subparsers(dest="paction")
    psub.add_parser("list", help=tr("show the proposals"))
    p_pa = psub.add_parser("apply", help=tr("apply a proposal (asks for your word)"))
    p_pa.add_argument("pid", help=tr("proposal id"))
    p_pr = psub.add_parser("revert", help=tr("undo an applied proposal (asks for your word)"))
    p_pr.add_argument("pid", help=tr("proposal id"))
    p_met = sub.add_parser("metrics", help=tr("how much noise Arx makes on this host (false "
                                              "positives)"))
    p_met.add_argument("--days", type=int, default=None, help=tr("days to count (default 7; 30 with --public)"))
    p_met.add_argument("--json", action="store_true", help=tr("numbers only, no paths or names: safe "
                                                              "to share"))
    p_met.add_argument("--public", action="store_true",
                       help=tr("what Arx did here, to show in public: numbers and ATT&CK ids only (arx.public/1)"))
    p_met.add_argument("--html", metavar="FILE",
                       help=tr("write it as a static page (no JavaScript, strict CSP)"))
    p_met.add_argument("--from", dest="from_file", metavar="FILE",
                       help=tr("a summary from another server: checked in full before it is drawn"))
    p_met.add_argument("--title", help=tr("the page heading (default: Arx on a server exposed to the internet)"))
    p_prof = sub.add_parser("profile", help=tr("where the running guard spends its CPU (measured inside the service, "
                                               "without restarting it)"))
    p_prof.add_argument("--seconds", type=int, default=300, help=tr("how long to measure (default 300)"))
    p_prof.add_argument("--no-wait", action="store_true", dest="no_wait",
                        help=tr("leave the request and return; read it later with --last"))
    p_prof.add_argument("--last", action="store_true", help=tr("show the last report"))
    p_prof.add_argument("--gate", action="store_true",
                        help=tr("profile the gate (arx-gate.service) instead of the guard"))
    p_prof.add_argument("--memory", action="store_true",
                        help=tr("what memory grows instead of where the CPU goes (tracemalloc, by line of code)"))
    p_vd = sub.add_parser("verify-disk", help=tr("check a server's disk from outside it (a rescue system or "
                                                 "another machine): packages, persistence and your manifest"))
    p_vd.add_argument("device", nargs="?", help=tr("disk, partition or image (always read-only; XFS, Btrfs and FAT are mounted read-only while they are checked)"))
    p_vd.add_argument("--manifest", metavar="FILE", help=tr("the manifest the healthy server made (arx verify-disk "
                                                            "--make-manifest)"))
    p_vd.add_argument("--make-manifest", metavar="FILE", dest="make_manifest",
                      help=tr("on the healthy server: write the hashes of what a rootkit usually touches, to keep "
                              "off the server"))
    p_vd.add_argument("--json", action="store_true")
    p_vd.add_argument("--view", action="store_true", help=tr("print the reading a witness asks for (arx witness audit)"))
    p_doc = sub.add_parser("doctor", help=tr("is Arx really protecting this server? what fails and how to fix it (it "
                                                  "creates a short-lived test scope to check the maintenance isolation)"))
    p_doc.add_argument("--json", action="store_true", help=tr("the same for machines (exit code: 0 ok, 1 warnings, "
                                                              "2 failures)"))
    p_doc.add_argument("--model", action="store_true", help=tr("also ask the model for a real verdict (spends 1 "
                                                               "of the daily budget)"))
    p_doc.add_argument("--send-test", action="store_true", dest="send_test",
                       help=tr("also send a test message to the alert channels"))
    p_doc.add_argument("--network", action="store_true", help=tr("also check that the improvement collector is "
                                                                 "reachable"))
    p_can = sub.add_parser("canaries", help=tr("canaries / honeytokens"))
    csub = p_can.add_subparsers(dest="caction", required=True)
    p_cp = csub.add_parser("plant", help=tr("plant canaries (default: homes + /root)"))
    p_cp.add_argument("--in", dest="in_dirs", action="append", metavar="DIR",
                      help=tr("where to plant (repeatable)"))
    csub.add_parser("list", help=tr("list active canaries"))
    csub.add_parser("check", help=tr("check canary integrity"))
    csub.add_parser("echo", help=tr("external echo: check now and show what arrived"))   # 0.1.2 · canarios
    p_cr = csub.add_parser("rotate", help=tr("replace the echo baits with new tokens (the old ones keep listening)"))
    p_cr.add_argument("--new-key", action="store_true", dest="new_key",
                      help=tr("also a new key (if the state may have been read); the old baits keep listening"))
    p_ct = csub.add_parser("trust", help=tr("a source of yours (a secret scanner): its echoes are medium (account)"))
    p_ct.add_argument("source", metavar="AS|CIDR")
    p_ck = csub.add_parser("known-reader", help=tr("a program of yours (a backup) that reads the canary key: no alert "
                                                   "(account)"))
    p_ck.add_argument("program", metavar="PATH")
    p_co = csub.add_parser("own-zone", help=tr("baits with a name of your domain, heard by your witness: set the zone "
                                               "(account), off, or check it now"))
    p_co.add_argument("zone", nargs="?", default=None, metavar="ZONE|off")
    p_cb = csub.add_parser("baits", help=tr("ransomware baits: list, place now, or remove them (word)"))
    p_cb.add_argument("bait_action", nargs="?", choices=["list", "place", "remove"], default="list")
    p_svc = sub.add_parser("service", help=tr("install/remove Arx as a systemd service (24/7)"))
    ssub = p_svc.add_subparsers(dest="saction", required=True)
    p_si = ssub.add_parser("install", help=tr("install and start the service"))
    p_si.add_argument("--exec", dest="exec_path", metavar=tr("PATH"),
                      help=tr("ExecStart (default: how arx is being invoked now)"))
    p_si.add_argument("--enforce", action="store_true",
                      help=tr("apply automatic Tier 1 actions (default: observe only)"))
    ssub.add_parser("uninstall", help=tr("remove the service"))
    ssub.add_parser("status", help=tr("service status"))
    ssub.add_parser("restore", help=tr("put Arx's containment back in the kernel (runs at boot)"))
    ssub.add_parser("stopped", help=tr("report that Arx was stopped (systemd runs it)"))
    ssub.add_parser("down", help=tr("report Arx's real systemd restart state (systemd runs it)"))
    ssub.add_parser("shutdown-check", help=tr("say whether a shutdown Arx stopped for did happen (systemd runs it)"))
    ssub.add_parser("revive-due", help=tr("whether arx-revive has to start Arx again (systemd runs it)"))
    ssub.add_parser("scrub-codes", help=tr("take out of /etc/arx/secrets.json the code secrets Arx's gate holds "
                                           "(its gate runs it)"))
    ssub.add_parser("revive-dns", help=tr("start the DNS watch again if it is enabled and down (arx-revive runs it)"))
    ssub.add_parser("revive-tx", help=tr("start Arx again after a package transaction of Arx that died with it stopped "
                                         "(arx-txwatch runs it)"))
    ssub.add_parser("refresh-maintenance", help=tr("refresh the maintenance slice after a package upgrade"))
    ssub.add_parser("mend", help=tr("write again any unit of Arx left empty or cut short (systemd runs it)"))
    ssub.add_parser("dns-watch", help=tr("watch the DNS answers this host receives, from boot (systemd runs it)"))
    p_acc = sub.add_parser("accept", help=tr("accept a legitimate change as normal (adds it to the "
                                             "baseline)"))
    p_acc.add_argument("fp", nargs="?", help=tr("finding id (no id: list acceptable findings)"))
    p_acc.add_argument("--egress-seen", action="store_true",
                       help=tr("you looked at the package mirrors and proxies Arx took when it was updated"))
    scope = p_acc.add_mutually_exclusive_group()
    scope.add_argument("--dir", action="store_true",
                       help=tr("for a program a service started: accept its whole directory for that service"))
    scope.add_argument("--children", action="store_true",
                       help=tr("for a program a service started: accept also what it starts"))
    p_not = sub.add_parser("notify", help=tr("outgoing alerts (Telegram / webhook)"))
    nsub = p_not.add_subparsers(dest="naction", required=True)
    nsub.add_parser("test", help=tr("send a test message through the configured channels"))
    p_fleet = sub.add_parser("fleet", help=tr("fleet / central console (Business)"))
    fsub = p_fleet.add_subparsers(dest="faction", required=True)
    p_fe = fsub.add_parser("enroll", help=tr("enroll this host in the central console"))
    p_fe.add_argument("--console", required=True, metavar="URL", help=tr("URL of the fleet console"))
    p_fe.add_argument("--token-stdin", dest="token_stdin", action="store_true",
                      help=tr("read the enrollment token from standard input (without it, it is asked, not shown)"))
    fsub.add_parser("status", help=tr("enrollment status"))
    fsub.add_parser("sync", help=tr("send heartbeat + incidents to the console"))
    p_lic = sub.add_parser("license", help=tr("activate / view / release the license"))
    lsub = p_lic.add_subparsers(dest="laction", required=True)
    p_la = lsub.add_parser("activate", help=tr("activate a Pro/Business license on this server"))
    p_la.add_argument("--key-stdin", dest="key_stdin", action="store_true",
                      help=tr("read the key you bought (Polar) from standard input (without it, it is asked, not shown)"))
    lsub.add_parser("status", help=tr("show status and effective tier"))
    lsub.add_parser("deactivate", help=tr("release the local activation (when reinstalling the "
                                          "server)"))
    sub.add_parser("shell", help=tr("interactive Arx console (colored prompt, history, Tab completion)"))
    p_tel = sub.add_parser("telemetry", help=tr("improvement program: anonymous usage reports, only with "
                                                "your permission"))
    tsub = p_tel.add_subparsers(dest="taction")
    tsub.add_parser("status", help=tr("show whether reports are sent, and when"))
    tsub.add_parser("show", help=tr("print exactly the report that would be sent"))
    tsub.add_parser("enable", help=tr("join the program (reports are anonymous)"))
    tsub.add_parser("disable", help=tr("leave the program: nothing else is sent"))
    tsub.add_parser("send", help=tr("send a report now (only if you joined)"))
    tsub.add_parser("ask", help=tr("ask once whether to join (the installer runs it)"))
    # Puerta 5 de D2: el arsenal vive en un paquete privado fuera del repo Core.
    # Este gancho solo lo DESCUBRE si está instalado; no contiene nada suyo.
    try:
        from arx_arsenal import cli as _arsenal_cli
    except ImportError:
        _arsenal_cli = None
    if _arsenal_cli is not None:
        _arsenal_cli.register(sub)
    return p


# Revisión 0.1.2, 07-#6: el pintor se instalaba antes de despachar y coloreaba también la salida para máquinas: con
# stdout en una terminal (o ARX_COLOR=always) los códigos ANSI entraban DENTRO de las cadenas del JSON. Con cualquiera
# de estas opciones, nada pasa por él.
_MACHINE_FLAGS = ("--json", "--indicators", "--public")


def _machine_output(args: argparse.Namespace, argv: list[str] | None) -> bool:
    raw = sys.argv[1:] if argv is None else argv
    if any(a in _MACHINE_FLAGS or a.startswith("--json=") for a in raw):
        return True
    if getattr(args, "cmd", None) == "report" and (getattr(args, "format", "text") != "text" or args.output):
        return True   # 0.1.3: el informe en Markdown, JSON o PDF, o a un fichero, sin colores
    return any(getattr(args, k, False) is True for k in ("json", "as_json", "indicators", "public"))


def _thread_died(died) -> None:
    from arx.modules import vitals
    vitals.thread_died(died)


def _streams_never_break() -> None:
    """Un nombre de fichero que no es UTF-8 (un str con sustitutos) escrito en la terminal o en el journal no tumba al
    que avisa: lo que no se puede codificar sale escapado (fsname.shown es lo que lo enseña bien)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError, OSError):
            pass


def _parse(argv: list[str] | None) -> tuple[argparse.ArgumentParser, argparse.Namespace]:
    """El analizador y lo que dice la orden. A una terminal, con todos los comandos (se pintan los que nombra el texto); si
    no, con los del suyo: uno que no está ahí, y cualquier error, los dice el completo."""
    raw = sys.argv[1:] if argv is None else argv
    if raw and not raw[0].startswith("-") and not term.enabled():
        p = build_parser(raw[0])
        if raw[0] in next(a for a in p._actions if isinstance(a, argparse._SubParsersAction)).choices:
            p.error = lambda message: build_parser().error(message)      # su «usage» nombra todos los comandos
            return p, p.parse_args(raw)
    p = build_parser()
    return p, p.parse_args(argv)


# Lo que tiene sentido sin leer el estado del Arx de este servidor: la consola (cada orden se mira por su cuenta), probar una
# regla con un evento que se le da, el testigo, que corre con su propia cuenta y su propia carpeta, y si el servicio está en
# marcha, que lo dice systemd. None: con cualquier acción. A lo demás se le dice que necesita root antes de empezar: sin
# leer el estado, una lista vacía no es una respuesta.
ANY_ACCOUNT = {"shell": None, "sigma": ("test",), "service": ("status",),
               "witness": ("serve", "pair", "agents", "verify", "port-ok", "nat-ok", "isolate", "life")}


def _any_account(args: argparse.Namespace) -> bool:
    if args.cmd not in ANY_ACCOUNT:
        return False
    only = ANY_ACCOUNT[args.cmd]
    return only is None or getattr(args, "saction" if args.cmd == "service" else args.cmd + "_cmd", None) in only


def _closed(argv: list[str] | None) -> bool:
    """Lo de Arx en este servidor no lo puede leer esta cuenta: se dice con qué orden sí."""
    import shlex
    from arx import config
    if config.closed_to_us() is None:
        return False
    print(tr("This needs root:  sudo arx {cmd}", cmd=printable(shlex.join(sys.argv[1:] if argv is None else argv))),
          file=sys.stderr)
    return True


def main(argv: list[str] | None = None) -> int:
    _streams_never_break()
    from arx.modules import netguard
    netguard.install()   # revisión L4: ningún hilo de Arx se queda esperando a un resolutor DNS que no contesta
    threading.excepthook = _thread_died   # y ninguno termina por un error sin que se cuente
    p, args = _parse(argv)
    if not _any_account(args) and _closed(argv):
        return 1
    if args.cmd != "guard":   # 0.1.2 · canarios (X1): fuera del guardián, la llave de los cebos solo en su ventana
        from arx.modules import canaryops
        canaryops.mark_cli()
    if not _machine_output(args, argv):
        term.install(term.grammar(p))  # solo si stdout es una terminal: usuarios, comandos y rutas en color
    handlers = {"undo": cmd_undo, "blocks": cmd_blocks, "triage": cmd_triage, "users": cmd_users, "report": cmd_report,
                "setup": cmd_setup, "recon": cmd_recon, "learn": cmd_learn,
                "guard": cmd_guard, "status": cmd_status, "authorize": cmd_authorize, "unlock": cmd_unlock,
                "block": cmd_block, "unblock": cmd_unblock,
                "recover": cmd_recover,
                "restore": cmd_restore, "metrics": cmd_metrics, "profile": cmd_profile, "doctor": cmd_doctor, "verify-disk": cmd_verify_disk, "vaccines": cmd_vaccines,
                "network": cmd_network, "proposals": cmd_proposals,
                "canaries": cmd_canaries, "scan": cmd_scan, "forensics": cmd_forensics,
                "service": cmd_service, "fleet": cmd_fleet, "license": cmd_license,
                "window": lambda a: __import__("arx.modules.workwin", fromlist=["run"]).run(a),
                "custody": lambda a: __import__("arx.modules.custody_cli", fromlist=["run"]).run(a), "accept": cmd_accept, "notify": cmd_notify, "shell": cmd_shell,
                "telemetry": cmd_telemetry, "explain": cmd_explain, "ai": cmd_ai,
                "witness": cmd_witness, "log": cmd_log, "gate": cmd_gate, "protect": cmd_protect, "vulns": cmd_vulns, "export": cmd_export, "intel": cmd_intel, "sigma": cmd_sigma, "yara": cmd_yara,
                "console": cmd_console, "config": cmd_config, "remote": cmd_remote,
                "account": cmd_account, "pause": cmd_pause, "resume": cmd_resume, "confirm": cmd_confirm,
                "authorize-upgrade": cmd_authorize_upgrade, "uninstall": cmd_uninstall}
    if args.cmd not in handlers:
        # Puerta 5 de D2: el arsenal vive en un paquete privado fuera del repo Core.
        # Este gancho solo lo DESCUBRE si está instalado; no contiene nada suyo.
        try:
            from arx_arsenal import cli as _arsenal_cli
        except ImportError:
            _arsenal_cli = None
        if _arsenal_cli is not None and _arsenal_cli.handles(args.cmd):
            return _arsenal_cli.run(args) or 0
        p.print_help()
        return 1
    from arx import config
    try:
        return handlers[args.cmd](args) or 0
    except config.InForceNotSavable:
        # un fallo de Arx (una orden que iba a escribir lo que está en vigor, no el fichero): se dice, sin traza, y
        # config.json queda como estaba (se niega antes de escribir nada)
        print(tr("⚠ Arx did not write config.json: this command was about to save the configuration in force instead "
                 "of the file. Nothing changed. Please report it (arx doctor shows the version)."), file=sys.stderr)
        return 1
    except config.LockTimeout as e:   # Y1: otro proceso de Arx tiene el cerrojo de lo que esta orden escribe
        print("⛔ " + str(e))
        return 1
    except PermissionError as e:
        from arx import stateseal
        if isinstance(e, stateseal.NotSealed):   # base-firmada: lo que decide no se escribe sin que el gate lo acepte
            if not getattr(e, "said", False):
                print("⛔ " + str(e))
        elif not _closed(argv):   # una de ANY_ACCOUNT que esta vez sí iba a leer lo de Arx
            raise
        return 1


def _settle_objects() -> None:
    """Lo último de una salida normal: se recoge lo que quede en ciclos (con sus finalizadores: ficheros sin cerrar) y
    lo demás se aparta del recolector. Al cerrar, Python 3.12 recorre los objetos vivos cuando ya ha desmontado los
    tipos del sistema (pwd.struct_passwd, os.stat_result), y si un módulo guarda alguno deja en stderr «Exception
    ignored in tp_clear» de una orden que ha ido bien."""
    gc.collect()
    gc.freeze()


def _gate_starts() -> None:
    """El gate, antes de la primera lectura de la configuración (la migración y los textos de las opciones ya la leen):
    quien aún no contesta en su socket es este mismo proceso."""
    try:
        from arx.modules import selfprotect
        selfprotect.own_gate_starts()
    except Exception as err:  # noqa: BLE001 - el gate arranca igual
        from arx.modules import vitals
        vitals.swallowed("cli._gate_starts", err)


def entry() -> None:
    """Punto de entrada del zipapp: su __main__ ignora lo que devuelve la función llamada, y
    `arx` terminaría siempre en 0 (un informe alterado "pasaría" para cualquier script)."""
    atexit.register(_settle_objects)   # antes que nada de lo que registre la orden: así corre después de ello
    from arx import hostns, state_migrate
    hostns.join()                            # los guiones de un paquete pueden correr apartados del servidor (rpm)
    if sys.argv[1:2] == ["migrate-state"]:   # el postinst, antes de cualquier otra orden (U1)
        raise SystemExit(state_migrate.command())
    if sys.argv[1:3] == ["gate", "run"]:
        _gate_starts()
    state_migrate.ensure()                   # y cualquier proceso como root, una vez por versión, antes de leer nada
    raise SystemExit(main())


if __name__ == "__main__":
    entry()
