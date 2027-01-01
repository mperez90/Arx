"""Arx · ai.cli: `arx ai`, el operador IA desde la terminal

  arx ai                         estado: niveles, sombra, modelos, gasto, precisión y si conviene salir de la sombra
  arx ai level high=3 med=2      nivel por gravedad (subirlo pide tu palabra; bajarlo, no)
  arx ai shadow off|on           salir de la sombra (pide tu palabra) o volver a ella
  arx ai history [-n 20]         lo que juzgó, lo que propuso, lo que decidió y si lo ejecutó
  arx ai label <id> tp|fp|unsure tu etiqueta de un incidente (la precisión se mide con ellas)
  arx ai decisions [--forget H]  lo que revertiste y Arx recuerda; --forget para que vuelva a actuar
  arx ai spend                   consultas, tokens y coste de los últimos 7 días
  arx ai key set kimi [--model M] [--stdin]   tu clave de OpenAI, Anthropic o Moonshot (Kimi), probada al guardarla
  arx ai key remove kimi | key test [kimi]    quitarla · probar las que hay (la clave nunca se muestra)
"""
from __future__ import annotations

import argparse

from arx import config
from arx.i18n import tr
from arx.redact import printable
from arx.textio import textlines, textread

SEVS = ("crit", "high", "med", "low")
# los proveedores a los que basta tu clave (el mismo orden y modelo por defecto que arx setup)
KEY_PROVIDERS = (("openai", "gpt-5.4-mini"), ("anthropic", "claude-sonnet-5-5"), ("kimi", "kimi-k3.1-pro"))
_MIN_KEY = 16
OFFER_MIN_DAYS = 7
OFFER_MIN_JUDGED = 20
OFFER_MIN_PRECISION = 80


def register(sub) -> None:
    p = sub.add_parser("ai", help=tr("the AI operator: autonomy, shadow mode, history, spend"))
    s = p.add_subparsers(dest="ai_cmd")
    s.add_parser("status", help=tr("levels, shadow mode, models, spend and precision"))
    lv = s.add_parser("level", help=tr("autonomy level per severity (0-3)"))
    lv.add_argument("pairs", nargs="+", help=tr("e.g. high=3 med=2"))
    sh = s.add_parser("shadow", help=tr("leave (off) or enter (on) shadow mode"))
    sh.add_argument("state", choices=["on", "off"])
    hi = s.add_parser("history", help=tr("what the operator judged, proposed and did"))
    hi.add_argument("-n", type=int, default=20)
    la = s.add_parser("label", help=tr("label an incident: tp (it was a threat), fp (false positive), unsure"))
    la.add_argument("id")
    la.add_argument("label", choices=["tp", "fp", "unsure"])
    de = s.add_parser("decisions", help=tr("what you reverted and Arx remembers"))
    de.add_argument("--forget", metavar="FINGERPRINT")
    s.add_parser("spend", help=tr("queries, tokens and cost of the last 7 days"))
    le = s.add_parser("learned", help=tr("what you confirmed as normal (narrow, 90 days): list, add, forget"))
    le.add_argument("add", nargs="?", choices=["add"], help=tr("add <incident fp> (asks for your word)"))
    le.add_argument("fp", nargs="?")
    le.add_argument("--forget", metavar="FINGERPRINT")
    pe = s.add_parser("pending", help=tr("what waits for a person and what the AI decided about it: list, run, show, "
                                         "undo, choose"))
    pe.add_argument("pending_cmd", nargs="?", default="list", choices=["list", "run", "show", "undo", "choose"])
    pe.add_argument("rid", nargs="?", help=tr("id of an AI decision"))
    pe.add_argument("option", nargs="?", help=tr("number or name of the option (choose)"))
    ke = s.add_parser("key", help=tr("your API key for OpenAI, Anthropic or Moonshot (Kimi): set, remove, test"))
    ks = ke.add_subparsers(dest="key_cmd")
    kset = ks.add_parser("set", help=tr("save the key (asked without echo, or from standard input) and test it"))
    kset.add_argument("provider", choices=[p for p, _ in KEY_PROVIDERS])
    kset.add_argument("--model", help=tr("model to use (default: the recommended one for that provider)"))
    kset.add_argument("--stdin", action="store_true", help=tr("read the key from standard input (scripts)"))
    kset.add_argument("--no-test", action="store_true", help=tr("save it without asking the model anything"))
    krm = ks.add_parser("remove", help=tr("forget the key and stop using that provider"))
    krm.add_argument("provider", choices=[p for p, _ in KEY_PROVIDERS])
    kt = ks.add_parser("test", help=tr("ask each configured provider one short question"))
    kt.add_argument("provider", nargs="?", choices=[p for p, _ in KEY_PROVIDERS])


def _word(cfg: dict, perm: str = "configure", action: str = "ai settings") -> bool:
    """rc14: una cuenta con el permiso, su clave y su código (sin cuentas todavía, la palabra de siempre)."""
    from arx import accounts
    return accounts.authorize(perm, action) is not None


def offer(cfg: dict) -> str | None:
    """¿Conviene ofrecer salir de la sombra? Solo con historia suficiente y sin desmentidos de más."""
    from arx.ai import autonomy, corpus
    if not autonomy.settings(cfg)["shadow"]:
        return None
    judged = corpus.entries(days=30)
    if len(judged) < OFFER_MIN_JUDGED:
        return None
    first = min(e.get("at", "") for e in judged)
    from datetime import datetime, timezone
    try:
        days = (datetime.now(timezone.utc) - datetime.fromisoformat(first)).days
    except ValueError:
        return None
    if days < OFFER_MIN_DAYS:
        return None
    prec = [m["precision"] for m in corpus.precision().values() if m["precision"] is not None]
    if prec and min(prec) < OFFER_MIN_PRECISION:
        return None
    return tr("The operator has judged {n} incidents in shadow over {d} days{p}. If what it would have done looks "
              "right to you:  arx ai shadow off", n=len(judged), d=days,
              p=tr(", precision {v}%", v=min(prec)) if prec else "")


def status(cfg: dict) -> int:
    from arx import engine
    from arx.ai import autonomy, corpus, usage
    s = autonomy.settings(cfg)
    eng = engine.Engine(cfg)
    provs = eng.providers_in_order()
    print(tr("Arx · AI operator"))
    if not provs:
        print(tr("  no model configured: the deterministic layer defends on its own. Run:  arx setup"))
    else:
        tri = engine.Engine(cfg, role="triage")
        dec = engine.Engine(cfg, role="decision")
        print(tr("  models         triage {t} · decision {d}", t=", ".join(f"{p}/{tri.model_for(p)}" for p in provs),
                 d=", ".join(f"{p}/{dec.model_for(p)}" for p in provs)))
    print(tr("  keys           {v}  (arx ai key set <provider>)",
             v=" · ".join(f"{p} {'✓' if config.has_api_key(p) else '—'}" for p, _ in KEY_PROVIDERS)))
    from arx.ai import health   # B106
    for prov, st in health.failing(cfg):
        print(tr("  provider       ✗ {v}", v=health.describe(prov, st)))
        print(tr("                 fix: {v}", v=health.fix_for(prov, st)))
    if health.down(cfg):
        print(tr("  AI             ✗ no provider answers: hunts, verdicts and pending decisions are paused; the "
                 "deterministic defense goes on"))
    print(tr("  mode           {m}", m=tr("SHADOW: it decides and records what it would do; Arx acts as always")
                                       if s["shadow"] else tr("ACTING within its levels")))
    names = {0: tr("explain"), 1: tr("ask"), 2: tr("reversible"), 3: tr("operator")}
    print(tr("  levels         {v}", v="  ".join(f"{sev}={s['levels'][sev]} ({names[s['levels'][sev]]})"
                                                 for sev in SEVS)))
    u = usage.summary(7)
    money = (f" · {u['usd']:.2f} USD" + ("" if u["priced"] else tr(" (some models without a price)"))) \
        if u["usd"] else ""
    print(tr("  last 7 days    {c} queries · {t} tokens · {r} reused{m}", c=u["calls"], t=usage.number(u["in"] + u["out"]),
             r=u["reused"], m=money))
    print(_hard_line(cfg))
    for model, m in sorted(corpus.precision().items()):
        print(tr("  {model:<14} judged {j} · threats {t} (confirmed {c}, refuted {f}) · precision {p}",
                 model=printable(model)[:14], j=m["judged"], t=m["threats"], c=m["confirmed"], f=m["refuted"],
                 p=f"{m['precision']}%" if m["precision"] is not None else tr("no labels yet")))
    if (o := offer(cfg)):
        print("\n" + o)
    return 0


def level(cfg: dict, pairs: list[str]) -> int:
    from arx.ai import autonomy
    cur = autonomy.settings(cfg)["levels"]
    new = dict(cur)
    for pair in pairs:
        sev, _, val = pair.partition("=")
        if sev not in SEVS or not val.isdigit() or not 0 <= int(val) <= 3:
            print(tr("Use severity=level, with severity crit, high, med or low and level 0-3: {p}", p=printable(pair)))
            return 1
        new[sev] = int(val)
    asked = any(new[s] > cur[s] for s in SEVS)
    if asked and not _word(cfg, action="ai level"):
        return 1
    cfg.setdefault("ai", {})["level"] = {s: new[s] for s in SEVS}
    if not _saved(cfg, "ai level", asked):
        return 1
    print(tr("✓ levels: {v}", v="  ".join(f"{s}={new[s]}" for s in SEVS)))
    return 0


def shadow(cfg: dict, state: str) -> int:
    if state == "off":
        print(tr("Leaving shadow mode: within its levels the operator will act on its own, and every action can be "
                 "undone with  arx undo."))
        if not _word(cfg, action="ai shadow off"):
            return 1
    cfg.setdefault("ai", {})["shadow"] = state == "on"
    if not _saved(cfg, f"ai shadow {state}", state == "off"):
        return 1
    if state == "on":   # P0-3: lo decides tú, y manda: ya no sale sola de la sombra
        from arx.ai import autonomy
        autonomy.back_to_shadow("cli")
    print(tr("✓ shadow mode {s}", s=tr("on") if state == "on" else tr("off")))
    return 0


def history(n: int) -> int:
    from arx.ai import corpus
    lab = corpus.labels()
    rows = corpus.entries(days=90)[-max(1, n):]
    if not rows:
        print(tr("The operator has not judged anything yet."))
        return 0
    for e in rows:
        tag = (lab.get(e.get("id")) or {}).get("label") or "-"
        how = tr("shadow") if e.get("shadow") else tr("acting")
        print(tr("  {at}  {id}  [{sev}] {kind}: {verdict} {c}%  {p} → {d} ({how})  label {tag}",
                 at=str(e.get("at", ""))[:16], id=str(e.get("id", ""))[:8], sev=e.get("sev"), kind=e.get("kind"),
                 verdict=tr(str(e.get("verdict"))), c=e.get("certainty"), p=tr(str(e.get("proposed"))),
                 d=tr(str(e.get("decided"))), how=how, tag=tag))
    return 0


def decisions_cmd(forget: str | None) -> int:
    from arx.ai import decisions
    if forget:
        from arx.cli import _account_ok
        if decisions.known(forget) and not _account_ok("decide", "ai decisions --forget"):
            return 1
        ok = decisions.forget(forget)
        print(tr("✓ forgotten: Arx will act again on that behavior") if ok else tr("nothing with that fingerprint"))
        return 0 if ok else 1
    rows, whole = decisions.listed(), decisions.released_list()
    if not rows and not whole:
        print(tr("You have not reverted anything Arx remembers."))
        return 0
    for r in rows:
        print(tr("  {bfp}  {at}  by {by}  ×{n}  {detail}", bfp=r["bfp"], at=str(r.get("at", ""))[:16], by=r.get("by"),
                 n=r.get("n", 1), detail=printable(str(r.get("detail") or ""))[:100]))
    if whole:
        from arx.ai import usage
        print(tr("Released together with everything else of whoever did it (for one day, and only that):"))
        for r in whole:
            print(tr("  {bfp}  until {until} UTC  {who}  {detail}", bfp=r["bfp"], until=str(r.get("expires", ""))[:16],
                     who=printable(usage.who_text(r["who"])), detail=printable(str(r.get("detail") or ""))[:100]))
    print(tr("\nTo have Arx act again on one:  arx ai decisions --forget <fingerprint>"))
    return 0


def _finding_of(fp: str) -> dict | None:
    """El hallazgo de un incidente (el más reciente con ese fp), rehecho desde el registro."""
    import json
    from arx.modules import response
    try:
        lines = textlines(textread(response._incidents_path(), errors="replace"))
    except OSError:
        return None
    for line in reversed(lines):
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get("kind") == "incident" and str(e.get("fp") or "").startswith(fp):
            f = {"kind": e.get("finding_kind"), "sev": e.get("sev"), "detail": e.get("detail"),
                 "target": e.get("target") if isinstance(e.get("target"), dict) else {}}
            parts = e.get("bfp_parts")
            if isinstance(parts, dict) and parts.get("kind") == f["kind"]:
                from arx.ai import fingerprint as bfp
                f["bfp"], f["bfp_parts"] = bfp.fp_of(parts), parts   # la que se vio entonces, coherente consigo
            return f
    return None


def learned_cmd(cfg: dict, add: str | None, fp: str | None, forget: str | None) -> int:
    from arx.ai import decisions
    from arx.ai import fingerprint as bfp
    if forget:
        ok = decisions.unlearn(forget)
        print(tr("✓ forgotten: that behavior is judged again like any other") if ok
              else tr("nothing with that fingerprint"))
        return 0 if ok else 1
    if add:
        if not fp:
            print(tr("Say which incident:  arx ai learned add <fp>  (the fp is in the alert and in arx explain)"))
            return 1
        f = _finding_of(fp)
        if f is None:
            print(tr("No incident with fp {fp}.", fp=fp))
            return 1
        beh = bfp.behavior_of(f)
        why = decisions.learnable(beh["parts"])
        if why:
            print(tr("Not learned: {why}", why=why))
            return 1
        print(tr("Treat as normal for {d} days exactly this: {detail}", d=decisions.LEARNED_TTL_DAYS,
                 detail=printable(str(f.get("detail") or ""))[:200]))
        if not _word(cfg, "decide", "learn as normal"):
            return 1
        ok, why = decisions.learn(beh["fp"], beh["parts"], "terminal", detail=f.get("detail"), sev=f.get("sev"))
        print(tr("✓ learned: {bfp}", bfp=beh["fp"]) if ok else tr("Not learned: {why}", why=why))
        return 0 if ok else 1
    rows = decisions.learned_list()
    if not rows:
        print(tr("Nothing confirmed as normal. From an alert: the «It is normal» button, or  arx ai learned add <fp>"))
        return 0
    for r in rows:
        print(tr("  {bfp}  until {until}  by {by}  [{anchors}]  {detail}", bfp=r["bfp"],
                 until=str(r.get("expires", ""))[:10], by=r.get("by"), anchors=", ".join(r.get("anchors") or []),
                 detail=printable(str(r.get("detail") or ""))[:100]))
    print(tr("\nTo forget one:  arx ai learned --forget <fingerprint>"))
    return 0


def _role_name(role: str) -> str:
    return {"triage": tr("triage"), "decision": tr("decision"), "critical": tr("critical"),
            "second": tr("second opinion"), "review": tr("review"), "peer": tr("network jury")}.get(role, role)


def _hard_line(cfg: dict) -> str:
    """02-H1: lo gastado hoy frente al tope duro, en las tres medidas, y si está agotado (y cuál)."""
    from arx.ai import usage
    st = usage.hard_state(cfg, None)
    caps, spent = st["caps"], st["spent"]
    line = tr("  daily cap      {u} of {cu} USD · {t} of {ct} tokens · {c} of {cc} queries · the last {r}% only for "
              "critical incidents", u=usage.money(spent["usd"]), cu=usage.money(caps["usd"]), t=usage.number(spent["tokens"]),
              ct=usage.number(caps["tokens"]), c=spent["calls"], cc=caps["calls"], r=round(caps["reserve"] * 100))
    if cfg.get("providers") and not usage.priced(cfg):
        line += "\n" + tr("                 no price known for your models: the cap in force is the tokens one "
                          "(ai.daily_tokens); set ai.prices to cap it in USD")
    if not st["allowed"]:
        line += "\n  ✗ " + usage.hard_text(st)
    return line


def spend() -> int:
    from arx.ai import usage
    days = (config.read_json(usage._path(), {}) or {}).get("days") or {}
    cfg = config.load_config()
    print(_hard_line(cfg))
    if not days:
        print(tr("No queries to the model yet."))
        return 0
    models: dict[str, dict] = {}
    total, priced = 0.0, True
    for day in sorted(days)[-7:]:
        d = days[day]
        money = f" · {d['usd']:.4f} USD" + ("" if d.get("priced", True) else "+") if d.get("usd") else ""
        print(tr("  {day}  {c} queries · {i} in / {o} out tokens · {r} reused{m}", day=day, c=d.get("calls", 0),
                 i=usage.number(d.get("in", 0)), o=usage.number(d.get("out", 0)), r=d.get("reused", 0), m=money))
        total += float(d.get("usd") or 0)
        priced = priced and bool(d.get("priced", True))
        for name, m in (d.get("by_model") or {}).items():
            agg = models.setdefault(name, {"calls": 0, "in": 0, "out": 0, "usd": 0.0, "role": m.get("role")})
            for k in ("calls", "in", "out"):
                agg[k] += int(m.get(k) or 0)
            agg["usd"] += float(m.get("usd") or 0)
    print(tr("  7 days: {usd} USD{plus}", usd=f"{total:.4f}", plus="" if priced else tr(" (at least: a model without "
                                                                                          "a price)")))
    roles = (days.get(sorted(days)[-1]) or {}).get("by_role") or {}
    if roles:   # 02-H1: qué papel se come el tope hoy
        print(tr("  today by role: {v}", v=" · ".join(f"{_role_name(printable(k))} {r.get('calls', 0)}" for k, r in
                                                       sorted(roles.items(), key=lambda kv: -kv[1].get("calls", 0)))))
    for name, m in sorted(models.items(), key=lambda kv: -kv[1]["usd"]):
        p = usage.price_full(name.split("/", 1)[-1], cfg)
        src = tr("no price: tokens only") if not p else (tr("your price (ai.prices)") if p[3] == "config" else
                                                          tr("price measured on {d}", d=usage.MEASURED_ON))
        print(tr("    {name}  {c} queries · {i}/{o} tokens · {usd} USD · {src}", name=name, c=m["calls"],
                 i=usage.number(m["in"]), o=usage.number(m["out"]), usd=f"{m['usd']:.4f}", src=src))
    return 0


# ── tu clave de API (rc10): sin pasar por el asistente, probada al guardarla, nunca en pantalla ───────────────────
def _read_key(from_stdin: bool) -> str:
    import sys
    if from_stdin:
        return (sys.stdin.readline() or "").strip()
    return config.read_masked(tr("API key (shown as ***): ")).strip()


def test_provider(cfg: dict, prov: str) -> tuple[bool, str]:
    """Una pregunta corta a ese proveedor solo (sin el resto de la cadena): (va, lo que dijo o por qué no)."""
    from arx import engine
    one = {**cfg, "fallback_order": [prov]}
    try:
        text, _ = engine.Engine(one, post=engine._http_post, role="triage", max_tokens=400).ask(
            [{"role": "user", "content": "Reply with the single word: ready"}])
    except Exception as e:  # noqa: BLE001 — cualquier fallo del proveedor se cuenta, la clave no sale en él
        return False, _scrub(str(e), config.get_api_key(prov))[:200]
    return True, printable((text or "").strip())[:40]


def _scrub(text: str, key: str | None) -> str:
    return text.replace(key, "•" * 8) if key else text


def _saved(new: dict, action: str, asked: bool = False) -> bool:
    """config.json, por el camino oficial (cuenta si hace falta; donde manda el gate, que lo tome). False: ya dicho."""
    from arx.modules import config_cli
    ok, why = config_cli.official_save(new, action, asked=asked)
    if not ok:
        print("⛔ " + why)
    return ok


def key_set(cfg: dict, prov: str, model: str | None, from_stdin: bool, test: bool) -> int:
    key = _read_key(from_stdin)
    if len(key) < _MIN_KEY or any(c.isspace() for c in key) or not key.isprintable():
        print(tr("That does not look like an API key. Nothing changed."))
        return 1
    from arx import accounts
    from arx.modules import destkeys, setup
    # la cuenta, antes de escribir nada (también la llave): a quién se le mandan los incidentes es suyo
    if accounts.authorize("configure", f"ai key set {prov}") is None:
        return 1
    sec = config.load_secrets() or {}
    old_key = destkeys.known(f"ai.{prov}", sec)
    prev = dict(cfg.get("providers") or {})
    providers = {**prev, prov: model or prev.get(prov) or dict(KEY_PROVIDERS)[prov]}
    order = [p for p in (cfg.get("fallback_order") or list(prev)) if p in providers]
    order += [p for p in providers if p not in order]
    ai = dict(cfg.get("ai") or {})
    ai["models"] = setup._role_models(ai.get("models"), providers, prev)
    new = {**cfg, "providers": providers, "fallback_order": order, "ai": ai}
    if not _saved(new, f"ai key set {prov}", asked=True):
        return 1
    sec[prov] = key
    config.save_secrets(sec)
    print(tr("✓ key for {prov} saved (only root can read it) · model {m} · order {o}", prov=prov,
             m=providers[prov], o=" → ".join(order)))
    if not test:
        return 0
    ok, said = test_provider(new, prov)
    if ok:
        print(tr("✓ {prov} answered: {t}", prov=prov, t=said))
        return 0
    print(tr("✗ {prov} did not answer: {e}", prov=prov, e=said))
    print(tr("  The key stays saved; check it, the model name and that this server can reach the provider "
             "(firewall). Undo:  arx ai key remove {prov}", prov=prov) if not old_key else
          tr("  The new key stays saved; check it, the model name and that this server can reach the provider."))
    return 2


def key_remove(cfg: dict, prov: str) -> int:
    from arx import accounts
    if accounts.authorize("configure", f"ai key remove {prov}") is None:
        return 1
    sec = config.load_secrets() or {}
    providers = {p: m for p, m in (cfg.get("providers") or {}).items() if p != prov}
    order = [p for p in (cfg.get("fallback_order") or []) if p != prov]
    ai = dict(cfg.get("ai") or {})
    models = {r: {p: m for p, m in v.items() if p != prov} for r, v in (ai.get("models") or {}).items()
              if isinstance(v, dict)}
    ai["models"] = {r: v for r, v in models.items() if v}
    if not _saved({**cfg, "providers": providers, "fallback_order": order, "ai": ai}, f"ai key remove {prov}",
                  asked=True):
        return 1
    from arx.modules import destkeys
    had = destkeys.drop(sec, prov)
    if had:
        destkeys.save(sec)
    print(tr("✓ {prov} removed", prov=prov) if had or prov in (cfg.get("providers") or {}) else
          tr("{prov} was not configured", prov=prov))
    if not providers:
        print(tr("  No model left: the deterministic layer defends on its own."))
    return 0


def key_test(cfg: dict, prov: str | None) -> int:
    provs = [prov] if prov else [p for p in (cfg.get("fallback_order") or list(cfg.get("providers") or {}))]
    if not provs:
        print(tr("  no model configured: the deterministic layer defends on its own. Run:  arx setup"))
        return 1
    from arx.modules import destkeys
    if not destkeys.account_for("operate", "ai test", destkeys.ai_entries({"fallback_order": provs})):
        return 1
    bad = 0
    for p in provs:
        if not config.has_api_key(p) and p != "local":
            print(tr("✗ {prov}: no key", prov=p))
            bad += 1
            continue
        ok, said = test_provider(cfg, p)
        print(tr("✓ {prov} answered: {t}", prov=p, t=said) if ok else tr("✗ {prov} did not answer: {e}", prov=p, e=said))
        bad += not ok
    return 0 if not bad else 2


def run(args: argparse.Namespace) -> int:
    cfg = config.load_config()
    cmd = getattr(args, "ai_cmd", None) or "status"
    if cmd == "status":
        return status(cfg)
    if cmd == "level":
        return level(config.load_config_disk(), args.pairs)
    if cmd == "shadow":
        return shadow(config.load_config_disk(), args.state)
    if cmd == "history":
        return history(args.n)
    if cmd == "label":
        from arx.ai import corpus
        ok = corpus.label(args.id, args.label, by="user")
        print(tr("✓ labeled") if ok else tr("no incident with that id"))
        return 0 if ok else 1
    if cmd == "decisions":
        return decisions_cmd(args.forget)
    if cmd == "spend":
        return spend()
    if cmd == "pending":
        return pending_cmd(cfg, args.pending_cmd, args.rid, args.option)
    if cmd == "learned":
        return learned_cmd(cfg, args.add, args.fp, args.forget)
    if cmd == "key":
        kc = getattr(args, "key_cmd", None)
        if kc == "set":
            return key_set(config.load_config_disk(), args.provider, args.model, args.stdin, not args.no_test)
        if kc == "remove":
            return key_remove(config.load_config_disk(), args.provider)
        if kc == "test":
            return key_test(cfg, args.provider)
        print(tr("Use: arx ai key set|remove|test <provider>"))
        return 1
    return 1


def _ask_word_ok(cfg: dict) -> bool:
    """rc14: deshacer o cambiar lo que decidió la IA cuando afloja: una cuenta con «decide», su clave y su código."""
    from arx import accounts
    return accounts.authorize("decide", "ai pending") is not None


def pending_cmd(cfg: dict, sub: str, rid: str | None, option: str | None) -> int:
    """rc13: `arx ai pending` — lo que espera a una persona y lo que la IA decidió (ai.pendings)."""
    from datetime import datetime, timezone

    from arx.ai import pendings
    from arx.modules import response
    if sub == "list":
        ps = pendings.settings(cfg)
        print(tr("AI on what waits for a person: {mode} · analyzes what has waited more than {h} h",
                 mode=ps["mode"], h=int(ps["after_h"])))
        waiting = pendings.collect(cfg, every=True)
        now = datetime.now(timezone.utc)
        if waiting:
            print(tr("\nWaiting now:"))
            for c in waiting:
                since = pendings._dt(c.get("since"))
                hours = round((now - since).total_seconds() / 3600, 1) if since else "?"
                print(tr("  {cid}  {h} h  ·  {detail}", cid=c["cid"], h=hours,
                         detail=printable(str(c.get("detail") or ""))[:110]))
        else:
            print(tr("\nNothing is waiting for a person."))
        recs = pendings.records(15)
        if recs:
            print(tr("\nWhat the AI decided (most recent first):"))
            for r in recs:
                state = tr("undone") if r.get("undone") else tr("shadow") if r.get("shadow") else \
                    tr("applied") if r.get("applied") else tr("left for you") if r.get("decision") == "leave" else "—"
                print(tr("  {rid}  {at}  {cid}  →  {d} ({state}, certainty {c})", rid=r["rid"], at=r["at"][:16],
                         cid=r["cid"], d=r.get("decision"), state=state, c=r.get("certainty")))
            print(tr("\nSee one with:  arx ai pending show <id>"))
        return 0
    if sub == "run":
        if not response._is_linux_root():
            print(tr("This needs root:  sudo arx ai pending run"))
            return 1
        from arx.modules import baseline
        from arx.modules import guard as _guard
        if not cfg.get("providers"):
            print(tr("No model configured: arx ai key set <provider>"))
            return 1
        from arx.modules import destkeys
        if not destkeys.account_for("operate", "ai pending run", destkeys.ai_entries(cfg)):
            return 1
        got = pendings.run_once(cfg, baseline.load())
        done = pendings.apply_queued(cfg, enforce=_guard.mode_seen() is not False)
        if not got:
            print(tr("Nothing to analyze now (or the model did not answer)."))
        for r in done:
            print("\n" + pendings.report_text(r))
        return 0
    if sub == "show" and not rid:   # todos los del último día (el informe diario del señuelo los recoge así)
        from datetime import timedelta
        cut = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(timespec="seconds")
        recent = [r for r in pendings.records(100) if str(r.get("at", "")) >= cut]
        if not recent:
            print(tr("The AI decided nothing about pending items in the last day."))
        for r in reversed(recent):
            print(pendings.report_text(r) + "\n")
        return 0
    rec = pendings._load()["records"].get(str(rid or ""))
    if not rec:
        print(tr("No AI decision with id {rid}. List them:  arx ai pending", rid=rid))
        return 1
    if sub == "show":
        print(pendings.report_text(rec))
        return 0
    if sub == "undo":
        if pendings.needs_code(rec["rid"]) and not _ask_word_ok(cfg):
            return 1
        ok, msg = pendings.undo(rec["rid"], by="cli")
        print(("✓ " if ok else "⚠ ") + msg)
        return 0 if ok else 1
    opts = rec.get("options") or []
    choice = str(option or "")
    if choice.isdigit() and 1 <= int(choice) <= len(opts):
        choice = opts[int(choice) - 1]["id"]
    if pendings.needs_code(rec["rid"], choice) and not _ask_word_ok(cfg):
        return 1
    ok, msg = pendings.choose(rec["rid"], choice, by="cli")
    print(("✓ " if ok else "⚠ ") + msg)
    return 0 if ok else 1
