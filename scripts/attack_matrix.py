#!/usr/bin/env python3
"""La matriz ATT&CK de Arx: de cada técnica de Linux, los tipos de hallazgo que la ven y la prueba que lo demuestra.

Cruza tres cosas que se escriben por separado: `arx/modules/attack.py` (qué técnica demuestra cada tipo), `arx/kinds.py`
(los tipos que hay) y las pruebas. La CI la comprueba, y falla si:

- un tipo de hallazgo no tiene técnica ni, aquí en `NO_TECHNIQUE`, el motivo de no tenerla (o tiene las dos cosas);
- una técnica de `attack.py` no tiene nombre, o ningún tipo la usa;
- un tipo con técnica no tiene ninguna prueba que lo haga salir;
- `docs/attack-matrix.md` no es la que sale de lo anterior.

Una prueba hace salir un tipo si lo espera en lo que comprueba (un assert, un filtro sobre lo que devolvió el código);
no cuenta la que escribe el hallazgo a mano ni la que solo pregunta a attack.py por su técnica. Se mira leyendo el código
de las pruebas, sin ejecutarlas. La que ya está en el documento se queda mientras siga valiendo.

    python3 scripts/attack_matrix.py --check                                 lo que corre en la CI
    python3 scripts/attack_matrix.py --write                                 rehace docs/attack-matrix.md
    python3 scripts/attack_matrix.py --internal SALIDA --catalog STIX.json   trabajo interno, solo en local: el catálogo
                                                                             oficial entero, técnica a técnica
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOC = os.path.join("docs", "attack-matrix.md")
NEGATIVE = re.compile(r"assert(?:Not|False|IsNone|NoLogs|IsNot(?!None))|(?:^|_)(?:no|not|never|quiet|silent)(?:_|$)")
MAPPING = {"technique_ids", "techniques"}      # quien solo pregunta la técnica no hace salir nada
FEEDS = re.compile(r"^_?(?:finding|fake|event|rec|record|mk|make|incident)", re.I)

FILTERS = ("_only", "only", "kinds", "of_kind", "_of", "_kind")     # así se llaman los que se quedan con los de un tipo
CITED = re.compile(r"`(test_\w+\.\w+\.test\w+)`")

# Los tipos cuya técnica depende de lo que lleva el hallazgo: {(tipo, variante): (un objetivo así, los textos que tiene la
# prueba que lo hace salir)}. Los de `integrity` y `attack_tool` salen de sus tablas; `sigma` lleva las de su regla.
VARIANTS: dict[tuple[str, str], tuple[dict, tuple[str, ...]]] = {
    **{("auditd", p): ({"paths": [p]}, (p,)) for p in (
        "/root/.ssh/authorized_keys", "/etc/shadow", "/etc/sudoers.d/90-x", "/etc/pam.d/sshd", "/etc/ssh/sshd_config",
        "/etc/cron.d/x", "/etc/ld.so.preload", "/etc/systemd/system/x.service", "/etc/rc.local", "/etc/profile.d/x.sh")},
    ("unexpected_exec", "shell script"): ({"script": "/tmp/a.sh", "exe": "/usr/bin/bash"}, ("T1059.004",)),
    ("unexpected_exec", "Python script"): ({"script": "/tmp/a.py", "exe": "/usr/bin/python3"}, ("T1059.006",)),
    ("unexpected_exec", "other script"): ({"script": "/tmp/a.pl", "exe": "/usr/bin/perl"}, ("T1059",)),
    ("uid_elevation", "sudo --chroot"): ({"via": "sudo-chroot"}, ("sudo-chroot",)),
    ("hidden_mount", "over a process"): ({"root": "/"}, ("T1564.013",)),
    ("log_tamper", "journal storage"): ({"what": "storage"}, ("storage", "[Journal]\nStorage=none\n")),
}

# Los tipos sin técnica, por su motivo. Una etiqueta falsa es peor que ninguna: un SIEM correlaciona por ella.
_OWN = "the state, the records or the work of Arx itself"
_ACCOUNT = "what an Arx account or the administrator did, or a decision that waits for them"
_CHANGE = "something new or unusual that, on its own, does not say which technique it is"
_WEAK = "a weakness or a state of the server to fix, not somebody's action"
_GROUP = "it gathers other findings, and each one carries its own technique"
_RULE = "the technique is the one its rule declares"
NO_TECHNIQUE: dict[str, str] = {k: why for why, names in (
    (_OWN, "audit_rules_missing audit_rules_unfit canary_echo_flooded canary_echo_key canary_echo_stale cobred_adopted "
        "egress_seeded egress_unconfirmed export_test gate_dirs_capped gate_events_dropped gate_gave_up "
        "gate_rounds_stuck gate_thread_late gate_writer_stuck gate_zone_deep kernel_shield_degraded "
        "landlock_cleared landlock_healed landlock_reverted landlock_stale landlock_suspect log_chain_restart log_compacted log_epoch "
        "log_gate_late log_keep_rule log_queue_overflow log_rotated log_seal_bound log_seal_gap log_unsealed_bound "
        "own_memory pkg_manifest_sealed pkg_seal_tampered pkg_seal_unconfirmed profile_extended "
        "self_check_unavailable self_guard_incomplete self_image_new self_life_quiet self_life_twin "
        "self_state_signed self_state_unread self_state_unsaved self_unit_known self_units_enforced self_unsigned_build self_writes_untaken "
        "sensor_hung sensor_loss valuable_btrfs_blind valuable_budget_fixed "
        "valuable_budget_sealed valuable_learning_peak valuable_live_unanswered valuable_tree_unresolved"),
    (_ACCOUNT, "account_contained account_lock_orphan account_locked account_reverted ai_pending block_decisions confirm "
        "custody_alert custody_changed custody_released custody_request custody_room "
        "hot_stop log_rekey remote_breakglass self_accounts self_authorized self_config_off_refused self_permit "
        "self_refused self_unlock_refused self_unlock_stale self_unlocked silence_ended "
        "valuable_tree_released valuable_window_used "
        "work_window_closed work_window_opened"),
    (_CHANGE, "account_habit actions_flood bpf_load canary_echo canary_echo_hijack canary_tampered clock_behind dns_new "
        "risk_book_clock "
        "dns_window_flushed egress_hosts egress_profile executables fuse_user_mount gate_avalanche gate_denied "
        "gate_pending gate_unknown gate_would_deny gauge io_uring_use kernel_code_denied kernel_code_load kernel_kept "
        "listen_ports maintainers_tampered manifest_mismatch manifest_tamper package_installed package_removed "
        "pkg_replaced_unsigned "
        "privileged_unchecked processes profile_doc root_unexplained rootkit_cgroups_unseen run0_session saturation "
        "smbd_untrusted unverified_change valuable_brake valuable_dir_moved valuable_dir_refused "
        "valuable_live_over valuable_live_stranger valuable_reserve_full valuable_stopped "
        "valuable_tree_moved web_inprocess_code"),
    (_WEAK, "boot_module_unsigned container_image integrity_watch_added kube_audit_missing kubelet_stale modules_signed "
        "pkg_distro_changed pkg_distro_mixed pkg_distro_unknown pkg_index_unsupported pkg_key_revoked pkg_unverified "
        "posture privileged_files protected_modified protected_unusual recovery repo_key_untrusted "
        "repo_unauthenticated suid_scope_added update_check valuable_no_snapshot valuable_refused vuln_fixable "
        "vuln_known"),
    (_GROUP, "account_suspicious account_unusual ai_hunt ai_shadow c2_contact incident incident_group intrusion learned_odd "
        "slow_story"),
    (_RULE, "falco sigma"),
) for k in names.split()}


def _import_arx(root: str):
    sys.path.insert(0, os.path.join(root, "src"))
    from arx import kinds
    from arx.modules import attack, ttp
    return kinds, attack, ttp


def selectors(kinds, attack, ttp) -> dict[tuple[str, str], tuple[str, ...]]:
    """{(tipo, variante): técnicas}. La variante es lo que el hallazgo tiene que llevar para demostrarlas ("" si basta el
    tipo): el grupo vigilado, la ruta, la categoría de la herramienta…"""
    out = {(k, ""): tuple(v) for k, v in attack.BY_KIND.items()}
    for group, techs in attack.BY_GROUP.items():
        out[("integrity", group)] = tuple(techs)
    for cat, (_name, techs, *_rest) in ttp.CATEGORIES.items():
        if techs:
            out[("attack_tool", cat)] = tuple(techs)
    for (kind, variant), (target, _words) in VARIANTS.items():
        out[(kind, variant)] = tuple(attack.technique_ids(kind, target))
    return {k: v for k, v in out.items() if v}


def _empty(node) -> bool:
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return not node.elts
    if isinstance(node, ast.Dict):
        return not node.keys
    if isinstance(node, ast.Constant):
        return node.value in (0, None, False, "")
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("set", "list", "dict") \
        and not node.args


def _called(node: ast.Call) -> str:
    f = node.func
    return f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""


class _Reads(ast.NodeVisitor):
    """Lo que una función espera (`wanted`), lo que escribe ella misma como hallazgo (`fed`), todos sus textos (`texts`), los que
    no están en una comprobación (`given`) y a qué llama (`calls`)."""

    def __init__(self, constants: dict | None = None) -> None:
        self._constants = constants or {}
        self.wanted: set[str] = set()
        self.fed: set[str] = set()
        self.texts: set[str] = set()
        self.given: set[str] = set()
        self.calls: set[str] = set()
        self._checking = 0
        self._pending: dict[str, set[str]] = {}

    def _strings(self, node) -> set[str]:
        """Los textos de una expresión, también los que nombra como constante de un módulo (memint.CODE_KIND)."""
        out, todo = set(), [node]
        while todo:
            n = todo.pop()
            if isinstance(n, ast.Call) and _called(n) in MAPPING:
                continue
            if isinstance(n, ast.Constant) and isinstance(n.value, str):
                out.add(n.value)
            elif isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name):
                out |= {self._constants[x] for x in ((n.value.id, n.attr),) if x in self._constants}
            todo += ast.iter_child_nodes(n)
        return out

    def _names(self, node) -> set[str]:
        return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}

    def _want(self, node) -> None:
        self.wanted |= self._strings(node)
        for n in self._names(node):
            self.wanted |= self._pending.get(n, set())

    def visit_Constant(self, node):
        if isinstance(node.value, str):
            self.texts.add(node.value)
            if not self._checking:
                self.given.add(node.value)

    def visit_Compare(self, node):
        self._checking += 1
        self.generic_visit(node)
        self._checking -= 1

    def visit_Dict(self, node):
        for k, v in zip(node.keys, node.values):
            if isinstance(k, ast.Constant) and k.value in ("kind", "finding_kind") and isinstance(v, ast.Constant):
                self.fed.add(v.value)
        self.generic_visit(node)

    def visit_Assign(self, node):
        found = set()
        for n in ast.walk(node.value):
            if isinstance(n, ast.Compare) and all(isinstance(o, (ast.Eq, ast.In)) for o in n.ops):
                found |= self._strings(n)
            elif isinstance(n, ast.Call) and _called(n).startswith(FILTERS):
                found |= self._strings(n)
        for t in node.targets:
            for name in self._names(t):
                self._pending[name] = self._pending.get(name, set()) | found
        self.generic_visit(node)

    def visit_Call(self, node):
        name = _called(node)
        self.calls.add(name)
        for k in node.keywords:
            if k.arg in ("kind", "finding_kind") and isinstance(k.value, ast.Constant):
                self.fed.add(k.value.value)
        if FEEDS.search(name) and node.args and isinstance(node.args[0], ast.Constant):
            self.fed.add(node.args[0].value)
        if name.startswith("assert"):
            checked = node.args[:2] if name not in ("assertTrue", "assertIsNotNone") else node.args[:1]
            if not NEGATIVE.search(name) and not (name in ("assertEqual", "assertCountEqual") and
                                                  any(_empty(a) for a in checked)):
                for a in checked:
                    if not (isinstance(a, ast.UnaryOp) and isinstance(a.op, ast.Not)) and not (
                            isinstance(a, ast.Compare) and any(isinstance(o, (ast.NotIn, ast.NotEq)) for o in a.ops)):
                        self._want(a)
        checks = name.startswith("assert") or name.startswith(FILTERS)
        self._checking += checks
        self.generic_visit(node)
        self._checking -= checks


def constants(src: str, known) -> dict[tuple[str, str], str]:
    """{(módulo, NOMBRE): tipo} de las constantes de src/arx que nombran un tipo de hallazgo."""
    out = {}
    for d, _dirs, files in os.walk(src):
        for name in files:
            if not name.endswith(".py"):
                continue
            with open(os.path.join(d, name), encoding="utf-8") as f:
                tree = ast.parse(f.read(), name)
            for st in tree.body:
                if not isinstance(st, ast.Assign):
                    continue
                for t in st.targets:
                    pairs = zip(t.elts, st.value.elts) if isinstance(t, ast.Tuple) and isinstance(st.value, ast.Tuple) \
                        else [(t, st.value)]
                    for n, v in pairs:
                        if isinstance(n, ast.Name) and isinstance(v, ast.Constant) and v.value in known:
                            out[(name[:-3], n.id)] = v.value
    return out


def read_tests(tests_dir: str, consts: dict | None = None) -> dict[str, _Reads]:
    """{«módulo.Clase.prueba»: lo que espera}, con lo de los ayudantes de su clase y de su módulo que llama."""
    out: dict[str, _Reads] = {}
    for name in sorted(os.listdir(tests_dir)):
        if not (name.startswith("test_") and name.endswith(".py")):
            continue
        with open(os.path.join(tests_dir, name), encoding="utf-8") as f:
            tree = ast.parse(f.read(), name)
        funcs = {}
        for node in tree.body:
            owner = node.name if isinstance(node, ast.ClassDef) else ""
            for fn in (node.body if owner else [node]):
                if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    r = _Reads(consts)
                    for st in fn.body:
                        r.visit(st)
                    funcs[(owner, fn.name)] = r
        for (owner, fn), r in funcs.items():
            if not owner or not fn.startswith("test"):
                continue
            seen, todo = {fn}, [r]
            whole = _Reads()
            while todo:
                one = todo.pop()
                for a in ("wanted", "fed", "texts", "given", "calls"):
                    getattr(whole, a).update(getattr(one, a))
                for c in one.calls - seen:
                    seen.add(c)
                    helper = funcs.get((owner, c)) or funcs.get(("", c))
                    if helper and not c.startswith("test"):
                        todo.append(helper)
            out[f"{name[:-3]}.{owner}.{fn}"] = whole
    return out


def proofs(tests: dict[str, _Reads], kind: str, words: tuple[str, ...] = ()) -> list[str]:
    """Las pruebas que hacen salir `kind` (con alguno de los textos de la variante, si los hay)."""
    return [t for t, r in tests.items() if kind in r.wanted and kind not in r.fed
            and ("_" in kind or r.texts & {"kind", "finding_kind"})      # «script» a secas puede ser cualquier otra cosa
            and (not words or r.texts & set(words))]


def words_of(kind: str, variant: str) -> tuple[str, ...]:
    if not variant:
        return ()
    return VARIANTS[(kind, variant)][1] if (kind, variant) in VARIANTS else (variant,)


def problems(kinds, attack, sel: dict) -> list[str]:
    """Lo que no cuadra entre kinds.py, attack.py y NO_TECHNIQUE, sin mirar las pruebas."""
    out = []
    having = {k for k, _v in sel}
    for k in sorted(set(kinds.FINDING_KINDS) - having - set(NO_TECHNIQUE)):
        out.append(f"{k}: this kind has no technique in attack.py and no reason in NO_TECHNIQUE (scripts/attack_matrix.py)")
    out += [f"{k}: it has a technique and also a reason not to have one" for k in sorted(having & set(NO_TECHNIQUE))]
    out += [f"{k}: it is not a kind of finding" for k in sorted((having | set(NO_TECHNIQUE)) - set(kinds.FINDING_KINDS)
                                                                - set(kinds.EVENT_KINDS))]
    used = {t for techs in sel.values() for t in techs}
    out += [f"{t}: this technique has no name in attack.NAMES" for t in sorted(used - set(attack.NAMES))]
    paths = [p for k, p in VARIANTS if k == "auditd"]
    out += [f"attack.BY_PATH: no example of {rx.pattern} in VARIANTS" for rx, _t in attack.BY_PATH
            if not any(rx.search(p) for p in paths)]
    return out


# La prueba que se cita cuando la elegida por la regla general no es la que mejor lo enseña.
BEST = {("services", ""): "test_own_services.OwnServiceTests.test_any_other_new_service_is_still_reported"}


def choose(sel: dict, tests: dict[str, _Reads], cited: set[str]) -> tuple[dict, list[str]]:
    """({(tipo, variante): prueba}, lo que no tiene ninguna). La ya citada, si vale; si no, la que no le da el
    tipo hecho a nadie y, de esas, la que menos cosas espera."""
    valid, missing = {}, []
    for kind, variant in sel:
        got = proofs(tests, kind, words_of(kind, variant))
        if got:
            best = BEST.get((kind, variant))
            valid[(kind, variant)] = [best] if best in got else got
        else:
            missing.append(f"{kind}{f' ({variant})' if variant else ''}: no test makes this finding come out")
    while True:       # cada vuelta solo puede reducir lo citado: acaba, y repetirla da lo mismo
        picked = {k: min([t for t in v if t in cited] or v, key=lambda t: (k[0] in tests[t].given, len(tests[t].wanted), t))
                  for k, v in valid.items()}
        if set(picked.values()) == cited:
            return picked, missing
        cited = set(picked.values())


def render(attack, sel: dict, picked: dict) -> str:
    rows: dict[str, dict[str, list[str]]] = {}
    for (kind, variant), techs in sel.items():
        for t in techs:
            rows.setdefault(t, {}).setdefault(kind, []).append(variant)
    out = ["# ATT&CK matrix", "",
           "<!-- Generated by scripts/attack_matrix.py --write. The CI checks that it is up to date. -->", "",
           f"Arx names **{len(rows)} techniques** of MITRE ATT&CK for Linux (Enterprise, v{attack.ATTACK_VERSION}) in its findings. "
           "For each one: the kinds of finding that show it, and a test of the suite that makes each of them come out.", "",
           "In parentheses, what the finding has to be about. The measurement with Atomic Red Team is in "
           "[attack-coverage.md](attack-coverage.md).", "",
           "| Technique | Name | Findings | Tests |", "|---|---|---|---|"]
    for t in sorted(rows):
        cells, tests = [], []
        for kind, variants in sorted(rows[t].items()):
            about = sorted(v for v in variants if v)
            cells.append(f"`{kind}`" + (f" ({', '.join(about)})" if about and "" not in variants else ""))
            tests += [picked[(kind, v)] for v in variants if picked.get((kind, v)) and picked[(kind, v)] not in tests]
        out.append(f"| {t} | {attack.NAMES.get(t, '')} | {', '.join(cells)} | {'<br>'.join(f'`{x}`' for x in tests)} |")
    return "\n".join(out) + "\n"


def matrix(root: str):
    """(texto del documento, técnicas por tipo, prueba de cada uno, lo que está mal)."""
    kinds, attack, ttp = _import_arx(root)
    sel = selectors(kinds, attack, ttp)
    known = set(kinds.FINDING_KINDS) | set(kinds.EVENT_KINDS)
    tests = read_tests(os.path.join(root, "tests"), constants(os.path.join(root, "src", "arx"), known))
    picked, missing = choose(sel, tests, set(CITED.findall(_read(os.path.join(root, DOC)))))
    return render(attack, sel, picked), sel, picked, problems(kinds, attack, sel) + missing


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8", newline="\n") as f:
            return f.read()
    except FileNotFoundError:
        return ""


def internal_refused(root: str, out: str, env) -> str | None:
    """Por qué no se escribe ahí el trabajo interno. Nunca en la CI ni dentro del repositorio."""
    if env.get("CI") or env.get("GITHUB_ACTIONS"):
        return "this option only works on a developer's machine"
    there = os.path.realpath(out)
    for top in checkouts(root):
        if os.path.commonpath([there, top]) == top and not _ignored(top, os.path.dirname(there)):
            return "the output goes outside the repository"
    return None


def checkouts(root: str) -> list[str]:
    """Las carpetas de trabajo de este repositorio: esta y las demás de `git worktree list`."""
    _rc, out = _git(root, "worktree", "list", "--porcelain")
    return [os.path.realpath(p) for p in
            dict.fromkeys([root, *(line[9:] for line in out.split("\n") if line.startswith("worktree "))])]


def _ignored(top: str, path: str) -> bool:
    """¿Git ignora esa carpeta entera ahí? Entonces lo que hay dentro no acaba en el repositorio (los documentos internos viven así)."""
    return _git(top, "check-ignore", "-q", "--", path)[0] == 0


def _git(where: str, *args: str) -> tuple[int, str]:
    try:
        r = subprocess.run(["git", "-C", where, *args], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return 1, ""
    return r.returncode, r.stdout


def catalog(path: str) -> tuple[str, dict[str, tuple[str, str]]]:
    """(versión, {técnica: (nombre, tácticas)}) de las de Linux vigentes, del STIX oficial (enterprise-attack.json)."""
    with open(path, encoding="utf-8") as f:
        objects = json.load(f)["objects"]
    version, out = "?", {}
    for o in objects:
        if o.get("type") == "x-mitre-collection":
            version = str(o.get("x_mitre_version", "?"))
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated") \
                or "Linux" not in o.get("x_mitre_platforms", ()):
            continue
        ident = next((r["external_id"] for r in o.get("external_references", ()) if r.get("source_name") == "mitre-attack"), None)
        if ident:
            out[ident] = (o.get("name", ""), ", ".join(p["phase_name"] for p in o.get("kill_chain_phases", ())))
    return version, out


def notes(path: str | None) -> dict[str, tuple[str, str]]:
    """{técnica: (estado, motivo)} de lo que se decidió a mano: «T1234 | estado | motivo», una por línea."""
    out = {}
    for line in _read(path).split("\n") if path else ():
        parts = [p.strip() for p in line.split("|", 2)]
        if len(parts) == 3 and re.fullmatch(r"T\d{4}(?:\.\d{3})?", parts[0]):
            out[parts[0]] = (parts[1], parts[2])
    return out


def internal(attack, sel: dict, picked: dict, version: str, cat: dict, noted: dict) -> tuple[str, list[str]]:
    """(el catálogo entero con su estado, las técnicas sin estado)."""
    seen: dict[str, list[str]] = {}
    for key, techs in sel.items():
        for t in techs:
            if key in picked:
                seen.setdefault(t, []).append(f"{key[0]} → {picked[key]}")
    rows, none = [], []
    for t, (name, tactics) in sorted(cat.items()):
        if t in seen:
            state, why = "detectada", "; ".join(sorted(set(seen[t]))[:3])
        elif t in noted:
            state, why = noted[t]
        else:
            state, why = "SIN ESTADO", ""
            none.append(t)
        rows.append(f"| {t} | {name} | {tactics} | {state} | {why} |")
    head = [f"# Catálogo ATT&CK {version}, Linux: {len(cat)} técnicas (INTERNO, no publicar)", ""]
    if version.split(".")[0] != attack.ATTACK_VERSION:
        head += [f"OJO: attack.py va con la {attack.ATTACK_VERSION}.", ""]
    if gone := sorted(set(seen) - set(cat)):
        head += [f"En attack.py y no en el catálogo de Linux: {', '.join(gone)}", ""]
    return "\n".join([*head, "| Técnica | Nombre | Táctica | Estado | Con qué |", "|---|---|---|---|---|", *rows]) + "\n", none


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Arx's ATT&CK matrix")
    what = ap.add_mutually_exclusive_group(required=True)
    what.add_argument("--check", action="store_true", help="fail if the matrix is incomplete or out of date")
    what.add_argument("--write", action="store_true", help=f"write {DOC}")
    what.add_argument("--internal", metavar="OUT", help=argparse.SUPPRESS)
    ap.add_argument("--catalog", help=argparse.SUPPRESS)
    ap.add_argument("--notes", help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    if args.internal:
        if why := internal_refused(ROOT, args.internal, os.environ):
            print(why, file=sys.stderr)
            return 2
        if not args.catalog:
            ap.error("--internal needs --catalog")
    text, sel, picked, bad = matrix(ROOT)
    if args.internal:
        from arx.modules import attack
        page, none = internal(attack, sel, picked, *catalog(args.catalog), notes(args.notes))
        with open(args.internal, "w", encoding="utf-8", newline="\n") as f:
            f.write(page)
        print(f"{args.internal}: {len(none)}")
        return 1 if none else 0
    for b in bad:
        print(b, file=sys.stderr)
    if args.write and not bad:
        with open(os.path.join(ROOT, DOC), "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    elif args.check and not bad and _read(os.path.join(ROOT, DOC)) != text:
        print(f"{DOC} is out of date: python3 scripts/attack_matrix.py --write", file=sys.stderr)
        bad = [DOC]
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
