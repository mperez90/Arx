"""0.1.2 · el pase de una orden vale solo para las claves de esa orden: otra clave que pide cuenta, cambiada antes a mano
en config.json, no queda avalada con el pase de una orden que no la nombra (ninguna clave, no solo las que hace cumplir
el gate). La orden no se lleva por delante lo que hay en el disco: lo deja y dice qué claves quedan fuera y cómo
aceptarlas. Cada acción de pase del código está declarada con sus claves.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import argparse  # noqa: E402
import ast  # noqa: E402
import contextlib  # noqa: E402
import glob  # noqa: E402
import io  # noqa: E402
import re  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config  # noqa: E402
from arx.modules import config_cli, selfprotect  # noqa: E402
from _cuentas_fake import KEY  # noqa: E402
from test_0112_config_avalada import _Installed  # noqa: E402

SRC = os.path.join(os.path.dirname(__file__), "..", "src", "arx")
HAND = "https://otro.example/x"
VOUCHED = "https://avisos.example/de-siempre"


class _Told(_Installed):
    def setUp(self):
        super().setUp()
        accounts._TOLD_HELD.clear()
        self.addCleanup(accounts._TOLD_HELD.clear)


class APassVouchesOnlyItsKeys(_Told):
    def _hand_webhook(self):
        self.by_hand(notify={"webhook_url": HAND})                       # a mano, sin pase
        self.assertEqual(config.load_config()["notify"]["webhook_url"], VOUCHED)

    def _with(self, action, **change):
        self.assertTrue(self.login("mperez", KEY, perm="configure", action=action))
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            self.by_hand(**change)
        return accounts.last_announced("config") or {}, err.getvalue()

    def test_another_command_does_not_vouch_the_hand_change(self):
        self._hand_webhook()
        r, err = self._with("network join", network={"participate": True})
        got = config.load_config()
        self.assertIs(got["network"]["participate"], True)                  # lo suyo, tomado
        self.assertEqual(got["notify"]["webhook_url"], VOUCHED)             # lo de a mano, no
        self.assertIn("notify.webhook_url", r.get("held") or [])
        self.assertIn("notify.webhook_url", err)
        self.assertIn("arx protect adopt", err)
        self.assertEqual(config.load_config_disk()["notify"]["webhook_url"], HAND)   # y no se lo lleva por delante

    def test_whatever_the_key(self):
        """No solo las que hace cumplir el gate: también ip_response, el webhook, lo que sea que pida cuenta."""
        self.by_hand(ip_response="off")
        self._with("witness add", witness={"targets": []})
        self.assertEqual(config.load_config()["ip_response"], "block")

    def test_an_order_not_declared_vouches_nothing(self):
        self._with("una orden nueva", ip_response="off")
        self.assertEqual(config.load_config()["ip_response"], "block")

    def test_config_set_vouches_its_key_only(self):
        self._hand_webhook()
        self._with("config set ip_response tarpit", ip_response="tarpit")
        got = config.load_config()
        self.assertEqual(got["ip_response"], "tarpit")
        self.assertEqual(got["notify"]["webhook_url"], VOUCHED)

    def test_setup_vouches_the_whole_file(self):
        self._hand_webhook()
        self._with("setup", ip_response="tarpit")
        self.assertEqual(config.load_config()["notify"]["webhook_url"], HAND)

    def test_it_is_said_once(self):
        self._hand_webhook()
        _r, err = self._with("network join", network={"participate": True})
        self.assertEqual(err.count("notify.webhook_url"), 1)
        _r, err = self._with("network leave", network={"participate": False})
        self.assertEqual(err, "")


class TheOfficialSave(_Told):
    def _save(self, action, new):
        self.assertTrue(self.login("mperez", KEY, perm="configure", action=action))
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            got = config_cli.official_save(new, action, asked=True)
        return got, err.getvalue()

    def test_its_own_change_counts_and_the_rest_stays_on_disk(self):
        self.by_hand(notify={"webhook_url": HAND})
        disk = config.load_config_disk()
        (ok, _why), err = self._save("network join", {**disk, "network": {"participate": True}})
        self.assertTrue(ok)
        disk = config.load_config_disk()
        self.assertEqual((disk["network"]["participate"], disk["notify"]["webhook_url"]), (True, HAND))
        self.assertIn("notify.webhook_url", err)

    def test_a_change_its_pass_does_not_cover_is_put_back(self):
        before = config.load_config_disk()
        (ok, why), _err = self._save("network join", {**before, "ip_response": "off"})
        self.assertFalse(ok)
        self.assertIn("no tomó", why)
        self.assertEqual(config.load_config_disk().get("ip_response"), before.get("ip_response"))


class TakingAnExportDestinationOut(_Told):
    def test_its_pass_covers_the_whole_order(self):
        """arx export rm: pide el pase con la orden entera, y el gate toma la lista sin ese destino."""
        from arx.export import cli
        self.assertTrue(self.login("mperez", KEY, perm="configure", action="export add siem"))
        self.by_hand(export={"sinks": [{"name": "siem", "type": "syslog", "host": "10.0.0.9"}]})
        self.assertEqual([s["name"] for s in config.load_config()["export"]["sinks"]], ["siem"])
        accounts._forget_gate()
        asked, real = [], accounts.authorize_creds

        def creds(perm, action):
            asked.append((perm, action))
            with mock.patch.object(accounts, "authorize_creds", real):
                return self.login("mperez", KEY, perm=perm, action=action, creds=True)
        out = io.StringIO()
        with mock.patch.object(accounts, "authorize_creds", creds), contextlib.redirect_stdout(out):
            rc = cli._rm(argparse.Namespace(name="siem"))
        self.assertEqual((rc, asked), (0, [("configure", "export rm siem")]), out.getvalue())
        self.assertEqual(config.load_config()["export"]["sinks"], [])
        self.assertEqual(config.load_config_disk()["export"]["sinks"], [])


class TheTable(unittest.TestCase):
    def test_each_suborder_exactly(self):
        self.assertEqual(selfprotect.op_keys("protect-off"), ("protect.enabled",))
        self.assertIsNone(selfprotect.op_keys("protect-unlock"))
        self.assertEqual(selfprotect.op_keys("ai-key-set-openai"),
                         ("providers.openai", "fallback_order", "ai.models.*.openai"))   # solo lo de ese proveedor
        self.assertEqual(selfprotect.op_keys("ai-key-set-"), ())                         # sin proveedor, nada
        self.assertIsNone(selfprotect.op_keys("gate"))                  # ninguna entrada «madre»
        self.assertIsNone(selfprotect.op_keys("gate-observe-x"))         # una exacta no vale con algo detrás
        self.assertIsNone(selfprotect.op_keys("witness-nuevo"))          # una suborden sin entrada no avala nada
        self.assertEqual(selfprotect.op_keys("accept-gate_habit-x"), ("gate.allow",))
        self.assertIsNone(selfprotect.op_keys("accept-egress-seen"))     # la más larga manda: no es «accept <huella>»
        self.assertIsNone(selfprotect.op_keys("accept-egress-repo.example"))

    def test_a_key_and_what_hangs_from_it(self):
        self.assertTrue(selfprotect._covered("network.participate", ("network",)))
        self.assertTrue(selfprotect._covered("network", ("network",)))
        self.assertFalse(selfprotect._covered("networks.x", ("network",)))
        self.assertTrue(selfprotect._covered("protect.enabled", ("protect.",)))
        self.assertFalse(selfprotect._covered("protected", ("protect.",)))

    def test_outside_is_every_key_that_asks_for_an_account(self):
        old = {"ip_response": "block", "network": {"participate": False}}
        new = {"ip_response": "off", "network": {"participate": True}}
        self.assertEqual(selfprotect.config_outside_op("network-join", old, new), ["ip_response"])
        self.assertEqual(selfprotect.config_outside_op("setup", old, new), [])
        self.assertEqual(selfprotect.config_outside_op("nada", old, new), ["ip_response", "network.participate"])

    def test_a_suborder_does_not_vouch_the_other_keys_of_its_command(self):
        """P1: arx gate observe (maintain) no avala una regla de gate.allow puesta a mano; witness deadman, un testigo."""
        old = {"gate": {"mode": "prevent", "allow": [{"path": "/opt/x"}]}, "witness": {"targets": [{"url": "a"}]}}
        new = {"gate": {"mode": "observe", "allow": [{"path": "/opt/x"}, {"path": "/tmp/*"}]},
               "witness": {"targets": [{"url": "a"}, {"url": "c"}], "deadman_url": "https://ok.example"}}
        self.assertIn("gate.allow", selfprotect.config_outside_op("gate-observe", old, new))
        self.assertNotIn("gate.mode", selfprotect.config_outside_op("gate-observe", old, new))
        self.assertIn("witness.targets", selfprotect.config_outside_op("witness-deadman", old, new))


class AProviderPassCoversOnlyThatProvider(unittest.TestCase):
    """`ai key set kimi` no avala un providers.openai ni un modelo de openai puestos a mano antes."""
    OLD = {"providers": {"kimi": "k1"}, "fallback_order": ["kimi"], "ai": {"models": {"triage": {"kimi": "k1"}}}}

    def _out(self, op, new):
        ch = {"lists": accounts.list_changes(self.OLD, new)}
        return selfprotect.config_outside_op(op, self.OLD, new, ch)

    def test_its_own_provider(self):
        new = {"providers": {"kimi": "k2"}, "fallback_order": ["kimi"], "ai": {"models": {"triage": {"kimi": "k2"}}}}
        self.assertEqual(self._out("ai-key-set-kimi", new), [])

    def test_another_provider_put_by_hand_is_held(self):
        new = {"providers": {"kimi": "k2", "openai": "gpt"}, "fallback_order": ["kimi"],
               "ai": {"models": {"triage": {"kimi": "k2", "openai": "gpt"}}}}
        self.assertEqual(self._out("ai-key-set-kimi", new), ["ai.models.triage.openai", "providers.openai"])

    def test_and_in_the_order_only_what_the_command_added(self):
        new = {**self.OLD, "providers": {"kimi": "k1", "openai": "gpt"}, "fallback_order": ["kimi", "openai"]}
        self.assertEqual(self._out("ai-key-set-openai", new), [])
        self.assertEqual(selfprotect.config_outside_op("ai-key-set-openai", self.OLD, new), ["fallback_order"])

    def test_the_star_is_one_level(self):
        self.assertTrue(selfprotect._covered("ai.models.triage.kimi", ("ai.models.*.kimi",)))
        self.assertFalse(selfprotect._covered("ai.models.triage.openai", ("ai.models.*.kimi",)))
        self.assertFalse(selfprotect._covered("ai.models.kimi", ("ai.models.*.kimi",)))


class AListTakesOnlyWhatTheCommandSaidItChanges(unittest.TestCase):
    OLD = {"witness": {"targets": [{"url": "a"}]}}

    def test_what_was_added_by_the_command(self):
        new = {"witness": {"targets": [{"url": "a"}, {"url": "b"}]}}
        ch = {"lists": {"witness.targets": {"add": [{"url": "b"}], "remove": []}}}
        self.assertEqual(selfprotect.config_outside_op("witness-add", self.OLD, new, ch), [])

    def test_without_saying_it_a_list_is_not_taken(self):
        new = {"witness": {"targets": [{"url": "a"}, {"url": "b"}]}}
        self.assertEqual(selfprotect.config_outside_op("witness-add", self.OLD, new), ["witness.targets"])

    def test_what_was_on_disk_by_hand_is_extra(self):
        """P2: el testigo B puesto a mano antes no entra con el pase de «witness add A»."""
        new = {"witness": {"targets": [{"url": "a"}, {"url": "c"}, {"url": "b"}]}}
        ch = {"lists": {"witness.targets": {"add": [{"url": "b"}], "remove": []}}}
        got = selfprotect.config_outside_extra("witness-add", self.OLD, new, ch)
        self.assertEqual(got, {"witness.targets": [{"url": "c"}]})

    def test_removing_and_reordering(self):
        new = {"witness": {"targets": []}}
        ch = {"lists": {"witness.targets": {"add": [], "remove": [{"url": "a"}]}}}
        self.assertEqual(selfprotect.config_outside_op("witness-remove", self.OLD, new, ch), [])
        old = {"fallback_order": ["kimi", "openai"]}
        new = {"fallback_order": ["openai", "kimi"]}
        ch = {"lists": {"fallback_order": {"add": [], "remove": [], "order": ["openai", "kimi"]}}}
        self.assertEqual(selfprotect.config_outside_op("ai-key-set-openai", old, new, ch), [])

    def test_the_command_says_what_it_changed_from_what_it_found(self):
        before = {"witness": {"targets": [{"url": "b"}]}}                  # lo que había (b, a mano)
        after = {"witness": {"targets": [{"url": "b"}, {"url": "a"}]}}
        self.assertEqual(accounts.list_changes(before, after),
                         {"witness.targets": {"add": [{"url": "a"}], "remove": []}})
        self.assertEqual(accounts.list_changes(after, before),
                         {"witness.targets": {"add": [], "remove": [{"url": "a"}]}})
        self.assertEqual(accounts.list_changes({"o": [1, 2]}, {"o": [2, 1]}),
                         {"o": {"add": [], "remove": [], "order": [2, 1]}})
        self.assertEqual(accounts.list_changes(before, before), {})


class AListWithAHandMadeItem(_Told):
    B = {"url": "https://atacante.example", "pin": "c"}
    A = {"url": "https://oficial.example", "pin": "b"}

    def test_the_command_is_refused_and_says_what_is_extra(self):
        self.by_hand(witness={"targets": [self.B]})                       # a mano, sin pase
        self.assertTrue(self.login("mperez", KEY, perm="configure", action="witness add"))
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            self.by_hand(witness={"targets": [self.B, self.A]})
        r = accounts.last_announced("config") or {}
        self.assertEqual((r.get("extra") or {}).get("witness.targets"), [self.B])
        self.assertNotIn("witness", config.load_config())                 # ni A ni B: la orden no se toma
        self.assertIn("atacante.example", err.getvalue())
        self.assertIn("arx protect adopt", err.getvalue())

    def test_without_it_the_command_is_taken(self):
        self.assertTrue(self.login("mperez", KEY, perm="configure", action="witness add"))
        self.by_hand(witness={"targets": [self.A]})
        self.assertEqual(config.load_config()["witness"]["targets"], [self.A])

    def test_official_save_puts_it_back_and_says_why(self):
        self.by_hand(witness={"targets": [self.B]})
        self.assertTrue(self.login("mperez", KEY, perm="configure", action="witness add"))
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            ok, _why = config_cli.official_save({**config.load_config_disk(), "witness": {"targets": [self.B, self.A]}},
                                                "witness add", asked=True)
        self.assertFalse(ok)
        self.assertEqual(config.load_config_disk()["witness"]["targets"], [self.B])   # lo de antes, tal cual
        self.assertIn("atacante.example", err.getvalue())


# ── la guardiana: cada acción de pase del código está en la tabla ─────────────────────────────────────────────────
AUTH = {"authorize": 1, "authorize_creds": 1, "official_save": 1}
# acciones que se arman en tiempo de ejecución, con lo fijo que tienen (como una f-string)
DYNAMIC = {"modules/selfprotect.py:limits_cmd": "protect limits",
           "modules/workwin.py:run": "window open ",     # grant_action: «window open <huella de lo pedido>»
           # custody.action / sign_action: «custody <qué> <huella de lo pedido>»
           **{f"modules/custody_cli.py:_{w}": f"custody {w} " for w in ("add", "remove", "reader", "budget", "release", "work")},
           "modules/custody_cli.py:_sign": "custody "}


def _slug(a: str) -> str:
    return accounts._slug(a)


class _Prefix(str):
    """Lo fijo de una acción armada con una f-string («protect {cmd}»): vale por cualquier acción que empiece así."""


def _static(node, fn):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.JoinedStr):
        out = ""
        for v in node.values:
            if not isinstance(v, ast.Constant):
                return [_Prefix(out)]
            out += v.value
        return [out]
    if isinstance(node, ast.IfExp):
        a, b = _static(node.body, fn), _static(node.orelse, fn)
        return None if a is None or b is None else a + b
    if isinstance(node, ast.Name) and fn is not None:
        got = []
        for n in ast.walk(fn):
            if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == node.id for t in n.targets):
                v = _static(n.value, None)
                if v is None:
                    return None
                got += v
        return got or None
    return None


def _modules(root=SRC):
    """{módulo («arx.modules.x»): (ruta relativa, árbol)} de todo el paquete."""
    out = {}
    for path in sorted(glob.glob(os.path.join(root, "**", "*.py"), recursive=True)):
        rel = os.path.relpath(path, root).replace(os.sep, "/")
        parts = ["arx", *rel[:-3].split("/")]
        with open(path, encoding="utf-8") as f:
            out[".".join(parts[:-1] if parts[-1] == "__init__" else parts)] = (rel, ast.parse(f.read()))
    return out


def _imports(mod: str, rel: str, tree) -> dict:
    """{nombre local: (módulo, nombre en él, o None si es el módulo)} de lo que importa, también dentro de una función."""
    out = {}
    package = mod.split(".") if rel.endswith("__init__.py") else mod.split(".")[:-1]
    for n in ast.walk(tree):
        if isinstance(n, ast.ImportFrom):
            base = package[:len(package) - n.level + 1] if n.level else []
            src = ".".join([*base, *([n.module] if n.module else [])])
            for a in n.names:
                out[a.asname or a.name] = (src, a.name)
        elif isinstance(n, ast.Import):
            for a in n.names:
                if a.asname:
                    out[a.asname] = (a.name, None)
    return out


def _params(fn) -> list[str]:
    return [a.arg for a in (*fn.args.posonlyargs, *fn.args.args)]


def _default(fn, name: str):
    params = _params(fn)
    if name in params:
        i = params.index(name) - (len(params) - len(fn.args.defaults))
        d = fn.args.defaults[i] if i >= 0 else None
    else:
        d = next((d for a, d in zip(fn.args.kwonlyargs, fn.args.kw_defaults) if a.arg == name), None)
    return d.value if isinstance(d, ast.Constant) else None


def _actions(root=SRC):
    """{acción: [sitios]} de cada llamada a authorize, authorize_creds, official_save y sus envoltorios (una función que
    pasa su parámetro como acción, con su valor por omisión cuando una llamada no la da), los del módulo y los que
    importa de otro («from x import _word», con otro nombre o por su módulo: x._word); y los sitios que no se pueden
    leer."""
    mods = _modules(root)
    imports = {m: _imports(m, rel, tree) for m, (rel, tree) in mods.items()}
    fns = {m: [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
           for m, (_rel, tree) in mods.items()}
    wrappers = {}      # (módulo, función): (posición de la acción o None, su valor por omisión, su nombre)

    def wrapper(m, name, seen=()):
        if (m, name) in wrappers:
            return wrappers[m, name]
        src, inner = imports.get(m, {}).get(name, (None, None))
        return wrapper(src, inner, (*seen, (m, name))) if inner and (m, name) not in seen else None

    def takes(m, fn, call):
        """(posición, valor por omisión, nombre) de la acción en esa llamada; None si no pide un pase."""
        f = call.func
        name = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", None)
        if name in AUTH:
            local = isinstance(f, ast.Name) and any(isinstance(d, ast.FunctionDef) and d is not fn and d.name == name
                                                    for d in ast.walk(fn))
            return None if local else (AUTH[name], None, "action")   # una función local con ese nombre no es la de las cuentas
        if isinstance(f, ast.Name):
            return wrapper(m, name) if name != fn.name else None
        if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name):
            src, inner = imports[m].get(f.value.id, (None, None))
            return wrapper(f"{src}.{inner}" if inner else src, name) if src else None
        return None

    def given(call, idx, kw):
        if idx is not None and len(call.args) > idx:
            return call.args[idx]
        return next((k.value for k in call.keywords if k.arg == kw), None)

    calls = [(m, fn, n) for m in mods for fn in fns[m] if fn.name not in AUTH
             for n in ast.walk(fn) if isinstance(n, ast.Call)]
    before = None
    while before != len(wrappers):             # hasta que no salga ninguno más (el envoltorio de un envoltorio)
        before = len(wrappers)
        for m, fn, n in calls:
            took = takes(m, fn, n)
            arg = given(n, took[0], took[2]) if took else None
            if isinstance(arg, ast.Name) and arg.id in [*_params(fn), *(a.arg for a in fn.args.kwonlyargs)]:
                i = _params(fn).index(arg.id) if arg.id in _params(fn) else None
                wrappers[m, fn.name] = (i, _default(fn, arg.id), arg.id)
    found, unread = {}, []
    for m, fn, n in calls:
        took = takes(m, fn, n)
        if took is None:
            continue
        idx, default, kw = took
        arg = given(n, idx, kw)
        site = f"{mods[m][0]}:{fn.name}"
        if arg is None:
            vals = [default] if default else None
        elif isinstance(arg, ast.Name) and (m, fn.name) in wrappers and arg.id == wrappers[m, fn.name][2]:
            continue                                   # un envoltorio: cuentan sus llamadas
        else:
            vals = _static(arg, fn)
        if vals is None and site in DYNAMIC:
            vals = [_Prefix(DYNAMIC[site])]
        if vals is None:
            unread.append(f"{site}: {ast.unparse(arg) if arg is not None else ast.unparse(n.func) + '()'}")
            continue
        for v in vals:
            op = _slug(v)
            found.setdefault(_Prefix(op) if isinstance(v, _Prefix) else op, []).append(site)
    return found, unread


def _parser_nodes():
    """{slug de la ruta: [lo que cuelga: subórdenes, o los valores de su primer argumento con opciones]} del parser."""
    import argparse

    from arx import cli
    out = {}

    def walk(p, path):
        subs = [a for a in p._actions if isinstance(a, argparse._SubParsersAction)]
        kids = []
        for sp in subs:
            for name, child in sp.choices.items():
                kids.append(name)
                walk(child, path + [name])
        if not subs:
            kids = [str(c) for a in p._actions if not a.option_strings and a.choices for c in a.choices][:16]
        out[_slug(" ".join(path))] = kids
    walk(cli.build_parser(), [])
    return out


def _concrete(op: str, nodes: dict) -> list[str]:
    """Las subórdenes de verdad que puede ser una acción: la fija, tal cual; la de una f-string, cada cosa que cuelga
    de ella en el parser (o, sin eso, la suborden con un argumento)."""
    if not isinstance(op, _Prefix):
        return [op]
    kids = nodes.get(op)
    if kids:
        return [_slug(f"{op} {k}") for k in kids]
    return [op + "-x"]


def _declared(op: str) -> bool:
    if op in selfprotect.WHOLE_CONFIG_OPS or op.startswith(tuple(o + "-" for o in selfprotect.WHOLE_CONFIG_OPS)):
        return True
    if op == "config-set" or op.startswith("config-set-"):
        return True
    return selfprotect.op_keys(op) is not None or any(selfprotect._op_match(op, o) for o in selfprotect.NO_CONFIG_OPS)


class EveryPassActionIsDeclared(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.found, cls.unread = _actions()
        cls.nodes = _parser_nodes()

    def test_each_one_with_its_keys(self):
        self.assertEqual(self.unread, [], "una acción de pase que no se puede leer: escríbela entera o añádela a DYNAMIC")
        missing = {c: sites for op, sites in self.found.items() for c in _concrete(op, self.nodes) if not _declared(c)}
        self.assertEqual(missing, {}, "declara cada suborden en selfprotect.OP_KEYS (sus claves exactas) o en "
                                      "NO_CONFIG_OPS")

    def test_each_reputation_order_covers_what_it_writes(self):
        rep = {"intel": {"abuseipdb": {"report": True, "off": True}}}
        cs = {"crowdsec": {"lapi": "https://lapi.example", "ca": "/etc/ssl/lapi.pem"}}
        for op, old, new in (("intel abuseipdb off", rep, {"intel": {"abuseipdb": {}}}),
                             ("intel abuseipdb key", {"intel": {"abuseipdb": {"off": True}}}, {"intel": {"abuseipdb": {}}}),
                             ("intel crowdsec", {}, cs), ("intel crowdsec off", cs, {})):
            op = _slug(op)
            self.assertTrue(selfprotect.config_suspicious(old, new), op)          # testigo: pide cuenta
            self.assertEqual(selfprotect.config_outside_op(op, old, new), [], op)
            self.assertEqual(selfprotect.config_outside_op(op, {}, {"witness": {"targets": ["x"]}}), ["witness.targets"], op)

    def test_no_entry_covers_the_suborders_of_another(self):
        """Sin entradas «madre»: ninguna entrada exacta es una orden con subórdenes en el parser."""
        inner = {op for op, kids in self.nodes.items() if kids and op and any(
            _slug(f"{op} {k}") in self.nodes for k in kids)}
        self.assertEqual(sorted(o for o in selfprotect.OP_KEYS if o.rstrip("-") in inner), [])

    def test_the_table_has_nothing_that_no_command_uses(self):
        used = set()
        concrete = {c for op in self.found for c in _concrete(op, self.nodes)}
        for c in concrete:
            for o in selfprotect.OP_KEYS:
                if selfprotect._op_match(c, o):
                    used.add(o)
        self.assertEqual(sorted(set(selfprotect.OP_KEYS) - used), [])

    def test_the_guard_sees_the_wrappers(self):
        for op in ("ai-level", "gate-allow", "witness-remove", "canaries-trust", "network-sync", "console-actions",
                   "export-add"):
            self.assertIn(op, self.found)

    def test_and_the_ones_that_come_from_another_module(self):
        """Un envoltorio importado (dentro de la función, con otro nombre o por su módulo) cuenta como los propios."""
        files = {"__init__.py": "", "accounts.py": "def authorize(perm, action):\n    pass\n",
                 "w.py": "from arx import accounts\n\n\ndef _word(cfg, action='sin-decir'):\n"
                         "    return accounts.authorize('configure', action)\n",
                 "uses.py": "def one():\n    from arx.w import _word\n    return _word({})\n\n\n"
                            "def two():\n    from arx.w import _word as ask\n    return ask({}, action='dos cosas')\n\n\n"
                            "def three():\n    from arx import w\n    return w._word({}, 'tres')\n\n\n"
                            "def four(x):\n    from arx import w\n    return w._word({}, x())\n"}
        with tempfile.TemporaryDirectory() as d:
            root = os.path.join(d, "arx")
            os.mkdir(root)
            for name, text in files.items():
                with open(os.path.join(root, name), "w", encoding="utf-8") as f:
                    f.write(text)
            found, unread = _actions(root)
        self.assertEqual({k: [s.split(":")[1] for s in v] for k, v in found.items()},
                         {"sin-decir": ["one"], "dos-cosas": ["two"], "tres": ["three"]})
        self.assertEqual([u.split(":")[1] for u in unread], ["four"])
        for op, site in (("export-rm", "_rm"), ("sigma-rm", "_rm")):
            self.assertTrue(any(k.startswith(op) and any(s.endswith(":" + site) for s in v)
                                for k, v in self.found.items()), op)

    def test_whole_file_only_for_setup_and_adopt(self):
        self.assertEqual(selfprotect.WHOLE_CONFIG_OPS, ("setup", "protect-adopt"))

    def test_the_slug_is_the_one_of_the_pass(self):
        self.assertEqual(_slug("ai key set openai"), "ai-key-set-openai")
        self.assertTrue(re.fullmatch(r"[a-z0-9._:/-]+", _slug("config set a.b 1")))


if __name__ == "__main__":
    unittest.main()
