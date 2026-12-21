"""0.1.2 · pista «estado» · 03-H7 / 04-M2: toda mutación de active_blocks.json, pending_tier2.json y findings.json
(y de los contadores del freno y la reincidencia) va bajo el cerrojo de estado, leyendo y escribiendo dentro.

Las pruebas de concurrencia usan DOS PROCESOS de verdad (no hilos: el cerrojo es un `flock` entre procesos, y lo que se
perdía era lo que escribía uno entre la lectura y la escritura del otro).
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import ast  # noqa: E402
import pathlib  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import textwrap  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402

SRC = os.path.join(os.path.dirname(__file__), "..", "src")
_REAL_RUN = subprocess.run   # las pruebas sustituyen subprocess.run de response (el mismo módulo): el otro proceso, con el de verdad
sys.path.insert(0, SRC)

from arx import config  # noqa: E402
from arx.modules import response  # noqa: E402
from unittest import mock  # noqa: E402


class ProcBase(unittest.TestCase):
    N = 40

    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.env = {**os.environ, "ARX_LANG": "es", "ARX_STATE_DIR": os.path.join(self.tmp, "state"),
                    "ARX_CONFIG_DIR": os.path.join(self.tmp, "cfg"), "PYTHONPATH": os.path.abspath(SRC)}
        os.makedirs(self.env["ARX_STATE_DIR"])
        self.go = os.path.join(self.tmp, "go")
        self.old = {k: os.environ.get(k) for k in ("ARX_STATE_DIR", "ARX_CONFIG_DIR")}
        os.environ["ARX_STATE_DIR"], os.environ["ARX_CONFIG_DIR"] = self.env["ARX_STATE_DIR"], self.env["ARX_CONFIG_DIR"]
        self.addCleanup(self._restore_env)

    def _restore_env(self):
        for k, v in self.old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def _race(self, *bodies):
        """Lanza un proceso por cuerpo; todos esperan al mismo «ya» y corren a la vez."""
        procs = []
        for body in bodies:
            code = textwrap.dedent(f"""
                import os, sys, time
                from arx.modules import response
                while not os.path.exists({self.go!r}):
                    time.sleep(0.001)
            """) + textwrap.dedent(body)
            procs.append(subprocess.Popen([sys.executable, "-c", code], env=self.env, stdout=subprocess.PIPE,
                                          stderr=subprocess.PIPE, text=True))
        time.sleep(0.3)
        open(self.go, "w").close()
        for p in procs:
            out, err = p.communicate(timeout=120)
            self.assertEqual(p.returncode, 0, err[-2000:])


class TwoProcesses(ProcBase):
    def test_registering_blocks_while_someone_lifts_others_loses_nothing(self):
        """El escenario de la revisión: `_lock_account`/`register_block` (contención, sin cerrojo) a la vez que
        `arx unblock` (con cerrojo): una entrada nueva se perdía (una cuenta cerrada por usermod sin registro, un C2 sin
        plazo en el kernel sin registro) o una levantada volvía."""
        now = response._now()
        response._save_blocks([{"fp": f"seed-{i}", "revert": {"tool": "nft_ip", "ip": f"198.51.100.{i + 1}"},
                                "applied_at": response._iso(now), "expires_at": response._iso(now.replace(year=now.year + 1))}
                               for i in range(self.N)])
        self._race(f"""
            for i in range({self.N}):
                response.register_block({{"kind": "auth_bruteforce", "fp_key": f"new-{{i}}", "detail": "x"}},
                                        {{"tool": "nft_ip", "ip": f"203.0.113.{{i + 1}}"}})
        """, f"""
            for i in range({self.N}):
                ok, msg = response.unblock(f"seed-{{i}}", exact=True)
                assert ok, msg
        """)
        blocks = config.read_json(response._blocks_path(), [])
        self.assertEqual(sorted(b["revert"]["ip"] for b in blocks),
                         sorted(f"203.0.113.{i + 1}" for i in range(self.N)))

    def test_intents_and_registrations_from_two_processes_all_stay(self):
        """La intención de un bloqueo de cuenta (write-ahead de robustez) y su sustitución, en dos procesos a la vez:
        ninguna se pierde ni queda una intención huérfana."""
        self._race(*[f"""
            for i in range({self.N // 2}):
                rv = {{"tool": "usermod", "user": f"u{tag}{{i}}", "uid": 2000 + i, "was_locked": False, "expire": ""}}
                f = {{"kind": "login_users", "fp_key": f"acct-{tag}-{{i}}", "detail": "x"}}
                token = response._intend_block(f, rv)
                assert token
                response.register_block(f, rv, ttl_min=None, replaces=token)
        """ for tag in ("a", "b")])
        blocks = config.read_json(response._blocks_path(), [])
        self.assertEqual(len(blocks), self.N)
        self.assertFalse([b for b in blocks if b.get("intent")])

    def test_pending_decisions_added_from_two_processes_all_stay(self):
        self._race(f"""
            for i in range({self.N}):
                response._add_pending({{"kind": "listen_ports", "sev": "med", "fp_key": f"p-{{i}}", "detail": "x"}},
                                      {{"action": "x"}})
        """, f"""
            for i in range({self.N}):
                assert response.restore_pending({{"id": f"r{{i}}", "fp": f"r{{i}}", "detail": "y"}})
        """)
        pend = config.read_json(response._pending_path(), [])
        self.assertEqual(len(pend), 2 * self.N, sorted(p["id"] for p in pend))

    def test_the_brake_and_the_ladder_count_every_action_of_both_processes(self):
        """El freno (`_note_action`) y la reincidencia (`_strike`) también son leer-modificar-escribir: el origen de
        una intrusión (sin cerrojo, desde intrusion) y el barrido a la vez se comían acciones del cupo."""
        self._race(*[f"""
            for i in range({self.N // 2}):
                response._note_action(finding={{"kind": "auth_bruteforce", "target": {{"ip": "198.51.100.{tag}"}},
                                                "fp_key": f"bf|{tag}|{{i}}"}})
                response._strike("198.51.100.{tag}", response._now())
        """ for tag in (7, 8)])
        self.assertEqual(len(response.recent_actions()), self.N)
        st = config.read_json(response._strikes_path(), {})
        self.assertEqual(st["ip"]["198.51.100.7"]["n"] + st["ip"]["198.51.100.8"]["n"], self.N)


class ActionsDoNotHoldTheLock(ProcBase):
    """04-M2: `handle` retenía el cerrojo de estado durante toda la acción (nft, systemctl daemon-reload, usermod: hasta
    30 s cada una) y la CLI, Telegram y la consola esperaban detrás. Ahora la acción va con el cerrojo suelto
    (`config.released()`), y lo que se escribe después se relee: lo que otro proceso cambió mientras no se pierde."""

    def other_process(self, code):
        return _REAL_RUN([sys.executable, "-c", "from arx import config\nfrom arx.modules import response\n"
                               + textwrap.dedent(code)], env=self.env, capture_output=True, text=True, timeout=60)

    def test_another_process_gets_the_lock_while_arx_acts_and_its_change_survives(self):
        from unittest import mock
        seen = {}
        test = self
        response.handle({"sev": "med", "kind": "port_scan", "target": {"ip": "198.51.100.40"},
                         "detail": "otra", "fp_key": "port_scan|otra"}, cfg={})

        def fake_run(argv, **kw):
            if list(argv[:3]) == ["nft", "get", "element"]:
                return mock.Mock(returncode=1, stdout="", stderr="")
            if list(argv[:3]) == ["nft", "add", "element"] and "lock" not in seen:
                r = test.other_process("""
                    with config.locked(timeout=2):
                        st = response.load_findings()
                        st.pop(response.fingerprint({"fp_key": "port_scan|otra"}))
                        config.write_json(response._findings_path(), st)
                    print("tomado")
                """)
                seen["lock"] = r.stdout.strip() or r.stderr[-300:]
            return mock.Mock(returncode=0, stdout="", stderr="")
        brute = {"sev": "high", "kind": "auth_bruteforce", "target": {"ip": "198.51.100.41", "user": "root"},
                 "detail": "8 fallos", "fp_key": "auth_bruteforce|8 fallos 198.51.100.41"}
        for obj, name, value in ((response.subprocess, "run", fake_run), (response, "_is_linux_root", lambda: True),
                                 (response, "_nft_available", lambda: True), (response, "_nft_setup", lambda: True),
                                 (response, "_never_block_ips", lambda: set())):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        out = response.handle(brute, enforce=True, cfg={})
        self.assertTrue(out.get("revert"), out.get("status"))
        self.assertEqual(seen.get("lock"), "tomado")   # otro proceso tuvo el cerrojo mientras Arx actuaba
        st = response.load_findings()
        self.assertNotIn(response.fingerprint({"fp_key": "port_scan|otra"}), st)   # su cambio no se pisó
        self.assertIn(response.fingerprint(brute), st)
        self.assertFalse(config.holds("state"))

    def test_released_only_lets_go_of_a_single_hold(self):
        with config.locked():
            with config.locked():
                with config.released():
                    self.assertTrue(config.holds("state"))   # anidado: no se sabe qué protege el de fuera
            with config.released():
                self.assertFalse(config.holds("state"))
                r = self.other_process("""
                    with config.locked(timeout=2):
                        print("tomado")
                """)
                self.assertEqual(r.stdout.strip(), "tomado", r.stderr[-300:])
            self.assertTrue(config.holds("state"))
            r = self.other_process("""
                try:
                    with config.locked(timeout=0.3):
                        print("tomado")
                except config.LockTimeout:
                    print("esperando")
            """)
            self.assertEqual(r.stdout.strip(), "esperando")
        self.assertFalse(config.holds("state"))


class OneFindingOneAction(ProcBase):
    """Revisión H (diseño 7a): dos `handle` del MISMO hallazgo a la vez (el hilo de exec y el barrido, el guardián y
    un `arx guard --once --enforce`) actuaban los dos. Con la reserva por huella, el segundo espera y ve «ya
    contenido»: un registro y una acción del freno. (En kernel real: vm_race.py de la revisión, 0/50.)"""

    def test_the_same_finding_from_two_processes_is_contained_once(self):
        for i in range(5):
            go = os.path.join(self.tmp, f"go{i}")
            code = textwrap.dedent(f"""
                import json, os, sys, time, subprocess
                from unittest import mock
                from arx.modules import response
                class R:
                    returncode, stdout, stderr = 0, "", ""
                def run(argv, **kw):
                    if list(argv[:3]) == ["nft", "get", "element"]:
                        r = R(); r.returncode = 1; return r
                    time.sleep(0.2)            # una acción que tarda (nft bajo carga)
                    return R()
                response.subprocess.run = run
                response._is_linux_root = lambda: True
                response._nft_available = lambda: True
                response._nft_setup = lambda: True
                response._never_block_ips = lambda: set()
                f = {{"kind": "auth_bruteforce", "sev": "high", "target": {{"ip": "203.0.113.{i + 1}", "user": "root"}},
                      "fp_key": "bf|203.0.113.{i + 1}", "detail": "fuerza bruta"}}
                while not os.path.exists({go!r}):
                    time.sleep(0.0005)
                o = response.handle(f, enforce=True, cfg={{}})
                print(json.dumps(bool(o.get("revert"))))
            """)
            procs = [subprocess.Popen([sys.executable, "-c", code], env=self.env, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE, text=True) for _ in range(2)]
            time.sleep(0.4)
            open(go, "w").close()
            for p in procs:
                out, err = p.communicate(timeout=60)
                self.assertEqual(p.returncode, 0, err[-1500:])
        blocks = [b for b in config.read_json(response._blocks_path(), []) if not b.get("intent")]
        self.assertEqual(sorted(b["revert"]["ip"] for b in blocks), [f"203.0.113.{i + 1}" for i in range(5)])
        self.assertEqual(len(response.recent_actions()), 5)


# ── estructural: ninguna mutación de esos ficheros fuera del cerrojo ─────────────────────────────────────────────
SAVES = {"_save_blocks": "blocks", "_save_pending": "pending", "_save_findings": "findings"}
LOADS = {"_load_blocks": "blocks", "_load_pending": "pending", "load_findings": "findings",
         "_read_findings": "findings", "_action_entries": "actions"}
PATHS = {"_blocks_path": "blocks", "_pending_path": "pending", "_findings_path": "findings",
         "_strikes_path": "strikes", "_actions_path": "actions"}
# 05-B R2b: los mismos ficheros por su entrada del registro (arx.statefile): `X.read()` y `X.write()`, por su nombre
# o por la función que la elige
HANDLES = {"BLOCKS_FILE": "blocks", "PENDING_FILE": "pending", "FINDINGS_FILE": "findings", "STRIKES_FILE": "strikes",
           "ACTIONS_FILE": "actions", "ACTIONS_OF_FILE": "actions"}
HANDLE_FUNCS = {"_actions_file": "actions"}


def _handle_kind(call, method):
    """El fichero vigilado de `<entrada>.read(…)` / `<entrada>.write(…)` / `<entrada>.path(…)`, o None."""
    f = call.func
    if not (isinstance(f, ast.Attribute) and f.attr == method):
        return None
    v = f.value
    if isinstance(v, ast.Call):
        return HANDLE_FUNCS.get(_name(v))
    name = v.id if isinstance(v, ast.Name) else v.attr if isinstance(v, ast.Attribute) else None
    return HANDLES.get(name)


def _name(call):
    f = call.func
    return f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None


def _locked_with(node):
    return isinstance(node, ast.With) and any(
        isinstance(it.context_expr, ast.Call) and _name(it.context_expr) == "locked"
        and (not it.context_expr.args or (isinstance(it.context_expr.args[0], ast.Constant)
                                          and it.context_expr.args[0].value == "state"))
        for it in node.items)


def _released_with(node):
    return isinstance(node, ast.With) and any(
        isinstance(it.context_expr, ast.Call) and _name(it.context_expr) == "released" for it in node.items)


def unlocked_state_writes(root: str) -> list[str]:
    """Cada escritura de un fichero de estado vigilado (por su función de guardar o por write_json con su ruta, también
    a través de una variable) tiene que estar dentro de un `with config.locked()` de la misma función que, dentro y
    DESPUÉS del último `with config.released()` anterior a la escritura, también lo lee (leer fuera y escribir dentro,
    o leer, soltar el cerrojo y escribir lo leído, es la misma carrera: revisión J). Las funciones de guardar se
    exceptúan (toman el cerrojo ellas mismas)."""
    out = []
    for path in sorted(pathlib.Path(root).rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        own = {n.name for n in tree.body if isinstance(n, ast.FunctionDef)}
        local = {k for k in PATHS if k in own and "response" not in path.parts}   # otra ruta con el mismo nombre
        parents = {c: p for p in ast.walk(tree) for c in ast.iter_child_nodes(p)}
        # rutas guardadas en una variable de la función (`p = response._blocks_path()`)
        var_kind: dict[tuple, str] = {}
        for fn in ast.walk(tree):
            if not isinstance(fn, ast.FunctionDef):
                continue
            for st in ast.walk(fn):
                if isinstance(st, ast.Assign) and isinstance(st.value, ast.Call) and len(st.targets) == 1 \
                        and isinstance(st.targets[0], ast.Name):
                    a = _name(st.value)
                    if a in PATHS and not (a in local and isinstance(st.value.func, ast.Name)):
                        var_kind[(fn.name, st.targets[0].id)] = PATHS[a]
                    elif (h := _handle_kind(st.value, "path")) is not None:   # p = BLOCKS_FILE.path()
                        var_kind[(fn.name, st.targets[0].id)] = h

        def func_of(node):
            cur = node
            while cur in parents:
                cur = parents[cur]
                if isinstance(cur, ast.FunctionDef):
                    return cur
            return None

        def kind(call, table, writes):
            n = _name(call)
            if n in table and not (n in local and isinstance(call.func, ast.Name)):
                return table[n]
            if (h := _handle_kind(call, "write" if writes else "read")) is not None:
                return h
            if n in (("write_json", "write_json_or_run") if writes else ("read_json",)) and call.args:
                arg = call.args[0]
                if isinstance(arg, ast.Call):
                    a = _name(arg)
                    if a in PATHS and not (a in local and isinstance(arg.func, ast.Name)):
                        return PATHS[a]
                    if (h := _handle_kind(arg, "path")) is not None:   # write_json(BLOCKS_FILE.path(), …)
                        return h
                if isinstance(arg, ast.Name) and (fn := func_of(call)) is not None:
                    return var_kind.get((fn.name, arg.id))
            return None
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not (k := kind(node, SAVES, True)):
                continue
            cur, withs, func = node, [], None
            while cur in parents:
                cur = parents[cur]
                if _locked_with(cur):
                    withs.append(cur)
                if isinstance(cur, ast.FunctionDef):
                    func = cur
                    break
            if func is not None and func.name in SAVES:
                continue
            where = f"{path.name}:{node.lineno} {func.name if func else '?'}"
            if not withs:
                out.append(f"{where}: {k} sin cerrojo")
                continue
            w = withs[-1]
            cutoff = max([r.end_lineno for r in ast.walk(w) if _released_with(r) and r.end_lineno < node.lineno],
                         default=0)
            if not any(isinstance(c, ast.Call) and kind(c, LOADS, False) == k and cutoff < c.lineno <= node.end_lineno
                       for c in ast.walk(w)):
                out.append(f"{where}: {k} guardado sin releer dentro del cerrojo"
                           + (" (después de soltarlo con released())" if cutoff else ""))
    return out


class Structural(unittest.TestCase):
    def test_every_state_write_reads_and_writes_inside_the_lock(self):
        self.assertEqual(unlocked_state_writes(os.path.join(SRC, "arx")), [])

    def test_it_sees_a_read_before_released_and_a_path_in_a_variable(self):
        """Revisión J (poc_ast): leer, soltar el cerrojo con released() y escribir lo leído; y escribir por una variable
        de ruta sin cerrojo. Las dos pasaban la prueba estructural."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, "malo.py"), "w", encoding="utf-8") as fh:
            fh.write(textwrap.dedent("""
                from arx import config
                from arx.modules import response
                def leer_soltar_escribir(x):
                    with config.locked():
                        blocks = response._load_blocks()
                        with config.released():
                            pass
                        blocks.append(x)
                        response._save_blocks(blocks)
                def leer_soltar_releer(x):
                    with config.locked():
                        blocks = response._load_blocks()
                        with config.released():
                            pass
                        blocks = response._load_blocks()
                        blocks.append(x)
                        response._save_blocks(blocks)
                def por_variable(x):
                    p = response._blocks_path()
                    config.write_json(p, [x])
                def por_el_registro(x):
                    blocks = response.BLOCKS_FILE.read([])
                    with config.locked():
                        response.BLOCKS_FILE.write(blocks + [x], soft=True)
                def por_el_registro_bien(x):
                    with config.locked():
                        blocks = response.BLOCKS_FILE.read([])
                        response.BLOCKS_FILE.write(blocks + [x], soft=True)
                def acciones_sin_cerrojo(x, budget):
                    response._actions_file(budget).write([x], part=budget or None)
                def por_su_ruta(x):
                    config.write_json(response.BLOCKS_FILE.path(), [x], soft=True)
                def por_su_ruta_en_variable(x):
                    p = response.BLOCKS_FILE.path()
                    config.write_json(p, [x], soft=True)
            """))
        got = unlocked_state_writes(d)
        self.assertEqual(len(got), 6, got)
        self.assertTrue(any("por_su_ruta:" in g and "sin cerrojo" in g for g in got), got)
        self.assertTrue(any("por_su_ruta_en_variable" in g and "sin cerrojo" in g for g in got), got)
        self.assertTrue(any("por_el_registro:" in g and "sin releer" in g for g in got), got)
        self.assertTrue(any("acciones_sin_cerrojo" in g and "sin cerrojo" in g for g in got), got)
        self.assertTrue(any("leer_soltar_escribir" in g and "released" in g for g in got))
        self.assertTrue(any("por_variable" in g and "sin cerrojo" in g for g in got))

    def test_the_save_functions_take_the_lock_themselves(self):
        """Por si alguien llama a una de ellas desde fuera: la escritura en sí, siempre serializada."""
        from unittest import mock
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        seen = []
        real = config.locked

        def spy(name="state", timeout=None):
            seen.append(name)
            return real(name, timeout)
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        old = os.environ.get("ARX_STATE_DIR")
        os.environ["ARX_STATE_DIR"] = tmp
        try:
            from unittest import mock
            with mock.patch.object(config, "locked", spy):
                response._save_blocks([])
                response._save_pending([])
                response._save_findings({})
        finally:
            if old is None:
                os.environ.pop("ARX_STATE_DIR", None)
            else:
                os.environ["ARX_STATE_DIR"] = old
        self.assertEqual(seen.count("state"), 3)


if __name__ == "__main__":
    unittest.main()
