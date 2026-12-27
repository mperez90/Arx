"""0.1.3: el .rpm de Arx se quita a la primera aunque rpm corra sus guiones apartados del servidor, y actualizarlo no avisa
ni de los complementos de dnf que trae ni de lo que se le niega al guardián que se va."""
import hashlib
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

os.environ["ARX_LANG"] = "es"
ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src")]
from arx import cli, config, hostns, state_migrate  # noqa: E402
from arx.modules import canaryops, guard, integrity, selfprotect  # noqa: E402

MARKED = ("DPKG_MAINTSCRIPT_NAME", "ARX_PKG_SCRIPT")


class EnLosEspaciosDelServidor(unittest.TestCase):
    def join(self, net=True, mnt=True, uid=0, root=True, rc=0, script=True):
        """Lo que se pide al núcleo: [(espacio, clase)]. `net`, `mnt`: ¿está apartado en ese?"""
        asked = []
        links = {"/proc/self/ns/net": "net:[2]" if net else "net:[1]", "/proc/1/ns/net": "net:[1]",
                 "/proc/self/ns/mnt": "mnt:[2]" if mnt else "mnt:[1]", "/proc/1/ns/mnt": "mnt:[1]"}
        opened = {}

        def open_(path, flags):
            opened[len(opened) + 1000] = path
            return len(opened) + 999

        libc = SimpleNamespace(setns=lambda fd, flag: asked.append((opened[fd], flag)) or rc)
        env = {k: v for k, v in os.environ.items() if k not in MARKED}
        if script:
            env["ARX_PKG_SCRIPT"] = "1"
        with mock.patch.object(hostns.sys, "platform", "linux"), mock.patch.object(hostns.os, "geteuid", lambda: uid), \
                mock.patch.object(hostns.os, "stat", lambda p: SimpleNamespace(st_dev=1, st_ino=2 if p == "/" or root else 3)), \
                mock.patch.object(hostns.os, "readlink", links.__getitem__), mock.patch.object(hostns.os, "open", open_), \
                mock.patch.object(hostns.os, "close", lambda fd: None), \
                mock.patch("ctypes.CDLL", lambda *a, **k: libc), mock.patch.dict(os.environ, env, clear=True):
            got = hostns.join()
        return got, asked

    def test_desde_el_guion_del_paquete_entra_en_los_dos(self):
        got, asked = self.join()
        self.assertEqual(got, ["net", "mnt"])
        self.assertEqual(asked, [("/proc/1/ns/net", 0x40000000), ("/proc/1/ns/mnt", 0x20000)])

    def test_fuera_de_un_guion_solo_en_el_de_red(self):
        self.assertEqual(self.join(script=False)[0], ["net"])

    def test_en_los_mismos_no_pide_nada(self):
        self.assertEqual(self.join(net=False, mnt=False), ([], []))

    def test_ni_sin_ser_root_ni_en_otra_raiz(self):
        self.assertEqual(self.join(uid=1000), ([], []))
        self.assertEqual(self.join(root=False), ([], []))     # rpm --root: lo de esa raíz no es el servidor

    def test_si_el_nucleo_no_deja_sigue(self):
        got, asked = self.join(rc=-1)
        self.assertEqual((got, len(asked)), ([], 2))

    def test_sin_proc_sigue(self):
        with mock.patch.object(hostns.sys, "platform", "linux"), mock.patch.object(hostns.os, "geteuid", lambda: 0), \
                mock.patch.object(hostns.os, "stat", mock.Mock(side_effect=FileNotFoundError)):
            self.assertEqual(hostns.join(), [])

    def test_es_lo_primero_de_cualquier_orden(self):
        did = []
        with mock.patch.object(hostns, "join", lambda: did.append("join")), \
                mock.patch.object(state_migrate, "ensure", lambda: did.append("estado")), \
                mock.patch.object(cli, "main", lambda: did.append("orden") or 0), \
                mock.patch.object(cli.atexit, "register", lambda f: None), mock.patch.object(sys, "argv", ["arx", "doctor"]):
            with self.assertRaises(SystemExit):
                cli.entry()
        self.assertEqual(did, ["join", "estado", "orden"])


class LosComplementosDeDnf(unittest.TestCase):
    PY = "/usr/lib/python3.13/site-packages/dnf-plugins/arx.py"
    ACTIONS = "/etc/dnf/libdnf5-plugins/actions.d/arx.actions"

    def state(self, data, uid=0, mode=0o644, path=PY):
        return {path: {**integrity.state_from(path, "dnf_plugins", data, {"mode": mode, "uid": uid, "gid": 0}),
                       "g": "dnf_plugins"}}

    @staticmethod
    def actions(strict):
        """Lo que escribe packaging/dnf5-actions."""
        script = (ROOT / "packaging/dnf5-actions").read_text(encoding="utf-8")
        mark = script.split('MARK="', 1)[1].split('"', 1)[0]
        assert "sed 's/ raise_error=1//'" in script
        body = (ROOT / "packaging/dnf5-arx.actions").read_text(encoding="utf-8")
        body = body if strict else body.replace(" raise_error=1", "")
        return f"{mark}{hashlib.sha256(body.encode()).hexdigest()}\n{body}".encode()

    def test_son_los_de_esta_version(self):
        self.assertEqual(integrity.DNF_FILES["arx.py"],
                         (hashlib.sha256((ROOT / "packaging/dnf-arx.py").read_bytes()).hexdigest(),))
        self.assertEqual(integrity.DNF_FILES["arx.actions"],
                         tuple(hashlib.sha256(self.actions(s)).hexdigest() for s in (True, False)))

    def drift(self, now, **kw):
        return integrity.drift({}, now, integrity.package_files(now), **kw)

    def test_los_que_trae_el_paquete_se_adoptan(self):
        now = {**self.state((ROOT / "packaging/dnf-arx.py").read_bytes()),
               **self.state(self.actions(True), path=self.ACTIONS)}
        found, adopt = self.drift(now)
        self.assertEqual((found, set(adopt)), ([], {self.PY, self.ACTIONS}))

    def test_otro_contenido_otro_dueno_u_otro_nombre_se_avisa(self):
        good = (ROOT / "packaging/dnf-arx.py").read_bytes()
        for now in (self.state(good + b"import os\n"), self.state(good, uid=1000), self.state(good, mode=0o666),
                    self.state(good, path=self.PY.replace("arx.py", "otro.py"))):
            found, adopt = self.drift(now)
            self.assertEqual([(f["kind"], f["sev"]) for f in found], [("integrity", "high")], now)
            self.assertEqual(adopt, {})

    def test_los_de_otro_paquete_solo_tal_cual_y_en_su_transaccion(self):
        now = self.state(b"import dnf\n", path=self.PY.replace("arx.py", "copr.py"))
        found, adopt = self.drift(now, package_content=lambda p: True)
        self.assertEqual((found, len(adopt)), ([], 1))
        for said in ("user", None):
            found, adopt = self.drift(now, package_content=lambda p: said)
            self.assertEqual(([f["sev"] for f in found], adopt), (["high"], {}))

    def test_el_barrido_los_cuenta_como_suyos(self):
        now = self.state((ROOT / "packaging/dnf-arx.py").read_bytes())
        seen = []
        base = {"integrity": {"x": "y"}, "integrity_files": {}, "meta": {"integrity_groups": list(integrity.GROUP_NAMES)}}
        with mock.patch.object(integrity, "snapshot", lambda **k: (now, [])), \
                mock.patch.object(guard, "_own_artifacts", lambda: ({}, set())), \
                mock.patch.object(guard, "_quietly", lambda *a, **k: None), \
                mock.patch.object(guard.sensors, "poll_writers", lambda: None), \
                mock.patch.object(integrity, "watch_units", lambda f: None), \
                mock.patch.object(integrity, "drift", lambda files, n, own, **k: seen.append(own) or ([], {})):
            guard._integrity_drift(base, False)
        self.assertEqual(seen, [{self.PY: integrity.DNF_FILES["arx.py"][0]}])


class ElGuardianQueSeVa(unittest.TestCase):
    PID = 1329

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.now = time.time()
        for p in (mock.patch.dict(os.environ, {"ARX_STATE_DIR": tmp.name, "ARX_CONFIG_DIR": tmp.name}),
                  mock.patch.object(selfprotect, "gate_status", lambda *a, **k: self.gate)):
            p.start()
            self.addCleanup(p.stop)
        self.gate = {"ok": True, "kernel_reads": {}}
        canaryops._reset_for_tests()
        self.addCleanup(canaryops._reset_for_tests)
        config.write_json(canaryops._path(), {"windows": [
            {"pid": self.PID, "from": self.now - 500, "to": self.now - 40, "guard": True, "beat": self.now - 40},
            {"pid": 77, "from": self.now - 500, "to": self.now - 40}]})

    def event(self, **kw):
        return {"at": self.now - 25, "action": "self_denied", "sender": self.PID, "uid": 0, "sig": 253,
                "comm": "python3.13", "exe": None, "n": 1, "target": 186896, "codes": False, "file": "logchain.sign", **kw}

    def sevs(self, *events):
        return sorted({f["sev"] for f in selfprotect.findings(list(events))})

    def test_se_cuenta_sin_alarma(self):
        got = selfprotect.findings([self.event()])
        self.assertEqual([(f["sev"], f["kind"], f["target"]) for f in got],
                         [("info", "self_secrets_read", {"pid": self.PID})])
        self.assertIn("guardián anterior", got[0]["detail"])

    def test_quien_dejo_su_nombre_al_abrir_no_es_el(self):
        self.assertIn("crit", self.sevs(self.event(tried=self.now - 25)))
        self.assertIn("crit", self.sevs(self.event(), self.event(tried=self.now - 25)))

    def test_ni_otro_numero_ni_otra_hora_ni_otra_cuenta(self):
        for kw in ({"sender": 1330}, {"sender": 77}, {"sender": os.getpid()}, {"at": self.now}, {"at": self.now - 600},
                   {"uid": 33}, {"sig": 251}):
            self.assertIn("crit", self.sevs(self.event(**kw)), kw)

    def test_ni_muchas_veces(self):
        self.assertEqual(self.sevs(self.event(n=8)), ["info"])
        self.assertIn("crit", self.sevs(self.event(n=9)))
        self.assertIn("crit", self.sevs(self.event(n=5), self.event(n=4)))

    def test_ni_si_el_nucleo_no_apunta_a_los_demas(self):
        for self.gate in (None, {}, {"kernel_reads": {"secret_reader_who": "no BTF"}}):
            self.assertIn("crit", self.sevs(self.event()), self.gate)

    def test_lo_de_otros_en_la_misma_tanda_sigue(self):
        self.assertEqual(self.sevs(self.event(), self.event(sender=4242)), ["crit", "info"])


class LoQueDejaElPaqueteRpm(unittest.TestCase):
    """%preun y %postun: tras un arx uninstall no queda ni lo que volvieron a abrir las órdenes de la retirada."""

    # lo que abre la consulta del permiso, y lo que abre después la retirada de los servicios
    BEFORE = {"var/lib/arx/.state.lock": "", "var/lib/arx/.state-migrated": "0.1.3rc7\n"}
    DURING = {"var/lib/arx/self.json": "{}", "var/lib/arx/active_blocks.json.bak": "{}", "var/lib/arx/.self_seal.lock": ""}

    def run_part(self, d, part, end, arg):
        text = (ROOT / "packaging" / "build-rpm.sh").read_text(encoding="utf-8")
        body = text.split(f"\n%{part}\n", 1)[1].split(end, 1)[0].replace("\\$", "$").replace("@ARX_PKG_STOP@", "")
        for top in ("/etc/", "/var/lib/", "/run/"):
            body = body.replace(top + "arx", d + top + "arx")
        body = body.replace("/etc/yum.repos.d", d + "/yum").replace("/etc/pki", d + "/pki")
        r = subprocess.run(["sh", "-c", body, "sh", arg], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)

    def write(self, d, files):
        for name, content in files.items():
            path = os.path.join(d, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            Path(path).write_text(content, encoding="utf-8")

    def left(self, before, arg="0", during=None, stale=False):
        """Las carpetas de Arx que quedan después de la retirada, con esos ficheros {ruta: contenido} antes."""
        with tempfile.TemporaryDirectory() as d:
            for name in ("etc/arx", "var/lib/arx/.arx-tmp", "run/arx"):
                os.makedirs(os.path.join(d, name))
            self.write(d, {**before, **({"run/arx-nothing-kept": ""} if stale else {})})
            self.run_part(d, "preun", "\nif [ \"\\$1\" -eq 0 ]; then\n  rc=0;", arg)
            self.write(d, self.DURING if during is None else during)
            self.run_part(d, "postun", "\nEOF\n", arg)
            self.assertFalse(os.path.exists(os.path.join(d, "run/arx-nothing-kept")))
            return [n for n in ("etc/arx", "var/lib/arx") if os.path.isdir(os.path.join(d, n))]

    def test_lo_que_abre_la_retirada_se_va(self):
        self.assertEqual(self.left(self.BEFORE), [])
        self.assertEqual(self.left({}), [])

    def test_lo_guardado_se_queda(self):
        both = ["etc/arx", "var/lib/arx"]
        for kept in ({"etc/arx/config.json": "{}"}, {"etc/arx/accounts.json.bak": "{}"}, {"var/lib/arx/incidents.jsonl": ""},
                     {"var/lib/arx/vault/a": "x"}, {"var/lib/arx/doors.tpmkey": "k"}, {"etc/arx/notas": "corto\n"},
                     {"var/lib/arx/.oculto": ""}, {"var/lib/arx/..raro": ""}, {"var/lib/arx/.x.lock": "123"},
                     {"var/lib/arx/.arx-tmp/a": ""}, {"var/lib/arx/self.json": "{}"}):
            self.assertEqual(self.left({**self.BEFORE, **kept}), both, kept)
            self.assertEqual(self.left({**self.BEFORE, **kept}, stale=True), both, kept)   # la marca de otra retirada

    def test_en_una_subida_y_a_medias_no_se_toca(self):
        self.assertEqual(len(self.left(self.BEFORE, "1")), 2)
        self.assertEqual(len(self.left(self.BEFORE, "1", stale=True)), 2)
        self.assertEqual(len(self.left({**self.BEFORE, "var/lib/arx/uninstall-unfinished": "root 1\n"})), 2)


if __name__ == "__main__":
    unittest.main()
