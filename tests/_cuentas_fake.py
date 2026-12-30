"""Ayuda de las pruebas de las cuentas (0.1.2): cuentas de prueba con su clave y su código, una llave ed25519 de prueba
que firma como `ssh-keygen -Y sign` (TestKey), un Base con el estado aislado (_Accounts) y otro con un gate de verdad
(un `Keeper`) al que se habla como por su socket (_Gate). Sin pruebas propias: las heredan las clases que las tienen.
"""
import base64
import contextlib
import hashlib
import io
import os
import shutil
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from arx import accounts, config, ed25519, obstime, sshsig, totp  # noqa: E402
from arx.modules import bpflsm, gate, pkgseal, selfprotect, turns  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)
import _event_files  # noqa: E402

KEY = "una frase larga de verdad"
MKEY = "otra frase distinta y larga"
AKEY = "frase larga de la administradora"
LKEY = "frase larga del subadministrador"
T0 = 1_800_000_000.0
SK = "sk-ssh-ed25519@openssh.com"
# por encima del mayor pid que da Linux (PID_MAX_LIMIT, 4194304): ni otro proceso de la máquina, ni un hilo o un hijo que
# nazca a mitad de la prueba, puede tener estos números
NOPID = 4194304
CLI, GUARD, GATE = NOPID + 4242, NOPID + 1111, NOPID + 2222


def code_for(secret, t=None):
    t = time.time() if t is None else t
    return totp._code(base64.b32decode(secret), int(t // totp.STEP_S))


def code_at(secret, t):
    return totp._code(base64.b32decode(secret), int(t // totp.STEP_S))


def _s(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


class TestKey:
    """Una llave ed25519 de prueba (de fichero o «FIDO2») que firma como `ssh-keygen -Y sign`. El formato de las firmas
    lo valida tests/test_0112_cuentas_firmas.py contra OpenSSH."""

    def __init__(self, tag: str, hardware: bool = False):
        self.secret = hashlib.sha256(f"arx test key {tag}, not a secret".encode()).digest()
        self.type = SK if hardware else "ssh-ed25519"
        self.blob = _s(self.type.encode()) + _s(ed25519.public_key(self.secret)) + (_s(b"ssh:") if hardware else b"")
        self.line = f"{self.type} {base64.b64encode(self.blob).decode()} {tag}"
        self.hardware, self.counter = hardware, 0

    def sign(self, text, namespace: str = "arx", flags: int = sshsig.FLAG_UP) -> str:
        message = text if isinstance(text, bytes) else text.encode()
        data = sshsig.signed_data(namespace, "sha512", message)
        if self.hardware:
            self.counter += 1
            tail = bytes([flags]) + struct.pack(">I", self.counter)
            raw = ed25519.sign(self.secret, hashlib.sha256(b"ssh:").digest() + tail + hashlib.sha256(data).digest())
            sig_blob = _s(self.type.encode()) + _s(raw) + tail
        else:
            sig_blob = _s(self.type.encode()) + _s(ed25519.sign(self.secret, data))
        full = (sshsig.MAGIC + struct.pack(">I", 1) + _s(self.blob) + _s(namespace.encode()) + _s(b"")
                + _s(b"sha512") + _s(sig_blob))
        b64 = base64.b64encode(full).decode()
        return "\n".join([sshsig.BEGIN, *(b64[i:i + 70] for i in range(0, len(b64), 70)), sshsig.END])


@_fakeproc.isolated
class _Accounts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        # el entorno vuelve a como estaba al acabar (si no, la prueba siguiente de otro fichero hereda un directorio
        # que ya se borró)
        env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.tmp, "s"),
                                           "ARX_CONFIG_DIR": os.path.join(self.tmp, "c")})
        env.start()
        self.addCleanup(env.stop)
        os.makedirs(os.environ["ARX_STATE_DIR"], exist_ok=True)
        os.makedirs(os.environ["ARX_CONFIG_DIR"], exist_ok=True)
        prev = accounts.SCRYPT_N
        accounts.SCRYPT_N = 2 ** 10   # rápido en las pruebas
        self.addCleanup(setattr, accounts, "SCRYPT_N", prev)
        self.records, self.sent = [], []
        for p in (mock.patch.object(accounts, "_record", lambda kind, sev, detail, **e: self.records.append(kind)),
                  mock.patch.object(accounts, "_notify", lambda text: self.sent.append(text))):
            p.start()
            self.addCleanup(p.stop)

    def superadmin(self, name="mperez"):
        ok, why, secret, seed = accounts.init_superadmin(name, "Mauricio Pérez", KEY)
        self.assertTrue(ok, why)
        self.assertIsNone(accounts.check_code(name, code_for(secret, T0 - 3600), T0 - 3600))
        return secret, seed

    def member(self, actor, name, role, perms=()):
        ok, code = accounts.invite(actor, name, name, role, list(perms))
        self.assertTrue(ok, code)
        ok, why, secret, seed = accounts.enroll(name, code, MKEY)
        self.assertTrue(ok, why)
        self.assertIsNone(accounts.check_code(name, code_for(secret, T0 - 3600), T0 - 3600))
        return secret, seed


@_fakeproc.isolated
class _Gate(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        # el entorno vuelve a como estaba al acabar (si no, la prueba siguiente de otro fichero hereda un directorio
        # que ya se borró)
        env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.tmp, "s"),
                                           "ARX_CONFIG_DIR": os.path.join(self.tmp, "c")})
        env.start()
        self.addCleanup(env.stop)
        os.makedirs(os.environ["ARX_STATE_DIR"], exist_ok=True)
        os.makedirs(os.environ["ARX_CONFIG_DIR"], exist_ok=True)
        self.addCleanup(setattr, accounts, "SCRYPT_N", accounts.SCRYPT_N)
        accounts.SCRYPT_N = 2 ** 10
        self.now = time.time()
        self.wall = 0.0                             # lo que se ha corrido la hora de pared respecto de lo que pasó
        born = self.now - 5000.0
        self.k = None
        self.pid = CLI
        self.records, self.sent, self.out = [], [], io.StringIO()
        accounts._forget_gate()
        self.addCleanup(_event_files.close)
        self.addCleanup(accounts._forget_gate)      # lo que una prueba vio no lo hereda la siguiente (ni otro fichero)
        self.addCleanup(pkgseal.vouch, None)        # ni la huella del sello que adoptó este gate
        # ni la llave de datos que dejara abierta otra prueba (selfprotect.prepare_gate): el Keeper la tomaría en vez
        # de la suya (CI, con otro orden de las pruebas)
        prepared = mock.patch.dict(selfprotect._PREPARED, {}, clear=True)
        prepared.start()
        self.addCleanup(prepared.stop)
        # ni los hilos del gate de otra prueba (turns es de todo el proceso): ya acabados, «status» los daba por parados
        rows = mock.patch.dict(turns._turns, {}, clear=True)
        rows.start()
        self.addCleanup(rows.stop)
        # ni lo que haya fijado en el bpffs de esta máquina (otra prueba como root, un Arx instalado)
        for p in (mock.patch.object(bpflsm, "PIN_ROOT", os.path.join(self.tmp, "bpf")),
                  mock.patch.object(accounts, "_record", lambda kind, sev, detail, **e: self.records.append(kind)),
                  mock.patch.object(accounts, "_notify", lambda text: self.sent.append(text)),
                  mock.patch.object(accounts, "_now", lambda: self.now + self.wall),
                  mock.patch.object(obstime, "_readings", lambda: (self.now + self.wall, self.now - born, "arranque")),
                  mock.patch.object(selfprotect, "ask_gate", self.ask),
                  # el Arx instalado en esta máquina no cuenta: con él, el gate de la prueba, que no es el proceso del
                  # gate (config.set_in_force), se preguntaría a sí mismo
                  mock.patch.object(gate, "UNIT_PATH", os.path.join(self.tmp, "arx-gate.service")),
                  # un gate que no contesta aquí es uno parado por la prueba: la orden no espera a que vuelva
                  mock.patch.object(accounts, "ANNOUNCE_WAIT_S", 0.0),
                  mock.patch.object(selfprotect, "_procs_of",
                                    lambda unit, root=None: [GUARD] if unit == "arx.service" else [GATE]),
                  # ni los trabajos del systemd de esta máquina: aquí no hay ninguno pendiente
                  mock.patch.object(selfprotect, "systemd_jobs", lambda run=None, fresh=False: []),
                  mock.patch.dict(os.environ, {"SSH_AUTH_SOCK": ""})):
            p.start()
            self.addCleanup(p.stop)
        self.secrets = {}
        ok, why, self.secrets["mperez"], self.seed = accounts.init_superadmin("mperez", "M", KEY)
        self.assertTrue(ok, why)
        self.assertIsNone(accounts.check_code("mperez", self.code("mperez")))
        for name, role, perms, key in (("ana", "admin", [], AKEY), ("luis", "subadmin", ["read", "decide"], LKEY)):
            ok, code = accounts.invite("mperez", name, name, role, perms)
            self.assertTrue(ok, code)
            ok, why, self.secrets[name], _seed = accounts.enroll(name, code, key)
            self.assertTrue(ok, why)
            self.assertIsNone(accounts.check_code(name, self.code(name)))
        config.save_config({**config.load_config_disk(), "protect": {"enabled": True}})

    # ── el gate ──
    def start(self):
        """Arranca el gate: su foto es lo que hay en disco AHORA (leído como lo lee el gate: el cargador estricto, sin tocar
        el disco)."""
        self.k = selfprotect.Keeper(selfprotect.read_config_capped())
        self.k.window_left = 0.0         # sin conjunto en el núcleo: ningún gate anterior le dejó dicho nada
        return self.k

    def ask(self, req, timeout=None, path=None, limit=None):
        """Como selfprotect.ask_gate, con el gate de la prueba atendiendo en otro hilo (cabecera y, si lo pide, cuerpo)."""
        if self.k is None:
            return None
        a, b = socket.socketpair()
        pid = self.pid
        t = threading.Thread(target=lambda: self._serve(b, pid), daemon=True)
        t.start()
        try:
            a.settimeout(10)
            return selfprotect.exchange(a, req, 1 << 24)
        except (OSError, ValueError):
            return None
        finally:
            a.close()
            t.join(10)
            b.close()

    def _serve(self, b, pid):
        with mock.patch.object(selfprotect, "_peer_pid", lambda c: pid), \
                mock.patch.object(selfprotect, "_conn_verified", lambda *a, **k: True):
            self.k._handle(b)

    def day(self, ago=0):
        """El día observado del gate, como lo guarda en los fallos."""
        from arx import throttle
        return throttle._day(self.k._seen_now()[1] - ago * throttle.DAY_S)

    def events(self):
        return [e["action"] for e in self.k.events]

    def watch(self, after=0.0):
        """Un repaso del gate, `after` segundos más tarde."""
        self.k.watch_files(time.monotonic() + after)

    def tampered(self):
        return [e for e in self.k.events if e["action"] == "self_state_tampered"]

    # ── la persona ──
    def code(self, name):
        """El código que su app enseña ahora; cada llamada, 30 s después (un código vale una vez)."""
        self.now += totp.STEP_S
        return code_at(self.secrets[name], self.now)

    def login(self, name, key, perm="decide", action="unblock 203.0.113.9", code=None, signer=None, creds=False):
        def ask(prompt):
            low = prompt.lower()
            if "cuenta" in low:
                return name
            if "código" in low:
                return code if code is not None else self.code(name)
            if not hasattr(ask, "lines"):
                text = self.out.getvalue().rsplit("printf %s '", 1)[1].split("'", 1)[0]
                ask.lines = signer.sign(text).split("\n")
            return ask.lines.pop(0) if ask.lines else ""
        fn = accounts.authorize_creds if creds else accounts.authorize
        with contextlib.redirect_stdout(self.out):
            return fn(perm, action, ask=ask, ask_secret=lambda p: key)

    def as_guardian(self):
        return mock.patch.object(self, "pid", GUARD)

    def from_package(self):
        """Mientras dura, quien pregunta al gate lo hace desde un script del paquete (un hijo de dpkg)."""
        from arx.modules import upgrade_permit
        return mock.patch.object(upgrade_permit, "asking_manager", lambda pid: ("/usr/bin/dpkg", 900))

    # ── los equipos de arx remote ──
    def enrol(self, did, account, **extra):
        """Un equipo en remote.json (el gate lo ve al arrancar: antes de start())."""
        path = config.config_dir() / "remote.json"
        d = config.read_json(path, {}) or {}
        d.setdefault("devices", {})[did] = {"name": "equipo", "type": "ssh-ed25519", "blob": did, "fp": did,
                                            "account": account, "trusted": False, "breakglass": False, **extra}
        config.write_json(path, d)

    def serving(self, did, pid=CLI):
        """Mientras dura, `pid` es la orden que atiende a ese equipo (arx remote serve --device), en su sesión de SSH."""
        argv = ["/usr/bin/env", "python3", "/usr/lib/arx/arx.pyz", "remote", "serve", "--device", did]
        patches = contextlib.ExitStack()
        patches.enter_context(mock.patch.multiple(selfprotect, _arx_argv=lambda p: argv if p == pid else None,
                                                  _in_remote_session=lambda p: p == pid))
        patches.enter_context(mock.patch.object(selfprotect.Keeper, "_peer_is", lambda k, p: p == pid))
        return patches

    def by_hand(self, fn):
        """Un cambio de accounts.json hecho a mano, sin pasar por ninguna cuenta."""
        with mock.patch.dict(accounts._GATE, {"seen": False, "grant": None}), config.locked("accounts"):
            d = accounts.load()
            fn(d)
            accounts._save(d)
