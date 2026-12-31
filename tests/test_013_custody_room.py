"""0.1.3: the room of a folder in custody: its terminal (signals, size, Ctrl-C, the one who leaves, the gate that restarts),
what it may show, what it notes, and the copy that comes out. With real terminals and a real shell."""
import contextlib
import hashlib
import json
import os
import pty
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import custody, custody_cli
from arx.modules import custodyroom as room

SH = "/bin/sh"


class Gate:
    """The gate, seen from a room: what it is told, and what it answers."""

    def __init__(self, give=1 << 20):
        self.near, self.far = socket.socketpair()
        self.said, self.give, self.closed, self.answers = [], give, False, []

    def fileno(self):
        return self.near.fileno()

    def push(self, d):
        self.answers.append(d)
        self.far.send(b"x")

    def say(self, d):
        if self.closed:
            return False
        self.said.append(d)
        if "lease" in d:
            n = min(d["lease"], self.give)
            self.give -= n
            self.push({"lease": n, **({} if n else {"resume_in": 3000})})
        return True

    def lines(self):
        if not self.near.recv(1):
            return None
        return [self.answers.pop(0)]

    def cut(self):
        self.far.close()

    def close(self):
        self.closed = True
        self.near.close()
        self.far.close()


class Shell(unittest.TestCase):
    """A room without a unit: its terminal, its shell and this side of the wire."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dir = os.path.realpath(t.name)
        self.shown, self.notices, self.end, self.pid = bytearray(), [], None, None

    def open(self, script=None, gate=None, again=lambda: None, orphan_s=60.0, size=(24, 80)):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        self.person = room.Wire(b)
        master, slave = os.openpty()
        room.resize(master, size)
        go_r, go_w = os.pipe()
        env = {"PATH": "/usr/bin:/bin", "TERM": "vt100", "PS1": "$ ", "ENV": "/dev/null", "HISTFILE": "/dev/null"}
        self.pid = room.start_shell(go_r, slave, [SH, *(["-c", script] if script else ["-i"])], env, self.dir, None)
        os.close(slave)
        os.close(go_r)
        self.wake_r, self.wake = os.pipe()
        self.addCleanup(os.close, self.wake_r)
        self.addCleanup(os.close, self.wake)
        self.gate = gate or Gate()
        self.addCleanup(self.gate.close)
        self.s = room.Session(master, room.Wire(a), self.gate, -1, self.wake_r, lambda: room.end_of(self.pid), again, orphan_s)

        def run():
            self.s.run()
            room.hang_up(self.s, self.pid, 3.0)
        self.t = threading.Thread(target=run, daemon=True)
        self.t.start()
        self.addCleanup(self.reap)
        os.write(go_w, b"g")
        os.close(go_w)

    def reap(self):
        with contextlib.suppress(OSError):
            os.kill(self.pid, signal.SIGKILL)
        with contextlib.suppress(OSError):
            os.waitpid(self.pid, 0)
        self.t.join(5)

    def until(self, what, timeout=10.0):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if what():
                return
            if select.select([self.person], [], [], 0.05)[0]:
                for kind, data in self.person.frames():
                    if kind == b"D":
                        self.shown += data
                    elif kind == b"N":
                        self.notices.append(json.loads(data))
                    elif kind == b"E":
                        self.end = json.loads(data)
        self.fail(f"did not happen: shown {bytes(self.shown[-300:])!r}, notices {self.notices}, end {self.end}")

    def type(self, text):
        self.person.put(b"D", text)

    def codes(self):
        return [n["code"] for n in self.notices]


class Terminal(Shell):
    def test_lo_que_se_escribe_y_el_codigo_de_salida(self):
        self.open()
        self.type(b"echo $((40+2))\n")
        self.until(lambda: b"42" in self.shown)
        self.type(b"exit 7\n")
        self.until(lambda: self.end)
        self.assertEqual(self.end, {"why": "closed", "code": 7})
        self.t.join(5)
        self.assertFalse(self.t.is_alive())
        done = self.gate.said[-1]
        self.assertEqual(done, {"done": 1, "unused": self.s.meter.credit})

    def test_todo_lo_que_escribio_llega_antes_del_final(self):
        self.open("i=0; while [ $i -lt 3000 ]; do echo linea-$i; i=$((i+1)); done")
        self.until(lambda: self.end)
        self.assertIn(b"linea-2999", self.shown)

    def test_control_c(self):
        self.open()
        self.type(b"sleep 60\n")
        time.sleep(0.5)
        self.type(b"\x03")
        self.type(b"echo vivo-$((1+2))\n")
        self.until(lambda: b"vivo-3" in self.shown)
        self.assertIsNone(self.end)

    def test_el_tamano_de_la_ventana(self):
        # «ready» is said once the trap is over: a shell may drop the same signal arriving while its trap runs
        self.open("trap 'stty size; t=1' WINCH; stty size; while :; do sleep 0.1; "
                  "[ -z \"$t\" ] || { t=; echo ready; }; done", size=(30, 100))
        self.until(lambda: b"30 100" in self.shown)
        self.person.put(b"W", b"[41, 133]")
        self.until(lambda: b"41 133" in self.shown and b"ready" in self.shown)    # it is told, and sees the new one
        for bad in (b"[0, 5]", b"[1]", b"{", b"[99999, 1]", b"null"):       # nothing of this moves it
            self.person.put(b"W", bad)
        self.person.put(b"W", b"[42, 134]")
        self.until(lambda: b"42 134" in self.shown)
        self.assertEqual([w for w in self.shown.split() if w != b"ready"], b"30 100 41 133 42 134".split())

    def test_se_corta_la_conexion(self):
        """SSH is closed: the shell gets its SIGHUP and the room ends."""
        self.open(f"trap 'echo adios > {self.dir}/hup; exit 3' HUP; echo listo; while :; do sleep 0.1; done")
        self.until(lambda: b"listo" in self.shown)
        self.person.close()
        self.t.join(10)
        self.assertFalse(self.t.is_alive())
        self.assertEqual((self.s.stop, self.s.code), ("left", 3))
        self.assertTrue(os.path.exists(self.dir + "/hup"))
        self.assertIn("done", self.gate.said[-1])

    def test_la_para_systemd(self):
        self.open()
        self.type(b"echo a-$((1+1))\n")
        self.until(lambda: b"a-2" in self.shown)
        os.write(self.wake, b"T")
        self.until(lambda: self.end)
        self.assertEqual(self.end["why"], "stopped")

    def test_la_cierra_el_gate(self):
        self.open()
        self.type(b"echo a-$((1+1))\n")
        self.until(lambda: b"a-2" in self.shown)
        self.gate.push({"close": "removed"})
        self.until(lambda: self.end)
        self.assertEqual(self.end["why"], "removed")


class Reinicio(Shell):
    def test_el_gate_vuelve_y_la_sala_sigue(self):
        new = Gate()
        self.addCleanup(new.close)
        self.open(again=lambda: new)
        self.type(b"echo a-$((1+1))\n")
        self.until(lambda: b"a-2" in self.shown)
        self.gate.cut()
        self.until(lambda: "back" in self.codes())
        self.assertEqual(self.codes(), ["alone", "back"])
        self.type(b"echo b-$((1+2))\n")
        self.until(lambda: b"b-3" in self.shown)
        self.assertIs(self.s.gate, new)

    def test_el_gate_no_vuelve_y_se_cierra(self):
        self.open(orphan_s=0.5)
        with mock.patch.object(room, "AGAIN_S", 0.1):
            self.type(b"echo a-$((1+1))\n")
            self.until(lambda: b"a-2" in self.shown)
            self.gate.cut()
            self.until(lambda: self.end)
        self.assertEqual(self.end["why"], "gate")

    def test_sin_gate_solo_ensena_lo_que_ya_tenia(self):
        self.open("while :; do echo 0123456789012345678901234567890; done", Gate(room.LEASE), orphan_s=1.5)
        self.until(lambda: "full" in self.codes())
        self.gate.cut()
        self.until(lambda: self.end)
        self.assertEqual(len(self.shown), room.LEASE)


class Presupuesto(Shell):
    def test_se_para_y_sigue(self):
        self.open("while :; do echo 0123456789012345678901234567890; done", Gate(100_000))
        self.until(lambda: "full" in self.codes())
        self.assertGreater(self.notices[-1]["left"], 2990)
        t = time.monotonic()
        self.until(lambda: time.monotonic() - t > 0.6)
        self.assertEqual(len(self.shown), 100_000)
        self.gate.give = 50_000
        self.s.meter.until = 0.0                    # the next hour
        self.until(lambda: len(self.shown) == 150_000)
        os.write(self.wake, b"T")
        self.until(lambda: self.end)

    def test_quien_no_lee_no_llena_la_memoria(self):
        self.open("while :; do echo 0123456789012345678901234567890; done", Gate(1 << 30))
        time.sleep(0.7)
        self.assertLess(len(self.s.wire.out), 1 << 17)
        os.write(self.wake, b"T")
        self.until(lambda: self.end)

    def test_las_partes(self):
        m = room.Meter()
        m.asked = True
        self.assertTrue(m.paused(0))
        self.assertIsNone(m.granted({"lease": 10}, 0))
        self.assertEqual(m.granted({"lease": 10, "warn": True}, 0), "warn")
        m = room.Meter()
        self.assertEqual(m.granted({"lease": 0, "resume_in": 5}, 10), "full")
        self.assertIsNone(m.granted({"lease": 0, "resume_in": 5}, 11))
        self.assertTrue(m.paused(14))
        self.assertFalse(m.paused(17))
        for bad in (True, -1, 1 << 40, "x", None):
            m = room.Meter()
            m.granted({"lease": bad}, 0)
            self.assertEqual(m.credit, 0)


class Anotado(Shell):
    def test_que_corrio_y_que_se_abrio(self):
        self.open()
        self.s.saw(b"x/usr/bin/gcc\0f/c/a.c\0x/usr/bin/gcc\0f/c/b")
        self.s.saw(b".c\0")
        os.write(self.wake, b"T")
        self.until(lambda: self.end)
        self.t.join(5)
        self.assertIn({"programs": ["/usr/bin/gcc"], "files": ["/c/a.c", "/c/b.c"]}, self.gate.said)

    def test_los_montajes_con_programas(self):
        text = ("22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
                "23 22 0:21 / /proc rw,noexec - proc proc rw\n"
                "24 22 0:22 / /mnt/a\\040b rw - xfs /dev/sdb rw\n"
                "25 22 0:23 / /tmp rw,noexec - tmpfs tmpfs rw\n")
        self.assertEqual(room.mounts(text), ["/", "/mnt/a b"])


class Tramas(unittest.TestCase):
    def test_partidas_y_demasiado_grandes(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        w = room.Wire(a)
        for byte in b"D" + struct.pack(">I", 3) + b"abc" + b"W":
            b.send(bytes([byte]))
        got = []
        while not got:
            got = w.frames()
        self.assertEqual(got, [(b"D", b"abc")])
        b.send(struct.pack(">I", room.FRAME_MAX + 1))
        time.sleep(0.05)
        self.assertEqual(w.frames(), [])
        self.assertTrue(w.gone)

    def test_lo_que_dice_el_terminal(self):
        ok = room.hello(b'{"term": "xterm-256color", "lang": "es_ES.UTF-8", "size": [24, 80]}')
        self.assertEqual(ok, {"term": "xterm-256color", "lang": "es_ES.UTF-8", "size": (24, 80)})
        self.assertEqual(room.hello(b'{"term": "../x", "lang": "a b", "size": "z"}'), {"size": None})
        for bad in (b"", b"[]", b"{", b"\xff"):
            self.assertEqual(room.hello(bad), {"size": None})


class Copia(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dir = os.path.realpath(t.name)
        self.root, self.out = self.dir + "/c", self.dir + "/out"
        os.makedirs(self.root + "/sub")
        os.mkdir(self.out)
        with open(self.root + "/sub/a", "wb") as f:
            f.write(b"hola" * 1000)
        st = os.stat(self.root)
        self.job = {"root": self.root, "path": self.root + "/sub/a", "dev": st.st_dev, "ino": st.st_ino, "uid": os.getuid(),
                    "max": 1 << 20}

    def signed(self):
        r = room.fingerprint(self.job)
        self.assertEqual(r, {"sha256": hashlib.sha256(b"hola" * 1000).hexdigest(), "size": 4000})
        return {**self.job, **r}

    def test_sale_lo_firmado(self):
        r = room.copy_out(self.signed(), self.out)
        self.assertEqual(r, {"out": self.out + "/a"})
        self.assertEqual(os.stat(self.out + "/a").st_mode & 0o777, 0o400)

    def test_si_ha_cambiado_no_queda_nada(self):
        job = self.signed()
        with open(self.root + "/sub/a", "ab") as f:
            f.write(b"!")
        self.assertEqual(room.copy_out(job, self.out), {"error": "changed"})
        self.assertEqual(os.listdir(self.out), [])

    def test_solo_un_fichero_de_dentro(self):
        os.symlink(self.root + "/sub/a", self.root + "/l")
        os.symlink("sub", self.root + "/d")
        os.mkfifo(self.root + "/f")
        for p in ("/l", "/d/a", "/f", "/sub", "/no", "/../c/sub/a", "//sub/a"):
            with self.subTest(p):
                self.assertEqual(room.fingerprint({**self.job, "path": self.root + p}), {"error": "open"})
        self.assertEqual(room.fingerprint({**self.job, "path": "/etc/hosts"}), {"error": "open"})
        for other in ({"ino": 1}, {"dev": self.job["dev"] + 1}):
            self.assertEqual(room.fingerprint({**self.job, **other}), {"error": "away"})
            self.assertEqual(room.copy_out({**self.job, "sha256": "0" * 64, "size": 4000, **other}, self.out), {"error": "away"})
        self.assertEqual(room.fingerprint({**self.job, "max": 10}), {"error": "open"})


CLIENT = """
import os, socket, sys
sys.path.insert(0, sys.argv[2])
os.environ["ARX_LANG"] = "es"
from arx.modules import custody_cli
s = socket.socket(fileno=int(sys.argv[1]))
code = custody_cli.attach(s, 0, 1)
print("SALE", code, flush=True)
"""


class Cliente(unittest.TestCase):
    """`arx custody work`, in a terminal of its own, against the far end of the wire."""

    def start(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.master, slave = pty.openpty()
        self.addCleanup(os.close, self.master)
        room.resize(self.master, (20, 70))
        self.was = termios.tcgetattr(self.master)
        self.p = subprocess.Popen([sys.executable, "-c", CLIENT, str(b.fileno()), os.path.join(os.path.dirname(__file__), "..", "src")],
                                  stdin=slave, stdout=slave, stderr=slave, pass_fds=(b.fileno(),), start_new_session=True,
                                  env={**os.environ, "TERM": "xterm", "LANG": "C.UTF-8"})
        self.addCleanup(self.p.wait)
        self.addCleanup(self.p.kill)
        os.close(slave)
        b.close()
        self.w, self.text, self.got = room.Wire(a), bytearray(), []

    def until(self, what, timeout=20.0):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if (r := what()):
                return r
            for fd in select.select([self.w, self.master] if not self.w.gone else [self.master], [], [], 0.05)[0]:
                if fd is self.w:
                    self.got += self.w.frames()
                else:
                    with contextlib.suppress(OSError):
                        self.text += os.read(self.master, 4096)
        self.fail(f"did not happen: {bytes(self.text)!r} {self.got}")

    def as_before(self):
        flags = termios.ECHO | termios.ICANON | termios.ISIG | termios.IEXTEN
        self.assertEqual(termios.tcgetattr(self.master)[3] & flags, self.was[3] & flags)

    def typed(self):
        return b"".join(d for k, d in self.got if k == b"D")

    def test_de_punta_a_punta(self):
        self.start()
        self.until(lambda: self.got)
        self.assertEqual(self.got[0][0], b"H")
        self.assertEqual(room.hello(self.got[0][1]), {"term": "xterm", "lang": "C.UTF-8", "size": (20, 70)})
        self.w.put(b"N", json.dumps({"code": "open", "id": "abc123", "limits": {"hour": custody.MIB, "day": 1}}).encode())
        self.until(lambda: any(k == b"W" for k, _d in self.got) and b"abc123" in self.text)
        os.write(self.master, b"ls\x03\x1a")                  # Ctrl-C and Ctrl-Z are of the room
        self.until(lambda: self.typed() == b"ls\x03\x1a")
        self.w.put(b"D", b"\x1b[1mhola\xc3\xb1\x1b[0m")
        self.until(lambda: b"\x1b[1mhola\xc3\xb1\x1b[0m" in self.text)
        room.resize(self.master, (33, 99))
        os.kill(self.p.pid, signal.SIGWINCH)
        self.until(lambda: (b"W", b"[33, 99]") in self.got)
        self.w.put(b"N", b'{"code": "full", "left": 1800}')
        self.w.put(b"N", b'{"code": "otra"}')
        self.w.put(b"E", b'{"why": "closed", "code": 5}')
        self.until(lambda: b"SALE 5" in self.text)
        self.as_before()

    def test_no_se_abre(self):
        self.start()
        self.until(lambda: self.got)
        self.w.put(b"E", b'{"why": "start", "detail": "sin sitio"}')
        self.until(lambda: b"SALE 1" in self.text)
        self.assertIn(b"sin sitio", self.text)

    def test_la_sala_desaparece(self):
        self.start()
        self.until(lambda: self.got)
        self.w.put(b"N", b'{"code": "open"}')
        self.until(lambda: any(k == b"W" for k, _d in self.got))
        self.w.close()
        self.w.gone = True
        self.until(lambda: b"SALE 1" in self.text)
        self.as_before()


class Aviso(unittest.TestCase):
    def test_lo_que_se_pide_al_nucleo(self):
        """The kernel refuses the whole call for a flag it does not take there, and their numbers change with the
        architecture: only the ones this Python knows."""
        libc = mock.Mock()
        libc.fanotify_init.return_value = -1
        with mock.patch("ctypes.CDLL", return_value=libc), self.assertRaises(OSError):
            room.listen("/")
        flags = libc.fanotify_init.call_args[0][1]
        self.assertEqual(flags & ~(getattr(os, "O_LARGEFILE", 0) | os.O_CLOEXEC), os.O_RDONLY)

    @unittest.skipUnless(sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0, "root, Linux")
    def test_el_nucleo_lo_acepta(self):
        with tempfile.TemporaryDirectory() as d:
            fd = room.listen(d)
            try:
                with open(os.path.join(d, "a"), "w", encoding="ascii", newline="\n"):
                    pass
                self.assertTrue(select.select([fd], [], [], 5)[0])
            finally:
                os.close(fd)


class Ordenes(unittest.TestCase):
    def test_los_roles_por_defecto(self):
        asked = []
        args = mock.Mock(path="/srv/p", roles="", accounts="")
        photo = {"status": "active", "role": "superadmin"}
        accts = {"sara": photo, "ana": {**photo, "role": "admin"}, "opi": {**photo, "role": "operator"}}
        with mock.patch.object(custody_cli, "_accounts", return_value=accts), \
                mock.patch.object(custody_cli, "_pass", side_effect=lambda perm, act: asked.append(act)), \
                mock.patch("builtins.print"):
            for roles, names, want in (("", "", (["operator", "subadmin"], [])), ("admin", "", (["admin"], [])),
                                       ("", "opi", ([], ["opi"]))):
                args.roles, args.accounts = roles, names
                self.assertEqual(custody_cli._add(args), 1)
                self.assertEqual(asked.pop(), custody.action("add", "/srv/p", *want))

    def test_la_ruta_que_toca(self):
        roots = [{"id": 1, "path": "/a"}, {"id": 2, "path": "/b/c"}]
        self.assertEqual(custody_cli._which("/b/c/d", roots), "/b/c")
        self.assertEqual(custody_cli._which("/b/cd", roots), "/b/cd")           # the gate says it is not in custody
        self.assertIsNone(custody_cli._which(None, roots))
        self.assertEqual(custody_cli._which(None, roots[:1]), "/a")

    def test_cifrado(self):
        with tempfile.TemporaryDirectory() as d:
            st = os.stat(d)
            name = f"{os.major(st.st_dev)}:{os.minor(st.st_dev)}"
            os.makedirs(f"{d}/sys/{name}/dm")
            with open(f"{d}/sys/{name}/dm/uuid", "w", encoding="ascii", newline="\n") as f:
                f.write("CRYPT-LUKS2-x\n")
            self.assertTrue(custody_cli._encrypted(d, d + "/sys"))
            with open(f"{d}/sys/{name}/dm/uuid", "w", encoding="ascii", newline="\n") as f:
                f.write("LVM-x\n")
            self.assertFalse(custody_cli._encrypted(d, d + "/sys"))
            self.assertIsNone(custody_cli._encrypted(d, d + "/nada"))


if __name__ == "__main__":
    unittest.main()
