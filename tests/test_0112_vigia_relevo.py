"""0.1.2 · bajada: el relevo del vigía del DNS (un vigía que negó su parada no deja la unidad incoherente).

Si el vigía niega su parada (sin el aval del gate) queda vivo en su cgroup con la unidad «failed»: systemd no puede
matarlo (lo guarda el núcleo). Desde el prerm que falló, o desde el guardián al verlo, reset-failed y start: la instancia
nueva no encuentra libre el cerrojo y pide el relevo; el viejo comprueba que quien lo pide es el vigía de Arx que systemd
tiene ahora por la unidad, suelta el grupo con lo visto guardado, y se va cuando el nuevo dice que escucha. Si el nuevo
se corta antes de escuchar, el viejo vuelve a escuchar; si llegó a escuchar sin decirlo, el que sobra es el viejo.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
sys.path.insert(0, HERE)

from arx.modules import dnsearly, selfprotect  # noqa: E402


class _Pair(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="arxho")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.arx = True
        p = mock.patch.object(dnsearly, "is_dns_watch", lambda pid, main=False: self.arx)
        p.start()
        self.addCleanup(p.stop)
        if not hasattr(dnsearly.socket, "SO_PEERCRED"):   # en el Mac no se lee quién está al otro lado: los dos, este
            p = mock.patch.object(dnsearly, "_peer_pid", lambda conn: os.getpid())
            p.start()
            self.addCleanup(p.stop)
        self.old = dnsearly.Handover(self.d)
        self.assertTrue(self.old.lock())
        self.addCleanup(self.old.close)
        self.events = []

    def old_gives(self, rebind_ok=True):
        """El viejo, en otro hilo: espera a que le pidan el relevo y lo da."""
        out = {}

        def run():
            self.assertTrue(self.old.asked.wait(5))
            out["left"] = self.old.give(lambda: self.events.append("released"),
                                        lambda: self.events.append("rebound") or rebind_ok)
        t = threading.Thread(target=run, daemon=True)
        t.start()
        return t, out


class TheLock(_Pair):
    def test_one_holds_it_and_a_second_does_not(self):
        other = dnsearly.Handover(self.d)
        self.assertFalse(other.lock())
        self.old.close()                          # el flock se suelta al cerrar (o al morir el proceso)
        self.assertTrue(other.lock())
        other.close()

    def test_it_tells_a_lock_someone_holds_from_one_it_cannot_take(self):
        import errno
        other = dnsearly.Handover(self.d)
        self.assertFalse(other.lock())
        self.assertTrue(other.held)
        with mock.patch.object(dnsearly.os, "open", side_effect=OSError(errno.EROFS, "the disk is at rest")):
            self.assertFalse(other.lock())
        self.assertFalse(other.held)
        self.assertIn("at rest", other.why)

    def test_it_waits_only_for_a_lock_someone_holds(self):
        import errno
        other = dnsearly.Handover(self.d)
        slept = []
        with mock.patch.object(dnsearly.os, "open", side_effect=OSError(errno.EROFS, "the disk is at rest")), \
                mock.patch.object(dnsearly.time, "sleep", slept.append):
            self.assertFalse(other.lock_wait())
        self.assertEqual(slept, [])

    def test_while_it_waits_systemd_hears_from_it(self):
        other = dnsearly.Handover(self.d)
        steps = []
        with mock.patch.dict(dnsearly._loading, {"told": False}), \
                mock.patch.object(dnsearly, "_loading_step", lambda: steps.append(1)), \
                mock.patch.object(dnsearly.time, "sleep", lambda s: None):
            self.assertFalse(other.lock_wait(0.5))
        self.assertTrue(steps)

    def test_a_new_name_each_start_written_only_for_root(self):
        import stat
        first = self.old.addr
        self.old.close()
        again = dnsearly.Handover(self.d)
        self.assertTrue(again.lock())
        self.addCleanup(again.close)
        self.assertNotEqual(again.addr, first)                       # nadie puede tenerlo de antemano
        mode = os.stat(os.path.join(self.d, dnsearly.HANDOVER_FILE)).st_mode
        self.assertEqual(stat.S_IMODE(mode), 0o600)

    def test_a_name_held_by_someone_else_is_not_followed(self):
        import json
        path = os.path.join(self.d, dnsearly.HANDOVER_FILE)
        with open(path) as f:
            token = json.load(f)["token"]
        with open(path, "w") as f:
            f.write(json.dumps({"pid": os.getpid() + 1, "token": token}))
        self.assertIsNone(dnsearly.Handover(self.d).take())            # quien escucha no es quien dice el fichero


class TheHandover(_Pair):
    def test_with_both_groups_the_new_one_listens_before_the_old_one_lets_go(self):
        t, out = self.old_gives()
        took = dnsearly.Handover(self.d).take()
        self.assertIsNotNone(took)
        self.assertEqual(self.events, [])                  # el viejo, listo y aún escuchando
        took.sendall(b"bound\n")                          # el nuevo ya escucha en el otro grupo
        self.assertTrue(dnsearly._line(took).startswith(b"released"))
        took.close()
        t.join(5)
        self.assertTrue(out["left"])
        self.assertEqual(self.events, ["released"])

    def test_a_cut_before_the_new_one_listens_leaves_the_old_one_listening(self):
        t, out = self.old_gives()
        took = dnsearly.Handover(self.d).take()
        took.close()                                       # el nuevo muere antes de escuchar: nada se soltó
        t.join(5)
        self.assertFalse(out["left"])
        self.assertEqual(self.events, [])
        self.assertFalse(self.old.asked.is_set())          # y puede volver a darlo

    def test_with_one_group_the_old_one_lets_go_first(self):
        t, out = self.old_gives()
        took = dnsearly.Handover(self.d).take()
        took.sendall(b"release\n")
        self.assertTrue(dnsearly._line(took).startswith(b"released"))
        took.sendall(b"bound\n")
        took.close()
        t.join(5)
        self.assertTrue(out["left"])
        self.assertEqual(self.events, ["released"])

    def test_with_one_group_a_cut_after_the_release_brings_the_old_one_back(self):
        t, out = self.old_gives()
        took = dnsearly.Handover(self.d).take()
        took.sendall(b"release\n")
        dnsearly._line(took)
        took.close()                                       # el nuevo muere sin llegar a escuchar
        t.join(5)
        self.assertFalse(out["left"])
        self.assertEqual(self.events, ["released", "rebound"])

    def test_with_one_group_a_cut_after_the_new_one_listens_without_saying_so(self):
        t, out = self.old_gives(rebind_ok=False)           # el grupo ya es del nuevo: el viejo no lo recupera
        took = dnsearly.Handover(self.d).take()
        took.sendall(b"release\n")
        dnsearly._line(took)
        took.close()
        t.join(5)
        self.assertTrue(out["left"])                       # el que sobra es el viejo

    def test_the_old_one_gives_it_only_to_arxs_dns_watch(self):
        with mock.patch.object(dnsearly, "is_dns_watch", lambda pid, main=False: not main):
            self.assertIsNone(dnsearly.Handover(self.d).take())
        self.assertFalse(self.old.asked.is_set())
        self.assertEqual(len(self.old.refused), 1)

    def test_one_that_fails_does_not_leave_the_next_without_it(self):
        broken = [True]

        def who(pid, main=False):
            if main and broken:
                broken.pop()
                raise ValueError("una lectura rota")
            return True
        with mock.patch.object(dnsearly, "is_dns_watch", who), mock.patch.object(dnsearly, "HANDOVER_RETRY_S", 0.01), \
                mock.patch.object(dnsearly.vitals, "counted") as counted:
            self.assertIsNone(dnsearly.Handover(self.d).take())
            t, out = self.old_gives()
            took = dnsearly.Handover(self.d).take()
            took.sendall(b"bound\n")
            self.assertTrue(dnsearly._line(took).startswith(b"released"))
            t.join(5)
        self.assertTrue(out["left"])
        self.assertEqual([c.args[0] for c in counted.call_args_list], ["dnsearly.handover"])

    def test_another_program_that_connects_and_says_nothing_is_not_waited_for(self):
        import socket
        import time
        with mock.patch.object(dnsearly, "is_dns_watch", lambda pid, main=False: not main):
            quiet = [socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) for _ in range(20)]
            began = time.monotonic()
            for s in quiet:
                s.settimeout(5)
                s.connect(self.old.addr)
                self.assertEqual(s.recv(1), b"")             # se le corta al momento
                s.close()
        self.assertLess(time.monotonic() - began, dnsearly.HANDOVER_WAIT_S / 2)
        self.assertEqual(len(self.old.refused), 16)

    def test_the_new_one_asks_only_arxs_dns_watch(self):
        self.arx = False
        new = dnsearly.Handover(self.d)
        self.assertIsNone(new.take())
        self.assertEqual(len(new.refused), 1)
        self.assertFalse(self.old.asked.is_set())


class TheNewOneTakesOver(unittest.TestCase):
    """_take_over: con las reglas en los dos grupos escucha en el libre y después pide que suelte el viejo; si no, le pide
    antes que lo suelte. El grupo pasa a un estado leído otra vez (lo que el viejo guardó al soltarlo)."""

    class W:
        made = []

        def __init__(self):
            self.sock = self.group = self.changes = None
            self.retry_at = 0.0
            self.binds = []
            TheNewOneTakesOver.W.made.append(self)

        def bind(self, groups=(dnsearly.GROUP,)):
            self.binds.append(groups)
            self.sock, self.group, self.changes = object(), groups[-1], "changes"
            return True

    def run_take(self, dual, answers):
        import socket
        a, b = socket.socketpair()
        self.W.made = []
        seen = []

        def peer():
            for ans in answers:
                seen.append(dnsearly._line(b))
                b.sendall(ans)
            seen.append(dnsearly._line(b))
            b.close()
        t = threading.Thread(target=peer, daemon=True)
        t.start()
        with mock.patch.object(dnsearly, "rules_dual", lambda: dual), mock.patch.object(dnsearly, "Watch", self.W):
            first = self.W()
            got = dnsearly._take_over(first, a)
        t.join(5)
        return first, got, seen

    def test_with_both_groups(self):
        first, got, seen = self.run_take(True, [b"released\n"])
        self.assertEqual(first.binds, [dnsearly.GROUPS])
        self.assertEqual(seen[0], b"bound\n")
        self.assertIsNot(got, first)                       # el estado, leído otra vez
        self.assertEqual((got.group, got.changes), (dnsearly.GROUPS[-1], "changes"))

    def test_with_one_group(self):
        first, got, seen = self.run_take(False, [b"released\n"])
        self.assertEqual(seen[:2], [b"release\n", b"bound\n"])
        self.assertEqual(first.binds, [dnsearly.GROUPS])


class TheRulesLogToBothGroups(unittest.TestCase):
    """El nuevo solo escucha en el otro grupo si las reglas, vistas desde el núcleo, registran en los dos (cada regla
    lleva su prefijo una vez por grupo); con las de antes (un grupo) el viejo suelta primero."""

    def dump(self, per_rule):
        def req(msg, attrs, dump=False):
            needle = (dnsearly.PREFIX if b"input" in attrs else dnsearly.PREFIX_Q).encode() + b"\0"
            return [(dnsearly.NFT_MSG_NEWRULE, b"x" + needle * per_rule) for _ in range(2)]
        return req

    def test_both(self):
        with mock.patch.object(dnsearly, "_nft_request", self.dump(2)):
            self.assertTrue(dnsearly.rules_dual())

    def test_the_rules_of_before(self):
        with mock.patch.object(dnsearly, "_nft_request", self.dump(1)):
            self.assertFalse(dnsearly.rules_dual())

    def test_unreadable(self):
        with mock.patch.object(dnsearly, "_nft_request", lambda *a, **k: -1):
            self.assertFalse(dnsearly.rules_dual())


class WhoIsTheDNSWatch(unittest.TestCase):
    def test_arxs_program_in_its_unit_and_the_one_systemd_started(self):
        cg = "/system.slice/arx-dnsearly.service"
        with mock.patch.object(selfprotect, "_arx_argv", lambda pid: ["python3", "arx.pyz", "service", "dns-watch"]), \
                mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: cg), \
                mock.patch.object(selfprotect, "systemd_unit_cgroup", lambda unit: cg), \
                mock.patch.object(selfprotect, "_systemd_main", lambda unit: 42):
            self.assertTrue(dnsearly.is_dns_watch(42, main=True))
            self.assertTrue(dnsearly.is_dns_watch(7))
            self.assertFalse(dnsearly.is_dns_watch(7, main=True))
        with mock.patch.object(selfprotect, "_arx_argv", lambda pid: ["python3", "arx.pyz", "guard"]):
            self.assertFalse(dnsearly.is_dns_watch(42))
        with mock.patch.object(selfprotect, "_arx_argv", lambda pid: ["python3", "arx.pyz", "service", "dns-watch"]), \
                mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: "/user.slice/x.scope"), \
                mock.patch.object(selfprotect, "systemd_unit_cgroup", lambda unit: cg):
            self.assertFalse(dnsearly.is_dns_watch(42))


class TheGuardianHealsAFailedUnitWithItsProcessAlive(unittest.TestCase):
    def heal(self, state, members):
        runs = []
        dnsearly._healed["at"] = float("-inf")
        with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {"ActiveState": state}), \
                mock.patch.object(selfprotect, "_cgroup_members", lambda unit: members):
            done = dnsearly.heal_failed(now=1000.0, run=lambda args, **kw: runs.append(args))
        return done, runs

    def test_failed_with_its_process_alive(self):
        done, runs = self.heal("failed", [1484])
        self.assertTrue(done)
        self.assertEqual(runs, [["systemctl", "reset-failed", dnsearly.UNIT],
                                ["systemctl", "start", "--no-block", dnsearly.UNIT]])

    def test_nothing_otherwise(self):
        self.assertEqual(self.heal("failed", []), (False, []))
        self.assertEqual(self.heal("active", [1484]), (False, []))

    def test_at_most_once_a_minute(self):
        self.heal("failed", [1484])
        with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {"ActiveState": "failed"}), \
                mock.patch.object(selfprotect, "_cgroup_members", lambda unit: [1484]):
            self.assertFalse(dnsearly.heal_failed(now=1030.0, run=lambda *a, **k: None))


if __name__ == "__main__":
    unittest.main()
