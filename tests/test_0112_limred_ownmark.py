"""0.1.2 · lim-red, L2-6 y L2-7: los canales del propio Arx no dependen de qué IP corta Arx.

Antes: un C2 o el origen de una intrusión que compartían IP anycast con Telegram, el proveedor de IA o una CDN dejaban
a Arx sin ese canal (o el corte no se hacía), y sin DNS (8 s en la primera decisión) solo eran intocables las IP propias.
Ahora los sockets del guardián llevan una marca (SO_MARK, solo la pone quien tiene CAP_NET_ADMIN) y las cadenas de Arx
aceptan primero lo marcado (salida `meta mark`, entrada `socket mark`), antes de cualquier bloqueo; y el corte de un C2
que comparte destino con otra cuenta se hace solo para la cuenta del actor."""
import os
import shutil
import socket
import sys
import tempfile
import threading
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

from arx.modules import response, selfnet  # noqa: E402

C2 = "149.154.167.220"   # una IP de la API de Telegram: un C2 por bot de Telegram comparte destino con Arx


def _isolate(test):
    d = tempfile.mkdtemp()
    test.addCleanup(shutil.rmtree, d, True)
    env = {k: os.environ.get(k) for k in ("ARX_STATE_DIR", "ARX_CONFIG_DIR")}
    os.environ["ARX_STATE_DIR"] = os.path.join(d, "state")
    os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "config")

    def restore():
        for k, v in env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    test.addCleanup(restore)
    return d


class OwnSocketsAreMarked(unittest.TestCase):
    def setUp(self):
        self.addCleanup(selfnet.unmark_own_sockets)

    def test_every_inet_socket_of_arx_is_marked_before_it_connects(self):
        seen = []
        with mock.patch.object(selfnet, "_set_mark", lambda s: seen.append(s.family)):
            selfnet.mark_own_sockets(force=True)
            srv = socket.socket()
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            self.addCleanup(srv.close)
            c = socket.create_connection(srv.getsockname(), timeout=2)
            c.close()
            u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                u.connect("/nonexistent/arx.sock")
            except OSError:
                pass
            u.close()
        self.assertEqual(seen, [socket.AF_INET])

    def test_the_mark_does_not_collide_with_kube_cilium_calico_tailscale(self):
        m = selfnet.OWN_MARK
        self.assertEqual(m & 0xC000, 0)        # kube-proxy y flannel: 0x4000 masquerade, 0x8000 drop
        self.assertEqual(m & 0x0F00, 0)        # Cilium
        self.assertEqual(m & 0xFFFF0000, 0)    # Calico (0xffff0000) y Tailscale (0xff0000)
        self.assertNotEqual(m, 0xCA6C)         # wg-quick
        self.assertNotEqual(m, 0x539)          # Istio

    @unittest.skipUnless(sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0, "root")
    def test_the_kernel_keeps_the_mark_on_the_socket(self):
        selfnet.mark_own_sockets(force=True)
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        self.addCleanup(srv.close)
        c = socket.create_connection(srv.getsockname(), timeout=2)
        self.addCleanup(c.close)
        self.assertEqual(c.getsockopt(socket.SOL_SOCKET, selfnet.SO_MARK), selfnet.OWN_MARK)


class TheTableAcceptsArxFirst(unittest.TestCase):
    def setUp(self):
        _isolate(self)
        self.calls, self.listing = [], None
        test = self

        def fake_run(argv, **kw):
            test.calls.append(" ".join(argv))

            class R:
                stderr = ""
                table = argv[:3] == ["nft", "list", "table"] or argv[:4] == ["nft", "-t", "list", "table"]
                stdout = (test.listing or "") if table else ""
                returncode = (0 if test.listing else 1) if table else 0
            return R()
        p = mock.patch.object(response.subprocess, "run", fake_run)
        p.start()
        self.addCleanup(p.stop)

    def test_the_accept_goes_at_the_head_of_input_and_output(self):
        self.assertTrue(response._nft_setup())
        mark = f"0x{selfnet.OWN_MARK:08x}"
        out = [c for c in self.calls if f"meta mark {mark} accept" in c]
        inp = [c for c in self.calls if f"socket mark {mark} accept" in c]
        self.assertTrue(out and out[0].startswith("nft insert rule inet arx output"), self.calls)
        self.assertTrue(inp and inp[0].startswith("nft insert rule inet arx input"), self.calls)
        # antes que cualquier bloqueo: la regla del set de bloqueos va después en la misma tanda
        i_acc = self.calls.index(inp[0])
        i_blk = next(i for i, c in enumerate(self.calls) if "input ip saddr @block_ipv4 drop" in c)
        self.assertLess(i_blk, i_acc)   # «insert» la pone en cabeza aunque se ejecute después de los «add»

    def test_not_twice(self):
        mark = f"0x{selfnet.OWN_MARK:08x}"
        self.listing = ("table inet arx {\n chain input {\n  socket mark " + mark + " accept\n }\n"
                        " chain output {\n  meta mark " + mark + " accept\n }\n}\n")
        response._nft_setup()
        self.assertFalse(any("insert rule" in c and "mark" in c for c in self.calls))

    def test_the_scoped_c2_cut_has_its_set_and_rules(self):
        response._nft_setup()
        self.assertTrue(any("c2u_out4" in c and "add set" in c for c in self.calls))
        self.assertTrue(any("output meta skuid . ip daddr . tcp dport @c2u_out4" in c and "drop" in c
                            for c in self.calls))
        self.assertTrue(any("input ct mark" in c and "drop" in c for c in self.calls))


class ScopedC2Cut(unittest.TestCase):
    def setUp(self):
        _isolate(self)
        self.puts = []
        for obj, name, value in (
                (response, "_nft_available", lambda: True), (response, "_nft_setup", lambda: True),
                (response, "_nft_put", lambda n, e, t: (self.puts.append((n, e)) or
                                                       type("R", (), {"returncode": 0, "stderr": ""})())),
                (response, "register_block", lambda *a, **k: None), (response, "record", lambda *a, **k: None),
                (response, "_never_block_ips", lambda: set())):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.flows = []
        p = mock.patch.object(response.recon, "connection_owners", lambda *a, **k: self.flows)
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(response, "_proc_uid", lambda pid: {501: 1001, 502: 1002}.get(pid))
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(response, "_unit_name", lambda pid: None)
        p.start()
        self.addCleanup(p.stop)

    def test_shared_with_another_account_is_cut_only_for_the_actor(self):
        # otra cuenta (1001) habla ahora con ese destino: antes, «no se corta»; ahora, solo para la del actor (1002)
        self.flows = [{"state": "ESTABLISHED", "remote_ip": C2, "remote_port": 443, "pid": 501, "inode": "9"}]
        out = response.cut_c2(C2, 443, "web", ttl_min=None, uid=1002, pids=[777], proven=True)
        self.assertEqual(self.puts, [("c2u_out4", f"1002 . {C2} . 443")], out)

    def test_an_arx_destination_is_cut_only_for_the_actor(self):
        with mock.patch.object(selfnet, "untouchable", lambda ip, min_seen=1: "a destination Arx itself needs"), \
                mock.patch.object(selfnet, "arx_destination", lambda ip: True):
            response.cut_c2(C2, 443, "web", ttl_min=None, uid=1002, pids=[777], proven=True)
        self.assertEqual(self.puts, [("c2u_out4", f"1002 . {C2} . 443")])

    def test_a_resolver_or_gateway_is_never_cut(self):
        with mock.patch.object(selfnet, "untouchable", lambda ip, min_seen=1: "a DNS resolver of this host"), \
                mock.patch.object(selfnet, "arx_destination", lambda ip: False):
            response.cut_c2(C2, 443, "web", ttl_min=None, uid=1002, pids=[777], proven=True)
        self.assertEqual(self.puts, [])

    def test_shared_with_the_same_account_is_not_cut(self):
        # el mismo uid en otra parte (el servicio de esa cuenta antes del ataque): cortar por cuenta lo cortaría también
        self.flows = [{"state": "ESTABLISHED", "remote_ip": C2, "remote_port": 443, "pid": 502, "inode": "9"}]
        with mock.patch.object(response, "_unit_name", lambda pid: "php-fpm.service"):
            response.cut_c2(C2, 443, "web", ttl_min=None, uid=1002, pids=[777], proven=False)
        self.assertEqual(self.puts, [])

    def test_root_is_never_scoped(self):
        self.flows = [{"state": "ESTABLISHED", "remote_ip": C2, "remote_port": 443, "pid": 501, "inode": "9"}]
        response.cut_c2(C2, 443, "root", ttl_min=None, uid=0, pids=[777], proven=True)
        self.assertEqual(self.puts, [])

    def test_the_scoped_cut_has_its_revert_and_renewal(self):
        rv = {"tool": "nft_c2u", "ip": C2, "port": 443, "uid": 1002}
        self.assertEqual(response._revert_argv(rv),
                         ["nft", "delete", "element", "inet", "arx", "c2u_out4", f"{{ 1002 . {C2} . 443 }}"])
        self.assertEqual(response._NFT_ELEMENT["nft_c2u"](rv), ("c2u_out4", f"1002 . {C2} . 443"))
        self.assertTrue(response._never_lift({"revert": rv}))


class Concurrency(unittest.TestCase):
    def test_marking_is_idempotent_and_thread_safe(self):
        self.addCleanup(selfnet.unmark_own_sockets)
        ts = [threading.Thread(target=selfnet.mark_own_sockets, kwargs={"force": True}) for _ in range(8)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertTrue(getattr(socket.socket.connect, "_arx_marked", False))
        self.assertFalse(getattr(getattr(socket.socket.connect, "__wrapped__", None), "_arx_marked", False))


if __name__ == "__main__":
    unittest.main()
