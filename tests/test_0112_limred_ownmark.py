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

from arx.modules import ownmark, response, selfnet  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)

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
        """En un cgroup propio, con el programa de ownmark: un socket de Arx sale con su marca y habla en los dos sentidos;
        uno que se pone la misma marca sin que Arx lo haya apuntado no sale."""
        srv = socket.socket()                     # el otro extremo, de fuera de ese cgroup
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        self.addCleanup(srv.close)
        with open("/proc/self/cgroup", encoding="utf-8", newline="\n") as f:
            was = next(ln for ln in f if ln.startswith("0::")).rstrip("\n")[3:]
        hybrid = "/sys/fs/cgroup/unified"
        if os.path.isdir(hybrid):                 # cgroup2, en un árbol híbrido
            there = mock.patch.object(ownmark, "CGROUP_FS", hybrid)
            there.start()
            self.addCleanup(there.stop)
        cg = tempfile.mkdtemp(prefix="arx-marca-", dir=ownmark.CGROUP_FS)
        self.addCleanup(os.rmdir, cg)

        def move(to):
            with open(os.path.join(to, "cgroup.procs"), "w", encoding="ascii") as f:
                f.write(str(os.getpid()))
        state = mock.patch.dict(ownmark._state, {"live": None, "ran": False, "why": None, "earlier": [], "seen": {}})
        state.start()
        self.addCleanup(state.stop)
        self.addCleanup(ownmark.stop)
        self.addCleanup(move, os.path.join(ownmark.CGROUP_FS, was.lstrip("/")))
        move(cg)
        self.assertTrue(ownmark.start(os.path.basename(cg), selfnet.OWN_MARK), ownmark.status())
        self.assertTrue(ownmark.settle(), ownmark.status())
        with socket.socket() as c:                # sin pasar por Arx, con la misma marca
            c.setsockopt(socket.SOL_SOCKET, selfnet.SO_MARK, selfnet.OWN_MARK)
            c.settimeout(0.7)
            with self.assertRaises(OSError):
                c.connect(srv.getsockname())
        self.assertGreater(ownmark.new_drops(), 0)
        selfnet.mark_own_sockets(force=True)
        c = socket.create_connection(srv.getsockname(), timeout=5)
        self.addCleanup(c.close)
        self.assertEqual(c.getsockopt(socket.SOL_SOCKET, selfnet.SO_MARK), selfnet.OWN_MARK)
        peer, _addr = srv.accept()
        self.addCleanup(peer.close)
        c.sendall(b"ida")
        self.assertEqual(peer.recv(8), b"ida")
        peer.sendall(b"vuelta")
        self.assertEqual(c.recv(8), b"vuelta")


class TheTableAcceptsArxFirst(unittest.TestCase):
    """Revisión #1: la marca sola no basta (CAP_NET_RAW la pone desde 5.17): marca Y cgroup del servicio de Arx, en
    cabeza, repuesta en cada arranque por su handle."""
    CG = "system.slice/arx.service"
    MARK = f"0x{selfnet.OWN_MARK:08x}"

    def test_the_exemption_needs_the_mark_and_arx_cgroup(self):
        cmds = [" ".join(c) for c in selfnet.mark_rules("table inet arx {\n}\n", self.CG)]
        for chain in ("output", "input"):         # y la pone en el paquete, que es lo que mira ownmark
            self.assertIn(f'nft insert rule inet arx {chain} socket cgroupv2 level 2 "{self.CG}" socket mark {self.MARK} '
                          f"meta mark set {self.MARK} accept", cmds)

    def test_the_rule_of_an_earlier_version_is_replaced(self):
        old = f'socket cgroupv2 level 2 "{self.CG}" socket mark {self.MARK} accept'
        handled = (" chain input {\n  " + old + " # handle 7\n }\n chain output {\n  " + old + " # handle 8\n }\n")
        cmds = [" ".join(c) for c in selfnet.mark_rules(handled, self.CG, handled)]
        self.assertEqual([c for c in cmds if "delete" in c], ["nft delete rule inet arx output handle 8",
                                                              "nft delete rule inet arx input handle 7"])
        self.assertEqual(sum(f"meta mark set {self.MARK} accept" in c for c in cmds), 2)
        new = handled.replace(" accept", f" meta mark set {self.MARK} accept")
        self.assertEqual(selfnet.mark_rules(new, self.CG, new), [])

    def test_without_its_own_cgroup_there_is_no_exemption(self):
        handled = (" chain input {\n  socket mark " + self.MARK + " accept # handle 7\n }\n"
                   " chain output {\n  socket mark " + self.MARK + " meta mark set " + self.MARK +
                   " accept # handle 8\n }\n")
        cmds = [" ".join(c) for c in selfnet.mark_rules(handled, None, handled)]
        self.assertEqual(sorted(cmds), ["nft delete rule inet arx input handle 7",
                                        "nft delete rule inet arx output handle 8"])   # la de antes, sin cgroup, fuera

    def test_it_must_be_the_first_rule_and_is_renewed_on_each_start(self):
        rule_in = rule_out = \
            f'socket cgroupv2 level 2 "{self.CG}" socket mark {self.MARK} meta mark set {self.MARK} accept'
        handled = (" chain input {\n  ip saddr @crowdsec drop # handle 3\n  " + rule_in + " # handle 7\n }\n"
                   " chain output {\n  " + rule_out + " # handle 8\n }\n")
        cmds = [" ".join(c) for c in selfnet.mark_rules(handled, self.CG, handled)]
        self.assertIn("nft delete rule inet arx input handle 7", cmds)        # CrowdSec quedó delante
        self.assertTrue(any(c.startswith("nft insert rule inet arx input") for c in cmds))
        self.assertFalse(any("output" in c for c in cmds))                   # la de salida sí está en cabeza
        fresh = [" ".join(c) for c in selfnet.mark_rules(handled, self.CG, handled, fresh=True)]
        self.assertIn("nft delete rule inet arx output handle 8", fresh)     # otro arranque: otro id de cgroup

    def test_its_own_cgroup(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "cg")
        for text, want in (("0::/system.slice/arx.service\n", "system.slice/arx.service"),
                           ("0::/user.slice/user-1000.slice/session-3.scope\n", None),     # a mano, en una sesión
                           ("12:pids:/system.slice/arx.service\n0::/\n", None)):          # sistema híbrido
            with open(p, "w") as f:
                f.write(text)
            self.assertEqual(selfnet.own_cgroup(p), want, text)

    def test_the_scoped_c2_cut_has_its_set_and_rules(self):
        calls, test = [], self

        def fake_run(argv, **kw):
            calls.append(" ".join(argv))

            class R:
                stderr, returncode = "", (1 if argv[:3] == ["nft", "-t", "list"] else 0)
                stdout = ""
            return R()
        _isolate(self)
        with mock.patch.object(response.subprocess, "run", fake_run):
            response._nft_setup()
        self.assertTrue(any("c2u_out4" in c and "add set" in c for c in calls))
        self.assertTrue(any("output meta skuid . ip daddr . tcp dport @c2u_out4" in c and "drop" in c for c in calls))
        self.assertTrue(any("input ip saddr . tcp sport @c2u_peer4 ct mark" in c and "drop" in c for c in calls), calls)
        del test


@_fakeproc.isolated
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
        self.assertEqual(self.puts, [("c2u_out4", f"1002 . {C2} . 443"), ("c2u_peer4", f"{C2} . 443")], out)

    def test_an_arx_destination_is_cut_only_for_the_actor(self):
        with mock.patch.object(selfnet, "untouchable", lambda ip, min_seen=1: "a destination Arx itself needs"), \
                mock.patch.object(selfnet, "arx_destination", lambda ip: True):
            response.cut_c2(C2, 443, "web", ttl_min=None, uid=1002, pids=[777], proven=True)
        self.assertEqual(self.puts, [("c2u_out4", f"1002 . {C2} . 443"), ("c2u_peer4", f"{C2} . 443")])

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

    def test_a_foreign_socket_with_arx_mark_is_reported(self):
        from arx.modules import flowwatch
        flowwatch._foreign_marks.clear()
        with mock.patch.object(flowwatch, "_owner_pid", lambda inode, proc="/proc": None):
            flowwatch.note([{"cookie": 1, "uid": 65534, "dst": C2, "dport": 443, "sport": 41000, "inode": 99,
                             "mark": selfnet.OWN_MARK, "data_segs_out": 1, "bytes_acked": 1}], 1000.0, listening=set())
            (f,) = flowwatch.foreign_mark_findings(1000.0)
        self.assertEqual((f["kind"], f["sev"]), ("own_mark_foreign", "high"))
        self.assertEqual(flowwatch._flows, {})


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



class CrowdSecGoesBehindArx(unittest.TestCase):
    """Revisión #13: CrowdSec insertaba sus drops en cabeza, delante de la exención de Arx."""

    def _run(self, listing):
        from arx.modules import crowdsec
        sent = []

        def fake_run(argv, **kw):
            class R:
                returncode, stderr, stdout = 0, "", listing
            return R()
        with mock.patch.object(crowdsec.subprocess, "run", fake_run), \
                mock.patch.object(response, "_nft_setup", lambda: True), \
                mock.patch.object(crowdsec, "_nft", lambda script: sent.append(script) or True):
            self.assertTrue(crowdsec.ensure_sets())
        return sent[0]

    def test_its_drops_go_right_after_the_exemption(self):
        for own in ("", "meta mark set 0x000030a5 "):         # la de antes y la de ahora
            listing = ('table inet arx { # handle 1\n\tchain input { # handle 2\n'
                       f'\t\tsocket cgroupv2 level 2 "system.slice/arx.service" socket mark 0x000030a5 {own}accept # handle 7\n'
                       '\t\tip saddr @block_ipv4 drop # handle 9\n\t}\n\tchain forward { # handle 3\n\t}\n}\n')
            script = self._run(listing)
            self.assertIn("add rule inet arx input position 7 ip saddr @cs_block4 drop", script)
            self.assertIn("add rule inet arx input position 7 ip6 saddr @cs_block6 drop", script)
            self.assertIn("insert rule inet arx forward ip saddr @cs_block4 drop", script)   # sin exención: en cabeza

    def test_without_the_exemption_at_the_head(self):
        script = self._run("table inet arx {\n\tchain input {\n\t}\n\tchain forward {\n\t}\n}\n")
        self.assertIn("insert rule inet arx input ip saddr @cs_block4 drop", script)


if __name__ == "__main__":
    unittest.main()
