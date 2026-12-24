"""0.1.2 · egreso: lo que se quita de lo permitido a un servicio deja de estarlo ya, también lo que tuviera abierto."""
import errno
import ipaddress
import os
import shutil
import socket
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import cutchain, flowwatch, integrity, nftnl, profile, response, tablewatch  # noqa: E402

WEB = "system.slice/nginx.service"
GOOD, BAD = "203.0.113.0/24", "198.51.100.0/24"


def service(**kw):
    return {"unit": "nginx.service", "status": "watching", "enforced": True, "ids": [], "mode": "fixed",
            "dest": {f"tcp|{GOOD}|443": {"n": 9}, f"tcp|{BAD}|443": {"n": 9}, "udp|2001:db8:1::/48|443": {"n": 9}}, **kw}


class Lists(unittest.TestCase):
    def test_what_was_taken_out_goes_to_its_own_list(self):
        s = service(excluded=[f"tcp|{BAD}|443", "udp|2001:db8:9::/48|443"])
        self.assertEqual(profile._lists(s), {"ok4": [("tcp", GOOD, 443)], "ok6": [("udp", "2001:db8:1::/48", 443)],
                                             "barred4": [("tcp", BAD, 443)], "barred6": [("udp", "2001:db8:9::/48", 443)]})
        self.assertEqual(profile.nft_text(WEB, s).splitlines(), [
            f'add element inet arx watched2 {{ "{WEB}" }}', f'add element inet arx ok4 {{ "{WEB}" . tcp . {GOOD} . 443 }}',
            f'add element inet arx ok6 {{ "{WEB}" . udp . 2001:db8:1::/48 . 443 }}',
            f'add element inet arx barred4 {{ "{WEB}" . tcp . {BAD} . 443 }}',
            f'add element inet arx barred6 {{ "{WEB}" . udp . 2001:db8:9::/48 . 443 }}'])

    def test_it_counts_also_when_a_whole_port_is_allowed(self):
        s = service(mode="ports", excluded=[f"tcp|{BAD}|443"])
        self.assertEqual(profile._lists(s)["ok4"], [("tcp", "0.0.0.0/0", 443)])
        self.assertFalse(profile._covered(s, "tcp", "198.51.100.7", 443))
        self.assertTrue(profile._covered(s, "tcp", "8.8.8.8", 443))
        self.assertFalse(profile._covered(s, "udp", "8.8.8.8", 443))

    def test_what_is_not_a_destination_is_left_aside(self):
        s = service(excluded=["x", "tcp|x|1", f"tcp|{BAD}|x", f"icmp|{BAD}|1", 7, f"tcp|{BAD}|443"])
        self.assertEqual(profile._barred(s), [("tcp", BAD, 443)])

    def test_the_review_takes_it_out_also_by_ports(self):
        s = service(mode="ports")
        profile._doc_apply(WEB, s, {f"tcp|{BAD}|443": ("suspicious", "no sale en su documentación")})
        self.assertEqual(s["excluded"], [f"tcp|{BAD}|443"])

    def test_both_lists_are_noted_while_only_watching(self):
        for text in ("\n".join(profile._level_rules(3)),):
            for fam in ("4", "6"):
                for mine in (f"!= @ok{fam} ", f" @barred{fam} "):
                    self.assertEqual(sum(mine in r and "@watched_obs" in r and f"add @novel{fam}" in r for r in text.splitlines()), 1)
                    self.assertEqual(sum(mine in r and "log prefix" in r for r in text.splitlines()), 2)
        loaded = []
        with mock.patch.object(profile, "_nft_script", lambda t: loaded.append(t) or True):
            self.assertTrue(profile._egress_push_rules("", ["ct", "state", "new"]))
            (first,) = loaded
            self.assertEqual(len(first.splitlines()), 8)
            self.assertTrue(profile._egress_push_rules(first.replace("insert rule inet arx output ", ""), ["ct", "state", "new"]))
        self.assertEqual(len(loaded), 1)                                                       # ya estaban todas


class Kernel(unittest.TestCase):
    """Lo cargado en el núcleo y lo que está abierto."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.sets = {n: [] for n in ("ok4", "ok6", "barred4", "barred6")}
        self.deleted, self.order, self.closed, self.records, self.loads = [], [], [], [], True
        self.socks = []

        def delete(name, keys):
            self.deleted.append((name, keys))
            self.order.append("quitar")
            return []
        for p in (mock.patch.object(profile, "_files_dir", lambda: Path(self.dir)), mock.patch.object(profile, "SYSTEMD_DIR", self.dir),
                  mock.patch.object(integrity, "register_own", lambda *a: None), mock.patch.object(nftnl, "delete_elements", delete),
                  mock.patch.object(profile, "_nft", lambda *a: self.order.append("cargar") or self.loads),
                  mock.patch.object(profile, "_cgroup_id", lambda path: {WEB: "101"}.get(path)),
                  mock.patch.object(nftnl, "set_elements", lambda name: self.sets[name]),
                  mock.patch.object(flowwatch, "_cgroup_path", {101: WEB, 5: "system.slice/db.service"}.get),
                  mock.patch.object(flowwatch, "dump_out", lambda: self.socks),
                  mock.patch.object(flowwatch, "close", lambda ks: self.closed.append(ks) or len(ks)),
                  mock.patch.object(response, "record", self.records.append)):
            p.start()
            self.addCleanup(p.stop)

    def element(self, net, proto="tcp", port=443, cid=101):
        a, b = cutchain.span(proto, net, port)
        return {"key": cid.to_bytes(8, "big") + a, "key_end": cid.to_bytes(8, "big") + b}

    def sock(self, dst, port=443, proto="tcp", cg=101):
        return {"proto": proto, "dst": dst, "dport": port, "cgroup": cg}

    def test_it_leaves_the_kernel_and_what_was_open_is_closed(self):
        good, bad, other = self.element(GOOD), self.element(BAD), self.element(BAD, cid=5)
        self.sets["ok4"], self.sets["ok6"] = [good, bad, other], [self.element("2001:db8:1::/48", "udp")]
        self.sets["barred4"] = [self.element(BAD), self.element("192.0.2.0/24")]              # esta última ya se aceptó
        self.socks = [self.sock("198.51.100.7"), self.sock("::ffff:198.51.100.8"), self.sock("203.0.113.9"),
                      self.sock("198.51.100.7", 80), self.sock("198.51.100.7", proto="udp"), self.sock("198.51.100.7", cg=5),
                      self.sock("2001:db8::1")]
        self.assertTrue(profile._pin(WEB, service(excluded=[f"tcp|{BAD}|443"])))
        self.assertEqual(self.deleted, [("ok4", [(bad["key"], bad["key_end"])]),
                                        ("barred4", [tuple(self.element("192.0.2.0/24").values())])])
        self.assertEqual(self.order, ["cargar", "quitar", "quitar"])                            # lo que sigue valiendo no falta
        self.assertEqual([[k["dst"] for k in ks] for ks in self.closed], [["198.51.100.7", "::ffff:198.51.100.8"]])
        (r,) = self.records
        self.assertEqual((r["kind"], r["result"], r["detail"]), ("profile_cut_open", 2, "nginx.service"))

    def test_with_nothing_taken_out_no_connection_is_looked_at(self):
        with mock.patch.object(flowwatch, "dump_out", side_effect=AssertionError):
            self.assertTrue(profile._pin(WEB, service()))
        self.assertEqual((self.deleted, self.closed, self.records), ([], [], []))

    def test_a_list_that_does_not_load_changes_nothing_else(self):
        self.loads = False
        self.sets["ok4"] = [self.element(GOOD), self.element(BAD)]
        self.assertFalse(profile._pin(WEB, service(excluded=[f"tcp|{BAD}|443"])))
        self.assertEqual((self.deleted, self.closed), ([], []))

    def test_a_service_that_is_not_running_has_nothing_loaded(self):
        self.assertEqual(profile._drop_leftover("system.slice/parado.service", service()), 0)

    def test_while_only_watching_it_leaves_the_kernel_too_and_nothing_is_closed(self):
        s = service(excluded=[f"tcp|{BAD}|443"], enforced=False)
        self.sets["ok4"], self.sets["ok6"] = [self.element(GOOD), self.element(BAD)], [self.element("2001:db8:1::/48", "udp")]
        self.addCleanup(profile._obs_pinned.pop, WEB, None)
        profile._observe_pin([(WEB, s, "101")])
        self.assertEqual([name for name, _k in self.deleted], ["ok4"])
        self.assertEqual(self.closed, [])
        self.assertEqual(profile._obs_pinned[WEB], ("101", profile._lists(s)))


class Closing(unittest.TestCase):
    """La orden de cerrar un socket, y qué se cuenta como cerrado."""

    def setUp(self):
        self.sent, self.answers = [], []
        test = self

        class Sock:
            def __init__(self, *a):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def settimeout(self, s):
                pass

            def send(self, data):
                test.sent.append(data)

            def recv(self, n):
                got = test.answers.pop(0)
                if isinstance(got, Exception):
                    raise got
                return got
        for p in (mock.patch.object(flowwatch.socket, "AF_NETLINK", 16, create=True), mock.patch.object(flowwatch.socket, "socket", Sock)):
            p.start()
            self.addCleanup(p.stop)

    @staticmethod
    def ack(code):
        return struct.pack("=IHHIIi", 36, flowwatch.NLMSG_ERROR, 0, 1, 0, code)

    def test_each_one_by_its_addresses_and_its_cookie(self):
        four = {"proto": "tcp", "family": socket.AF_INET, "src": "10.0.0.5", "sport": 40000, "dst": "198.51.100.7", "dport": 443,
                "cookie": 0x1122334455667788, "dev": 3}
        six = {**four, "proto": "udp", "family": socket.AF_INET6, "src": "::ffff:10.0.0.5", "dst": "2001:db8::7"}
        self.answers = [self.ack(0), self.ack(-errno.ENOENT)]
        self.assertEqual(flowwatch.close([four, six]), 1)
        for data, k, proto in zip(self.sent, (four, six), (6, 17)):
            ln, typ, flags = struct.unpack_from("=IHH", data)
            self.assertEqual((ln, typ, flags), (len(data), 21, 5))
            fam, p, _ext, _pad, _states, sport, dport, src, dst, dev, cookie = struct.unpack("=BBBBI2s2s16s16sIQ", data[16:])
            self.assertEqual((fam, p, sport, dport, dev, cookie), (k["family"], proto, b"\x9c\x40", b"\x01\xbb", 3, k["cookie"]))
            self.assertEqual(src, ipaddress.ip_address(k["src"]).packed.ljust(16, b"\0"))
            self.assertEqual(dst, ipaddress.ip_address(k["dst"]).packed.ljust(16, b"\0"))

    def test_without_the_kernels_help_none_is_closed(self):
        k = {"proto": "tcp", "family": socket.AF_INET, "src": "10.0.0.5", "sport": 1, "dst": "198.51.100.7", "dport": 2, "cookie": 1}
        self.answers = [self.ack(-errno.EOPNOTSUPP), self.ack(-errno.EOPNOTSUPP)]
        self.assertEqual(flowwatch.close([k, k]), 0)
        self.answers = [self.ack(0), OSError(errno.EPERM, "")]
        self.assertEqual(flowwatch.close([k, k]), 1)
        self.assertEqual(flowwatch.close([]), 0)

    def test_what_this_host_has_open(self):
        def msg(fam, dst, port, state=1):
            body = struct.pack("=BBBB", fam, state, 0, 0) + struct.pack("!HH", 40000, port) + \
                socket.inet_pton(fam, "10.0.0.5" if fam == socket.AF_INET else "2001:db8::5").ljust(16, b"\0") + \
                socket.inet_pton(fam, dst).ljust(16, b"\0") + struct.pack("=I", 2) + b"\7" * 8 + b"\0" * 20
            return struct.pack("=IHHII", 16 + len(body), 20, 2, 1, 0) + body
        done = struct.pack("=IHHIIi", 20, flowwatch.NLMSG_DONE, 2, 1, 0, 0)
        self.answers = [msg(socket.AF_INET, "198.51.100.7", 443), done, msg(socket.AF_INET6, "2001:db8::7", 53) + done]
        asked = {}
        with mock.patch.object(flowwatch, "dump_tcp", lambda t, **kw: asked.update(kw) or [{"dst": "192.0.2.1", "dport": 22}]):
            got = flowwatch.dump_out()
        self.assertEqual([(k["proto"], k["dst"], k["dport"]) for k in got],
                         [("tcp", "192.0.2.1", 22), ("udp", "198.51.100.7", 443), ("udp", "2001:db8::7", 53)])
        self.assertEqual((got[1]["dev"], got[1]["cookie"]), (2, int.from_bytes(b"\7" * 8, "little")))
        self.assertTrue(asked["outbound_only"] and asked["states"] & 1 << 2 and not asked["states"] & 1 << 6)
        self.assertEqual({d[17] for d in self.sent}, {17})
        with mock.patch.object(flowwatch, "dump_tcp", lambda t, **kw: None):
            self.answers = [OSError(errno.ENOENT, "")]
            self.assertEqual(flowwatch.dump_out(), [])


class Again(unittest.TestCase):
    """La cadena se mira en cada montaje: si la cambió alguien, se repone y se cuenta."""

    def setUp(self):
        self.state, self.laid, self.repaired = ["whole"], [], []
        for p in (mock.patch.object(cutchain, "write", lambda: True), mock.patch.object(cutchain, "lay", lambda more="": self.laid.append(more) or True),
                  mock.patch.object(cutchain, "state", lambda: self.state.pop(0) if len(self.state) > 1 else self.state[0]),
                  mock.patch.object(cutchain, "in_listing", lambda listing: listing == "bien"),
                  mock.patch.object(tablewatch, "repair", lambda: self.repaired.append(1) or self.told)):
            p.start()
            self.addCleanup(p.stop)
        self.told = {"at": 1}

    def run_(self, *state, listing="", told=True):
        self.state, self.laid[:], self.repaired[:] = list(state), [], []
        self.told = {"at": 1} if told else None
        self.assertTrue(profile._cut_rules(listing, ""))
        return len(self.repaired), len(self.laid)

    def test_it_is_only_written_when_it_has_to(self):
        self.assertEqual(self.run_("whole"), (0, 0))
        self.assertEqual(self.run_("changed", "whole"), (1, 0))                                # repuesta, y contada
        self.assertEqual(self.run_("changed", told=False), (1, 1))                             # sin servicios vigilados
        self.assertEqual(self.run_("other"), (0, 1))
        self.assertEqual(self.run_(None, listing="bien"), (0, 0))                              # sin netlink, el listado
        self.assertEqual(self.run_(None, listing="mal"), (0, 1))

    def test_the_rules_of_before_go_in_the_same_transaction(self):
        old = "\t\tsocket cgroupv2 level 2 @watched2 drop\n"
        with mock.patch.object(profile, "_nft_raw", lambda *a: old.rstrip() + " # handle 77\n"):
            self.assertTrue(profile._cut_rules("", old))
        self.assertEqual(self.laid, ["delete rule inet arx output handle 77\n"])


if __name__ == "__main__":
    unittest.main()
