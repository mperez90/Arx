"""0.1.2 · egreso: la cadena que corta (`cutchain`), quién la pone y qué se cuenta cuando se repone (`tablewatch`)."""
import errno
import os
import shutil
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from _nft_kernel import Kernel  # noqa: E402

from arx import config  # noqa: E402
from arx.ai import decisions  # noqa: E402
from arx.modules import cutchain, execfanwatch, guard, intrusion, nftnl, nftrules, profile, provenance, tablestate, tablewatch  # noqa: E402
from arx.modules.response import confinement, nft  # noqa: E402

WEB, DB = "system.slice/nginx.service", "system.slice/db.service"
NEWTABLE, DELTABLE, NEWCHAIN, DELCHAIN, NEWRULE, DELRULE, NEWSET, DELSET, NEWELEM, DELELEM, NEWGEN = 0, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15


def attr(kind: int, body: bytes) -> bytes:
    return struct.pack("=HH", 4 + len(body), kind) + body + b"\0" * (-len(body) % 4)


def message(kind: int, *attrs: bytes, family: int = 1) -> bytes:
    body = struct.pack("=BBH", family, 0, 0) + b"".join(attrs)
    return struct.pack("=IHHII", 16 + len(body), (10 << 8) | kind, 0, 0, 0) + body


def names(table: str, other: str | None = None, at: int = 2) -> list[bytes]:
    return [attr(1, table.encode() + b"\0")] + ([attr(at, other.encode() + b"\0")] if other else [])


def chain(table: str, name: str) -> list[bytes]:
    """Como los da el núcleo: la tabla, el handle y el nombre."""
    return [attr(1, table.encode() + b"\0"), attr(2, struct.pack("!Q", 7)), attr(3, name.encode() + b"\0")]


def commit(pid: int, name: str) -> bytes:
    return message(NEWGEN, attr(1, struct.pack("!I", 7)), attr(2, struct.pack("!I", pid)), attr(3, name.encode() + b"\0"), family=0)


class Files(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        for p in (mock.patch.object(profile, "_files_dir", lambda: Path(self.dir)),):
            p.start()
            self.addCleanup(p.stop)


class Chain(Files):
    def test_the_text_builds_everything_it_names_and_can_be_loaded_again(self):
        lines = cutchain.text().splitlines()
        self.assertEqual(lines[0], "add table inet arx")
        at = {ln: i for i, ln in enumerate(lines)}
        flush = at["flush chain inet arx cut"]
        self.assertTrue(lines[flush - 1].startswith("add chain inet arx cut { type filter hook output priority 10; policy accept; }"))
        made = {ln.split()[4] for ln in lines[:flush] if ln.split()[1] in ("set", "counter")}
        rules = lines[flush + 1:]
        self.assertTrue(rules and all(r.startswith("add rule inet arx cut ") for r in rules))
        named = {w.lstrip("@") for r in rules for w in r.split() if w.startswith("@")}
        self.assertEqual(named - made, set())
        self.assertFalse([ln for ln in lines if ln.startswith(("delete", "create", "destroy"))])

    def test_only_what_opens_a_connection_reaches_the_cut(self):
        self.assertEqual(cutchain.rules()[:5], [
            "ct state established,related accept", "meta oifname lo accept", "meta l4proto != tcp meta l4proto != udp accept",
            "tcp flags & (syn | ack) != syn accept", "ct state invalid,untracked udp sport < 32768 accept"])
        self.assertFalse([r for r in cutchain.rules()[5:] if "accept" in r])
        cuts = [r for r in cutchain.rules() if r.endswith(" drop")]
        self.assertEqual(len(cuts), 4 * len(cutchain.LEVELS))
        self.assertTrue(all("@watched2 " in r and ("!= @ok" in r or " @barred" in r) for r in cuts))

    def test_the_listing_says_if_it_is_whole_and_of_this_version(self):
        def listing(rules, hook="type filter hook output priority filter + 10; policy accept;"):
            return "table inet arx {\n\tchain cut {\n" + "".join(f"\t\t{r}\n" for r in [hook, *rules]) + "\t}\n}\n"
        mine = [f'{r} comment "{cutchain.tag()}"' for r in cutchain.rules()]
        self.assertTrue(cutchain.in_listing(listing(mine)))
        self.assertTrue(cutchain.in_listing(listing(mine, "type filter hook output priority 10; policy accept;")))
        for other in (mine[:-1], [*mine, mine[0]], [*mine, "accept"], ["accept", *mine[1:]],
                      [m.replace(cutchain.tag(), "arx-cut-00000000") for m in mine]):
            self.assertFalse(cutchain.in_listing(listing(other)))
        for hook in ("type filter hook output priority 300; policy accept;", "type filter hook input priority 10; policy accept;"):
            self.assertFalse(cutchain.in_listing(listing(mine, hook)))
        self.assertFalse(cutchain.in_listing("table inet arx {\n}\n"))

    def test_another_text_has_another_mark(self):
        before = cutchain.tag()
        with mock.patch.object(cutchain, "DENIED_RATE", "21/minute"):
            self.assertNotEqual(cutchain.tag(), before)

    def test_the_file_is_the_new_one_or_the_one_before(self):
        self.assertTrue(cutchain.write())
        with open(cutchain.path(), encoding="utf-8") as f:
            self.assertEqual(f.read(), cutchain.text())
        with mock.patch.object(config, "write_file", side_effect=AssertionError("igual: no se escribe")):
            self.assertTrue(cutchain.write())
        with mock.patch.object(cutchain, "text", lambda: "otro\n"), mock.patch.object(cutchain.os, "replace", side_effect=OSError(28, "")):
            self.assertFalse(cutchain.write())
        with open(cutchain.path(), encoding="utf-8") as f:
            self.assertEqual(f.read(), cutchain.text())
        self.assertEqual(os.listdir(self.dir), [cutchain.FILE])


class InTheKernel(unittest.TestCase):
    """La cadena, comparada con lo que hace el texto con el que se escribió."""

    def setUp(self):
        self.k = Kernel(self)
        for box in (cutchain._last, cutchain._nft):
            box[0] = None
            self.addCleanup(box.__setitem__, 0, None)
        self.assertEqual(cutchain.state(), "other")                                            # aún no está
        self.assertTrue(cutchain.lay())
        self.assertEqual(cutchain.state(), "whole")
        self.mark = cutchain.tag()

    def said(self) -> str:
        self.k.touched()
        got = cutchain.state()
        self.assertIs(cutchain.intact(), got == "whole")
        return got

    def test_the_rules_that_are_there_are_the_ones_written(self):
        rules = self.k.rules("cut")
        whole = list(rules)
        h, does, mark = whole[3]
        for changed in (whole[1:], whole[:-1], [(900, "accept", ""), *whole], [(900, "accept", self.mark), *whole],
                        [*whole, whole[0]], [*whole[:3], (h, "tcp flags & (syn | ack) != fin accept", mark), *whole[4:]],
                        [whole[1], whole[0], *whole[2:]], [(h, does, "") for h, does, _m in whole[:9]] + whole[9:]):
            rules[:] = changed
            self.assertEqual(self.said(), "changed", len(changed))
            self.assertTrue(cutchain.lay())
            self.assertEqual(cutchain.state(), "whole")
            rules = self.k.rules("cut")
        self.assertEqual([r[1:] for r in rules], [r[1:] for r in whole])

    def test_the_chain_cuts_from_where_it_has_to(self):
        for other in (None, ("filter", 3, 300, 1), ("filter", 1, 10, 1), ("route", 3, 10, 1), ("filter", 3, 10, 0)):
            self.k.tables["arx"]["chains"]["cut"]["base"] = other
            self.assertEqual(self.said(), "changed", other)
            loads = len(self.k.loads)
            self.assertTrue(cutchain.lay())
            self.assertEqual(cutchain.state(), "whole", other)
            self.assertIn("delete chain inet arx cut\n" + cutchain.text(), self.k.loads[loads + 1])   # se quita y se pone de una vez
        self.k.tables["arx"]["flags"] = 1                                                      # la tabla, apagada
        self.assertEqual(self.said(), "changed")
        self.assertTrue(cutchain.lay())
        self.assertEqual((cutchain.state(), self.k.tables["arx"]["flags"]), ("whole", 0))

    def test_without_the_chain_or_with_another_version_it_is_another_one(self):
        rules = self.k.rules("cut")
        rules[:] = [(h, does, "arx-cut-00000000") for h, does, _m in rules]
        self.assertEqual(self.said(), "other")
        rules.clear()
        self.assertEqual(self.said(), "other")
        del self.k.tables["arx"]["chains"]["cut"]
        self.assertEqual(self.said(), "other")
        self.k.tables.clear()
        self.assertEqual(self.said(), "other")

    def test_after_an_update_of_nft_it_is_written_again_and_is_no_change(self):
        self.k.nft = "nft-2"                                                                   # escribe otra cosa con el mismo texto
        rules = self.k.rules("cut")
        rules[2] = (rules[2][0], "lo mismo, dicho de otra manera", rules[2][2])
        self.assertEqual(self.said(), "other")
        self.assertNotEqual(cutchain.tag(), self.mark)
        self.assertTrue(cutchain.lay())
        self.assertEqual(cutchain.state(), "whole")
        self.k.nft = "nft-3"                                                                   # visto al escribir el fichero, sin tocar el núcleo
        cutchain.text()
        self.assertEqual(cutchain.state(), "other")

    def test_while_nothing_changes_it_is_not_read_again(self):
        with mock.patch.object(nftrules, "read", side_effect=AssertionError("no ha cambiado nada")):
            self.assertEqual(cutchain.state(), "whole")
        self.k.rules("cut").pop()
        self.k.touched()
        self.assertEqual(cutchain.state(), "changed")
        with mock.patch.object(nftrules, "read", side_effect=AssertionError("tampoco si sigue sin arreglar")):
            self.assertEqual(cutchain.state(), "changed")

    def test_without_an_answer_nothing_is_said(self):
        self.k.answers = False
        cutchain._last[0] = None
        with mock.patch.object(nftrules, "expected", side_effect=AssertionError("sin respuesta no se carga nada")):
            self.assertIsNone(cutchain.state())
            self.assertIsNone(cutchain.intact())
        self.k.answers = True
        for what in ("read", "base", "dormant"):
            with mock.patch.object(nftrules, what, lambda *a: None):
                self.assertIsNone(cutchain.state(), what)
        self.assertEqual(cutchain.state(), "whole")

    def test_without_the_reference_the_number_and_the_mark_count(self):
        with mock.patch.object(nftrules, "expected", lambda *a: None):
            self.k.touched()
            self.assertEqual(cutchain.state(), "whole")
            self.k.rules("cut").pop()
            self.assertEqual(self.said(), "changed")

    def test_the_reference_is_a_table_apart_that_is_not_hooked_and_goes(self):
        self.assertEqual(list(self.k.tables), ["arx"])
        (ref,) = [x for x in self.k.loads if "arx_ref_" in x and "add rule" in x]
        self.assertFalse([ln for ln in ref.splitlines() if " inet arx " in ln or " hook " in ln])
        loads = len(self.k.loads)
        self.k.touched()
        self.assertEqual((cutchain.state(), len(self.k.loads)), ("whole", loads))               # una vez por proceso


class Loaded(unittest.TestCase):
    def setUp(self):
        def dest(cid, order):
            return {"key": int(cid).to_bytes(8, order) + b"\6\0\0\0" + b"\1\2\3\4" + b"\0\0\0\0"}
        self.sets = {"watched2": [{"key": struct.pack("=Q", i)} for i in (100, 200)],
                     "ok4": [dest(100, "big"), dest(200, "little")], "ok6": nftnl.ABSENT, "barred4": [dest(200, "big")],
                     "barred6": nftnl.ABSENT}
        p = mock.patch.object(nftnl, "set_elements", lambda name: self.sets[name])
        p.start()
        self.addCleanup(p.stop)

    def test_what_is_not_in_the_kernel(self):
        want = {WEB: {"id": 100, "fams": {"4"}}, DB: {"id": 200, "fams": {"4"}}}
        self.assertEqual(cutchain.unloaded(want), [])
        self.assertEqual(cutchain.unloaded({**want, "c": {"id": 300, "fams": set()}}), ["c"])
        self.assertEqual(cutchain.unloaded({WEB: {"id": 100, "fams": {"4", "6"}}}), [WEB])      # le falta la lista de IPv6
        both = {p: {**w, "barred": {"4"}} for p, w in want.items()}
        self.assertEqual(cutchain.unloaded(both), [WEB])                                       # y a este, lo que se le quitó
        self.sets["ok4"] = None                                                                # no se pudo leer
        self.assertIsNone(cutchain.unloaded(want))

    def test_putting_back_is_one_transaction_and_one_by_one_if_it_cannot(self):
        want = {WEB: {"text": "web\n"}, DB: {"text": "db\n"}}
        loads = []
        with mock.patch.object(profile, "_nft_script", lambda t: loads.append(t) or True):
            self.assertTrue(cutchain.put_back(want))
        self.assertEqual(loads, [cutchain.text() + "web\ndb\n"])
        loads.clear()
        with mock.patch.object(profile, "_nft_script", lambda t: loads.append(t) or t == "db\n" or t == cutchain.text()):
            self.assertFalse(cutchain.put_back(want))
        self.assertEqual(loads[1:], [cutchain.text(), "web\n", "db\n"])

    def test_what_is_loaded_and_no_longer_in_the_list(self):
        def element(cid, net, port=443, order="big", end=True):
            a, b = cutchain.span("tcp", net, port)
            return {"key": int(cid).to_bytes(8, order) + a, "key_end": int(cid).to_bytes(8, order) + b if end else None}
        keep, old = element(100, "203.0.113.0/24"), element(100, "198.51.100.0/24")
        self.sets["ok4"] = [keep, old, element(200, "198.51.100.0/24"), element(100, "203.0.113.0/24", 80, "little")]
        rows = [("tcp", "203.0.113.0/24", 443)]
        other = self.sets["ok4"][3]
        self.assertEqual(cutchain.leftover("ok4", 100, rows), [(e["key"], e["key_end"]) for e in (old, other)])
        self.assertEqual(cutchain.leftover("ok4", 100, []), [(e["key"], e["key_end"]) for e in (keep, old, other)])
        self.assertEqual(cutchain.leftover("ok4", 300, []), [])
        self.assertEqual(cutchain.leftover("ok6", 100, []), [])                                # el set no existe
        self.assertEqual(cutchain.owners(old["key"][:8]), set())                               # no es una clave de estos conjuntos
        # lo que tiene que estar no se reconoce: no se sabe leer, y no se quita nada
        self.assertIsNone(cutchain.leftover("ok4", 100, [*rows, ("udp", "203.0.113.0/24", 443)]))
        self.sets["ok4"] = None
        self.assertIsNone(cutchain.leftover("ok4", 100, rows))
        one = element(100, "203.0.113.7/32", end=False)
        self.sets["ok4"] = [one]
        self.assertEqual(cutchain.leftover("ok4", 100, []), [one["key"]])
        self.assertEqual(cutchain.span("udp", "0.0.0.0/0", 53), (b"\x11\0\0\0" + b"\0" * 4 + b"\0\x35\0\0", b"\x11\0\0\0" + b"\xff" * 4 + b"\0\x35\0\0"))


class Notices(unittest.TestCase):
    def test_only_what_the_cut_needs_is_looked_at(self):
        for data, want in ((message(DELTABLE, *names("arx")), True), (message(DELTABLE, *names("filter")), False),
                           (message(NEWTABLE, *names("arx")), True), (message(NEWTABLE, *names("arx_ref_1")), False),
                           (message(DELTABLE, *names("arx"), family=2), False),                # otra familia: no es la suya
                           (message(NEWCHAIN, *chain("arx", "cut")), True), (message(NEWCHAIN, *chain("arx", "output")), False),
                           (message(DELCHAIN, *chain("arx", "cut")), True), (message(DELCHAIN, *chain("arx", "output")), True),
                           (message(NEWCHAIN, *chain("arx_ref_1", "cut")), False), (message(DELSET, *names("arx", "ok4")), True),
                           (message(NEWSET, *names("arx", "ok4")), False), (message(NEWELEM, *names("arx", "ok4")), False),
                           (message(NEWRULE, *names("arx", "cut")), True), (message(NEWRULE, *names("arx", "output")), False),
                           (message(DELRULE, *names("arx", "cut")), True), (message(DELRULE, *names("arx", "output")), False),
                           (message(DELELEM, *names("arx", "ok6")), True), (message(DELELEM, *names("arx", "seen4")), False),
                           (message(DELELEM, *names("arx", "barred4")), True), (message(DELELEM, *names("otra", "ok6")), False),
                           (commit(9, "nft"), False),
                           (message(DELTABLE, *names("filter")) + message(DELTABLE, *names("arx")) + commit(9, "nft"), True)):
            self.assertIs(tablewatch.touched(data), want, data)

    def test_a_block_that_cannot_be_read_is_looked_at(self):
        self.assertTrue(tablewatch.touched(struct.pack("=IHHII", 9000, 0, 0, 0, 0) + b"\0" * 8))

    def test_who_confirmed_it(self):
        proc = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, proc, True)
        for pid, files in ((40, {"cgroup": "0::/user.slice/user-1000.slice/session-3.scope\n", "loginuid": "1000",
                                 "stat": "40 (n ft) S 39 1 1"}), (39, {"comm": "bash\n"}), (41, {"cgroup": "", "loginuid": "4294967295"})):
            os.mkdir(f"{proc}/{pid}")
            for name, body in files.items():
                with open(f"{proc}/{pid}/{name}", "w", encoding="utf-8") as f:
                    f.write(body)
        from arx.modules import egress
        with mock.patch.object(egress, "account", lambda uid: {1000: "ana"}[uid]):
            self.assertEqual(tablewatch.author(40, "nft", proc), {"pid": 40, "name": "nft", "unit": "session-3.scope", "user": "ana",
                             "cgroup": "user.slice/user-1000.slice/session-3.scope", "parent": "bash"})
            self.assertEqual(tablewatch.author(41, "nft", proc), {"pid": 41, "name": "nft"})
            self.assertEqual(tablewatch.author(77, "nft", proc), {"pid": 77, "name": "nft"})    # ya terminó
            os.symlink("/usr/sbin/nft", f"{proc}/41/exe")
            self.assertEqual(tablewatch.author(41, "nft", proc)["exe"], "/usr/sbin/nft")

    def test_what_arx_changes_itself_has_no_author(self):
        """Lo que confirma Arx, él o un `nft` suyo, no es de nadie más; lo que viene en el mismo bloque, sí."""
        sock = mock.Mock(recv=mock.Mock(side_effect=[message(DELRULE, *names("arx", "cut")) + commit(os.getpid(), "python3") + commit(50, "nft"),
                                                     commit(51, "nft"), OSError(errno.ENOBUFS, ""), commit(52, "nft"), BlockingIOError]))
        cgroups = {50: "arx.slice/arx.service", 51: "arx.slice/arx-gate.service", 52: "user.slice/user-0.slice/session-1.scope"}
        from arx.modules import selfprotect
        with mock.patch.object(tablewatch, "author", lambda pid, name: {"pid": pid, "name": name, "cgroup": cgroups[pid]}), \
                mock.patch.object(selfprotect, "systemd_unit_cgroup", lambda unit: f"/arx.slice/{unit}"):
            look, who, pending = tablewatch._drain(sock)
        self.assertEqual((look, [w["pid"] for w in who], pending), (True, [52], False))
        sock = mock.Mock(recv=mock.Mock(side_effect=[message(DELRULE, *names("otra", "cut")) + commit(52, "nft"), BlockingIOError]))
        with mock.patch.object(tablewatch, "author", side_effect=AssertionError("no toca lo de Arx")):
            self.assertEqual(tablewatch._drain(sock), (False, [], False))

    def test_the_notices_of_emptying_a_big_table_fit(self):
        from arx.modules import dnsearly
        for denied, want in (((), [33]), ((33,), [33, socket.SO_RCVBUF])):
            sock, sets = mock.Mock(), []

            def setsockopt(level, opt, value, denied=denied, sets=sets):
                sets.append((level, opt, value))
                if level == socket.SOL_SOCKET and opt in denied:
                    raise PermissionError
            sock.setsockopt = setsockopt
            with mock.patch.multiple(dnsearly.socket, create=True, socket=lambda *a: sock, AF_NETLINK=16, SOCK_NONBLOCK=2048):
                self.assertIs(tablewatch._subscribe(), sock)
            self.assertEqual(sets, [(socket.SOL_SOCKET, o, dnsearly.CHANGES_RCVBUF) for o in want] + [(270, 1, 7)])   # y luego, el grupo
        self.assertGreaterEqual(dnsearly.CHANGES_RCVBUF, 8 << 20)

    def test_each_change_has_the_one_who_made_it_even_if_that_comes_later(self):
        gone, other = message(DELTABLE, *names("arx")), message(DELRULE, *names("otra", "cut"))
        self.addCleanup(tablewatch._lately.clear)
        with mock.patch.object(tablewatch, "author", lambda pid, name: {"pid": pid, "name": name}):
            for blocks, pending, want in (([gone], False, (True, [], True)), ([commit(8, "a")], True, (False, [8], False)),
                                          ([commit(8, "a")], False, (False, [], False)),
                                          ([gone, commit(8, "a"), other, commit(9, "b")], False, (True, [8], False)),
                                          ([commit(8, "a"), gone], True, (True, [8], True))):
                tablewatch._lately.clear()
                look, who, left = tablewatch._drain(mock.Mock(recv=mock.Mock(side_effect=[*blocks, BlockingIOError])), pending)
                self.assertEqual((look, [w["pid"] for w in who], left), want)
                self.assertEqual([w["pid"] for _at, ws in tablewatch._lately for w in ws], want[1])


class Compared(unittest.TestCase):
    """Si otro cambia cómo es la tabla de Arx, se compara entera."""

    def setUp(self):
        self.here, self.compared, self.result = True, [], None
        for d in (tablewatch._changed, tablewatch._lately):
            d.clear()
            self.addCleanup(d.clear)
        tablewatch._about[0] = False
        self.addCleanup(tablewatch._about.__setitem__, 0, False)
        self.addCleanup(tablewatch._stop.clear)
        tablewatch._stop.clear()

        def check(who, pause=None):
            self.compared.append([w["pid"] for w in who])
            return self.result
        for p in (mock.patch("arx.modules.response._table_by_netlink", lambda: self.here), mock.patch.dict(nft._tracking, ok_until=9e9),
                  mock.patch.object(tablestate, "check", check), mock.patch.object(tablewatch, "repair", lambda *a: None),
                  mock.patch.object(tablewatch, "author", lambda pid, name: {"pid": pid, "name": name,
                                                                             "cgroup": "arx.slice/arx.service" if pid == 7 else "user.slice"}),
                  mock.patch("arx.modules.selfprotect.systemd_unit_cgroup", lambda unit: f"/arx.slice/{unit}")):
            p.start()
            self.addCleanup(p.stop)

    def drain(self, *blocks):
        return tablewatch._drain(mock.Mock(recv=mock.Mock(side_effect=[*blocks, BlockingIOError])))

    def test_which_changes_count(self):
        for block, want in ((message(NEWRULE, *names("arx", "output")), True), (message(DELRULE, *names("arx", "input")), True),
                            (message(NEWCHAIN, *chain("arx", "x")), True), (message(NEWSET, *names("arx", "block_ipv4")), True),
                            (message(NEWTABLE, *names("arx")), True), (message(NEWELEM, *names("arx", "seen4")), False),
                            (message(DELELEM, *names("arx", "seen4")), False), (message(NEWRULE, *names("otra", "input")), False),
                            (message(NEWRULE, *names("arx", "input"), family=2), False), (OSError(errno.ENOBUFS, ""), True)):
            tablewatch._changed.clear()
            self.drain(block, commit(9, "nft"))
            self.assertEqual([w["pid"] for _at, who in tablewatch._changed for w in who], [9] * want, block)
            self.assertFalse(tablewatch._about[0])

    def test_arx_s_own_changes_do_not(self):
        self.drain(message(NEWRULE, *names("arx", "input")) + commit(7, "nft"), message(NEWRULE, *names("arx", "input")) + commit(os.getpid(), "python3"))
        self.assertEqual((list(tablewatch._changed), tablewatch._about), ([], [False]))
        self.drain(message(NEWRULE, *names("arx", "input")))                                    # quién fue, en el aviso siguiente
        self.drain(commit(9, "nft"))
        self.assertEqual([w["pid"] for w in tablewatch.lately()], [9])

    def test_the_last_ones_first_and_only_of_a_minute(self):
        tablewatch._changed.extend([(1000.0, [{"pid": 1}]), (1050.0, [{"pid": 2}, {"pid": 3}])])
        self.assertEqual([w["pid"] for w in tablewatch.lately(1055.0)], [2, 3, 1])
        self.assertEqual([w["pid"] for w in tablewatch.lately(1000.0 + tablewatch.CAUSE_S + 1)], [2, 3])
        self.assertEqual(tablewatch.lately(999.0), [])

    def test_another_table_is_first_set_up_by_the_guard(self):
        for here, ok, looks, want in ((True, 9e9, 1, False), (True, 0.0, 0, True), (False, 9e9, 0, True), (None, 0.0, 1, False)):
            self.here, self.compared[:] = here, []
            nft._tracking["ok_until"] = ok
            self.assertEqual((tablewatch._compare(), len(self.compared)), (want, looks), (here, ok))
        nft._tracking["ok_until"], self.here, self.result = 9e9, True, {"found": ()}
        self.assertTrue(tablewatch._compare())
        with mock.patch.object(tablestate, "check", side_effect=ValueError), mock.patch.object(tablewatch.vitals, "swallowed") as told:
            self.assertFalse(tablewatch._compare())
        told.assert_called_once()

    def loop(self, *steps):
        """Una vuelta por cada paso (lo que cambió alguien antes de ella)."""
        steps, woken = list(steps), []
        tablewatch._stop.clear()

        def check(sock, wait):
            if not steps:
                tablewatch._stop.set()
                return False, [], False
            if (pid := steps.pop(0)) is not None:
                tablewatch._changed.append((time.time(), [{"pid": pid}]))
            return False, [], False
        with mock.patch.object(tablewatch, "_check", check):
            tablewatch._loop(woken.append, tablewatch._gen[0], None)
        return woken

    def test_each_change_is_compared_once(self):
        self.assertEqual(self.loop(None, 9, None, None, 10), [])
        self.assertEqual(self.compared, [[9], [10, 9]])
        self.result = {"found": ()}
        self.assertEqual(self.loop(11, None), ["table"])

    def test_the_cut_is_looked_after_meanwhile(self):
        order = []

        def check(who, pause):
            order.append("mira")
            pause(0.05)
            order.append("escribe")
            return None
        looks = [(False, [], False), (True, [], False), (False, [], False)]

        def wait(sock, left):
            time.sleep(0.02)
            if order[-1:] == ["escribe"]:
                tablewatch._stop.set()
            return looks.pop(0) if looks else (False, [], False)
        tablewatch._changed.append((time.time(), [{"pid": 9}]))
        with mock.patch.object(tablestate, "check", check), mock.patch.object(tablewatch, "_check", wait), \
                mock.patch.object(tablewatch, "repair", lambda *a: order.append("repone") or {"ms": 1}):
            tablewatch._loop(order.append, tablewatch._gen[0], None)
        self.assertEqual(order, ["mira", "repone", "table", "escribe"])


class Repairs(unittest.TestCase):
    def setUp(self):
        self.here, self.chain, self.loose, self.back, self.mark = True, "whole", [], True, "v1"
        self.put = []
        self.want = {WEB: {"id": 1, "fams": {"4"}, "text": "web", "known": True},
                     DB: {"id": 2, "fams": {"4"}, "text": "db", "known": True}}
        tablewatch._events.clear()
        tablewatch._told[:] = [None, 0.0]
        tablewatch._lately.clear()
        self.addCleanup(tablewatch._lately.clear)
        tablewatch._seen[0] = None
        self.addCleanup(tablewatch._seen.__setitem__, 0, None)
        self.addCleanup(tablewatch._events.clear)
        self.addCleanup(tablewatch._told.__setitem__, slice(None), [None, 0.0])
        self.addCleanup(tablewatch._changed.clear)
        self.addCleanup(tablewatch._about.__setitem__, 0, False)
        for p in (mock.patch("arx.modules.response._table_by_netlink", lambda: self.here), mock.patch.object(tablewatch, "_compare", lambda *a: False),
                  mock.patch.object(profile, "enforced_now", lambda *a: self.want),
                  mock.patch.object(profile, "_cgroup_exists", lambda path: path != "gone"),
                  mock.patch.object(profile, "opened_outside", lambda paths, *a: []),
                  mock.patch.object(cutchain, "state", lambda: self.chain), mock.patch.object(cutchain, "tag", lambda: self.mark),
                  mock.patch.object(tablewatch, "_as_installed", lambda unit, exes: True),
                  mock.patch.object(cutchain, "unloaded", lambda want: None if self.loose is None else
                                    [p for p in self.loose if p in want]),
                  mock.patch.object(cutchain, "put_back", lambda want: self.put.append(sorted(want)) or self.back)):
            p.start()
            self.addCleanup(p.stop)

    def test_an_emptied_table_is_put_back_with_every_service(self):
        self.here, self.chain = False, "other"
        event = tablewatch.repair([{"pid": 9, "name": "nft"}])
        self.assertEqual(self.put, [sorted([WEB, DB])])
        self.assertEqual((event["services"], event["table"], event["left"]), (sorted([WEB, DB]), True, []))

    def test_with_everything_in_place_or_without_an_answer_nothing_is_done(self):
        self.assertIsNone(tablewatch.repair())
        self.here = None
        self.assertIsNone(tablewatch.repair())
        self.here, self.chain = True, None
        self.assertIsNone(tablewatch.repair())
        self.chain, self.loose = "whole", None
        self.assertIsNone(tablewatch.repair())
        self.assertEqual((self.put, list(tablewatch._events)), ([], []))

    def test_a_chain_that_is_not_as_written_is_put_back_and_told(self):
        self.chain = "changed"
        event = tablewatch.repair([{"pid": 9, "name": "nft"}])
        self.assertEqual((self.put, event["services"], event["table"]), ([sorted([WEB, DB])], sorted([WEB, DB]), False))
        (f,) = tablewatch.findings(lambda pids: None)
        self.assertEqual((f["sev"], f["kind"]), ("high", "table_emptied"))
        self.assertIn("quitó o cambió", f["detail"])

    def test_a_chain_never_seen_or_of_another_version_is_written_and_is_no_news(self):
        self.chain = "other"
        self.assertIsNone(tablewatch.repair())                                                 # Arx acaba de arrancar
        self.assertEqual((self.put, list(tablewatch._events)), ([sorted([WEB, DB])], []))
        self.assertEqual(tablewatch.repair()["services"], sorted([WEB, DB]))                   # estaba puesta, y ya no
        self.chain = "whole"
        self.assertIsNone(tablewatch.repair())
        self.chain, self.mark = "other", "v2"                                                  # se actualizó nft: se escribe otra
        self.assertIsNone(tablewatch.repair())
        self.chain = "whole"
        self.assertIsNone(tablewatch.repair())
        self.chain = "other"                                                                   # y sin la tabla en medio, también
        self.assertFalse(tablewatch.repair()["table"])

    def test_it_is_looked_at_again_when_no_notice_comes(self):
        ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.addCleanup(ours.close)
        self.addCleanup(theirs.close)
        with mock.patch.object(tablewatch._stop, "wait", lambda s: None):
            for sock in (ours, None):
                for here, whole, want in ((True, True, False), (False, True, True), (True, False, True), (None, None, False)):
                    self.here = here
                    with mock.patch.object(cutchain, "intact", lambda whole=whole: whole), \
                            mock.patch.object(tablewatch, "_seen", ["una"]):
                        self.assertEqual(tablewatch._check(sock, 0.01), (want, [], False), (here, whole))
            with mock.patch.object(cutchain, "intact", side_effect=AssertionError("nadie la usa")), \
                    mock.patch.object(tablewatch, "_seen", [None]):
                self.here = True
                self.assertEqual(tablewatch._check(None, 0.01), (False, [], False))

    def test_without_watched_services_the_chain_is_not_looked_at(self):
        tablewatch._seen[0] = "una"
        self.want.clear()
        self.assertIsNone(tablewatch.repair())
        self.assertIsNone(tablewatch._seen[0])

    def test_a_service_without_its_list_gets_it_back_alone(self):
        self.loose = [DB]
        self.assertEqual(tablewatch.repair()["services"], [DB])
        self.assertEqual(self.put, [[DB]])

    def test_a_service_that_is_just_starting_gets_its_list_and_is_no_news(self):
        self.loose, self.want[DB]["known"] = [DB], False
        self.assertIsNone(tablewatch.repair())
        self.assertEqual((self.put, list(tablewatch._events)), ([[DB]], []))

    def test_without_watched_services_only_the_table_counts(self):
        self.want, self.chain = {}, "changed"
        self.assertIsNone(tablewatch.repair())
        self.here = False
        self.assertEqual(tablewatch.repair()["services"], [])
        self.assertEqual(self.put, [])

    def test_what_could_not_be_put_back_is_said_and_a_stopped_service_is_not(self):
        self.want["gone"] = {"id": 3, "fams": set(), "text": "", "known": True}
        self.here, self.back, self.loose = False, False, [DB, "gone"]
        tablewatch.repair([{"pid": 9, "name": "nft"}])
        (f,) = tablewatch.findings(lambda pids: None)
        self.assertEqual((f["sev"], f["target"]["left"]), ("high", [DB]))
        self.assertIn("db.service", f["detail"])

    def told(self, who, times=1, ran_by=lambda pids: None):
        self.here = False
        for _ in range(times):
            tablewatch.repair(who)
        (f,) = tablewatch.findings(ran_by)
        return f

    def test_a_reload_of_the_host_firewall_is_only_information(self):
        unit = {"pid": 9, "name": "nft", "unit": "nftables.service", "cgroup": "system.slice/nftables.service"}
        for f in (self.told([unit]), self.told([{"pid": 9, "name": "nft"}], ran_by=lambda seen: "firewalld.service" if set(seen) == {9} else None)):
            self.assertEqual(f["sev"], "info")
            self.assertIsNone(intrusion.signal_of({**f, "sev": "high"}))
        self.assertEqual(self.told([unit], times=2)["sev"], "info")                            # `restart`: para y arranca
        f = self.told([unit], times=tablewatch.RELOADS + 1)                                    # sin parar, ya no es una recarga
        self.assertEqual((f["sev"], "unit" in f["target"]), ("high", False))
        # y no es el mismo aviso que el de un proceso suelto que se llama igual
        other = self.told([{"pid": 9, "name": "nft"}], ran_by=lambda pids: None)
        self.assertEqual({f["fp_key"], other["fp_key"]}, {"table_emptied|nftables.service, busy", "table_emptied|nft"})
        self.assertEqual(self.told([unit])["fp_key"], "table_emptied|nftables.service")
        self.back, self.loose = False, [WEB]
        f = self.told([unit])
        self.assertEqual((f["sev"], f["fp_key"]), ("high", "table_emptied|nftables.service, pending"))

    def test_anyone_else_is_a_high_alert_with_a_name(self):
        f = self.told([{"pid": 9, "name": "nft", "user": "ana", "unit": "session-3.scope", "parent": "bash", "cgroup": "user.slice/x"}])
        self.assertEqual((f["sev"], intrusion.signal_of(f)[0]), ("high", intrusion.EVASION))
        self.assertIn("nft (pid 9, ana, session-3.scope, bash)", f["detail"])
        # un servicio que se llama igual pero es de una cuenta no es el firewall del host
        f = self.told([{"pid": 9, "name": "nft", "unit": "nftables.service", "cgroup": "user.slice/user-1000.slice/nftables.service"}])
        self.assertEqual(f["sev"], "high")
        self.assertIn("alguien con root", self.told([])["detail"])

    def test_the_cause_holds_for_the_same_sweep(self):
        self.assertIsNone(tablewatch.cause())
        self.told([{"pid": 9, "name": "nft", "unit": "ufw.service", "cgroup": "system.slice/ufw.service"}])
        self.assertEqual(tablewatch.cause(), "ufw.service")
        self.assertIsNone(tablewatch.cause(now=time.time() + tablewatch.CAUSE_S + 5))
        found = nft._restore_found(True, 3, 3)
        self.assertEqual(found["sev"], "info")
        self.assertIn("ufw.service", found["detail"])
        self.told([{"pid": 9, "name": "nft", "user": "ana", "cgroup": "x"}])
        self.assertEqual(nft._restore_found(True, 3, 3)["sev"], "high")

    def test_the_cause_is_known_although_the_sweep_put_it_back_first_or_asks_too_soon(self):
        unit = {"pid": 9, "name": "nft", "unit": "ufw.service", "cgroup": "system.slice/ufw.service"}
        tablewatch._lately.append((time.time() - tablewatch.CAUSE_S - 5, [unit]))
        with mock.patch.object(tablewatch, "CAUSE_WAIT_S", 3.0):
            t = time.monotonic()
            self.assertIsNone(tablewatch.cause())                                             # de hace mucho
            self.assertLess(time.monotonic() - t, 1)                                          # sin vigía no hay a quién esperar
        tablewatch._lately.append((time.time() - 1, [unit]))
        self.assertEqual(tablewatch.cause(), "ufw.service")
        tablewatch._lately.append((time.time(), [{"pid": 8, "name": "x", "cgroup": "user.slice/x"}]))
        self.assertIsNone(tablewatch.cause())
        tablewatch._told[:] = ["ufw.service", time.time()]                                    # ya contado: lo de antes no vuelve
        self.assertEqual(tablewatch.cause(), "ufw.service")
        tablewatch._told[:] = [None, 0.0]
        tablewatch._lately.clear()
        with mock.patch.dict(tablewatch._state, mode="on"), mock.patch.object(tablewatch, "CAUSE_WAIT_S", 3.0):
            t = threading.Timer(0.1, lambda: tablewatch._lately.append((time.time(), [unit])))
            t.start()
            self.assertEqual(tablewatch.cause(), "ufw.service")
            t.join()
        tablewatch._lately.clear()
        with mock.patch.dict(tablewatch._state, mode="on"), mock.patch.object(tablewatch, "CAUSE_WAIT_S", 0.05):
            self.assertIsNone(tablewatch.cause())

    def test_a_unit_that_is_not_as_its_package_left_it_is_anyone_else(self):
        unit = {"pid": 9, "name": "nft", "unit": "nftables.service", "cgroup": "system.slice/nftables.service", "exe": "/usr/sbin/nft"}
        asked = []
        for as_installed, sev in ((True, "info"), (False, "high")):
            with mock.patch.object(tablewatch, "_as_installed", lambda u, exes, ok=as_installed: asked.append((u, exes)) or ok):
                f = self.told([unit, {"pid": 8, "name": "nft"}])
            self.assertEqual(f["sev"], sev)
        self.assertEqual(asked, [("nftables.service", {"/usr/sbin/nft"})] * 2)
        self.assertIn("nft (pid 9, nftables.service)", f["detail"])
        # una recarga no tapa lo que hizo otro en ese mismo barrido
        f = self.told([unit, {"pid": 8, "name": "x", "unit": "x.service", "cgroup": "system.slice/x.service", "exe": "/opt/x"}])
        self.assertEqual(f["sev"], "high")
        self.assertIn("x (pid 8, x.service)", f["detail"])
        for cg in ("system.slice/x.service/nftables.service", "system.slice/system-x.slice/nftables.service"):
            self.assertEqual(self.told([{**unit, "cgroup": cg}])["sev"], "high", cg)

    def test_which_unit_ran_it_according_to_systemd(self):
        at = 1782281100.0                                                                    # 2026-06-24 06:05:00 UTC

        def ran(pid, start, stop):
            return f"{{ path=/usr/sbin/nft ; argv[]=/usr/sbin/nft -f x ; ignore_errors=no ; start_time=[{start}] ; stop_time=[{stop}] ; pid={pid} ; code=exited ; status=0 }}"
        began, ended = "Wed 2026-06-24 06:04:58 UTC", "Wed 2026-06-24 06:04:59 UTC"
        fw = ["Id=firewalld.service", "ExecStart=" + ran(77, "Mon 2026-06-22 01:00:00 UTC", "n/a")]
        nf = ["Id=nftables.service", "ExecStart=" + ran(500, "Mon 2026-06-22 01:00:00 UTC", "Mon 2026-06-22 01:00:01 UTC"),
              "ExecReload=" + ran(812, began, ended), "ExecStop=" + ran(0, "n/a", "n/a")]
        for turn in (1, -1):   # systemd da `Id` lo primero o lo último, según la versión
            out = "\n".join(["Id=ufw.service", "", *fw[::turn], "", *nf[::turn]])
            with mock.patch.object(tablewatch.runcmd, "run", lambda *a, out=out, env=None, **k: mock.Mock(stdout=out if env["TZ"] == "UTC" else "")):
                self.assertEqual(tablewatch._ran_by({812: at}), "nftables.service")
                self.assertEqual(tablewatch._ran_by({5: at, 77: at}), "firewalld.service")
                for other in ({5: at}, {0: at}, {500: at}, {812: at - 10}, {812: at + tablewatch.ENDED_S}, {}):   # su número, en otro momento
                    self.assertIsNone(tablewatch._ran_by(other), other)
        for start, stop, want in ((began, ended, True), (began, "n/a", True), ("n/a", "n/a", False), (began, "", False), (began, "ayer", False),
                                  ("Wed 2026-06-24 06:05:01 UTC", "n/a", False), (began.replace("UTC", "CEST"), "n/a", False),
                                  (began.replace("06-24", "13-24"), "n/a", False), (began[4:], ended[4:], True)):
            self.assertIs(tablewatch._was_it(ran(812, start, stop), {812: at}), want, (start, stop))

    def test_each_one_goes_with_the_time_of_its_change(self):
        asked = []
        for at in (160.0, 100.0):
            tablewatch._events.append({"at": at, "table": True, "who": [{"pid": 9, "name": "nft"}, {"pid": 8, "name": "x", "cgroup": "y"}, {"pid": 7, "name": ""}],
                                       "services": [], "left": [], "ms": 1})
        tablewatch.findings(lambda seen: asked.append(seen))
        tablewatch._told[:] = [None, 0.0]
        tablewatch._lately.append((time.time() - 1, [{"pid": 9, "name": "nft"}]))
        tablewatch.cause(lambda seen: asked.append({p: round(time.time() - t) for p, t in seen.items()}))
        self.assertEqual(asked, [{9: 160.0}, {9: 1}])

    def test_who_already_ended_has_the_unit_of_its_exec(self):
        ident = {"unit": "system.slice/nftables.service", "uid": 0, "start": 5}
        with mock.patch.dict(execfanwatch._identities, {77: (time.monotonic(), ident), 78: (time.monotonic() - 9, ident)}, clear=True):
            self.assertEqual(tablewatch.author(77, "nft", "/no-esta"), {"pid": 77, "name": "nft", "cgroup": "system.slice/nftables.service",
                                                                        "unit": "nftables.service"})
            self.assertEqual(tablewatch.author(78, "nft", "/no-esta"), {"pid": 78, "name": "nft"})     # el pid ya puede ser de otro

    def test_who_already_ended_in_a_session_has_its_session_and_account(self):
        from arx.modules import egress
        proc = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, proc, True)
        cg = "user.slice/user-1000.slice/session-3.scope"
        with mock.patch.object(execfanwatch, "_read", lambda path: f"0::/{cg}\n"), \
                mock.patch.dict(execfanwatch._outside, clear=True), mock.patch.dict(execfanwatch._rejected, clear=True), \
                mock.patch.object(egress, "account", lambda uid: {1000: "ana"}[uid]):
            self.assertIsNone(execfanwatch._snapshot(-1, 77, ""))
            self.assertEqual(tablewatch.author(77, "nft", proc), {"pid": 77, "name": "nft", "cgroup": cg, "unit": "session-3.scope", "user": "ana"})
            self.assertTrue(execfanwatch.rejected(77))                                            # y netlink lo pregunta como antes
            self.assertEqual(execfanwatch.recent(77), cg)
            execfanwatch._outside[77] = (time.monotonic() - 9, cg)
            self.assertIsNone(execfanwatch.recent(77))
            # el mismo pid, dos veces: vale el último exec
            now = time.monotonic()
            execfanwatch._outside[77] = (now, cg)
            with mock.patch.dict(execfanwatch._identities, {77: (now - 1, {"unit": "system.slice/x.service"})}):
                self.assertEqual(execfanwatch.recent(77), cg)
                execfanwatch._outside[77] = (now - 1.5, cg)
                self.assertEqual(execfanwatch.recent(77), "system.slice/x.service")

    def test_what_is_kept_of_the_execs_outside_a_service_has_a_limit(self):
        with mock.patch.object(execfanwatch, "_read", lambda path: "0::/user.slice/x\n"), mock.patch.object(execfanwatch, "REJECTED_MAX", 3), \
                mock.patch.dict(execfanwatch._outside, {1: (time.monotonic() - 9, "viejo")}, clear=True), \
                mock.patch.dict(execfanwatch._rejected, clear=True):
            execfanwatch._snapshot(-1, 2, "")
            self.assertEqual(list(execfanwatch._outside), [2])                                    # lo caducado se olvida
            for pid in (3, 4, 2, 5):
                execfanwatch._snapshot(-1, pid, "")
            self.assertEqual(list(execfanwatch._outside), [4, 2, 5])

    def test_the_thread_repairs_on_the_notice_and_wakes_the_guard(self):
        ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        ours.setblocking(False)
        self.addCleanup(theirs.close)
        woken = []
        with mock.patch.object(tablewatch.os, "geteuid", lambda: 0), mock.patch.object(tablewatch, "_subscribe", lambda: ours), \
                mock.patch.object(tablewatch, "author", lambda pid, name: {"pid": pid, "name": name}):
            self.assertTrue(tablewatch.start(woken.append))
            self.addCleanup(tablewatch._state.update, mode="off")
            try:
                theirs.send(message(DELRULE, *names("arx", "output")) + commit(8, "nft"))      # nada que reponer
                self.here = False
                theirs.send(message(DELTABLE, *names("arx")) + commit(9, "nft"))
                end = time.monotonic() + 3
                while not woken and time.monotonic() < end:
                    time.sleep(0.01)
            finally:
                tablewatch.stop()
                theirs.send(b"\0" * 16)
                tablewatch._thread[0].join(3)
        self.assertFalse(tablewatch._thread[0].is_alive())
        self.assertEqual(woken[:1], ["table"])
        self.assertIn(9, [w["pid"] for w in tablewatch._events[0]["who"]])

    def test_it_is_put_back_before_asking_who_and_nothing_read_meanwhile_is_lost(self):
        ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        ours.setblocking(False)
        self.addCleanup(theirs.close)
        gone, when, repairs = message(DELTABLE, *names("arx")), [], []

        def put(want):
            when.append(time.monotonic())
            if len(when) == 1:   # quién fue llega cuando ya se está reponiendo, y detrás, otro cambio
                theirs.send(commit(9, "nft"))
                theirs.send(gone + commit(8, "x"))
            self.here = True
            return True
        real = tablewatch.repair

        def repair(*a):
            got = real(*a)
            repairs.append(got)
            if len(repairs) == 2:
                tablewatch._stop.set()
            return got
        self.here = False
        with mock.patch.object(cutchain, "put_back", put), mock.patch.object(tablewatch, "repair", repair), \
                mock.patch.object(tablewatch, "author", lambda pid, name: {"pid": pid, "name": name}):
            tablewatch._stop.clear()
            self.addCleanup(tablewatch._stop.clear)
            theirs.send(gone)
            limit = threading.Timer(4, tablewatch._stop.set)
            limit.start()
            self.addCleanup(limit.cancel)
            tablewatch._loop(lambda why: None, tablewatch._gen[0], ours)
        self.assertEqual((len(when), [w["pid"] for w in repairs[0]["who"]]), (1, [9, 8]))
        self.assertIsNone(repairs[1])                                                         # se volvió a mirar, y estaba todo

    def test_the_author_that_never_comes_does_not_stop_the_watch(self):
        ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        ours.setblocking(False)
        self.addCleanup(ours.close)
        self.addCleanup(theirs.close)
        with mock.patch.object(tablewatch, "AUTHOR_S", 0.05):
            t = time.monotonic()
            self.assertEqual(tablewatch._late(ours), (False, []))
            self.assertLess(time.monotonic() - t, 1)
            theirs.send(message(DELTABLE, *names("arx")))
            self.assertEqual(tablewatch._late(ours), (True, []))
            theirs.send(commit(9, "nft"))
            theirs.send(message(DELTABLE, *names("arx")))                                      # el siguiente, aún sin quién
            with mock.patch.object(tablewatch, "author", lambda pid, name: {"pid": pid, "name": name}):
                self.assertEqual(tablewatch._late(ours), (True, [{"pid": 9, "name": "nft"}]))

    def test_without_root_or_netlink_it_stays_with_the_sweep(self):
        with mock.patch.object(tablewatch.os, "geteuid", lambda: 1000):
            self.assertFalse(tablewatch.start(lambda why: None))
        self.here = None
        with mock.patch.object(tablewatch.os, "geteuid", lambda: 0):
            self.assertFalse(tablewatch.start(lambda why: None))
        self.assertEqual(tablewatch.status()["mode"], "unavailable")
        tablewatch._state["mode"] = "off"


class AsInstalled(unittest.TestCase):
    """¿Es quien gestiona el firewall del host, tal como lo puso su paquete?"""
    FRAGMENT, NFT = "/usr/lib/systemd/system/nftables.service", "/usr/sbin/nft"

    def ask(self, exes=(), fragment=FRAGMENT, dropins=(), risky=(), owners=None, whole=None):
        owners = {self.FRAGMENT: "nftables", self.NFT: "nftables", **(owners or {})}
        with mock.patch.object(provenance, "_unit_files", lambda u: (fragment, list(dropins))), \
                mock.patch.object(provenance, "_risky_dropins", lambda d: list(risky)), \
                mock.patch.object(provenance, "package_of", owners.get), \
                mock.patch.object(tablewatch.os.path, "realpath", lambda p: p), \
                mock.patch.object(provenance, "intact", lambda p, pkg: {**dict.fromkeys(owners, True), **(whole or {})}[p]):
            return tablewatch._as_installed("nftables.service", set(exes))

    def test_its_unit_and_its_program_come_from_its_package_unchanged(self):
        self.assertTrue(self.ask())
        self.assertTrue(self.ask([self.NFT], dropins=["/etc/systemd/system/nftables.service.d/limits.conf"]))
        for why, given in (("sin unidad", {"fragment": None}), ("de nadie", {"fragment": "/etc/systemd/system/nftables.service"}),
                           ("cambiada", {"whole": {self.FRAGMENT: False}}), ("no se sabe", {"whole": {self.FRAGMENT: None}}),
                           ("con otra orden encima", {"risky": ["x.conf"]}), ("otro programa", {"exes": ["/opt/nft"]}),
                           ("su programa, cambiado", {"exes": [self.NFT], "whole": {self.NFT: False}})):
            self.assertFalse(self.ask(**given), why)

    def test_what_cannot_be_checked_is_not_taken_as_good(self):
        with mock.patch.object(provenance, "_unit_files", side_effect=provenance.NoAnswer("dpkg")):
            self.assertFalse(tablewatch._as_installed("nftables.service", set()))


class Services(Files):
    def setUp(self):
        super().setUp()
        self.s = {"unit": "nginx.service", "status": "watching", "enforced": True, "ids": ["100"],
                  "dest": {"tcp|203.0.113.0/24|443": {"n": 9}}}
        self.ids = {WEB: "101"}
        for p in (mock.patch.object(profile, "_cgroup_id", self.ids.get), mock.patch.object(profile, "_cgroup_exists", self.ids.get)):
            p.start()
            self.addCleanup(p.stop)

    def test_a_service_loads_the_chain_and_then_its_list_before_it_starts(self):
        with mock.patch.object(profile.runcmd, "tool", lambda name: "/usr/sbin/nft"):
            text = profile.dropin_text(WEB)
        pre = [ln for ln in text.splitlines() if ln.startswith("ExecStartPre=")]
        self.assertEqual(len(pre), 2)
        self.assertTrue(all(ln.startswith("ExecStartPre=-+/usr/sbin/nft -f ") for ln in pre))   # si falla, arranca igual
        self.assertTrue(pre[0].endswith(cutchain.path()))
        self.assertIn("nginx.service", pre[1])

    def test_who_is_cut_now(self):
        got = profile.enforced_now({WEB: self.s, DB: {**self.s}, "x": {**self.s, "enforced": False}})
        self.assertEqual(list(got), [WEB])                                                     # DB no está en marcha
        self.assertEqual((got[WEB]["id"], got[WEB]["fams"], got[WEB]["barred"], got[WEB]["known"]), (101, {"4"}, set(), False))
        self.s["ids"].append("101")
        self.assertTrue(profile.enforced_now({WEB: self.s})[WEB]["known"])

    def started(self, have, pinned=True):
        with mock.patch.object(cutchain, "loaded", lambda name: have), mock.patch.object(profile, "_pin", lambda p, s: pinned), \
                mock.patch.object(profile, "opened_outside", lambda paths, subjects: []):
            return profile._started_loose([(WEB, self.s, "101")])

    def test_a_start_without_its_cut_is_said_and_put_in_place(self):
        self.assertEqual(self.started({101}), [])
        self.assertEqual(self.started(None), [])                                               # no se pudo leer
        (f,) = self.started({100})
        self.assertEqual((f["sev"], f["kind"], f["target"]["restored"]), ("high", "cut_late", True))
        (g,) = self.started({100}, pinned=False)
        self.assertGreater(len(g["detail"]), len(f["detail"]))
        self.ids[WEB] = "102"                                                                  # otro arranque entre medias
        self.assertEqual(self.started({100}), [])

    def test_what_it_opened_meanwhile_and_is_still_open(self):
        def sock(dst, port=443, src="10.0.0.5", cg=101):
            return {"cgroup": cg, "dst": dst, "dport": port, "src": src}
        socks = [sock("203.0.113.9"), sock("198.51.100.7"), sock("198.51.100.7"), sock("::ffff:198.51.100.8", 8443),
                 sock("127.0.0.1", 9000), sock("10.0.0.5", 9000), sock("198.51.100.9", cg=5)]
        got = profile.opened_outside([WEB], {WEB: self.s}, socks, lambda cg: WEB if cg == 101 else DB)
        self.assertEqual([(f["target"]["ip"], f["target"]["port"]) for f in got], [("198.51.100.7", 443), ("198.51.100.8", 8443)])
        self.assertEqual({f["sev"] for f in got}, {"high"})
        self.assertEqual(profile.opened_outside([DB], {WEB: self.s}, socks), [])


class Table(unittest.TestCase):
    def setUp(self):
        before = dict(nft._tracking)
        self.addCleanup(nft._tracking.update, before)
        nft._tracking.update(epoch=5, ok_until=99.0, handle=None)

    def test_another_table_with_the_same_name_is_another_epoch(self):
        for handle, epoch in ((3, 5), (3, 5), (None, 5), (8, 6), (8, 6)):
            nft._note_table(handle)
            self.assertEqual(nft._tracking["epoch"], epoch, handle)
        self.assertEqual(nft._tracking["ok_until"], 0.0)

    def test_the_handle_comes_in_the_answer_of_the_kernel(self):
        reply = message(0, attr(1, b"arx\0"), attr(2, b"\0\0\0\0"), attr(4, struct.pack("!Q", 77)))
        self.assertEqual(nft._table_handle(reply), 77)
        self.assertIsNone(nft._table_handle(message(0, attr(1, b"arx\0"))))
        self.assertIsNone(nft._table_handle(reply[:-4]))


class Boot(Files):
    def test_the_boot_puts_the_chain_if_some_service_uses_it(self):
        loads = []
        with mock.patch.object(confinement._base, "_is_linux_root", lambda: True), mock.patch.object(nft, "_nft_available", lambda: True), \
                mock.patch.object(nft, "_nft_setup", lambda: True), mock.patch.object(confinement, "_nft_setup_confine", lambda: False), \
                mock.patch.object(nft, "restore_kernel_blocks", lambda: None), \
                mock.patch.object(profile, "_nft_script", lambda t: loads.append(t) or True):
            confinement.boot_restore()
            self.assertNotIn(cutchain.text(), loads)
            cutchain.write()
            confinement.boot_restore()
        self.assertIn(cutchain.text(), loads)


class Wiring(unittest.TestCase):
    def test_a_removed_table_wakes_the_guard_and_is_never_learned(self):
        self.assertEqual(guard.WAKE_GAP_S["table"], 5.0)
        self.assertIn("table_emptied", decisions.NEVER_LEARN)
        with mock.patch.object(tablewatch, "findings", lambda: [{"kind": "table_emptied"}]):
            self.assertIn({"kind": "table_emptied"}, guard._tamper({"sysctl": {}}, {"sets": {"sysctl": {}}}))


if __name__ == "__main__":
    unittest.main()
