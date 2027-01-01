"""A4 (ATT&CK): lo que un intruso apaga para que no le estorbe ni le vean. El cortafuegos del host vaciado
(`iptables -F`), los sysctl del núcleo debilitados (`sysctl -w kernel.randomize_va_space=0`), los registros clave
borrados (`rm -rf /var/log/messages`), la auditoría del núcleo apagada (`auditctl -e 0`) y SELinux endurecido después
del sellado (que entonces no avisaba de `setenforce 0`)."""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import auditwake, boxrules, mac, sensors, tamper  # noqa: E402


def chain(table, name, policy="accept", family="ip", hook="input"):
    return {"chain": {"family": family, "table": table, "name": name, "hook": hook, "policy": policy, "type": "filter"}}


def rule(table, name, verdict, family="ip"):
    expr = [{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 21}},
            {"counter": {"packets": 0, "bytes": 0}}, verdict]
    return {"rule": {"family": family, "table": table, "chain": name, "expr": expr}}


def ruleset(*objs):
    return {"nftables": [{"metainfo": {"version": "1.1"}}, *objs]}


FULL = ruleset(chain("filter", "INPUT", "drop"), rule("filter", "INPUT", {"accept": None}),
               rule("filter", "INPUT", {"drop": None}), chain("filter", "OUTPUT"),
               rule("filter", "OUTPUT", {"reject": {"type": "tcp reset"}}),
               chain("arx", "input", "accept", family="inet"), rule("arx", "input", {"drop": None}, family="inet"),
               chain("filter", "DOCKER", hook=None))   # sin hook: no es una cadena base


def newgen(gen, pid, name):
    def attr(kind, body):
        ln = 4 + len(body)
        return struct.pack("=HH", ln, kind) + body + b"\0" * ((4 - ln % 4) % 4)
    payload = struct.pack("=BBH", 0, 0, 0) + attr(1, struct.pack("!I", gen)) + attr(2, struct.pack("!I", pid)) + \
        attr(3, name.encode() + b"\0")
    return struct.pack("=IHHII", 16 + len(payload), (10 << 8) | 15, 0, 0, 0) + payload


def change(mtype, family, table):
    """Un aviso de cambio de nf_tables (p. ej. NEWSETELEM=12) en `family`/`table`."""
    body = table.encode() + b"\0"
    ln = 4 + len(body)
    payload = struct.pack("=BBH", family, 0, 0) + struct.pack("=HH", ln, 1) + body + b"\0" * ((4 - ln % 4) % 4)
    return struct.pack("=IHHII", 16 + len(payload), (10 << 8) | mtype, 0, 0, 0) + payload


def box_rule(*match, table="raw", name="PREROUTING", family="ip", verdict=None):
    return {"rule": {"family": family, "table": table, "chain": name,
                     "expr": [*({"match": m} for m in match), {"counter": {"packets": 0, "bytes": 0}},
                              verdict or {"drop": None}]}}


def daddr(a, proto="ip"):
    return {"op": "==", "left": {"payload": {"protocol": proto, "field": "daddr"}}, "right": a}


def not_from(iface):
    return {"op": "!=", "left": {"meta": {"key": "iifname"}}, "right": iface}


def dport(n, proto="tcp"):
    return {"op": "==", "left": {"payload": {"protocol": proto, "field": "dport"}}, "right": n}


class ContainerRules(unittest.TestCase):
    """Docker 28 pone reglas de descarte en «raw PREROUTING» por cada contenedor y las quita al pararlo, con iptables:
    que se vayan con él no es dejar de defender; que se quiten con el contenedor en marcha, sí."""
    RAW = chain("raw", "PREROUTING", hook="prerouting")
    ONE = box_rule(daddr("172.17.0.2"), not_from("docker0"))
    TWO = box_rule(daddr("172.17.0.3"), not_from("docker0"))
    PORT = box_rule(daddr("127.0.0.1"), not_from("lo"), dport(8080))
    TCP = "  sl  local_address rem_address   st\n"

    def setUp(self):
        self.addCleanup(tamper._fw.update, dict(tamper._fw))
        tamper._fw.update(gen=None, snap=None, listed_at=-1e9, cost=0.0, sock=None, sock_err="test", committers=[])
        self.proc = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.proc, True)
        self.process(1, "net:[1]", "10.0.0.5")
        p = mock.patch.object(boxrules.without, "__defaults__", (self.proc,))
        p.start()
        self.addCleanup(p.stop)

    def process(self, pid, ns, *addresses, tcp="", v6=""):
        net = os.path.join(self.proc, str(pid), "net")
        os.makedirs(net)
        os.makedirs(os.path.join(self.proc, str(pid), "ns"))
        os.symlink(ns, os.path.join(self.proc, str(pid), "ns", "net"))
        trie = "".join(f"           |-- {a}\n              /32 host LOCAL\n" for a in ("127.0.0.1", *addresses))
        for name, text in (("fib_trie", trie), ("if_inet6", v6), ("tcp", self.TCP + tcp), ("udp", self.TCP)):
            with open(os.path.join(net, name), "w") as f:
                f.write(text)

    def change(self, before, after):
        run = lambda objs, gen: tamper.firewall(now=time.monotonic() + 1000 * gen, generation=lambda: gen,   # noqa: E731
                                                lister=lambda: ruleset(*objs))
        self.assertEqual(run(before, 1), [])
        tamper._fw["committers"] = [(2, 99, "iptables")]
        return [(f["target"]["what"], f["sev"]) for f in run(after, 2)]

    def test_the_rule_of_a_stopped_container_goes_with_it(self):
        self.process(20, "net:[2]", "172.17.0.3")
        self.assertEqual(self.change([self.RAW, self.ONE, self.TWO], [self.RAW, self.TWO]), [])

    def test_the_last_ones_leave_the_chain_empty(self):
        self.assertEqual(self.change([self.RAW, self.ONE, self.TWO, self.PORT], [self.RAW]), [])

    def test_removed_while_the_container_runs_it_is_said(self):
        self.process(20, "net:[2]", "172.17.0.2")
        self.assertEqual(self.change([self.RAW, self.ONE, self.TWO], [self.RAW, self.TWO]), [("drops", "med")])

    def test_only_what_ended_is_left_out(self):
        self.process(20, "net:[2]", "172.17.0.2")
        self.assertEqual(self.change([self.RAW, self.ONE, self.TWO], [self.RAW]), [("drops", "med")])
        other = rule("raw", "PREROUTING", {"drop": None})
        tamper._fw.update(gen=None, snap=None, listed_at=-1e9)
        self.assertEqual(self.change([self.RAW, self.TWO, other], [self.RAW]), [("drops", "med")])

    def test_a_published_port_still_attended_is_said(self):
        shutil.rmtree(os.path.join(self.proc, "1"))
        self.process(1, "net:[1]", "10.0.0.5", tcp="   0: 0100007F:1F90 00000000:0000 0A\n")
        self.assertEqual(self.change([self.RAW, self.PORT], [self.RAW]), [("drops", "med")])

    def test_a_published_port_still_redirected_is_said(self):
        nat = {"rule": {"family": "ip", "table": "nat", "chain": "DOCKER",
                        "expr": [{"match": dport(8080)}, {"dnat": {"addr": "172.17.0.2", "port": 80}}]}}
        self.assertEqual(self.change([self.RAW, self.PORT, nat], [self.RAW, nat]), [("drops", "med")])

    def test_what_cannot_be_read_counts_as_there(self):
        self.process(20, "net:[2]", "172.17.0.9")
        read = boxrules._read

        def refused(path):
            if "/20/" in path:
                raise PermissionError(1, "no")
            return read(path)
        with mock.patch.object(boxrules, "_read", refused):
            self.assertEqual(self.change([self.RAW, self.ONE], [self.RAW]), [("drops", "med")])

    def test_a_process_that_ends_meanwhile_does_not_matter(self):
        self.process(20, "net:[2]", "172.17.0.9")
        os.unlink(os.path.join(self.proc, "20", "net", "fib_trie"))
        self.assertEqual(self.change([self.RAW, self.ONE], [self.RAW]), [])

    def test_ipv6_addresses(self):
        six = box_rule(daddr("fd00::2", "ip6"), not_from("br-1"), family="ip6")
        raw6 = chain("raw", "PREROUTING", family="ip6", hook="prerouting")
        self.assertEqual(self.change([raw6, six], [raw6]), [])
        tamper._fw.update(gen=None, snap=None, listed_at=-1e9)
        self.process(20, "net:[2]", v6="fd000000000000000000000000000002 02 40 00 80 eth0\n")
        self.assertEqual(self.change([raw6, six], [raw6]), [("drops", "med")])

    def unread(self, *ports, nat=()):
        """Lo que escribe nft 1.0.2 para las reglas de esos puertos, con iptables-nft-save a su lado."""
        rules = [box_rule(not_from("lo"), {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": "tcp"},
                          daddr("127.0.0.1")) for _ in ports]
        for r in rules:
            r["rule"]["expr"].insert(3, {"xt": None})
        raw = [f"-A PREROUTING -d 127.0.0.1/32 ! -i lo -p tcp -m tcp --dport {p} -j DROP" for p in ports]
        sent = [f"-A DOCKER -d 127.0.0.1/32 ! -i docker0 -p tcp -m tcp --dport {p} -j DNAT --to-destination 172.17.0.2:80"
                for p in nat] + ["-A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE"]
        return rules, {("ip", "raw"): raw, ("ip", "nat"): sent}

    def changed_unread(self, before, after, nat=()):
        """Como `change`, con los puertos de antes y de después; `nat`: los que siguen redirigidos después."""
        masq = {"rule": {"family": "ip", "table": "nat", "chain": "POSTROUTING", "expr": [{"xt": None}]}}
        (one, s1), (two, s2) = self.unread(*before), self.unread(*after, nat=nat)
        says = [s1, s2]
        with mock.patch.object(boxrules, "_saved", lambda f, t: (says.pop(0) if t == "raw" and len(says) > 1
                                                                 else says[0])[(f, t)]):
            return self.change([self.RAW, *one, masq], [self.RAW, *two, masq])

    def test_a_port_that_nft_cannot_write_is_taken_from_iptables(self):
        self.assertEqual(self.changed_unread([8080, 8081], [8081]), [])
        tamper._fw.update(gen=None, snap=None, listed_at=-1e9)
        self.assertEqual(self.changed_unread([8080], []), [])

    def test_it_is_said_if_that_port_is_still_served_or_redirected(self):
        self.assertEqual(self.changed_unread([8080, 8081], [8081], nat=[8080]), [("drops", "med")])
        tamper._fw.update(gen=None, snap=None, listed_at=-1e9)
        shutil.rmtree(os.path.join(self.proc, "1"))
        self.process(1, "net:[1]", "10.0.0.5", tcp="   0: 0100007F:1F90 00000000:0000 0A\n")
        self.assertEqual(self.changed_unread([8080, 8081], [8081]), [("drops", "med")])

    def test_a_port_nobody_can_tell_counts_as_there(self):
        rules, _ = self.unread(8080, 8081)
        for answer in (None, [], ["-A PREROUTING -d 127.0.0.1/32 ! -i lo -p tcp -m tcp --dport 8080 -j DROP"]):
            tamper._fw.update(gen=None, snap=None, listed_at=-1e9)
            with mock.patch.object(boxrules, "_saved", lambda f, t, a=answer: a):
                self.assertEqual(self.change([self.RAW, *rules], [self.RAW, rules[0]]), [("drops", "med")])

    def test_only_the_exact_form_is_recognised(self):
        t = lambda r: boxrules.token(r["rule"]["expr"])   # noqa: E731
        self.assertEqual(t(self.ONE), ("addr", "172.17.0.2"))
        self.assertEqual(t(self.PORT), ("port", "tcp", 8080))
        for r in (box_rule(daddr("172.17.0.2")), box_rule(not_from("docker0")),
                  box_rule(daddr({"prefix": {"addr": "172.17.0.0", "len": 16}}), not_from("docker0")),
                  box_rule(daddr("172.17.0.2"), not_from("docker0"), dport(22)),
                  box_rule(daddr("10.0.0.5"), not_from("lo"), dport(22)),
                  box_rule(daddr("172.17.0.2"), not_from("docker0"), verdict={"accept": None}),
                  box_rule(daddr("172.17.0.2"), not_from("docker0"), verdict={"xt": {"name": "comment"}})):
            self.assertIsNone(t(r), r)


class OwnChanges(unittest.TestCase):
    """Perfil de campo (9-dic): la lista blanca del freno de inundaciones y los sets de conexiones de Arx cambian la
    generación cada pocos minutos; el cortafuegos del host se volvía a listar entero por cambios que eran de Arx."""

    def setUp(self):
        self.addCleanup(tamper._fw.update, dict(tamper._fw))

    def test_which_changes_are_foreign(self):
        self.assertFalse(tamper.foreign_change(change(12, 1, "arx") + change(14, 1, "arx") + newgen(7, 1, "nft")))
        self.assertTrue(tamper.foreign_change(change(8, 2, "filter")))        # una regla quitada de ip filter
        self.assertTrue(tamper.foreign_change(change(12, 2, "arx")))          # ip arx no es inet arx
        self.assertTrue(tamper.foreign_change(change(2, 1, "firewalld")))     # una tabla borrada
        self.assertTrue(tamper.foreign_change(change(99, 1, "x")))            # un tipo desconocido: ante la duda, sí
        self.assertTrue(tamper.foreign_change(b"\x05\x00\x00\x00" + b"\0" * 12))   # bloque roto: sí
        self.assertFalse(tamper.foreign_change(newgen(8, 1, "nft")))

    def _run(self, gen, lister):
        return tamper.firewall(now=time.monotonic(), generation=lambda: gen, lister=lister)

    def test_arx_only_changes_are_not_listed_again(self):
        listed = []
        lister = lambda: listed.append(1) or FULL   # noqa: E731
        tamper._fw.update(gen=None, snap=None, listed_at=-1e9, cost=0.0, sock=object(), sock_err=None,
                          committers=[], lost=False, foreign=False, announced=None)
        with mock.patch.object(tamper, "_drain_committers", lambda: None):
            self._run(10, lister)                      # el primero, siempre
            tamper._fw.update(listed_at=-1e9, announced=11, foreign=False)
            self.assertEqual(self._run(11, lister), [])
            self.assertEqual(len(listed), 1)           # solo cambió inet arx: no se lista
            self.assertEqual(tamper._fw["gen"], 11)
            tamper._fw.update(listed_at=-1e9, announced=12, foreign=True)
            self._run(12, lister)
            self.assertEqual(len(listed), 2)           # un cambio ajeno: sí
            tamper._fw.update(listed_at=-1e9, announced=12, foreign=False)
            self._run(13, lister)                      # el aviso de la 13 aún no ha llegado: se lista
            self.assertEqual(len(listed), 3)
            tamper._fw.update(listed_at=-1e9, announced=14, foreign=False, lost=True)
            self._run(14, lister)                      # se perdieron avisos: se lista
            self.assertEqual(len(listed), 4)


class Journal(unittest.TestCase):
    """ATT&CK A5 (T1685.006): borrar el diario de systemd (`journalctl --vacuum-time=0`, `rm`) y dejarlo solo en memoria
    (`Storage=none`) no se veía."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.addCleanup(tamper._journal.clear)
        tamper._journal.clear()
        self.m = os.path.join(self.d, "0123456789abcdef0123456789abcdef")
        os.makedirs(self.m)

    def touch(self, name):
        open(os.path.join(self.m, name), "w").close()

    def test_rotation_and_pruning_are_journald(self):
        self.touch("system.journal")
        for i in range(5):
            self.touch(f"system@abc-{i:016x}-{i:016x}.journal")
        self.assertEqual(tamper.journal(self.d), [])                       # el primer barrido solo mira
        ino = os.lstat(os.path.join(self.m, "system.journal")).st_ino
        os.rename(os.path.join(self.m, "system.journal"), os.path.join(self.m, "system@abc-9-9.journal"))
        self.touch("system.journal")                                       # rotó: el inodo quedó como archivado
        os.unlink(os.path.join(self.m, "system@abc-0000000000000000-0000000000000000.journal"))   # poda del más viejo
        self.assertEqual(tamper.journal(self.d), [])
        self.assertIn(ino, [os.lstat(os.path.join(self.m, n)).st_ino for n in os.listdir(self.m)])

    def test_vacuum_to_zero_and_a_deleted_active_file_are_tamper(self):
        self.touch("system.journal")
        for i in range(4):
            self.touch(f"system@abc-{i}-{i}.journal")
        tamper.journal(self.d)
        for n in os.listdir(self.m):
            if "@" in n:
                os.unlink(os.path.join(self.m, n))
        f = tamper.journal(self.d)
        self.assertEqual([(x["kind"], x["sev"], x["target"]["what"]) for x in f], [("log_tamper", "high", "emptied")])
        os.unlink(os.path.join(self.m, "system.journal"))
        f = tamper.journal(self.d)
        self.assertEqual([x["target"]["what"] for x in f], ["gone"])

    def test_storage_none_is_reported_hardening_is_not(self):
        conf = os.path.join(self.d, "journald.conf")
        dropins = os.path.join(self.d, "journald.conf.d")
        os.makedirs(dropins)
        with open(conf, "w") as f:
            f.write("[Journal]\n#Storage=auto\n")
        paths = (conf, dropins)
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.d}):
            self.assertEqual(tamper.journald_storage(paths), [])            # aprende «auto»
            with open(conf, "w") as f:
                f.write("[Journal]\n#Storage=none\n")                     # un comentario: nada cambia (la prueba de Atomic)
            self.assertEqual(tamper.journald_storage(paths), [])
            with open(os.path.join(dropins, "90-x.conf"), "w") as f:
                f.write("[Journal]\nStorage=none\n")
            out = tamper.journald_storage(paths)
            self.assertEqual([(x["kind"], x["sev"]) for x in out], [("log_tamper", "high")])
            self.assertEqual(tamper.journald_storage(paths), [])            # una vez
            with open(os.path.join(dropins, "90-x.conf"), "w") as f:
                f.write("[Journal]\nStorage=persistent\n")
            self.assertEqual(tamper.journald_storage(paths), [])            # endurecer: sin aviso


class ProgramRisk(unittest.TestCase):
    def test_an_empty_pipe_is_not_a_crash(self):
        """Revisión de código: core_pattern «|» (o «|   ») tumbaba la comprobación con IndexError."""
        for value in ("|", "|   ", "", "   "):
            self.assertIsNone(tamper._program_risk(value))
        self.assertEqual(tamper._program_risk("|/tmp/x %p"), "crit")


class Firewall(unittest.TestCase):
    def setUp(self):
        self.addCleanup(tamper._fw.update, dict(tamper._fw))
        tamper._fw.update(gen=None, snap=None, listed_at=-1e9, cost=0.0, sock=None, sock_err="test", committers=[])

    def test_summary_is_base_chains_without_arx(self):
        s = tamper.summarize(FULL)
        self.assertEqual(set(s), {"ip filter INPUT", "ip filter OUTPUT"})
        self.assertEqual((s["ip filter INPUT"]["rules"], s["ip filter INPUT"]["drops"]), (2, 1))
        self.assertEqual(s["ip filter OUTPUT"]["drops"], 1)   # reject también defiende

    def test_flush_policy_and_removed_drops(self):
        before = tamper.summarize(FULL)
        flushed = ruleset(chain("filter", "INPUT", "accept"), chain("filter", "OUTPUT"))
        what = {(w["chain"], w["what"], w["sev"]) for w in tamper.weakenings(before, tamper.summarize(flushed))}
        self.assertEqual(what, {("ip filter INPUT", "policy", "high"), ("ip filter INPUT", "flushed", "high"),
                                ("ip filter OUTPUT", "drops", "med")})   # su única regla: quitar una no es vaciar
        one = ruleset(chain("filter", "INPUT", "drop"), rule("filter", "INPUT", {"accept": None}),
                      chain("filter", "OUTPUT"), rule("filter", "OUTPUT", {"reject": None}))
        w = tamper.weakenings(before, tamper.summarize(one))
        self.assertEqual([(x["what"], x["sev"]) for x in w], [("drops", "med")])
        gone = tamper.weakenings(before, tamper.summarize(ruleset()))
        self.assertEqual({x["what"] for x in gone}, {"gone"})

    def test_an_accept_only_chain_losing_rules_is_not_a_weakening(self):
        a = ruleset(chain("filter", "FORWARD", hook="forward"), rule("filter", "FORWARD", {"accept": None}))
        self.assertEqual(tamper.weakenings(tamper.summarize(a), tamper.summarize(ruleset())), [])

    def test_the_newgen_notice_says_who(self):
        data = newgen(41, 1234, "iptables") + newgen(42, 77, "dockerd")
        self.assertEqual(tamper.parse_newgen(data), [(41, 1234, "iptables"), (42, 77, "dockerd")])
        self.assertEqual(tamper.parse_newgen(b"\x00" * 10), [])

    def run_fw(self, listing, gen, committers=()):
        tamper._fw["committers"] = list(committers)
        return tamper.firewall(now=time.monotonic() + 1000 * gen, generation=lambda: gen, lister=lambda: listing)

    def test_only_on_a_new_generation_and_with_who(self):
        self.assertEqual(self.run_fw(FULL, 1), [])                      # la primera vez solo mira
        with mock.patch.object(tamper, "_list_ruleset", side_effect=AssertionError("no debe listar")):
            self.assertEqual(tamper.firewall(now=time.monotonic() + 5000, generation=lambda: 1), [])
        flushed = ruleset(chain("filter", "INPUT", "drop"), chain("filter", "OUTPUT"))
        out = self.run_fw(flushed, 2, [(2, 4321, "iptables")])
        self.assertTrue(out)
        self.assertEqual(sorted((f["target"]["chain"], f["sev"]) for f in out),
                         [("ip filter INPUT", "high"), ("ip filter OUTPUT", "med")])
        self.assertTrue(all(f["kind"] == "firewall_weakened" for f in out))
        self.assertIn("lo hizo iptables (pid 4321)", out[0]["detail"])

    def test_managers_do_not_count_and_the_system_tool_is_medium(self):
        self.run_fw(FULL, 1)
        self.assertEqual(self.run_fw(ruleset(chain("filter", "INPUT"), chain("filter", "OUTPUT")), 2,
                                     [(2, 9, "dockerd")]), [])
        tamper._fw.update(snap=tamper.summarize(FULL), gen=2)
        out = self.run_fw(ruleset(chain("filter", "INPUT"), chain("filter", "OUTPUT")), 3, [(3, 9, "firewalld")])
        self.assertTrue(out and all(f["sev"] == "med" for f in out))

    def test_listing_is_throttled_by_its_own_cost(self):
        tamper._fw.update(listed_at=100.0, cost=5.0, snap={}, gen=1)
        with mock.patch.object(tamper, "_list_ruleset", side_effect=AssertionError("demasiado pronto")):
            self.assertEqual(tamper.firewall(now=150.0, generation=lambda: 2), [])   # 20 × 5 s = 100 s


class Sysctls(unittest.TestCase):
    KNOWN = ["kernel.randomize_va_space=2", "kernel.yama.ptrace_scope=1", "fs.suid_dumpable=0",
             "kernel.core_pattern=|/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h",
             "kernel.modprobe=/sbin/modprobe", "kernel.dmesg_restrict=0"]

    def test_aslr_off_is_high_with_how_to_put_it_back(self):
        found, adopt, _ = tamper.sysctl_check(self.KNOWN, ["kernel.randomize_va_space=0"])
        self.assertEqual([(f["kind"], f["sev"]) for f in found], [("sysctl_weakened", "high")])
        self.assertIn("sysctl -w kernel.randomize_va_space=2", found[0]["why"])
        self.assertEqual((found[0]["set"], found[0]["item"]), ("sysctl", "kernel.randomize_va_space=0"))
        self.assertEqual(adopt, [])

    def test_le_keys_and_unchanged_values(self):
        found, _, _ = tamper.sysctl_check(self.KNOWN, ["fs.suid_dumpable=2", "kernel.yama.ptrace_scope=1"])
        self.assertEqual([f["target"]["key"] for f in found], ["fs.suid_dumpable"])

    def test_hardening_after_the_seal_is_adopted(self):
        found, adopt, retire = tamper.sysctl_check(self.KNOWN, ["kernel.dmesg_restrict=1"])
        self.assertEqual((found, adopt, retire), ([], ["kernel.dmesg_restrict=1"], ["kernel.dmesg_restrict=0"]))

    def test_core_pattern_and_modprobe_by_who_runs(self):
        from arx.modules import pkgdb
        with mock.patch.object(pkgdb, "owner", lambda p: "apport" if p.startswith("/usr/") else None):
            sev = lambda v: tamper.sysctl_check(self.KNOWN, [v])[0][0]["sev"]   # noqa: E731
            self.assertEqual(sev("kernel.core_pattern=|/tmp/.x %p"), "crit")
            self.assertEqual(sev("kernel.core_pattern=|/opt/evil/h %p"), "crit")   # de ningún paquete
            self.assertEqual(sev("kernel.core_pattern=|/usr/share/apport/apport -p%p"), "med")
            self.assertEqual(sev("kernel.core_pattern=core.%p"), "low")
            self.assertEqual(sev("kernel.modprobe=/dev/shm/m"), "crit")

    def test_items_read_from_proc_sys(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "kernel"))
        with open(os.path.join(d, "kernel", "randomize_va_space"), "w") as f:
            f.write("2\n")
        self.assertEqual(tamper.sysctl_items(d), ["kernel.randomize_va_space=2"])


class Logs(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.addCleanup(tamper._logs.clear)
        tamper._logs.clear()
        self.p = os.path.join(self.d, "messages")
        with open(self.p, "w") as f:
            f.write("x" * 1000)

    def test_deleted_without_rotation(self):
        self.assertEqual(tamper.logs([self.p]), [])
        os.unlink(self.p)
        out = tamper.logs([self.p], now=time.time() + 3600)
        self.assertEqual([(f["kind"], f["sev"], f["target"]["what"]) for f in out], [("log_tamper", "high", "gone")])
        self.assertEqual(tamper.logs([self.p]), [])                     # una vez

    def test_rotation_is_not_deletion(self):
        tamper.logs([self.p])
        os.rename(self.p, self.p + ".1")                                # logrotate: el mismo inodo, al lado
        self.assertEqual(tamper.logs([self.p], now=time.time() + 3600), [])

    def test_emptied_and_copytruncate(self):
        tamper.logs([self.p])
        open(self.p, "w").close()
        out = tamper.logs([self.p], now=time.time() + 3600)
        self.assertEqual([f["target"]["what"] for f in out], ["emptied"])
        with open(self.p, "w") as f:
            f.write("y" * 500)
        tamper.logs([self.p])
        shutil.copy(self.p, self.p + "-20261209")                       # copytruncate: la copia, recién hecha
        open(self.p, "w").close()
        self.assertEqual(tamper.logs([self.p]), [])


class AuditOff(unittest.TestCase):
    def test_the_kernel_record_wakes_the_check(self):
        rec = (b'type=CONFIG_CHANGE msg=audit(1765280000.123:456): op=set audit_enabled=0 old=1 auid=0 ses=3 '
               b'subj=unconfined res=1\n')
        self.assertTrue(auditwake._AUDIT_OFF.search(rec))
        self.assertFalse(auditwake._AUDIT_OFF.search(rec.replace(b"enabled=0", b"enabled=1")))

    def test_switched_off_is_switched_back_on_and_said(self):
        state = {"e": "0"}
        calls = []

        def run(args):
            calls.append(args)
            if args == ["auditctl", "-e", "1"]:
                state["e"] = "1"
                return "enabled 1"
            return f"enabled {state['e']}\nfailure 1\npid 812"
        out = sensors.audit_enabled_findings(run)
        self.assertEqual([(f["kind"], f["sev"]) for f in out], [("audit_blind", "high")])
        self.assertIn("vuelta a encender", out[0]["detail"])
        self.assertIn(["auditctl", "-e", "1"], calls)
        self.assertEqual(sensors.audit_enabled_findings(run), [])        # encendida: nada

    def test_it_says_so_when_it_cannot(self):
        out = sensors.audit_enabled_findings(lambda a: None if a[1] == "-e" else "enabled 0")
        self.assertIn("no se pudo volver a encender", out[0]["detail"])


class MacHardenedAfterTheSeal(unittest.TestCase):
    def test_enforcing_after_a_permissive_seal_is_adopted_and_then_defended(self):
        known = ["selinux:permissive", "selinux-config:permissive", "selinux-permissive:httpd_t"]
        now = ["selinux:enforcing", "selinux-config:enforcing"]
        add, retire = mac.strengthened(known, now)
        self.assertEqual(sorted(add), ["selinux-config:enforcing", "selinux:enforcing"])
        self.assertEqual(retire, ["selinux-config:permissive", "selinux-permissive:httpd_t", "selinux:permissive"])
        after = sorted(set(known) - set(retire) | set(add))
        found = mac.detect(after, ["selinux:permissive", "selinux-config:enforcing"])   # setenforce 0
        self.assertEqual([(f["sev"], f["item"]) for f in found], [("crit", "selinux:permissive")])

    def test_an_apparmor_profile_back_in_enforce(self):
        add, retire = mac.strengthened(["apparmor-present", "apparmor:complain:/usr/sbin/nginx"],
                                       ["apparmor-present", "apparmor:enforce:/usr/sbin/nginx"])
        self.assertEqual((add, retire), (["apparmor:enforce:/usr/sbin/nginx"], ["apparmor:complain:/usr/sbin/nginx"]))
        self.assertEqual(mac.strengthened(["selinux:enforcing"], ["selinux:enforcing"]), ([], []))


class GuardWiring(unittest.TestCase):
    def test_an_old_baseline_adopts_and_a_new_one_judges(self):
        from arx.modules import baseline, guard
        with mock.patch.object(tamper, "firewall", lambda: []), mock.patch.object(tamper, "logs", lambda: []), \
                mock.patch.object(baseline, "adopt_items") as adopt, mock.patch.object(baseline, "update_items") as up:
            snap = {"sets": {"sysctl": ["kernel.randomize_va_space=0", "kernel.dmesg_restrict=1"]}}
            self.assertEqual(guard._tamper({}, snap), [])
            adopt.assert_called_once()
            out = guard._tamper({"sysctl": {"kernel.randomize_va_space=2": 1, "kernel.dmesg_restrict=0": 1}}, snap)
            self.assertEqual([f["kind"] for f in out], ["sysctl_weakened"])
            up.assert_called_once_with("sysctl", ["kernel.dmesg_restrict=1"], ["kernel.dmesg_restrict=0"])


if __name__ == "__main__":
    unittest.main()
