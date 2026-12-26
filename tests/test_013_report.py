"""0.1.3 · F1: `arx report`, el informe tras la instalación (§3): sus secciones con lo que encuentran los detectores que
Arx ya tiene, la evidencia, la certeza y qué hacer de cada hallazgo, lo que está limpio, la redacción en llano (IA o
plantilla) y los formatos (terminal, Markdown, JSON, PDF). Y que se ejecuta al terminar `arx setup` y al sellar.

Nada de esto mira el sistema que corre la suite: el triaje, los incidentes, los puertos y las cuentas se dan hechos.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import kinds  # noqa: E402
from arx.modules import report  # noqa: E402

NOW = 1_800_000_000.0
TRIAGE = [
    {"check": "processes", "sev": "crit", "kind": "cryptominer", "detail": "xmrig mina en /tmp/.x/xmrig",
     "why": "un minero", "target": {"exe": "/tmp/.x/xmrig", "pid": 4242}},
    {"check": "network", "sev": "crit", "kind": "reverse_shell", "detail": "bash habla con 203.0.113.9:4444",
     "why": "una shell inversa", "target": {"exe": "/usr/bin/bash", "pid": 4243, "ip": "203.0.113.9"}},
    {"check": "persistence", "sev": "crit", "kind": "integrity", "detail": "/etc/cron.d/x baja y ejecuta",
     "why": "persistencia", "target": {"path": "/etc/cron.d/x", "file": "cron"}},
    {"check": "accounts", "sev": "med", "kind": "integrity", "detail": "/home/bob/.ssh/authorized_keys cambió hace 2 "
     "día(s)", "why": "una llave añadida", "target": {"path": "/home/bob/.ssh/authorized_keys"}},
    {"check": "binaries", "sev": "high", "kind": "suid_new", "detail": "/usr/local/bin/x es SUID y sin paquete",
     "why": "set-uid", "target": {"path": "/usr/local/bin/x"}},
    {"check": "binaries", "sev": "crit", "kind": "integrity", "detail": "ps ya no es el de procps", "why": "rootkit",
     "target": {"package": "procps", "files": ["/usr/bin/ps"]}},
    {"check": "history", "sev": "crit", "kind": "intrusion", "detail": "cuenta backup: intrusión en su historia",
     "why": "su contraseña la conoce quien entró", "target": {"user": "backup", "ips": ["198.51.100.4"]}},
    {"check": "rootkits", "sev": "info", "kind": "rootkit_port_udp_guard", "detail": "UDP: los sondea el guardián",
     "why": "", "target": {}},
]


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        old = {k: os.environ.get(k) for k in ("ARX_STATE_DIR", "ARX_CONFIG_DIR")}
        os.environ["ARX_STATE_DIR"] = os.path.join(self.d, "state")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.d, "cfg")
        self.addCleanup(lambda: [os.environ.__setitem__(k, v) if v is not None else os.environ.pop(k, None)
                                 for k, v in old.items()])
        self.owners = report._Owners([{"name": "root", "uid": 0}, {"name": "bob", "uid": 1005}])

    def acc(self, name, level, signals=(), uid=1000):
        from arx.modules import users
        return {"name": name, "uid": uid, "level": level, "level_name": users.level_name(level),
                "phrase": users.tr(users.LEVEL_PHRASES[level]), "because": "porque sí",
                "signals": [{"code": c, "text": t} for c, t in signals]}


class Sections(Base):
    def test_each_triage_finding_goes_to_its_section(self):
        items, notes = report.from_triage(TRIAGE, self.owners)
        got = {(i["section"], i["title"][:12]) for i in items}
        self.assertEqual(got, {("miners", "xmrig mina e"), ("intrusions", "bash habla c"), ("backdoors", "/etc/cron.d/"),
                               ("backdoors", "/home/bob/.s"), ("backdoors", "/usr/local/b"), ("rootkits", "ps ya no es "),
                               ("intrusions", "cuenta backu")})
        self.assertEqual(notes, {"rootkits": ["UDP: los sondea el guardián"]})

    def test_every_finding_has_evidence_certainty_and_what_to_do(self):
        items, _ = report.from_triage(TRIAGE, self.owners)
        for i in items:
            self.assertTrue(i["todo"], i)
            self.assertIn(i["certainty"], ("high", "medium", "low"))
        miner = next(i for i in items if i["section"] == "miners")
        self.assertEqual((miner["evidence"]["file"], miner["evidence"]["process"]), ("/tmp/.x/xmrig", 4242))
        keys = next(i for i in items if "authorized_keys" in i["title"])
        self.assertEqual(keys["certainty"], "low")   # que cambió es un hecho; que sea de un intruso, una sospecha
        intr = next(i for i in items if "backup" in i["title"])
        self.assertEqual((intr["evidence"]["account"], intr["evidence"]["origin"]), ("backup", "198.51.100.4"))
        self.assertEqual(intr["accounts"], ["backup"])

    def test_what_the_guard_saw_in_the_last_days(self):
        def inc(fp, kind, sev, at, **t):
            return {"kind": "incident", "fp": fp, "finding_kind": kind, "sev": sev, "detail": f"{kind} {fp}",
                    "why": "porque", "target": t, "_t": at, "status": "suspendido"}
        incidents = [inc("aaaaaaaaaaaa", "cryptominer", "crit", NOW - 3600, exe="/opt/m", heuristic=True),
                     inc("aaaaaaaaaaaa", "cryptominer", "crit", NOW - 60, exe="/opt/m", heuristic=True),
                     inc("bbbbbbbbbbbb", "rootkit_hook", "high", NOW - 60),
                     inc("cccccccccccc", "listen_ports", "med", NOW - 60),    # medio: no es lo grave de estos días
                     inc("dddddddddddd", "sweep_failed", "high", NOW - 60)]   # no es de ninguna sección
        items = report.from_guard(self.owners, NOW, incidents)
        self.assertEqual(sorted((i["section"], i["ref"]) for i in items), [("miners", "aaaaaaaaaa"),
                                                                           ("rootkits", "bbbbbbbbbb")])
        miner = next(i for i in items if i["section"] == "miners")
        self.assertEqual(miner["certainty"], "medium")   # solo por la CPU
        self.assertIn("arx explain aaaaaaaaaa", miner["todo"])

    def test_what_the_guard_did_and_a_repeat(self):
        e = {"kind": "incident", "fp": "intrusion:alice", "finding_kind": "intrusion", "sev": "crit",
             "detail": "cuenta con uid 0 distinta de root: toor", "target": {"user": "toor"}, "_t": NOW,
             "status": "Arx contuvo por sí mismo una intrusión.\n    21:10 · impacto"}
        g = report.from_guard(self.owners, NOW, [e])
        self.assertEqual(g[0]["source_kind"], "intrusion")
        self.assertEqual(g[0]["evidence"]["arx"], "Arx contuvo por sí mismo una intrusión.")
        self.assertIn("arx explain intrusion:alice", g[0]["todo"])
        t = [report._item("intrusions", "crit", "cuenta con uid 0 distinta de root: toor"),
             report._item("intrusions", "high", "otra cosa")]
        self.assertEqual([i["title"] for i in report.without_repeats(t, g)],
                         ["otra cosa", "cuenta con uid 0 distinta de root: toor"])
        self.assertEqual(report._first_line("x " * 200, 20), "x x x x x x x x x x …")

    def test_the_guard_kinds_are_catalogued(self):
        for sec, ks in report.GUARD_KINDS.items():
            self.assertEqual(sorted(k for k in ks if not kinds.known(k)), [], sec)

    def test_incidents_are_read_from_the_chained_log(self):
        os.makedirs(os.environ["ARX_STATE_DIR"])
        with open(os.path.join(os.environ["ARX_STATE_DIR"], "incidents.jsonl"), "w") as f:
            for at, sev in (("2026-01-01T00:00:00Z", "crit"), (time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                                             time.gmtime(NOW - 100)), "high")):
                f.write(json.dumps({"at": at, "kind": "incident", "sev": sev, "fp": at}) + "\n")
            f.write("not json\n")
        self.assertEqual([e["sev"] for e in report._incidents(now=NOW)], ["high"])


class Unpackaged(Base):
    def test_a_loose_program_and_a_link_to_a_writable_place(self):
        d = os.path.join(self.d, "bin")
        os.makedirs(d)
        for name, mode in (("ls", 0o755), ("dropper", 0o755), ("notes.txt", 0o644)):
            with open(os.path.join(d, name), "w") as f:
                f.write("x")
            os.chmod(os.path.join(d, name), mode)
        os.symlink("/dev/shm/.k", os.path.join(d, "kworker"))
        # un enlace a un sitio que no escribe cualquiera: no cuenta (el temporal de la suite puede estar en /tmp)
        os.symlink("/usr/bin/env", os.path.join(d, "dir"))
        pkgs = {os.path.join(d, "ls"): "coreutils", os.path.join(d, "dropper"): None}
        items, notes = report.unpackaged(self.owners, dirs=(d,), package_owners=lambda paths: {p: pkgs.get(p)
                                                                                                for p in paths},
                                         own_paths=[])
        self.assertEqual(notes, [])
        got = {(os.path.basename(i["evidence"]["file"]), i["sev"]) for i in items}
        self.assertEqual(got, {("dropper", "med"), ("kworker", "high")})
        drop = next(i for i in items if i["evidence"]["file"].endswith("dropper"))
        self.assertEqual(len(drop["evidence"]["sha256"]), 64)

    def test_without_a_package_database_nobody_is_accused(self):
        d = os.path.join(self.d, "bin")
        os.makedirs(d)
        with open(os.path.join(d, "x"), "w") as f:
            f.write("x")
        os.chmod(os.path.join(d, "x"), 0o755)
        items, notes = report.unpackaged(self.owners, dirs=(d,), package_owners=lambda paths: None, own_paths=[])
        self.assertEqual(items, [])
        self.assertEqual(len(notes), 1)


class Ports(Base):
    def test_listing_and_a_new_port_open_to_everyone(self):
        rows = [{"proto": "tcp", "local": "0.0.0.0:22", "exposed": "all", "process": 'users:(("sshd",pid=1,fd=3))'},
                {"proto": "tcp", "local": "0.0.0.0:8080", "exposed": "all",
                 "process": 'users:(("python3",pid=999999,fd=3))'},
                {"proto": "tcp", "local": "[::]:8080", "exposed": "all", "process": ""}]
        base = {"meta": {"sealed": True}, "sets": {"listen_ports": {"tcp 22 all": 1}}}
        listing, items = report.ports(self.owners, base, rows, package_of=lambda pid, exe: "openssh-server")
        self.assertEqual([(p["port"], p["in_baseline"]) for p in listing], [("tcp 22 all", True),
                                                                           ("tcp 8080 all", False)])
        self.assertEqual([(i["sev"], i["evidence"]["port"]) for i in items], [("med", "tcp 8080 all")])


    def test_a_listener_no_package_installed(self):
        rows = [{"proto": "tcp", "local": "0.0.0.0:9000", "exposed": "all", "process": 'users:(("agent",pid=10,fd=3))'},
                {"proto": "tcp", "local": "127.0.0.1:9001", "exposed": "local",
                 "process": 'users:(("helper",pid=11,fd=3))'},
                {"proto": "tcp", "local": "0.0.0.0:9002", "exposed": "all",
                 "process": 'users:(("tool",pid=12,fd=3))'}]
        exes = {10: "/opt/agent/agent", 11: "/usr/bin/helper", 12: "/usr/local/bin/tool"}
        _l, items = report.ports(self.owners, {}, rows, package_of=lambda pid, exe: None, exe_of=exes.get)
        self.assertEqual([(i["evidence"]["file"], i["sev"]) for i in items],
                         [("/opt/agent/agent", "high"), ("/usr/bin/helper", "med"), ("/usr/local/bin/tool", "med")])


class Assemble(Base):
    def test_the_summary_sentence_and_what_is_clean(self):
        clean = report.compose([], {}, [], {"total": 3, "by_level": {"4": 1}, "notable": []}, "setup", {}, NOW)
        self.assertEqual(clean["summary"]["sentence"], "No he encontrado nada que indique una intrusión.")
        self.assertEqual([c["id"] for c in clean["clean"]], [s for s, _ in report.SECTIONS])
        self.assertEqual(clean["moment_text"], "tras la instalación")
        med = [report._item("unpackaged", "med", "x")]
        r = report.compose(med, {}, [], {"total": 0, "by_level": {}, "notable": []}, "seal", {}, NOW)
        self.assertEqual(r["summary"]["sentence"], "Nada indica una intrusión; 1 cosa(s) merecen un vistazo.")
        items, notes = report.from_triage(TRIAGE, self.owners)
        r = report.compose(items, notes, [], {"total": 0, "by_level": {}, "notable": []}, "request", {}, NOW)
        self.assertEqual(r["summary"]["sentence"], "Hay 6 cosa(s) que mirar hoy.")
        self.assertEqual([c["id"] for c in r["clean"]], ["unpackaged", "ports", "accounts"])
        ids = [f["id"] for s in r["sections"] for f in s["findings"]]
        self.assertEqual(ids, [f"R{i}" for i in range(1, len(ids) + 1)])   # en el orden en que se leen

    def test_accounts_with_signals_are_findings_and_the_powerful_are_listed(self):
        accs = [self.acc("root", 4, uid=0), self.acc("deploy", 4, [("group_new", "ahora está en docker")]),
                self.acc("mpz", 4, [("keys_recent", "sus llaves cambiaron hace 0 días")]),
                self.acc("alice", 2, [("related", "relacionada con un minero")]), self.acc("bob", 2)]
        summary, items = report.accounts_part(accs)
        self.assertEqual([a["name"] for a in summary["notable"]], ["root", "deploy", "mpz", "alice"])
        # «related» no es propia; unas llaves recientes en una cuenta crítica son un vistazo, no algo que mirar hoy
        self.assertEqual([(i["sev"], i["accounts"]) for i in items], [("high", ["deploy"]), ("med", ["mpz"])])

    def test_what_is_already_a_signal_of_the_account_is_not_related_again(self):
        self.assertFalse(report.relates({"source": "triage.accounts"}))
        self.assertFalse(report.relates({"source": "users"}))
        self.assertTrue(report.relates({"source": "triage.processes"}))
        self.assertFalse(report.relates({"source": "guard", "source_kind": "uid0_account"}))   # ya es su señal
        self.assertTrue(report.relates({"source": "guard", "source_kind": "intrusion"}))

    def test_a_note_of_how_it_looked_is_still_clean_a_check_that_failed_is_not(self):
        acc = {"total": 0, "by_level": {}, "notable": []}
        r = report.compose([], {"rootkits": ["UDP: los sondea el guardián"], "miners": ["!no pudo hacerse"]}, [],
                            acc, "request", {}, NOW)
        clean = [c["id"] for c in r["clean"]]
        self.assertIn("rootkits", clean)
        self.assertNotIn("miners", clean)
        self.assertEqual(next(s for s in r["sections"] if s["id"] == "miners")["errors"], ["no pudo hacerse"])

    def test_what_to_look_at_is_numbered_first(self):
        items = [report._item("unpackaged", "low", "a"), report._item("ports", "med", "b"),
                 report._item("miners", "crit", "c")]
        r = report.compose(items, {}, [], {"total": 0, "by_level": {}, "notable": []}, "request", {}, NOW)
        got = {f["title"]: f["id"] for s in r["sections"] for f in s["findings"]}
        self.assertEqual(got, {"c": "R1", "b": "R2", "a": "R3"})


def full_report(narr=None):
    owners = report._Owners([{"name": "root", "uid": 0}, {"name": "bob", "uid": 1005}])
    items, notes = report.from_triage(TRIAGE, owners)
    acc = {"total": 2, "by_level": {"4": 1, "2": 1}, "notable": [{"name": "root", "uid": 0, "level": 4,
                                                                  "level_name": "Crítico", "phrase": "Puede…",
                                                                  "because": "es root", "signals": []}]}
    listing = [{"port": "tcp 22 all", "program": "sshd", "exe": "/usr/sbin/sshd", "pid": 1, "account": "root",
                "package": "openssh-server", "in_baseline": True}]
    rep = report.compose(items, notes, listing, acc, "setup", {}, NOW)
    rep["narrative"] = narr or report.narrate_template(rep)
    return rep


class Formats(Base):
    def test_text_markdown_json(self):
        rep = full_report()
        text = report.render_text(rep)
        for title in ("Intrusiones y ataques en curso", "Mineros", "Puertas traseras y persistencias", "Rootkits",
                      "Ficheros que no instaló ningún paquete", "Puertos", "Cuentas", "Lo que está limpio"):
            self.assertIn(title, text)
        self.assertIn("certeza: alta · qué hacer:", text)
        self.assertIn("señal(es) grave(s)", text)
        self.assertNotIn("\x1b[", text)
        md = report.render_md(rep)
        self.assertTrue(md.startswith("# Informe de Arx"))
        self.assertIn("## Mineros", md)
        self.assertIn("| tcp 22 all | sshd | root | openssh\\-server | sí |", md.replace("openssh-server",
                                                                                     "openssh\\-server"))
        self.assertEqual(json.loads(report.to_json(rep))["summary"]["counts"]["crit"], 5)

    def test_what_is_only_to_know_goes_in_one_line(self):
        low = [report._item("unpackaged", "low", f"/usr/local/bin/t{i} se instaló a mano",
                            evidence={"file": f"/usr/local/bin/t{i}"}) for i in range(12)]
        rep = report.compose(low, {}, [], {"total": 0, "by_level": {}, "notable": []}, "request", {}, NOW)
        rep["narrative"] = report.narrate_template(rep)
        text = report.render_text(rep)
        self.assertIn("Ficheros que no instaló ningún paquete · nada grave; 12 que conviene conocer", text)
        self.assertIn("12 a título informativo (/usr/local/bin): t0, t1", text)
        self.assertNotIn("[R1]", text)
        self.assertIn("[R12]", report.render_md(rep))   # el documento los lleva todos

    def test_host_text_cannot_break_the_markdown(self):
        self.assertEqual(report._md("a\nb|*x*"), "a\\\\nb\\|\\*x\\*")

    def test_the_pdf_is_a_valid_text_pdf(self):
        rep = full_report()
        pdf = report.to_pdf(report.render_md(rep), title="Informe de Arx · h")
        self.assertTrue(pdf.startswith(b"%PDF-1.4"))
        self.assertTrue(pdf.rstrip().endswith(b"%%EOF"))
        start = int(re.search(rb"startxref\n(\d+)", pdf).group(1))
        self.assertEqual(pdf[start:start + 4], b"xref")
        n = int(re.search(rb"xref\n0 (\d+)", pdf).group(1))
        offsets = [int(x) for x in re.findall(rb"(\d{10}) 00000 n", pdf)]
        self.assertEqual(len(offsets), n - 1)
        for i, off in enumerate(offsets, 1):
            self.assertTrue(pdf[off:].startswith(b"%d 0 obj" % i), i)
        self.assertIn(b"Mineros", pdf)
        self.assertIn("Intrusiones y ataques en curso".encode("cp1252"), pdf)
        long = "# t\n" + "\n".join(f"- línea {i}" for i in range(400))
        self.assertGreater(report.to_pdf(long).count(b"/Type /Page "), 3)

    def test_emit_writes_files_0600(self):
        rep = full_report()
        for fmt in ("md", "json", "pdf", "text"):
            path = os.path.join(self.d, f"r.{fmt}")
            with mock.patch("sys.stdout"):
                self.assertEqual(report.emit(rep, fmt, path), 0)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        with open(os.path.join(self.d, "r.pdf"), "rb") as f:
            self.assertTrue(f.read().startswith(b"%PDF"))


class FakeEngine:
    def __init__(self, obj):
        self.obj, self.last = obj, {"model": "fake-1"}

    def providers_in_order(self):
        return ["fake"]

    def ask_json(self, messages, system, schema, name="result", max_tokens=None):
        self.messages = messages
        return self.obj, "fake", "native"


class PlainWords(Base):
    def test_the_template(self):
        nar = report.narrate_template(full_report())
        self.assertEqual(nar["by"], "template")
        self.assertTrue(any(p["text"].startswith("Mineros: 1 que mirar") for p in nar["points"]))

    def test_the_ai_only_explains_what_the_detectors_found(self):
        rep = full_report()
        eng = FakeEngine({"summary": "Hay un minero y una shell inversa.",
                          "points": [{"text": "El minero gasta tu CPU.", "evidence": ["R1", "R99"]},
                                     {"text": "Un hallazgo inventado.", "evidence": ["R77"]},
                                     {"text": "Sin cita.", "evidence": []}]})
        nar = report.narrate_ai(rep, cfg={"providers": {"fake": "m"}}, eng=eng)
        self.assertEqual(nar["by"], "ai")
        self.assertEqual(nar["points"], [{"text": "El minero gasta tu CPU.", "evidence": ["R1"]}])
        self.assertIn("telemetry-", eng.messages[0]["content"])

    def test_a_bad_answer_is_the_template(self):
        self.assertIsNone(report.narrate_ai(full_report(), cfg={"providers": {"f": "m"}},
                                            eng=FakeEngine({"summary": " ", "points": []})))


class Build(Base):
    def test_build_reads_the_detectors_and_saves_the_last_report(self):
        accs = [{"name": "root", "uid": 0, "level": 4, "level_name": "Crítico", "phrase": "P.", "because": "root",
                 "signals": [], "power_groups": [], "access": {"keys": []}}]
        with mock.patch("arx.modules.users.read_passwd", lambda root="": [{"name": "root", "uid": 0}]), \
                mock.patch("arx.modules.users.context", lambda **k: {"related": k.get("related")}), \
                mock.patch("arx.modules.users.inventory", lambda ctx, note=True: accs), \
                mock.patch.object(report, "unpackaged", lambda owners: ([], [])), \
                mock.patch.object(report, "ports", lambda owners, base: ([], [])), \
                mock.patch.object(report, "_incidents", lambda now=None: []):
            rep = report.build(moment="request", triage_found=TRIAGE, now=NOW)
        self.assertEqual(report.last()["summary"], rep["summary"])
        self.assertEqual(rep["narrative"]["by"], "template")
        self.assertEqual(rep["accounts"]["total"], 1)

    def test_it_runs_after_setup_and_after_sealing_or_says_how(self):
        with mock.patch.object(report, "_is_root", lambda: False), mock.patch("sys.stdout") as out:
            report.after_setup()
            self.assertIsNone(report.after_seal())
        self.assertIn("sudo arx report", "".join(c.args[0] for c in out.write.call_args_list))
        with mock.patch.object(report, "_is_root", lambda: True), mock.patch.object(sys, "platform", "linux"), \
                mock.patch.object(report, "build", lambda moment, ai=False: full_report()) as _b, \
                mock.patch("sys.stdout") as out:
            out.isatty.return_value = False
            self.assertEqual(report.after_seal(), full_report()["summary"]["sentence"])
            report.after_setup()
        text = "".join(c.args[0] for c in out.write.call_args_list)
        self.assertIn("Informe tras sellar: Hay 6 cosa(s) que mirar hoy.", text)
        self.assertIn("Puertas traseras y persistencias", text)

    def test_the_setup_and_the_seal_call_it(self):
        import inspect

        from arx.modules import baseline, setup
        self.assertIn("report.after_setup()", inspect.getsource(setup._run))
        self.assertIn("report.after_seal()", inspect.getsource(baseline.run))

    def test_it_needs_root(self):
        from arx import cli
        with mock.patch("sys.stdout") as out:
            self.assertEqual(cli.main(["report"]), 2)
        self.assertIn("necesita root", "".join(c.args[0] for c in out.write.call_args_list))


class ReviewReport(Base):
    """Los casos de la revisión independiente de F1 que tocan el informe."""

    def test_rootkit_and_kernel_findings_keep_their_evidence(self):
        found = [{"check": "rootkits", "sev": "crit", "kind": "rootkit_port", "detail": "puerto escondido",
                  "target": {"proto": "tcp", "port": 31337}},
                 {"check": "rootkits", "sev": "crit", "kind": "rootkit_bpf", "detail": "BPF escondido",
                  "target": {"prog_id": 42, "pids": [7, 8], "comm": "kthreadd"}},
                 {"check": "rootkits", "sev": "crit", "kind": "rootkit_hook", "detail": "gancho",
                  "target": {"func": "filldir64", "line": "x"}},
                 {"check": "kernel", "sev": "crit", "kind": "kernel_module_new", "detail": "taint",
                  "target": {"taint": 4096}}]
        items, _n = report.from_triage(found, self.owners)
        evs = [i["evidence"] for i in items]
        self.assertEqual(evs[0], {"port": 31337, "proto": "tcp"})
        self.assertEqual(evs[1], {"prog_id": 42, "pids": "7, 8", "comm": "kthreadd"})
        self.assertEqual(evs[2], {"func": "filldir64", "line": "x"})
        self.assertEqual(evs[3], {"taint": 4096})

    def _save(self, path):
        with mock.patch.object(report, "render_md", return_value="informe"), mock.patch("builtins.print"):
            return report.emit({"host": "h"}, "md", path)

    def test_an_existing_file_is_replaced_by_a_new_0600_one(self):
        path = os.path.join(self.d, "r.md")
        with open(path, "w") as f:
            f.write("de otro")
        os.chmod(path, 0o644)
        before = os.stat(path).st_ino
        self.assertEqual(self._save(path), 0)
        st = os.stat(path)
        self.assertEqual((st.st_mode & 0o777, open(path).read()), (0o600, "informe"))
        self.assertNotEqual(st.st_ino, before)   # un fichero nuevo: quien tuviera abierto el viejo no lee nada
        target = os.path.join(self.d, "target")
        with open(target, "w") as f:
            f.write("intacto")
        link = os.path.join(self.d, "link.md")
        os.symlink(target, link)
        self.assertEqual(self._save(link), 0)
        self.assertEqual(open(target).read(), "intacto")   # el enlace se sustituye; su destino no se toca
        self.assertFalse(os.path.islink(link))
        self.assertEqual([n for n in os.listdir(self.d) if n.startswith(".")], [])

    def test_one_fact_counts_once_a_fresh_vps(self):
        """El VPS recién creado: la llave del administrador de hace una hora sale una vez, no dos."""
        tri = [{"check": "accounts", "sev": "med", "kind": "integrity", "detail": "/home/admin/.ssh/authorized_keys "
                "cambió hace 0 día(s)", "why": "", "target": {"path": "/home/admin/.ssh/authorized_keys"}}]
        items, _n = report.from_triage(tri, self.owners)
        acc = self.acc("admin", 4, [("keys_recent", "sus llaves cambiaron hace 0 días")])
        acc["signals"][0]["evidence"] = {"file": "/home/admin/.ssh/authorized_keys"}
        _sum, acc_items = report.accounts_part([acc], items)
        self.assertEqual(acc_items, [])
        r = report.compose(items, {}, [], {"total": 1, "by_level": {"4": 1}, "notable": []}, "setup", {}, NOW)
        self.assertEqual(r["summary"]["sentence"], "Nada indica una intrusión; 1 cosa(s) merecen un vistazo.")

    def test_ports_that_could_not_be_read_are_not_clean(self):
        with mock.patch("arx.modules.users.read_passwd", lambda root="": [{"name": "root", "uid": 0}]), \
                mock.patch("arx.modules.users.context", lambda **k: {"related": {}, "notes": []}), \
                mock.patch("arx.modules.users.inventory", lambda ctx, note=True: []), \
                mock.patch.object(report, "unpackaged", lambda owners: ([], [])), \
                mock.patch.object(report, "ports", lambda owners, base: (_ for _ in ()).throw(OSError("x"))), \
                mock.patch.object(report, "_incidents", lambda now=None: []):
            rep = report.build(triage_found=[], now=NOW)
        self.assertNotIn("ports", [c["id"] for c in rep["clean"]])
        self.assertEqual(next(s for s in rep["sections"] if s["id"] == "ports")["errors"],
                         ["no se pudieron leer los puertos en escucha"])

    def test_a_directory_of_accounts_is_a_note_not_a_thing_to_look_at(self):
        note = "este servidor también toma cuentas de un directorio (sss): …"
        with mock.patch("arx.modules.users.read_passwd", lambda root="": []), \
                mock.patch("arx.modules.users.context", lambda **k: {"related": {}, "notes": [note]}), \
                mock.patch("arx.modules.users.inventory", lambda ctx, note=True: []), \
                mock.patch.object(report, "unpackaged", lambda owners: ([], [])), \
                mock.patch.object(report, "ports", lambda owners, base: ([{"port": "tcp 22 all"}], [])), \
                mock.patch.object(report, "_incidents", lambda now=None: []):
            rep = report.build(triage_found=[], now=NOW)
        sec = next(s for s in rep["sections"] if s["id"] == "accounts")
        self.assertEqual((sec["notes"], sec["errors"], sec["findings"]), ([note], [], []))
        self.assertEqual(rep["summary"]["sentence"], "No he encontrado nada que indique una intrusión.")
        self.assertIn("accounts", [c["id"] for c in rep["clean"]])

    def test_sudo_that_did_not_answer_is_one_finding_with_the_list(self):
        accs = [self.acc(f"u{i}", 2, [("sudo_unknown", f"sudo no contestó por ella; compruébalo con  sudo -l -U u{i}")])
                for i in range(192)]
        _sum, items = report.accounts_part(accs)
        self.assertEqual(len(items), 1)
        self.assertIn("sudo no contestó para 192 cuenta(s)", items[0]["title"])
        self.assertEqual(len(items[0]["accounts"]), 192)

    def test_the_automatic_reports_are_written_by_the_ai_if_there_is_one(self):
        seen = []
        with mock.patch.object(report, "_is_root", lambda: True), mock.patch.object(sys, "platform", "linux"), \
                mock.patch.object(report, "_ai_configured", lambda cfg=None: True), \
                mock.patch.object(report, "build", lambda moment, ai=False: seen.append((moment, ai)) or full_report()), \
                mock.patch("sys.stdout") as out:
            out.isatty.return_value = False
            report.after_setup()
            report.after_seal()
        self.assertEqual(seen, [("setup", True), ("seal", True)])

    def test_the_pdf_has_no_stray_italic_marks(self):
        pdf = report.to_pdf("# t\n\n*2026-12-19 10:00 UTC · tras la instalación · Arx 0.1.3*\n- uno\n")
        self.assertIn(b"(2026-12-19 10:00 UTC", pdf)
        self.assertNotIn(b"(*2026", pdf)


if __name__ == "__main__":
    unittest.main()
