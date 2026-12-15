"""0.1.2 · decisiones: el lockdown del núcleo no se activa de serie; `lockdown=integrity` es una PROPUESTA al operador
(bootlock, por `arx proposals`): qué cambia, qué deja de funcionar aquí, cómo se deshace, y nada de eso sin su palabra.
El cargador de arranque y /sys son de mentira (ficheros en un temporal y una orden simulada que se comporta como
update-grub o grubby); lo que se prueba es lo que Arx decide, escribe y deshace.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import io  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import i18n  # noqa: E402
from arx.modules import bootlock, hardening, integrity, proposals, response  # noqa: E402


class FakeBoot:
    """update-grub (genera grub.cfg con lo que digan /etc/default/grub y grub.d) y grubby (args por entrada)."""

    def __init__(self, root: Path, grub_cfg: Path, take: bool = True):
        self.root, self.grub_cfg, self.take = root, grub_cfg, take
        self.args = "ro quiet"
        self.calls = []

    def __call__(self, argv):
        self.calls.append(list(argv))
        if argv == ["update-grub"]:
            line = "ro quiet"
            if os.path.exists(bootlock.GRUB_DROPIN) and self.take:
                line += " lockdown=integrity"
            self.grub_cfg.write_text(f"menuentry 'Debian' {{\n\tlinux /vmlinuz-6.12.0-1-amd64 root=UUID=x {line}\n}}\n")
            return 0, ""
        if argv[0] == "grubby":
            if argv[1] == "--info=DEFAULT":
                return 0, f'index=0\nkernel="/boot/vmlinuz-5.14.0"\nargs="{self.args}"\n'
            if argv[2].startswith("--args=") and self.take:
                self.args += " " + argv[2].split("=", 1)[1]
            if argv[2].startswith("--remove-args="):
                self.args = " ".join(w for w in self.args.split() if w != argv[2].split("=", 1)[1])
            return 0, ""
        return 127, ""


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["ARX_STATE_DIR"] = str(self.tmp / "state")
        os.environ["ARX_CONFIG_DIR"] = str(self.tmp / "cfg")
        (self.tmp / "sys" / "module").mkdir(parents=True)
        (self.tmp / "etc" / "default").mkdir(parents=True)
        (self.tmp / "boot").mkdir()
        self.lockdown = self.tmp / "sys" / "lockdown"
        self.lockdown.write_text("[none] integrity confidentiality\n")
        (self.tmp / "etc" / "default" / "grub").write_text('GRUB_CMDLINE_LINUX=""\n')
        self.cmdline = self.tmp / "cmdline"
        self.cmdline.write_text("BOOT_IMAGE=/vmlinuz-6.12.0-1-amd64 root=UUID=x ro quiet\n")
        self.boot_id = self.tmp / "boot_id"
        self.boot_id.write_text("aaaa\n")
        self.grub_cfg = self.tmp / "boot" / "grub.cfg"
        self.boot = FakeBoot(self.tmp, self.grub_cfg)
        self.recs = []
        self.which = {"update-grub"}
        patches = [mock.patch.object(bootlock, n, str(v)) for n, v in {
            "LOCKDOWN": self.lockdown, "SYS_MODULE": self.tmp / "sys" / "module", "CMDLINE": self.cmdline,
            "BOOT_ID": self.boot_id, "GRUB_DEFAULT": self.tmp / "etc" / "default" / "grub",
            "GRUB_D": self.tmp / "etc" / "default" / "grub.d",
            "GRUB_DROPIN": self.tmp / "etc" / "default" / "grub.d" / "90-arx-lockdown.cfg",
            "TUNED_PID": self.tmp / "tuned.pid", "RESUME": self.tmp / "resume"}.items()]
        patches += [mock.patch.object(bootlock, "GRUB_CFGS", (str(self.grub_cfg),)),
                    mock.patch.object(bootlock, "CONTAINER_MARKS", (str(self.tmp / ".dockerenv"),)),
                    mock.patch.object(bootlock, "_linux", return_value=True),
                    mock.patch.object(bootlock, "_cmd", side_effect=self.boot),
                    mock.patch.object(bootlock.shutil, "which", side_effect=lambda n: f"/usr/sbin/{n}"
                                      if n in self.which else None),
                    mock.patch.object(response, "record", self.recs.append)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def module(self, name, taint=""):
        d = self.tmp / "sys" / "module" / name
        d.mkdir()
        (d / "taint").write_text(taint + "\n")

    def proposal(self):
        props = bootlock.proposals()
        return props[0] if props else None


class NotOnByDefault(Base):
    def test_nothing_is_written_until_the_operator_applies_it(self):
        p = self.proposal()
        self.assertEqual(p["id"], "boot:lockdown-integrity")
        self.assertFalse(os.path.exists(bootlock.GRUB_DROPIN))
        self.assertEqual(self.boot.calls, [])
        self.assertEqual(bootlock.applied(), [])

    def test_offered_only_where_it_makes_sense(self):
        self.assertIsNotNone(self.proposal())
        for mode in ("integrity", "confidentiality"):            # ya en marcha (Secure Boot de Ubuntu, Fedora)
            self.lockdown.write_text(f"none [{mode}] confidentiality\n")
            self.assertIsNone(self.proposal(), mode)
        self.lockdown.unlink()                                    # este núcleo no lo tiene
        self.assertIsNone(self.proposal())
        self.lockdown.write_text("[none] integrity confidentiality\n")
        (self.tmp / ".dockerenv").write_text("")                  # un contenedor: lo decide el anfitrión
        self.assertIsNone(self.proposal())
        (self.tmp / ".dockerenv").unlink()
        self.which = set()                                        # sin GRUB que Arx sepa actualizar
        self.assertIsNone(self.proposal())
        self.which = {"grubby"}
        self.assertIsNotNone(self.proposal())
        with mock.patch.object(bootlock, "_linux", return_value=False):
            self.assertIsNone(self.proposal())

    def test_what_changes_what_stops_working_and_how_to_undo(self):
        p = self.proposal()
        text = "\n".join(p["notes"])
        self.assertIn("lockdown=integrity", text)
        self.assertIn("90-arx-lockdown.cfg + update-grub", text)
        self.assertIn("reiniciar", text)
        for broken in ("hibernar", "tuned", "módulos del núcleo sin firma"):
            self.assertIn(broken, text)
        self.assertIn("arx proposals revert boot:lockdown-integrity", text)
        self.assertNotIn("en uso aquí", text)
        self.assertIsNone(p["blocked"])
        self.cmdline.write_text("BOOT_IMAGE=/vmlinuz root=UUID=x ro resume=UUID=y\n")
        (self.tmp / "tuned.pid").write_text("123\n")
        text = "\n".join(self.proposal()["notes"])
        self.assertIn("en uso aquí: hibernar", text)
        self.assertIn("en uso aquí: tuned", text)

    def test_texts_do_not_describe_attacks(self):
        """Norma de lo público: lo que ve el operador dice qué cambia, qué deja de funcionar y cómo deshacerlo."""
        for lang in ("en", "es"):
            i18n.set_lang(lang)
            try:
                p = self.proposal()
                text = " ".join([p["title"], p["why"], *p["notes"]]).lower()
            finally:
                i18n.set_lang("es")
            for word in ("rootkit", "exploit", "attack", "ataque", "attacker", "atacante", "bypass", "limit", "límite"):
                self.assertNotIn(word, text, (lang, word))


class UnsignedModules(Base):
    def test_an_unsigned_module_loaded_now_blocks_it(self):
        self.module("ext4")
        self.module("zfs", "POE")
        self.module("vboxdrv", "OE")
        p = self.proposal()
        self.assertIn("zfs", p["blocked"])
        self.assertIn("vboxdrv", p["blocked"])
        self.assertNotIn("ext4", p["blocked"])
        msg = bootlock.apply()
        self.assertRegex(msg, r"^no aplicad[ao]: estos módulos cargados no tienen firma")
        self.assertFalse(os.path.exists(bootlock.GRUB_DROPIN))
        self.assertEqual(self.boot.calls, [])
        self.assertEqual(bootlock.applied(), [])

    def test_the_list_says_why_it_is_not_possible_today(self):
        self.module("zfs", "POE")
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(hardening, "score", return_value={"score": None}):
            proposals.run("list")
        self.assertIn("boot:lockdown-integrity", out.getvalue())
        self.assertRegex(out.getvalue(), r"⚠ hoy no se puede: estos módulos cargados no tienen firma.*zfs")


class GrubD(Base):
    def test_apply_writes_its_own_file_updates_grub_and_revert_undoes_it(self):
        msg = bootlock.apply()
        self.assertTrue(msg.startswith("hecho"), msg)
        self.assertIn("próximo reinicio", msg)
        self.assertEqual(Path(bootlock.GRUB_DROPIN).read_text(), bootlock.DROPIN_TEXT)
        self.assertIn('GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX lockdown=integrity"', bootlock.DROPIN_TEXT)
        self.assertIn("lockdown=integrity", self.grub_cfg.read_text())
        self.assertEqual(self.boot.calls, [["update-grub"]])
        self.assertIn(bootlock.GRUB_DROPIN, integrity.own_artifacts())   # un fichero de Arx: no es un aviso
        self.assertEqual(bootlock.applied(), ["boot:lockdown-integrity"])
        self.assertEqual(bootlock.proposals(), [])
        self.assertEqual(bootlock.status(), "entra en vigor en el próximo reinicio")
        self.assertEqual(self.recs[-1]["kind"], "proposal_applied")
        msg = bootlock.revert()
        self.assertTrue(msg.startswith("deshecho"), msg)
        self.assertFalse(os.path.exists(bootlock.GRUB_DROPIN))
        self.assertNotIn("lockdown=integrity", self.grub_cfg.read_text())
        self.assertNotIn(bootlock.GRUB_DROPIN, integrity.own_artifacts())
        self.assertEqual(bootlock.applied(), [])
        self.assertEqual(self.recs[-1]["kind"], "proposal_reverted")
        self.assertIsNotNone(self.proposal())                     # el núcleo sigue sin lockdown: se vuelve a ofrecer
        self.assertIn("no está aplicada", bootlock.revert())

    def test_a_boot_loader_that_does_not_take_it_leaves_everything_as_it_was(self):
        self.boot.take = False
        msg = bootlock.apply()
        self.assertTrue(msg.startswith("no aplicada"), msg)
        self.assertFalse(os.path.exists(bootlock.GRUB_DROPIN))
        self.assertNotIn(bootlock.GRUB_DROPIN, integrity.own_artifacts())
        self.assertEqual(bootlock.applied(), [])
        self.assertEqual(self.recs, [])

    def test_status_after_the_reboot(self):
        bootlock.apply()
        self.boot_id.write_text("bbbb\n")
        self.lockdown.write_text("none [integrity] confidentiality\n")
        self.assertEqual(bootlock.status(), "en marcha desde este arranque")
        self.lockdown.write_text("[none] integrity confidentiality\n")
        self.assertIn("este arranque no lo tomó", bootlock.status())

    def test_refusals(self):
        self.assertIn("no conozco", bootlock.apply("boot:otra"))
        self.lockdown.write_text("none [integrity] confidentiality\n")
        self.assertIn("ya corre con lockdown (integrity)", bootlock.apply())
        self.lockdown.unlink()
        self.assertIn("no tiene lockdown", bootlock.apply())
        self.assertEqual(self.boot.calls, [])


class Grubby(Base):
    def setUp(self):
        super().setUp()
        self.which = {"grubby", "update-grub"}                   # con grubby, siempre grubby (familia RHEL)

    def test_apply_and_revert_with_grubby(self):
        self.assertIn("grubby", "\n".join(self.proposal()["notes"]))
        self.assertTrue(bootlock.apply().startswith("hecho"))
        self.assertIn(["grubby", "--update-kernel=ALL", "--args=lockdown=integrity"], self.boot.calls)
        self.assertIn("lockdown=integrity", self.boot.args)
        self.assertFalse(os.path.exists(bootlock.GRUB_DROPIN))
        self.assertTrue(bootlock.revert().startswith("deshecho"))
        self.assertIn(["grubby", "--update-kernel=ALL", "--remove-args=lockdown=integrity"], self.boot.calls)
        self.assertEqual(self.boot.args, "ro quiet")

    def test_grubby_that_does_not_take_it(self):
        self.boot.take = False
        self.assertTrue(bootlock.apply().startswith("no aplicada"))
        self.assertEqual(bootlock.applied(), [])


class ThroughArxProposals(Base):
    def test_apply_and_revert_go_through_the_operator(self):
        with mock.patch("arx.accounts.authorize", return_value="root") as auth, \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(proposals.run("apply", "boot:lockdown-integrity"), 0)
            self.assertEqual(proposals.run("revert", "boot:lockdown-integrity"), 0)
        self.assertEqual(auth.call_count, 2)
        self.assertIn("hecho", out.getvalue())
        with mock.patch("arx.accounts.authorize", return_value=None), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(proposals.run("apply", "boot:lockdown-integrity"), 1)
        self.assertEqual(bootlock.applied(), [])

    def test_listed_with_its_notes_and_counted(self):
        self.assertIn("boot:lockdown-integrity", [p["id"] for p in proposals.all_proposals()])
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(hardening, "score", return_value={"score": None}):
            proposals.run("list")
        text = out.getvalue()
        self.assertIn("lockdown del núcleo en modo integrity", text)
        self.assertIn("· qué deja de funcionar", text)
        self.assertIn("· deshacer: arx proposals revert boot:lockdown-integrity", text)

    def test_applied_shows_its_state(self):
        bootlock.apply()
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(hardening, "score", return_value={"score": None}):
            proposals.run("list")
        self.assertIn("aplicada: boot:lockdown-integrity", out.getvalue())
        self.assertIn("entra en vigor en el próximo reinicio", out.getvalue())

    def test_the_hardening_score_points_to_the_proposal(self):
        item = next(i for i in hardening._sysctls() if i["id"] == "kernel-lockdown")
        self.assertEqual(item["proposal"], "boot:lockdown-integrity")
        self.assertIn("arx proposals apply boot:lockdown-integrity", item["fix"])
        self.which = set()
        item = next(i for i in hardening._sysctls() if i["id"] == "kernel-lockdown")
        self.assertIsNone(item["proposal"])
        self.assertIn("lockdown=integrity", item["fix"])


class IntegrityOfTheBootLine(Base):
    """Lo que cambia en la línea de arranque por la propuesta aprobada no es un aviso; cualquier otra cosa, sí."""

    LINE = 'GRUB_CMDLINE_LINUX="crashkernel=1G-4G:192M rhgb quiet"'
    WITH = 'GRUB_CMDLINE_LINUX="crashkernel=1G-4G:192M rhgb quiet lockdown=integrity"'

    def test_only_the_parameter_in_the_approved_direction(self):
        exp = bootlock.expected_boot_change
        self.assertFalse(exp("boot", (self.WITH,), (self.LINE,)))             # sin aprobar: se avisa
        bootlock.apply()
        self.assertTrue(exp("boot", (self.WITH,), (self.LINE,)))
        self.assertTrue(exp("boot", ("BOOT_IMAGE=/vmlinuz-<ver> root=UUID=<uuid> ro quiet lockdown=integrity",),
                            ("BOOT_IMAGE=/vmlinuz-<ver> root=UUID=<uuid> ro quiet",)))
        self.assertTrue(exp("boot", ('GRUB_CMDLINE_LINUX="lockdown=integrity"',), ('GRUB_CMDLINE_LINUX=""',)))
        self.assertTrue(exp("boot", ("lockdown=integrity root=UUID=<uuid> ro",), ("root=UUID=<uuid> ro",)))
        self.assertFalse(exp("boot", (self.LINE,), (self.WITH,)))             # quitarlo mientras está aplicada
        self.assertFalse(exp("boot", ('GRUB_CMDLINE_LINUX="rhgb quiet init=/bin/sh lockdown=integrity"',),
                             ('GRUB_CMDLINE_LINUX="rhgb quiet"',)))              # y algo más en la misma línea
        self.assertFalse(exp("boot", (self.WITH, "GRUB_TIMEOUT=0"), (self.LINE,)))
        self.assertFalse(exp("boot", ('GRUB_CMDLINE_LINUX="quiet lockdown=integrityx"',), ('GRUB_CMDLINE_LINUX="quiet"',)))
        self.assertFalse(exp("boot_menu", (self.WITH,), (self.LINE,)))
        bootlock.revert()
        self.assertTrue(exp("boot", (self.LINE,), (self.WITH,)))
        self.assertFalse(exp("boot", (self.WITH,), (self.LINE,)))             # volver a ponerlo sin aprobarlo

    def drift(self, before: str, after: str):
        path = self.tmp / "grub"
        path.write_text(before + "\n")
        sealed = {str(path): integrity.state(str(path), "boot")}
        path.write_text(after + "\n")
        now = {str(path): integrity.state(str(path), "boot")}
        return integrity.drift(sealed, now, {}, expected=lambda g, a, r: bootlock.expected_boot_change(g, a, r))

    def test_drift_adopts_the_approved_change_and_alerts_the_rest(self):
        found, adopt = self.drift(self.LINE, self.WITH)
        self.assertEqual(len(found), 1)                                     # sin aprobar: «cambió cómo arranca»
        self.assertEqual(found[0]["sev"], "high")
        bootlock.apply()
        found, adopt = self.drift(self.LINE, self.WITH)
        self.assertEqual(found, [])
        self.assertTrue(next(iter(adopt.values()))["by_proposal"])
        found, _adopt = self.drift(self.LINE, self.WITH.replace("quiet", "quiet init=/bin/sh"))
        self.assertEqual(found[0]["sev"], "crit")

    def test_a_failing_check_alerts_as_always(self):
        found, adopt = integrity.drift(*self._states(), {}, expected=lambda *a: 1 / 0)
        self.assertEqual(len(found), 1)
        self.assertEqual(adopt, {})

    def _states(self):
        path = self.tmp / "grub2"
        path.write_text(self.LINE + "\n")
        sealed = {str(path): integrity.state(str(path), "boot")}
        path.write_text(self.WITH + "\n")
        return sealed, {str(path): integrity.state(str(path), "boot")}


class Defaults(unittest.TestCase):
    def test_kernel_lockdown_is_never_switched_on_by_arx_itself(self):
        """Ni el instalador, ni el arranque del guardián, ni una propuesta de la revisión con IA: solo `arx proposals`."""
        root = Path(__file__).resolve().parent.parent / "src" / "arx"
        callers = sorted(str(p.relative_to(root)) for p in root.rglob("*.py")
                         if re.search(r"bootlock\.apply\(", p.read_text(encoding="utf-8")))
        self.assertEqual(callers, ["modules/proposals.py"])


if __name__ == "__main__":
    unittest.main()
