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

from arx import runcmd  # noqa: E402
from arx import i18n  # noqa: E402
from arx.modules import bootlock, hardening, integrity, proposals, response  # noqa: E402


class FakeBoot:
    """update-grub (genera grub.cfg con lo que digan /etc/default/grub y grub.d) y grubby (args por entrada)."""

    def __init__(self, root: Path, grub_cfg: Path, take: bool = True):
        self.root, self.grub_cfg, self.take = root, grub_cfg, take
        self.args = "ro quiet"
        self.calls = []

    def __call__(self, argv, admin=False):
        self.calls.append(list(argv))
        self.admin = getattr(self, "admin", {})
        self.admin[tuple(argv)] = admin   # lo que reescribe el arranque, con el idioma y el PATH de la distribución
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
            # como grubby en EL9 con --update-kernel=ALL: también la línea de /etc/default/grub
            (self.root / "etc" / "default" / "grub").write_text(f'GRUB_CMDLINE_LINUX="{self.args}"\n')
            return 0, ""
        return 127, ""


class Base(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["ARX_STATE_DIR"] = str(self.tmp / "state")
        os.environ["ARX_CONFIG_DIR"] = str(self.tmp / "cfg")
        (self.tmp / "sys" / "module").mkdir(parents=True)
        (self.tmp / "etc" / "default").mkdir(parents=True)
        (self.tmp / "boot").mkdir()
        self.lockdown = self.tmp / "sys" / "lockdown"
        self.lockdown.write_text("[none] integrity confidentiality\n")
        (self.tmp / "etc" / "default" / "grub").write_text('GRUB_CMDLINE_LINUX="ro quiet"\n')
        self.grub_default = str(self.tmp / "etc" / "default" / "grub")
        (self.tmp / "lib" / "modules").mkdir(parents=True)
        self.cmdline = self.tmp / "cmdline"
        self.cmdline.write_text("BOOT_IMAGE=/vmlinuz-6.12.0-1-amd64 root=UUID=x ro quiet\n")
        self.boot_id = self.tmp / "boot_id"
        self.boot_id.write_text("aaaa\n")
        self.grub_cfg = self.tmp / "boot" / "grub.cfg"
        self.boot = FakeBoot(self.tmp, self.grub_cfg)
        self.recs = []
        self.which = {"update-grub"}
        self.units = set()
        bootlock._scan.update(at=None, out={})
        bootlock._sig_cache.clear()
        patches = [mock.patch.object(bootlock, n, str(v)) for n, v in {
            "LOCKDOWN": self.lockdown, "SYS_MODULE": self.tmp / "sys" / "module", "CMDLINE": self.cmdline,
            "BOOT_ID": self.boot_id, "GRUB_DEFAULT": self.tmp / "etc" / "default" / "grub",
            "GRUB_D": self.tmp / "etc" / "default" / "grub.d",
            "GRUB_DROPIN": self.tmp / "etc" / "default" / "grub.d" / "90-arx-lockdown.cfg",
            "TUNED_PID": self.tmp / "tuned.pid", "RESUME": self.tmp / "resume",
            "KEXEC_CRASH": self.tmp / "kexec_crash_loaded", "MODULES_DIR": self.tmp / "lib" / "modules",
            "BOOT_DIR": self.tmp / "boot"}.items()]
        patches += [mock.patch.object(bootlock, "GRUB_CFGS", (str(self.grub_cfg),)),
                    mock.patch.object(bootlock, "CONTAINER_MARKS", (str(self.tmp / ".dockerenv"),)),
                    mock.patch.object(bootlock, "_linux", return_value=True),
                    mock.patch.object(bootlock, "_cmd", side_effect=self.boot),
                    mock.patch.object(bootlock, "_boot_files", lambda: [self.grub_default]),
                    mock.patch.object(bootlock, "_unit_active", side_effect=lambda u: u in self.units),
                    mock.patch.object(runcmd, "tool", side_effect=lambda n: f"/usr/sbin/{n}"
                                      if n in self.which else None),
                    mock.patch.object(response, "record", self.recs.append)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def module(self, name, taint=""):
        d = self.tmp / "sys" / "module" / name
        d.mkdir()
        (d / "taint").write_text(taint + "\n")

    def installed(self, ver, name, data: bytes, sub="updates/dkms"):
        (self.tmp / "boot" / f"vmlinuz-{ver}").write_text("")
        d = self.tmp / "lib" / "modules" / ver / sub
        d.mkdir(parents=True, exist_ok=True)
        (d / name).write_bytes(data)
        return str(d / name)

    def reboot(self, cmdline=None, lockdown=None):
        self.boot_id.write_text(self.boot_id.read_text().strip() + "x\n")
        if cmdline is not None:
            self.cmdline.write_text(cmdline + "\n")
        if lockdown is not None:
            self.lockdown.write_text(lockdown + "\n")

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
        for broken in ("hibernar", "kdump", "tuned", "/dev/mem", "puertos de E/S", "registros PCI",
                       "módulos del núcleo sin firma"):
            self.assertIn(broken, text)
        self.assertIn("arx proposals revert boot:lockdown-integrity", text)
        self.assertNotIn("en uso aquí", text)
        self.assertIsNone(p["blocked"])
        self.cmdline.write_text("BOOT_IMAGE=/vmlinuz root=UUID=x ro resume=UUID=y\n")
        (self.tmp / "tuned.pid").write_text("123\n")
        text = "\n".join(self.proposal()["notes"])
        self.assertIn("en uso aquí: hibernar", text)
        self.assertIn("en uso aquí: tuned", text)
        self.assertNotIn("en uso aquí: kdump", text)
        self.units = {"kdump-tools.service"}                     # Debian y Ubuntu
        self.assertIn("en uso aquí: kdump", "\n".join(self.proposal()["notes"]))
        self.units = set()
        (self.tmp / "kexec_crash_loaded").write_text("1\n")      # un núcleo de volcado cargado (RHEL: kdump.service)
        self.assertIn("en uso aquí: kdump", "\n".join(self.proposal()["notes"]))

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
        self.assertIs(self.boot.admin[("update-grub",)], True)   # con el idioma del sistema (los títulos del menú)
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
        self.assertIs(self.boot.admin[("grubby", "--update-kernel=ALL", "--args=lockdown=integrity")], True)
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


SIGNED = b"\x7fELF module" + bootlock.SIG_MAGIC
UNSIGNED = b"\x7fELF module without anything appended"


class IntegrityOfTheBootLine(Base):
    """Lo que cambia en la línea de arranque por la propuesta aprobada no es un aviso, UNA vez: la transición exacta de
    cada fichero y, para /proc/cmdline, el parámetro en el sentido aprobado en el arranque siguiente. Lo demás, sí."""

    def setUp(self):
        super().setUp()
        self.which = {"grubby"}                                   # grubby también reescribe /etc/default/grub

    def state(self, path):
        return integrity.state(str(path), "boot")

    def drift(self, path, before_state):
        return integrity.drift({str(path): before_state}, {str(path): self.state(path)}, {},
                               expected=bootlock.expected_boot_change)

    def test_the_exact_transition_of_a_file_is_adopted_once(self):
        sealed = self.state(self.grub_default)                    # la base, antes de aplicar
        bootlock.apply()
        self.assertIn(self.grub_default, bootlock._entry()["expect"])
        found, adopt = self.drift(self.grub_default, sealed)
        self.assertEqual(found, [])
        self.assertTrue(adopt[self.grub_default]["by_proposal"])
        self.assertNotIn(self.grub_default, bootlock._entry()["expect"])   # consumida
        found, adopt = self.drift(self.grub_default, sealed)      # la misma transición otra vez: ya no se espera
        self.assertEqual(len(found), 1)
        self.assertEqual(adopt, {})

    def test_anything_else_in_the_same_file_is_an_alert_and_consumes_it(self):
        sealed = self.state(self.grub_default)
        bootlock.apply()
        Path(self.grub_default).write_text('GRUB_CMDLINE_LINUX="ro quiet lockdown=integrity init=/bin/sh"\n')
        found, adopt = self.drift(self.grub_default, sealed)
        self.assertEqual(found[0]["sev"], "crit")
        self.assertEqual(adopt, {})
        self.assertNotIn(self.grub_default, bootlock._entry()["expect"])

    def test_without_approval_the_same_change_is_an_alert(self):
        sealed = self.state(self.grub_default)
        Path(self.grub_default).write_text('GRUB_CMDLINE_LINUX="ro quiet lockdown=integrity"\n')
        found, _adopt = self.drift(self.grub_default, sealed)
        self.assertEqual(found[0]["sev"], "high")

    def test_cmdline_only_on_the_next_boot_and_only_once(self):
        sealed = self.state(self.cmdline)
        bootlock.apply()
        exp = bootlock.expected_boot_change
        line = "BOOT_IMAGE=/vmlinuz-<ver> root=UUID=<uuid> ro quiet"
        self.assertFalse(exp(bootlock.CMDLINE, "boot", sealed, sealed, (line + " lockdown=integrity",), (line,)))
        self.assertIn("expect_cmdline", bootlock._entry())        # en el mismo arranque no se gasta
        self.reboot(cmdline="BOOT_IMAGE=/vmlinuz-6.12.0-1-amd64 root=UUID=x ro quiet lockdown=integrity",
                    lockdown="none [integrity] confidentiality")
        found, adopt = self.drift(self.cmdline, sealed)
        self.assertEqual(found, [])
        self.assertTrue(adopt[bootlock.CMDLINE]["by_proposal"])
        self.assertNotIn("expect_cmdline", bootlock._entry())
        found, _adopt = self.drift(self.cmdline, sealed)
        self.assertEqual(len(found), 1)                           # una segunda vez ya no se adopta

    def test_cmdline_with_more_than_the_parameter_is_an_alert(self):
        sealed = self.state(self.cmdline)
        bootlock.apply()
        self.reboot(cmdline="BOOT_IMAGE=/vmlinuz-6.12.0-1-amd64 root=UUID=x ro quiet lockdown=integrity nokaslr")
        found, adopt = self.drift(self.cmdline, sealed)
        self.assertEqual(found[0]["sev"], "crit")
        self.assertNotIn("expect_cmdline", bootlock._entry())

    def test_an_old_revert_does_not_cover_a_later_removal(self):
        """Tras deshacer y reiniciar, la retirada se adopta una vez; si alguien vuelve a poner el parámetro a mano y
        más tarde otro lo quita, esa retirada se avisa: no hay ninguna expectativa abierta."""
        bootlock.apply()
        self.reboot(cmdline="BOOT_IMAGE=/vmlinuz root=UUID=x ro quiet lockdown=integrity",
                    lockdown="none [integrity] confidentiality")
        bootlock.settle()
        on = self.state(self.cmdline)
        sealed_grub = self.state(self.grub_default)
        bootlock.revert()
        self.assertEqual(bootlock._entry()["expect_cmdline"]["dir"], "remove")
        self.reboot(cmdline="BOOT_IMAGE=/vmlinuz root=UUID=x ro quiet", lockdown="[none] integrity confidentiality")
        self.assertEqual(self.drift(self.cmdline, on)[0], [])     # la retirada aprobada, una vez
        found, _adopt = self.drift(self.grub_default, sealed_grub)
        self.assertEqual(found, [])
        self.assertEqual(bootlock._entry().get("expect"), {})
        Path(self.grub_default).write_text('GRUB_CMDLINE_LINUX="ro quiet lockdown=integrity"\n')   # a mano
        manual = self.state(self.grub_default)
        Path(self.grub_default).write_text('GRUB_CMDLINE_LINUX="ro quiet"\n')                     # y otro lo quita
        found, adopt = self.drift(self.grub_default, manual)
        self.assertEqual(len(found), 1)
        self.assertEqual(adopt, {})
        self.reboot(cmdline="BOOT_IMAGE=/vmlinuz root=UUID=x ro quiet lockdown=integrity")
        on_again = self.state(self.cmdline)
        self.reboot(cmdline="BOOT_IMAGE=/vmlinuz root=UUID=x ro quiet")
        self.assertEqual(len(self.drift(self.cmdline, on_again)[0]), 1)

    def test_settle_drops_what_was_not_used(self):
        bootlock.apply()
        bootlock.settle()
        self.assertIn("expect_cmdline", bootlock._entry())        # mismo arranque: sigue
        self.reboot()                                             # el arranque siguiente no cambió la línea
        bootlock.settle()
        self.assertNotIn("expect_cmdline", bootlock._entry())
        e = bootlock._entry()
        self.assertTrue(e["expect"])
        with mock.patch.object(bootlock.time, "time", return_value=e["expect"][self.grub_default]["at"]
                               + bootlock.EXPECT_TTL_S + 1):
            bootlock.settle()
        self.assertEqual(bootlock._entry()["expect"], {})

    def test_revert_before_any_reboot_expects_nothing_from_the_cmdline(self):
        bootlock.apply()
        bootlock.revert()
        self.assertNotIn("expect_cmdline", bootlock._entry())

    def test_a_failing_check_alerts_as_always(self):
        sealed = self.state(self.grub_default)
        Path(self.grub_default).write_text('GRUB_CMDLINE_LINUX="ro quiet lockdown=integrity"\n')
        found, adopt = integrity.drift({self.grub_default: sealed}, {self.grub_default: self.state(self.grub_default)},
                                       {}, expected=lambda *a: 1 / 0)
        self.assertEqual(len(found), 1)
        self.assertEqual(adopt, {})


class NextBootModules(Base):
    """Con la propuesta aplicada, un módulo sin firma instalado para un núcleo que puede arrancar es un aviso alto
    antes de reiniciar (un DKMS nuevo de ZFS, por ejemplo)."""

    def test_signature_formats(self):
        import gzip
        import lzma
        cases = {"a.ko": (SIGNED, True), "b.ko": (UNSIGNED, False),
                 "c.ko.xz": (lzma.compress(SIGNED), True), "d.ko.xz": (lzma.compress(UNSIGNED), False),
                 "e.ko.gz": (gzip.compress(SIGNED), True), "f.ko.gz": (gzip.compress(UNSIGNED), False),
                 "g.ko.xz": (b"not xz at all", None)}
        for name, (data, want) in cases.items():
            self.assertIs(bootlock.module_signed(self.installed("6.12.0-1-amd64", name, data)), want, name)

    def test_alert_only_while_applied_and_only_for_bootable_kernels(self):
        self.installed("6.12.0-2-amd64", "zfs.ko", UNSIGNED)
        self.installed("6.12.0-2-amd64", "spl.ko", SIGNED)
        orphan = self.tmp / "lib" / "modules" / "6.1.0-old" / "updates"   # sin vmlinuz: no arranca
        orphan.mkdir(parents=True)
        (orphan / "x.ko").write_bytes(UNSIGNED)
        self.assertEqual(bootlock.findings(now=1000.0), [])        # sin aplicar: nada
        self.assertIn("zfs.ko", "\n".join(self.proposal()["notes"]))   # pero la propuesta lo dice
        bootlock.apply()
        f = bootlock.findings(now=2000.0)
        self.assertEqual(len(f), 1)
        self.assertEqual((f[0]["sev"], f[0]["kind"], f[0]["item"]), ("high", "boot_module_unsigned", "6.12.0-2-amd64"))
        self.assertIn("zfs.ko", f[0]["detail"])
        self.assertNotIn("spl.ko", f[0]["detail"])
        self.assertIn("arx proposals revert boot:lockdown-integrity", f[0]["why"])
        self.assertIn("boot_module_unsigned", response._PLAN)

    def test_rescanned_every_few_minutes(self):
        bootlock.apply()
        self.assertEqual(bootlock.findings(now=10_000.0), [])
        self.installed("6.12.0-3-amd64", "nvidia.ko.xz", __import__("lzma").compress(UNSIGNED), sub="extra")
        self.assertEqual(bootlock.findings(now=10_000.0 + 10), [])
        self.assertEqual(len(bootlock.findings(now=10_000.0 + bootlock.SCAN_EVERY_S + 1)), 1)


class Defaults(unittest.TestCase):
    def test_kernel_lockdown_is_never_switched_on_by_arx_itself(self):
        """Ni el instalador, ni el arranque del guardián, ni una propuesta de la revisión con IA: solo `arx proposals`."""
        root = Path(__file__).resolve().parent.parent / "src" / "arx"
        callers = sorted(str(p.relative_to(root)) for p in root.rglob("*.py")
                         if re.search(r"bootlock\.apply\(", p.read_text(encoding="utf-8")))
        self.assertEqual(callers, ["modules/proposals.py"])


if __name__ == "__main__":
    unittest.main()
