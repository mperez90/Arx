"""W9 · mac: SELinux y AppArmor que dejan de defender (setenforce 0, semanage permissive, aa-complain, aa-disable)."""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import mac, selinux  # noqa: E402


class Fs(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.cfg = os.path.join(self.d, "config")
        self.store = os.path.join(self.d, "var", "{t}", "active", "modules")
        self.aa = os.path.join(self.d, "profiles")
        self.mode = ["enforcing"]
        for obj, name, value in ((mac, "SELINUX_CONFIG", self.cfg), (mac, "SELINUX_STORES", (self.store,)),
                                 (mac, "APPARMOR_PROFILES", self.aa), (selinux, "mode", lambda: self.mode[0])):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def config(self, mode, ptype="targeted"):
        with open(self.cfg, "w") as f:
            f.write(f"# comment\nSELINUX={mode}\nSELINUXTYPE={ptype}\n")

    def permissive(self, *domains):
        for d in domains:
            os.makedirs(os.path.join(self.store.format(t="targeted"), "400", f"permissive_{d}"), exist_ok=True)

    def profiles(self, **modes):
        with open(self.aa, "w") as f:
            for name, m in modes.items():
                f.write(f"{name.replace('_SLASH_', '/')} ({m})\n")


class State(Fs):
    def test_the_items_of_selinux(self):
        self.config("enforcing")
        self.permissive("httpd_t")
        self.assertEqual(mac.state(), ["selinux-config:enforcing", "selinux-permissive:httpd_t", "selinux:enforcing"])

    def test_the_items_of_apparmor(self):
        self.mode[0] = "disabled"
        with open(self.aa, "w") as f:
            f.write("/usr/sbin/cupsd (enforce)\n/usr/sbin/cupsd//third_party (enforce)\nsnap.lxd.lxc (complain)\n"
                    "unix-chkpwd (kill)\nbroken line\n")
        self.assertEqual(mac.state(), ["apparmor-present", "apparmor:complain:snap.lxd.lxc",
                                       "apparmor:enforce:/usr/sbin/cupsd",
                                       "apparmor:enforce:/usr/sbin/cupsd//third_party", "apparmor:kill:unix-chkpwd"])

    def test_a_host_without_either_has_no_items(self):
        self.mode[0] = "disabled"
        self.assertEqual(mac.state(), [])


class Detect(Fs):
    def sealed(self):
        return mac.state()

    def test_setenforce_0_is_critical(self):
        self.config("enforcing")
        known = self.sealed()
        self.assertEqual(mac.detect(known), [])
        self.mode[0] = "permissive"
        out = mac.detect(known)
        self.assertEqual([(f["kind"], f["sev"], f["item"]) for f in out], [("mac_weakened", "crit", "selinux:permissive")])
        self.assertEqual(out[0]["set"], "mac")  # aceptarlo lo añade a la base

    def test_the_boot_configuration_is_high(self):
        self.config("enforcing")
        known = self.sealed()
        self.config("disabled")
        self.assertEqual([(f["sev"], f["item"]) for f in mac.detect(known)], [("high", "selinux-config:disabled")])

    def test_one_permissive_domain_is_high_and_getenforce_does_not_show_it(self):
        self.config("enforcing")
        self.permissive("unconfined_t")  # ya estaba al sellar
        known = self.sealed()
        self.permissive("httpd_t")
        self.assertEqual([(f["sev"], f["item"]) for f in mac.detect(known)], [("high", "selinux-permissive:httpd_t")])

    def test_a_host_that_was_permissive_when_sealed_is_not_alarmed(self):
        self.config("permissive")
        self.mode[0] = "permissive"
        self.assertEqual(mac.detect(self.sealed()), [])

    def test_what_you_accepted_is_not_said_again(self):
        self.config("enforcing")
        known = self.sealed()
        self.mode[0] = "permissive"
        self.assertEqual(mac.detect(known + ["selinux:permissive"]), [])

    def test_apparmor_enforce_to_complain_is_high(self):
        self.mode[0] = "disabled"
        self.profiles(**{"_SLASH_usr_SLASH_sbin_SLASH_cupsd": "enforce", "unix-chkpwd": "enforce"})
        known = self.sealed()
        self.profiles(**{"_SLASH_usr_SLASH_sbin_SLASH_cupsd": "complain", "unix-chkpwd": "enforce"})
        self.assertEqual([(f["sev"], f["item"]) for f in mac.detect(known)],
                         [("high", "apparmor:complain:/usr/sbin/cupsd")])

    def test_an_unloaded_profile_whose_program_is_there_is_medium(self):
        self.mode[0] = "disabled"
        prog = os.path.join(self.d, "daemon")
        open(prog, "w").close()
        gone = os.path.join(self.d, "removed")
        with open(self.aa, "w") as f:
            f.write(f"{prog} (enforce)\n{gone} (enforce)\nsnap.x.y (enforce)\nunix-chkpwd (enforce)\n")
        known = self.sealed()
        with open(self.aa, "w") as f:
            f.write("unix-chkpwd (enforce)\n")
        # el de un programa desinstalado y el de un snap se van con ellos: solo avisa el del programa que sigue
        self.assertEqual([(f["sev"], f["item"]) for f in mac.detect(known)], [("med", f"apparmor-unloaded:{prog}")])

    def test_apparmor_gone_entirely_is_one_alert_not_one_per_profile(self):
        self.mode[0] = "disabled"
        self.profiles(**{"unix-chkpwd": "enforce"})
        known = self.sealed()
        os.unlink(self.aa)  # arrancó sin AppArmor: ni su lista existe
        self.assertEqual([(f["sev"], f["item"]) for f in mac.detect(known)], [("high", "apparmor-off")])

    def test_the_profile_of_a_stopped_instance_goes_with_it(self):
        """Incus 6.0.4 en Debian 13: parar un contenedor, quitar una red y desempaquetar una imagen retiran su perfil."""
        names = [f"incus{n}_</var/lib/incus>" for n in
                 ("-web1", "-web2", "_dnsmasq-incusbr0", "_archive-7a1c33d0-1f0e-4a7b-9d0c-0e6f1f2a3b4c")]
        names[3] = names[3].split("_<")[0]                # el de desempaquetar va sin la carpeta
        known = ["apparmor-present"] + [f"apparmor:enforce:{n}" for n in names]
        os.makedirs(os.path.join(self.d, "systemd"))
        with mock.patch.object(mac, "CGROUPS", self.d), mock.patch.object(mac, "NETS", self.d), \
                mock.patch.object(mac, "RUN", self.d):
            self.assertEqual(mac.detect(known, ["apparmor-present"]), [])
            os.makedirs(os.path.join(self.d, "lxc.payload.web2"))        # este sigue en marcha
            os.makedirs(os.path.join(self.d, "incusbr0"))
            self.assertEqual([(f["sev"], f["item"]) for f in mac.detect(known, ["apparmor-present"])],
                             [("med", f"apparmor-unloaded:{n}") for n in sorted(names[1:3])])
            with mock.patch("arx.modules.selfprotect._cg_stat", side_effect=OSError(5, "sin poder leerlo")):
                self.assertIn(f"apparmor-unloaded:{names[0]}",
                              [f["item"] for f in mac.detect(known, ["apparmor-present"])])

    def test_the_profile_of_an_engine_comes_back_with_its_next_container(self):
        """Podman 5.4 on Debian 13: the engine loads its default profile when it runs a container, not at boot."""
        from arx.modules import containers
        names = ("containers-default-0.62.2", "cri-containerd.apparmor.d", "docker-default")
        known = ["apparmor-present"] + [f"apparmor:enforce:{n}" for n in names]
        proc = os.path.join(self.d, "proc")
        for pid, cg in ((4194901, "/system.slice/ssh.service"), (4194902, "/user.slice/user-0.slice/session-1.scope")):
            os.makedirs(os.path.join(proc, str(pid)))
            with open(os.path.join(proc, str(pid), "cgroup"), "w") as f:
                f.write(f"0::{cg}\n")
        with mock.patch.object(containers, "PROC_ROOT", proc):
            self.assertEqual(mac.detect(known, ["apparmor-present"]), [])
            # one is running: it lost the profile it was confined with
            with open(os.path.join(proc, "4194902", "cgroup"), "w") as f:
                f.write(f"0::/machine.slice/libpod-{'a' * 64}.scope\n")
            self.assertEqual([(f["sev"], f["item"]) for f in mac.detect(known, ["apparmor-present"])],
                             [("med", f"apparmor-unloaded:{n}") for n in names])
            # updated: the engine loads the one of its new version
            now = ["apparmor-present", "apparmor:enforce:containers-default-0.63.0"] + known[2:]
            self.assertEqual(mac.detect(known, now), [])
            # a name that only looks like it is not one of them
            other = "docker-default-of-mine"
            self.assertEqual([f["item"] for f in mac.detect([*known[:1], f"apparmor:enforce:{other}"],
                                                            ["apparmor-present"])], [f"apparmor-unloaded:{other}"])

    def test_a_virtual_machine_of_lxd_is_still_there(self):
        """LXD deja el qemu.pid de sus máquinas en la carpeta de los registros (la del paquete o la del snap)."""
        names = [f"lxd-vm{n}_</var/lib/lxd>" for n in (1, 2)]
        known = ["apparmor-present"] + [f"apparmor:enforce:{n}" for n in names]
        os.makedirs(os.path.join(self.d, "logs", "vm2"))
        os.makedirs(os.path.join(self.d, "systemd"))
        with open(os.path.join(self.d, "logs", "vm2", "qemu.pid"), "w") as f:
            f.write(f"{os.getpid()}\n")
        with mock.patch.object(mac, "CGROUPS", self.d), mock.patch.object(mac, "NETS", self.d), \
                mock.patch.object(mac, "RUN", self.d), mock.patch.object(mac, "LXD_LOGS", (os.path.join(self.d, "logs"),)):
            self.assertEqual([f["item"] for f in mac.detect(known, ["apparmor-present"])],
                             [f"apparmor-unloaded:{names[1]}"])

    def test_aa_teardown_unloading_everything_is_one_high_alert(self):
        """Revisión de W9: sin perfiles cargados no se avisaba de nada (la presencia salía de que quedara alguno)."""
        self.mode[0] = "disabled"
        progs = []
        for i in range(8):
            p = os.path.join(self.d, f"daemon{i}")
            open(p, "w").close()
            progs.append(p)
        with open(self.aa, "w") as f:
            f.write("".join(f"{p} (enforce)\n" for p in progs))
        known = self.sealed()
        open(self.aa, "w").close()  # aa-teardown: la lista sigue ahí, vacía
        out = mac.detect(known)
        self.assertEqual([(f["sev"], f["item"]) for f in out], [("high", "apparmor-teardown")])
        self.assertIn("8 perfiles de AppArmor", out[0]["detail"])

    def test_new_profiles_in_complain_are_not_a_weakening(self):
        self.mode[0] = "disabled"
        self.profiles(**{"unix-chkpwd": "enforce"})
        known = self.sealed()
        self.profiles(**{"unix-chkpwd": "enforce", "my-new-profile": "complain"})  # aa-genprof de un admin
        self.assertEqual(mac.detect(known), [])


class Wiring(unittest.TestCase):
    def test_an_older_baseline_adopts_the_current_state_once_without_alerts(self):
        from arx.modules import baseline, guard
        adopted = []
        with mock.patch.object(baseline, "adopt_items", lambda key, items: adopted.append((key, list(items)))):
            out = guard._mac({}, {"sets": {"mac": ["selinux:permissive"]}})
        self.assertEqual(out, [])
        self.assertEqual(adopted, [("mac", ["selinux:permissive"])])

    def test_compare_leaves_it_to_guard(self):
        from arx.modules import baseline
        base = {"sets": {"mac": {"selinux:enforcing": 1}}}
        snap = {"sets": {"mac": ["selinux:permissive"]}, "gauges": {}}
        self.assertEqual([a for a in baseline.compare(base, snap) if "mac" in str(a)], [])

    def test_it_has_a_plan(self):
        from arx.modules import response
        self.assertEqual(response._PLAN["mac_weakened"][0], 0)  # avisar: volver a enforcing lo decides tú


if __name__ == "__main__":
    unittest.main()
