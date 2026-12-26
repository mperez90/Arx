"""0.1.2 · avisos falsos del campo (podman sin root): el motor de contenedores de su paquete que limpia su propio almacén
de capas no es un borrado en masa (por quién borra y por lo que es; el mismo directorio borrado por otro programa sigue
juzgándose), y un proceso de vida corta tiene nombre en el aviso.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import procring, ransomware, response  # noqa: E402


class ShortLivedNames(unittest.TestCase):
    """Lo que se ejecuta se recuerda por su número (exe, uid, padre, nacimiento), también cuando ya salió."""

    def setUp(self):
        procring.clear()
        self.addCleanup(procring.clear)

    def exec_(self, pid, exe, start, uid=1001, ppid=1, now=None):
        with mock.patch.object(procring, "_stat", lambda p: (ppid, start)), \
                mock.patch.object(procring, "_exe", lambda p: exe if p == pid else "/usr/bin/bash"), \
                mock.patch.object(procring.fusefence, "stat_proc_exe", lambda p: SimpleNamespace(st_dev=1, st_ino=p)), \
                mock.patch.object(procring.os, "stat", lambda p: SimpleNamespace(st_uid=uid)):
            procring.observe_exec(pid, now=now)

    def test_a_process_that_already_exited_is_named_by_its_exec(self):
        now = time.time()
        self.exec_(13655, "/usr/bin/podman", 500, now=now - 5)
        procring.observe_exit(13655, now=now - 3)
        got = procring.name_of(13655)
        self.assertEqual((got["exe"], got["uid"], got["start"], got["gone"]), ("/usr/bin/podman", 1001, 500, True))
        self.assertEqual(got["exe_id"], [1, 13655])                       # y el fichero que corría, por su inodo
        self.assertEqual(procring.name_of(13655, at=now - 4)["exe"], "/usr/bin/podman")   # vivo entonces
        self.assertIsNone(procring.name_of(13655, at=now - 10))                          # aún no había nacido
        self.assertIsNone(procring.name_of(4))

    def test_the_number_reused_names_the_one_of_that_moment(self):
        now = time.time()
        self.exec_(77, "/usr/bin/podman", 1, now=now - 30)
        procring.observe_exit(77, now=now - 29)
        self.exec_(77, "/usr/bin/rm", 2, now=now - 5)
        self.assertEqual(procring.name_of(77)["exe"], "/usr/bin/rm")
        self.assertEqual(procring.name_of(77, at=now - 29.5)["exe"], "/usr/bin/podman")

    def test_old_ones_are_forgotten_and_the_ring_is_bounded(self):
        now = time.time()
        self.exec_(9, "/usr/bin/x", 1, now=now - procring.NAMES_TTL_S - 60)
        procring.observe_exit(9, now=now - procring.NAMES_TTL_S - 50)
        self.assertIsNone(procring.name_of(9))
        with mock.patch.object(procring, "NAMES_MAX", 16):
            for p in range(100, 200):
                self.exec_(p, "/usr/bin/y", 1, now=now)
            self.assertLessEqual(len(procring._names), 16)


@unittest.skipUnless(os.path.exists("/proc/self/exe"), "sin /proc")
class WhatRunsByItsInode(unittest.TestCase):
    def test_proc_says_the_file_that_runs(self):
        st = os.stat(os.path.realpath(sys.executable))
        self.assertEqual(ransomware._proc(os.getpid())["exe_id"], [st.st_dev, st.st_ino])


class RootlessEngineStore(unittest.TestCase):
    """`podman run --rm` de una cuenta sin root borra sus capas en ~/.local/share/containers (de sus subuid): no es un
    borrado de datos de otros. Solo el motor de su paquete y solo dentro de su almacén."""

    def setUp(self):
        self.root = os.path.realpath(tempfile.mkdtemp())      # como las da el núcleo: sin enlaces
        self.addCleanup(shutil.rmtree, self.root, True)
        self.home = os.path.join(self.root, "home", "ana")
        store = os.path.join(self.home, ".local", "share", "containers")
        self.graph = os.path.join(store, "storage")
        self.dirs = [os.path.join(self.graph, "overlay", "abc", "diff"), os.path.join(self.graph, "overlay", "abc", "work"),
                     os.path.join(self.graph, "overlay-containers", "eca2", "userdata"), os.path.join(store, "cache")]
        for d in self.dirs:
            os.makedirs(d)
        os.makedirs(os.path.join(self.graph, "overlay-layers"))
        self.form = os.path.join(self.graph, "overlay-layers", "layers.json")
        with open(self.form, "w") as f:
            f.write("[]")
        self.other = os.path.join(self.root, "home", "luis", "docs")
        os.makedirs(self.other)
        self.uid = os.getuid() if os.getuid() != 0 else 1001
        self.w = ransomware.Watch([os.path.join(self.root, "home")], enforce=lambda: False)
        self.keys = []
        for i, d in enumerate(self.dirs + [self.other]):
            k = b"k%d" % i
            self.w._dir_paths[k] = d
            self.keys.append(k)
        procring.clear()
        self.addCleanup(procring.clear)
        self.conf = os.path.join(self.root, "storage.conf")
        for name, value in (("SUBUID", os.path.join(self.root, "sin-subuid")), ("STORAGE_CONF", (self.conf,))):
            p = mock.patch.object(ransomware, name, value)                                   # los del equipo, no
            p.start()
            self.addCleanup(p.stop)
        self.bin = os.path.join(self.root, "usr", "bin")       # los ejecutables de verdad: se miran por su inodo
        os.makedirs(self.bin)
        for name in ("podman", "buildah", "rm", "dockerd", "containerd"):
            open(os.path.join(self.bin, name), "w").close()
        self.signed = {self.exe("podman"): "podman", self.exe("buildah"): "buildah", self.exe("rm"): "coreutils",
                       self.exe("dockerd"): "docker-ce", self.exe("containerd"): "containerd.io"}

    def exe(self, name):
        return os.path.join(self.bin, name)

    def judge(self, keys, info, owners_others=True):
        ransomware._pending.clear()
        from arx.modules import provenance, secretreads
        real_lstat = os.lstat

        def lstat(p):   # los ficheros de las capas son de sus subuid (otro uid que el de la cuenta)
            st = real_lstat(p)
            if owners_others and p.startswith(self.graph + "/"):
                return SimpleNamespace(**{k: getattr(st, k) for k in ("st_mode", "st_ino", "st_dev")}, st_uid=100000)
            if p.startswith(os.path.dirname(self.other) + "/"):                 # lo de luis, de luis
                return SimpleNamespace(**{k: getattr(st, k) for k in ("st_mode", "st_ino", "st_dev")}, st_uid=self.uid + 1)
            if st.st_uid == os.getuid() != self.uid:                            # la prueba corre como root: lo suyo, de la cuenta
                return SimpleNamespace(**{k: getattr(st, k) for k in ("st_mode", "st_ino", "st_dev")}, st_uid=self.uid)
            return st
        with mock.patch.object(response, "_is_own_process", return_value=False), \
                mock.patch.object(ransomware, "_session_class", return_value="nonadmin"), \
                mock.patch.object(provenance, "package_of", side_effect=lambda p: self.signed.get(p)), \
                mock.patch.object(secretreads, "_signed", side_effect=lambda p: self.signed.get(p)), \
                mock.patch.object(ransomware, "canary_touched", return_value=False), \
                mock.patch.object(ransomware.os, "lstat", lstat), \
                mock.patch("pwd.getpwuid", lambda u: SimpleNamespace(pw_dir=self.home, pw_name="ana")):
            return self.w.judge_deletes(5, set(keys), proc=lambda p_: dict(info), via="p:5")

    def info(self, exe, ident_of=None):
        """Lo que _proc lee de él; `ident_of`: el fichero que corre de verdad, si no es el de esa ruta."""
        path = self.exe(os.path.basename(exe))
        st = os.stat(ident_of or path)
        return {"pid": 5, "exe": path, "exe_id": [st.st_dev, st.st_ino], "uid": self.uid, "uids": [self.uid],
                "start": 1, "ppid": 1}

    def test_podman_of_its_package_cleaning_its_own_store_is_not_a_wiper(self):
        self.assertIsNone(self.judge(self.keys[:4], self.info("/usr/bin/podman")))
        self.assertIsNone(self.judge(self.keys[:4], self.info("/usr/bin/buildah")))

    def test_the_same_store_deleted_by_another_program_is_still_judged(self):
        f = self.judge(self.keys[:4], self.info("/usr/bin/rm"))
        self.assertEqual((f["kind"], f["sev"]), ("data_destruction", "crit"))

    def test_podman_deleting_outside_its_store_or_not_of_its_package_is_judged(self):
        extra = []
        for i, name in enumerate(("fotos", "facturas")):
            d = os.path.join(self.root, "home", "luis", name)
            os.makedirs(d)
            self.w._dir_paths[b"x%d" % i] = d
            extra.append(b"x%d" % i)
        f = self.judge(self.keys + extra, self.info("/usr/bin/podman"))      # su almacén y tres carpetas de otra cuenta
        self.assertEqual(f["kind"], "data_destruction")
        self.assertNotIn(self.graph, f.get("detail", ""))                     # lo que se le cuenta es lo de fuera
        # una sola carpeta fuera: lo de cualquier programa (bajo el umbral de directorios), no un pase por ser podman
        self.assertIsNone(self.judge(self.keys, self.info("/usr/bin/podman")))
        self.signed.pop(self.exe("podman"))                                  # no es el de su paquete (o cambió)
        self.assertIsNotNone(self.judge(self.keys[:4], self.info("/usr/bin/podman")))

    def test_another_file_where_its_package_put_podman_is_not_the_engine(self):
        """La ruta dice /usr/bin/podman, pero lo que corre es otro fichero (montado encima en un espacio de montajes de la
        propia cuenta, o cambiado): se mira por su inodo, y se juzga."""
        other = os.path.join(self.home, "podman")
        open(other, "w").close()
        f = self.judge(self.keys[:4], self.info("podman", ident_of=other))
        self.assertEqual((f["kind"], f["sev"]), ("data_destruction", "crit"))
        self.assertIsNotNone(self.judge(self.keys[:4], {**self.info("podman"), "exe_id": None}))   # sin saberlo, igual

    def test_a_store_elsewhere_counts_only_what_its_subordinate_ids_own(self):
        """Con el almacén en otro sitio (storage.conf), solo los directorios cuyo dueño es uno de sus uid subordinados (los
        de las capas); los de su propio uid, nunca, aunque tengan la forma de un almacén."""
        elsewhere = os.path.join(self.root, "srv", "ana-capas")
        layers = [os.path.join(elsewhere, "overlay", "l%d" % i, "diff") for i in range(3)]
        mine = [os.path.join(elsewhere, "overlay", "suyo%d" % i) for i in range(3)]
        for d in layers + mine:
            os.makedirs(d)
        real = os.lstat

        def lstat(p):
            st = real(p)
            return SimpleNamespace(**{k: getattr(st, k) for k in ("st_mode", "st_ino", "st_dev")},
                                   st_uid=100005 if p in layers else st.st_uid)
        from arx.modules import secretreads
        with mock.patch.object(secretreads, "_signed", lambda p: "podman"), \
                mock.patch.object(ransomware.os, "lstat", lstat), \
                mock.patch.object(ransomware, "_subuid_ranges", lambda u: [(100000, 65536)]), \
                mock.patch("pwd.getpwuid", side_effect=lambda u: SimpleNamespace(pw_dir=self.home, pw_name="ana") if u == self.uid
                           else (_ for _ in ()).throw(KeyError(u))):
            self.assertEqual(sorted(ransomware.engine_store_dirs(self.info("podman"), layers + mine)), sorted(layers))
            self.assertEqual(ransomware.engine_store_dirs(self.info("rm"), layers), [])
            with mock.patch.object(ransomware, "_subuid_ranges", lambda u: []):
                self.assertEqual(ransomware.engine_store_dirs(self.info("podman"), layers), [])
            gone = [os.path.join(elsewhere, "ya-no-esta")]
            self.assertEqual(ransomware.engine_store_dirs(self.info("podman"), gone), [])     # de quién era: no se sabe

    def test_subordinate_ids_come_only_from_a_file_root_alone_writes(self):
        sub = os.path.join(self.root, "subuid")
        with open(sub, "w") as f:
            f.write(f"luis:200000:65536\nana:100000:65536\n{self.uid}:300000:10\nmal:x:y\n")
        real = os.stat
        owner, mode = [0], [0o100644]
        with mock.patch.object(ransomware, "SUBUID", sub), \
                mock.patch.object(ransomware.os, "stat", lambda p: SimpleNamespace(st_uid=owner[0], st_mode=mode[0])
                                  if p == sub else real(p)), \
                mock.patch("pwd.getpwuid", lambda u: SimpleNamespace(pw_name="ana", pw_dir=self.home)):
            self.assertEqual(ransomware._subuid_ranges(self.uid), [(100000, 65536), (300000, 10)])
            mode[0] = 0o100666                                                 # lo escribe cualquiera: no vale
            self.assertEqual(ransomware._subuid_ranges(self.uid), [])
            owner[0], mode[0] = self.uid, 0o100644                             # no es de root: tampoco
            self.assertEqual(ransomware._subuid_ranges(self.uid), [])
        with mock.patch("pwd.getpwuid", lambda u: SimpleNamespace(pw_name="luis")):   # un rango que pisa una cuenta
            self.assertFalse(ransomware._subordinate(100005, [(100000, 65536)]))
        with mock.patch("pwd.getpwuid", side_effect=KeyError):
            self.assertTrue(ransomware._subordinate(100005, [(100000, 65536)]))
            self.assertFalse(ransomware._subordinate(99999, [(100000, 65536)]))

    def test_a_store_without_the_shape_of_one_or_of_another_account_is_not_its_store(self):
        os.unlink(self.form)
        self.assertIsNotNone(self.judge(self.keys[:4], self.info("/usr/bin/podman")))
        with open(self.form, "w") as f:
            f.write("[]")
        self.assertIsNotNone(self.judge(self.keys[:4], {**self.info("/usr/bin/podman"), "uid": self.uid + 7}))
        self.assertIsNotNone(self.judge(self.keys[:4], {**self.info("/usr/bin/podman"), "uid": 0, "uids": [0]}))

    def test_root_is_not_the_rootless_engine(self):
        """Aunque su almacén tenga la forma y sea suyo: el motor de root guarda en /var/lib/containers, y root no se
        exime por esto."""
        real = os.lstat
        with mock.patch.object(ransomware.os, "lstat", lambda p: SimpleNamespace(
                **{k: getattr(real(p), k) for k in ("st_mode", "st_ino", "st_dev")}, st_uid=0)), \
                mock.patch("pwd.getpwuid", lambda u: SimpleNamespace(pw_dir=self.home, pw_name="ana")):
            self.assertTrue(ransomware._engine_inner(0))                       # su forma y su dueño, sí
            from arx.modules import secretreads
            with mock.patch.object(secretreads, "_signed", lambda p: "podman"):
                self.assertFalse(ransomware.engine_store_cleanup({**self.info("podman"), "uid": 0}, self.dirs))

    def test_a_graphroot_its_own_storage_conf_names_is_not_trusted(self):
        """Revisión F1: storage.conf lo escribe la propia cuenta. Con ~/Documentos de graphroot (y la forma puesta a
        mano), `podman system reset` borraría los documentos: se juzga como cualquier borrado."""
        docs = os.path.join(self.home, "Documentos")
        moved = [os.path.join(docs, "facturas"), os.path.join(docs, "fotos"), os.path.join(docs, "overlay", "x")]
        for d in moved:
            os.makedirs(d)
        open(os.path.join(docs, "storage.lock"), "w").close()
        os.makedirs(os.path.join(docs, "overlay-layers"))
        with open(os.path.join(docs, "overlay-layers", "layers.json"), "w") as f:
            f.write("[]")
        os.makedirs(os.path.join(self.home, ".config", "containers"))
        with open(os.path.join(self.home, ".config", "containers", "storage.conf"), "w") as f:
            f.write(f'[storage]\ndriver = "overlay"\ngraphroot = "{docs}"\n')
        from arx.modules import secretreads
        with mock.patch.object(secretreads, "_signed", lambda p: "podman"), \
                mock.patch("pwd.getpwuid", lambda u: SimpleNamespace(pw_dir=self.home, pw_name="ana")):
            self.assertEqual(ransomware.engine_store_dirs(self.info("/usr/bin/podman"), moved), [])
            self.assertFalse(ransomware.engine_store_cleanup(self.info("/usr/bin/podman"), moved))

    def test_only_its_inner_folders_and_never_its_volumes_or_loose_files(self):
        """Lo que cuenta fuera: los volúmenes (datos de la persona) y los ficheros sueltos del almacén."""
        vols = [os.path.join(self.graph, "volumes", n, "_data") for n in ("a", "b", "c")]
        for d in vols:
            os.makedirs(d)
        if os.getuid() == 0:                                                   # como root: el almacén, de la cuenta
            for d, _dirs, _files in os.walk(self.root):
                os.chown(d, self.uid, self.uid)
        from arx.modules import secretreads
        with mock.patch.object(secretreads, "_signed", lambda p: "podman"), \
                mock.patch("pwd.getpwuid", lambda u: SimpleNamespace(pw_dir=self.home, pw_name="ana")):
            self.assertEqual(ransomware.engine_store_dirs(self.info("/usr/bin/podman"), vols + [self.graph]), [])
            self.assertEqual(sorted(ransomware.engine_store_dirs(self.info("/usr/bin/podman"),
                                                                 self.dirs + [self.graph])), sorted(self.dirs))
        keys = []
        for i, d in enumerate(vols):
            k = b"v%d" % i
            self.w._dir_paths[k] = d
            keys.append(k)
        f = self.judge(keys + self.keys[:4], self.info("/usr/bin/podman"))
        self.assertIsNotNone(f)                                                # los volúmenes se juzgan

    def test_a_short_lived_deleter_is_named_in_the_alert(self):
        """El proceso ya salió (sin exe en /proc): su nombre, el de su exec."""
        rm = {k: v for k, v in self.info("rm").items() if k in ("exe", "exe_id", "uid", "start", "ppid")}
        with mock.patch.object(procring, "name_of", lambda pid, at=None: {**rm, "gone": True}):
            f = self.judge(self.keys[:4], {"pid": 5, "cgroup": ""})
        self.assertTrue(f["detail"].startswith(self.exe("rm") + " (pid 5)"), f["detail"])
        podman = {k: v for k, v in self.info("podman").items() if k in ("exe", "exe_id", "uid", "start", "ppid")}
        with mock.patch.object(procring, "name_of", lambda pid, at=None: {**podman, "gone": True}):
            self.assertIsNone(self.judge(self.keys[:4], {"pid": 5, "cgroup": ""}))   # y salido, también se reconoce

    def test_what_was_read_of_it_while_it_deleted_names_it_after_it_exits(self):
        """Lo que _proc leyó en su primer borrado (la ventana de ahora), antes que su exec: el conector puede llegar
        tarde a un proceso de milisegundos. De otra ventana, o de otro proceso con ese número, no vale."""
        self.w.deletes.add(("p:5",), ransomware.FAN_DELETE, b"k0")
        self.w._who[5] = (self.w.tracker.now(), self.info("podman"))
        with mock.patch.object(procring, "name_of", lambda pid, at=None: None):
            self.assertIsNone(self.judge(self.keys[:4], {"pid": 5, "cgroup": ""}))
            self.assertIsNotNone(self.judge(self.keys[:4], {"pid": 5, "cgroup": "", "start": 9}))   # otro, vivo
            self.w._who[5] = (self.w.tracker.now() - 3600, self.info("podman"))
            self.assertIsNotNone(self.judge(self.keys[:4], {"pid": 5, "cgroup": ""}))

    def test_the_name_is_the_one_of_when_it_began_deleting(self):
        """Revisión F2: el número lo pudo reusar otro (un podman) después: se pregunta por el de la hora del primer
        borrado de la ventana, no por el último."""
        asked = []
        clock = [1000.0]
        self.w.deletes = ransomware.Deletes(now=lambda: clock[0])
        for i in range(ransomware.DELETE_MIN):
            self.w.deletes.add(("p:5",), ransomware.FAN_DELETE, b"k%d" % (i % 3))
        clock[0] = 1012.0
        with mock.patch.object(procring, "name_of", lambda pid, at=None: asked.append(at) or None):
            self.judge(self.keys[:4], {"pid": 5, "cgroup": ""})
        self.assertEqual(len(asked), 1)
        self.assertAlmostEqual(asked[0], time.time() - 12.0, delta=2.0)

    def store_at(self, graph, inner=("overlay/abc/diff", "overlay/abc/work", "overlay-containers/eca2/userdata"),
                 form="overlay-layers/layers.json"):
        """Otro almacén, en `graph`: sus directorios internos y su índice; devuelve las claves de los directorios."""
        self.graph = graph                             # lo de dentro, de sus subuid (judge)
        keys = []
        for d in [os.path.join(graph, i) for i in inner]:
            os.makedirs(d)
            k = d.encode()
            self.w._dir_paths[k] = d
            keys.append(k)
        form = os.path.join(graph, form)
        os.makedirs(os.path.dirname(form), exist_ok=True)
        open(form, "w").close()
        return keys

    def declare(self, text, root_only=True):
        from arx.modules import secretreads
        with open(self.conf, "w") as f:
            f.write(text)
        p = mock.patch.object(secretreads, "_only_root", lambda path: root_only)
        p.start()
        self.addCleanup(p.stop)

    def test_a_store_where_root_declares_it_is_the_engine_s(self):
        keys = self.store_at(os.path.join(self.root, "srv", "capas", "ana", str(self.uid)))
        self.w.roots.append(os.path.join(self.root, "srv"))
        self.assertIsNotNone(self.judge(keys, self.info("podman")))            # nadie de root lo dice: se juzga
        self.declare('[storage]\ndriver = "overlay"\n'
                     f'  rootless_storage_path = "{self.root}/srv/capas/${{USER}}/$UID"  # las cuentas\n[storage.options]\n')
        self.assertIsNone(self.judge(keys, self.info("podman")))
        self.assertIsNotNone(self.judge(keys, self.info("rm")))                # el mismo borrado, otro programa
        vol = []
        for i in range(3):
            d = os.path.join(self.graph, "volumes", "v%d" % i, "_data")
            os.makedirs(d)
            self.w._dir_paths[d.encode()] = d
            vol.append(d.encode())
        self.assertIsNotNone(self.judge(vol, self.info("podman")))             # los volúmenes son datos

    def test_what_a_declaration_must_be(self):
        with mock.patch("pwd.getpwuid", lambda u: SimpleNamespace(pw_dir="/home/ana", pw_name="ana")), \
                mock.patch.dict(os.environ, {"HOME": "/otra", "USER": "otro"}):
            for text, want in (("[storage]\nrootless_storage_path = '$HOME/capas'\n", ["/home/ana/capas"]),
                               ('[storage]\nrootless_storage_path = "/srv/$UID/../x"\n', ["/srv/x"]),
                               ('[storage]\n# rootless_storage_path = "/srv/x"\n', []),
                               ('[storage]\ngraphroot = "/srv/x"\n', []),
                               ('[storage.options]\nrootless_storage_path = "/srv/x"\n', []),
                               ('[storage]\nrootless_storage_path = "$OTRA/x"\n', []),
                               ('[storage]\nrootless_storage_path = "/srv/$OTRA"\n', []),
                               ('[storage]\nrootless_storage_path = "capas"\n', []),
                               ('[storage]\nrootless_storage_path = "/"\n', [])):
                with self.subTest(text=text):
                    self.declare(text)
                    self.assertEqual(ransomware._declared_stores(1001), want)
            self.declare('[storage]\nrootless_storage_path = "/srv/x"\n', root_only=False)
            self.assertEqual(ransomware._declared_stores(1001), [])            # lo puede escribir otro: no cuenta

    def test_a_link_on_the_way_counts_only_if_root_made_it(self):
        there, link = os.path.join(self.root, "disco"), os.path.join(self.root, "enlace")
        os.mkdir(there)
        os.symlink(there, link)
        real = os.lstat
        for owner, want in ((0, os.path.join(there, "x")), (self.uid, None)):
            with mock.patch.object(ransomware.os, "lstat", lambda p, o=owner: SimpleNamespace(
                    st_mode=real(p).st_mode, st_uid=o if p == link else 0)):
                self.assertEqual(ransomware._by_root_links(os.path.join(link, "x")), want)

    def test_a_store_removed_whole_is_known_by_its_index_seen_changing(self):
        """`podman system reset`: al juzgar ya no están ni los directorios ni el índice del almacén."""
        self.w.roots = [self.graph]                                            # más de un árbol: se juzga sin saber de quién era
        key = b"indice"
        self.w._dir_paths[key] = os.path.dirname(self.form)
        shutil.rmtree(self.graph)
        self.assertIsNotNone(self.judge(self.keys[:3], self.info("podman")))   # nada dice que lo fuera
        self.w._dir_owners[key] = self.uid + 1                                 # de otra cuenta: no
        self.w._store_seen(key)
        self.assertIsNotNone(self.judge(self.keys[:3], self.info("podman")))
        self.w._dir_owners[key] = self.uid
        self.w._store_seen(key)
        self.assertIsNone(self.judge(self.keys[:3], self.info("podman")))
        self.assertIsNotNone(self.judge(self.keys[:3], self.info("rm")))
        with mock.patch.object(ransomware, "STORE_SEEN_S", 0.0):               # hace demasiado
            self.assertIsNotNone(self.judge(self.keys[:3], self.info("podman")))
        self.w._dir_paths[b"otro"] = os.path.join(self.home, "docs")           # un layers.json en cualquier sitio, no
        self.w._dir_owners[b"otro"] = self.uid
        self.w._store_seen(b"otro")
        self.assertEqual(list(self.w._stores), [self.graph])

    def test_a_layer_already_gone_is_of_who_it_was_seen_to_be(self):
        """Fuera de un almacén reconocido: el dueño visto mientras se borraba o el de encima; sin saberlo, se juzga."""
        base = os.path.join(self.root, "srv", "capas")
        gone = [os.path.join(base, "overlay", "l%d" % i) for i in range(3)]
        os.makedirs(os.path.join(base, "overlay"))
        real = os.lstat
        above, mode = [self.uid], [0o40700]

        def lstat(p):
            st = real(p)
            return SimpleNamespace(st_uid=above[0], st_mode=mode[0]) if p == os.path.join(base, "overlay") else st
        from arx.modules import secretreads

        def look(owners=None, exe="podman"):
            return ransomware.engine_store_dirs(self.info(exe), gone, owners=owners)
        with mock.patch.object(secretreads, "_signed", lambda p: "podman"), \
                mock.patch.object(ransomware.os, "lstat", lstat), \
                mock.patch.object(ransomware, "_subordinate", lambda o, r: 100000 <= o < 165536), \
                mock.patch.object(ransomware, "_subuid_ranges", lambda u: [(100000, 65536)]), \
                mock.patch("pwd.getpwuid", lambda u: SimpleNamespace(pw_dir=self.home, pw_name="ana")):
            self.assertEqual(look(), [])
            self.assertEqual(look(dict.fromkeys(gone, 100005)), gone)
            self.assertEqual(look(dict.fromkeys(gone, 100005), "rm"), [])
            self.assertEqual(look(dict.fromkeys(gone, self.uid + 1)), [])      # era de otra cuenta
            above[0] = 100005
            self.assertEqual(look(), gone)
            self.assertEqual(look(dict.fromkeys(gone, self.uid)), [])          # lo visto manda sobre lo de encima
            mode[0] = 0o40777                                                  # ahí escribe cualquiera: no dice nada
            self.assertEqual(look(), [])

    def test_the_owner_seen_goes_with_its_path(self):
        d = os.path.join(self.root, "uno")
        os.mkdir(d)
        self.w._mount_fds = {"/": -1}
        with mock.patch.object(ransomware, "DELETE_PATHS_MAX", 2):
            for i in range(4):
                self.w._dir_paths[b"z%d" % i] = d
                self.w._dir_owners[b"z%d" % i] = 7
            self.w.dir_path(b"\0" * 16)                                        # no se resuelve: se guarda vacío y desaloja
        self.assertLessEqual(len(self.w._dir_paths), 2)
        self.assertLessEqual(set(self.w._dir_owners), set(self.w._dir_paths))
        self.assertEqual(self.w._owners_seen([b"z3", b"nunca"]), {d: 7})

    def test_the_engine_run_by_a_service_of_the_account_is_the_same(self):
        """`podman system service`, un quadlet o `podman auto-update`: el mismo programa, desde systemd --user."""
        info = {**self.info("podman"), "unit": "podman-auto-update.service",
                "cgroup": f"/user.slice/user-{self.uid}.slice/user@{self.uid}.service/app.slice/podman-auto-update.service"}
        self.assertIsNone(self.judge(self.keys[:4], info))

    def test_rootless_docker_cleaning_its_own_store(self):
        keys = self.store_at(os.path.join(self.home, ".local", "share", "docker"), form="engine-id",
                             inner=("overlay2/aa/diff", "image/overlay2/layerdb", "containerd/daemon/snap/1/fs", "volumes/v/_data/a",
                                    "volumes/v/_data/b", "volumes/v/_data/c"))
        for name in ("dockerd", "containerd"):
            self.assertIsNone(self.judge(keys[:3], self.info(name)))
            self.assertIsNotNone(self.judge(keys[3:], self.info(name)))        # sus volúmenes son datos
        for name in ("rm", "podman"):                                          # ni otro programa ni el otro motor
            self.assertIsNotNone(self.judge(keys[:3], self.info(name)))
        self.signed.pop(self.exe("dockerd"))
        self.assertIsNotNone(self.judge(keys[:3], self.info("dockerd")))
        os.unlink(os.path.join(self.graph, "engine-id"))                       # sin la forma de un almacén
        self.assertIsNotNone(self.judge(keys[:3], self.info("containerd")))


if __name__ == "__main__":
    unittest.main()
