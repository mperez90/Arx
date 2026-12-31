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

    def test_what_a_package_script_starts_has_its_name_too(self):
        """Ya figuraba desde que nació (observe_fork): su exec apunta igual cómo se llama."""
        now = time.time()
        procring._store({"pid": 50, "start": 1, "ppid": 1, "at": now, "exit": None, "kind": "script", "parent": None,
                         "pkg": "x", "script": "/var/lib/dpkg/info/x.postinst", "exe": "/bin/sh", "argv": []}, now)
        procring.observe_fork(50, 51, now)
        self.exec_(51, "/usr/bin/podman", 7, ppid=50, now=now)
        self.assertEqual(procring.name_of(51)["exe"], "/usr/bin/podman")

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
        for clear in (procring.clear, ransomware._engines.clear):
            clear()
            self.addCleanup(clear)
        self.conf = os.path.join(self.root, "storage.conf")
        for name, value in (("SUBUID", os.path.join(self.root, "sin-subuid")), ("STORAGE_CONF", (self.conf,)),
                            ("DOCKER_CONF", self.conf)):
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

    def judge(self, keys, info, owners_others=True, pid=5, via="p:5", slow=False):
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
            return self.w.judge_deletes(pid, set(keys), proc=lambda p_: dict(info), via=via, slow=slow)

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
        ransomware._engines.clear()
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
        """En lo demás de un almacén reconocido, solo los directorios cuyo dueño es uno de sus uid subordinados (los de las
        capas); los de su propio uid, nunca. Los mismos fuera de un almacén, tampoco, sean de quien sean."""
        elsewhere = os.path.join(self.graph, "otra")
        loose = [os.path.join(self.root, "srv", "ana-capas", "overlay", "l%d" % i, "diff") for i in range(3)]
        layers = [os.path.join(elsewhere, "overlay", "l%d" % i, "diff") for i in range(3)]
        mine = [os.path.join(elsewhere, "overlay", "suyo%d" % i) for i in range(3)]
        for d in layers + mine + loose:
            os.makedirs(d)
        real = os.lstat

        def lstat(p):
            st = real(p)
            return SimpleNamespace(**{k: getattr(st, k) for k in ("st_mode", "st_ino", "st_dev")},
                                   st_uid=100005 if p in layers + loose else st.st_uid)
        from arx.modules import secretreads
        with mock.patch.object(secretreads, "_signed", lambda p: "podman"), \
                mock.patch.object(ransomware.os, "lstat", lstat), \
                mock.patch.object(ransomware, "_subuid_ranges", lambda u: [(100000, 65536)]), \
                mock.patch("pwd.getpwuid", side_effect=lambda u: SimpleNamespace(pw_dir=self.home, pw_name="ana") if u == self.uid
                           else (_ for _ in ()).throw(KeyError(u))):
            self.assertEqual(sorted(ransomware.engine_store_dirs(self.info("podman"), layers + mine)), sorted(layers))
            self.assertEqual(ransomware.engine_store_dirs(self.info("podman"), loose), [])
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
        """Aunque un almacén de una cuenta tenga la forma y sea suyo: del motor de root solo vale el que declara root."""
        real = os.lstat
        with mock.patch.object(ransomware.os, "lstat", lambda p: SimpleNamespace(
                **{k: getattr(real(p), k) for k in ("st_mode", "st_ino", "st_dev")}, st_uid=0)), \
                mock.patch("pwd.getpwuid", lambda u: SimpleNamespace(pw_dir=self.home, pw_name="ana")):
            self.assertEqual(ransomware._engine_inner(0), [])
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

    def judge_root(self, keys, exe):
        """Lo mismo, con el motor de root: el almacén y todo lo suyo son de root."""
        real, self.uid = os.lstat, 0
        info = {**self.info(exe), "uid": 0, "uids": [0]}
        with mock.patch.object(ransomware, "_owned", lambda path, uid, gone_ok: uid == self.owner and os.path.isdir(path)), \
                mock.patch.object(ransomware, "_by_root_links", os.path.realpath):
            self.assertIs(real, os.lstat)
            return self.judge(keys, info)

    def test_the_engine_of_root_where_a_file_of_root_puts_its_store(self):
        """data-root de daemon.json y graphroot de storage.conf en /srv: lo que borra ahí el motor de root es suyo."""
        self.owner = 0
        self.w.roots.append(os.path.join(self.root, "srv"))
        docker = os.path.join(self.root, "srv", "docker")
        remapped = ("165536.165536/overlay2/bb/diff", "165536.165536/overlay2/bb/work", "165536.165536/image/overlay2/layerdb")
        cases = (("dockerd", docker, '{"data-root": "%s", "log-driver": "journald"}' % docker, "engine-id",
                  ("overlay2/aa/diff", "overlay2/aa/work", "image/overlay2/layerdb", *remapped,
                   "volumes/v/_data/a", "volumes/v/_data/b", "volumes/v/_data/c")),
                 ("podman", os.path.join(self.root, "srv", "capas"),
                  '[storage]\ngraphroot = "%s/srv/capas"\n' % self.root, "overlay-layers/layers.json",
                  ("overlay/aa/diff", "overlay/aa/work", "overlay-containers/x/userdata",
                   "volumes/v/_data/a", "volumes/v/_data/b", "volumes/v/_data/c")))
        for exe, graph, text, form, inner in cases:
            with self.subTest(exe=exe):
                keys = self.store_at(graph, inner=inner, form=form)
                if os.path.exists(self.conf):
                    os.unlink(self.conf)
                self.assertIsNotNone(self.judge_root(keys[:-3], exe))              # nadie lo declara: se juzga
                self.declare(text)
                self.assertIsNone(self.judge_root(keys[:-3], exe))
                self.assertIsNotNone(self.judge_root(keys[-3:], exe))              # los volúmenes son datos
                self.assertIsNotNone(self.judge_root(keys[:-3], "rm"))             # el mismo borrado, otro programa
                self.assertIsNotNone(self.judge_root([self.keys[4], *self.keys[:3]], exe))   # y fuera de su almacén
                self.owner = 1001
                self.assertIsNotNone(self.judge_root(keys[:-3], exe))              # el almacén no es de root
                self.owner = 0
                self.declare(text, root_only=False)
                self.assertIsNotNone(self.judge_root(keys[:-3], exe))              # lo puede escribir otro: no cuenta
                os.unlink(os.path.join(graph, form))
                self.declare(text)
                self.assertIsNotNone(self.judge_root(keys[:-3], exe))              # sin la forma de un almacén

    def test_what_a_docker_declaration_must_be(self):
        for text, want in (('{"data-root": "/srv/x/../docker/"}', ["/srv/docker"]), ('{"graph": "/data/d"}', ["/data/d"]),
                           ('{"data-root": "docker"}', []), ('{"data-root": "/"}', []), ('{"data-root": "//"}', []),
                           ('{"data-root": 3}', []), ('["/srv/x"]', []), ('{"data-root": "/srv/x"', []), ("{}", []),
                           ('{"data-root": "/srv/\\u0000x"}', [])):
            with self.subTest(text=text):
                self.declare(text)
                self.assertEqual(ransomware._declared_docker(), want)
        self.declare('{"data-root": "/srv/x"}', root_only=False)
        self.assertEqual(ransomware._declared_docker(), [])
        self.declare('[storage]\ngraphroot = "/srv/x"\nrootless_storage_path = "/srv/$UID"\n')
        with mock.patch("pwd.getpwuid", lambda u: SimpleNamespace(pw_dir="/root", pw_name="root")):
            self.assertEqual(ransomware._declared_stores(0), ["/srv/x"])          # el de root, y no el de las cuentas
            self.assertEqual(ransomware._declared_stores(1001), ["/srv/1001"])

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
        """En lo demás de su almacén: el dueño visto mientras se borraba o el de encima; sin saberlo, se juzga."""
        base = os.path.join(self.graph, "otra")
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
        self.w._mounts = ["/no-existe"]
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
        ransomware._engines.clear()
        self.assertIsNotNone(self.judge(keys[:3], self.info("dockerd")))
        os.unlink(os.path.join(self.graph, "engine-id"))                       # sin la forma de un almacén
        self.assertIsNotNone(self.judge(keys[:3], self.info("containerd")))

    # ── los volúmenes, y lo que se cuenta ─────────────────────────────────────

    def folders(self, names, tag, base=None):
        """Carpetas de la otra cuenta (o en `base`); sus claves."""
        keys = []
        for i, name in enumerate(names):
            d = os.path.join(base or os.path.dirname(self.other), name)
            os.makedirs(d, exist_ok=True)
            k = tag + b"%d" % i
            self.w._dir_paths[k] = d
            keys.append(k)
        return keys

    def clocked(self):
        clock = [5000.0]
        self.w.deletes = ransomware.Deletes(now=lambda: clock[0])
        return clock

    def erase(self, keys, n, info, pid=5, also=("u:1001",)):
        """`n` borrados de ese proceso repartidos entre esas carpetas; lo que dijo cada juicio (¿hubo aviso?)."""
        said = []
        for i in range(n):
            hit = self.w.deletes.add((f"p:{pid}", *also), ransomware.FAN_DELETE, keys[i % len(keys)])
            if hit:
                said.append(self.judge(hit[1], info, pid=pid, via=hit[0], slow=len(hit) > 2))
        return said

    def test_volumes_are_data_whoever_owns_them_and_however_the_store_is_known(self):
        """Los de sus uid subordinados (una base de datos en un contenedor) también, y los de fuera montados en él."""
        from arx.modules import secretreads
        away = os.path.join(self.root, "srv", "capas")
        self.store_at(away)
        self.graph = os.path.join(self.home, ".local", "share", "containers", "storage")
        self.declare(f'[storage]\nrootless_storage_path = "{away}"\n')
        seen = os.path.join(self.root, "srv", "visto")
        lists = [[os.path.join(g, "volumes", v, "_data") for v in "abc"] for g in (self.graph, away)]
        lists.append([os.path.join(self.root, "srv", "datos", v) for v in "abc"])
        for d in sum(lists, []) + [seen]:
            os.makedirs(d)
        real = os.lstat

        def lstat(p):
            st = real(p)
            sub = "/volumes/" in p or "/datos/" in p
            return SimpleNamespace(st_mode=st.st_mode, st_ino=st.st_ino, st_dev=st.st_dev, st_uid=100005 if sub else self.uid)
        with mock.patch.object(secretreads, "_signed", lambda p: "podman"), mock.patch.object(ransomware.os, "lstat", lstat), \
                mock.patch.object(ransomware, "_subordinate", lambda o, r: 100000 <= o < 165536), \
                mock.patch.object(ransomware, "_subuid_ranges", lambda u: [(100000, 65536)]), \
                mock.patch("pwd.getpwuid", lambda u: SimpleNamespace(pw_dir=self.home, pw_name="ana")):
            self.assertEqual(len({g for g, _i in ransomware._engine_places(self.uid)}), 2)
            for dirs in lists:
                with self.subTest(dirs=dirs[0]):
                    self.assertEqual(ransomware.engine_store_dirs(self.info("podman"), dirs), [])
            os.unlink(self.form)                                               # y con su índice solo visto cambiar
            stores = {self.graph: (time.monotonic(), self.uid)}
            self.assertEqual(ransomware.engine_store_dirs(self.info("podman"), lists[0], stores=stores), [])

    def test_a_judgment_without_alert_leaves_nothing_flagged(self):
        """Lo que se juzga sin aviso no calla lo siguiente de la misma sesión o cuenta."""
        clock = self.clocked()
        others = self.folders(("fotos", "facturas", "cartas"), b"x")
        self.assertFalse(any(self.erase(self.keys[:3], 60, self.info("podman"))))
        self.assertEqual(dict(self.w.deletes.flagged), {})
        clock[0] += 5
        said = self.erase(others, 60, self.info("rm"), pid=6)
        self.assertEqual(sum(1 for f in said if f), 1)                         # uno, y desde ahí señalado
        self.assertLessEqual({"p:6", "u:1001"}, set(self.w.deletes.flagged))

    def test_the_same_process_is_judged_again_when_it_goes_on_elsewhere(self):
        self.clocked()
        others = self.folders(("fotos", "facturas", "cartas"), b"x")
        self.assertFalse(any(self.erase(self.keys[:3], 60, self.info("podman"))))
        self.assertTrue(any(self.erase(others, 60, self.info("podman"))))

    def test_a_deletion_of_its_own_is_judged_again_only_after_as_many_more(self):
        self.clocked()
        own = self.folders(("a", "b", "c"), b"m", base=os.path.join(self.home, "docs"))
        said = self.erase(own, ransomware.DELETE_MIN * 3, self.info("rm"), also=())
        self.assertEqual(said, [None] * 3)

    def test_with_several_counts_it_is_not_judged_at_every_deletion(self):
        """El proceso, la sesión y la cuenta: cada una espera lo suyo, aunque otra se juzgue antes."""
        self.clocked()
        d, n, keys = self.w.deletes, 0, ("p:5", "c:s", "l:1", "u:1")
        for i in range(4000):
            hit = d.add(keys, ransomware.FAN_DELETE, b"q%d" % (i // 10))
            if hit:
                n += 1
                d.hold(d.reopen(hit[0]) or (hit[0],), hit[0], set(hit[1]))
        self.assertLessEqual(n, len(keys) * 4000 // ransomware.DELETE_MIN)

    def test_the_slow_count_of_many_folders_of_the_store(self):
        """Más carpetas del almacén de las que se apuntan: lo que no cupo no se le suma a las de fuera."""
        layers = self.folders([f"z{i}" for i in range(60)], b"z", base=os.path.join(self.graph, "overlay"))
        others = self.folders(("fotos", "facturas", "cartas"), b"x")
        for also in ((), ("u:1001",)):
            with self.subTest(also=also):
                clock, d, said = self.clocked(), self.w.deletes, []
                for keys, n in ((layers, 420), (others, 120), (others, 200)):
                    for i in range(n):
                        clock[0] += 2
                        hit = d.add(("p:5", *also), ransomware.FAN_DELETE, keys[i % len(keys)])
                        f = self.judge(hit[1], self.info("podman"), via=hit[0], slow=len(hit) > 2) if hit else None
                        if f:
                            said.append((n, f["detail"]))
                self.assertEqual([n for n, _f in said], [200])                 # lo de fuera, cuando es bastante por sí solo

    def test_many_folders_of_the_store_and_some_outside_it(self):
        layers = self.folders([f"l{i}" for i in range(400)], b"s", base=os.path.join(self.graph, "overlay"))
        others = self.folders(("fotos", "facturas", "cartas"), b"x")
        f = self.judge(layers + others, self.info("podman"))
        self.assertEqual(f["kind"], "data_destruction")

    def test_the_total_told_is_of_what_was_judged(self):
        self.clocked()
        others = self.folders(("fotos", "facturas", "cartas"), b"x")
        d = self.w.deletes
        for i in range(39):
            self.assertIsNone(d.add(("p:5",), ransomware.FAN_DELETE, others[i % 3]))
        for i in range(200):                                                   # su almacén, sin juzgar todavía
            d.wait["p:5"] = 1000
            d.add(("p:5",), ransomware.FAN_DELETE, self.keys[i % 3])
        d.wait.clear()
        hit = d.add(("p:5",), ransomware.FAN_DELETE, others[0])
        f = self.judge(hit[1], self.info("podman"))
        self.assertIn("40", f["detail"])
        self.assertNotIn("240", f["detail"])

    def test_the_engine_s_own_work_is_not_added_up(self):
        def count(keys, name, pid):
            rows = [(ransomware.FAN_DELETE, pid, k, "x") for k in keys]
            with mock.patch.object(ransomware, "parse_fid", lambda data: rows), \
                    mock.patch.object(self.w, "_outside", lambda key: False), \
                    mock.patch.object(self.w, "_keys_of", lambda p, proc: (f"p:{p}",)), \
                    mock.patch("pwd.getpwuid", lambda u: SimpleNamespace(pw_dir=self.home, pw_name="ana")), \
                    mock.patch.object(ransomware, "_owned", lambda *a, **k: True), \
                    mock.patch("arx.modules.secretreads._signed", lambda p: self.signed.get(p)):
                self.w._count_deletes(b"", lambda p: {**self.info(name), "pid": p}, None, {})
            return self.w.deletes.net(f"p:{pid}")
        self.assertEqual(count(self.keys[:4], "podman", 5), 0)
        self.assertEqual(count(self.keys[:4], "rm", 6), 4)
        self.assertEqual(count(self.keys[4:], "podman", 5), 1)                 # fuera de su almacén, sí

    def test_whose_a_folder_was_when_it_is_no_longer_there(self):
        keys = self.folders(("fotos", "facturas", "cartas"), b"x")
        for k in keys:
            os.rmdir(self.w._dir_paths[k])
        self.assertIsNone(self.judge(keys, self.info("rm")))                   # no se sabe de quién era
        self.w._dir_owners.update(dict.fromkeys(keys, self.uid + 1))
        self.assertEqual(self.judge(keys, self.info("rm"))["kind"], "data_destruction")
        self.w._dir_shared.update(keys)                                        # su grupo escribía ahí
        self.assertIsNone(self.judge(keys, self.info("rm")))

    def test_of_a_folder_made_again_the_last_one_seen_counts(self):
        d = os.path.join(self.root, "uno")
        for k, owner in ((b"n", 7), (b"a", 8), (b"z", 9)):
            self.w._dir_paths[k], self.w._dir_owners[k] = d, owner
        for keys in ([b"n", b"a", b"z"], [b"z", b"a", b"n"]):
            self.assertEqual(self.w._owners_seen(keys), {d: 9})

    def test_the_name_asked_for_is_of_its_own_first_deletion(self):
        """Con la cuenta de la sesión, que empezó otro proceso antes."""
        asked, clock = [], self.clocked()
        for i in range(20):
            self.w.deletes.add(("p:4", "c:s"), ransomware.FAN_DELETE, b"k%d" % (i % 3))
        clock[0] += 12
        for i in range(10):
            self.w.deletes.add(("p:5", "c:s"), ransomware.FAN_DELETE, b"k%d" % (i % 3))
        with mock.patch.object(procring, "name_of", lambda pid, at=None: asked.append(at) or None):
            self.judge(self.keys[:4], {"pid": 5, "cgroup": ""}, via="c:s")
        self.assertAlmostEqual(asked[0], time.time(), delta=2.0)

    def test_the_slow_count_knows_its_first_deletion(self):
        clock = self.clocked()
        for i in range(20):
            self.w.deletes.add(("u:1",), ransomware.FAN_DELETE, b"k%d" % (i % 5))
            if i < 10:
                continue
            clock[0] += 100
        self.w.deletes.by.clear()
        self.assertEqual(self.w.deletes.first_at("u:1"), 5000.0)

    def test_the_table_and_the_file_of_a_declaration(self):
        with mock.patch("pwd.getpwuid", lambda u: SimpleNamespace(pw_dir="/home/ana", pw_name="ana")):
            for table in ("[ storage ]", "  [storage] # la de siempre", '["storage"]'):
                self.declare(f'{table}\nrootless_storage_path = "/srv/x"\n')
                self.assertEqual(ransomware._declared_stores(1001), ["/srv/x"], table)
            package = os.path.join(self.root, "paquete.conf")
            with open(package, "w") as f:
                f.write('[storage]\nrootless_storage_path = "/srv/paquete"\n')
            with mock.patch.object(ransomware, "STORAGE_CONF", (self.conf, package)):
                self.assertEqual(ransomware._declared_stores(1001), ["/srv/x"])   # el del equipo tapa al del paquete
                os.unlink(self.conf)
                self.assertEqual(ransomware._declared_stores(1001), ["/srv/paquete"])

    # ── el motor ya comprobado ────────────────────────────────────────────────

    def update(self, name="podman"):
        """El paquete se actualiza: otro fichero en la misma ruta."""
        new = self.exe(name) + ".nuevo"
        open(new, "w").close()
        os.replace(new, self.exe(name))

    def test_an_engine_already_checked_is_the_same_after_its_package_is_updated(self):
        running = self.info("podman")
        self.assertIsNone(self.judge(self.keys[:4], running))
        self.update()
        self.assertIsNone(self.judge(self.keys[:4], running))
        self.assertIsNotNone(self.judge(self.keys[:4], {**running, "start": 2}))   # otro proceso con ese fichero
        self.assertIsNotNone(self.judge(self.keys[:4], {**running, "exe_id": [1, 2]}))

    def test_an_engine_is_checked_when_it_starts(self):
        running = self.info("podman")
        st = SimpleNamespace(st_dev=running["exe_id"][0], st_ino=running["exe_id"][1])
        with mock.patch.object(procring, "_exe", lambda pid: running["exe"]), \
                mock.patch.object(procring.fusefence, "stat_proc_exe", lambda pid: st):
            procring._note_name(5, 1, 1, time.time())
        self.assertEqual(len(procring.engines_run), 1)
        procring.engines_run[0]["uid"] = self.uid                              # aquí no hay /proc que lo diga
        with mock.patch("arx.modules.secretreads._signed", lambda p: self.signed.get(p)):
            ransomware.meet_engines()
        self.assertFalse(procring.engines_run)
        self.update()
        self.assertIsNone(self.judge(self.keys[:4], running))

    def test_the_checked_engines_outlive_a_restart_of_arx_and_not_one_of_the_machine(self):
        from arx.modules import actionlog
        alive = {(5, 1, 8, 9), (6, 1, 8, 9)}
        ransomware._engines.update(dict.fromkeys([(5, 1, 8, 9), (7, 1, 8, 9)]))
        with mock.patch.object(actionlog, "boot_id", lambda: "b1"), mock.patch.object(ransomware, "_engines_read", [True]):
            kept = ransomware.engines_keep(dict)
        for boot, want in (("b1", [(5, 1, 8, 9)]), ("b2", []), ("?", [])):
            ransomware._engines.clear()
            with mock.patch.object(actionlog, "boot_id", lambda b=boot: b), \
                    mock.patch.object(ransomware, "_engines_read", [False]), \
                    mock.patch.object(ransomware, "_engine_alive", lambda run: run in alive):
                ransomware.engines_keep(lambda: {"engines": kept})
            self.assertEqual(list(ransomware._engines), want, boot)

    def test_the_checked_engines_are_a_few_and_the_gone_leave_first(self):
        with mock.patch.object(ransomware, "_engine_alive", lambda run: run[0] == 0):
            for pid in range(ransomware.ENGINES_MAX * 3):
                ransomware._engine_known((pid, 1, 8, 9))
        self.assertLessEqual(len(ransomware._engines), ransomware.ENGINES_MAX)
        self.assertIn((0, 1, 8, 9), ransomware._engines)

    def test_alive_is_the_same_process_with_the_same_file(self):
        st = SimpleNamespace(st_dev=8, st_ino=9)
        with mock.patch.object(ransomware.fusefence, "stat_proc_exe", lambda pid: st), \
                mock.patch.object(procring, "_stat", lambda pid: (1, 77)):
            self.assertTrue(ransomware._engine_alive((5, 77, 8, 9)))
            self.assertFalse(ransomware._engine_alive((5, 78, 8, 9)))
            self.assertFalse(ransomware._engine_alive((5, 77, 8, 10)))
        with mock.patch.object(ransomware.fusefence, "stat_proc_exe", lambda pid: None):
            self.assertFalse(ransomware._engine_alive((5, 77, 8, 9)))


if __name__ == "__main__":
    unittest.main()
