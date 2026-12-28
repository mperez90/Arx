"""0.1.2 · zonas: /tmp y /var/tmp de la raíz (y las carpetas que añadiste) decididas en el núcleo por su carpeta.

Con LSM bpf, el programa del gate sube por los directorios del fichero que se ejecuta hasta la raíz de una zona
(_zone_walk): sin marcas por directorio, sin tope y sin la carrera de un directorio recién creado. Más hondo que el
límite, en un disco con zona, cuenta como dentro. En btrfs, la raíz vale solo en su subvolumen.
"""
import os

os.environ["ARX_LANG"] = "es"

import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_0112_vtrees as vt  # noqa: E402

from arx.modules import bpflsm  # noqa: E402

PROTECT, DENIED, ZONES, ZROOTS, ZDEEP, BY = 40, 41, 42, 44, 46, 47
vt.KEY.update({PROTECT: 8, DENIED: 8, ZONES: 4, ZROOTS: 16, ZDEEP: 8, BY: 16})
vt.VALUE.update({PROTECT: 4, DENIED: 16, ZONES: 4, ZROOTS: 8, ZDEEP: 16, BY: 24})
OFF = {"file": 64, "f_inode": 40, "i_sb": 40, "i_ino": 64, "i_uid": 4, "s_magic": 96, "s_dev": 16, "hook": 1,
       "walk": {"f_path": 16, "path_dentry": 8, "d_parent": 24, "d_inode": 48}, "btrfs": None}
BTRFS = {"btrfs_vfs_inode": 64, "btrfs_root": 8, "btrfs_anon_dev": 16}
DEV, OTHER, SHM = 9, 11, 25
UNIT = 77


class Disk:
    """Un sistema de ficheros de directorios en memoria y el programa del gate, para ejecutar desde cualquier sitio."""

    def __init__(self, off=OFF, walk=True, dev=DEV, magic=0xEF53, loop=bpflsm.ZONE_LOOP_DEPTH):
        self.vm = vt.VM()
        self.vm.cgs = {bpflsm.UNIT_LEVELS[0]: UNIT}
        self.off = off
        self.sb = self.vm.alloc(128)
        self.vm.put(self.sb + off["s_dev"], 4, dev)
        self.vm.put(self.sb + off["s_magic"], 8, magic)
        self.ino = 100
        self.root = self.dir(None)
        self.vm.update(PROTECT, struct.pack("<Q", UNIT), struct.pack("<I", 1))
        self.vm.maps.setdefault(ZDEEP, {})
        self.code = bpflsm.program(off, PROTECT, DENIED, ZONES, None, ZROOTS if walk else None, ZDEEP if walk else None,
                                   loop=loop, by_fd=BY)

    def dir(self, parent, ino=None, sub=None):
        vm, w = self.vm, self.off["walk"]
        d, inode = vm.alloc(128), vm.alloc(256)
        if ino is None:
            ino, self.ino = self.ino, self.ino + 1
        vm.put(d + w["d_inode"], 8, inode)
        vm.put(d + w["d_parent"], 8, parent if parent is not None else d)
        vm.put(inode + self.off["i_ino"], 8, ino)
        vm.put(inode + self.off["i_sb"], 8, self.sb)
        if sub is not None:   # btrfs_inode.root->anon_dev
            b = BTRFS
            root = vm.alloc(64)
            vm.put(root + b["btrfs_anon_dev"], 4, sub)
            vm.put(inode - b["btrfs_vfs_inode"] + b["btrfs_root"], 8, root)
        return d

    def path(self, parent, depth):
        d = parent
        for _ in range(depth):
            d = self.dir(d)
        return d

    def zone_root(self, d, sub=0):
        ino = self.vm.get(self.vm.get(d + self.off["walk"]["d_inode"], 8) + self.off["i_ino"], 8)
        self.vm.update(ZROOTS, struct.pack("<QQ", ino, DEV | sub << 32), struct.pack("<Q", 1))
        self.vm.update(ZONES, struct.pack("<I", DEV), struct.pack("<I", bpflsm.ZONE_ROOTS))
        return ino

    def run(self, d, cg=UNIT):
        """execve de un fichero del directorio d."""
        vm, w = self.vm, self.off["walk"]
        f = self.dir(d)
        inode = vm.get(f + w["d_inode"], 8)
        file = vm.alloc(128)
        vm.put(file + self.off["f_inode"], 8, inode)
        vm.put(file + w["f_path"] + w["path_dentry"], 8, f)
        bprm, ctx = vm.alloc(128), vm.alloc(64)
        vm.put(bprm + self.off["file"], 8, file)
        vm.put(ctx, 8, bprm)
        vm.cgs = {bpflsm.UNIT_LEVELS[0]: cg}
        return vm.run(self.code, ctx)


class Walk(unittest.TestCase):
    def test_a_service_running_from_any_depth_of_tmp_on_the_root_is_denied(self):
        disk = Disk()
        tmp = disk.dir(disk.root)
        disk.zone_root(tmp)
        for depth in (0, 1, 5, bpflsm.ZONE_DEPTH - 2):
            self.assertEqual(disk.run(disk.path(tmp, depth)), -bpflsm.EPERM, depth)
        d = struct.unpack("<QQ", disk.vm.value(DENIED, struct.pack("<Q", UNIT)))
        self.assertEqual(d[0], 4)                                  # contado, con el último inodo
        self.assertGreater(d[1], 0)

    def test_what_is_denied_by_its_folder_also_says_whose_it_is(self):
        """La subida gasta los registros y la pila que usa la cuenta de lo negado: con las dos, cada una con lo suyo."""
        for off in (OFF, {**OFF, "btrfs": BTRFS}):
            for loop in (bpflsm.ZONE_LOOP_DEPTH, 0):
                disk = Disk(off, loop=loop)
                tmp = disk.dir(disk.root)
                disk.zone_root(tmp)
                for uid, depth in ((33, 0), (33, 20), (0, 1100 if loop else bpflsm.ZONE_DEPTH + 3)):
                    disk.vm.uid = uid
                    self.assertEqual(disk.run(disk.path(tmp, depth)), -bpflsm.EPERM)
                    last = struct.unpack("<QQ", disk.vm.value(DENIED, struct.pack("<Q", UNIT)))[1]
                    n, ino, owner = struct.unpack("<QQQ", disk.vm.value(BY, struct.pack("<QII", UNIT, uid, 0)))
                    self.assertEqual((n, ino, owner), (2 if depth == 20 else 1, last, 0))
                    self.assertEqual(ino, disk.ino - 1)                    # el del fichero, no el de donde acabó la subida
                self.assertEqual(len(disk.vm.maps[BY]), 2)
                self.assertEqual(disk.run(disk.dir(disk.root)), 0)

    def test_the_rest_of_the_disk_and_others_go(self):
        disk = Disk()
        disk.zone_root(disk.dir(disk.root))
        usr = disk.path(disk.root, 2)                              # /usr/bin
        self.assertEqual(disk.run(usr), 0)
        self.assertEqual(disk.run(disk.root), 0)
        tmp2 = disk.dir(disk.root)
        self.assertEqual(disk.run(tmp2, cg=78), 0)                 # quien no es un servicio protegido
        self.assertIsNone(disk.vm.value(DENIED, struct.pack("<Q", UNIT)))

    def test_forty_levels_go_by_where_they_are_and_past_the_loop_it_is_inside_and_said(self):
        disk = Disk()
        tmp = disk.dir(disk.root)
        disk.zone_root(tmp)
        self.assertEqual(disk.run(disk.path(disk.root, 40)), 0)            # 40 niveles fuera de la zona: sí
        self.assertEqual(disk.run(disk.path(tmp, 40)), -bpflsm.EPERM)      # 40 dentro: no
        self.assertEqual(disk.vm.maps[ZDEEP], {})
        self.assertEqual(disk.run(disk.path(disk.root, 1100)), -bpflsm.EPERM)   # 1100: dentro, y se dice
        (k, a), = disk.vm.maps[ZDEEP].items()
        self.assertEqual(struct.unpack("<IIQ", disk.vm.read(a, 16)), (DEV, vt.UID, 1))   # su disco, quién, veces
        other = Disk(dev=OTHER)                                    # un disco sin zona: nada
        self.assertEqual(other.run(other.path(other.root, 1100)), 0)

    def test_unrolled_where_the_kernel_has_no_bounded_loops(self):
        disk = Disk(loop=0)
        tmp = disk.dir(disk.root)
        disk.zone_root(tmp)
        self.assertEqual(disk.run(disk.path(tmp, 5)), -bpflsm.EPERM)
        self.assertEqual(disk.run(disk.path(disk.root, bpflsm.ZONE_DEPTH + 3)), -bpflsm.EPERM)   # su límite: 32
        self.assertGreater(len(disk.code), len(Disk().code))

    def test_a_tmpfs_zone_is_still_the_whole_filesystem(self):
        shm = Disk(dev=SHM, magic=bpflsm.TMPFS_MAGIC)
        shm.vm.update(ZONES, struct.pack("<I", SHM), struct.pack("<I", bpflsm.ZONE_TMPFS))
        self.assertEqual(shm.run(shm.path(shm.root, 3)), -bpflsm.EPERM)
        disk = Disk()                                              # el valor de tmpfs, en un disco que no lo es: no
        disk.vm.update(ZONES, struct.pack("<I", DEV), struct.pack("<I", bpflsm.ZONE_TMPFS))
        self.assertEqual(disk.run(disk.root), 0)

    def test_without_the_walk_only_tmpfs(self):
        disk = Disk(walk=False)
        tmp = disk.dir(disk.root)
        disk.zone_root(tmp)
        self.assertEqual(disk.run(tmp), 0)
        self.assertLess(len(disk.code), len(Disk().code))

    def test_a_directory_moved_out_of_the_zone_is_out(self):
        disk = Disk()
        tmp = disk.dir(disk.root)
        disk.zone_root(tmp)
        a = disk.dir(tmp)
        self.assertEqual(disk.run(a), -bpflsm.EPERM)
        home = disk.dir(disk.root)
        disk.vm.put(a + OFF["walk"]["d_parent"], 8, home)          # mv /tmp/a ~/a
        self.assertEqual(disk.run(a), 0)


class Btrfs(unittest.TestCase):
    OFFB = {**OFF, "btrfs": BTRFS}

    def disk(self, magic=bpflsm.BTRFS_MAGIC, loop=bpflsm.ZONE_LOOP_DEPTH):
        return Disk(self.OFFB, magic=magic, loop=loop)

    def test_the_root_counts_only_in_its_subvolume(self):
        for loop in (bpflsm.ZONE_LOOP_DEPTH, 0):
            disk = self.disk(loop=loop)
            tmp = disk.dir(disk.root, ino=256, sub=41)             # /tmp, un subvolumen (openSUSE)
            disk.zone_root(tmp, sub=41)
            self.assertEqual(disk.run(disk.dir(tmp, sub=41)), -bpflsm.EPERM)
            opt = disk.dir(disk.root, ino=256, sub=42)             # /opt, otro: el mismo inodo 256
            self.assertEqual(disk.run(disk.dir(opt, sub=42)), 0)

    def test_one_inode_in_several_subvolumes(self):
        disk = self.disk()
        a, b, c = (disk.dir(disk.root, ino=256, sub=sv) for sv in (41, 42, 43))
        disk.zone_root(a, sub=41)
        disk.zone_root(b, sub=42)
        self.assertEqual(disk.run(disk.dir(a, sub=41)), -bpflsm.EPERM)
        self.assertEqual(disk.run(disk.dir(b, sub=42)), -bpflsm.EPERM)
        self.assertEqual(disk.run(disk.dir(c, sub=43)), 0)

    def test_a_subvolume_inside_the_zone(self):
        disk = self.disk()
        tmp = disk.dir(disk.root, ino=300, sub=41)
        disk.zone_root(tmp, sub=41)
        snap = disk.dir(tmp, ino=256, sub=44)                      # un subvolumen dentro de /tmp
        self.assertEqual(disk.run(disk.dir(snap, sub=44)), -bpflsm.EPERM)   # sigue subiendo hasta /tmp

    def test_a_disk_that_is_not_btrfs_goes_without_subvolume(self):
        """Donde un inodo de btrfs tendría su raíz, el de otro sistema de ficheros tiene otra cosa: no cuenta."""
        for magic in (0xEF53, 0x58465342, 0x1_9123683E, 0):
            disk = self.disk(magic=magic)
            tmp = disk.dir(disk.root, sub=77)
            disk.zone_root(tmp)
            self.assertEqual(disk.run(disk.path(tmp, 3)), -bpflsm.EPERM, magic)
            self.assertEqual(disk.run(disk.dir(disk.root, sub=77)), 0, magic)


class Roots(unittest.TestCase):
    """Lo que el gate pone en los mapas: cada raíz por (ino, s_dev del superbloque, subvolumen)."""

    def enforcer(self, btrfs=None):
        e = bpflsm.Enforcer.__new__(bpflsm.Enforcer)
        e.off = {**OFF, "btrfs": btrfs}
        e.zones_fd, e.zroots_fd = ZONES, ZROOTS
        e.zones = set()
        maps = {ZONES: {}, ZROOTS: {}}
        patches = [mock.patch.object(bpflsm, "map_update", side_effect=lambda fd, k, v: maps[fd].__setitem__(k, v)),
                   mock.patch.object(bpflsm, "map_delete", side_effect=lambda fd, k: maps[fd].pop(k, None)),
                   mock.patch.object(bpflsm, "map_items", side_effect=lambda fd, ks, vs, limit=0: dict(maps[fd])),
                   mock.patch.object(bpflsm, "kernel_dev_of", return_value=DEV)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        return e, maps

    def test_each_root_goes_with_its_disk(self):
        e, maps = self.enforcer()
        roots = {"/tmp": (21, DEV, 0), "/var/tmp": (22, DEV, 0), "/nonexistent/x": "No such file or directory"}
        self.assertEqual(e.set_roots(roots), {"/nonexistent/x": "No such file or directory"})
        self.assertEqual({struct.unpack("<QQ", k) for k in maps[ZROOTS]}, {(21, DEV), (22, DEV)})
        self.assertEqual(maps[ZONES], {struct.pack("<I", DEV): struct.pack("<I", bpflsm.ZONE_ROOTS)})
        e.set_zones([os.makedev(0, SHM)])                              # y los tmpfs, aparte
        self.assertEqual(maps[ZONES][struct.pack("<I", SHM)], struct.pack("<I", bpflsm.ZONE_TMPFS))
        self.assertIn(struct.pack("<I", DEV), maps[ZONES])
        e.set_roots({})
        self.assertEqual((maps[ZROOTS], list(maps[ZONES])), ({}, [struct.pack("<I", SHM)]))

    def test_every_root_is_in_the_map_or_in_the_list(self):
        e, maps = self.enforcer()
        roots = {"/no": "No such file or directory", **{f"/z{i}": (100 + i, DEV, 0) for i in range(bpflsm.ZONE_ROOTS_MAX + 2)}}
        out = e.set_roots(roots)
        self.assertEqual(len(maps[ZROOTS]), bpflsm.ZONE_ROOTS_MAX)
        self.assertEqual(out, {"/no": "No such file or directory", "/z64": "full", "/z65": "full"})

    def test_on_btrfs_without_its_btf_the_kernel_does_not_take_it(self):
        e, maps = self.enforcer()
        self.assertEqual(e.set_roots({"/tmp": (21, DEV, 41)}), {"/tmp": "btrfs"})
        self.assertEqual(maps[ZROOTS], {})
        e2, maps2 = self.enforcer(btrfs=BTRFS)
        self.assertEqual(e2.set_roots({"/tmp": (21, DEV, 41)}), {})
        self.assertEqual([struct.unpack("<QII", k) for k in maps2[ZROOTS]], [(21, DEV, 41)])
        self.assertEqual(list(maps2[ZONES]), [struct.pack("<I", DEV)])       # el disco, sin el subvolumen

    def test_the_same_inode_in_several_subvolumes_is_several_roots(self):
        e, maps = self.enforcer(btrfs=BTRFS)
        e.set_roots({"/tmp": (256, DEV, 41), "/var/tmp": (256, DEV, 42)})
        self.assertEqual({struct.unpack("<QII", k) for k in maps[ZROOTS]}, {(256, DEV, 41), (256, DEV, 42)})
        e.set_roots({"/var/tmp": (256, DEV, 42)})
        self.assertEqual({struct.unpack("<QII", k) for k in maps[ZROOTS]}, {(256, DEV, 42)})

    def test_the_key_of_an_open_folder(self):
        with tempfile.TemporaryDirectory() as a:
            fd = os.open(a, os.O_RDONLY)
            self.addCleanup(os.close, fd)
            st = os.fstat(fd)
            for fstype, sub in (("ext4", 0), ("btrfs", bpflsm.kernel_dev(st.st_dev))):
                with mock.patch.object(bpflsm, "kernel_dev_of", return_value=DEV), \
                        mock.patch("arx.modules.fusefence.mount_of_fd", lambda f, pid=None: {"fstype": fstype}):
                    self.assertEqual(bpflsm.root_key(fd), (st.st_ino, DEV, sub), fstype)
            with mock.patch("arx.modules.fusefence.mount_of_fd", lambda f, pid=None: None):
                key = bpflsm.root_key(fd)                      # sin saber en qué montaje está, no va al núcleo
                self.assertEqual((key[0], key[2]), (st.st_ino, None))
                e, maps = self.enforcer(btrfs=BTRFS)
                self.assertEqual((e.set_roots({a: key}), maps[ZROOTS]), ({a: "mount"}, {}))

    def test_the_loop_first_and_unrolled_if_the_verifier_refuses_it(self):
        e = bpflsm.Enforcer.__new__(bpflsm.Enforcer)
        e.off, e.protect_fd, e.denied_fd, e.zones_fd, e.hb_fd = OFF, PROTECT, DENIED, ZONES, -1
        e.zroots_fd, e.zdeep_fd, e.by_fd = ZROOTS, ZDEEP, BY
        sizes, by = [], []

        def load(code, hook, **_kw):
            by.append(bpflsm.ld_map_fd(1, BY) in code)      # lo negado, también por cuenta
            sizes.append(len(code))
            if len(sizes) <= refused:
                raise bpflsm.BpfError(7, "back-edge")
            return 5, ""
        loops = bpflsm.zone_depths(OFF)
        for refused, mode, depth in ((0, "loop", 1024), (1, "loop", 512), (len(loops), "unrolled", bpflsm.ZONE_DEPTH)):
            sizes.clear()
            with mock.patch.object(bpflsm, "prog_load", side_effect=load):
                self.assertEqual(e._load(), (5, ""))
            self.assertEqual((e.walk_mode, e.walk_depth, len(sizes)), (mode, depth, refused + 1))
        self.assertLess(sizes[0], sizes[-1])                       # el último, desenrollado
        e.zroots_fd = -1
        refused = 0
        with mock.patch.object(bpflsm, "prog_load", side_effect=load):
            e._load()
        self.assertEqual(set(by), {True})

    def test_the_loop_asked_for_is_one_the_verifier_can_follow_whole(self):
        """El verificador guarda un salto por decidir por cada condición de cada nivel del bucle, 8192 como mucho. Y cada
        salto de un nivel acaba la subida: el que siguiera subiendo por su lado le haría recorrer el resto otra vez."""
        for off in (OFF, {**OFF, "btrfs": BTRFS}):
            got = bpflsm.zone_depths(off)
            self.assertEqual((got[0], got[-1]), (bpflsm.ZONE_LOOP_DEPTH, bpflsm.ZONE_LOOP_LEAST))
            whole, less = (bpflsm.program(off, PROTECT, DENIED, ZONES, None, ZROOTS, ZDEEP, loop=n) for n in (4, 0))
            self.assertLess(len(whole), len(less))
            body = bpflsm._zone_walk(off, ZROOTS, ZDEEP, loop=4)
            body = body[body.index("zw_loop") + 1:body.index("zw_deep")]
            self.assertEqual([x for x in body if isinstance(x, str)], [])          # nadie salta a mitad de un nivel
            jumps = [(x[0], x[-1]) for x in body if isinstance(x, tuple)]
            self.assertEqual([x for x in jumps if x[1] == "zw_loop"], [("ja", "zw_loop")])
            self.assertEqual({x[1] for x in jumps}, {"zw_loop", "zw_deep", "zone", "allow"})
            self.assertLess(got[0] * (len(jumps) - 2), bpflsm.JMP_SEQ - 64)        # (sin el tope, que ya se sabe, ni la vuelta)
            flat = bpflsm._zone_walk(off, ZROOTS, ZDEEP, loop=0)
            self.assertEqual({x[-1] for x in flat[:flat.index("zw_deep")] if isinstance(x, tuple)}, {"zone", "allow"})

    def test_on_btrfs_as_deep_as_on_any_other(self):
        disk = Disk({**OFF, "btrfs": BTRFS}, magic=bpflsm.BTRFS_MAGIC)
        disk.zone_root(disk.dir(disk.root))
        self.assertEqual(disk.run(disk.path(disk.root, 1000)), 0)
        self.assertEqual(disk.vm.maps[ZDEEP], {})
        self.assertEqual(disk.run(disk.path(disk.root, 1030)), -bpflsm.EPERM)
        self.assertEqual(len(disk.vm.maps[ZDEEP]), 1)

    def test_without_the_walk_nothing_goes_to_the_kernel(self):
        e = bpflsm.Enforcer.__new__(bpflsm.Enforcer)
        e.zroots_fd = -1
        self.assertEqual(e.set_roots({"/tmp": (1, 2, 0)}), {"/tmp": "walk"})
        self.assertFalse(e.walking)


class Offsets(unittest.TestCase):
    def test_the_walk_needs_its_four_fields(self):
        from test_060_bpflsm import BTFBuilder, toy_btf
        off = bpflsm.offsets(bpflsm.BTF(toy_btf()))
        self.assertIsNone(off["walk"])                             # el núcleo de juguete no los tiene
        b = BTFBuilder()
        u64 = b.add("unsigned long", 1, 0, 8, struct.pack("<I", 64))
        ptr = b.add("", 2, 0, u64)
        b.struct_("super_block", 128, [("s_dev", u64, 16 * 8), ("s_magic", u64, 96 * 8)])
        b.struct_("inode", 256, [("i_uid", u64, 4 * 8), ("i_sb", ptr, 40 * 8), ("i_ino", u64, 64 * 8)])
        pth = b.struct_("path", 16, [("mnt", ptr, 0), ("dentry", ptr, 8 * 8)])
        b.struct_("file", 200, [("f_path", pth, 16 * 8), ("f_inode", ptr, 40 * 8)])
        b.struct_("dentry", 200, [("d_parent", ptr, 24 * 8), ("d_inode", ptr, 48 * 8)])
        b.struct_("linux_binprm", 300, [("file", ptr, 64 * 8)])
        proto = b.add("", 13, 0, 0)
        b.add("bpf_lsm_bprm_check_security", 12, 0, proto)
        with mock.patch("arx.modules.kshield.btrfs_offsets", return_value={"btrfs_vfs_inode": None}):
            off = bpflsm.offsets(bpflsm.BTF(b.blob()))
        self.assertEqual(off["walk"], {"f_path": 16, "path_dentry": 8, "d_parent": 24, "d_inode": 48})
        self.assertIsNone(off["btrfs"])
        with mock.patch("arx.modules.kshield.btrfs_offsets", return_value=BTRFS):
            self.assertEqual(bpflsm.offsets(bpflsm.BTF(b.blob()))["btrfs"], BTRFS)



class Deep(unittest.TestCase):
    def tree(self, top, levels):
        """`levels` carpetas una dentro de otra, por descriptores (la ruta pasa de PATH_MAX), y un fichero al fondo."""
        flags = os.O_RDONLY | os.O_DIRECTORY
        fd = os.open(top, flags)
        for _ in range(levels):
            os.mkdir("d", dir_fd=fd)
            nfd = os.open("d", flags, dir_fd=fd)
            os.close(fd)
            fd = nfd
        os.close(os.open("x", os.O_WRONLY | os.O_CREAT, 0o755, dir_fd=fd))
        ino = os.stat("x", dir_fd=fd).st_ino
        os.close(fd)
        return ino

    def rmtree(self, top, levels):
        import shutil
        flags = os.O_RDONLY | os.O_DIRECTORY
        fd = os.open(top, flags)

        def to(name):              # con uno abierto cada vez: puede haber más niveles que descriptores (ulimit -n)
            nonlocal fd
            nfd = os.open(name, flags, dir_fd=fd)
            os.close(fd)
            fd = nfd
        for _ in range(levels):
            to("d")
        os.unlink("x", dir_fd=fd)
        for _ in range(levels):
            to("..")
            os.rmdir("d", dir_fd=fd)
        os.close(fd)
        shutil.rmtree(top, True)

    def test_the_path_is_found_without_recursion_past_path_max(self):
        from arx.modules import gate
        top = tempfile.mkdtemp()
        ino = self.tree(top, 1100)
        try:
            path = gate._deep_path(ino, [top])
            self.assertTrue(path.startswith(top) and path.endswith("/x"))
            self.assertIn(" … " if len(top) + 2200 >= 4000 else "/d/d/d", path)
            self.assertIsNone(gate._deep_path(1, [top]))
            self.assertIsNone(gate._deep_path(ino, [top], deadline=0.0))          # sin tiempo: no se busca
            self.assertIsNone(gate._deep_path(ino, [top], limit=10))
        finally:
            self.rmtree(top, 1100)

    def test_after_a_branch_without_it_the_search_goes_back_up(self):
        from arx.modules import gate
        real = os.scandir

        class Sorted:   # el orden de una carpeta, fijo: «z» se visita antes que «a»
            def __init__(self, fd):
                with real(fd) as it:
                    self.items = sorted(it, key=lambda e: e.name)

            def __enter__(self):
                return iter(self.items)

            def __exit__(self, *a):
                return False
        with tempfile.TemporaryDirectory() as top:
            os.makedirs(os.path.join(top, "z", "z1", "z2"))
            os.makedirs(os.path.join(top, "a", "a1"))
            open(os.path.join(top, "a", "a1", "x"), "w").close()
            ino = os.stat(os.path.join(top, "a", "a1", "x")).st_ino
            with mock.patch.object(os, "scandir", Sorted):
                self.assertEqual(gate._deep_path(ino, [top]), os.path.join(top, "a", "a1", "x"))

    def test_one_folder_with_many_entries_is_cut_inside_it(self):
        from arx.modules import gate
        with tempfile.TemporaryDirectory() as top:
            for i in range(1200):
                open(os.path.join(top, f"f{i}"), "w").close()
            real = os.scandir
            read = []

            class Counting:   # cuántas entradas se llegan a leer
                def __init__(self, fd):
                    self.it = real(fd)

                def __enter__(self):
                    return (read.append(1) or e for e in self.it)

                def __exit__(self, *a):
                    self.it.close()
                    return False
            with mock.patch.object(os, "scandir", Counting):
                self.assertIsNone(gate._deep_path(1, [top], limit=300))
            self.assertLessEqual(len(read), 512)                            # cortado dentro de la carpeta
            read.clear()
            t = [0.0]
            with mock.patch.object(os, "scandir", Counting), \
                    mock.patch.object(gate.time, "monotonic", side_effect=lambda: t.__setitem__(0, t[0] + 1) or t[0]):
                self.assertIsNone(gate._deep_path(1, [top], deadline=3.0))
            self.assertLessEqual(len(read), 768)                            # y por el plazo

    def test_only_on_the_events_filesystem(self):
        from arx.modules import gate
        with tempfile.TemporaryDirectory() as top:
            os.makedirs(os.path.join(top, "mnt"))
            open(os.path.join(top, "mnt", "x"), "w").close()
            ino = os.stat(os.path.join(top, "mnt", "x")).st_ino
            self.assertEqual(gate._deep_path(ino, [top], dev=bpflsm.kernel_dev(os.stat(top).st_dev)),
                             os.path.join(top, "mnt", "x"))
            with mock.patch.object(bpflsm, "kernel_dev_of", return_value=12345):
                self.assertIsNone(gate._deep_path(ino, [top], dev=bpflsm.kernel_dev(os.stat(top).st_dev)))
            real = os.scandir

            class Mounted:   # «mnt» es de otro dispositivo
                def __init__(self, fd):
                    with real(fd) as it:
                        self.items = [self.wrap(e) for e in it]

                @staticmethod
                def wrap(e):
                    if e.name != "mnt":
                        return e
                    st = e.stat(follow_symlinks=False)
                    fake = os.stat_result((st.st_mode, st.st_ino, st.st_dev + 1) + tuple(st)[3:])

                    class Entry:
                        name = "mnt"

                        def is_dir(self, follow_symlinks=False):
                            return True

                        def stat(self, follow_symlinks=False):
                            return fake
                    return Entry()

                def __enter__(self):
                    return iter(self.items)

                def __exit__(self, *a):
                    return False
            with mock.patch.object(os, "scandir", Mounted):
                self.assertIsNone(gate._deep_path(ino, [top]))                 # no se entra en otro montaje

    def test_a_tree_moved_while_it_is_searched_gives_nothing(self):
        from arx.modules import gate
        with tempfile.TemporaryDirectory() as top, tempfile.TemporaryDirectory() as elsewhere:
            os.makedirs(os.path.join(top, "a", "b"))
            os.makedirs(os.path.join(top, "c"))
            open(os.path.join(top, "c", "x"), "w").close()
            ino = os.stat(os.path.join(top, "c", "x")).st_ino
            real = os.open

            def moved(path, flags, *a, **k):   # «..» lleva a otra carpeta: el árbol se movió
                return real(elsewhere, flags) if path == ".." else real(path, flags, *a, **k)
            found = gate._deep_path(ino, [top])
            self.assertEqual(found, os.path.join(top, "c", "x"))
            with mock.patch.object(os, "open", side_effect=moved):
                got = gate._deep_path(ino, [top])
            self.assertIn(got, (None, os.path.join(top, "c", "x")))   # sin volver por «..» (c el primero), se halla
            with mock.patch.object(os, "open", side_effect=moved):
                self.assertIsNone(gate._deep_path(1, [top]))         # recorrerlo entero obliga a volver: None
            for d in ("a", "c"):                                     # «..» lleva a un sitio con los mismos nombres
                os.makedirs(os.path.join(elsewhere, d, "b"), exist_ok=True)
            open(os.path.join(elsewhere, "a", "y"), "w").close()
            open(os.path.join(elsewhere, "c", "y"), "w").close()
            for d in ("a", "c"):
                yi = os.stat(os.path.join(elsewhere, d, "y")).st_ino
                with mock.patch.object(os, "open", side_effect=moved):
                    self.assertIsNone(gate._deep_path(yi, [top]))    # no una ruta que no es

    def test_the_gate_only_notes_it_and_the_writer_searches_once_in_a_while(self):
        from arx.modules import gate
        top = tempfile.mkdtemp()
        ino = self.tree(top, 40)
        try:
            g = gate.Gate.__new__(gate.Gate)
            here = bpflsm.kernel_dev(os.stat(top).st_dev)
            g.bpf = mock.Mock(denials=lambda: [], deep=lambda: [{"ino": ino, "dev": here, "uid": os.getuid(), "n": 2}],
                              walk_mode="loop", walk_depth=1024)
            g.queue, g.written, g.mode = __import__("collections").deque(), mock.Mock(), "prevent"
            g.top_ids = {top: (1, 2, 0), "/no": "No such file or directory"}
            g.bpf_denied, g.counts = 0, __import__("collections").Counter()
            g.bpf_polled, g.bpf_beat_why = 0.0, None
            with mock.patch.object(gate, "_deep_path", side_effect=AssertionError("no en el bucle")):
                g.bpf_poll()
            (e,) = list(g.queue)
            self.assertEqual((e["action"], e["depth"], e["n"], e["uid"]), ("zone_deep", 1024, 2, os.getuid()))
            self.assertNotIn("path", e)
            gate._deep_seen.update(at=-1e9, paths={})
            (e,) = gate._kernel_paths([e])
            self.assertTrue(e["path"].endswith("/d/x"))
            (f,) = gate.findings([e])
            self.assertEqual((f["kind"], f["sev"]), ("gate_zone_deep", "med"))
            self.assertIn("1024", f["detail"])
            open(os.path.join(top, "y"), "w").close()
            ino2 = os.stat(os.path.join(top, "y")).st_ino
            other = {"action": "zone_deep", "ino": ino2, "uid": os.getuid(), "n": 1, "depth": 1024, "tops": [top],
                     "dev": here}
            (o,) = gate._kernel_paths([other])                                   # otra, en menos de un minuto
            self.assertIsNone(o["path"])                                         # (está, pero no se busca aún)
            (f,) = gate.findings([o])
            self.assertIn(f"inodo {ino2}", f["detail"])
            gate._deep_seen.update(at=-1e9, paths={})
            fresh = {"action": "zone_deep", "ino": ino2, "uid": os.getuid(), "n": 1, "depth": 1024, "tops": [top]}
            (w,) = gate._kernel_paths([{**fresh, "dev": here + 1}])              # de otro sistema de ficheros
            self.assertIsNone(w["path"])
            self.assertIn(o["user"] or str(os.getuid()), f["detail"])
        finally:
            import shutil
            shutil.rmtree(top, True)


class FakeLibc:
    """fanotify_init/mark y los handles, sin núcleo: lo marcado por ruta o por descriptor, en una lista."""

    def __init__(self, unlimited_ok=True):
        self.marks, self.inits, self.unlimited_ok = [], [], unlimited_ok

    def fanotify_init(self, flags, ev):
        self.inits.append(flags)
        if flags & 0x20 and not self.unlimited_ok:
            return -1
        return os.open(os.devnull, os.O_RDONLY)

    def fanotify_mark(self, fd, flags, mask, dirfd, path):
        target = path.decode() if path else os.readlink(f"/proc/self/fd/{dirfd}") if os.path.exists("/proc/self/fd") \
            else ("fd", os.fstat(dirfd).st_ino)
        self.marks.append((fd, flags, target))
        return 0

    def name_to_handle_at(self, dirfd, path, fh, mid, flags):
        st = os.stat(path.decode()) if path else os.fstat(dirfd)
        body = struct.pack("<QQ", st.st_dev, st.st_ino)
        fh._obj.handle_type = 1
        fh._obj.handle_bytes = len(body)
        for i, c in enumerate(body):
            fh._obj.f_handle[i] = c
        return 0


def gate_with(libc, tops, cap=None):
    from arx.modules import gate, gateown
    g = gate.Gate.__new__(gate.Gate)
    g.own = gateown.Own(g, gate.parse, gate.PERM_EVENTS)
    g.libc, g.fd, g.dirwatch_fd, g.cfg = libc, 50, 51, {}
    g.tops, g.zones, g.failed, g.counts = list(tops), {}, [], __import__("collections").Counter()
    g.queue, g.dir_marks, g.dir_handles, g.top_fds, g.unlimited = __import__("collections").deque(), 0, {}, {}, False
    g.dirs_capped, g.dirs_capped_at, g.top_ids, g.top_paths = None, 0.0, {}, []
    if cap is not None:
        g.dir_cap = lambda: cap
    return g


class Marks(unittest.TestCase):
    """Solo con fanotify: por anchura y repartido entre raíces, lo que sale se desmarca, lo nuevo se marca ya, y pasado
    el tope se avisa con la cuenta que más directorios tiene."""

    def tree(self, d, spec):
        for rel in spec:
            os.makedirs(os.path.join(d, rel), exist_ok=True)

    def test_a_folder_deeper_than_what_the_kernel_climbs_has_its_mark_too(self):
        """Las marcas no dependen de que el núcleo decida la zona: el que está más hondo de lo que sube el núcleo (que lo
        cuenta como dentro, y lo dice) tiene además la suya."""
        with tempfile.TemporaryDirectory() as a:
            a = os.path.realpath(a)
            deep = os.path.join(a, *("d" for _ in range(bpflsm.ZONE_DEPTH + 8)))
            os.makedirs(deep)
            g = gate_with(FakeLibc(), [a])
            self.addCleanup(lambda: [os.close(fd) for fd in g.top_fds.values()])
            g.bpf = mock.Mock(walking=True, walk_depth=bpflsm.ZONE_DEPTH, roots={a: b""})
            asked = []
            g._mark = lambda flags, mask, path, fd: asked.append(path) or True
            self.assertEqual(g._walk_dirs(), bpflsm.ZONE_DEPTH + 9)
            self.assertIn(deep, asked)

    def test_moved_out_is_unmarked_and_the_cap_is_said(self):
        libc = FakeLibc()
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as home:
            self.tree(a, ["d1", "d2", "d3"])
            g = gate_with(libc, [a], cap=10)
            self.addCleanup(lambda: [os.close(fd) for fd in g.top_fds.values()])
            unmarked = []
            g._unmark_handle, g._still_inside = unmarked.append, lambda h: False
            self.assertEqual(g._walk_dirs(), 4)
            self.assertEqual(len(g.dir_handles), 4)
            os.rename(os.path.join(a, "d1"), os.path.join(home, "d1"))   # mv /tmp/d1 ~/d1
            g._walk_dirs()
            self.assertEqual(len(unmarked), 1)                         # su marca, fuera
            self.assertEqual(len(g.dir_handles), 3)
            g.dir_cap = lambda: 2
            self.tree(a, [f"many{i}" for i in range(5)])
            self.assertEqual(g._walk_dirs(), 2)
            (ev,) = [e for e in g.queue if e["action"] == "dirs_capped"]
            self.assertEqual((ev["cap"], ev["seen"], ev["uid"]), (2, 8, os.getuid()))
            g._walk_dirs()                                             # una vez por hora
            self.assertEqual(len([e for e in g.queue if e["action"] == "dirs_capped"]), 1)

    def test_a_new_directory_and_what_it_holds_are_marked_at_once(self):
        libc = FakeLibc()
        with tempfile.TemporaryDirectory() as a:
            g = gate_with(libc, [a], cap=10)
            self.tree(a, ["new/inner/deep"])
            parent = os.open(a, os.O_RDONLY | os.O_DIRECTORY)
            g._open_handle = lambda h: os.dup(parent)
            data = event(b"HANDLE", "new")
            self.assertTrue(g.mark_new_dirs(data))
            os.close(parent)
            self.assertEqual(g.dir_marks, 3)                           # new, inner y deep
            self.assertEqual(len([m for m in libc.marks if m[0] == 50]), 3)
            self.assertEqual(len([m for m in libc.marks if m[0] == 51]), 3)
            g.dir_marks = 10
            self.tree(a, ["other"])
            parent = os.open(a, os.O_RDONLY | os.O_DIRECTORY)
            self.assertFalse(g.mark_new_dirs(event(b"HANDLE", "other")))   # el tope: repasar (y avisar)
            os.close(parent)

    def test_events_that_cannot_be_read_ask_for_a_walk(self):
        from arx.modules import gate
        self.assertEqual(list(gate._dfid_names(event(b"H", "x"))), [(struct.pack("<i", 1) + b"H", "x")])
        over = struct.pack("<IBBHQii", 24, 3, 0, 24, gate.FAN_Q_OVERFLOW, -1, 0)
        self.assertEqual(list(gate._dfid_names(over)), [(None, None)])
        self.assertEqual(list(gate._dfid_names(b"\x05" + bytes(30))), [(None, None)])
        for mask, want in ((gate.FAN_CREATE | gate.FAN_ONDIR, [(None, None)]), (0x80 | gate.FAN_ONDIR, [(None, None)]),
                           (gate.FAN_CREATE, []), (gate.FAN_ONDIR, [])):        # una carpeta creada o traída, sin su nombre
            self.assertEqual(list(gate._dfid_names(struct.pack("<IBBHQii", 24, 3, 0, 24, mask, -1, 0))), want, mask)
        libc = FakeLibc()
        g = gate_with(libc, ["/nonexistent"])
        g._open_handle = lambda h: -1
        self.assertFalse(g.mark_new_dirs(event(b"H", "x")))

    def test_unlimited_marks_when_the_kernel_lets(self):
        from arx.modules import gate
        for ok in (True, False):
            libc = FakeLibc(unlimited_ok=ok)
            g = gate_with(libc, [])
            g.release = lambda: None
            with mock.patch.object(gate, "_no_gil_holding_spawn", lambda: None), \
                    mock.patch.object(gate, "_place_high", lambda fd, others: (fd, None)):
                g.open()
            self.assertEqual(g.unlimited, ok)
            self.assertEqual(g.dir_cap(), gate.MAX_DIR_MARKS_UNLIMITED if ok else gate.MAX_DIR_MARKS)
            for f in (g.fd, g.dirwatch_fd, g.bait_fd):
                os.close(f)


    def test_the_events_go_one_by_one_and_a_walk_only_when_needed(self):
        libc = FakeLibc()
        g = gate_with(libc, ["/tmp"])
        r, w = os.pipe()
        os.set_blocking(r, False)
        g.dirwatch_fd = r
        got = []
        g.mark_new_dirs = lambda data: got.append(data) or data != b"bad"
        g.rewalk_due, g.last_walk = False, 100.0
        os.write(w, b"good")
        g._dirwatch_read()
        self.assertEqual((got, g.rewalk_due), ([b"good"], False))
        os.write(w, b"bad")
        g._dirwatch_read()
        self.assertTrue(g.rewalk_due)
        os.close(w)
        os.close(r)
        self.assertTrue(g._walk_due(100.6))
        self.assertFalse(g._walk_due(100.4))
        g.rewalk_due = False
        self.assertFalse(g._walk_due(130.0))
        self.assertTrue(g._walk_due(100.0 + gate_mod().FULL_WALK_S + 1))     # cada minuto, de todos modos
        g.tops = []
        self.assertFalse(g._walk_due(1000.0))


    def test_the_roots_are_opened_to_read(self):
        """open_by_handle_at toma su mount_fd con fdget: un descriptor O_PATH da EBADF (el lab de Debian 13 lo vio: lo
        movido fuera no se desmarcaba)."""
        with tempfile.TemporaryDirectory() as a:
            g = gate_with(FakeLibc(), [a, a + "/no"])
            (fd,) = g._open_tops().values()
            self.addCleanup(os.close, fd)
            self.assertEqual(os.listdir(fd), [])
            self.assertEqual({t: isinstance(k, str) for t, k in g.top_ids.items()}, {a: False, a + "/no": True})

def gate_mod():
    from arx.modules import gate
    return gate


def event(handle: bytes, name: str) -> bytes:
    """Un evento FAN_CREATE|FAN_ONDIR con FAN_REPORT_DFID_NAME: el handle del padre y el nombre."""
    from arx.modules import gate
    fid = struct.pack("<ii", 7, 7) + struct.pack("<Ii", len(handle), 1) + handle + name.encode() + b"\0"
    fid += b"\0" * (-len(fid) % 4)
    info = struct.pack("<BBH", gate.FAN_EVENT_INFO_TYPE_DFID_NAME, 0, 4 + len(fid)) + fid
    meta = struct.pack("<IBBHQii", 24 + len(info), 3, 0, 24, gate.FAN_CREATE | gate.FAN_ONDIR, -1, 0)
    return meta + info


class Cover(unittest.TestCase):
    """arx status y arx gate status dicen cuál de las dos coberturas tienen las zonas de la raíz."""

    def test_the_lines(self):
        from arx.modules import gate
        k = {"kernel": True, "kernel_roots": ["/tmp", "/var/tmp"], "tops": ["/tmp", "/var/tmp"], "marks": 30,
             "cap": 20000}
        self.assertIn("en el núcleo", gate.cover_short(k))
        self.assertEqual(len(gate.cover_lines(k)), 1)
        self.assertNotIn("hacia arriba", gate.cover_lines(k)[0])       # (el estado de un gate que no lo decía)
        self.assertIn("mira 512 carpetas hacia arriba", gate.cover_lines({**k, "levels": 512})[0])
        f = {"kernel": False, "kernel_roots": [], "tops": ["/tmp", "/var/tmp"], "marks": 30, "cap": 4000,
             "capped": {"seen": 9000, "uid": 0, "n": 8000}}
        self.assertIn("30 de como mucho 4000", gate.cover_short(f))
        lines = "\n".join(gate.cover_lines(f))
        self.assertIn("pasado el tope", lines)
        self.assertIn("tmp.mount", lines)                              # la propuesta de hacer /tmp un tmpfs
        self.assertNotIn("tmp.mount", "\n".join(gate.cover_lines({**f, "tops": ["/var/tmp"]})))
        self.assertIsNone(gate.cover_short({}))
        part = {**k, "kernel_roots": ["/tmp"], "kernel_out": {"/var/tmp": "btrfs"}}   # una fuera del núcleo
        self.assertIn("fanotify", gate.cover_short(part))
        self.assertEqual(len(gate.cover_lines(part)), 2)

    def test_the_alert(self):
        from arx.modules import gate
        (f,) = gate.findings([{"at": 1.0, "action": "dirs_capped", "cap": 4000, "seen": 9000, "uid": 1001, "n": 8000,
                               "user": "mallory", "tops": ["/tmp"]}])
        self.assertEqual((f["kind"], f["sev"]), ("gate_dirs_capped", "high"))
        self.assertIn("mallory", f["detail"])
        self.assertIn("8000", f["detail"])

    def test_the_gate_gives_its_roots_to_the_kernel(self):
        from arx.modules import gate
        g = gate.Gate.__new__(gate.Gate)
        g.cfg = {"gate": {"mode": "prevent", "backend": "bpf-lsm"}}
        g.policy, g.mode, g.root, g.bpf_why = gate.Policy(g.cfg), "prevent", "", None
        g.zones = {1: {"path": "/dev/shm", "fs": "tmpfs"}, 2: {"path": "/var/tmp/x", "kind": "dir"}}
        g.tops, g.top_ids = ["/tmp", "/var/tmp"], {"/tmp": (2, 1, 0), "/var/tmp": (3, 1, 41)}
        g.apart, g.keeper = mock.Mock(**{"held.return_value": set()}), None
        g.breaks = mock.Mock(**{"units.return_value": frozenset()})
        got = []
        g.bpf = mock.Mock(set_roots=lambda tops: got.append(tops) or {"/var/tmp": "btrfs"})
        g._kernel_users = lambda: []
        g._bpf_pin = lambda: None
        with mock.patch.object(gate, "service_cgroups", lambda skip=None: {}), \
                mock.patch.object(gate, "user_cgroups", lambda users: {}), \
                mock.patch.object(gate.unitpath, "running", lambda *a: []):
            g.bpf_sync()
        self.assertEqual((got, g.bpf_roots_out), ([g.top_ids], {"/var/tmp": "btrfs"}))
        # lo que un servicio de otro slice aprendió en una de ellas lo decide fanotify, como lo de los tmpfs
        self.assertEqual(g.apart.held.call_args.args[1], ["/dev/shm", "/tmp", "/var/tmp"])


if __name__ == "__main__":
    unittest.main()
