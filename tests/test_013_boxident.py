"""0.1.3: qué programa es de la imagen de un contenedor cuando su almacén no tiene una capa que mirar, y cómo se reconocen
los contenedores de k3s, CRI-O, LXD e Incus."""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import pathlib  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from arx import config  # noqa: E402
from arx.modules import boxident, containers, execwatch, fusefence, sensors  # noqa: E402

A, B, IMG, LAYER = "a" * 64, "b" * 64, "1" * 64, "c" * 64
MADE = 1_700_000_000.0


class _Box(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.proc = os.path.join(self.tmp, "proc")
        os.makedirs(self.proc)
        self.st, self.sha, self.asked = {}, {}, []
        root = os.path.join(self.tmp, "box")
        os.makedirs(root)
        self.root = root
        for p in (mock.patch.object(containers, "PROC_ROOT", self.proc),
                  mock.patch.object(containers, "_upper_cache", {}),
                  mock.patch.object(containers, "_mounts_cache", {}),
                  mock.patch.object(containers, "_repo_cache", {}),
                  mock.patch.object(containers, "CGROUP_FS", os.path.join(self.tmp, "cg")),
                  mock.patch.object(containers, "delegated", lambda box: False),
                  mock.patch.object(containers, "PODMAN_CONTAINERS_JSON", (os.path.join(self.tmp, "none.json"),)),
                  mock.patch.object(containers, "INSTANCES", ((os.path.join(self.tmp, "inst"), None),)),
                  mock.patch.object(config, "state_dir", lambda: pathlib.Path(self.tmp)),
                  mock.patch.object(sensors, "_drift_seen", {}),
                  mock.patch.object(fusefence, "stat_proc_exe", lambda pid: self.st.get(int(pid))),
                  mock.patch.object(boxident.fsworker, "file_hash", self.hash)):
            p.start()
            self.addCleanup(p.stop)
        for memo in (containers._records, containers._instances):
            memo.forget()
            self.addCleanup(memo.forget)
        boxident.reset()
        self.addCleanup(boxident.reset)

    def hash(self, path):
        pid = int(path.split("/")[-2])
        self.asked.append(pid)
        return {"hex": self.sha[pid]} if pid in self.sha else None

    def file(self, *parts, data):
        path = os.path.join(self.tmp, *parts)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", newline="\n") as fh:
            fh.write(data if isinstance(data, str) else json.dumps(data))
        return path

    def ps(self, pid, exe, cid=A, nspid=1, ppid=1, fs="btrfs", ctime=MADE - 500, sha=None, cg=None, mounts="", nlink=1,
           start=1000):
        d = os.path.join(self.proc, str(pid))
        os.makedirs(d)
        os.symlink(exe, os.path.join(d, "exe"))
        os.symlink(self.root, os.path.join(d, "root"))
        for name, text in (("stat", f"{pid} (x) S {ppid} " + " ".join(["0"] * 17) + f" {start} 0 0\n"),
                           ("cgroup", cg or f"0::/machine.slice/libpod-{cid}.scope/container\n"),
                           ("status", f"Name:\tx\nNSpid:\t{pid}\t{nspid}\n"),
                           ("mountinfo", f"500 400 0:52 / / rw,relatime - {fs} pool rw\n{mounts}")):
            with open(os.path.join(d, name), "w", newline="\n") as fh:
                fh.write(text)
        self.st[pid] = types.SimpleNamespace(st_dev=9, st_ino=pid, st_ctime=ctime, st_ctime_ns=int(ctime * 1e9),
                                             st_size=10, st_nlink=nlink)
        if sha:
            self.sha[pid] = sha

    def podman(self, *cids, image=IMG, driver="btrfs"):
        rows = [{"id": c, "image": image, "layer": LAYER, "created": "2023-11-14T22:13:20.5Z",
                 "metadata": json.dumps({"image-name": "docker.io/library/node:20"})} for c in cids]
        path = self.file("storage", f"{driver}-containers", "containers.json", data=rows)
        p = mock.patch.object(containers, "PODMAN_CONTAINERS_JSON", (path,))
        p.start()
        self.addCleanup(p.stop)

    def scan(self):
        with mock.patch.object(sensors, "_container_namespaces", lambda *a: {}):
            return {d["pid"]: d for d in sensors._container_scan_now(self.proc)}


class ByDate(_Box):
    def test_what_changed_after_the_container_was_created_did_not_come_with_the_image(self):
        self.podman(A)
        self.ps(10, "/usr/bin/node")
        self.ps(11, "/usr/bin/sleep", nspid=7, ppid=10)
        self.ps(12, "/srv/tool", nspid=8, ppid=10, ctime=MADE + 60)
        got = self.scan()
        self.assertEqual([got[p]["drift"] for p in (10, 11, 12)], [False, False, True])
        self.assertEqual(got[12]["how"], "date")
        self.assertEqual(got[12]["image"], "sha256:" + IMG[:12])
        self.assertEqual(sensors.image_flags()["undecided"], set())
        self.assertEqual(self.asked, [])           # la fecha basta: no se resume nada

    def test_the_finding_says_how_it_is_known(self):
        self.podman(A)
        self.ps(10, "/usr/bin/node")
        self.ps(12, "/srv/tool", nspid=8, ppid=10, ctime=MADE + 60)
        with mock.patch.object(sensors, "container_processes", lambda *_a: list(self.scan().values())), \
                mock.patch.object(sensors, "_escalate_drift", lambda sev, *_a: sev):
            found = sensors.detect_container_drift(proc_root=self.proc)
        self.assertEqual([(f["sev"], f["target"]["exe"]) for f in found], [("high", "/srv/tool")])
        self.assertIn("cambió después de crearse el contenedor", found[0]["why"])

    def test_a_store_that_does_not_keep_the_dates_is_not_judged_by_them(self):
        self.podman(A)
        self.ps(10, "/usr/bin/node", ctime=MADE + 5)
        self.ps(12, "/usr/bin/git", nspid=8, ppid=10, ctime=MADE + 6)
        box = {"runtime": "podman", "id": A, "cgroup": "x"}
        self.assertIsNone(boxident.by_date(12, box, "/usr/bin/git"))
        self.ps(20, "/usr/bin/node", cid=B, fs="xfs")
        self.assertIsNone(boxident.by_date(20, {"runtime": "podman", "id": B}, "/usr/bin/node"))

    def test_a_deleted_file_or_a_read_only_mount(self):
        self.podman(A)
        ro = "501 500 0:53 / /opt/tools ro,relatime - ext4 /dev/sdb1 ro\n"
        self.ps(10, "/usr/bin/node", mounts=ro)
        self.ps(11, "/usr/bin/old", nspid=5, ppid=10, ctime=MADE + 9, nlink=0, mounts=ro)
        box = {"runtime": "podman", "id": A}
        self.assertIsNone(boxident.by_date(11, box, "/usr/bin/old"))
        self.ps(12, "/opt/tools/x", nspid=6, ppid=10, ctime=MADE + 9, mounts=ro)
        self.assertIs(boxident.by_date(12, box, "/opt/tools/x"), False)

    def test_a_process_started_from_outside_finds_the_first_one_by_the_cgroup(self):
        self.podman(A)
        self.ps(10, "/usr/bin/node")
        self.ps(5, "/usr/bin/conmon", cg="0::/system.slice/x.service\n")
        self.ps(12, "/srv/tool", nspid=8, ppid=5, ctime=MADE + 60)
        self.file("cg", "machine.slice", f"libpod-{A}.scope", "container", "cgroup.procs", data="12\n10\n")
        got = self.scan()
        self.assertTrue(got[12]["drift"])
        self.assertTrue(got[12]["admin"])

    def test_the_exec_thread_uses_the_date_and_never_a_digest(self):
        self.podman(A)
        self.ps(10, "/usr/bin/node", sha="n")
        self.ps(12, "/srv/tool", nspid=8, ppid=10, ctime=MADE + 60, sha="t")
        with mock.patch.object(execwatch, "_ctr_events", []), mock.patch.object(execwatch, "_stat", lambda p: (10, 1000)):
            self.assertIsNone(execwatch.container_exec(10, self.proc))
            ev = execwatch.container_exec(12, self.proc)
        self.assertEqual((ev["exe"], ev["how"], ev["volume"]), ("/srv/tool", "date", None))
        self.assertEqual(self.asked, [])

    def test_dates_of_every_runtime(self):
        self.assertEqual(boxident.epoch("2023-11-14T22:13:20.500000001Z"), MADE + 0.500000001)
        self.assertEqual(boxident.epoch("2023-11-14T23:13:20+01:00"), MADE)
        self.assertEqual(boxident.epoch("2023-11-14 23:13:20.5 +0100 CET"), MADE + 0.5)
        for bad in (None, "", "ayer", "0001-01-01T00:00:00Z", "2023-99-14T22:13:20Z"):
            self.assertIsNone(boxident.epoch(bad), bad)


class ByDigest(_Box):
    def one(self, pid, sha, cid=A, image="sha256:0123456789ab", exe="/usr/bin/node"):
        self.ps(pid, exe, cid=cid, fs="xfs", sha=sha)
        return boxident.decide(pid, {"runtime": "podman", "id": cid, "cgroup": "x"}, image, exe)

    def test_another_content_under_the_same_name(self):
        self.assertEqual(self.one(10, "v1"), (None, None, True))        # la primera vez se apunta
        self.assertEqual(self.one(11, "v1", cid=B), (False, "digest", True))
        self.assertEqual(self.one(12, "v2", cid=B), (True, "digest", True))
        self.assertEqual(self.one(13, "v2", exe="/usr/bin/other"), (None, None, True))

    def test_what_was_learned_is_kept_on_disk(self):
        self.one(10, "v1")
        boxident.flush()
        boxident.reset()
        self.assertEqual(self.one(12, "v2")[0], True)

    def test_a_tag_may_move_to_a_new_version_but_not_inside_a_container(self):
        tag = "registry.example/app:latest"
        self.one(10, "v1", image=tag)
        self.assertIs(self.one(11, "v2", image=tag)[0], True)            # el mismo contenedor
        self.assertIsNone(self.one(12, "v2", cid=B, image=tag)[0])       # otro: imagen nueva
        self.assertIs(self.one(13, "v2", cid=B, image=tag)[0], False)

    def test_what_does_not_fit_in_a_sweep_waits_for_the_next(self):
        self.podman(A, driver="vfs")
        with mock.patch.object(boxident, "DIGESTS_PER_SWEEP", 1):
            self.ps(10, "/usr/bin/node", fs="xfs", sha="n")
            self.ps(11, "/usr/bin/git", nspid=5, ppid=10, fs="xfs", sha="g")
            self.scan()
            self.assertEqual(len(self.asked), 1)
            self.scan()
            self.assertEqual(sorted(self.asked), [10, 11])
            self.scan()
            self.assertEqual(len(self.asked), 2)                         # cada uno, una vez en su vida
        self.assertEqual(sensors.image_flags()["undecided"], {"sha256:" + IMG[:12]})

    def test_one_image_does_not_push_the_others_out(self):
        with mock.patch.object(boxident, "KEPT_EACH", 2), mock.patch.object(boxident, "KEPT_MAX", 3):
            self.one(10, "x", image="sha256:aaaaaaaaaaaa")
            for n in range(4):
                self.one(20 + n, "y", image="sha256:bbbbbbbbbbbb", exe=f"/b{n}")
            self.one(30, "z", image="sha256:cccccccccccc")
            kept = sorted(boxident._kept())
        self.assertEqual(kept, ["sha256:aaaaaaaaaaaa|/usr/bin/node", "sha256:bbbbbbbbbbbb|/b1",
                                "sha256:cccccccccccc|/usr/bin/node"])

    def test_what_no_longer_runs_is_forgotten_first(self):
        with mock.patch.object(boxident, "KEPT_MAX", 3):
            for n in (0, 1):
                self.one(10 + n, "a1", image="sha256:live", exe=f"/n{n}")
            self.one(20, "a1", image="sha256:gone", exe="/g")
            boxident.begin({"sha256:live"})
            self.one(30, "a1", image="sha256:new", exe="/w")
            self.assertEqual(sorted(boxident._kept()), ["sha256:live|/n0", "sha256:live|/n1", "sha256:new|/w"])
            self.assertEqual(self.one(12, "b2", image="sha256:live", exe="/n0")[0], True)       # y lo que corre se sigue comparando

    def test_the_counts_say_what_happened(self):
        self.one(10, "a1")
        self.assertEqual((boxident._stats["learned"], boxident._stats["undecided"]), (1, 0))
        with mock.patch.object(boxident, "KEPT_EACH", 1):
            self.one(11, "a1", exe="/usr/bin/other")
        self.assertEqual((boxident._stats["full"], boxident._stats["learned"], boxident._stats["undecided"]), (1, 1, 1))

    def test_a_disk_that_cannot_be_written_does_not_stop_the_sweep(self):
        self.one(10, "v1")
        with mock.patch.object(config, "write_json", side_effect=OSError(28, "lleno")):
            boxident.flush()
        self.assertIs(self.one(11, "v1", cid=B)[0], False)
        boxident.flush()
        self.assertTrue(os.path.exists(os.path.join(self.tmp, "box-programs.json")))


class Layer(_Box):
    def test_fuse_overlayfs_of_podman_has_its_layer_in_the_store(self):
        self.podman(A, driver="overlay")
        upper = os.path.join(self.tmp, "storage", "overlay", LAYER, "diff")
        self.file("storage", "overlay", LAYER, "diff", "tmp", "x", data="#!")
        self.ps(10, "/usr/bin/node", fs="fuse.fuse-overlayfs")
        self.assertEqual(containers.layers(10, {"runtime": "podman", "id": A}), (upper, "sha256:" + IMG[:12]))
        self.assertTrue(containers.drifted("/tmp/x", upper))

    def test_and_that_of_docker(self):
        db = os.path.dirname(os.path.dirname(self.file("db", A, "mount-id", data=LAYER)))
        self.file("fuse", LAYER, "diff", "tmp", "x", data="#!")
        with mock.patch.object(containers, "DOCKER_FUSE_LAYERDB", db), \
                mock.patch.object(containers, "DOCKER_FUSE", os.path.join(self.tmp, "fuse")):
            self.ps(10, "/usr/bin/node", fs="fuse.fuse-overlayfs")
            self.assertEqual(containers.layers(10, {"runtime": "docker", "id": A})[0],
                             os.path.join(self.tmp, "fuse", LAYER, "diff"))

    def test_the_store_of_a_user_is_read_only_if_it_is_theirs(self):
        uid = os.getuid()
        self.file("home", ".local/share/containers/storage", "overlay-containers", "volatile-containers.json",
                  data=[{"id": A, "image": IMG, "layer": LAYER, "created": "2023-11-14T22:13:20Z"}])
        self.file("home", ".local/share/containers/storage", "overlay", LAYER, "diff", "x", data="")
        box = {"runtime": "podman", "id": A, "rootless": True,
               "cgroup": f"user.slice/user-{uid}.slice/user@{uid}.service/user.slice/libpod-{A}.scope"}
        import pwd
        home = types.SimpleNamespace(pw_dir=os.path.join(self.tmp, "home"))
        with mock.patch.object(pwd, "getpwuid", lambda u: home):
            self.assertTrue((containers._stored_layer(box) or "").endswith(f"/overlay/{LAYER}/diff"))
            self.assertEqual(containers.created(box), MADE)
            containers._records.forget()
            other = {**box, "cgroup": box["cgroup"].replace(str(uid), str(uid + 1))}
            self.assertIsNone(containers.stored(other))


YAML = """container:
  architecture: x86_64
  config:
    image.description: Ubuntu noble amd64
    image.os: Ubuntu
    image.release: noble
    user.note: |
      image.os: Otro
    volatile.base_image: {base}
{extra}  created_at: 2023-11-14T22:13:20Z
  devices: {{}}
  name: web
pool:
  config:
    image.os: Nada
"""


class Runtimes(_Box):
    def test_cgroups_of_each_runtime(self):
        pod = "0f1e2d3c-1111-2222-3333-444455556666"
        for path, want in (
                (f"/kubepods/burstable/pod{pod}/{A}", "kubepods"),
                (f"/kubepods.slice/kubepods-pod{pod.replace('-', '_')}.slice/cri-containerd-{A}.scope", "containerd"),
                (f"/kubepods.slice/kubepods-pod{pod.replace('-', '_')}.slice/crio-{A}.scope/container", "crio"),
                (f"/kubepods/besteffort/pod{pod}/crio-{A}", "crio"),
                (f"/libpod_parent/libpod-{A}", "podman"), ("/lxc.payload.web/init.scope", "lxc")):
            self.assertEqual((containers.identify("0::" + path) or {}).get("runtime"), want, path)
        for path in (f"/libpod_parent/libpod-conmon-{A}", f"/kubepods/pod{pod}/crio-conmon-{A}"):
            self.assertIsNone(containers.identify("0::" + path), path)

    def test_image_and_date_of_a_k3s_and_a_crio_container(self):
        k3s = self.file("tasks", A, "config.json", data={"annotations": {
            "io.kubernetes.cri.image-name": "docker.io/library/redis:7", "io.kubernetes.cri.sandbox-id": B}})
        os.utime(k3s, (MADE, MADE))
        self.file("crio", B, "userdata", "config.json", data={"annotations": {
            "io.kubernetes.cri-o.ImageName": "quay.io/org/api:3", "io.kubernetes.cri-o.ImageRef": IMG,
            "io.kubernetes.cri-o.Created": "2023-11-14T22:13:20.1Z"}})
        with mock.patch.object(containers, "CRI_TASKS", (os.path.join(self.tmp, "tasks"),)), \
                mock.patch.object(containers, "CRIO_USERDATA", (os.path.join(self.tmp, "crio"),)):
            a, b = {"runtime": "kubepods", "id": A}, {"runtime": "crio", "id": B}
            self.assertEqual([containers.image_name(x) for x in (a, b)], ["redis", "quay.io/org/api"])
            self.assertEqual([containers.image_ref(x) for x in (a, b)], ["docker.io/library/redis:7", "sha256:" + IMG[:12]])
            self.assertEqual([containers.created(x) for x in (a, b)], [MADE, MADE + 0.1])
        self.assertTrue(containers.fixed_image("sha256:" + IMG[:12]))
        self.assertFalse(containers.fixed_image("docker.io/library/redis:7"))
        self.assertTrue(any("/run/k3s/" in t for t in containers.CRI_TASKS))

    def test_a_whole_system_of_lxd_or_incus(self):
        self.file("inst", "web", "backup.yaml", data=YAML.format(base=IMG, extra=""))
        box = containers.identify("0::/lxc.payload.web/system.slice/nginx.service")
        self.assertEqual((box["runtime"], box["cgroup"]), ("lxc", "lxc.payload.web"))
        self.assertEqual(containers.image_name(box), "ubuntu/noble")
        self.assertIsNone(containers.image_name({"runtime": "lxc", "id": "otra"}))
        self.assertIsNone(containers.instance("../../etc"))

    def test_an_application_image_in_incus_is_an_application_container(self):
        self.file("inst", "app", "backup.yaml",
                  data=YAML.format(base=IMG, extra='    volatile.container.oci: "true"\n'))
        cg = "0::/lxc.payload.app\n"
        box = containers.identify(cg)
        self.assertEqual(box["runtime"], "incus")
        self.assertNotIn(box["runtime"], containers.SYSTEM_CONTAINERS)
        self.ps(10, "/usr/bin/node", cg=cg, fs="zfs")
        self.ps(12, "/srv/tool", cg=cg, fs="zfs", nspid=8, ppid=10, ctime=MADE + 60)
        got = self.scan()
        self.assertEqual([(got[p]["drift"], got[p]["image"]) for p in (10, 12)],
                         [(False, "sha256:" + IMG[:12]), (True, "sha256:" + IMG[:12])])

    def test_the_card_of_the_packaged_lxd_is_read_through_its_daemon(self):
        pid = self.file("lxd.pid", data="77\n")
        base = "/var/snap/lxd/common/lxd/containers"
        self.file("proc", "77", "root", base.lstrip("/"), "web", "backup.yaml", data=YAML.format(base=IMG, extra=""))
        with mock.patch.object(containers, "INSTANCES", ((base, pid),)):
            self.assertEqual(containers.instance("web")["image"], "ubuntu/noble")


if __name__ == "__main__":
    unittest.main()
