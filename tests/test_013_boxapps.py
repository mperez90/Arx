"""0.1.3 · las aplicaciones que sirven los contenedores, vistas desde el servidor."""
import os
import shutil
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import boxapps, containers, egressbook, execwatch, netcover, proctable, safepath, webapps  # noqa: E402
from arx.modules import webbook, webinproc, webroots, webworkers  # noqa: E402

BOX = {"runtime": "docker", "id": "ab" * 32, "cgroup": "system.slice/docker-x.scope"}
NOW = 1_766_600_000.0


class Base(unittest.TestCase):
    def setUp(self):
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["ARX_STATE_DIR"] = os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "estado")
        os.makedirs(os.environ["ARX_STATE_DIR"])
        self.proc, self.box = os.path.join(self.tmp, "proc"), os.path.join(self.tmp, "vista")
        self.upper, self.volume = os.path.join(self.tmp, "capa"), os.path.join(self.tmp, "volumen")
        for d in (self.box, self.upper, self.volume, os.path.join(self.proc, "1")):
            os.makedirs(d)
        self.put(os.path.join(self.proc, "1", "mountinfo"), "30 1 8:1 / / rw - ext4 /dev/sda1 rw\n")
        self.cmd = {}
        for p in (mock.patch.object(webapps, "PROC", self.proc),
                  mock.patch.object(webworkers, "_cmdline", lambda pid: self.cmd.get(pid, b"")),
                  mock.patch.object(webworkers, "_uid", lambda pid: os.getuid()),
                  mock.patch.object(proctable, "stat_fields", lambda pid: ["x"] * 19 + [str(pid)]),
                  mock.patch.object(containers, "layers", lambda pid, box: (self.upper, "sha256:aa")),
                  mock.patch.object(netcover, "image_of", lambda box: "tienda/web")):
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self.clean)
        self.clean()

    def clean(self):
        for m in (boxapps, webapps, webinproc, webbook):
            m.reset()

    def put(self, path, text="x"):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        return path

    def process(self, pid, line, cwd="/", mounts="", port=8080):
        d = os.path.join(self.proc, str(pid))
        os.makedirs(os.path.join(d, "fd"))
        os.symlink(self.box, os.path.join(d, "root"))
        os.symlink(cwd, os.path.join(d, "cwd"))
        os.makedirs(os.path.join(d, "ns"))
        os.symlink(f"net:[{pid}]", os.path.join(d, "ns", "net"))
        self.put(os.path.join(d, "mountinfo"),
                 f"40 39 0:50 / / rw - overlay overlay rw,lowerdir=/l,upperdir={self.upper},workdir=/w\n" + mounts)
        if port:
            os.symlink(f"socket:[{pid}7]", os.path.join(d, "fd", "5"))
            self.put(os.path.join(d, "net", "tcp"), "  sl  local_address rem_address st\n   0: 00000000:%04X 00000000:0000 0A "
                     "00000000:00000000 00:00000000 00000000 1000 0 %d7 1\n" % (port, pid))
        self.put(os.path.join(d, "stat"), f"{pid} (x) " + " ".join(["x"] * 19 + [str(pid)]))
        self.cmd[pid] = line

    def bind(self, at):
        return f"41 40 8:1 {self.volume} {at} rw - ext4 /dev/sda1 rw\n"


class Roots(Base):
    def test_an_image_application_is_found_in_the_layer(self):
        self.put(self.box + "/app/server.js")
        self.process(50, b"node\0server.js\0", cwd="/app")
        listening = {}
        one, = boxapps.scan([(50, "node", BOX)], listening)
        self.assertEqual((self.upper + "/app",), one["roots"])
        self.assertEqual({self.upper + "/app": self.upper}, one["layers"])
        self.assertEqual({8080}, listening[50])
        self.assertEqual("image:tienda/web", one["unit"])

    def test_a_volume_is_found_where_the_server_keeps_it(self):
        self.put(self.box + "/etc/nginx/nginx.conf", "http { include x; }")
        self.put(self.box + "/etc/nginx/conf.d/default.conf", "server {\n  root /usr/share/nginx/html;\n}")
        self.put(self.box + "/usr/share/nginx/html/index.html")
        self.process(51, b"nginx\0", mounts=self.bind("/usr/share/nginx/html"))
        one, = boxapps.scan([(51, "nginx", BOX)], {})
        self.assertEqual((self.volume,), one["roots"])
        self.assertIsNone(one["layers"][self.volume])

    def test_links_are_followed_inside_the_container(self):
        self.put(self.box + "/srv/real/app.py")
        os.symlink("/srv/real", self.box + "/app")
        os.symlink("/etc", self.box + "/conf")
        self.process(52, b"python3\0app.py\0", cwd="/app")
        one, = boxapps.scan([(52, "python3", BOX)], {})
        self.assertEqual((self.upper + "/srv/real",), one["roots"])
        see = boxapps.Inside(52)
        self.assertIsNone(see.usable("/conf"))       # /etc de dentro, que ahí no existe
        self.assertIsNone(see.usable("/"))

    def test_what_does_not_listen_is_not_an_application(self):
        self.put(self.box + "/app/worker.js")
        self.process(53, b"node\0worker.js\0", cwd="/app", port=None)
        self.assertEqual([], boxapps.scan([(53, "node", BOX)], {}))

    def test_a_tomcat_and_its_contexts(self):
        self.put(self.box + "/usr/local/tomcat/webapps/tienda/WEB-INF/web.xml")
        self.put(self.box + "/usr/local/tomcat/conf/server.xml", '<Host appBase="webapps"/>')
        self.put(self.box + "/usr/local/tomcat/conf/Catalina/localhost/b.xml", '<Context docBase="/datos/b"/>')
        self.put(self.box + "/datos/b/index.jsp")
        self.process(54, b"java\0-Dcatalina.base=/usr/local/tomcat\0")
        one, = boxapps.scan([(54, "java", BOX)], {})
        self.assertEqual({self.upper + "/usr/local/tomcat/webapps", self.upper + "/datos/b"}, set(one["roots"]))

    def test_paths_with_no_place_on_the_server(self):
        mine = [("0:50", "/", "/", "overlay", {"upperdir": "/capa"}), ("0:60", "/", "/tmp", "tmpfs", {}),
                ("8:1", "/vol/a", "/data", "ext4", {})]
        host = [("8:1", "/", "/")]
        self.assertIsNone(boxapps.outside("/tmp/x", mine, host))
        self.assertEqual(("/vol/a/b", None), boxapps.outside("/data/b", mine, host))
        self.assertEqual(("/capa/app", "/capa"), boxapps.outside("/app", mine, host))
        self.assertEqual(("/pool/c1/app", "/pool/c1"), boxapps.outside("/app", [("0:9", "/c1", "/", "btrfs", {})], [("0:9", "/", "/pool")]))


class OnceEach(Base):
    """El maestro y los trabajadores de un servidor web dan las mismas raíces: se leen una vez por barrido."""

    def servers(self, *pids, ns="mnt:[7]"):
        self.put(self.box + "/etc/nginx/nginx.conf", "server {\n  root /srv/web;\n}")
        self.put(self.box + "/srv/web/index.html")
        for pid in pids:
            self.process(pid, b"nginx\0")
            if ns:
                os.symlink(ns, os.path.join(self.proc, str(pid), "ns", "mnt"))

    def scan(self, *cands):
        with mock.patch.object(boxapps, "_declared", side_effect=boxapps._declared) as read:
            return boxapps.scan(list(cands), {}), read.call_count

    def test_the_master_and_its_workers_are_read_once(self):
        self.servers(60, 61, 62)
        found, reads = self.scan(*((p, "nginx", BOX) for p in (60, 61, 62)))
        self.assertEqual([(60, (self.upper + "/srv/web",)), (61, (self.upper + "/srv/web",)), (62, (self.upper + "/srv/web",))],
                         [(a["pid"], a["roots"]) for a in found])
        self.assertEqual(1, reads)
        self.assertEqual(1, self.scan((60, "nginx", BOX))[1])       # y el barrido siguiente vuelve a leer

    def test_another_root_or_other_mounts_are_read_apart(self):
        self.servers(60, 61)
        self.servers(62, ns="mnt:[8]")
        link = os.path.join(self.proc, "61", "root")
        os.remove(link)
        os.symlink(self.put(self.tmp + "/otra/srv/web/index.html")[:-len("/srv/web/index.html")], link)
        self.put(self.tmp + "/otra/etc/nginx/nginx.conf", "server {\n  root /srv/web;\n}")
        self.assertEqual(3, self.scan(*((p, "nginx", BOX) for p in (60, 61, 62)))[1])

    def test_what_cannot_be_told_apart_is_read_each_time(self):
        self.servers(60, 61, ns=None)
        self.assertEqual(2, self.scan((60, "nginx", BOX), (61, "nginx", BOX))[1])

    def test_an_application_depends_on_its_own_process(self):
        self.put(self.box + "/a/one.js")
        self.put(self.box + "/b/two.js")
        for pid, d in ((60, "/a"), (61, "/b")):
            self.process(pid, b"node\0x.js\0", cwd=d)
            os.symlink("mnt:[7]", os.path.join(self.proc, str(pid), "ns", "mnt"))
        found, _n = self.scan((60, "node", BOX), (61, "node", BOX))
        self.assertEqual([(self.upper + "/a",), (self.upper + "/b",)], [a["roots"] for a in found])

    def test_a_file_is_reached_by_one_walk(self):
        self.servers(60)
        with mock.patch.object(boxapps.fusefence, "resolve", side_effect=boxapps.fusefence.resolve) as walk:
            self.assertIn("root /srv/web", boxapps.Inside(60).read("/etc/nginx/nginx.conf"))
            self.assertEqual(["index.html"], boxapps.Inside(60).names("/srv/web"))
        self.assertEqual(2, walk.call_count)
        self.assertEqual("", boxapps.Inside(60).read("/srv/web"))
        self.assertEqual([], boxapps.Inside(60).names("/etc/nginx/nginx.conf"))


class SamePid(Base):
    def test_a_pid_that_passed_to_another_process_is_left_out(self):
        self.put(os.path.join(self.box, "srv", "app", "app.py"))
        self.process(52, b"python3\0app.py\0", cwd="/srv/app")
        self.assertEqual(1, len(boxapps.scan([(52, "python3", BOX)], {})))
        self.put(os.path.join(self.proc, "52", "stat"), "52 (x) " + " ".join(["x"] * 19 + ["99"]))
        self.assertEqual([], boxapps.scan([(52, "python3", BOX)], {}))


class Kept(Base):
    def app(self):
        self.put(self.box + "/app/server.js")
        self.process(50, b"node\0server.js\0", cwd="/app")
        return boxapps.scan([(50, "node", BOX)], {})

    def test_a_root_that_appears_after_the_application_starts(self):
        root = self.upper + "/app"
        webapps.note(self.app())
        self.assertEqual([], webapps.roots())
        self.assertIsInstance(webapps.of_box(root)["absent"], int)
        time.sleep(0.02)
        self.put(root + "/x.php", "<?php @eval($_POST['c']); ?>")
        self.assertEqual([root], webapps.roots())
        with mock.patch.object(webworkers, "refresh"), mock.patch.object(webworkers, "writer_of", lambda *a: None):
            got = webroots.scan([root], uids={4000}, sites=())
        self.assertEqual([root + "/x.php"], [f["target"]["path"] for f in got])

    def test_a_removed_container_takes_its_roots(self):
        webapps.note(self.app())
        self.assertEqual(1, len(webapps.found()))
        shutil.rmtree(self.upper)
        webapps.note([])
        self.assertEqual({}, webapps.found())

    def test_a_link_in_the_layer_does_not_lead_to_the_server(self):
        webapps.note(self.app())
        os.symlink(self.volume, self.upper + "/app")
        self.assertEqual([], webapps.roots())

    def test_who_is_the_application(self):
        apps = self.app()
        os.symlink("/usr/bin/node", os.path.join(self.proc, "50", "exe"))
        with mock.patch.object(proctable, "_read_cgroup", lambda pid: "0::/system.slice/docker-" + BOX["id"] + ".scope\n"):
            self.assertEqual(50, webapps.member(50, apps)["pid"])
            self.cmd[50] = b"node\0/usr/bin/npm\0install\0"
            self.assertIsNone(webapps.member(50, apps))


class InProcess(Base):
    def judge(self, first_seen, kids, exe="(deleted)"):
        self.put(self.box + "/app/server.js")
        self.process(50, b"node\0server.js\0", cwd="/app")
        self.put(os.path.join(self.proc, "50", "maps"), "7f00-7f01 r-xp 00000000 00:01 9 /tmp/a.so (deleted)\n")
        self.put(os.path.join(self.proc, "50", "environ"), "")
        apps = boxapps.scan([(50, "node", BOX)], {})
        sets = {"container_exec": ["sha256:aa|/usr/bin/node", "sha256:bb|/usr/bin/id"]}
        seen = {"sha256:aa": datetime.fromtimestamp(first_seen, timezone.utc).isoformat()}
        with mock.patch.object(execwatch, "children", lambda pid, start: kids), \
                mock.patch.object(egressbook, "settling", lambda *a: False), \
                mock.patch.object(egressbook, "newcomers", lambda who, since: 0), \
                mock.patch.object(safepath, "gone_as", lambda root, path: True):
            return webinproc.sweep(sets, NOW, apps, seen)

    def test_a_trace_and_a_program_the_image_had_not_run(self):
        f, = self.judge(NOW - timedelta(days=30).total_seconds(), ["/usr/bin/id"])
        self.assertEqual(("high", "web_memory_code"), (f["sev"], f["kind"]))
        self.assertEqual((BOX["id"], "tienda/web"), (f["target"]["container"], f["target"]["image"]))
        self.assertIn("tienda/web", f["detail"])

    def test_a_trace_and_its_usual_program(self):
        f, = self.judge(NOW - timedelta(days=30).total_seconds(), ["/usr/bin/node"])
        self.assertEqual("med", f["sev"])

    def test_an_image_seen_since_today(self):
        f, = self.judge(NOW - 3600, ["/usr/bin/id"])
        self.assertEqual("med", f["sev"])


if __name__ == "__main__":
    unittest.main()
