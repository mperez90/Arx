"""Arx 0.1.3 · kubenode: el token de servicio de cada pod, quién habla con la API y el kubelet, y el registro de auditoría.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import gzip  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import socket  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from arx import config, kinds  # noqa: E402
from arx.modules import attack, containers, ctdump, kubenode, netcover, newimage, recon, sensors  # noqa: E402

UID = "11111111-2222-3333-4444-555555555555"
OTHER = "99999999-2222-3333-4444-555555555555"
CID = "c" * 64
CG = f"0::/kubepods.slice/kubepods-pod{UID.replace('-', '_')}.slice/cri-containerd-{CID}.scope\n"
MOUNTS = f"""24 1 0:22 / /run rw - tmpfs tmpfs rw
90 1 0:77 / /var/lib/kubelet/pods/{UID}/volumes/kubernetes.io~projected/kube-api-access-x rw - tmpfs tmpfs rw
91 1 0:78 / /var/lib/kubelet/pods/{UID}/volumes/kubernetes.io~empty-dir/tmp rw - tmpfs tmpfs rw
92 1 8:1 / /srv/pods/{UID}/volumes/kubernetes.io~secret/s rw - ext4 /dev/sda1 rw
"""
T = kubenode._TICK


class Node(unittest.TestCase):
    def setUp(self):
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.d, "c")
        os.makedirs(os.environ["ARX_STATE_DIR"])
        self.box = {"runtime": "containerd", "id": CID, "cgroup": CG}
        self.rows = [{"pid": 100, "start": 1000, "exe": "/app/server", "box": self.box, "image": "sha256:1", "upper": "/up", "drift": False}]
        self.up = 900000.0
        for p in (mock.patch.object(containers, "pod_of", lambda cg, logs=None: "shop/web" if UID.replace("-", "_") in cg or UID in cg else None),
                  mock.patch.object(containers, "image_name", lambda box: "acme/web"),
                  mock.patch.object(containers, "drifted", lambda exe, upper: exe.startswith("/tmp/")),
                  mock.patch.object(containers, "_cmdline", lambda pid: ["/app/server", "--port=80"]),
                  mock.patch.object(kubenode, "_uptime", lambda: self.up)):
            p.start()
            self.addCleanup(p.stop)
        kubenode.reset()
        self.addCleanup(kubenode.reset)

    def read(self, exe, argv=None, nspid="7", start=1000 + 5000 * T, cgroup=CG, pod=UID, at=1000.0):
        with mock.patch.object(kubenode, "who", lambda pid: {"pid": pid, "exe": exe, "argv": argv or [exe], "nspid": nspid, "start": start,
                                                             "cgroup": cgroup, "uid": 0} if exe else {"pid": pid}):
            kubenode.note(pod, 200, at)

    def judge(self, known=(), learning=False, fresh=False, waiting=(), now=1001.0):
        return kubenode.judge_tokens(dict.fromkeys(known, 1), learning, kubenode._Boxes(self.rows), lambda *a: fresh, set(waiting), now)


class Tokens(Node):
    def test_only_the_volumes_of_the_kubelet_with_secrets_are_watched(self):
        self.assertEqual(list(kubenode.volumes(MOUNTS)), [os.makedev(0, 77)])
        self.assertEqual(kubenode.volumes(MOUNTS)[os.makedev(0, 77)][0], UID)

    def test_each_volume_is_marked_once_by_its_checked_directory(self):
        d = os.path.join(self.d, "vol")
        os.makedirs(d)
        dev, calls = os.stat(d).st_dev, []
        libc = mock.Mock(fanotify_mark=lambda *a: calls.append(a) or 0)
        with mock.patch.object(kubenode, "volumes", lambda: {dev: (UID, d), dev + 1: (OTHER, d)}):
            kubenode.mark(libc, 9)
            kubenode.mark(libc, 9)
        self.assertEqual(kubenode._state["marked"], {(dev, UID)})
        self.assertEqual([c[1] for c in calls], [0x101])     # el otro no es el sistema de ficheros que se anunció

    def test_the_main_process_and_its_workers_are_silent(self):
        self.read("/app/server", nspid="1")
        self.read("/app/server", ["/app/server", "--port=80"])
        self.assertEqual(self.judge(), ([], set()))

    def test_another_program_of_the_pod_is_told_once_a_day(self):
        self.read("/bin/busybox", ["cat", "/var/run/secrets/token"])
        out, _ = self.judge()
        self.assertEqual((out[0]["item"], out[0]["sev"]), ("pod:shop/web|/bin/busybox cat", "med"))
        self.read("/bin/busybox", ["cat", "x"])
        self.assertEqual(self.judge()[0], [])

    def test_what_was_learned_is_silent(self):
        self.read("/usr/bin/python3.12", ["python3", "/app/sync.py"])
        _, learn = self.judge(learning=True)
        self.assertEqual(learn, {"pod:shop/web|/usr/bin/python3.12 /app/sync.py"})
        self.read("/usr/bin/python3.12", ["python3", "/app/sync.py"])
        self.assertEqual(self.judge(known=learn)[0], [])
        self.read("/usr/bin/python3.12", ["python3", "-c", "print(1)"])
        self.assertEqual(self.judge(known=learn)[0][0]["item"], "pod:shop/web|/usr/bin/python3.12 -c")

    def test_a_program_that_is_not_of_the_image_raises_it(self):
        self.read("/tmp/x")
        self.assertEqual(self.judge()[0][0]["sev"], "high")

    def test_a_new_workload_is_learned_while_it_starts(self):
        self.read("/app/helper", start=1000 + 60 * T)
        self.assertEqual(self.judge(), ([], {"pod:shop/web|/app/helper"}))
        self.read("/app/helper", start=1000 + 60 * T)
        self.assertEqual(len(self.judge(waiting={"acme/web"})[0]), 1)

    def test_a_new_version_of_a_known_image_is_learned(self):
        self.read("/app/helper")
        self.assertEqual(self.judge(fresh=True)[1], {"pod:shop/web|/app/helper"})

    def test_a_reader_outside_the_pod_is_named(self):
        self.read("/usr/bin/tar", cgroup="0::/system.slice/backup.service\n")
        out, _ = self.judge()
        self.assertIn("backup.service", out[0]["item"])
        self.assertTrue(out[0]["item"].startswith("pod:shop/web|"))

    def test_the_kubelet_is_not_a_reader(self):
        self.read("/usr/bin/kubelet", cgroup="0::/system.slice/kubelet.service\n")
        self.assertEqual(len(kubenode._events), 0)

    def test_a_process_that_ended_is_known_by_its_exec(self):
        kubenode._state["mode"] = "on"
        with mock.patch.object(kubenode, "who", lambda pid: {"pid": pid, "exe": "/bin/cat", "argv": ["cat"], "nspid": "9", "start": 9 * 10**6, "cgroup": CG}), \
             mock.patch.object(kubenode.time, "time", lambda: 999.0):
            kubenode.note_exec(200)
        self.read(None)
        self.assertEqual(self.judge()[0][0]["item"], "pod:shop/web|/bin/cat")

    def test_one_that_nobody_saw_is_told_only_without_habits(self):
        self.read(None)
        self.assertEqual(self.judge(known={"pod:shop/web|/app/helper"})[0], [])
        self.read(None)
        self.assertEqual(self.judge()[0][0]["item"], "pod:shop/web|?")

    def test_a_brief_reader_of_the_host_has_a_name_and_is_told_even_with_habits(self):
        kubenode._state["mode"] = "on"
        service = {"pid": 300, "start": 77, "exe": "/usr/bin/head", "argv": [], "unit": "copia.service"}
        session = {"pid": 300, "start": 88, "exe": "/usr/bin/head", "argv": ["head"], "nspid": "300", "uid": 0,
                   "cgroup": "0::/user.slice/user-0.slice/session-3.scope\n"}
        for now, ev, item in (({"pid": 300}, service, "unit:copia.service"), (session, service, "unit:copia.service"),
                              (session, None, "uid:root")):
            with self.subTest(item=item, now=now), mock.patch.object(kubenode, "who", lambda pid, now=now: dict(now)), \
                    mock.patch.object(kubenode.time, "time", lambda: 999.0):
                kubenode._execs.clear()
                kubenode._state["told"].clear()
                kubenode.note_exec(300, ev)
                kubenode._events.append({"pod": UID, "pid": 300, "at": 999.0})
                (f,), _ = self.judge(known={"pod:shop/web|/app/helper"})
                self.assertEqual((f["item"], f["sev"]), (f"pod:shop/web|{item}|/usr/bin/head", "med"))

    def test_every_exec_of_the_host_is_noted(self):
        from arx.modules import execwatch
        seen = []
        with tempfile.TemporaryDirectory() as proc, mock.patch.object(kubenode, "note_exec", lambda *a: seen.append(a)):
            os.makedirs(f"{proc}/300")
            with open(f"{proc}/300/cgroup", "w") as fh:
                fh.write("0::/user.slice/user-0.slice/session-3.scope\n")
            self.assertIsNone(execwatch.container_exec(300, proc, now=1e9))
        self.assertEqual(seen, [(300,)])

    def test_the_owner_without_logs_is_its_image(self):
        with mock.patch.object(containers, "pod_of", lambda cg, logs=None: "pod-11111111"):
            self.read("/bin/cat")
            self.assertEqual(self.judge()[0][0]["item"], "image:acme/web|/bin/cat")

    def outside(self, cgroup, exe="/usr/bin/restic", argv=None, **k):
        self.read(exe, argv, cgroup=cgroup, **k)
        return [(f["item"], f["sev"]) for f in self.judge(known=["pod:shop/api|unit:backup.service|/usr/bin/restic",
                                                                 "pod:shop/api|unit:backup.service|/usr/bin/bash -c",
                                                                 "pod:shop/api|uid:ana|/usr/bin/restic"])[0]]

    def test_the_same_service_reading_another_pod_is_the_same_habit(self):
        unit = "0::/system.slice/backup.service\n"
        self.assertEqual(self.outside(unit), [])
        for args in ((unit, "/usr/bin/tar"), ("0::/system.slice/other.service\n",), ("0::/user.slice/user-1000.slice/session-3.scope\n",),
                     (unit, "/usr/bin/bash", ["bash", "-c", "x"])):
            got = self.outside(*args)
            self.assertEqual([sev for _i, sev in got], ["med"], args)

    def test_a_service_is_named_the_same_in_both_versions_of_the_cgroups(self):
        self.assertEqual(self.outside("12:pids:/system.slice/backup.service\n1:name=systemd:/system.slice/backup.service\n0::/\n"), [])

    def test_a_pid_seen_long_ago_is_told_without_a_name(self):
        for at, item in ((1005.0, "pod:shop/web|/bin/cat"), (1500.0, "pod:shop/web|?")):
            kubenode.reset()
            kubenode._state["mode"] = "on"
            with mock.patch.object(kubenode, "who", lambda pid: {"pid": pid, "exe": "/bin/cat", "argv": ["cat"], "nspid": "9", "start": 9 * 10**6, "cgroup": CG}), \
                 mock.patch.object(kubenode.time, "time", lambda: 1000.0):
                kubenode.note_exec(200)
            self.read(None, at=at)
            (f,), _ = self.judge(known={"pod:shop/web|/app/helper"}, now=at)
            self.assertEqual((f["item"], f["sev"]), (item, "med"))


class Clients(Node):
    def flow(self, src, dst, dport, rsrc=None, rsport=None):
        return {"proto": "tcp", "src": src, "dst": dst, "dport": dport, "rsrc": rsrc or dst, "rsport": rsport or dport}

    def judge_c(self, flows, known=(), learning=False):
        with mock.patch.object(netcover, "image_of", lambda ip: "pod:shop/web" if ip == "10.244.0.5" else None), \
             mock.patch.object(containers, "by_ip", lambda ip: {"id": CID, "image": "acme/web"}):
            seen = kubenode.talkers(flows, {"10.96.0.1"}, 6443, {"192.0.2.1"})
            return kubenode.judge_clients(seen, dict.fromkeys(known, 1), learning, kubenode._Boxes(self.rows), lambda *a: False, set(), 1.0)

    def test_a_pod_that_starts_talking_to_the_api_and_to_the_kubelet(self):
        flows = [self.flow("10.244.0.5", "10.96.0.1", 443, "192.0.2.9", 6443), self.flow("10.244.0.5", "192.0.2.1", 10250),
                 self.flow("10.244.0.5", "203.0.113.5", 443), self.flow("192.0.2.1", "10.96.0.1", 443)]
        out, _ = self.judge_c(flows)
        self.assertEqual([(f["item"], f["sev"]) for f in out], [("pod:shop/web|api", "med"), ("pod:shop/web|kubelet", "med")])
        self.assertEqual(self.judge_c(flows, known=[f["item"] for f in out]), ([], set()))

    def test_learning_and_a_young_workload(self):
        flows = [self.flow("10.244.0.5", "10.96.0.1", 443)]
        self.assertEqual(self.judge_c(flows, learning=True), ([], {"pod:shop/web|api"}))
        self.up = 1000 / T + 60
        self.assertEqual(self.judge_c(flows), ([], {"pod:shop/web|api"}))

    def test_an_unknown_network_to_the_kubelet(self):
        out, _ = self.judge_c([self.flow("198.51.100.7", "192.0.2.1", 10250), self.flow("198.51.100.8", "192.0.2.1", 10250)])
        self.assertEqual([(f["item"], f["sev"]) for f in out], [("net:198.51.100.0/24|kubelet", "info")])

    def test_where_the_api_is(self):
        conf = os.path.join(self.d, "kubelet.conf")
        with open(conf, "w") as f:
            f.write("clusters:\n- cluster:\n    server: https://192.0.2.9:6443\n")
        with mock.patch.object(kubenode, "KUBECONFIGS", (conf,)), mock.patch.object(kubenode, "PROC", self.d):
            os.makedirs(os.path.join(self.d, "100"))
            with open(os.path.join(self.d, "100", "environ"), "w") as f:
                f.write("A=1\0KUBERNETES_SERVICE_HOST=10.96.0.1\0")
            self.assertEqual(kubenode.api_address(self.rows), ({"192.0.2.9", "10.96.0.1"}, 6443))


class Filter(unittest.TestCase):
    LINES = ("ipv4 2 tcp 6 100 ESTABLISHED src=10.0.0.5 dst=10.96.0.1 sport=5 dport=443 src=192.0.2.9 dst=10.0.0.5 sport=6443 dport=5 "
             "[ASSURED] mark=0 use=1\n",
             "ipv4 2 tcp 6 100 ESTABLISHED src=10.0.0.5 dst=203.0.113.4 sport=6 dport=443 src=203.0.113.4 dst=10.0.0.5 sport=443 dport=6 "
             "mark=0 use=1\n",
             "ipv6 10 tcp 6 9 ESTABLISHED src=fd00:0000:0000:0000:0000:0000:0000:0005 dst=fd00:0000:0000:0000:0000:0000:0000:0001 sport=7 "
             "dport=443 src=fd00:0000:0000:0000:0000:0000:0000:0001 dst=fd00:0000:0000:0000:0000:0000:0000:0005 sport=443 dport=7 mark=0\n")

    def test_only_the_wanted_lines(self):
        with tempfile.NamedTemporaryFile("w", suffix=".ct") as f:
            f.write("".join(self.LINES))
            f.flush()
            self.assertEqual(len(ctdump.flows(f.name)), 3)
            self.assertEqual([x["sport"] for x in ctdump.flows(f.name, ports=(6443,))], [5])
            self.assertEqual([x["sport"] for x in ctdump.flows(f.name, addrs=("10.96.0.1", "fd00::1"))], [5, 7])

    @staticmethod
    def message(src, dst, sport, dport):
        def attr(kind, body):
            return struct.pack("=HH", 4 + len(body), kind) + body + b"\0" * (-len(body) % 4)
        ip = attr(1, socket.inet_aton(src)) + attr(2, socket.inet_aton(dst))
        proto = attr(1, b"\x06") + attr(2, struct.pack("!H", sport)) + attr(3, struct.pack("!H", dport))
        body = struct.pack("=BBH", 2, 0, 0) + attr(1 | 0x8000, attr(1 | 0x8000, ip) + attr(2 | 0x8000, proto))
        return struct.pack("=IHHII", 16 + len(body), 1 << 8, 0, 0, 0) + body

    def test_only_the_wanted_messages(self):
        data = self.message("10.0.0.5", "10.96.0.1", 5, 443) + self.message("10.0.0.6", "192.0.2.1", 6, 10250) + \
            self.message("10.0.0.7", "203.0.113.4", 7, 443)
        self.assertEqual(len(ctdump.parse_netlink(data)[0]), 3)
        got, _ = ctdump.parse_netlink(data, ctdump._wire_filter((10250,), ("10.96.0.1",)))
        self.assertEqual([f["sport"] for f in got], [5, 6])


class Kubelet(Node):
    def settings(self, text, argv=("kubelet",), bundle=""):
        path = os.path.join(self.d, "config.yaml")
        with open(path, "w") as f:
            f.write(text)
        return kubenode._settings([*argv, f"--config={path}"], bundle)

    def test_the_usual_configuration_is_silent(self):
        got = self.settings("authentication:\n  anonymous:\n    enabled: false\n  webhook:\n    enabled: true\nauthorization:\n  mode: Webhook\n")
        self.assertEqual(kubenode.posture(got, {}), [])

    def test_open_to_anyone(self):
        got = self.settings("authentication:\n  anonymous:\n    enabled: true\nauthorization:\n  mode: AlwaysAllow\nreadOnlyPort: 10255\n")
        self.assertEqual([(f["item"], f["sev"]) for f in kubenode.posture(got, {})], [("always-allow+anonymous", "high"), ("read-only-port", "med")])
        self.assertEqual({f["kind"] for f in kubenode.posture(got, {})}, {"kube_kubelet_open"})
        self.assertEqual(kubenode.posture(got, {"always-allow+anonymous": 1, "read-only-port": 1}), [])

    def test_json_and_the_command_line(self):
        got = self.settings('{"authentication": {"anonymous": {"enabled": false}}, "authorization": {"mode": "AlwaysAllow"}}')
        self.assertEqual([f["item"] for f in kubenode.posture(got, {})], ["always-allow"])
        got = self.settings('{"authorization": {"mode": "AlwaysAllow"}}', ("kubelet", "--authorization-mode=Webhook"))
        self.assertEqual(kubenode.posture(got, {}), [])

    def one_binary(self, argv, **files):
        paths = {n: os.path.join(self.d, n) for n in ("config_yaml", "unit", "kubelet", "apiserver")}
        paths["config_yaml"] += ".yaml"
        for n, text in files.items():
            with open(paths[n], "w") as f:
                f.write(text)
        with mock.patch.object(kubenode, "BUNDLE_TEXTS", tuple(paths.values())), mock.patch.object(kubenode, "BUNDLE_DIR", self.d + "/no"), \
             mock.patch.object(kubenode, "KUBELET_ARGS", paths["kubelet"]), mock.patch.object(kubenode, "KUBELET_CONFIGS", ()):
            return [f["item"] for f in kubenode.posture(kubenode._settings(argv, kubenode._kubelet_args(argv)), {})]

    def test_the_options_of_the_api_are_not_those_of_the_kubelet(self):
        api = 'kube-apiserver-arg:\n  - "anonymous-auth=true"\n  - "authorization-mode=AlwaysAllow"\n'
        shut, wide = 'kubelet-arg:\n  - "anonymous-auth=false"\n', 'kubelet-arg:\n  - "authorization-mode=AlwaysAllow"\n  - "anonymous-auth=true"\n'
        k3s = ["k3s", "server"]
        self.assertEqual(self.one_binary(k3s, config_yaml=api + shut), [])
        self.assertEqual(self.one_binary(k3s, config_yaml=shut + api), [])
        self.assertEqual(self.one_binary(k3s, config_yaml="kube-apiserver-arg:\n  - authorization-mode=Webhook\n" + wide), ["always-allow+anonymous"])
        self.assertEqual(self.one_binary([*k3s, "--kubelet-arg=authorization-mode=AlwaysAllow", "--kubelet-arg", "anonymous-auth=true"],
                                         config_yaml=shut), ["always-allow+anonymous"])
        self.assertEqual(self.one_binary(k3s, unit="ExecStart=/usr/local/bin/k3s \\\n    server \\\n\t'--kubelet-arg=read-only-port=10255' \\\n"),
                         ["read-only-port"])

    def test_a_line_commented_out_is_not_an_option(self):
        text = 'kubelet-arg:\n#  - "authorization-mode=AlwaysAllow"\n  # - "read-only-port=10255"\n  - "max-pods=200"\n'
        self.assertEqual(self.one_binary(["k3s", "server"], config_yaml=text), [])

    def test_the_two_files_of_microk8s(self):
        lite = ["kubelite", "--kubelet-args-file=/x"]
        shut, wide = "--anonymous-auth=false\n--authorization-mode=Webhook\n", "--anonymous-auth=true\n--authorization-mode=AlwaysAllow\n"
        self.assertEqual(self.one_binary(lite, kubelet=shut, apiserver=wide), [])
        self.assertEqual(self.one_binary(lite, kubelet=wide, apiserver=shut), ["always-allow+anonymous"])


def event(i, user, resource, verb="create", sub=None, code=201, name="x", stage="ResponseComplete", **k):
    ref = {"resource": resource, "namespace": "shop", "name": name}
    if sub:
        ref["subresource"] = sub
    return json.dumps({"kind": "Event", "auditID": str(i), "stage": stage, "verb": verb, "user": {"username": user}, "sourceIPs": ["192.0.2.7"],
                       "objectRef": ref, "responseStatus": {"code": code}, **k}, separators=(",", ":")) + "\n"


class Audit(Node):
    def setUp(self):
        super().setUp()
        self.log = os.path.join(self.d, "audit.log")
        open(self.log, "w").close()

    def write(self, *events):
        with open(self.log, "a") as f:
            f.write("".join(events))

    def changes(self, known=(), learning=False):
        got = [c for ln in kubenode._follow(self.log) if (c := kubenode.change_of(ln))]
        return kubenode.judge_changes(got, dict.fromkeys(known, 1), learning)

    def test_it_starts_at_the_end_and_then_follows(self):
        self.write(event(1, "alice", "rolebindings"))
        self.assertEqual(self.changes(), ([], set()))
        self.write(event(2, "alice", "rolebindings", name="ops"), event(3, "alice", "configmaps"),
                   event(4, "alice", "roles", code=403), event(5, "system:serviceaccount:kube-system:cronjob-controller", "jobs"))
        out, _ = self.changes()
        self.assertEqual([(f["kind"], f["item"], f["sev"]) for f in out], [("kube_rbac_change", "rbac|alice|rolebinding shop/ops", "med")])
        self.assertEqual(self.changes(), ([], set()))

    def test_what_k3s_applies_of_itself_is_told_without_alarm(self):
        me = "system:k3s-supervisor"
        for user, origin, res, name, ns, role, sev in (
                (me, "127.0.0.1", "rolebindings", "k3s-cloud-controller-manager-authentication-reader", "kube-system", None, "info"),
                (me, "127.0.0.1", "clusterroles", "system:k3s-controller", None, None, "info"),
                (me, "127.0.0.1", "clusterroles", "system:k3s-controller", None, "cluster-admin", "med"),
                (me, "192.0.2.7", "clusterroles", "system:k3s-controller", None, None, "med"),
                (me, "127.0.0.1", "clusterroles", "ops", None, None, "med"),
                (me, "127.0.0.1", "rolebindings", "k3s-x", "shop", None, "med"),
                ("alice", "127.0.0.1", "clusterroles", "system:k3s-controller", None, None, "med")):
            with self.subTest(user=user, origin=origin, name=name, role=role):
                e = {"auditID": f"{user}{origin}{name}{role}", "stage": "ResponseComplete", "verb": "patch", "user": {"username": user}, "sourceIPs": [origin],
                     "objectRef": {"resource": res, "name": name, **({"namespace": ns} if ns else {})}, "responseStatus": {"code": 200},
                     **({"requestObject": {"roleRef": {"name": role}}} if role else {})}
                (f,), _ = kubenode.judge_changes([kubenode.change_of(json.dumps(e).encode())], {}, False)
                self.assertEqual(f["sev"], sev)

    def test_a_rotation_loses_nothing(self):
        self.changes()
        self.write(event(1, "alice", "jobs", name="a"))
        os.rename(self.log, os.path.join(self.d, "audit-2026.log"))
        self.write(event(2, "alice", "jobs", name="b"))
        out, _ = self.changes()
        self.assertEqual(out[0]["item"], "jobs|alice|job shop/a + jobs|alice|job shop/b")

    def test_two_rotations_between_readings(self):
        for dated in (True, False):          # la fecha, en el nombre (la API) o solo en el fichero (otro que lo rote)
            with self.subTest(dated=dated):
                kubenode.reset()
                shutil.rmtree(self.d, ignore_errors=True)
                os.makedirs(os.environ["ARX_STATE_DIR"])
                (config.state_dir() / kubenode.STATE).unlink(missing_ok=True)
                with open(os.path.join(self.d, "audit-2025-01-01T00-00-00.000.log" if dated else "audit.log.9"), "w") as f:
                    f.write(event(9, "alice", "jobs", name="old"))
                os.utime(f.name, (1000, 1000))
                self.write(event(8, "alice", "jobs", name="before"))
                self.changes()
                at = time.time()
                for n, name in enumerate("ab"):
                    self.write(event(n, "alice", "jobs", name=name))
                    to = os.path.join(self.d, f"audit-{self.stamp(at + n + 1)}.log" if dated else f"audit.log.{2 - n}")
                    os.rename(self.log, to)
                    os.utime(to, (at + n + 1, at + n + 1))
                self.write(event(3, "alice", "jobs", name="c"))
                with mock.patch.object(kubenode, "AUDIT_MAX", 700):      # no cabe todo: el resto, en las siguientes
                    got = [f["item"] for _ in range(6) for f in self.changes()[0]]
                self.assertEqual(sorted(x for i in got for x in i.split(" + ")), [f"jobs|alice|job shop/{x}" for x in "abc"])

    @staticmethod
    def stamp(at):
        return time.strftime("%Y-%m-%dT%H-%M-%S", time.gmtime(at)) + ".000"

    def test_the_number_of_a_deleted_file_used_again(self):
        self.changes()
        self.write(event(1, "alice", "jobs", name="a"))
        self.assertEqual(len(self.changes()[0]), 1)
        self.write(event(2, "alice", "jobs", name="b"))
        with open(self.log, "rb") as f:
            whole = gzip.compress(f.read())
        with open(os.path.join(self.d, f"audit-{self.stamp(time.time() + 1)}.log.gz"), "wb") as f:
            f.write(whole)
        os.truncate(self.log, 0)                 # el nuevo, con el mismo número que tenía el que se leía
        self.write(event(3, "alice", "jobs", name="c"), event(4, "alice", "jobs", name="d"))
        out = [f["item"] for _ in range(3) for f in self.changes()[0]]
        self.assertEqual(out, ["jobs|alice|job shop/b + jobs|alice|job shop/c + jobs|alice|job shop/d"])

    def test_a_rotation_that_is_compressed(self):
        self.write(event(8, "alice", "jobs", name="before"))
        self.changes()
        self.write(event(7, "alice", "jobs", name="read"))
        self.assertEqual(len(self.changes()[0]), 1)
        state = config.read_json(config.state_dir() / kubenode.STATE, {})
        for n, name in enumerate("ab", 1):
            self.write(event(n, "alice", "jobs", name=name))
            with open(self.log, "rb") as f:
                body = f.read()
            with gzip.open(os.path.join(self.d, f"audit-{self.stamp(state['at'] + n)}.log.gz"), "wb") as f:
                f.write(body)
            os.remove(self.log)
            if n == 1:
                with gzip.open(os.path.join(self.d, "audit-2025-01-01T00-00-00.000.log.gz"), "wb") as f:      # de antes
                    f.write(event(9, "alice", "jobs", name="old").encode())
        self.write(event(3, "alice", "jobs", name="c"))
        with mock.patch.object(kubenode, "AUDIT_MAX", 700):
            got = [f["item"] for _ in range(6) for f in self.changes()[0]]
        self.assertEqual(sorted(x for i in got for x in i.split(" + ")), [f"jobs|alice|job shop/{x}" for x in "abc"])

    def test_the_number_used_again_by_an_older_one(self):
        self.changes()
        self.write(event(1, "alice", "jobs", name="a"))
        self.assertEqual(len(self.changes()[0]), 1)
        state = config.read_json(config.state_dir() / kubenode.STATE, {})
        self.write(event(2, "alice", "jobs", name="b"))
        with open(self.log, "rb") as f:
            whole = gzip.compress(f.read())
        with open(os.path.join(self.d, f"audit-{self.stamp(state['at'] + 1)}.log.gz"), "wb") as f:
            f.write(whole)
        os.rename(self.log, os.path.join(self.d, "audit-2025-01-01T00-00-00.000.log"))       # uno de hace un año, con ese número
        self.write(event(3, "alice", "jobs", name="c"))
        self.assertEqual([f["item"] for f in self.changes()[0]], ["jobs|alice|job shop/b + jobs|alice|job shop/c"])

    def test_a_clock_set_back(self):
        self.changes()
        self.write(event(1, "alice", "jobs", name="a"))
        os.rename(self.log, os.path.join(self.d, f"audit-{self.stamp(time.time() - 3600)}.log"))
        self.write(event(2, "alice", "jobs", name="b"))
        self.assertEqual([f["item"] for f in self.changes()[0]], ["jobs|alice|job shop/a + jobs|alice|job shop/b"])

    def test_one_half_compressed_waits(self):
        self.changes()
        self.write(event(1, "alice", "jobs", name="a"))
        state = config.read_json(config.state_dir() / kubenode.STATE, {})
        to = os.path.join(self.d, f"audit-{self.stamp(state['at'] + 1)}.log.gz")
        with open(self.log, "rb") as f:
            whole = gzip.compress(f.read())
        os.remove(self.log)
        self.write(event(2, "alice", "jobs", name="b"))
        for part, want in ((whole[:-12], []), (whole, ["jobs|alice|job shop/a + jobs|alice|job shop/b"])):
            with open(to, "wb") as f:
                f.write(part)
            self.assertEqual([f["item"] for f in self.changes()[0]], want)

    def test_a_binding_whose_role_is_not_in_the_log_says_so(self):
        self.changes()
        self.write(event(1, "alice", "rolebindings"), event(2, "bob", "rolebindings", requestObject={"roleRef": {"name": "view"}}),
                   event(3, "eve", "roles"))
        self.assertEqual({f["target"]["user"]: "no dice qué rol da" in f["why"] for f in self.changes()[0]},
                         {"alice": True, "bob": False, "eve": False})

    def test_the_same_person_and_the_same_place(self):
        self.changes()
        known = ["jobs|alice|job shop/a", "exec|alice|exec shop/x"]
        for i, (args, sev) in enumerate(((("alice", "jobs"), "info"), (("bob", "jobs"), "med"), (("alice", "cronjobs"), "med"),
                                         (("alice", "rolebindings"), "med"))):
            self.write(event(i, *args, name=f"n{i}"))
            self.assertEqual([f["sev"] for f in self.changes(known)[0]], [sev], args)
        self.write(event(9, "alice", "jobs", name="b").replace('"namespace":"shop"', '"namespace":"pay"'))
        self.assertEqual([f["sev"] for f in self.changes(known)[0]], ["med"])

    def test_half_a_line_waits(self):
        self.changes()
        whole = event(1, "alice", "cronjobs")
        self.write(whole[:40])
        self.assertEqual(self.changes()[0], [])
        self.write(whole[40:])
        self.assertEqual(self.changes()[0][0]["kind"], "kube_job_new")

    def test_an_exec_is_told_once(self):
        self.changes()
        self.write(event(1, "alice", "pods", "get", "exec", 101, stage="ResponseStarted"), event(1, "alice", "pods", "get", "exec", 101))
        out, _ = self.changes()
        self.assertEqual([(f["kind"], f["item"]) for f in out], [("kube_exec", "exec|alice|exec shop/x")])

    def test_who_already_did_it(self):
        self.changes()
        robot = "system:serviceaccount:argo:deployer"
        self.write(event(1, robot, "jobs"), event(2, "alice", "jobs"))
        _, learn = self.changes(learning=True)
        self.write(event(3, robot, "jobs", name="new"), event(4, "alice", "jobs", name="new"))
        out, _ = self.changes(known=learn)
        self.assertEqual([(f["item"], f["sev"]) for f in out], [("jobs|alice|job shop/new", "info")])

    def test_what_raises_it(self):
        self.changes()
        body = {"roleRef": {"name": "cluster-admin"}}
        self.write(event(1, "system:serviceaccount:shop:web", "clusterrolebindings", requestObject=body), event(2, "system:anonymous", "jobs"),
                   event(3, "alice", "clusterrolebindings", requestObject=body))
        self.assertEqual({f["target"]["user"]: f["sev"] for f in self.changes()[0]},
                         {"system:serviceaccount:shop:web": "high", "system:anonymous": "high", "alice": "med"})

    def test_where_the_log_is(self):
        full = ["kube-apiserver", "--audit-log-path=/var/log/a.log", "--audit-policy-file=/etc/p.yaml"]
        self.assertEqual(kubenode.audit_log(full, ""), "/var/log/a.log")
        self.assertIsNone(kubenode.audit_log(full[:2], ""))
        self.assertIsNone(kubenode.audit_log(["kube-apiserver", "--audit-log-path=-", full[2]], ""))
        text = 'kube-apiserver-arg:\n  - "audit-log-path=/var/log/k3s.log"\n  - "audit-policy-file=/etc/p.yaml"\n'
        self.assertEqual(kubenode.audit_log(["k3s", "server"], text), "/var/log/k3s.log")

    def test_without_a_log_it_says_how_to_have_one(self):
        out, _ = kubenode.audit({"api": (1, ["kube-apiserver"])}, "", {}, {}, False)
        self.assertEqual((out[0]["kind"], out[0]["sev"]), ("kube_audit_missing", "info"))
        self.assertIn("--audit-log-path", out[0]["why"])
        self.assertEqual(kubenode.audit({"api": (1, ["kube-apiserver"])}, "", {}, {"audit": 1}, False), ([], set()))


class Sweep(Node):
    def test_a_server_without_kubernetes_does_nothing(self):
        with mock.patch.object(kubenode, "KUBELET_DIRS", (os.path.join(self.d, "no"),)), \
             mock.patch.object(sensors, "container_processes", side_effect=AssertionError):
            self.assertEqual(kubenode.sweep({}, {}, None), ([], {}))
            self.assertFalse(kubenode.start())

    def test_the_whole_sweep_learns_and_then_tells(self):
        flows = mock.Mock(return_value=[{"proto": "tcp", "src": "10.244.0.5", "dst": "10.96.0.1", "dport": 443, "rsrc": "x", "rsport": 6443}])
        with mock.patch.object(kubenode, "KUBELET_DIRS", (self.d,)), mock.patch.object(kubenode, "start", lambda: False), \
             mock.patch.object(sensors, "container_processes", lambda: self.rows), mock.patch.object(ctdump, "flows", flows), \
             mock.patch.object(kubenode, "api_address", lambda rows: ({"10.96.0.1"}, 6443)), \
             mock.patch.object(kubenode, "processes", dict), mock.patch.object(recon, "local_ips", set), \
             mock.patch.object(newimage, "pending", lambda base: set()), \
             mock.patch.object(netcover, "image_of", lambda ip: "pod:shop/web"), \
             mock.patch.object(containers, "by_ip", lambda ip: {"id": CID, "image": "acme/web"}):
            self.read("/bin/cat")
            out, learn = kubenode.sweep({}, {}, lambda *a: False, 1000.0)
            self.assertEqual((out, learn), ([], {kubenode.TOKENS: {"pod:shop/web|/bin/cat"}, kubenode.CLIENTS: {"pod:shop/web|api"}}))
            with mock.patch.object(kubenode, "_learning", lambda base: False):
                self.read("/bin/cat", at=1010.0)
                out, _ = kubenode.sweep({}, {}, lambda *a: False, 1010.0)
                self.assertEqual([f["kind"] for f in out], ["kube_token_read"])      # los flujos, una vez por minuto
                out, _ = kubenode.sweep({}, {}, lambda *a: False, 1070.0)
                self.assertEqual([f["kind"] for f in out], ["kube_api_client"])
        self.assertEqual(flows.call_args.kwargs["ports"], (10250, 10255, 6443))

    def test_every_finding_has_its_name_and_its_plan(self):
        for k in ("kube_token_read", "kube_api_client", "kube_rbac_change", "kube_job_new", "kube_exec", "kube_kubelet_open", "kube_audit_missing"):
            self.assertIn(k, kinds._PLANS)
            if k != "kube_audit_missing":
                self.assertTrue(all(t in attack.NAMES for t in attack.BY_KIND[k]))


if __name__ == "__main__":
    unittest.main()
