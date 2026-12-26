"""Arx 0.1.3 · newimage: la imagen de contenedor que el servidor no había usado, quién la arrancó y qué puede.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from arx.modules import baseline, containers, ctrescape, kubenode, newimage  # noqa: E402
from arx.modules.response import actors  # noqa: E402

T = newimage._TICK
HEX = "a" * 63


def ago(**k):
    return (datetime.now(timezone.utc) - timedelta(**k)).isoformat(timespec="seconds")


class Host(unittest.TestCase):
    def setUp(self):
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.d, "c")
        self.names, self.powers, self.who = {}, [], {}
        docker = os.path.join(self.d, "docker", "containers")
        self.images = os.path.join(self.d, "docker", "image", "overlay2")
        for d in (docker, self.images, os.path.join(self.d, "proc")):
            os.makedirs(d)
        for p in (mock.patch.object(containers, "DOCKER_ROOT", docker),
                  mock.patch.object(containers, "PODMAN_CONTAINERS_JSON", ()),
                  mock.patch.object(containers, "image_name", lambda box: self.names.get(box["id"])),
                  mock.patch.object(containers, "of_process", lambda pid: None),
                  mock.patch.object(ctrescape, "risky", lambda pid, box, proc="/proc": self.powers),
                  mock.patch.object(actors, "actor_of_pid", lambda pid: self.who.get(pid)),
                  mock.patch.object(newimage, "PROC", os.path.join(self.d, "proc")),
                  mock.patch.object(newimage, "_start", lambda pid: self.starts.get(pid))):
            p.start()
            self.addCleanup(p.stop)
        self.starts = {}
        newimage.reset()
        self.addCleanup(newimage.reset)

    def seal(self, *repos, starters=None, since=None):
        b = baseline.new_baseline()
        b["meta"].update(sealed=True, sealed_at=ago(days=30), images_since=since or ago(days=20))
        if starters is not None:
            b["meta"]["image_starters"] = starters
        b["sets"]["image_repos"] = dict.fromkeys(repos, 1)
        baseline.save(b)

    def client(self, pid, *argv, user="deploy", start=100 * T):
        d = os.path.join(self.d, "proc", str(pid))
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "cmdline"), "w", newline="\n") as f:
            f.write("\0".join(argv) + "\0")
        self.starts[pid] = start
        self.who[pid] = {"type": "user", "name": user, "key": f"user:{user}"}
        newimage.observe_exec(pid, argv[0])

    def box(self, n, repo, exe="/app", start=101 * T, image=None):
        cid = HEX + str(n)
        self.names[cid] = repo
        return {"pid": 900 + n, "exe": exe, "start": start, "image": image or f"sha256:{n:012d}",
                "box": {"runtime": "docker", "id": cid, "cgroup": f"/docker/{cid}"}}

    def sweep(self, *procs):
        with mock.patch.object(baseline, "in_maturation", lambda b, *a: False):
            return newimage.sweep(baseline.load(), list(procs))


class Repositories(Host):
    def test_a_known_repository_says_nothing_and_a_new_one_waits(self):
        self.seal("nginx")
        a, b = self.box(1, "nginx"), self.box(2, "acme/tool")
        out, held = self.sweep(a, b)
        self.assertEqual([(f["sev"], f["kind"], f["item"]) for f in out], [("med", "container_image_new", "acme/tool")])
        self.assertEqual(held, {b["image"]})
        self.assertEqual(newimage.pending(baseline.load()), {"acme/tool"})
        again, _ = self.sweep(a, b)
        self.assertEqual(again[0]["fp_key"], out[0]["fp_key"])

    def test_accepting_it_ends_the_notice(self):
        self.seal("nginx")
        b = self.box(2, "acme/tool")
        self.sweep(b)
        baseline.update_items("image_repos", add=["acme/tool"])
        self.assertEqual(self.sweep(b), ([], set()))
        self.assertEqual(newimage.pending(baseline.load()), set())

    def test_while_learning_every_repository_is_normal(self):
        self.seal("nginx", since=ago(days=1))
        self.assertEqual(self.sweep(self.box(2, "acme/tool")), ([], set()))
        self.assertIn("acme/tool", baseline.load()["sets"]["image_repos"])

    def test_an_older_baseline_adopts_what_runs_and_what_is_on_disk(self):
        self.seal()
        b = baseline.load()
        del b["sets"]["image_repos"], b["meta"]["images_since"]
        baseline.save(b)
        self.tags({"backup": {"backup:1": "sha256:" + "b" * 64, "backup@sha256:cc": "sha256:" + "b" * 64}})
        self.assertEqual(self.sweep(self.box(1, "nginx"))[0], [])
        b = baseline.load()
        self.assertEqual(set(b["sets"]["image_repos"]), {"nginx", "backup"})
        self.assertTrue(b["meta"]["images_since"])

    def test_an_image_without_a_name_is_left_to_its_programs(self):
        self.seal("nginx")
        self.assertEqual(self.sweep(self.box(3, None)), ([], set()))

    def tags(self, repos):
        with open(os.path.join(self.images, "repositories.json"), "w", newline="\n") as f:
            json.dump({"Repositories": repos}, f)

    def test_a_local_image_is_noted_apart_from_the_registry_one(self):
        pulled, built = "sha256:" + "1" * 64, "sha256:" + "2" * 64
        self.seal("nginx")
        self.tags({"nginx": {"nginx:1": pulled, "nginx@sha256:ab": pulled, "nginx:2": built}})
        out, _ = self.sweep(self.box(1, "nginx", image=pulled[:19]), self.box(2, "nginx", image=built[:19]))
        self.assertEqual([f["item"] for f in out], ["nginx [local]"])


class WhoAndWhat(Host):
    def test_powers_over_the_server_raise_it(self):
        self.seal("nginx")
        self.powers = ["netns:host"]
        self.assertEqual(self.sweep(self.box(2, "acme/tool"))[0][0]["sev"], "med")
        self.powers = ["privileged"]
        out = self.sweep(self.box(2, "acme/tool"))[0][0]
        self.assertEqual(out["sev"], "high")
        self.assertIn("privileged", out["detail"])

    def test_a_usual_account_is_named_and_stays_medium(self):
        self.seal("nginx", starters={"user:deploy": ""})
        self.client(50, "docker", "run", "-e", "PASSWORD=hunter2", "acme/tool:3")
        out = self.sweep(self.box(2, "acme/tool"))[0][0]
        self.assertEqual(out["sev"], "med")
        self.assertIn("docker run", out["detail"])
        self.assertNotIn("hunter2", json.dumps(out))

    def test_an_account_that_never_started_one_raises_it(self):
        self.seal("nginx", starters={"user:deploy": ""})
        self.client(50, "docker", "run", "acme/tool", user="www-data")
        b = self.box(2, "acme/tool")
        self.assertEqual(self.sweep(b)[0][0]["sev"], "high")
        newimage.reset()      # el servicio se reinicia: lo apuntado sigue
        self.assertEqual(self.sweep(b)[0][0]["sev"], "high")

    def test_the_first_account_ever_seen_does_not_raise_it(self):
        self.seal("nginx")
        self.client(50, "docker", "run", "acme/tool")
        self.assertEqual(self.sweep(self.box(2, "acme/tool"))[0][0]["sev"], "med")

    def test_a_compose_is_matched_by_time(self):
        self.seal("nginx", starters={"user:deploy": ""})
        self.client(50, "docker", "compose", "up", "-d")
        self.assertIn("docker compose up", self.sweep(self.box(2, "acme/tool"))[0][0]["detail"])
        self.assertIsNone(newimage.starter("acme/tool", 5000 * T) if self.starts.pop(50) else 1)

    def test_only_the_orders_that_start_containers_count(self):
        for argv, want in ((["docker", "ps"], None), (["docker", "exec", "web", "run"], None), (["docker", "run", "x"], "run"),
                           (["docker", "compose", "-f", "a.yml", "up"], "up"), (["podman", "play", "kube", "p.yml"], "play"),
                           (["docker", "container", "run", "x"], "run"), (["docker", "compose", "pull"], None)):
            self.assertEqual(newimage.verb(argv), want, argv)


class Names(Host):
    """Con la ficha y la tabla de dockerd, que dan el id entero y las etiquetas de compose."""

    def setUp(self):
        super().setUp()
        p = mock.patch.object(kubenode, "KUBELET_DIRS", (os.path.join(self.d, "kubelet"),))
        p.start()
        self.addCleanup(p.stop)

    def card(self, n, repo, digit, labels=(), **k):
        full = "sha256:" + str(digit) * 64
        b = self.box(n, repo, image=full[:19], **k)
        self.file(os.path.join(containers.DOCKER_ROOT, b["box"]["id"], "config.v2.json"), {"Image": full, "Config": {"Labels": dict(labels)}})
        return b

    def file(self, path, data):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", newline="\n") as f:
            json.dump(data, f)

    def tags(self, **repos):
        """nombre=(número del id, ¿vino de un registro?)"""
        rows = {}
        for name, (digit, pulled) in repos.items():
            name = name.replace("__", "/").replace("_", "-")
            full = "sha256:" + str(digit) * 64
            rows[name] = {f"{name}:1": full} | ({f"{name}@sha256:ab": full} if pulled else {})
        self.file(os.path.join(self.images, "repositories.json"), {"Repositories": rows})

    def seen(self, *procs):
        return [(f["item"], f["sev"]) for f in self.sweep(*procs)[0]]

    def test_an_image_pushed_after_starting_is_the_same_one(self):
        self.seal("acme/app [local]")
        self.tags(acme__app=(1, False))
        b = self.card(1, "acme/app", 1)
        self.assertEqual(self.seen(b), [])
        self.tags(acme__app=(1, True))
        self.assertEqual(self.seen(b), [])
        self.assertIn("acme/app", baseline.load()["sets"]["image_repos"])

    def test_a_container_left_behind_by_a_new_build_does_not_open_the_name(self):
        self.seal("acme/app [local]")
        self.tags(acme__app=(1, False))
        b = self.card(1, "acme/app", 1)
        self.assertEqual(self.seen(b), [])
        self.tags(acme__app=(2, False))                      # el nombre pasa a la compilación nueva
        self.assertEqual(self.seen(b), [])
        self.assertNotIn("acme/app", baseline.load()["sets"]["image_repos"])
        self.tags(acme__app=(3, True))
        self.assertEqual(self.seen(self.card(3, "acme/app", 3)), [("acme/app", "med")])

    def test_what_is_on_disk_is_known_as_compose_will_run_it(self):
        self.tags(app_2_web=(1, False), app_3_api=(2, True))
        self.assertEqual(newimage.on_disk(), {"app-2-web [local]", "app-#-web [local]", "app-3-api"})

    def test_another_content_is_another_image(self):
        self.seal("acme/app")
        self.tags(acme__app=(1, True))
        self.assertEqual(self.seen(self.card(1, "acme/app", 1)), [])
        self.tags(acme__app=(2, False))
        self.assertEqual(self.seen(self.card(2, "acme/app", 2)), [("acme/app [local]", "med")])
        self.tags(other__name=(3, True))
        self.assertEqual(self.seen(self.card(3, "other/name", 3)), [("other/name", "med")])

    def test_another_name_for_a_known_image_does_not_open_the_name(self):
        self.seal("acme/app")
        self.tags(acme__app=(1, True), other__name=(1, False))
        self.assertEqual(self.seen(self.card(1, "acme/app", 1), self.card(2, "other/name", 1)), [])
        self.tags(other__name=(4, True))
        self.assertEqual(self.seen(self.card(3, "other/name", 4)), [("other/name", "med")])

    def test_the_number_of_a_build_is_not_part_of_the_name(self):
        def row(n, digit, project):
            return self.card(n, f"{project}-web", digit, {"com.docker.compose.project": project, "com.docker.compose.service": "web"})
        self.seal("nginx")
        self.tags(build_1234_web=(1, False), build_1235_web=(2, False), app_2_web=(3, True))
        self.assertEqual(self.seen(row(1, 1, "build-1234")), [("build-#-web [local]", "med")])
        baseline.update_items("image_repos", add=["build-#-web [local]"])
        self.assertEqual(self.seen(row(2, 2, "build-1235")), [])
        self.assertEqual(self.seen(row(3, 3, "app-2")), [("app-2-web", "med")])                    # de un registro
        self.assertEqual(self.seen(self.card(4, "build-1235-web", 2)), [])                         # el mismo contenido
        self.tags(build_1236_web=(5, False))
        self.assertEqual(self.seen(self.card(5, "build-1236-web", 5)), [("build-1236-web [local]", "med")])      # sin compose

    def test_started_by_its_id(self):
        self.seal("acme/app")
        self.tags(acme__app=(1, True))
        self.assertEqual(containers.repository("1" * 12), "")
        self.assertEqual(self.seen(self.card(1, "1" * 12, 1)), [])
        self.powers = ["privileged"]
        out = self.sweep(self.card(2, "2" * 12, 2))[0]
        self.assertEqual([(f["item"], f["sev"]) for f in out], [("<none> [local]", "high")])
        self.assertIn("no tiene nombre", out[0]["why"])

    def pod(self, n, uid, digit=7, powers=("privileged",)):
        b = self.card(n, "quay.io/cilium/cilium", digit)
        b["box"]["cgroup"] = f"/kubepods/burstable/pod{uid}/{b['box']['id']}"
        self.powers = list(powers)
        return b

    def test_the_image_of_a_pod_is_noted_and_kept_apart(self):
        uid = "11111111-2222-3333-4444-555555555555"
        os.makedirs(os.path.join(self.d, "kubelet", "pods", uid))
        self.seal("nginx")
        b = self.pod(1, uid)
        self.assertEqual(self.seen(b), [("quay.io/cilium/cilium [kubernetes]", "info")])
        self.assertEqual(self.seen(b), [])
        self.assertEqual(newimage.waiting(baseline.load()), set())
        mine = self.card(2, "quay.io/cilium/cilium", 8)
        self.assertEqual(self.seen(mine), [("quay.io/cilium/cilium", "high")])      # fuera de un pod sigue siendo nueva

    def test_a_pod_in_both_versions_of_the_cgroups(self):
        uid, cid = "11111111-2222-3333-4444-555555555555", "c" * 64
        os.makedirs(os.path.join(self.d, "kubelet", "pods", uid))
        for text, want in ((f"0::/kubepods.slice/kubepods-pod{uid.replace('-', '_')}.slice/cri-containerd-{cid}.scope\n", True),
                           (f"12:pids:/kubepods/besteffort/pod{uid}/{cid}\n0::/\n", True),
                           (f"12:pids:/mine/kubepods/pod{uid}/{cid}\n0::/\n", False)):
            with self.subTest(text=text):
                self.assertIs(newimage._of_kubernetes({"box": containers.identify(text)}), want)

    def test_a_cgroup_that_looks_like_a_pod_is_not_one(self):
        uid = "11111111-2222-3333-4444-555555555555"
        self.seal("nginx")
        self.assertEqual(self.seen(self.pod(1, uid)), [("quay.io/cilium/cilium", "high")])
        os.makedirs(os.path.join(self.d, "kubelet", "pods", uid))
        self.client(50, "docker", "run", "--privileged", "quay.io/cilium/cilium:1")
        self.assertEqual(self.seen(self.pod(2, uid, 8)), [("quay.io/cilium/cilium", "high")])      # alguien pidió esa imagen a mano

    def test_who_was_known_stays_known_with_something_waiting(self):
        self.seal("nginx", starters={"user:deploy": ago(days=30), "user:ana": ""})
        self.client(50, "docker", "run", "acme/a")
        self.assertEqual(self.seen(self.card(1, "acme/a", 1)), [("acme/a", "med")])
        self.client(51, "docker", "run", "acme/b")
        self.assertEqual(self.seen(self.card(1, "acme/a", 1), self.card(2, "acme/b", 2)), [("acme/a", "med"), ("acme/b", "med")])

    def test_who_is_new_does_not_become_known_by_waiting(self):
        self.seal("nginx", starters={"user:ana": ""})
        self.client(50, "docker", "run", "acme/a", user="eve")
        a = self.card(1, "acme/a", 1)
        self.assertEqual(self.seen(a), [("acme/a", "high")])
        b = baseline.load()
        b["meta"]["image_starters"]["user:eve"] = ago(days=9)
        b["meta"]["image_pending"]["acme/a"]["at"] = ago(days=9)
        baseline.save(b)
        self.client(51, "docker", "run", "acme/b", user="eve")
        self.assertEqual(self.seen(a, self.card(2, "acme/b", 2)), [("acme/a", "high"), ("acme/b", "high")])

    def test_a_full_list_of_what_waits_is_stable(self):
        had = {f"r{n}": {"key": "k"} for n in range(newimage.META_MAX)}
        fresh = {"new": {}, **{f"r{n}": {"key": "k"} for n in range(5)}}
        once = newimage._waiting(had, fresh, [])
        self.assertTrue(set(fresh) <= set(once) and len(once) == newimage.META_MAX)
        self.assertEqual(newimage._waiting(once, fresh, []), once)


if __name__ == "__main__":
    unittest.main()
