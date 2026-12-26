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

from arx.modules import baseline, containers, ctrescape, newimage  # noqa: E402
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


if __name__ == "__main__":
    unittest.main()
