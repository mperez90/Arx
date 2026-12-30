"""0.1.2 · cadena: la CI que publica (05-A3, A4, A8, A9). Se lee el YAML de verdad (sin PyYAML: la suite solo usa la
biblioteca estándar) y se comprueban las puertas de la release, los permisos, el fijado de imágenes y herramientas y la
versión del snap. Corre con:  python -m unittest discover -s tests
"""
import json
import os

os.environ["ARX_LANG"] = "es"

import re  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "src"))


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


def jobs(text):
    """{job: su bloque de texto} de un workflow (los jobs van con dos espacios bajo `jobs:`)."""
    body = text.split("\njobs:\n", 1)[1]
    parts = re.split(r"(?m)^  ([A-Za-z0-9_-]+):\n", body)
    return {parts[i]: parts[i + 1] for i in range(1, len(parts), 2)}


def needs(block):
    m = re.search(r"(?m)^    needs: (.+)$", block)
    if not m:
        return []
    v = m.group(1).strip()
    return [x.strip() for x in v.strip("[]").split(",")] if v.startswith("[") else [v]


def top_permissions(text):
    head = text.split("\njobs:\n", 1)[0]
    m = re.search(r"(?m)^permissions:\n((?:  .+\n)+)", head)
    return dict(ln.strip().split(": ", 1) for ln in m.group(1).splitlines()) if m else None


def job_permissions(block):
    m = re.search(r"(?m)^    permissions:\n((?:      .+\n)+)", block)
    return {k: v.split("#")[0].strip() for k, v in (ln.strip().split(": ", 1) for ln in m.group(1).splitlines())} \
        if m else None


class ReleaseGates(unittest.TestCase):
    """05-A3: nada se publica sin la suite RHEL, las pruebas como root, el lab, la reproducibilidad y el lab de la cadena."""

    def setUp(self):
        self.ci = read(".github/workflows/ci.yml")
        self.jobs = jobs(self.ci)

    def test_release_and_repos_need_the_labs(self):
        for job in ("release", "repos"):
            for gate in ("test", "build-package", "test-el", "root", "kernels", "lab", "reproducible", "chain"):
                self.assertIn(gate, needs(self.jobs[job]), (job, gate))
        self.assertIn("repos", needs(self.jobs["release"]))             # la release, después de firmar

    def test_the_lab_runs_on_every_tag_so_a_tag_is_never_stuck(self):
        self.assertIn("github.ref_type == 'tag'", self.jobs["lab"])
        self.assertIn('    tags: ["v*"]\n', self.ci)
        for job in ("test-el", "root", "reproducible", "chain", "build-package"):   # siempre salvo en un push a una rama dev/
            cond = re.findall(r"(?m)^    if: (.+)$", self.jobs[job])
            self.assertIn(cond, ([], ["github.event_name == 'workflow_dispatch' || !startsWith(github.ref_name, 'dev/')"]), job)

    def folded(self, job, key):
        m = re.search(rf"(?m)^        {key}: >-\n((?:          .+\n)+)", self.jobs[job])
        return " ".join(m.group(1).split())

    def test_only_a_working_branch_runs_a_short_matrix(self):
        """La condición, entera: con otro nombre de rama (release/, la principal), una etiqueta o una pull request, todo."""
        self.assertEqual(self.folded("test", "python-version"),
                         "${{ fromJSON(startsWith(github.ref_name, 'dev/') && '[\"3.10\"]' "
                         "|| startsWith(github.ref_name, 'feat/') && '[\"3.10\", \"3.14\"]' "
                         "|| '[\"3.10\", \"3.12\", \"3.13\", \"3.14\"]') }}")
        for job, key, every in (("test-el", "include", {"rocky9", "alma10", "fedora", "al2023"}),
                                ("chain", "image", {"debian12", "debian13", "ubuntu2204", "ubuntu2404", "rocky9", "alma10",
                                                    "fedora", "al2023"})):
            m = re.fullmatch(r"\$\{\{ fromJSON\(startsWith\(github\.ref_name, 'feat/'\) && '(\[.+?\])' \|\| '(\[.+\])'\) \}\}",
                             self.folded(job, key))
            few, full = ({x["image"] if isinstance(x, dict) else x for x in json.loads(g)} for g in m.groups())
            self.assertEqual(full, every, job)
            self.assertTrue(few and few < full, job)

    def test_a_new_push_replaces_only_a_working_branch_run(self):
        m = re.search(r"(?m)^concurrency:\n  group: >-\n((?:    .+\n)+)  cancel-in-progress: true\n", self.ci)
        cond = " ".join(m.group(1).split())
        for keep in ("github.event_name == 'workflow_dispatch'", "github.ref_type == 'tag'", "github.ref_name == 'f1-core-mvp'",
                     "startsWith(github.ref_name, 'release/')"):
            self.assertIn(keep, cond)
        self.assertTrue(cond.endswith("&& github.run_id || github.ref }}"), cond)

    def test_repos_does_not_skip_the_lab_on_a_tag(self):
        cond = self.jobs["repos"].split("    if: >-\n", 1)[1].split("\n    runs-on", 1)[0]
        self.assertIn("!cancelled()", cond)                                 # sin él, un «skipped» saltaría el job entero
        self.assertIn("needs.lab.result == 'success'", cond)
        self.assertIn("github.event_name == 'workflow_dispatch' && needs.lab.result == 'skipped'", cond)
        for gate in ("test", "build-package", "test-el", "root", "kernels", "reproducible", "chain"):
            self.assertIn(f"needs.{gate}.result == 'success'", cond)

    def test_a_stable_tag_needs_the_key_ceremony_first(self):
        """S-N2/O-N4: el job repos de un tag estable falla si el llavero publicado no tiene una llave moderna."""
        stable = self.jobs["repos"].split("stable release only)", 1)[1].split("      - name:", 1)[0]
        self.assertIn("python3 packaging/pgp.py check --require-modern packaging/arx-archive-keyring.asc", stable)

    def test_retired_keys_are_checked_against_the_keyring_history(self):
        """S-N3: con la historia entera (fetch-depth: 0), retired-keys.txt solo lleva huellas que se publicaron."""
        job = self.jobs["build-package"]
        self.assertIn("fetch-depth: 0", job)
        self.assertIn("python3 packaging/pgp.py check-retired", job)

    def test_the_tag_is_checked_before_anything_is_built(self):
        self.assertIn("Tag must match __version__", self.jobs["build-package"])

    def test_candidates_never_wait_for_the_pages_reviewer(self):
        """O-H9: una rc/a/b usa repo-check, no github-pages (con revisor obligatorio, cada candidata esperaría)."""
        env = self.jobs["repos"].split("    environment:\n", 1)[1].split("\n    concurrency:", 1)[0]
        for part in ("!contains(github.ref_name, 'rc')", "!contains(github.ref_name, 'a')",
                     "!contains(github.ref_name, 'b')", "'repo-check'"):
            self.assertIn(part, env)

    def test_one_pages_deployment_at_a_time_and_only_the_highest_stable_tag(self):
        """O-H8 y S-H7: repos y repo-refresh comparten el grupo «pages»; los dos comprueban la mayor etiqueta
        estable antes de publicar, y el refresco también que sigue siendo «latest» y no es menor que lo publicado."""
        refresh = jobs(read(".github/workflows/repo-refresh.yml"))
        for block in (self.jobs["repos"], refresh["refresh"]):
            self.assertIn("group: pages", block)
            self.assertIn("packaging/latest-stable-tag.sh", block)
        due = refresh["due"]
        self.assertIn("dpkg --compare-versions", due)
        self.assertIn("is not the highest stable tag", due)
        self.assertIn("GITHUB_STEP_SUMMARY", due)
        self.assertIn('name: "re-sign the repository of ${{ needs.due.outputs.tag }}"', refresh["refresh"])
        self.assertIn("Still the latest stable release", refresh["refresh"])
        wf = read(".github/workflows/repo-refresh.yml")
        self.assertRegex(wf, r'(?m)^  VALID_DAYS: "\d+"')
        self.assertRegex(wf, r'(?m)^  REFRESH_BELOW_DAYS: "\d+"')
        self.assertIn('ARX_REPO_VALID_DAYS="$VALID_DAYS"', wf)

    def test_the_repository_is_valid_60_days_and_signed_again_with_fewer_than_30(self):
        """Decisión 0.1.2: Valid-Until a 60 días, renovado con menos de 30. El valor por defecto de build-repos.sh (el
        que usa el job repos de cada versión) y el del refresco son el mismo, y el manual dice lo mismo."""
        wf = read(".github/workflows/repo-refresh.yml")
        valid = int(re.search(r'(?m)^  VALID_DAYS: "(\d+)"', wf).group(1))
        below = int(re.search(r'(?m)^  REFRESH_BELOW_DAYS: "(\d+)"', wf).group(1))
        self.assertEqual((valid, below), (60, 30))
        self.assertIn("VALID_DAYS=${ARX_REPO_VALID_DAYS:-60}", read("packaging/build-repos.sh"))
        self.assertNotIn("ARX_REPO_VALID_DAYS", self.jobs["repos"], "cada versión usa el valor por defecto")
        self.assertIn("(`Valid-Until`, 60 days) and is signed again when fewer than 30 are left", read("docs/manual.md"))
        self.assertIn("(`Valid-Until`, 60 días) y se vuelve a firmar cuando le quedan menos de 30", read("docs/manual.es.md"))

    def test_both_builds_happen_in_the_same_pinned_builder(self):
        """O-H10/S-H11: lo publicado y la comprobación se construyen en el mismo contenedor fijado por digest."""
        self.assertIn("packaging/in-builder.sh", self.jobs["build-package"])
        self.assertIn("packaging/in-builder.sh bash packaging/check-reproducible.sh", self.jobs["reproducible"])
        self.assertIn("scripts/ci-image builder", read("packaging/in-builder.sh"))


class Permissions(unittest.TestCase):
    """05-A4: GITHUB_TOKEN de solo lectura arriba en cada workflow; se eleva solo donde hace falta."""

    def test_every_workflow_is_read_only_by_default(self):
        d = os.path.join(ROOT, ".github", "workflows")
        for name in sorted(os.listdir(d)):
            self.assertEqual(top_permissions(read(f".github/workflows/{name}")), {"contents": "read"}, name)

    def test_only_release_and_the_pages_jobs_get_more(self):
        allowed = {
            ("ci.yml", "release"): {"contents": "write", "id-token": "write", "attestations": "write"},
            ("ci.yml", "repos"): {"contents": "read", "pages": "write", "id-token": "write"},
            ("repo-refresh.yml", "refresh"): {"contents": "read", "pages": "write", "id-token": "write"},
            ("legacy-key-escrow.yml", "escrow"): {"contents": "read"},
        }
        d = os.path.join(ROOT, ".github", "workflows")
        for name in sorted(os.listdir(d)):
            for job, block in jobs(read(f".github/workflows/{name}")).items():
                perms = job_permissions(block)
                if perms is None:
                    continue
                self.assertEqual(perms, allowed.get((name, job), {"contents": "read"}), (name, job))

    def test_the_signing_secret_is_only_read_in_the_pages_environment(self):
        for name in ("ci.yml", "repo-refresh.yml", "legacy-key-escrow.yml"):
            for job, block in jobs(read(f".github/workflows/{name}")).items():
                if "secrets.ARX_REPO_SIGNING_KEY" in block:
                    self.assertIn("github-pages", block, (name, job))
                    if name != "legacy-key-escrow.yml":                  # S-H8: allí solo se cifra y se guarda
                        self.assertIn("pgp.py ci-signers", block, (name, job))   # nunca una primaria moderna en la CI
        escrow = read(".github/workflows/legacy-key-escrow.yml")
        self.assertIn("workflow_dispatch:", escrow)
        self.assertNotIn("push:", escrow)
        self.assertIn("retention-days: 1", escrow)
        # S-N5: quien aprueba el environment ve a quién se cifra P1 (la huella está en el nombre del job), y el
        # script comprueba que la llave pública dada es de esa huella
        self.assertIn('name: "escrow the legacy key to ${{ inputs.recipient_fpr }}"', escrow)
        self.assertIn("GITHUB_STEP_SUMMARY", escrow)


class ChainLab(unittest.TestCase):
    def test_every_container_retries_the_mirrors(self):
        """Revisión de operación (pregunta 3): un mirror que falla una vez no da un rojo; en la configuración del
        contenedor, para que valga también para install.sh. Los contenedores vivos se borran por nombre al salir."""
        lab = read("lab/chain-lab.sh")
        self.assertIn('Acquire::Retries \\"5\\"', lab)
        self.assertIn("retries=10", lab)
        self.assertIn('-c "set -u\n$PRELUDE\n$script"', lab)                 # run()
        self.assertIn('docker exec "$c" sh -c "$PRELUDE"', lab)                # start()
        self.assertIn('docker ps -aq --filter "name=chain-$$-"', lab)


class Pinning(unittest.TestCase):
    """05-A8: imágenes por digest (con su etiqueta, para Dependabot) y herramientas con versión."""

    def test_every_ci_image_is_pinned_by_tag_and_digest(self):
        pins = re.findall(r"(?m)^FROM (\S+) AS (\S+)$", read(".github/ci-images/Dockerfile"))
        self.assertGreaterEqual(len(pins), 10)
        for ref, _name in pins:
            self.assertRegex(ref, r"^[a-z0-9./-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$")
        names = {n for _, n in pins}
        for wf in ("ci.yml",):
            text = read(f".github/workflows/{wf}")
            for used in re.findall(r"scripts/ci-image (\w+)", text):
                self.assertIn(used, names, used)
            for used in re.findall(r"image: \[([^\]]+)\]", text):
                for n in used.split(","):
                    self.assertIn(n.strip(), names)
            for used in re.findall(r"(?m)^          - image: (\S+)$", text):
                self.assertIn(used, names)
            # ninguna imagen a pelo en un docker run
            for line in text.splitlines():
                if "docker run" in line and "ci-image" not in line and "$img" not in line:
                    self.assertNotRegex(line, r"\b[a-z0-9./-]+:[A-Za-z0-9._-]+\s*(bash|sh|node|$)", line)

    def test_ci_image_resolves_and_refuses_what_is_not_pinned(self):
        tool = os.path.join(ROOT, "scripts", "ci-image")
        env = {**os.environ, "ARX_CI_PULL": ""}
        r = subprocess.run(["sh", tool, "rocky9"], capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertRegex(r.stdout.strip(), r"^rockylinux/rockylinux:9@sha256:[0-9a-f]{64}$")
        self.assertNotEqual(subprocess.run(["sh", tool, "nope"], capture_output=True, env=env).returncode, 0)

    def test_the_image_is_downloaded_first_and_a_cut_download_is_tried_again(self):
        """Con ARX_CI_PULL=1: si no está se baja, un corte se reintenta, y por la salida solo va la referencia."""
        self.assertIn('ARX_CI_PULL: "1"', read(".github/workflows/ci.yml"))
        for fails, there, rc, pulls in ((0, False, 0, 1), (2, False, 0, 3), (9, False, 1, 4), (0, True, 0, 0)):
            with self.subTest(fails=fails, there=there), tempfile.TemporaryDirectory() as d:
                for name, body in (("docker", f'[ "$1" = image ] && exit {0 if there else 1}\n'
                                              f'echo "$*" >> {d}/calls; echo ruido\n'
                                              f'[ "$(grep -c . {d}/calls)" -gt {fails} ]\n'), ("sleep", ":\n")):
                    with open(os.path.join(d, name), "w") as f:
                        f.write("#!/bin/sh\n" + body)
                    os.chmod(os.path.join(d, name), 0o755)
                r = subprocess.run(["sh", os.path.join(ROOT, "scripts", "ci-image"), "rocky9"], capture_output=True, text=True,
                                   env={**os.environ, "ARX_CI_PULL": "1", "PATH": d + ":" + os.environ["PATH"]})
                self.assertEqual(r.returncode, rc, r.stderr)
                self.assertRegex(r.stdout, r"^rockylinux/rockylinux:9@sha256:[0-9a-f]{64}\n$" if rc == 0 else r"^$")
                calls = os.path.join(d, "calls")
                self.assertEqual(sum(1 for _ in open(calls)) if os.path.exists(calls) else 0, pulls)

    def test_the_apt_index_goes_with_the_images(self):
        """El índice de apt de las imágenes de Debian y Ubuntu, fijado en los snapshots a una fecha junto a los digests."""
        snap = re.search(r"(?m)^ARG APT_SNAPSHOT=(\S+)$", read(".github/ci-images/Dockerfile")).group(1)
        self.assertRegex(snap, r"^\d{8}T\d{6}Z$")
        tool = os.path.join(ROOT, "scripts", "ci-apt")
        out = subprocess.run(["sh", tool, "snapshot"], capture_output=True, text=True)
        self.assertEqual((out.returncode, out.stdout.strip()), (0, snap))
        pre = subprocess.run(["sh", tool, "prelude"], capture_output=True, text=True).stdout
        self.assertIn("snapshot.debian.org/archive/debian/$_snap/", pre)
        self.assertIn(f"_snap={snap}", pre)
        args = subprocess.run(["sh", tool, "docker-args"], capture_output=True, text=True).stdout.strip()
        self.assertRegex(args, r"^(|-v /\S+:/etc/arx-ci/ca\.crt:ro)$")
        self.assertNotEqual(subprocess.run(["sh", tool, "nope"], capture_output=True).returncode, 0)

    def test_every_apt_in_a_debian_or_ubuntu_container_uses_it(self):
        for rel in ("packaging/in-builder.sh", "lab/chain-lab.sh", "lab/lib.sh", "lab/docker-lab.sh",
                    "lab/systemd/lib.sh"):
            text = read(rel)
            self.assertIn("scripts/ci-apt prelude", text, rel)
            self.assertIn("scripts/ci-apt docker-args", text, rel)
        self.assertIn('sh -c "$APT_PIN"', read("lab/systemd/Dockerfile"))
        self.assertIn("scripts/ci-apt build-args", read("lab/systemd/lib.sh"))
        loop = ""
        seen = 0
        for line in read(".github/workflows/ci.yml").splitlines():
            m = re.search(r"for img in ([^;]+);", line)
            loop = m.group(1) if m else loop
            if "docker run" in line and re.search(r"ci-image (ubuntu|debian)|ci-image \$img", line):
                if "$img" in line and not re.search(r"ubuntu|debian", loop):
                    continue
                seen += 1
                self.assertIn("scripts/ci-apt docker-args", line, line)
        self.assertGreaterEqual(seen, 1)

    @unittest.skipUnless(shutil.which("sed") and b"GNU" in subprocess.run(["sed", "--version"], capture_output=True)
                         .stdout, "GNU sed y date, como en las imágenes")
    def test_the_prelude_rewrites_the_sources_once_and_refuses_an_image_newer_than_the_date(self):
        snap = subprocess.run(["sh", os.path.join(ROOT, "scripts", "ci-apt"), "snapshot"], capture_output=True,
                              text=True).stdout.strip()
        pre = subprocess.run(["sh", os.path.join(ROOT, "scripts", "ci-apt"), "prelude"], capture_output=True,
                             text=True).stdout
        import calendar
        import time
        t_snap = calendar.timegm(time.strptime(snap, "%Y%m%dT%H%M%SZ"))

        def root(image_at):
            d = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, d, True)
            for sub in ("etc/apt/sources.list.d", "etc/apt/apt.conf.d", "etc/arx-ci", "var/lib/dpkg"):
                os.makedirs(os.path.join(d, sub))
            with open(os.path.join(d, "etc/apt/sources.list"), "w") as f:
                f.write("deb http://archive.ubuntu.com/ubuntu/ jammy main\n"
                        "deb http://security.ubuntu.com/ubuntu/ jammy-security main\n")
            with open(os.path.join(d, "etc/apt/sources.list.d/debian.sources"), "w") as f:
                f.write("Types: deb\nURIs: http://deb.debian.org/debian\nSuites: trixie trixie-updates\n\n"
                        "Types: deb\nURIs: http://deb.debian.org/debian-security\nSuites: trixie-security\n")
            with open(os.path.join(d, "etc/apt/sources.list.d/old.list"), "w") as f:
                f.write("deb http://deb.debian.org/debian bullseye main\n")
            with open(os.path.join(d, "etc/apt/sources.list.d/arx.sources"), "w") as f:
                f.write("Types: deb\nURIs: http://host.docker.internal/arx\nSuites: stable\n")
            open(os.path.join(d, "etc/arx-ci/ca.crt"), "w").close()
            st = os.path.join(d, "var/lib/dpkg/status")
            open(st, "w").close()
            os.utime(st, (image_at, image_at))
            text = (pre.replace("/etc/apt", d + "/etc/apt").replace("/etc/arx-ci", d + "/etc/arx-ci")
                    .replace("/var/lib/dpkg", d + "/var/lib/dpkg"))
            return d, text

        d, text = root(t_snap - 86400)
        r = subprocess.run(["sh", "-c", text], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(read(os.path.join(d, "etc/apt/sources.list")),
                         f"deb https://snapshot.ubuntu.com/ubuntu/{snap}/ jammy main\n"
                         f"deb https://snapshot.ubuntu.com/ubuntu/{snap}/ jammy-security main\n")
        deb = read(os.path.join(d, "etc/apt/sources.list.d/debian.sources"))
        self.assertIn(f"URIs: http://snapshot.debian.org/archive/debian/{snap}/\nCheck-Valid-Until: no\n", deb)
        self.assertIn(f"URIs: http://snapshot.debian.org/archive/debian-security/{snap}/\nCheck-Valid-Until: no\n", deb)
        self.assertEqual(read(os.path.join(d, "etc/apt/sources.list.d/old.list")),
                         f"deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/{snap}/ bullseye main\n")
        # la caducidad de los Release se sigue comprobando en todo lo demás (el repositorio de Arx de los casos)
        self.assertEqual(read(os.path.join(d, "etc/apt/sources.list.d/arx.sources")),
                         "Types: deb\nURIs: http://host.docker.internal/arx\nSuites: stable\n")
        conf = read(os.path.join(d, "etc/apt/apt.conf.d/80-arx-ci-snapshot"))
        self.assertNotIn("Valid-Until", conf)
        self.assertIn("Acquire::https::snapshot.ubuntu.com::CaInfo", conf)
        # una segunda vez (la imagen del lab de la cadena, guardada con curl y con dpkg ya tocado): nada
        os.utime(os.path.join(d, "var/lib/dpkg/status"), None)
        before = read(os.path.join(d, "etc/apt/sources.list"))
        self.assertEqual(subprocess.run(["sh", "-c", text], capture_output=True).returncode, 0)
        self.assertEqual(read(os.path.join(d, "etc/apt/sources.list")), before)
        # una imagen más nueva que la fecha: se para y dice qué subir
        d2, text2 = root(t_snap + 86400)
        r = subprocess.run(["sh", "-c", text2], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn("raise APT_SNAPSHOT", r.stderr)
        self.assertIn("http://deb.debian.org/debian\n", read(os.path.join(d2, "etc/apt/sources.list.d/debian.sources")))

    def test_the_image_of_arx_is_pinned_too(self):
        self.assertRegex(read("Dockerfile"), r"(?m)^FROM python:3\.12-slim@sha256:[0-9a-f]{64}$")

    def test_dependabot_watches_images(self):
        text = read(".github/dependabot.yml")
        self.assertIn("package-ecosystem: docker", text)
        self.assertIn('"/.github/ci-images"', text)
        self.assertIn("package-ecosystem: github-actions", text)

    def test_ruff_has_a_fixed_version_and_hashes(self):
        req = read(".github/lint/requirements.txt")
        self.assertRegex(req, r"(?m)^ruff==\d+\.\d+\.\d+ \\$")
        self.assertGreaterEqual(len(re.findall(r"--hash=sha256:[0-9a-f]{64}", req)), 2)
        ci = read(".github/workflows/ci.yml")
        self.assertIn("--require-hashes", ci)
        self.assertIn(".github/lint/requirements.txt", ci)
        self.assertNotIn("pipx run", ci)

    def test_dependabot_groups_and_watches_every_pinned_image(self):
        text = read(".github/dependabot.yml")
        self.assertIn('"/lab/systemd"', text)
        self.assertEqual(text.count("groups:"), 2)                       # una PR semanal por ecosistema (O-H10)
        self.assertIn("package-ecosystem: pip", text)

    def test_the_labs_that_gate_the_release_use_pinned_images(self):
        """S-H12: lab, el job que es puerta de la release, corre contenedores: por digest, como los demás."""
        for rel in ("lab/lib.sh", "lab/docker-lab.sh", "lab/containers-lab.sh", "lab/stress-lab.sh"):
            if not os.path.exists(os.path.join(ROOT, rel)):
                continue        # vive en el repositorio privado de pruebas: lo mira la ejecución que las incluye
            text = read(rel)
            self.assertNotRegex(text, r"(?m)docker run[^\n]*\b(ubuntu|debian|alpine|nginx):[\w.-]+\s", rel)
        self.assertRegex(read("lab/systemd/Dockerfile"), r"(?m)^FROM ubuntu:22\.04@sha256:[0-9a-f]{64}$")

    def test_actions_stay_pinned_by_sha(self):
        d = os.path.join(ROOT, ".github", "workflows")
        for name in sorted(os.listdir(d)):
            for use in re.findall(r"uses: (\S+)", read(f".github/workflows/{name}")):
                if use.startswith("./"):                     # uno de aquí: el del mismo commit
                    self.assertTrue(os.path.isfile(os.path.join(ROOT, use)), (name, use))
                    continue
                self.assertRegex(use, r"@[0-9a-f]{40}$", (name, use))


@unittest.skipUnless(shutil.which("git"), "hace falta git")
class LatestStableTag(unittest.TestCase):
    """S-H7: la mayor etiqueta estable, la única que repos publica y repo-refresh vuelve a firmar."""

    def test_rc_and_lexicographic_traps(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        git = ["git", "-C", d, "-c", "user.email=t@t", "-c", "user.name=t"]
        subprocess.run(["git", "init", "-q", d], check=True)
        subprocess.run(git + ["commit", "-q", "--allow-empty", "-m", "x"], check=True)
        for t in ("v0.0.9", "v0.0.10", "v0.1.1", "v0.1.1.1", "v0.1.2rc1", "v0.1.10rc2", "v0.1.2", "v0.1.2a1"):
            subprocess.run(git + ["tag", t], check=True)
        r = subprocess.run(["sh", os.path.join(ROOT, "packaging", "latest-stable-tag.sh"), d], capture_output=True,
                           text=True)
        self.assertEqual(r.stdout.strip(), "v0.1.2", r.stderr)
        subprocess.run(git + ["tag", "v0.1.10"], check=True)       # 10 > 2, no por orden alfabético
        r = subprocess.run(["sh", os.path.join(ROOT, "packaging", "latest-stable-tag.sh"), d], capture_output=True,
                           text=True)
        self.assertEqual(r.stdout.strip(), "v0.1.10")


class Snap(unittest.TestCase):
    """05-A9: la versión del snap sale de src/arx/__init__.py al construir (adopt-info + craftctl)."""

    def test_no_hand_written_version(self):
        text = read("snap/snapcraft.yaml")
        self.assertIn("adopt-info: arx", text)
        self.assertNotRegex(text, r"(?m)^version:")

    def test_the_build_step_sets_the_real_version_and_builds_the_shared_pyz(self):
        import arx
        text = read("snap/snapcraft.yaml")
        step = text.split("    override-build: |\n", 1)[1]
        lines = []
        for ln in step.splitlines():
            if ln.strip() and not ln.startswith("      "):
                break
            lines.append(ln[6:])
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        build, install, bin_ = (os.path.join(d, x) for x in ("build", "install", "bin"))
        shutil.copytree(os.path.join(ROOT, "src"), os.path.join(build, "src"),
                        ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(os.path.join(ROOT, "packaging"), os.path.join(build, "packaging"))
        os.makedirs(install)
        os.makedirs(bin_)
        with open(os.path.join(bin_, "craftctl"), "w") as f:
            f.write('#!/bin/sh\necho "$*" >> "$CRAFTCTL_LOG"\n')
        os.chmod(os.path.join(bin_, "craftctl"), 0o755)
        log = os.path.join(d, "craftctl.log")
        env = {**os.environ, "PATH": bin_ + os.pathsep + os.environ["PATH"], "CRAFT_PART_INSTALL": install,
               "CRAFTCTL_LOG": log, "SOURCE_DATE_EPOCH": "1797000000"}
        r = subprocess.run(["sh", "-e", "-c", "\n".join(lines)], cwd=build, env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(log) as f:
            self.assertEqual(f.read().strip(), f"set version={arx.__version__}")
        out = subprocess.run([sys.executable, os.path.join(install, "arx.pyz"), "--version"], capture_output=True,
                             text=True)
        self.assertIn(arx.__version__, out.stdout)


if __name__ == "__main__":
    unittest.main()
