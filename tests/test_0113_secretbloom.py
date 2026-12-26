"""0.1.3 · secretbloom: la redacción por pertenencia.

Una contraseña que aparece sin nombre ni herramienta (un echo, un error) se oculta si es una de las que guarda el
propio servidor: al aprender se toman los valores secretos de sus sitios conocidos y se guarda solo su HMAC en un
filtro de Bloom. Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import base64  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import redact  # noqa: E402
from arx.modules import secretbloom  # noqa: E402

KEY = bytes(range(32))
FILES = {
    "srv/app/.env": "APP_NAME=tiendaonline\nDB_PASSWORD=Sup3rS3cretValue\nSTRIPE_SECRET_KEY=sk_live_abcdef123456\n"
                    "REDIS_PASSWORD=${REDIS_PASS}\nAPI_TOKEN=short\n",
    "var/www/blog/wp-config.php": "<?php define('DB_PASSWORD', 'wpPa55wordXyz'); define('DB_NAME', 'wordpress');",
    "root/.my.cnf": "[client]\nuser = root\npassword = \"mYsqlPa55rooot\"\n",
    "root/.pgpass": "localhost:5432:*:postgres:pgPa55wordLong\n",
    "root/.aws/credentials": "[default]\naws_access_key_id = AKIAEXAMPLE\naws_secret_access_key = wJalrXUtnFEMIK7MDENG\n",
    "root/.docker/config.json": json.dumps({"auths": {"registry.example": {
        "auth": base64.b64encode(b"deploy:dockerPa55word9").decode()}}}),
    "srv/stack/docker-compose.yml": "services:\n  db:\n    environment:\n      MYSQL_ROOT_PASSWORD: rootPa55wordZ\n"
                                    "      MYSQL_DATABASE: shop\n",
    "etc/ppp/chap-secrets": "# client server secret ip\ncliente * \"chapPa55word7\" 10.0.0.9\n",
    "etc/systemd/system/worker.service": "[Service]\nEnvironment=\"API_TOKEN=abcd1234efgh5678\" LOG_LEVEL=info\n",
}
SECRETS = {"Sup3rS3cretValue", "sk_live_abcdef123456", "wpPa55wordXyz", "mYsqlPa55rooot", "pgPa55wordLong",
           "wJalrXUtnFEMIK7MDENG", "dockerPa55word9", "rootPa55wordZ", "abcd1234efgh5678", "chapPa55word7"}


class Harvest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        for rel, text in FILES.items():
            p = os.path.join(self.root, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f:
                f.write(text)
        os.makedirs(os.path.join(self.root, "home"), exist_ok=True)
        self.p = mock.patch.object(secretbloom, "_homes", lambda: ["/root"])
        self.p.start()
        self.addCleanup(self.p.stop)

    def test_the_secrets_the_server_keeps_and_nothing_else(self):
        found, stats = secretbloom.harvest(self.root)
        self.assertEqual(found, SECRETS)
        self.assertNotIn("tiendaonline", found)               # su nombre no dice que sea un secreto
        self.assertNotIn("${REDIS_PASS}", found)              # una variable
        self.assertNotIn("short", found)                      # demasiado corto para ocultarlo en todo texto
        self.assertTrue({"env", "php", "ini", "pgpass", "docker", "compose", "unit", "chap"} <= set(stats), stats)

    def keep(self, value, text="", path="/srv/app/.env", root=True, names=()):
        return secretbloom._keep(value, text, path, root, set(names))

    def test_names_and_addresses_stay_readable(self):
        for v in ("203.0.113.70", "2001:db8::17", "db.example.org", "postgresql", "/srv/app/key", "123456789"):
            self.assertFalse(self.keep(v), v)
        self.assertFalse(self.keep("deployer", names={"deployer"}))
        self.assertFalse(self.keep("tiendaonline", "DB_NAME=tiendaonline\nDB_PASSWORD=tiendaonline\n"))
        self.assertFalse(self.keep("nextcloud2", path="/srv/nextcloud2/.env"))
        self.assertTrue(self.keep("caballobateria"))

    def test_ordinary_words_and_what_the_server_calls_things(self):
        for v in ("production1", "administrador", "testtest", "servidor-pruebas", "Internet2024"):
            self.assertFalse(self.keep(v), v)
        for v in ("fail2ban", "containerd", "copias-web"):
            self.assertFalse(self.keep(v, names={v}), v)
        self.assertTrue(self.keep("Copias-web.2024", names={"copias-web.2024"}))     # con mezcla, es una contraseña

    def test_names_of_what_runs_and_what_is_installed(self):
        units = os.path.join(self.root, "etc/systemd/system")
        with mock.patch.object(secretbloom, "UNIT_DIRS", (units,)), \
                mock.patch("arx.modules.pkgdb.installed_versions", return_value={"libexample2:amd64": "1"}), \
                mock.patch.object(secretbloom, "_accounts", return_value={"copias"}):
            names = secretbloom._names()
        self.assertTrue({"copias", "worker", "worker.service", "libexample2"} <= names, names)

    def test_a_key_name_that_says_little_needs_a_mix(self):
        weak = [n for n in ("DB_PASSWORD", "SESSION_KEY", "AUTH", "CREDENTIALS", "SSH_KEY") if secretbloom._strength(n) == 1]
        self.assertTrue(weak)
        self.assertEqual(secretbloom._strength("DB_PASSWORD"), 2)
        self.assertFalse(secretbloom._keep("caballobateria", "", "/srv/app/.env", True, set(), 1))
        self.assertTrue(secretbloom._keep("Caballo9bateria", "", "/srv/app/.env", True, set(), 1))

    def test_a_file_of_an_account_needs_a_password_mix(self):
        digest = "9f86d081884c7d659a2feaa0c55ad015"
        self.assertTrue(self.keep(digest))
        for v in (digest, "caballobateria", "worker2024"):
            self.assertFalse(self.keep(v, root=False), v)
        self.assertTrue(self.keep("Caballo7bateria", root=False))

    def test_only_regular_files_and_not_through_a_link(self):
        os.makedirs(os.path.join(self.root, "srv/otro"))
        real = os.path.join(self.root, "aparte.txt")
        with open(real, "w") as f:
            f.write("DB_PASSWORD=Enl4zadaPorOtro\n")
        os.symlink(real, os.path.join(self.root, "srv/otro/.env"))
        self.assertNotIn("Enl4zadaPorOtro", secretbloom.harvest(self.root)[0])

    def test_an_unfinished_pass_keeps_what_was_known(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(secretbloom, "_path", lambda: os.path.join(d, "f")), \
                mock.patch.object(secretbloom, "_key", lambda create=False: KEY):
            secretbloom.update(self.root)
            self.assertEqual(os.stat(os.path.join(d, "f")).st_mode & 0o777, 0o600)
            self.assertFalse(secretbloom.due())
            self.assertTrue(secretbloom.due(time.time() + secretbloom.EVERY_S + 60))
            with mock.patch.object(secretbloom, "PASS_S", -1.0):
                self.assertTrue(secretbloom.update(self.root)["partial"])
            self.assertIn("Sup3rS3cretValue", secretbloom.load())
            os.unlink(os.path.join(self.root, "srv/app/.env"))
            secretbloom.update(self.root)
            self.assertNotIn("Sup3rS3cretValue", secretbloom.load())

    def test_the_filter_keeps_no_secret(self):
        bloom, _ = secretbloom.build(self.root, key=KEY)
        raw = bloom.dumps()
        for s in SECRETS:
            self.assertIn(s, bloom)
            self.assertNotIn(s.encode(), raw)
        self.assertNotIn("Sup3rS3cretValue!", bloom)
        other = secretbloom.Bloom(bytes(32), bloom.bits, bloom.count)
        self.assertNotIn("Sup3rS3cretValue", other)            # sin la llave, el filtro no prueba nada

    def test_round_trip(self):
        bloom, _ = secretbloom.build(self.root, key=KEY)
        again = secretbloom.Bloom.loads(KEY, bloom.dumps())
        self.assertIn("rootPa55wordZ", again)
        with self.assertRaises(ValueError):
            secretbloom.Bloom.loads(KEY, b"XXXX" + bloom.dumps()[4:])


class Scrub(unittest.TestCase):
    def setUp(self):
        self.bloom = secretbloom.Bloom(KEY)
        for s in SECRETS:
            self.bloom.add(s)

    def test_a_password_without_a_name(self):
        text = "deploy.sh: login failed, tried Sup3rS3cretValue and rootPa55wordZ."
        got = secretbloom.scrub(text, self.bloom)
        self.assertNotIn("Sup3rS3cretValue", got)
        self.assertNotIn("rootPa55wordZ", got)
        self.assertIn("deploy.sh: login failed, tried", got)

    def test_inside_quotes_urls_and_assignments(self):
        for text in ("echo 'wpPa55wordXyz' | sudo -S true", "mysql://root:mYsqlPa55rooot@db/shop",
                     "x=dockerPa55word9;y=1"):
            self.assertNotIn(next(s for s in SECRETS if s in text), secretbloom.scrub(text, self.bloom), text)

    def test_a_password_with_separators(self):
        self.bloom.add("aZ7:kq=9(m;x")
        for text in ("tried aZ7:kq=9(m;x and failed", "'aZ7:kq=9(m;x'", "clave=aZ7:kq=9(m;x"):
            self.assertNotIn("kq=9", secretbloom.scrub(text, self.bloom), text)

    def test_the_name_of_a_file_is_kept(self):
        for text in ("/tmp/wpPa55wordXyz", "opened /home/ana/wpPa55wordXyz/a.sh"):
            self.assertEqual(secretbloom.scrub(text, self.bloom), text)

    def test_ordinary_text_is_left_alone(self):
        text = ("The quick brown fox jumps over the lazy dog. systemd[1]: Started nginx.service - A high "
                "performance web server. 203.0.113.7 sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 "
                "/var/log/nginx/access.log authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=")
        self.assertEqual(secretbloom.scrub(text, self.bloom), text)

    def test_random_words_do_not_match(self):
        import random
        rng = random.Random(7)
        alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        hits = sum("".join(rng.choice(alphabet) for _ in range(12)) in self.bloom for _ in range(20000))
        self.assertEqual(hits, 0)

    def test_fast_enough_for_every_record(self):
        text = ("Dec 20 10:00:00 host sshd[123]: Failed password for invalid user admin from 198.51.100.4 port 22 "
                "ssh2\n") * 2000
        t0 = time.perf_counter()
        secretbloom.scrub(text, self.bloom)
        self.assertLess(time.perf_counter() - t0, 2.0)

    def test_redact_uses_it_when_there_is_a_filter(self):
        with mock.patch.object(secretbloom, "load", lambda: self.bloom):
            self.assertNotIn("pgPa55wordLong", redact.scrub("psql: tried pgPa55wordLong"))
        with mock.patch.object(secretbloom, "load", lambda: None):
            self.assertIn("pgPa55wordLong", redact.scrub("psql: tried pgPa55wordLong"))


if __name__ == "__main__":
    unittest.main()
