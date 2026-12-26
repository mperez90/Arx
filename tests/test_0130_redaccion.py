"""0.1.3 · redacción de lo que no lleva nombre: el argumento de una herramienta que recibe una clave, lo que le llega por
la entrada estándar y una tira corta de alta entropía en el texto libre. Y lo que se tiene que seguir leyendo.

Todas las claves de aquí son inventadas. Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import random  # noqa: E402
import string  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import notify, redact  # noqa: E402
from arx.export import schema  # noqa: E402
from arx.modules import report, telegram  # noqa: E402

KEY = "Zq7kLm2x"
ARGUMENTS = """mysqladmin -u root password {}
sshpass -p '{} dos' ssh a@b
wpa_passphrase MiRed {}
rabbitmqctl add_user bob {}
ipmitool -H 192.0.2.1 -U admin -P {} chassis status
snmpwalk -v3 -u bob -A {} 192.0.2.1
rclone obscure {}
mosquitto_passwd -b /etc/m bob {}
slappasswd -s {}
kadmin.local -q "addprinc -pw {} bob"
nmcli dev wifi connect Red password {}
redis-cli auth {}
redis-cli -h 192.0.2.2 config set requirepass {}
samba-tool user create bob {}
smbclient //srv/datos {} -U bob
ejabberdctl register bob host.example {}
sqlcmd -S db -U sa -P {}
sqlplus bob/{}@db
xfreerdp /u:bob /p:{} /v:192.0.2.1
doveadm pw -p {}
x11vnc -passwd {}
kubectl create secret generic s --from-literal=foo={}
ansible-vault encrypt_string {} --name x""".split("\n")
STDIN = """echo {} | passwd
echo {} | su -c id
echo "bob:{}" | chpasswd
printf '{}\\n{}\\n' | passwd bob
echo {} | gpg --batch --passphrase-fd 0 -d x.gpg
echo {} | openssl enc -aes-256-cbc -pass stdin
echo {} | docker secret create db -
echo {} | mkpasswd -s
echo {} | tee /dev/stderr | passwd --stdin bob
passwd bob <<< {}
su - bob <<< {}
sh -c "echo {} | sudo -S id"
/bin/echo {} | /usr/bin/passwd bob
yes {} | passwd bob
echo {} | su
echo {} | su -""".split("\n")
MANY_LINES = ("printf 'uno\n{}\n' | passwd bob", "printf '%s\n' {} | sudo -S id", 'echo "bob:{}\nana:{}" | chpasswd',
              "printf '{}\n{}\n' |\n passwd bob", "chpasswd <<< 'bob:{}\nana:{}'")
JSON = '{"cmd": "rclone obscure {}", "n": 1}', '{"a": "redis-cli auth {}", "b": "id"}', '{"a": "sudo rclone obscure {}"}'
HEREDOC = "chpasswd <<EOF\nbob:{0}\nroot:{0}\nEOF\nls -la /srv", "cat <<'EOF' | chpasswd\nbob:{0}\nEOF\nls -la /srv"
PLAIN = """passwd bob
passwd -l bob
su - bob
echo hola | tee /tmp/x
echo listo | mail -s aviso root
snmpwalk -v2c -On 192.0.2.1 system
rabbitmqctl list_users
kubectl get secret db -o yaml
nmcli dev wifi list
redis-cli config get maxmemory
sqlplus /nolog
smbclient -L //srv
systemctl restart rclone-sync.service
cat /etc/passwd | grep bob""".split("\n")
READABLE = """[kworker/1:2H-kblockd] started
Accepted publickey for bob from 203.0.113.7 port 50222 ssh2: ED25519 SHA256:3xZk0vB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1wX2yZ
sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
b7a1c2d3-1111-4222-8333-0123456789ab
/usr/lib/x86_64-linux-gnu/libc.so.6
linux-image-6.8.0-45-generic Ubuntu24Server PostgreSQL16 CVE-2024-12345 TA0005/T1562.001
arx approve ap-3f9c12
export GPG_KEY=0x7EA0A9C3F273FCD8
2026-12-24T10:22:01Z
^[A-Za-z0-9_]{8}$ x86_64-pc-linux-gnu session-c12.scope user@1000.service dev-sda1.device
/unlock bob 493021
/accept 9a3f7c21 493021
openssh-server 1:9.2p1-2+deb12u5 libssl3 3.0.15-1~deb12u1 1:2023c-5~deb12u1
Samsung_SSD_970_EVO_1TB_S5H9NX0M Win10Pro22H2x64 tmpaB3xK9qL
https://x.example/i?id=aB3xK9qLm2Zt https://x.example/i?thread=aB3xK9qLm2Zt""".split("\n")


class ByTheTool(unittest.TestCase):
    def hidden(self, text):
        got = redact.structural(text)
        self.assertNotIn(KEY, got, text)
        self.assertIn(redact.redacted(), got)
        return got

    def test_the_argument_that_is_a_key(self):
        for c in ARGUMENTS:
            with self.subTest(c):
                self.hidden(c.replace("{}", KEY))

    def test_what_arrives_through_standard_input(self):
        for c in STDIN:
            with self.subTest(c):
                self.hidden(c.replace("{}", KEY))

    def test_a_document_in_the_command(self):
        for c in HEREDOC:
            with self.subTest(c):
                self.assertTrue(self.hidden(c.format(KEY)).endswith("ls -la /srv"))

    def test_the_rest_of_the_command_is_kept(self):
        got = self.hidden(f"rabbitmqctl add_user bob {KEY} && systemctl restart nginx")
        self.assertTrue(got.startswith("rabbitmqctl add_user bob ") and got.endswith("&& systemctl restart nginx"), got)
        got = self.hidden(f"echo {KEY} | passwd bob; id")
        self.assertTrue(got.endswith("| passwd bob; id"), got)

    def test_a_key_after_a_real_line_break(self):
        for c in MANY_LINES:
            with self.subTest(c):
                self.hidden(c.replace("{}", KEY))
                got = redact.covered("uno\n" + c.replace("{}", KEY) + "\ndos\ntres\n")
                self.assertNotIn(KEY, got)
                self.assertTrue(got.startswith("uno\n") and "\ntres\n" in got, got)

    def test_a_command_inside_json_keeps_its_shape(self):
        for c in JSON:
            with self.subTest(c):
                got = self.hidden(c.replace("{}", KEY))
                self.assertEqual(json.loads(got).keys(), json.loads(c).keys())

    def test_a_long_text_is_quick(self):
        for t in ("it's mysql ", "mysql \"", "echo 'a\n' | ", "echo '"):
            t0 = time.perf_counter()
            redact.scrub(t * 5000)
            redact.covered(t * 5000)
            self.assertLess(time.perf_counter() - t0, 2, t)

    def test_a_command_without_a_key_is_left_alone(self):
        for c in PLAIN:
            self.assertEqual(redact.scrub_free(c), c)

    def test_the_quick_view_hides_the_same(self):
        for c in [x.replace("{}", KEY) for x in ARGUMENTS + STDIN] + [h.format(KEY) for h in HEREDOC]:
            with self.subTest(c):
                self.assertNotIn(KEY, redact.covered("uno\n" + c + "\ndos"))


class ByItsMix(unittest.TestCase):
    def test_a_short_key_without_a_name(self):
        for text in ("login failed, tried Zq7kLm2xPw9R from console", "worker: Zq7#pq2!mn4 rejected",
                     "clave=«» 'pQ4r!T8u$W2y&A6c^E0g*H3j~K5m?N9'", "tried aQ7_Zk4m_9TxB2w again"):
            self.assertIn(redact.redacted(), redact.scrub_free(text), text)
        for text in ("Samsung_SSD_970_EVO_1TB", "Intel_Xeon_E5_2680v4", "WD_BLACK_SN850X_2TB"):
            self.assertEqual(redact.scrub_free(text), text)

    def test_most_random_keys(self):
        rng = random.Random(5)
        for n in (12, 16, 24):
            words = ["".join(rng.choice(string.ascii_letters + string.digits) for _ in range(n)) for _ in range(500)]
            hidden = sum(redact.redacted() in redact.scrub_free(f"tried {w} again") for w in words)
            self.assertGreater(hidden, 400, n)

    def test_what_a_notice_has_to_say_is_kept(self):
        for text in READABLE:
            self.assertEqual(redact.scrub_free(text), text)


class EveryWayOut(unittest.TestCase):
    """El chat, un informe y una exportación pasan por lo mismo."""
    TEXT = f"sh -c 'echo {KEY} | passwd bob' · tried Zq7kLm2xPw9R"

    def clean(self, out):
        self.assertNotIn(KEY, str(out))
        self.assertIn("passwd bob", str(out))

    def test_a_report(self):
        it = report._item(next(iter(report.TODO)), "high", self.TEXT, self.TEXT, {"cmd": self.TEXT, "all": [self.TEXT]})
        for part in (it["title"], it["why"], it["evidence"]):
            self.clean(part)

    def test_an_export(self):
        self.clean(schema.clean(self.TEXT))

    def test_the_chat(self):
        sent = []
        with mock.patch.object(notify, "bot_token", lambda: "x"):
            telegram._reply({}, 1, self.TEXT, post=lambda url, payload, timeout=15: sent.append(payload) or {})
        self.clean(sent[0]["text"])


if __name__ == "__main__":
    unittest.main()
