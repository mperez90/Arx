"""0.1.2 · lim-red, L2-2: un túnel DNS lento (pocos nombres cada 5 min) y uno que rota de dominio.

La ventana de 5 min exigía ≥ 50 nombres distintos: un túnel que saca 2 KiB a lo largo de horas pasaba sin verse. Ahora
hay además una memoria larga (24 h, persistida) por cuenta y dominio registrable con un PRESUPUESTO DE INFORMACIÓN (los
bits de los nombres nuevos: longitud × entropía, como las cotas de Paxson et al., USENIX Security 2013), y otro por
cuenta para las etiquetas aleatorias repartidas entre dominios (la rotación)."""
import base64
import os
import random
import shutil
import socket
import struct
import sys
import tempfile
import unittest

os.environ["ARX_LANG"] = "es"
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

from arx.modules import dnstunnel  # noqa: E402

NOW = 1_765_400_000.0
UID = 1003


def _query(name: str, qtype: int = 1, qid: int = 7) -> bytes:
    q = b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0" + struct.pack("!HH", qtype, 1)
    dns = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q
    udp = struct.pack("!HHHH", 40000, 53, 8 + len(dns), 0) + dns
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, socket.inet_aton("10.0.0.4"),
                     socket.inet_aton("1.1.1.1"))
    return ip + udp


def _chunks(nbytes: int, rng: random.Random, size: int = 33) -> list[str]:
    """Lo que manda un túnel: los datos en base32, en etiquetas de ~53 caracteres."""
    data = bytes(rng.getrandbits(8) for _ in range(nbytes))
    out = []
    for i in range(0, len(data), size):
        out.append(base64.b32encode(data[i:i + size]).decode().rstrip("=").lower())
    return out


def reset(test):
    d = tempfile.mkdtemp()
    test.addCleanup(shutil.rmtree, d, True)
    env = {k: os.environ.get(k) for k in ("ARX_STATE_DIR", "ARX_CONFIG_DIR")}
    os.environ["ARX_STATE_DIR"] = os.path.join(d, "state")
    os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "config")

    def restore():
        for k, v in env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    test.addCleanup(restore)
    for m in (dnstunnel._pairs, dnstunnel._pending, dnstunnel._long):
        m.clear()
    dnstunnel._state.update(told={}, long_at=0.0)


class SlowTunnel(unittest.TestCase):
    def setUp(self):
        reset(self)

    def _slow(self, names, domain="t.example.com", hours=3.0, start=NOW, uid=UID):
        step = hours * 3600 / max(1, len(names))
        for i, label in enumerate(names):
            dnstunnel.note_query(uid, _query(f"{i}.{label}.{domain}"), start + i * step)

    def test_two_kib_over_three_hours_was_invisible_and_is_now_seen(self):
        names = _chunks(2048, random.Random(1))
        self._slow(names)
        end = NOW + 3 * 3600 + 60
        fast, _ = dnstunnel.judge(False, (), end)
        self.assertFalse([f for f in fast if not f.get("target", {}).get("long")])   # la ventana de 5 min no lo ve
        found = [f for f in fast if f.get("target", {}).get("long")]
        self.assertEqual(len(found), 1, fast)
        t = found[0]["target"]
        self.assertEqual(found[0]["kind"], "dns_tunnel")
        self.assertGreaterEqual(t["bits"], dnstunnel.LONG_MED_BITS)
        self.assertEqual(t["domain"], "example.com")

    def test_eight_kib_is_high(self):
        self._slow(_chunks(8192, random.Random(2)), hours=12)
        found = [f for f in dnstunnel.judge(False, (), NOW + 12 * 3600 + 60)[0] if f["target"].get("long")]
        self.assertEqual(found[0]["sev"], "high")

    def test_normal_hostnames_repeated_all_day_are_not(self):
        hosts = [f"{w}{i}" for w in ("www", "api", "cdn", "img", "static", "mail") for i in range(1, 8)]
        for k in range(2000):
            dnstunnel.note_query(UID, _query(f"{hosts[k % len(hosts)]}.example.com"), NOW + k * 40)
        self.assertEqual(dnstunnel.judge(False, (), NOW + 2000 * 40 + 60)[0], [])

    def test_a_repeated_random_name_counts_once(self):
        # el mismo nombre aleatorio (una distribución de CloudFront) consultado cada minuto todo el día: nada
        for k in range(1440):
            dnstunnel.note_query(UID, _query("d1a2b3c4e5f6g7.cloudfront.net"), NOW + k * 60)
        self.assertEqual(dnstunnel.judge(False, (), NOW + 1440 * 60 + 60)[0], [])

    def test_learned_while_the_baseline_matures_unless_loud(self):
        self._slow(_chunks(2048, random.Random(3)))
        found, learn = dnstunnel.judge(True, (), NOW + 3 * 3600 + 60)
        self.assertEqual(found, [])
        self.assertTrue(any(x.endswith("|example.com") for x in learn))

    def test_it_survives_a_restart(self):
        names = _chunks(2048, random.Random(4))
        self._slow(names[:40], hours=1.5)
        dnstunnel.save_long(NOW + 1.5 * 3600)
        dnstunnel._long.clear()
        dnstunnel.load_long(NOW + 1.5 * 3600 + 5)
        self._slow(names[40:], hours=1.5, start=NOW + 1.5 * 3600 + 10)
        found = [f for f in dnstunnel.judge(False, (), NOW + 3 * 3600 + 120)[0] if f["target"].get("long")]
        self.assertEqual(len(found), 1)
        mode = os.stat(dnstunnel._long_path()).st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_memory_and_file_are_bounded(self):
        rng = random.Random(5)
        for d in range(dnstunnel.LONG_PAIRS_MAX + 50):
            dnstunnel.note_query(UID, _query(f"{_chunks(20, rng)[0]}.d{d}.example{d}.org"), NOW + d)
        self.assertLessEqual(len(dnstunnel._long), dnstunnel.LONG_PAIRS_MAX)
        dnstunnel.save_long(NOW + 3600)
        self.assertLess(os.path.getsize(dnstunnel._long_path()), 600_000)


class RotatingTunnel(unittest.TestCase):
    def setUp(self):
        reset(self)

    def test_random_labels_spread_over_several_domains(self):
        rng = random.Random(6)
        domains = [f"cdn-{i}.example{i}.net" for i in range(12)]   # ~30 nombres por dominio: ninguno llega solo
        names = _chunks(12000, rng)
        for i, label in enumerate(names):
            d = domains[i % len(domains)]
            dnstunnel.note_query(UID, _query(f"{label}.{d}"), NOW + i * 30)
        found = [f for f in dnstunnel.judge(False, (), NOW + len(names) * 30 + 60)[0]
                 if f["target"].get("rotating")]
        self.assertEqual(len(found), 1, found)
        self.assertGreaterEqual(len(found[0]["target"]["domains"]), 3)

    def test_a_mail_server_looking_up_spam_domains_is_not_rotation(self):
        rng = random.Random(7)
        for i, label in enumerate(_chunks(12000, rng)):
            dnstunnel.note_query(UID, _query(f"{label[:20]}.spam{i}.biz"), NOW + i * 30, quiet=True)
        self.assertEqual([f for f in dnstunnel.judge(False, (), NOW + 50000)[0] if f["target"].get("rotating")], [])


if __name__ == "__main__":
    unittest.main()
