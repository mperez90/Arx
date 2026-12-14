"""0.1.2 · robustez · revisión G1 con el kernel de verdad: volver a suscribirse a NFLOG deja el grupo escuchado.

Solo como root en Linux con NFLOG (una VM o un contenedor --privileged desechable: ARX_TESTS_AS_ROOT=1); en la suite
normal se salta. Se corrió así:
  docker run --rm --privileged -v "$PWD":/src:ro python:3.12-slim sh -c \
      'cp -r /src /w && cd /w && ARX_TESTS_AS_ROOT=1 python3 -m unittest tests.test_0112_robustez_nflog_root -v'
"""
import os

os.environ["ARX_LANG"] = "es"

import errno  # noqa: E402
import shutil  # noqa: E402
import socket  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import dnswatch, netnew  # noqa: E402


def _nflog_available() -> bool:
    if not (sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0):
        return False
    try:
        s = dnswatch._subscribe()
    except OSError:
        return False
    s.close()
    return True


def _held(group: int) -> bool:
    """¿Tiene alguien el grupo? Un socket nuevo pide BIND con ACK: EPERM = ya lo tiene otro."""
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, dnswatch.NETLINK_NETFILTER)
    s.bind((0, 0))
    try:
        dnswatch._config(s, socket.AF_UNSPEC, group,
                         dnswatch._attr(dnswatch.NFULA_CFG_CMD, struct.pack("=B", dnswatch.CMD_BIND)), ack=True)
        return False
    except OSError as e:
        return e.errno == errno.EPERM
    finally:
        s.close()


@unittest.skipUnless(_nflog_available(), "necesita root en Linux con NFLOG")
class RealKernel(unittest.TestCase):
    def test_g1_a_second_subscription_with_the_old_one_open_is_refused_loudly(self):
        """Antes: sin ACK, el segundo enlace fallaba (EPERM) sin que nadie lo leyera."""
        for mod, group in ((dnswatch, dnswatch.GROUP), (netnew, netnew.GROUP)):
            a = mod._subscribe()
            try:
                with self.assertRaises(OSError) as cm:
                    mod._subscribe()
                self.assertEqual(cm.exception.errno, errno.EPERM)
            finally:
                a.close()

    def test_g1_resubscribing_leaves_the_group_listened(self):
        """Antes: tras recrear el socket, al cerrarse el viejo el grupo quedaba libre (sordo) y la salud decía ok."""
        for mod, group in ((dnswatch, dnswatch.GROUP), (netnew, netnew.GROUP)):
            a = mod._subscribe()
            self.assertTrue(_held(group))
            b = mod._resubscribe(a)
            try:
                self.assertIsNotNone(b)
                self.assertTrue(_held(group))
                self.assertFalse(mod._state.get("deaf"))
            finally:
                if b is not None:
                    b.close()
            self.assertFalse(_held(group))

    def test_g1_a_refused_subscription_is_deaf_and_vitals_sees_it(self):
        from arx.modules import vitals
        holder = dnswatch._subscribe()          # otro (el hilo viejo, colgado) aún tiene el grupo
        try:
            self.assertIsNone(dnswatch._resubscribe(None))
            self.assertTrue(dnswatch._state["deaf"])
            vitals.reset()
            vitals.register_sensor("dns", lambda: {**dnswatch.health(), "alive": True, "deaf": True},
                                   lambda: False)
            vitals.check_sensors(now=10.0)
            self.assertNotEqual(vitals.sensors_status()["dns"]["state"], "ok")
        finally:
            holder.close()
            dnswatch._state["deaf"] = False
            vitals.reset()


    def test_gn1_the_receive_buffer_is_big_before_the_group_is_bound(self):
        for mod, want in ((dnswatch, dnswatch.RCVBUF), (netnew, 1024 * 1024)):
            s_ = mod._subscribe()
            try:   # el kernel informa el doble de lo pedido (su contabilidad)
                self.assertGreaterEqual(s_.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF), want)
            finally:
                s_.close()

    @unittest.skipUnless(shutil.which("nft"), "necesita nft para generar tráfico NFLOG")
    def test_gn1_subscribing_during_a_dns_flood_never_fails(self):
        """Verificación G-N1: con una inundación de DNS registrada en el grupo 7 fallaban 1 de 60 suscripciones (lotes
        normales) y 42 de 60 con un mensaje por paquete: el ENOBUFS durante la espera del ACK se tomaba por fallo."""
        import subprocess
        import threading
        import time
        rules = ("table inet arxtest {\n chain o {\n type filter hook output priority 0;\n"
                 f" udp dport 53 log group {dnswatch.GROUP}\n }}\n}}\n")
        subprocess.run(["nft", "-f", "-"], input=rules, text=True, check=True)
        self.addCleanup(subprocess.run, ["nft", "delete", "table", "inet", "arxtest"], capture_output=True)
        stop = threading.Event()

        def flood():
            q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
                while not stop.is_set():
                    for _ in range(200):
                        u.sendto(q, ("127.0.0.1", 53))
        threads = [threading.Thread(target=flood, daemon=True) for _ in range(8)]
        for t in threads:
            t.start()
        self.addCleanup(stop.set)
        time.sleep(0.5)
        fails = []
        for _ in range(60):
            try:
                dnswatch._subscribe().close()
            except OSError as e:
                fails.append(repr(e)[:80])
        stop.set()
        self.assertEqual(fails, [])


if __name__ == "__main__":
    unittest.main()
