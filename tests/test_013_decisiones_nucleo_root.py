"""0.1.3 · núcleos: un programa BPF que decide en el núcleo se ve, con su función y de quién es, en ESTE núcleo.

La CI lo corre como root en las mismas máquinas virtuales que test_0112_nucleo_carga_root (kernels.yml). Los dos programas contestan
siempre que sí y están en una función que casi nadie llama: preguntar el grupo de otro proceso.
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import platform  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "src"), HERE]

from arx.modules import baseline, bpflsm as b, hookmode, nethooks, ownprogs, rootcheck, tracehooks as th  # noqa: E402

YES = b.insn(0xB7) + b.insn(0x95)                  # r0 = 0; exit
TRACING = 26


def _ready() -> bool:
    return sys.platform.startswith("linux") and os.geteuid() == 0 and os.path.exists(b.BTF_PATH)


def said(text: str) -> None:
    print(f"núcleo {platform.release()}: {text}", file=sys.stderr, flush=True)


@unittest.skipUnless(_ready(), "root en Linux, con el BTF del núcleo")
class OnThisKernel(unittest.TestCase):
    def setUp(self):
        for where, clean in ((th._whose, {}), (th._funcs, {})):
            p = mock.patch.dict(where, clean, clear=True)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.dict(rootcheck._state, bpf_seen={}, bpf_told=set())
        p.start()
        self.addCleanup(p.stop)
        hookmode.mode()                     # donde se prueba, su programa queda puesto un rato: que ya esté al mirar
        self.fds = []
        self.addCleanup(lambda: b.close_fds(self.fds))

    def put(self, btf, func, name, kind=None, attach=None):
        """Los de esta prueba hacen de ajenos: no se apuntan como cargados por Arx."""
        with mock.patch.object(ownprogs, "loading", lambda: contextlib.nullcontext(lambda fd: None)):
            fd, _log = b.prog_load(YES, btf.find(btf.KIND_FUNC, func), name=name, prog_type=kind, attach_type=attach)
        self.fds.append(fd)
        self.fds.append(b.attach(fd))
        return self.fds[-1]

    def look(self):
        rootcheck.check_bpf(held=False)
        began = time.monotonic()
        th.scan(nethooks.link_infos(), ())
        self.took = time.monotonic() - began
        return {i.partition(" (")[0]: i for i in th.items()}

    def test_what_decides_is_seen_with_its_function_and_its_owner(self):
        before = self.look()
        said(f"deciden en el núcleo, además de Arx: {', '.join(sorted(before.values())) or 'ninguno'}")
        with open(b.BTF_PATH, "rb") as f:
            btf = b.BTF(f.read())
        self.put(btf, "security_task_getpgid", b"t_answers", TRACING, th.MODIFY_RETURN)
        link = self.put(btf, "bpf_lsm_task_getpgid", b"t_allows")
        self.put(btf, "security_task_getpgid", b"t_watches", TRACING, 24)
        after = self.look()
        said(f"{len(after)} en {self.took * 1000:.0f} ms, con el BTF y los descriptores: {', '.join(sorted(after.values()))}")
        where = "lsm " if hookmode.mode() == hookmode.LSM else "fmod_ret security_"
        allows = f"{where}task_getpgid · t_allows"
        want = {"fmod_ret security_task_getpgid · t_answers", allows}
        self.assertEqual(after.keys() - before.keys(), want)
        self.assertEqual([i for i in after.values() if i.endswith("(?)") and i.partition(" (")[0] in want], [])
        self.look()
        self.assertLess(self.took, 1.0)                       # lo que cuesta cada vuelta, ya conocidos
        with mock.patch.object(baseline, "update_items"):
            got = th.findings({th.SET: dict.fromkeys(before.values(), 1)})
        self.assertEqual([(f["sev"], len(f["target"]["hooks"])) for f in got], [("high", 2)])

        pin = f"/sys/fs/bpf/arx_test_{os.getpid()}"
        try:
            b.obj_pin(link, pin)
        except OSError as err:
            said(f"sin bpffs donde fijarlo: {err}")
            pin = ""
        b.close_fds(self.fds)
        self.fds.clear()
        th._whose.clear()
        try:
            left = self.look()
            self.assertEqual(left.keys() - before.keys(), {allows} if pin else set())
            if pin:
                self.assertIn(f"({pin}#", left[allows])
        finally:
            if pin:
                os.unlink(pin)


if __name__ == "__main__":
    unittest.main()
