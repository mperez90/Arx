"""0.1.2 · cada programa BPF que ensambla Arx pasa el análisis de flujo del verificador: ninguna instrucción
inalcanzable, ningún salto fuera del programa ni al medio de una instrucción doble, y nada que caiga por el final.

El verificador rechaza el programa ENTERO por una sola instrucción inalcanzable («unreachable insn N»): así quedaron
sin cargar memexec y mmapx en los núcleos donde su variante dormible no carga (sin bpf_ima_file_hash, 5.11-5.17), porque
la excepción de runc por inodo dejaba un bloque al que nada saltaba. Esta prueba recorre el grafo de saltos de lo
ensamblado (como check_cfg del núcleo) para cada programa de kguard, kshield, bpflsm, kbrake, modguard y bindtrace,
en todas sus variantes (dormible o no, con y sin los mapas y desplazamientos opcionales, sin BTF de la tarea).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import struct  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import bindtrace, bpflsm, doctor, kbrake, kguard, kshield, modguard, selfprotect  # noqa: E402
from test_0112_lim_kernel import FDS, OFF  # noqa: E402


def cfg_problems(code: bytes) -> list[str]:
    """Lo que check_cfg del núcleo rechazaría: instrucciones inalcanzables desde la 0, saltos fuera del programa o al
    segundo hueco de un ld_imm64, y un camino que sigue más allá de la última instrucción."""
    if len(code) % 8:
        return ["longitud no múltiplo de 8"]
    n = len(code) // 8
    succ: dict[int, list[int]] = {}
    i = 0
    while i < n:
        op = code[8 * i]
        off = struct.unpack_from("<h", code, 8 * i + 2)[0]
        imm = struct.unpack_from("<i", code, 8 * i + 4)[0]
        cls = op & 0x07
        if op == 0x18:                                   # ld_imm64: dos huecos
            succ[i] = [i + 2]
            i += 2
            continue
        if cls in (0x05, 0x06):                          # JMP, JMP32
            if op == 0x95:                               # exit
                succ[i] = []
            elif op == 0x85:                             # call (bpf a bpf si src = 1)
                succ[i] = [i + 1] + ([i + 1 + imm] if code[8 * i + 1] >> 4 == 1 else [])
            elif op == 0x05:                             # ja
                succ[i] = [i + 1 + off]
            elif op == 0x06:                             # gotol (ja de 32 bits)
                succ[i] = [i + 1 + imm]
            else:
                succ[i] = [i + 1, i + 1 + off]
        else:
            succ[i] = [i + 1]
        i += 1
    out = []
    for at, targets in succ.items():
        for t in targets:
            if t == n:
                out.append(f"insn {at}: sigue más allá del final")
            elif t not in succ:
                out.append(f"insn {at}: salta a {t}, fuera del programa o dentro de un ld_imm64")
    seen, todo = set(), [0]
    while todo:
        x = todo.pop()
        if x in seen or x not in succ:
            continue
        seen.add(x)
        todo.extend(succ[x])
    out += [f"insn {x} inalcanzable" for x in sorted(set(succ) - seen)]
    return out


class AnyOff(dict):
    """Desplazamientos de mentira: cualquiera que se pida existe (así se ensamblan TODAS las ramas opcionales)."""

    def __missing__(self, key):
        return 8

    def get(self, key, default=None):
        return self[key]


class AnyFds(dict):
    """Mapas de mentira: cualquiera que se pida existe."""

    def __missing__(self, key):
        return 7

    def __contains__(self, key):
        return True

    def get(self, key, default=None):
        return self[key]


FULL_OFF = AnyOff(OFF)
# Los mapas de kshield (ShieldMaps) se crean todos a la vez o el escudo no carga: lo opcional de verdad son los de kguard
# (credexp sin linaje, fcaps sin ctime) y, para los ganchos que no son del escudo, también los del escudo.
SHIELD_MAPS = ("exempt", "hashes", "anon_ok", "swapdevs", "arxcg", "agents", "suid_ok", "suid_aux")
BARE = {k: v for k, v in FDS.items() if k not in SHIELD_MAPS + ("credexp", "fcaps", "pending")}
BARE_SHIELD = {k: v for k, v in FDS.items() if k not in ("credexp", "fcaps", "pending")}


class Analyzer(unittest.TestCase):
    """El propio análisis: lo que el verificador rechaza, aquí también."""

    def test_finds_unreachable_code(self):
        code = bpflsm.assemble([bpflsm.mov_imm(0, 0), bpflsm.exit_(), bpflsm.mov_imm(0, 1), bpflsm.exit_()])
        self.assertEqual(cfg_problems(code), ["insn 2 inalcanzable", "insn 3 inalcanzable"])

    def test_finds_a_fall_off_the_end(self):
        self.assertIn("insn 0: sigue más allá del final", cfg_problems(bpflsm.mov_imm(0, 0)))

    def test_finds_a_jump_into_a_double_instruction(self):
        code = bpflsm.insn(0x05, 0, 0, 1) + bpflsm.ld_map_fd(1, 3) + bpflsm.exit_()
        self.assertTrue(any("dentro de un ld_imm64" in p for p in cfg_problems(code)))

    def test_clean_program(self):
        code = bpflsm.assemble([("jeq_imm", 1, 0, "a"), bpflsm.mov_imm(0, 1), "a", bpflsm.exit_()])
        self.assertEqual(cfg_problems(code), [])


class EveryProgram(unittest.TestCase):
    def check(self, what: str, code: bytes):
        self.assertEqual(cfg_problems(code), [], what)

    def test_kguard_and_shield_hooks_all_variants(self):
        for hook in kguard.HOOKS:
            bare = BARE_SHIELD if hook in kshield.FILTERS else BARE
            if hook == "credexec":        # solo carga con el linaje (kguard: «needs the lineage tracepoints»)
                bare = {**BARE_SHIELD, "credexp": FDS["credexp"], "shield_state": FDS["shield_state"]}
            for off_name, off in (("off", OFF), ("todo", FULL_OFF)):
                for fds_name, fds in (("mapas", FDS), ("sin opcionales", bare)):
                    for sleepable in (True, False):
                        for task_btf in (True, False):
                            self.check(f"{hook} {off_name} {fds_name} dormible={sleepable} btf={task_btf}",
                                       kguard.program(hook, off, {**fds, "_sleepable": sleepable}, task_btf))
        self.check("setgroups fentry", kguard.program("setgroups", OFF, {**FDS, "_fentry": True}))

    def test_shield_filters_by_name(self):
        """Todos los FILTERS de kshield (los que kguard envuelve), uno a uno."""
        self.assertTrue(set(kshield.FILTERS) <= set(kguard.HOOKS))
        for hook in kshield.FILTERS:
            for sleepable in (True, False):
                self.check(f"{hook} dormible={sleepable}", kguard.program(hook, OFF, {**FDS, "_sleepable": sleepable}))

    def test_runtime_exception_without_hash_has_no_dead_block(self):
        """El caso que se escapó: sin dormir (o sin `hashes`) y con la excepción por inodo para quien administra."""
        for hook in kshield.SLEEPABLE:
            for fds in ({**FDS, "_sleepable": False}, {k: v for k, v in FDS.items() if k != "hashes"}):
                self.check(hook, kguard.program(hook, OFF, fds))

    def test_shield_trackers_and_lineage(self):
        for build in (kshield.fork_program, kshield.exit_program, kshield.exec_program):   # el linaje: con sus mapas
            for off in (OFF, FULL_OFF):
                self.check(build.__name__, build(off, FDS))
        for build in (kshield.track_exec_program, kshield.track_setuid_program, kshield.agent_mark_program):
            for off in (OFF, FULL_OFF, {**OFF, "bprm_executable": 48}):
                for fds in (FDS, {**BARE_SHIELD, "credexp": FDS["credexp"]}):   # los rastreadores llevan credexp
                    self.check(build.__name__, build(off, fds))
        for fds in (FDS, BARE_SHIELD):
            self.check("agent_free", kshield.agent_free_program(fds))
            self.check("track_commit", kshield.track_commit_program({**fds, "credexp": 9, "pending": 10}))
        for name, (_func, kind, arg) in kshield.VALUABLE_HOOKS.items():
            for fds in ({"vtrees": 3, "vstate": 4, "vcount": 5, "vbraked": 6, "arxcg": 7, "exempt": 8},
                        {"vtrees": 3, "vstate": 4, "vcount": 5, "vbraked": 6, "arxcg": 7}):
                self.check(name, kshield.valuable_program(FULL_OFF, fds, kind, arg))
        for dirs in ((0,), (0, 2), None):
            self.check(f"pin_guard {dirs}", kshield.pin_guard_program(FULL_OFF, AnyFds(FDS), dirs))

    def test_bpflsm_programs(self):
        off = AnyOff()
        m = AnyFds()
        self.check("gate tmpfs", bpflsm.program(off, 3, 4, 5))
        for build in (bpflsm.cgfile_program, bpflsm.mkdir_program):
            self.check(build.__name__, build(off, 3, 4, 5, 6))
        self.check("arxfile", bpflsm.arxfile_program(off, 3, 4, 5))
        for exes in (None, 7):
            self.check(f"devfile exes={exes}", bpflsm.devfile_program(off, 3, 4, 5, 6, exes))
        for build in (bpflsm.kill_program, bpflsm.ptrace_program):
            self.check(build.__name__, build(off, 3, 4, 5))
        for _hook, _link, build, _name in bpflsm.SEC_PROGRAMS:
            self.check(build.__name__, build(off, m))

    def test_kbrake_modguard_bindtrace(self):
        off = AnyOff({"hooks": AnyOff(), "arg": AnyOff()})
        for hook in kbrake.HOOKS:
            try:
                code = kbrake.program(hook, off, 3, 4, 5, 6)
            except (KeyError, TypeError):
                continue
            self.check(f"kbrake {hook}", code)
        for hook in ("read", "load"):
            self.check(f"modguard {hook}", modguard.load_program(hook, off, 3, 4))
        self.check("modguard bpf", modguard.bpf_program(off, 3, 4, 5))
        self.check("modguard bpf con cargas", modguard.bpf_program(off, 3, 4, 5, 6, AnyFds(), 7, 8))
        self.check("bindtrace", bindtrace.program(off, 3))


class NotSilent(unittest.TestCase):
    """Un programa del escudo que no carga se dice en `arx doctor` (y ya en `arx protect modules status`, en el hallazgo
    kernel_shield_degraded cada 5 min y en el latido del testigo), con el motivo que dio el núcleo."""

    def doc(self, st):
        from arx import i18n
        i18n.set_lang("en")
        self.addCleanup(i18n.set_lang, "es")
        with mock.patch.object(selfprotect, "ask_gate", return_value=st):
            return doctor.check_kshield({})

    def test_a_program_the_verifier_refused_is_a_warning_with_its_reason(self):
        st = {"kcover": ["setuid", "memopen"], "kcover_missing": {"memexec": "[Errno 22] Invalid argument: unreachable "
                                                                             "insn 66"},
              "lineage": ["fork"], "shield_verified": {"ok": 14, "total": 14, "bad": [], "canary": True}}
        c = self.doc(st)
        self.assertEqual(c["status"], doctor.WARN)
        self.assertIn("memexec", c["detail"])
        self.assertIn("unreachable insn 66", c["detail"])
        self.assertIn("arx protect modules status", c["fix"])

    def test_a_link_that_is_no_longer_its_own_too(self):
        st = {"kcover": ["setuid"], "kcover_missing": {}, "lineage": ["fork"],
              "shield_verified": {"ok": 13, "total": 14, "bad": ["mmapx"], "canary": True}}
        c = self.doc(st)
        self.assertEqual(c["status"], doctor.WARN)
        self.assertIn("mmapx", c["detail"])

    def test_complete_shield_is_ok(self):
        st = {"kcover": ["setuid", "memexec", "mmapx"], "kcover_missing": {}, "lineage": ["fork"],
              "shield_verified": {"ok": 16, "total": 16, "bad": [], "canary": True}}
        c = self.doc(st)
        self.assertEqual(c["status"], doctor.OK)
        self.assertIn("16/16", c["detail"])

    def test_gate_silent_or_shield_off_is_not_a_false_alarm(self):
        self.assertEqual(self.doc(None)["status"], doctor.OK)
        c = self.doc({"kcover": None, "kcover_why": "the bpf LSM is not active"})
        self.assertEqual(c["status"], doctor.OK)
        self.assertIn("bpf LSM", c["detail"])


if __name__ == "__main__":
    unittest.main()
