"""0.1.2 · ningún programa BPF de Arx usa un puntero que el verificador puede dar por nulo sin mirarlo antes.

Linux 6.17 (y el estable 6.12.119) marcó dentry->d_inode como «trusted_or_null»: desde un dentry de confianza (el
argumento de un gancho LSM), cada carga de d_inode es un puntero que puede ser nulo, con su propia identidad, y leer de
él o sumarle sin compararlo con 0 hace que el verificador rechace el programa ENTERO (EACCES, «invalid mem access
'trusted_ptr_or_null_'»). Así dejó de cargar el freno de los árboles valiosos en Debian 13 al día: una segunda carga de
d_inode tras otra ya mirada. La lista crece con cada versión (vm_area_struct->vm_file y ->vm_mm, linux_binprm->mm y
socket->sk en 7.x; mm_struct->exe_file, ->owner y sk_buff->sk desde antes) y lo que hoy es «de confianza y nunca nulo»
(linux_binprm->file, file->f_inode, task_struct->group_leader, ->real_parent, ->cgroups...) fue lo mismo que d_inode antes
de cambiar. Esta prueba exige a TODOS los programas de Arx, en todas sus variantes (el barrido de test_0112_bpf_alcance),
que cada carga de uno de esos campos se compare con 0 antes de usarla: un análisis de flujo, como el del verificador,
que sigue el puntero por copias y por la pila. Los desplazamientos de esos campos son centinelas para reconocer sus
cargas; los demás, los de siempre.

Un programa nuevo (o una variante nueva de uno que ya está):
  1. Su constructor, en sweep() de tests/test_0112_bpf_alcance.py: una línea run("qué", lambda: constructor(...)) por
     variante (con AnyOff(extra) como desplazamientos, para que lleven los centinelas, y AnyFds() como mapas). Si falta,
     falla test_every_program_is_in_the_sweep, que busca en src/arx/modules cada función que llama a assemble.
  2. Si lee uno de los campos de KERNEL_FIELDS con un nombre de desplazamiento nuevo (como «vma_file» o «sock_sk» en
     kshield), ese nombre en NULLABLE; si el desplazamiento pasa antes por una variable, en VIA_VARIABLE. Si falta, falla
     test_every_name_of_such_a_field_is_watched.
  3. Lo que diga esta prueba se arregla en el programa: tras cargar el campo, ("jeq_imm", reg, 0, <etiqueta>) antes de
     leer de él, sumarle, compararlo o pasárselo a una llamada (cada carga, aunque otra del mismo campo ya se mirara). La
     etiqueta es la que da lo mismo que daba antes leer a través de ese nulo (una lectura a través de NULL da 0): no un
     «allow» en un camino que negaba. En esa rama el registro no vale 0 para todos los núcleos: uno que no da el campo
     por anulable lo deja como un puntero. Si se usa después (cuentas, comparación, una llamada), se le pone el valor a
     mano: ("jeq_imm", r, 0, "x") … "x", mov_imm(r, 0). La prueba mira las dos formas de verlo.
  4. Si el núcleo añade un campo a sus listas (BTF_TYPE_SAFE_*_OR_NULL de kernel/bpf/verifier.c), a KERNEL_FIELDS.
  5. Si el programa llama a una función del núcleo que no está en HELPER_ARGS (o a un kfunc que no está en KFUNC_ARGS),
     con cuántos argumentos y cuáles aceptan cualquier valor (como el puntero que lee probe_read_kernel).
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

from arx.modules import bpflsm, kshield  # noqa: E402
from test_0112_bpf_alcance import sweep  # noqa: E402

# Los campos que el verificador marca en sus listas (BTF_TYPE_SAFE_TRUSTED, _TRUSTED_OR_NULL, _RCU, _RCU_OR_NULL de
# kernel/bpf/verifier.c, en 6.12.122, 7.4 y bpf-next) o que llevan __rcu en el núcleo, por el nombre que les da Arx en
# sus desplazamientos. Con el BTF de un núcleo que lleva las etiquetas de tipo, un campo __rcu leído desde un puntero de
# confianza es MEM_RCU | PTR_MAYBE_NULL.
NULLABLE = {
    "d_inode": "dentry->d_inode",                 # trusted_or_null desde 6.17 / 6.12.119
    "vm_file": "vm_area_struct->vm_file",         # trusted_or_null en 7.x
    "vma_file": "vm_area_struct->vm_file",
    "sock_sk": "socket->sk",                      # trusted_or_null
    "bprm_file": "linux_binprm->file",            # trusted
    "exe_file": "mm_struct->exe_file",            # rcu_or_null
    "mm": "task_struct->mm",                      # nulo en los hilos del núcleo
    "file": "linux_binprm->file",                 # trusted
    "f_inode": "file->f_inode",                   # trusted
    "group_leader": "task_struct->group_leader",  # rcu
    "real_parent": "task_struct->real_parent",    # rcu, __rcu
    "task_cred": "task_struct->cred",             # __rcu
    "real_cred": "task_struct->real_cred",        # __rcu
    "cred": "task_struct->cred",                  # __rcu
    "cgroups": "task_struct->cgroups",            # rcu, __rcu
    "dfl_cgrp": "css_set->dfl_cgrp",              # rcu
    "kn": "cgroup->kn",                           # rcu
    "cg_kn": "cgroup->kn",                        # rcu
}
BASE = 0x4000      # los centinelas: múltiplos de 8 que ningún desplazamiento de las pruebas usa
SENTINELS = {k: BASE + 8 * i for i, k in enumerate(NULLABLE)}
WATCH = {v: NULLABLE[k] for k, v in SENTINELS.items()}
# Las funciones del núcleo que llaman los programas de Arx: {id de bpf_func_id: (argumentos, los que aceptan cualquier
# valor)}. Un puntero que puede ser nulo en otro argumento lo rechaza el verificador (o el helper lo usa).
HELPER_ARGS = {
    1: (2, ()), 2: (4, ()), 3: (2, ()), 4: (3, (3,)), 5: (0, ()), 14: (0, ()), 15: (0, ()), 16: (2, ()), 35: (0, ()),
    46: (1, ()), 80: (0, ()), 95: (1, ()), 101: (4, ()), 103: (3, ()), 104: (3, ()), 109: (1, ()), 112: (3, (3,)),
    113: (3, (3,)), 114: (3, (3,)), 115: (3, (3,)), 117: (1, ()), 123: (1, ()), 125: (0, ()), 130: (4, ()), 156: (4, (3,)), 158: (0, ()), 164: (4, ()), 175: (1, ()),
    145: (4, ()), 147: (3, ()), 193: (3, ()), 26: (4, ()), 79: (1, ()), 127: (3, ()), 134: (2, ()),
    131: (3, ()), 132: (2, ()), 148: (3, (3,)), 191: (5, (3,)),
}
KF_RDONLY_CAST = 0x5F00   # el id (de mentira) de bpf_rdonly_cast en el barrido: su primer argumento, cualquiera
KFUNC_ARGS = {KF_RDONLY_CAST: (2, (1,))}
EXTRA = {**SENTINELS, "kf_rdonly_cast": KF_RDONLY_CAST}


def null_problems(code: bytes, watch: dict[int, str] = WATCH) -> list[str]:
    """Cada uso de un puntero cargado de un campo de `watch` (desplazamiento → nombre) antes de compararlo con 0: leer o
    escribir a través de él, sumarle, compararlo con otra cosa o devolverlo. El puntero se sigue por copias (mov) y por
    la pila (un derrame de 8 bytes). Pasárselo a una llamada, salvo en un argumento que acepta cualquier valor
    (HELPER_ARGS, KFUNC_ARGS), también cuenta; después, r0-r5 quedan sin nada que seguir.
    La comparación con 0 lo da por mirado en la rama de «no es nulo», a él y a todas sus copias (mark_ptr_or_null_regs).
    En la rama de «es nulo», un núcleo que lo marca anulable lo hace 0, pero uno que no (el campo de confianza de hoy,
    o el de antes de 6.17) lo deja como un puntero: ahí no se puede leer a través de él (en el primero es un 0) ni
    hacer cuentas con él, compararlo con otra cosa que 0, pasarlo a una llamada o devolverlo (en el segundo es un
    puntero: «pointer arithmetic prohibited»). Lo que siga en esa rama tiene que poner el valor que quiera (mov r, 0).
    Se recorre desde la 0, desde cada llamada de vuelta (ld_imm64 con BPF_PSEUDO_FUNC) y cada subrutina; lo que quede
    sin recorrer, se dice."""
    n = len(code) // 8
    ins = [struct.unpack_from("<BBhi", code, 8 * i) for i in range(n)]
    out: set[str] = set()
    seen: set = set()
    todo = [(0, frozenset())]
    todo += [(i + 1 + ins[i][3], frozenset()) for i in range(n)
             if ins[i][0] == 0x18 and ins[i][1] >> 4 == 4]               # las llamadas de vuelta (for_each_map_elem)
    while todo:
        pc, st = todo.pop()
        if pc >= n or (pc, st) in seen:
            continue
        seen.add((pc, st))
        op, regs, off, imm = ins[pc]
        dst, src = regs & 0x0F, regs >> 4
        cls, m = op & 0x07, dict(st)
        nxt = [(pc + 1, None)]

        def held(r):
            return ("r", r) in m

        def say(what, r):
            at, field, kind = m[("r", r)]
            if kind == "maybe":
                out.add(f"insn {pc}: {what} r{r}, que puede ser nulo ({field}, cargado en la insn {at}), sin mirarlo "
                        "antes")
            else:
                out.add(f"insn {pc}: {what} r{r} en la rama en que {field} (cargado en la insn {at}) es nulo: para un "
                        "núcleo que no lo da por anulable sigue siendo un puntero (ponle el valor: mov r, 0)")

        if op == 0x18:                                             # ld_imm64
            m.pop(("r", dst), None)
            nxt = [(pc + 2, None)]
        elif cls == 0x01:                                          # LDX
            if held(src):
                say("lee de", src)
            dw = op & 0x18 == 0x18
            got = m.get(("s", off)) if src == 10 and dw else None
            m.pop(("r", dst), None)
            if got:
                m[("r", dst)] = got
            elif src != 10 and dw and off in watch and not held(src):
                m[("r", dst)] = (pc, watch[off], "maybe")
        elif cls in (0x02, 0x03):                                  # ST, STX
            if held(dst):
                say("escribe en", dst)
            if dst == 10:
                spilled = m.get(("r", src)) if cls == 0x03 and op & 0xE0 == 0x60 and op & 0x18 == 0x18 else None
                m.pop(("s", off), None)
                if spilled:
                    m[("s", off)] = spilled
        elif cls in (0x04, 0x07):                                  # ALU, ALU64
            x = op & 0x08
            if op & 0xF0 == 0xB0:                                  # mov
                got = m.get(("r", src)) if x and cls == 0x07 and off == 0 else None
                if x and not got and held(src):
                    say("copia a medias", src)
                m.pop(("r", dst), None)
                if got:
                    m[("r", dst)] = got
            else:
                if held(dst):
                    say("hace cuentas con", dst)
                if x and held(src):
                    say("hace cuentas con", src)
                m.pop(("r", dst), None)
        elif cls in (0x05, 0x06):                                  # JMP, JMP32
            jop, x = op & 0xF0, op & 0x08
            if op == 0x95:                                         # exit
                if held(0):
                    say("devuelve", 0)
                nxt = []
            elif op == 0x85:                                       # call (bpf a bpf: su cuerpo, aparte)
                if src == 1:
                    todo.append((pc + 1 + imm, frozenset()))
                    nargs, anything = 5, ()
                elif src == 2:
                    nargs, anything = KFUNC_ARGS.get(imm, (5, ()))
                    if imm not in KFUNC_ARGS:
                        out.add(f"insn {pc}: el kfunc {imm} no está en KFUNC_ARGS")
                else:
                    nargs, anything = HELPER_ARGS.get(imm, (5, ()))
                    if imm not in HELPER_ARGS:
                        out.add(f"insn {pc}: la función {imm} del núcleo no está en HELPER_ARGS")
                for r in range(1, nargs + 1):
                    if held(r) and r not in anything:
                        say("se lo pasa a una llamada en", r)
                for r in range(6):
                    m.pop(("r", r), None)
            elif op == 0x05:
                nxt = [(pc + 1 + off, None)]
            elif op == 0x06 and jop == 0x00:                       # gotol
                nxt = [(pc + 1 + imm, None)]
            elif cls == 0x05 and not x and imm == 0 and jop in (0x10, 0x50) and held(dst):
                ident = m[("r", dst)][:2]
                ok = {k: v for k, v in m.items() if v[:2] != ident}                       # mirado: no es nulo
                null = {**ok, **{k: (*v[:2], "null") for k, v in m.items() if v[:2] == ident}}
                taken, fall = (null, ok) if jop == 0x10 else (ok, null)
                nxt = [(pc + 1, fall), (pc + 1 + off, taken)]
            else:
                if held(dst):
                    say("compara", dst)
                if x and held(src):
                    say("compara", src)
                nxt = [(pc + 1, None), (pc + 1 + off, None)]
        after = frozenset(m.items())
        todo.extend((t, after if s is None else frozenset(s.items())) for t, s in nxt)
    walked, i = {pc for pc, _st in seen}, 0
    while i < n:                                                   # lo que no se recorrió no se calla
        if i not in walked:
            out.add(f"insn {i}: sin recorrer")
        i += 2 if ins[i][0] == 0x18 else 1
    return sorted(out)


def check(code: bytes) -> list[str]:
    return null_problems(code)


class Analyzer(unittest.TestCase):
    """El propio análisis: lo que el verificador rechaza con un trusted_ptr_or_null, aquí también."""

    D = SENTINELS["d_inode"]

    def code(self, *parts):
        return bpflsm.assemble([*parts, bpflsm.mov_imm(0, 0), bpflsm.exit_()])

    def test_a_load_used_before_the_check(self):
        p = null_problems(self.code(bpflsm.ldx_dw(1, 7, self.D), bpflsm.ldx_dw(2, 1, 64)))
        self.assertEqual(len(p), 1)
        self.assertIn("lee de r1", p[0])
        self.assertIn("dentry->d_inode", p[0])

    def test_checked_first_is_clean(self):
        self.assertEqual(null_problems(self.code(bpflsm.ldx_dw(1, 7, self.D), ("jeq_imm", 1, 0, "out"),
                                                 bpflsm.ldx_dw(2, 1, 64), "out")), [])
        self.assertEqual(null_problems(self.code(bpflsm.ldx_dw(1, 7, self.D), ("jne_imm", 1, 0, "use"),
                                                 ("ja", "out"), "use", bpflsm.ldx_dw(2, 1, 64), "out")), [])

    def test_a_second_load_needs_its_own_check(self):
        """Lo que rechazó 6.12.122: la recarga de d_inode es otro puntero; mirar el primero no vale."""
        p = null_problems(self.code(bpflsm.ldx_dw(1, 7, self.D), ("jeq_imm", 1, 0, "out"), bpflsm.ldx_dw(2, 1, 64),
                                    bpflsm.ldx_dw(1, 7, self.D), bpflsm.ldx_dw(2, 1, 64), "out"))
        self.assertEqual(len(p), 1)
        self.assertIn("insn 3", p[0])

    def test_copies_and_spills_are_followed(self):
        self.assertTrue(null_problems(self.code(bpflsm.ldx_dw(1, 7, self.D), bpflsm.mov_reg(3, 1),
                                                bpflsm.ldx_dw(2, 3, 64))))
        self.assertTrue(null_problems(self.code(bpflsm.ldx_dw(1, 7, self.D), bpflsm.stx_dw(10, 1, -8),
                                                bpflsm.ldx_dw(4, 10, -8), bpflsm.ldx_dw(2, 4, 64))))
        # mirar la copia vale para el original
        self.assertEqual(null_problems(self.code(bpflsm.ldx_dw(1, 7, self.D), bpflsm.mov_reg(3, 1),
                                                 ("jeq_imm", 3, 0, "out"), bpflsm.ldx_dw(2, 1, 64), "out")), [])

    def test_arithmetic_and_comparisons_count(self):
        self.assertIn("hace cuentas", null_problems(self.code(bpflsm.ldx_dw(3, 7, self.D), bpflsm.add_imm(3, 8)))[0])
        self.assertIn("compara", null_problems(self.code(bpflsm.ldx_dw(3, 7, self.D), ("jeq_reg", 3, 7, "x"),
                                                         "x"))[0])

    def test_a_call_or_an_overwrite_ends_it(self):
        # r0 tras la llamada es lo que devuelve el helper, no el d_inode de antes
        self.assertEqual(null_problems(self.code(bpflsm.ldx_dw(0, 7, self.D), bpflsm.call(5),
                                                 bpflsm.ldx_dw(2, 0, 64))), [])
        self.assertEqual(null_problems(self.code(bpflsm.ldx_dw(1, 7, self.D), bpflsm.ldx_dw(1, 7, 64),
                                                 bpflsm.ldx_dw(2, 1, 64))), [])

    def test_a_callback_is_walked_too(self):
        """El cuerpo de una llamada de vuelta (lv_cb de ktrees-map) va después del exit: también se recorre."""
        cb = bpflsm.insn(0x18, 2, 4, 0, 3) + bpflsm.insn(0, 0, 0, 0, 0)    # r2 = la llamada de vuelta (pc + 1 + 3)
        bad = bpflsm.assemble([cb, bpflsm.mov_imm(0, 0), bpflsm.exit_(), bpflsm.ldx_dw(1, 7, self.D),
                               bpflsm.ldx_dw(2, 1, 64), bpflsm.mov_imm(0, 0), bpflsm.exit_()])
        self.assertIn("lee de r1", " ".join(null_problems(bad)))
        good = bpflsm.assemble([cb, bpflsm.mov_imm(0, 0), bpflsm.exit_(), bpflsm.ldx_dw(1, 7, self.D),
                                ("jeq_imm", 1, 0, "o"), bpflsm.ldx_dw(2, 1, 64), "o", bpflsm.mov_imm(0, 0), bpflsm.exit_()])
        self.assertEqual(null_problems(good), [])

    def test_what_is_not_walked_is_said(self):
        code = bpflsm.assemble([bpflsm.mov_imm(0, 0), bpflsm.exit_(), bpflsm.ldx_dw(1, 7, self.D), bpflsm.exit_()])
        self.assertEqual(null_problems(code), ["insn 2: sin recorrer", "insn 3: sin recorrer"])

    def test_handed_to_a_call_counts_unless_it_takes_anything(self):
        p = null_problems(self.code(bpflsm.ldx_dw(1, 7, self.D), bpflsm.call(bpflsm.HELPER_MAP_LOOKUP)))
        self.assertIn("se lo pasa a una llamada en r1", p[0])
        self.assertEqual(null_problems(self.code(bpflsm.ldx_dw(3, 7, self.D), bpflsm.mov_reg(1, 10),
                                                 bpflsm.add_imm(1, -8), bpflsm.mov_imm(2, 8), bpflsm.call(113))), [])
        self.assertTrue(null_problems(self.code(bpflsm.ldx_dw(2, 7, self.D), bpflsm.call(113))))   # r2: el tamaño
        self.assertEqual(null_problems(self.code(bpflsm.ldx_dw(3, 7, self.D), bpflsm.call(5))), [])  # sin argumentos
        sub = bpflsm.assemble([bpflsm.ldx_dw(1, 7, self.D), bpflsm.insn(0x85, 0, 1, 0, 2), bpflsm.mov_imm(0, 0),
                               bpflsm.exit_(), bpflsm.mov_imm(0, 0), bpflsm.exit_()])             # una subrutina, en 4
        self.assertEqual([p.split(",")[0] for p in null_problems(sub)], ["insn 1: se lo pasa a una llamada en r1"])
        self.assertEqual(null_problems(self.code(bpflsm.ldx_dw(1, 7, self.D), bpflsm.mov_imm(2, 0),
                                                 bpflsm.insn(0x85, 0, 2, 0, KF_RDONLY_CAST))), [])
        self.assertTrue(null_problems(self.code(bpflsm.ldx_dw(2, 7, self.D), bpflsm.insn(0x85, 0, 2, 0,
                                                                                         KF_RDONLY_CAST))))

    def test_an_unknown_function_is_said(self):
        self.assertEqual(null_problems(self.code(bpflsm.call(9999))),
                         ["insn 0: la función 9999 del núcleo no está en HELPER_ARGS"])
        self.assertEqual(null_problems(self.code(bpflsm.insn(0x85, 0, 2, 0, 7))), ["insn 0: el kfunc 7 no está en KFUNC_ARGS"])

    def test_in_the_null_branch_it_is_still_a_pointer_for_a_kernel_that_does_not_mark_it(self):
        """CI root de e4fe73e9 (6.12.122): current_ident saltaba la carga con jeq r1, 0 y dividía r1 después. Un núcleo
        que no da group_leader por anulable no lo hace 0 en esa rama: «R1 pointer arithmetic with /= operator
        prohibited» en todo lo que lo usaba. Lo de antes muere; con el 0 a mano, no."""
        G = SENTINELS["group_leader"]
        before = null_problems(self.code(bpflsm.ldx_dw(1, 0, G), bpflsm.insn(0x15, 1, 0, 1, 0), bpflsm.ldx_dw(1, 1, 8),
                                         bpflsm.div_imm(1, 10)))
        self.assertEqual(len(before), 1)
        self.assertIn("hace cuentas con r1 en la rama en que task_struct->group_leader", before[0])
        now = null_problems(self.code(bpflsm.ldx_dw(1, 0, G), bpflsm.insn(0x15, 1, 0, 2, 0), bpflsm.ldx_dw(1, 1, 8),
                                      bpflsm.insn(0x05, 0, 0, 1, 0), bpflsm.mov_imm(1, 0), bpflsm.div_imm(1, 10)))
        self.assertEqual(now, [])

    def test_what_the_null_branch_may_not_do(self):
        def null_branch(*use):
            return null_problems(self.code(bpflsm.ldx_dw(2, 7, self.D), ("jne_imm", 2, 0, "ok"), *use, "ok"))
        self.assertIn("lee de r2 en la rama", null_branch(bpflsm.ldx_dw(3, 2, 8))[0])        # (jne: la que sigue)
        self.assertIn("compara r2 en la rama", null_branch(("jeq_reg", 2, 7, "ok"))[0])
        self.assertIn("devuelve r0 en la rama", null_problems(bpflsm.assemble([
            bpflsm.ldx_dw(0, 7, self.D), ("jeq_imm", 0, 0, "z"), bpflsm.mov_imm(0, 0), "z", bpflsm.exit_()]))[0])
        self.assertIn("se lo pasa a una llamada en r1 en la rama", null_problems(self.code(
            bpflsm.ldx_dw(1, 7, self.D), ("jne_imm", 1, 0, "ok"), bpflsm.call(1), "ok"))[0])
        self.assertEqual(null_branch(("jeq_imm", 2, 0, "ok")), [])                          # otra vez con 0: sí
        self.assertEqual(null_branch(bpflsm.mov_imm(2, 0), bpflsm.add_imm(2, 1)), [])        # con su valor: sí
        self.assertEqual(null_branch(bpflsm.mov_reg(3, 2), bpflsm.mov_imm(3, 1)), [])        # copiarlo y pisarlo: sí

    def test_other_fields_are_not_followed(self):
        self.assertEqual(null_problems(self.code(bpflsm.ldx_dw(1, 7, 64), bpflsm.ldx_dw(2, 1, 64))), [])


# Los campos de las listas del verificador (y los __rcu que Arx lee): cada nombre que les da Arx debe estar en NULLABLE
KERNEL_FIELDS = {
    ("dentry", "d_inode"), ("vm_area_struct", "vm_file"), ("vm_area_struct", "vm_mm"), ("linux_binprm", "mm"),
    ("linux_binprm", "file"), ("socket", "sk"), ("sk_buff", "sk"), ("request_sock", "sk"), ("mm_struct", "exe_file"),
    ("mm_struct", "owner"), ("file", "f_inode"), ("task_struct", "group_leader"), ("task_struct", "real_parent"),
    ("task_struct", "cgroups"), ("task_struct", "cpus_ptr"), ("task_struct", "cred"), ("task_struct", "real_cred"),
    ("task_struct", "mm"), ("css_set", "dfl_cgrp"), ("cgroup", "kn"), ("cgroup_subsys_state", "cgroup"),
}
# un desplazamiento que pasa por una variable antes de tener nombre: (módulo, variable) → el nombre que acaba teniendo
VIA_VARIABLE = {("smbprobe.py", "lead"): "group_leader"}
SRC = os.path.join(os.path.dirname(__file__), "..", "src", "arx", "modules")


def _modules():
    import glob
    return [f for f in sorted(glob.glob(os.path.join(SRC, "*.py"))) if not f.endswith("bpflsm_hist.py")]


def kernel_field_names() -> dict:
    """{nombre en los desplazamientos de Arx: (struct, campo)} de cada campo de KERNEL_FIELDS, leído del código:
    `"nombre": btf.member("struct", "campo")`, `out["nombre"] = …` o una variable (VIA_VARIABLE)."""
    import ast
    out = {}
    for f in _modules():
        tree = ast.parse(open(f, encoding="utf-8").read())
        parent = {c: n for n in ast.walk(tree) for c in ast.iter_child_nodes(n)}
        for n in ast.walk(tree):
            if not (isinstance(n, ast.Call) and len(n.args) >= 2
                    and all(isinstance(a, ast.Constant) and isinstance(a.value, str) for a in n.args[:2])):
                continue
            pair = (n.args[0].value, n.args[1].value)
            if pair not in KERNEL_FIELDS:
                continue
            cur, key = n, None
            while cur in parent and key is None:
                p = parent[cur]
                if isinstance(p, ast.Dict) and cur in p.values and isinstance(p.keys[p.values.index(cur)], ast.Constant):
                    key = p.keys[p.values.index(cur)].value
                elif isinstance(p, ast.Assign):
                    tg = p.targets[0]
                    if isinstance(tg, ast.Subscript) and isinstance(tg.slice, ast.Constant):
                        key = tg.slice.value
                    elif isinstance(tg, ast.Name):
                        key = VIA_VARIABLE.get((os.path.basename(f), tg.id), f"{os.path.basename(f)}:{tg.id}")
                    break
                cur = p
            out[key or f"{os.path.basename(f)}:{n.lineno}"] = pair
    return out


def assembling_functions() -> set:
    """(módulo, función) de cada función de src/arx/modules que llama a assemble: cada una arma un programa."""
    import ast
    out = set()
    for f in _modules():
        for n in ast.walk(ast.parse(open(f, encoding="utf-8").read())):
            if isinstance(n, ast.FunctionDef) and n.name != "assemble" and any(
                    isinstance(c, ast.Call) and getattr(c.func, "attr", getattr(c.func, "id", None)) == "assemble"
                    for c in ast.walk(n)):
                out.add((os.path.basename(f), n.name))
    return out


class EveryProgram(unittest.TestCase):
    def test_every_load_of_a_field_that_may_be_null_is_checked(self):
        bad, errs = sweep(check, EXTRA)
        self.assertEqual(errs, [])
        self.assertEqual(bad, [])

    def test_the_load_that_broke_on_6_12_122_is_caught(self):
        """La recarga de d_inode de _vt_candidate sin mirar (la de 77904260) la encuentra el barrido."""
        orig = kshield._vt_candidate

        def broken(off, fds, kind, arg, p, miss):
            out = orig(off, fds, kind, arg, p, miss)
            i = out.index(f"{p}old")
            self.assertEqual(out[i + 2], ("jeq_imm", 1, 0, miss))
            return out[:i + 2] + out[i + 3:]
        with mock.patch.object(kshield, "_vt_candidate", broken):
            bad, _errs = sweep(check, EXTRA)
        # los dos que 6.12.122 rechazó (insn 1043 de vt_unlink: «R1 invalid mem access 'trusted_ptr_or_null_'»)
        self.assertTrue({"vt_unlink", "vt_rename"} <= {w.split(" ")[0] for w, _p in bad}, bad)
        self.assertTrue(all("dentry->d_inode" in p for _w, ps in bad for p in ps), bad)

    def test_every_name_of_such_a_field_is_watched(self):
        """Un nombre nuevo para uno de esos campos (como vma_file o sock_sk en kshield) también se vigila."""
        names = kernel_field_names()
        self.assertIn("vma_file", names)
        self.assertIn("d_inode", names)
        self.assertEqual({k: v for k, v in names.items() if k not in NULLABLE}, {})

    def test_every_program_is_in_the_sweep(self):
        """Cada función que ensambla un programa pasa por el barrido (si se añade uno, se ve aquí)."""
        seen, real = set(), bpflsm.assemble

        def spy(parts):
            f = sys._getframe(1)
            seen.add((os.path.basename(f.f_code.co_filename), f.f_code.co_name))
            return real(parts)
        with mock.patch.object(bpflsm, "assemble", spy):
            sweep(check, EXTRA)
        self.assertEqual(assembling_functions() - seen, set())


if __name__ == "__main__":
    unittest.main()
