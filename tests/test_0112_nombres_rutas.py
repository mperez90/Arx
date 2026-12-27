"""0.1.2 · nombres (rutas y árboles): las rutas van en los bytes del sistema de ficheros.

Un nombre que no es UTF-8 llega a Python como str con sustitutos (os.fsdecode). Ninguna ruta se pasa a bytes con
`.encode()` estricto (se usa os.fsencode, que da los mismos bytes para un nombre UTF-8: los hashes de antes siguen
valiendo); lo que sale (la terminal, el chat, un webhook, el estado) no se rompe por un nombre así; y lo que se guarda
para volver a abrir la ruta no pierde ningún byte.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import ast  # noqa: E402
import hashlib  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), "src")
sys.path.insert(0, SRC)

from arx import fsname, fswalk, redact  # noqa: E402

WEIRD = os.fsdecode(b"x\xff\xfe")            # «x» y dos bytes que no son UTF-8
NEWLINE = "linea\nfalsa"

# ── guardiana ────────────────────────────────────────────────────────────────
# Lo que parece una ruta (por los nombres de su expresión) no se pasa a bytes con `.encode()` estricto. Lo que no lo es
# y se le parece, aquí, con su motivo (ruta relativa a src/arx: lo que hay a la izquierda de `.encode()`).
PATHY = {"path", "paths", "p", "f", "fn", "d", "dir", "dirname", "directory", "root", "name", "names", "file",
         "filename", "exe", "comm", "cmdline", "cgroup", "cg", "mount", "mnt", "lowerdir", "upperdir", "dest", "target",
         "link", "rel", "full", "basename", "src", "where", "place", "folder", "home", "cwd", "ident", "unit"}
NOT_PATHS = {
    ("accounts.py", "_secret_of(name)"): "el secreto de una cuenta",
    ("ai/pendings.py", 'f"{cid}|{at}"'): "un id y una hora",
    ("attest.py", 'f"arx-attest-v1|{net}|{node}|{int(at)}"'): "ids de la red",
    ("beaconstats.py", "f\"{salt}|{ip}|{int(port)}|{int(t0)}|{','.join(str(int(x)) for x in minutes)}\""): "números",
    ("export/transports.py", 'f"{ts}."'): "una hora",
    ("modules/revert.py", 'f"{name}|{fp}|{by}|{now}"'): "una cuenta, una huella y una hora",
    ("modules/report.py", 'f"<< /Type /Pages /Kids [{kids}] /Count {n_pages} >>"'): "números de un PDF",
    ("modules/canaryecho.py", 'f"arx-canary-zone-v1|{epoch}|{slot}"'): "números",
    ("modules/canaryecho.py", 'f"arx-canary-cred-v2|{token}|{field}"'): "un token de Arx",
    ("modules/canaryecho.py", 'f"arx-canary-reg-v2|{epoch}|{slot}"'): "números",
    ("modules/canaryecho.py", 'f"arx-ticket-v1|{week}|{os.urandom(16).hex()}"'): "hex",
    ("modules/doctor.py", 'f"scontext={ctx} "'): "un contexto de SELinux",
    ("modules/execscript.py", 'f"arx_{name}"'): "el nombre de un mapa o de un programa BPF de Arx",
    ("modules/bpflsm.py", 'f"{__version__}|{platform.release()}"'): "la versión de Arx y la del núcleo",
    ("modules/kbrake.py", 'f"arx_brk_{hook}"[:15]'): "el nombre de un programa BPF de Arx",
    ("modules/kguard.py", 'f"arx_kc_{hook}"[:15]'): "el nombre de un programa BPF de Arx",
    ("modules/kguard.py", "name"): "VICTIMS: nombres de funciones del núcleo, del código",
    ("modules/kguard.py", 'f"arx_ks_{name}"[:15]'): "el nombre de un programa BPF de Arx",
    ("modules/kshield.py", 'f"arx_{name}"[:15]'): "el nombre de un programa BPF de Arx",
    ("modules/kshield.py", 'f"arx_ks_{name}"'): "el nombre de un programa BPF de Arx",
    ("modules/modguard.py", 'f"arx_mod_{hook}"'): "el nombre de un programa BPF de Arx",
    ("modules/nftrules.py", 'f"{what}\\n{text(\'arx\')}"'): "el texto de una tabla o cadena de nftables de Arx",
    ("modules/pkgseal.py", "name"): "el nombre de un fichero de la publicación de Arx (SELF_RELEASE_URL)",
    ("modules/ransomcanary.py", 'f"xref\\n0 {len(objs) + 1}\\n0000000000 65535 f \\n"'): "un PDF de Arx",
    ("modules/ransomcanary.py", 'f"{off:010d} 00000 n \\n"'): "un PDF de Arx",
    ("modules/ransomcanary.py", 'f"trailer\\n<< /Size {len(objs) + 1} /Root 1 0 R >>\\nstartxref\\n{xref}\\n%%EOF\\n"'):
        "un PDF de Arx",
    ("modules/ransomware.py", 'f"{sorted(keys)}|{since}"'): "pids y una hora",
    ("modules/remote.py", 'f"{did}|{now}|{argv}"'): "una orden del chat (JSON)",
    ("modules/yara.py", 'f"size={plan[\'size\']},nr_inodes=4096,mode=0755"'): "números",
    ("modules/yara.py", 'f"arx-yara-child: {step} ({os.strerror(err) if err else \'-\'})\\n"'): "un paso y un errno",
    ("modules/secretreads.py", "repr([[_sig(p) for p in (*parts, *runs, *site)], near])"):
        "repr() escapa los sustitutos",
    ("modules/secretreads.py", "repr([[p, h] for p, _s, h in near])"): "repr() escapa los sustitutos",
    ("modules/selfprotect.py", 'f"arx-set-made|{boot}|{name}"'): "el arranque y el nombre de un conjunto de Arx",
    ("modules/selfprotect.py", 'f"{unit} {shown}"'): "una unidad de Arx y sus topes",
    ("modules/smbprobe.py", "name"): "el nombre de un símbolo ELF, del código",
    ("modules/vaccines.py", 'f"{host}|{vid}"'): "el nombre del equipo y un id",
    ("modules/witness.py", 'f"arx-witness-pair|{str(code).strip().upper()}|{pub}"'): "un código y una llave",
    ("modules/witness.py", 'f"arx-witness-pair-node|{str(code).strip().upper()}|{pub}|{chain_id}|{pk0}"'):
        "un código y llaves",
    ("attest_x509.py", 'f"arx-{name}-v1|"'): "el nombre de un proveedor, del código",
    ("attest_x509.py", 'f\'{body[:-1].rstrip()},"audience":"{said}"}}\''):
        "el documento de identidad que manda un nodo: uno que no se puede codificar es un ValueError, como otro mal hecho",
    ("relaylog.py", 'f"arx-netlog-v1:{net}"'): "el nombre de la red (prod o lab)",
    ("sdbus.py", "unit"): "un nombre de unidad de systemd (escapado por systemd)",
    ("sshsig.py", "namespace"): "el espacio de nombres de una firma SSH",
    ("tpmseal.py", "name"): "el nombre de un objeto del TPM, del código",
}


def _calls():
    for dp, _ds, files in os.walk(os.path.join(SRC, "arx")):
        for fn in files:
            if not fn.endswith(".py"):
                continue
            p = os.path.join(dp, fn)
            rel = os.path.relpath(p, os.path.join(SRC, "arx")).replace(os.sep, "/")
            with open(p, encoding="utf-8") as f:
                src = f.read()
            for n in ast.walk(ast.parse(src)):
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "encode":
                    yield rel, src, n


def _json_ascii(node) -> bool:
    """json.dumps sin ensure_ascii=False (y lo que se le pega de texto fijo): su texto es ASCII."""
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        sides = (node.left, node.right)
        return any(_json_ascii(x) for x in sides) and all(_json_ascii(x) or isinstance(x, ast.Constant) for x in sides)
    if not (isinstance(node, ast.Call) and getattr(node.func, "attr", getattr(node.func, "id", None)) == "dumps"):
        return False
    kw = {k.arg: k.value for k in node.keywords}
    return not (isinstance(kw.get("ensure_ascii"), ast.Constant) and kw["ensure_ascii"].value is False)


class NoStrictEncodeOfAPath(unittest.TestCase):
    def test_no_path_goes_to_bytes_with_a_strict_encode(self):
        bad = []
        for rel, src, n in _calls():
            if n.args or n.keywords or isinstance(n.func.value, ast.Constant):
                continue
            if _json_ascii(n.func.value):
                continue
            recv = ast.get_source_segment(src, n.func.value) or ""
            if not set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", recv)) & PATHY:
                continue
            if (rel, " ".join(recv.split())) in NOT_PATHS or (rel, recv) in NOT_PATHS:
                continue
            bad.append(f"{rel}:{n.lineno}: {recv[:80]}")
        self.assertEqual(bad, [], "una ruta a bytes con os.fsencode (o, si no es una ruta, a NOT_PATHS con su motivo)")

    def test_no_strict_encode_of_json_that_may_carry_a_name(self):
        """json.dumps(…, ensure_ascii=False).encode() sin errores lanza con un nombre así; con «backslashreplace» la
        ida y vuelta es exacta (JSON lee «\\udcff» como el sustituto)."""
        bad = []
        for rel, _src, n in _calls():
            v = n.func.value
            if isinstance(v, ast.Call) and getattr(v.func, "attr", None) == "dumps" and not _json_ascii(v) \
                    and len(n.args) < 2 and not any(k.arg == "errors" for k in n.keywords):
                bad.append(f"{rel}:{n.lineno}")
        self.assertEqual(bad, [])

    def test_the_list_has_no_leftovers(self):
        """Cada excepción de NOT_PATHS sigue existiendo (si se arregla o se quita, sale de la lista)."""
        seen = set()
        for rel, src, n in _calls():
            recv = ast.get_source_segment(src, n.func.value) or ""
            seen.add((rel, " ".join(recv.split())))
            seen.add((rel, recv))
        self.assertEqual(sorted(k for k in NOT_PATHS if k not in seen), [])


class NoRecursionOverATree(unittest.TestCase):
    """os.walk se llama a sí mismo antes de Python 3.12 (y shutil.rmtree también): un árbol muy hondo, que puede hacer
    cualquier cuenta, daba RecursionError. En src/arx se recorre con fswalk.walk / fswalk.tree (y nadie usa os.walk, ni
    fswalk)."""

    def test_no_os_walk_outside_the_helper(self):
        bad = []
        for dp, _ds, files in os.walk(os.path.join(SRC, "arx")):
            for fn in files:
                if not fn.endswith(".py"):
                    continue
                p = os.path.join(dp, fn)
                rel = os.path.relpath(p, os.path.join(SRC, "arx")).replace(os.sep, "/")
                with open(p, encoding="utf-8") as f:
                    tree_ = ast.parse(f.read())
                for n in ast.walk(tree_):
                    if isinstance(n, ast.Attribute) and n.attr in ("walk", "fwalk") and \
                            isinstance(n.value, ast.Name) and n.value.id == "os":
                        bad.append(f"{rel}:{n.lineno}")
        self.assertEqual(bad, [], "fswalk.tree / fswalk.walk, sin recursión")

    def deep(self, levels=150):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        cur = d
        for _ in range(levels):
            cur = os.path.join(cur, "a")
        os.makedirs(cur)
        with open(os.path.join(cur, "fondo"), "w") as f:
            f.write("x")
        return d

    def low_stack(self):
        old = sys.getrecursionlimit()
        self.addCleanup(sys.setrecursionlimit, old)
        sys.setrecursionlimit(len(__import__("inspect").stack()) + 60)

    def test_a_very_deep_tree(self):
        d = self.deep()
        self.low_stack()
        got = list(fswalk.tree(d))
        self.assertEqual(len(got), 151)
        self.assertIn("fondo", got[-1][2])
        self.assertEqual(sum(1 for _d, e in fswalk.walk(d, 10 ** 6) if e is not None), 1)
        self.assertTrue(fswalk.rmtree(d))
        self.assertFalse(os.path.exists(d))

    def test_like_os_walk(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for sub in ("x/y", "z"):
            os.makedirs(os.path.join(d, sub))
        open(os.path.join(d, "x", "f"), "w").close()
        os.symlink(os.path.join(d, "z"), os.path.join(d, "enlace"))
        mine = {(os.path.relpath(a, d), tuple(sorted(b)), tuple(sorted(c))) for a, b, c in fswalk.tree(d)}
        theirs = {(os.path.relpath(a, d), tuple(sorted(b)), tuple(sorted(c))) for a, b, c in os.walk(d)}
        self.assertEqual(mine, theirs)
        pruned = []
        for a, b, _c in fswalk.tree(d):
            pruned.append(os.path.relpath(a, d))
            b[:] = [x for x in b if x != "x"]
        self.assertEqual(sorted(pruned), [".", "z"])
        self.assertEqual(len(list(fswalk.tree(d, limit=2))), 2, "con tope")
        left = []
        list(fswalk.tree(d, limit=2, left=left))
        self.assertTrue(left, "lo que el tope dejó sin recorrer, se dice")
        walked = [a for a, _b, _c in fswalk.tree(d, limit=2)]
        for real in (d, os.path.join(d, "x"), os.path.join(d, "x", "y"), os.path.join(d, "z")):
            self.assertTrue(real in walked or any(real == x or real.startswith(x + os.sep) for x in left), real)
        lost = []
        self.assertEqual(list(fswalk.tree(os.path.join(d, "no-esta"), unreadable=lost)), [])
        self.assertEqual(lost, [], "la que ya no está, no")
        closed = os.path.join(d, "cerrada")
        os.makedirs(closed)
        os.chmod(closed, 0)
        self.addCleanup(os.chmod, closed, 0o700)
        if os.geteuid() != 0:
            self.assertEqual(list(fswalk.tree(closed, unreadable=lost)), [])
            self.assertEqual([p for p, _e in lost], [closed], "la que no se pudo listar, con su error")

    def test_rmtree_does_not_follow_links(self):
        d, out = tempfile.mkdtemp(), tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.addCleanup(shutil.rmtree, out, True)
        open(os.path.join(out, "fuera"), "w").close()
        os.makedirs(os.path.join(d, "a"))
        os.symlink(out, os.path.join(d, "a", "enlace"))
        self.assertTrue(fswalk.rmtree(d))
        self.assertTrue(os.path.exists(os.path.join(out, "fuera")))


class ShownAndBytes(unittest.TestCase):
    def test_the_bytes_of_a_name(self):
        self.assertEqual(fsname.fsbytes(WEIRD), b"x\xff\xfe")
        self.assertEqual(fsname.fsbytes("/etc/passwd"), "/etc/passwd".encode())   # los hashes de antes valen
        self.assertEqual(fsname.fsbytes(b"a\xff"), b"a\xff")

    def test_shown_is_readable_and_never_ambiguous(self):
        self.assertEqual(fsname.shown(WEIRD), "x\\xff\\xfe")
        self.assertEqual(fsname.shown("x\\xff"), "x\\\\xff", "un nombre que de verdad lleva «\\xff» se distingue")
        self.assertNotEqual(fsname.shown(WEIRD), fsname.shown("x\\xff\\xfe"))
        self.assertEqual(fsname.shown(NEWLINE), "linea\\nfalsa")
        self.assertEqual(fsname.shown("/var/www/año.php"), "/var/www/año.php")
        self.assertEqual(fsname.shown(b"/tmp/\xff"), "/tmp/\\xff")
        self.assertNotIn("\n", fsname.shown("a\n\x1b[31mb"))
        fsname.shown(WEIRD).encode("utf-8")                   # se puede escribir en cualquier sitio

    def test_the_same_name_from_two_places(self):
        """El estado (JSON) y el disco: el mismo nombre en bytes es el mismo."""
        back = json.loads(json.dumps({"p": WEIRD}))["p"]
        self.assertTrue(fsname.same(back, b"x\xff\xfe"))
        self.assertTrue(fsname.same(back, WEIRD))
        self.assertFalse(fsname.same(WEIRD, "x\\xff\\xfe"))

    def test_a_lone_byte_is_not_a_character(self):
        """El byte suelto 0x80 y el carácter U+0080 no se enseñan igual (ni U+00A0, ni U+00AD)."""
        for ch in ("\x80", "\xa0", "\xad"):
            byte = os.fsdecode(ch.encode("latin-1"))
            self.assertNotEqual(fsname.shown(byte), fsname.shown(ch), repr(ch))
            self.assertNotEqual(redact.printable(byte), redact.printable(ch), repr(ch))
        self.assertEqual(fsname.shown("\x80"), "\\u0080")

    def test_text_out(self):
        self.assertEqual(fsname.text_out(f"borrado {WEIRD}"), "borrado x\\xff\\xfe")
        self.assertEqual(fsname.text_out("sin nada raro"), "sin nada raro")


class WhatWasFixed(unittest.TestCase):
    """Lo que pasaba una ruta a bytes con `.encode()`: con un nombre así ya no lanza, y con uno UTF-8 da lo de antes."""

    def test_hashes_of_paths(self):
        from arx.modules import containers, exfil, profile, recovery
        self.assertEqual(exfil.counter_name("/srv/a"), "tx_" + hashlib.sha256(b"/srv/a").hexdigest()[:12])
        exfil.counter_name(WEIRD)
        self.assertEqual(recovery._rootkey("/srv"), hashlib.sha256(b"/srv").hexdigest()[:12])
        recovery._rootkey(WEIRD)
        with mock.patch.object(profile, "_host_seed", lambda: b"s"):
            self.assertIsInstance(profile._share(WEIRD, "x"), float)
        self.assertTrue(callable(containers.upper_of) if hasattr(containers, "upper_of") else True)

    def test_a_pip_template_with_such_a_name(self):
        from arx.modules import integrity
        self.assertFalse(integrity.pip_template(f"/usr/lib/python3/dist-packages/{WEIRD}-nspkg.pth", b"x"))

    def test_an_audit_name_in_hex_keeps_its_bytes(self):
        from arx.modules import sensors
        got = sensors._audit_value("name", b"/tmp/x\xff\xfe".hex().upper())
        self.assertEqual(os.fsencode(got), b"/tmp/x\xff\xfe")
        self.assertEqual(sensors._audit_value("name", '"/tmp/normal"'), "/tmp/normal")


class WhatGoesOutDoesNotBreak(unittest.TestCase):
    def test_the_chat_and_a_webhook(self):
        from arx import notify
        sent = []
        cfg = {"notify": {"webhook_url": "https://hook.test.invalid/x"}}
        with mock.patch.object(notify, "channels", lambda cfg=None: ["webhook"]), \
                mock.patch.object(notify, "_record_results", lambda *a, **k: None):
            got = notify.send(f"borrado {WEIRD}\nen {NEWLINE}", cfg,
                              post=lambda url, body: sent.append(json.dumps(body).encode("utf-8")) or {})
        self.assertEqual(got, {"webhook": "ok"})
        text = json.loads(sent[0])["text"]
        self.assertIn("x\\xff\\xfe", text)
        text.encode("utf-8")

    def test_what_is_cut_for_the_outside(self):
        out = redact.cut(f"ruta {WEIRD}", 100)
        out.encode("utf-8")
        self.assertIn("x\\xff\\xfe", out)
        many = "\n".join("/srv/" + os.fsdecode(b"\xff" * 200) for _ in range(12))
        self.assertLessEqual(len(redact.cut(many, 3900)), 3900, "el tope sigue siendo el tope (Telegram: 4096)")
        self.assertEqual(redact.printable(WEIRD), "x\\xff\\xfe")

    def test_the_terminal_and_the_journal(self):
        from arx import cli
        raw = io.BytesIO()
        strict = io.TextIOWrapper(raw, encoding="utf-8", errors="strict")
        with mock.patch.object(sys, "stdout", strict), mock.patch.object(sys, "stderr", strict):
            cli._streams_never_break()
            print(f"⚠ {WEIRD}")
            strict.flush()
        self.assertIn(b"x\\udcff\\udcfe", raw.getvalue())

    def test_signed_json_with_such_a_name(self):
        from arx import consensus, jury, sealbox
        for canon in (consensus, jury, sealbox):
            fn = next(getattr(canon, n) for n in ("canonical", "_canon", "_canonical", "canon")
                      if hasattr(canon, n))
            data = fn({"p": WEIRD})
            self.assertEqual(json.loads(data)["p"], WEIRD, canon.__name__)

    def test_the_same_bytes_as_the_worker(self):
        """El vector que lee también el Worker (tools/network-worker/test/canonical.test.mjs): un sustituto suelto sale
        «\\udcXX» en minúsculas, como JSON.stringify, y la firma de un nodo vale en los dos lados."""
        from arx import consensus, jury, sealbox
        with open(os.path.join(HERE, "vectors", "canonical_json.json"), encoding="ascii") as f:
            cases = json.load(f)["cases"]
        self.assertTrue(any(0xD800 <= ord(ch) <= 0xDFFF for c in cases for ch in json.dumps(c["obj"], ensure_ascii=False)))
        for c in cases:
            for fn in (consensus.canonical, jury.canonical, sealbox._canon):
                self.assertEqual(fn(c["obj"]).hex(), c["hex"], (c["why"], fn.__module__))

    def test_the_state_on_disk_keeps_every_byte(self):
        from arx import config
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "estado.json")
        config.write_json(p, {"files": [WEIRD]})
        back = config.read_json(p, {})["files"][0]
        self.assertTrue(fsname.same(back, b"x\xff\xfe"))


@unittest.skipUnless(sys.platform.startswith("linux"), "un nombre que no es UTF-8 necesita el sistema de ficheros de Linux")
class RealFilesWithSuchNames(unittest.TestCase):
    """Con ficheros de verdad: un nombre que no es UTF-8 y uno con un salto de línea pasan por los recorridos."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.paths = []
        for name in (b"x\xff\xfe", b"linea\nfalsa"):
            p = os.path.join(os.fsencode(self.d), name)
            with open(p, "wb") as f:
                f.write(b"contenido\n")
            self.paths.append(os.fsdecode(p))

    def test_listed_and_compared(self):
        names = {os.path.join(self.d, n) for n in os.listdir(self.d)}
        for p in self.paths:
            back = json.loads(json.dumps(p))
            self.assertTrue(any(fsname.same(back, n) for n in names))
            with open(back, "rb") as f:
                self.assertEqual(f.read(), b"contenido\n")

    def test_the_fingerprint_of_watched_files(self):
        from arx.modules import baseline
        self.assertIsNotNone(baseline._hash_files(self.paths))

    def test_the_vault_and_back(self):
        from arx import config
        from arx.modules.response import vault
        with mock.patch.object(config, "state_dir", lambda: __import__("pathlib").Path(self.d) / "estado"):
            os.makedirs(os.path.join(self.d, "estado"), exist_ok=True)
            vault.backup_critical({"prueba": list(self.paths)})
            for p in self.paths:
                self.assertEqual(vault.vault_copy(p), b"contenido\n")


if __name__ == "__main__":
    unittest.main()
