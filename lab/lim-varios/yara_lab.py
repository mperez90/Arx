#!/usr/bin/env python3
"""Lab de yara en un núcleo de verdad (root, con el programa yara instalado): el hijo sin privilegios de arx scan.

  · un análisis que casa, uno limpio y uno que agota el plazo (un «yara» que espera), con el programa del sistema;
  · el encierro del hijo, desde dentro: un programa en su lugar que prueba socket, fork, ptrace, unshare, crear un
    fichero o una carpeta y leer /etc/passwd o /proc, y dice qué le dejaron y qué ve en su raíz.

Uso:  sudo python3 lab/lim-varios/yara_lab.py <árbol de Arx>
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile

results: list[bool] = []


def check(name: str, ok: bool, extra: str = "") -> None:
    results.append(bool(ok))
    print(f"  {'✓' if ok else '✗'} {name}" + (f"  ({extra})" if extra else ""), flush=True)


PROBE = r"""
import ctypes, errno, os, socket
libc = ctypes.CDLL(None, use_errno=True)
out = []
def tried(name, fn):
    try:
        fn()
        out.append(f"{name}:ok")
    except OSError as e:
        out.append(f"{name}:{errno.errorcode.get(e.errno, e.errno)}")
tried("socket", lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM).close())
tried("unix", lambda: socket.socket(socket.AF_UNIX, socket.SOCK_STREAM).close())
def fork():
    pid = os.fork()
    if pid == 0:
        os._exit(0)
    os.waitpid(pid, 0)
tried("fork", fork)
def ptrace():
    if libc.ptrace(0, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "ptrace")
tried("ptrace", ptrace)
def unshare():
    if libc.unshare(0x10000000) != 0:
        raise OSError(ctypes.get_errno(), "unshare")
tried("unshare", unshare)
def write_tmp():
    with open("/tmp/arx-yara-lab-escrito", "w") as f:
        f.write("x")
tried("tmp", write_tmp)
tried("mkdir", lambda: os.mkdir("/nueva"))
def read_passwd():
    with open("/etc/passwd") as f:
        f.read(1)
tried("passwd", read_passwd)
tried("proc", lambda: os.listdir("/proc"))
def read_target():
    with open("/target", "rb") as f:
        f.read(1)
tried("target", read_target)
out.append(f"uid:{os.getuid()}:{os.geteuid()}")
out.append("raiz:" + ",".join(sorted(os.listdir("/"))))
print(" ".join(out), flush=True)
"""


def main() -> int:
    sys.path.insert(0, os.path.join(sys.argv[1], "src"))
    os.environ.setdefault("ARX_LANG", "es")
    tmp = tempfile.mkdtemp(prefix="arx-yara-lab-")
    os.environ["ARX_STATE_DIR"] = os.path.join(tmp, "state")
    os.environ["ARX_CONFIG_DIR"] = os.path.join(tmp, "config")
    from arx.modules import yara
    try:
        exe = yara.runcmd.tool("yara")
        if not exe:
            check("el programa yara está instalado", False)
            return 1
        rules = os.path.join(tmp, "lab.yar")
        with open(rules, "w") as f:
            f.write('rule LabCadena { strings: $a = "cadena-del-lab-yara" condition: $a }\n')
        os.makedirs(os.environ["ARX_CONFIG_DIR"], exist_ok=True)
        yara.import_path(rules)
        hits = yara._system_yara(b"hola cadena-del-lab-yara adios")
        check("un análisis que casa, con el programa yara sin privilegios",
              hits is not None and [h["rule"] for h in hits] == ["yara:LabCadena"] and yara.last()["engine"] == "system",
              f"{hits} · {yara.last()}")
        hits = yara._system_yara(b"nada que ver")
        check("un análisis limpio", hits == [] and yara.last()["engine"] == "system", f"{hits} · {yara.last()}")
        extra = os.path.join(tmp, "incluida.yar")
        with open(extra, "w") as f:
            f.write('rule /* nombre tras un comentario */ LabIncluida { strings: $a = "cadena-incluida" condition: $a }\n')
        main_ = os.path.join(tmp, "principal.yar")
        with open(main_, "w") as f:
            f.write('include "incluida.yar"\nrule LabPrincipal { strings: $a = "cadena-principal" condition: $a }\n')
        got = yara.import_path(main_)
        hits = yara._system_yara(b"x cadena-incluida y")
        check("include: lo incluido va dentro del guardado, y un nombre tras un comentario cuenta",
              got and got[0][1] is None and hits is not None and [h["rule"] for h in hits] == ["yara:LabIncluida"],
              f"{got} · {hits} · {yara.last()}")
        slow = os.path.join(tmp, "opt", "bin", "yara-lento")   # fuera de /usr: el hijo monta su carpeta (opt)
        os.makedirs(os.path.dirname(slow))
        with open(slow, "w") as f:
            f.write("#!/bin/sh\nexec /bin/sleep 30\n")
        os.chmod(slow, 0o755)
        real_tool, real_timeout = yara.runcmd.tool, yara.YARA_TIMEOUT_S
        yara.runcmd.tool = lambda name: slow if name == "yara" else real_tool(name)
        yara.YARA_TIMEOUT_S = 1.0
        try:
            hits = yara._system_yara(b"x")
        finally:
            yara.runcmd.tool, yara.YARA_TIMEOUT_S = real_tool, real_timeout
        check("uno que agota el plazo: sin veredicto del programa, y se dice", hits is None and
              yara.last()["why"] == "timeout", f"{yara.last()}")
        import ctypes
        import struct
        py = "/usr/bin/python3"
        uid, mnt = yara.free_uid(), yara._mountpoint()
        yara._libc()
        flt = yara.seccomp_filter()
        fbuf = ctypes.create_string_buffer(flt, len(flt))
        fprog = ctypes.create_string_buffer(struct.pack("<HxxxxxxQ", len(flt) // 8, ctypes.addressof(fbuf)), 16)
        plan = yara.root_plan(py, [b"rule x { condition: true }"], b"lo que se analiza")
        rc, out = yara._launch([py, "-I", "-c", PROBE], (), yara._child(uid, os.getpid(), ctypes.addressof(fprog),
                                                                       plan, mnt))
        got = dict(x.split(":", 1) for x in out.split() if ":" in x)
        print(f"    el hijo dice: {out.strip()}", flush=True)
        check("dentro del encierro: sin socket, fork, ptrace ni unshare",
              rc == 0 and all(got.get(k) == "EPERM" for k in ("socket", "unix", "fork", "ptrace", "unshare")),
              f"rc {rc}")
        check("con su propio uid", got.get("uid") == f"{uid}:{uid}", f"uid {got.get('uid')}")
        check("sin crear nada en ninguna ruta", got.get("tmp") == "EPERM" and got.get("mkdir") == "EPERM",
              f"tmp {got.get('tmp')} · mkdir {got.get('mkdir')}")
        check("sin ver /etc ni /proc, y sí lo que analiza",
              got.get("passwd") == "ENOENT" and got.get("proc") == "ENOENT" and got.get("target") == "ok",
              f"passwd {got.get('passwd')} · proc {got.get('proc')} · target {got.get('target')}")
        print(f"    su raíz: {got.get('raiz')}", flush=True)
        with open("/proc/self/mountinfo") as f:
            leaked = [ln for ln in f if "yara-root" in ln]
        check("y nada de su raíz se ve fuera de él", not leaked, f"{len(leaked)} montajes")
    finally:
        shutil.rmtree(tmp, True)
        try:
            os.unlink("/tmp/arx-yara-lab-escrito")
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    if os.geteuid() != 0:
        sys.exit("hace falta root")
    main()
    print(f"── {sum(results)} pasan, {len(results) - sum(results)} fallan", flush=True)
    sys.exit(0 if results and all(results) else 1)
