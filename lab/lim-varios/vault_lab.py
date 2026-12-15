#!/usr/bin/env python3
"""Lab 0.1.2 · límites (L4-6): lo que no cabe en el vault se mueve sin copiar, con montajes de verdad.

Necesita root, `mkfs.btrfs` (btrfs-progs) y un núcleo ≥ 5.18 (reflink entre montajes del mismo sistema de ficheros).
Todo en un directorio temporal propio: un tmpfs, un Btrfs en un fichero disperso de 160 MiB (casi no ocupa) montado
por loop, un bind mount de una de sus carpetas y otro de solo lectura. Con el tope por fichero en 1 MiB y ficheros de
2-3 MiB de datos aleatorios (ni huecos ni compresión) de una cuenta (uid 1000):

  A. tmpfs (otro sistema de ficheros, raíz de root 0755): a `<montaje>/.arx-quarantine` (root 0700) con un rename;
  B. Btrfs por otro montaje (bind mount, mismo superbloque): rename da EXDEV y entra FICLONE; el espacio libre del Btrfs
     no baja; `arx restore` lo devuelve;
  C. el mismo montaje que el vault: rename al vault (mismo inodo);
  D. solo lectura: no se puede mover (ni neutralizar): queda su hash y se avisa; la raíz de un tmpfs que escribe
     cualquiera (0777, sin bit pegajoso) no se usa: neutralizado en su sitio.
Uso:  sudo python3 lab/lim-varios/vault_lab.py /ruta/al/repo        Debe salir:  ── N pasan, 0 fallan
"""
import os
import shutil
import stat
import subprocess
import sys
import tempfile

REPO = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(REPO, "src"))
os.environ.setdefault("ARX_LANG", "es")
WORK = tempfile.mkdtemp(prefix="arx-vault-lab-")
results, mounts = [], []


def check(name, ok, extra=""):
    results.append(bool(ok))
    print(("  ✓ " if ok else "  ✗ ") + name + (f"  ({extra})" if extra else ""), flush=True)


def sh(*argv):
    subprocess.run(argv, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def mount(*argv, at):
    os.makedirs(at, exist_ok=True)
    sh("mount", *argv, at)
    mounts.append(at)


def big(path, mb=2):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(b"\x7fELF" + os.urandom(mb << 20))
    os.chmod(path, 0o755)
    os.chown(path, 1000, 1000)
    return path


def use_state(d):
    from arx import config
    from arx.modules import response
    os.environ["ARX_STATE_DIR"] = os.path.join(d, "state")
    os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "conf")
    os.makedirs(os.environ["ARX_STATE_DIR"], exist_ok=True)
    config.write_json(config.config_path(), {"vault": {"max_file_mb": 1}})
    response._usage.update(t=None, n=0)


def main() -> int:
    if os.geteuid() != 0 or not shutil.which("mkfs.btrfs"):
        print("necesita root y mkfs.btrfs (apt-get install -y btrfs-progs)")
        return 2
    from arx.modules import fusefence, response
    response.record = lambda e: None   # el registro del lab no importa aquí
    try:
        base = os.path.join(WORK, "root")   # una carpeta de root en ext4: el estado de Arx
        os.makedirs(base)
        use_state(base)

        print("A · tmpfs: a la cuarentena de su montaje")
        t = os.path.join(WORK, "tmpfs")
        mount("-t", "tmpfs", "-o", "size=16m,mode=0755", "tmpfs", at=t)
        fusefence.invalidate()
        p = big(os.path.join(t, "u", "kworker"))
        ino = os.stat(p).st_ino
        q = response.quarantine_file(p)
        entry = response.list_quarantine()[-1]
        where = entry.get("moved_to") or ""
        check("movido (no neutralizado)", getattr(q, "how", None) == "moved" and not os.path.exists(p), str(q))
        check("a <tmpfs>/.arx-quarantine, el mismo inodo", where.startswith(os.path.join(t, ".arx-quarantine"))
              and os.stat(where).st_ino == ino, where)
        qd = os.stat(os.path.join(t, ".arx-quarantine"))
        check("la carpeta es de root y 0700", qd.st_uid == 0 and stat.S_IMODE(qd.st_mode) == 0o700)
        out = response.restore_quarantined(os.path.basename(q))
        st = os.stat(p) if os.path.exists(p) else None
        check("arx restore lo devuelve con su dueño y su modo", st is not None and st.st_uid == 1000
              and stat.S_IMODE(st.st_mode) == 0o755, out)

        print("B · Btrfs por otro montaje: FICLONE")
        img = os.path.join(WORK, "bt.img")
        with open(img, "wb") as f:
            f.truncate(160 << 20)
        sh("mkfs.btrfs", "-q", img)
        bt = os.path.join(WORK, "bt")
        mount("-o", "loop", img, at=bt)
        os.makedirs(os.path.join(bt, "data"))
        btb = os.path.join(WORK, "btbind")
        mount("--bind", os.path.join(bt, "data"), at=btb)
        use_state(os.path.join(bt, "arx"))
        fusefence.invalidate()
        p = big(os.path.join(btb, "drop"), mb=3)
        sh("sync")
        free0 = shutil.disk_usage(bt).free
        q = response.quarantine_file(p)
        sh("sync")
        free1 = shutil.disk_usage(bt).free
        man = __import__("arx.config", fromlist=["x"]).read_json(response._vault_manifest_path(), {})
        e = man.get(str(q)) or {}
        check("rename da EXDEV y entra el reflink", e.get("move") == "reflink" and not os.path.exists(p), e.get("move"))
        check("el espacio libre no baja (los bloques se comparten)", free1 >= free0 - (1 << 20),
              f"{(free0 - free1) >> 10} KiB")
        out = response.restore_quarantined(os.path.basename(q))
        check("arx restore lo devuelve", os.path.exists(p) and os.stat(p).st_uid == 1000, out)

        print("C · el mismo montaje que el vault: rename al vault")
        p = big(os.path.join(bt, "arx", "home", "x"))
        ino = os.stat(p).st_ino
        q = response.quarantine_file(p)
        check("al vault, el mismo inodo", os.path.exists(str(q)) and os.stat(str(q)).st_ino == ino)

        print("D · lo que de verdad no se puede mover sin copiar")
        rot = os.path.join(WORK, "rotmpfs")
        mount("-t", "tmpfs", "-o", "size=16m,mode=0755", "tmpfs", at=rot)
        p0 = big(os.path.join(rot, "y"))
        sh("mount", "-o", "remount,ro", rot)
        fusefence.invalidate()
        q = response.quarantine_file(p0)
        check("otro sistema de ficheros de solo lectura: ni se mueve ni se toca (queda el hash)",
              q is None and os.path.exists(p0))
        ro = os.path.join(WORK, "ro")
        src = os.path.join(bt, "rosrc")
        p1 = big(os.path.join(src, "y"))
        mount("--bind", src, at=ro)
        sh("mount", "-o", "remount,bind,ro", ro)
        fusefence.invalidate()
        q = response.quarantine_file(os.path.join(ro, "y"))
        check("un bind de solo lectura del mismo Btrfs: el original no se puede quitar, pero queda una copia por "
              "reflink sin coste", getattr(q, "how", None) == "copy" and os.path.exists(p1), str(getattr(q, "how", q)))
        w = os.path.join(WORK, "open")
        mount("-t", "tmpfs", "-o", "size=16m,mode=0777", "tmpfs", at=w)
        fusefence.invalidate()
        p = big(os.path.join(w, "z"))
        q = response.quarantine_file(p)
        check("una raíz que escribe cualquiera: neutralizado en su sitio", getattr(q, "how", None) == "neutralized"
              and stat.S_IMODE(os.stat(p).st_mode) == 0 and not os.path.exists(os.path.join(w, ".arx-quarantine")))
    finally:
        for m in reversed(mounts):
            subprocess.run(["umount", "-l", m], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        shutil.rmtree(WORK, ignore_errors=True)
    ok, bad = sum(results), len(results) - sum(results)
    print(f"── {ok} pasan, {bad} fallan")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
