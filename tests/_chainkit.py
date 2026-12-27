"""Utilidades de las pruebas de la cadena de suministro (revisión 0.1.2, 05-A1/A2): llaves OpenPGP de usar y tirar con
gpg de verdad, firmas de verdad, y una copia de install.sh con esa llave dentro en lugar de la de Arx (lo mismo que
hace el lab de la CI). Nada de esto simula la criptografía: la comprobación la hacen gpgv, sqv o rpmkeys reales.
"""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "packaging"))

import pgp  # noqa: E402

INSTALL_SH = os.environ.get("ARX_INSTALL_SH") or os.path.join(ROOT, "packaging", "install.sh")


def have(*tools: str) -> bool:
    return all(shutil.which(t) for t in tools)


def years_ago(n: float) -> str:
    """La fecha de hace `n` años en el formato de --faked-system-time."""
    return time.strftime("%Y%m%dT%H%M%S", time.gmtime(time.time() - n * 365.25 * 86400))


def short_tmp(prefix: str = "g") -> str:
    """Un directorio temporal de ruta corta para un GNUPGHOME: el socket del agente de gpg no admite rutas de más de
    ~104 caracteres (macOS), y debajo van «/rkXXXXXXXX/p/S.gpg-agent.browser». Con un TMPDIR más largo, en /tmp;
    quien lo pide lo borra."""
    base = tempfile.gettempdir()
    if len(base) > 68 and os.path.isdir("/tmp"):
        base = "/tmp"
    d = tempfile.mkdtemp(prefix=prefix, dir=base)
    os.chmod(d, 0o700)
    return d


def kill_agents(home: str, wait: float = 20) -> None:
    """Para los procesos de gpg de ese GNUPGHOME (gpg-agent, keyboxd, dirmngr): si no, siguen vivos con sus sockets
    después de la prueba y pueden volver a escribir en un directorio ya borrado. Con plazo y dos intentos: si el agente
    se está cerrando justo entonces, gpg-connect-agent (hijo de gpgconf) espera una respuesta que ya no llega."""
    for _ in range(2):
        p = subprocess.Popen(["gpgconf", "--homedir", home, "--kill", "all"], stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        try:
            p.wait(timeout=wait)
            return
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)      # el grupo entero: el que espera es su hijo
            p.wait()


def rm_gnupg(home: str) -> None:
    """Borra un GNUPGHOME de prueba con sus procesos parados antes."""
    kill_agents(home)
    shutil.rmtree(home, ignore_errors=True)


class GPG:
    """Un GNUPGHOME desechable. `modern=True`: primaria solo para certificar y subclave de firma (como tras la
    ceremonia); `modern=False`: una primaria que firma, sin subclaves (la llave heredada)."""

    def __init__(self, name: str = "Arx TEST", modern: bool = True, algo: str = "rsa3072", past: str = ""):
        """`past` (AAAAMMDDTHHMMSS): la primaria y su primera subclave se crean en esa fecha (la subclave, de 1 año,
        puede estar ya caducada)."""
        self.home = short_tmp()
        self.algo = algo
        uid = f"{name} <test@arx.invalid>"
        when = ("--faked-system-time", past + "!") if past else ()
        self.run(*when, "--quick-gen-key", uid, algo, "cert" if modern else "sign,cert", "5y")
        self.primary = self.fprs()[0]
        if modern:
            self.run(*when, "--quick-add-key", self.primary, algo, "sign", "1y")
        self.signer = (self.fprs()[-1] if modern else self.primary) + "!"

    def add_subkey(self, expiry: str = "1y", past: str = "") -> str:
        """Una subclave de firma más (en `past`, si se da); pasa a ser la que firma. Devuelve su huella."""
        when = ("--faked-system-time", past + "!") if past else ()
        self.run(*when, "--quick-add-key", self.primary, self.algo, "sign", expiry)
        self.signer = self.fprs()[-1] + "!"
        return self.signer[:-1]

    def run(self, *args: str, **kw) -> subprocess.CompletedProcess:
        return subprocess.run(["gpg", "--homedir", self.home, "--batch", "--pinentry-mode", "loopback",
                               "--passphrase", "", *args], capture_output=True, check=True, timeout=180, **kw)

    def fprs(self) -> list[str]:
        out = self.run("--with-colons", "--list-keys").stdout.decode()
        return [ln.split(":")[9] for ln in out.splitlines() if ln.startswith("fpr:")]

    def armored(self) -> str:
        return self.run("--armor", "--export", self.primary).stdout.decode().strip()

    def sign(self, path: str, out: str | None = None) -> str:
        out = out or path + ".asc"
        self.run("--yes", "--local-user", self.signer, "--digest-algo", "SHA512", "--armor", "--detach-sign",
                 "-o", out, path)
        return out

    def revoke_subkey(self, fpr: str, compromised: bool = True) -> None:
        """Revoca una subclave con la secuencia de edit-key de repo-key.sh. Ojo: en el menú de gpg «1» es comprometida
        (código OpenPGP 2) y «2» es sustituida (código 1)."""
        reason = 1 if compromised else 2
        subprocess.run(["gpg", "--homedir", self.home, "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
                        "--command-fd", "0", "--edit-key", self.primary],
                       input=f"key {fpr}\nrevkey\ny\n{reason}\n\ny\nsave\n".encode(), capture_output=True,
                       check=True, timeout=120)

    def revoke(self) -> None:
        """Revoca la llave entera (la primaria) como comprometida, con la secuencia de escrow-legacy.sh."""
        subprocess.run(["gpg", "--homedir", self.home, "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
                        "--command-fd", "0", "--edit-key", self.primary],
                       input=b"revkey\ny\n1\ntest\n\ny\nsave\n", capture_output=True, check=True, timeout=120)

    def close(self) -> None:
        rm_gnupg(self.home)


def install_sh_with_key(armored: str, dest: str) -> str:
    """Copia de install.sh con `armored` como llave de Arx (el mismo camino que packaging/pgp.py sync)."""
    with open(INSTALL_SH, encoding="utf-8") as f:
        text = f.read()
    keys = pgp.parse(pgp.dearmor(armored))
    with open(dest, "w", encoding="utf-8") as f:
        f.write(pgp.embed(text, armored, keys))
    return dest


def write_exe(path: str, body: str) -> None:
    with open(path, "w") as f:
        f.write(body)
    os.chmod(path, 0o755)


def closed_bin(dest: str, tools: tuple[str, ...]) -> None:
    """Un directorio de PATH con solo estas herramientas reales (enlaces): para probar «sin gpgv»."""
    for t in tools:
        real = shutil.which(t)
        if real and not os.path.exists(os.path.join(dest, t)):
            os.symlink(real, os.path.join(dest, t))


BASIC_TOOLS = ("mktemp", "rm", "awk", "cut", "cat", "tr", "chmod", "cp", "mv", "mkdir", "dirname", "grep", "base64",
               "od", "sha256sum", "shasum", "head", "sed", "sh")


def build_rpm(workdir: str, name: str = "arx") -> str:
    """Un .rpm noarch mínimo con rpmbuild (solo si lo hay: la familia RHEL de la CI)."""
    top = os.path.join(workdir, "rpmtop")
    os.makedirs(os.path.join(top, "SPECS"), exist_ok=True)
    spec = os.path.join(top, "SPECS", "t.spec")
    with open(spec, "w") as f:
        f.write(f"Name: {name}\nVersion: 9.9.9\nRelease: 1\nSummary: t\nLicense: MIT\nBuildArch: noarch\n"
                "%description\nt\n%install\nmkdir -p %{buildroot}/usr/share/arxt\n"
                "echo t > %{buildroot}/usr/share/arxt/f\n%files\n/usr/share/arxt/f\n")
    subprocess.run(["rpmbuild", "--define", f"_topdir {top}", "-bb", spec], capture_output=True, check=True,
                   timeout=300)
    out = os.path.join(top, "RPMS", "noarch", f"{name}-9.9.9-1.noarch.rpm")
    return out


def rpmsign(gpg: GPG, path: str) -> None:
    subprocess.run(["rpmsign", "--addsign", "--define", f"_gpg_name {gpg.signer}", "--define",
                    f"__gpg {shutil.which('gpg')}", "--define", f"_gpg_path {gpg.home}",
                    "--define", "_gpg_digest_algo sha512", path],
                   capture_output=True, check=True, timeout=300, env={**os.environ, "GNUPGHOME": gpg.home})
