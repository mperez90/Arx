"""Arx: before dnf installs an Arx package, ask the installed Arx (/usr/lib/arx/rpm-guard). Only a refusal stops dnf."""
import os
import subprocess

import dnf
import dnf.exceptions

GUARD = "/usr/lib/arx/rpm-guard"
LIMIT_S = 120


class ArxGuard(dnf.Plugin):
    name = "arx"

    def pre_transaction(self):
        if self.base.conf.installroot != "/" or not os.access(GUARD, os.X_OK):
            return
        for pkg in self.base.transaction.install_set:
            if pkg.name != "arx":
                continue
            try:
                r = subprocess.run([GUARD, "%s-%s" % (pkg.version, pkg.release), pkg.localPkg() or ""],
                                   stdin=subprocess.DEVNULL, timeout=LIMIT_S, check=False)
            except (OSError, subprocess.TimeoutExpired):
                continue
            if r.returncode == 1:
                raise dnf.exceptions.Error("Arx %s-%s is not installed: Arx refused it" % (pkg.version, pkg.release))
