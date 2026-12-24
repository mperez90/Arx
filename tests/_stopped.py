"""Test helper: systemd says the units are stopped and nothing is left in their cgroups (what selfprotect.unit_gone
reads), as on a server where the stop went through. A test about the other answer patches it itself."""
import contextlib
from unittest import mock

from arx import sdbus
from arx.modules import selfprotect

STOPPED = {"ActiveState": "inactive", "MainPID": "0"}


@contextlib.contextmanager
def units_stopped():
    with mock.patch.object(sdbus, "show", lambda unit, props: dict(STOPPED)), \
            mock.patch.object(selfprotect, "_cgroup_members", lambda unit, root=None: []), \
            mock.patch.object(selfprotect, "_unit_procs", lambda unit: False):
        yield
