"""Field-lab variants: the same package with part of Arx's fanotify permission handling changed.

Only for the field lab, applied to a throwaway CI checkout before packaging/build-deb.sh. It isolates whether a
host-level problem comes from those groups: a run that fails with them and passes without them points at them.

    python3 lab/field/variant.py noexecperm   # no FAN_OPEN_EXEC_PERM group (exec capture falls back to netlink)
    python3 lab/field/variant.py noperm       # neither that nor the FAN_OPEN_PERM group on sensitive files
    python3 lab/field/variant.py execnoread   # the exec group answers at once, without reading /proc first
"""
import sys

EXEC = "src/arx/modules/execfanwatch.py"
FILE = "src/arx/modules/filewatch.py"
OFF_EXEC = (EXEC, '    """full / partial / unavailable. Netlink sigue siendo la confirmación del exec."""\n',
            '    _state["mode"] = "unavailable"  # field-lab variant: this group is switched off\n'
            '    return "unavailable"\n')
OFF_FILE = (FILE, "def start() -> bool:\n",
            '    _state["mode"] = "unavailable"  # field-lab variant: this group is switched off\n'
            "    return False\n")
NO_READ = (EXEC, '    """Ni una excepción de captura puede dejar un exec esperando permiso."""\n',
           "    try:  # field-lab variant: answer at once, no /proc reads while the exec waits\n"
           "        _respond(fd, efd)\n"
           "    finally:\n"
           "        try:\n"
           "            os.close(efd)\n"
           "        except OSError:\n"
           "            pass\n"
           "    return\n")
VARIANTS = {"noexecperm": [OFF_EXEC], "noperm": [OFF_EXEC, OFF_FILE], "execnoread": [NO_READ]}


def main(variant: str) -> int:
    for path, anchor, body in VARIANTS[variant]:
        with open(path, encoding="utf-8") as f:
            text = f.read()
        if text.count(anchor) != 1:
            print(f"{path}: anchor not found exactly once; the variant would not be what it says", file=sys.stderr)
            return 1
        with open(path, "w", encoding="utf-8") as f:
            f.write(text.replace(anchor, anchor + body))
        print(f"{variant}: patched {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
