"""Field-lab variants: the same package with one of Arx's fanotify permission groups switched off.

Only for the field lab, applied to a throwaway CI checkout before packaging/build-deb.sh. It isolates whether a
host-level problem comes from those groups: a run that fails with them and passes without them points at them.

    python3 lab/field/variant.py noexecperm   # no FAN_OPEN_EXEC_PERM group (exec capture falls back to netlink)
    python3 lab/field/variant.py noperm       # neither that nor the FAN_OPEN_PERM group on sensitive files
"""
import sys

PATCHES = {
    "src/arx/modules/execfanwatch.py": (
        '    """full / partial / unavailable. Netlink sigue siendo la confirmación del exec."""\n',
        '    _state["mode"] = "unavailable"  # field-lab variant: this group is switched off\n'
        '    return "unavailable"\n',
    ),
    "src/arx/modules/filewatch.py": (
        "def start() -> bool:\n",
        '    _state["mode"] = "unavailable"  # field-lab variant: this group is switched off\n'
        "    return False\n",
    ),
}
VARIANTS = {
    "noexecperm": ["src/arx/modules/execfanwatch.py"],
    "noperm": ["src/arx/modules/execfanwatch.py", "src/arx/modules/filewatch.py"],
}


def main(variant: str) -> int:
    for path in VARIANTS[variant]:
        anchor, body = PATCHES[path]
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
