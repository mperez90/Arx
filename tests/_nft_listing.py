"""Lo que `nft -a -t list table inet arx` mostraría tras cargar unas órdenes: para probar que un segundo repaso no cambia nada
y que lo de antes se sustituye por su handle. No es un test."""
import re


def listing(*texts: str, first: int = 10) -> str:
    sets, counters, chains, handle = [], [], {}, first
    for line in "\n".join(texts).split("\n"):
        m = re.match(r"(add|insert) (set|counter|chain|rule) inet arx (\S+)\s*(.*)$", line)
        if not m:
            continue
        verb, what, name, rest = m.groups()
        if what == "set" and name not in sets:
            sets.append(name)
        elif what == "counter" and name not in counters:
            counters.append(name)
        elif what == "chain":
            chains.setdefault(name, [])
        elif what == "rule":
            rules = chains.setdefault(name, [])
            rules.insert(0 if verb == "insert" else len(rules), f"{rest} # handle {handle}")
            handle += 1
    out = ["table inet arx { # handle 1"]
    out += [f"\tcounter {n} {{ # handle 2\n\t}}" for n in counters] + [f"\tset {n} {{ # handle 3\n\t}}" for n in sets]
    for name, rules in chains.items():
        out += [f"\tchain {name} {{ # handle 4", *(f"\t\t{r}" for r in rules), "\t}"]
    return "\n".join(out) + "\n}\n"
