"""Un nf_tables de mentira para las pruebas: carga los guiones de `nft` que escribe Arx y contesta por netlink como el núcleo
(tablas, cadenas, reglas, conjuntos, generación). Cada regla es una expresión con su texto dentro (dos reglas son iguales si lo es su
texto), y otra con lo que decide.
Un guion entra entero o no entra; un conjunto o una cadena que se usan no se pueden borrar."""
import copy
import errno
import re
import struct
from unittest import mock

from arx.modules import dnsearly, nftrules, profile, response

HOOKS = {"prerouting": 0, "input": 1, "forward": 2, "output": 3, "postrouting": 4}


def attr(kind: int, body: bytes) -> bytes:
    return struct.pack("=HH", 4 + len(body), kind) + body + b"\0" * (-len(body) % 4)


class Kernel:
    def __init__(self, test):
        self.tables, self.gen, self.handle, self.loads, self.answers = {}, 1, 0, [], True
        self.same_meter = False        # hay versiones de nft que dejan poner un `meter` sobre el conjunto que ya creó otro igual
        for target, name, value in ((dnsearly, "_nft_request", self.request), (nftrules, "_load", self.load),
                                    (nftrules, "fits", self.fits), (nftrules, "texts", self.texts), (profile, "_nft_script", self.load), (nftrules, "signature", lambda: self.nft),
                                    (response, "_ruleset_generation", lambda: self.gen if self.answers else None)):
            p = mock.patch.object(target, name, value)
            p.start()
            test.addCleanup(p.stop)
        self.nft = "nft-1"
        p = mock.patch.dict(nftrules._known, clear=True)
        p.start()
        test.addCleanup(p.stop)

    # ── cargar
    def load(self, script: str) -> bool:
        self.loads.append(script)
        was = copy.deepcopy((self.tables, self.handle))
        for line in script.splitlines():
            if line.strip() and not self.order(line.strip()):
                self.tables, self.handle = was
                return False
        self.gen += 1
        return True

    def fits(self, script: str) -> bool:
        was = copy.deepcopy((self.tables, self.handle)), self.gen, len(self.loads)
        try:
            return self.load(script)
        finally:
            (self.tables, self.handle), self.gen = was[:2]
            del self.loads[was[2]:]

    def texts(self, chain: str, table: str = "arx") -> dict:
        return {h: does + (f' comment "{mark}"' if mark else "") for h, does, mark in self.rules(chain, table)}

    def order(self, line: str) -> bool:
        verb, what, _inet, table, *rest = re.split(r"\s+", line, maxsplit=5)
        name, more = rest[0] if rest else "", rest[1] if len(rest) > 1 else ""
        if what == "table":
            if verb == "delete":
                return self.tables.pop(table, None) is not None
            t = self.tables.setdefault(table, {"flags": 0, "chains": {}, "sets": {}})
            t["flags"] = 1 if "dormant" in line else 0
            t["owner"] = 0
            return True
        t = self.tables.get(table)
        if t is None:
            return False
        if what == "chain":
            return self.chain(t["chains"], verb, name, more)
        if what == "rule":
            return self.rule(t, t["chains"].get(name), verb, more)
        if what == "set":
            used = {n for c in t["chains"].values() for r in c["rules"] for n in self.uses(r[1])}
            return not (verb == "delete" and name in used) and self.set(t["sets"], verb, name, more)
        if what == "element":
            if name not in t["sets"]:
                return False
            t["sets"][name]["elements"] += [x.strip() for x in more.strip("{} ").split(",") if x.strip()]
        return True   # los contadores aquí no hacen falta

    @staticmethod
    def set(sets: dict, verb: str, name: str, more: str) -> bool:
        if verb != "add":
            if verb == "delete" or name not in sets:
                return sets.pop(name, None) is not None
            sets[name]["elements"].clear()
            return True
        kind, flags = re.search(r"\btype(?:of)? ([^;]+);", more), re.search(r"\bflags ([^;]+);", more)
        size, timeout = re.search(r"\bsize (\d+);", more), re.search(r"\btimeout (\d+)([mhd]);", more)
        spec = {"flags": sum({"interval": 4, "timeout": 16, "dynamic": 32}[f.strip()] for f in (flags.group(1).split(",") if flags else ())),
                "key": kind.group(1), "size": int(size.group(1)) if size else 0,
                "timeout": int(timeout.group(1)) * {"m": 60, "h": 3600, "d": 86400}[timeout.group(2)] * 1000 if timeout else 0}
        old = sets.setdefault(name, {**spec, "elements": []})
        return {k: v for k, v in old.items() if k != "elements"} == spec

    @staticmethod
    def chain(chains: dict, verb: str, name: str, more: str) -> bool:
        m = re.search(r"type (\w+) hook (\w+) priority (-?\d+); policy (\w+)", more)
        base = (m.group(1), HOOKS[m.group(2)], int(m.group(3)), int(m.group(4) == "accept")) if m else None
        if verb == "add":
            old = chains.setdefault(name, {"base": base, "rules": []})
            return base is None or old["base"] == base
        if name not in chains or (verb == "delete" and (chains[name]["rules"] or any(
                re.search(rf"\b(jump|goto) {name}$", r[1]) for c in chains.values() for r in c["rules"]))):
            return False
        if verb == "delete":
            del chains[name]
        else:
            chains[name]["rules"].clear()
        return True

    @staticmethod
    def uses(does: str) -> list[str]:
        return re.findall(r"@(\w+)", does) + re.findall(r" meter (\w+) ", does)

    def rule(self, table: dict, chain: dict | None, verb: str, more: str) -> bool:
        if chain is None:
            return False
        m = re.match(r'(?:(?:position|handle) (\d+) ?)?(.*?)(?: comment "([^"]*)")?$', more)
        at = len(chain["rules"]) if verb == "add" else 0
        if m.group(1):
            at = next((i for i, r in enumerate(chain["rules"]) if r[0] == int(m.group(1))), None)
            if at is None:
                return False
            if verb == "delete":
                del chain["rules"][at]
                return True
            at += verb == "add"
        for meter in re.findall(r" meter (\w+) ", more):
            if table["sets"].setdefault(meter, new := {"flags": 48, "key": "meter", "size": 0, "timeout": 0, "elements": []}) is not new and \
                    not self.same_meter:
                return False
        if any(n not in table["sets"] for n in self.uses(m.group(2))):
            return False
        self.handle += 1
        chain["rules"].insert(at, (self.handle, m.group(2), m.group(3) or ""))
        return True

    # ── contestar
    def request(self, msg: int, attrs: bytes, dump: bool = False, timeout: float = 2.0):
        if not self.answers:
            raise OSError(errno.EPERM, "")
        asked = [v.rstrip(b"\0").decode() for _k, v in nftrules._tlv(attrs)]
        t = self.tables.get(asked[0])
        if t is None:
            return errno.ENOENT
        if msg == dnsearly.NFT_MSG_GETTABLE:
            owner = attr(7, struct.pack("!I", t["owner"])) if t["owner"] else b""
            return [(dnsearly.NFT_MSG_NEWTABLE, attr(1, asked[0].encode() + b"\0") +
                     attr(2, struct.pack("!I", t["flags"] | (2 if t["owner"] else 0))) + owner)]
        if msg == nftrules.GETSET:
            return [(nftrules.NEWSET, attr(1, asked[0].encode() + b"\0") + attr(2, name.encode() + b"\0") +
                     attr(3, struct.pack("!I", x["flags"])) + attr(5, struct.pack("!I", len(x["key"]))) +
                     attr(9 | 0x8000, (attr(1, struct.pack("!I", x["size"])) if x["size"] else b"") + attr(2, x["key"].encode())) +
                     (attr(11, struct.pack("!Q", x["timeout"])) if x["timeout"] else b"")) for name, x in t["sets"].items()]
        if msg == dnsearly.NFT_MSG_GETRULE and len(asked) == 1:
            return [(dnsearly.NFT_MSG_NEWRULE, self.packed(*r, name)) for name, c in t["chains"].items() for r in c["rules"]]
        chain = t["chains"].get(asked[1])
        if chain is None:
            return errno.ENOENT
        if msg == nftrules.GETCHAIN:
            body = attr(1, asked[0].encode() + b"\0") + attr(3, asked[1].encode() + b"\0")
            if chain["base"]:
                kind, hook, prio, policy = chain["base"]
                body += attr(4 | 0x8000, attr(1, struct.pack("!I", hook)) + attr(2, struct.pack("!i", prio))) + \
                    attr(5, struct.pack("!I", policy)) + attr(7, kind.encode() + b"\0")
            return [(nftrules.NEWCHAIN, body)]
        return [(dnsearly.NFT_MSG_NEWRULE, self.packed(*r)) for r in chain["rules"]]

    @staticmethod
    def packed(handle: int, does: str, mark: str, chain: str = "") -> bytes:
        def expr(name: bytes, data: bytes) -> bytes:
            return attr(1, attr(1, name + b"\0") + attr(2 | 0x8000, data))
        exprs = expr(b"text", attr(1, does.encode())) + b"".join(expr(b"dynset", attr(1, n.encode() + b"\0")) for n in Kernel.uses(does))
        last = re.search(r"\b(accept|return|(?:jump|goto) \w+)$", does)
        if last:
            what, _, to = last.group(1).partition(" ")
            code = struct.pack("!i", {"accept": 1, "return": -5, "jump": -3, "goto": -4}[what])
            verdict = attr(1, code) + (attr(2, to.encode() + b"\0") if to else b"")
            exprs += expr(b"immediate", attr(1, b"\0\0\0\0") + attr(2 | 0x8000, attr(2 | 0x8000, verdict)))
        for word, name, data in ((" vmap ", b"lookup", attr(3, b"\0\0\0\0")), ("queue", b"queue", b""), ("notrack", b"notrack", b""),
                                 (" saddr set ", b"payload", attr(5, b"\0\0\0\1")), ("meta mark set", b"meta", attr(3, b"\0\0\0\1")),
                                 ("meta nftrace set", b"meta", attr(2, b"\0\0\0\x0c") + attr(3, b"\0\0\0\1"))):
            exprs += expr(name, data) if word in f" {does} " else b""
        user = bytes((0, len(mark) + 1)) + mark.encode() + b"\0" if mark else b""
        return (attr(2, chain.encode() + b"\0") if chain else b"") + attr(3, struct.pack("!Q", handle)) + attr(4 | 0x8000, exprs) + \
            (attr(7, user) if user else b"")

    # ── tocar
    def rules(self, chain: str, table: str = "arx") -> list:
        return self.tables[table]["chains"][chain]["rules"]

    def touched(self) -> None:
        self.gen += 1
