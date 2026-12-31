"""Arx · gatesign: Arx's signing keys live with the gate (0.1.2)

Five keys speak for Arx to the outside:

  · witness.key: the heartbeats to the witnesses (witness.py) and the proof of a pairing;
  · node.key: what this node sends to the Arx network and its relay (peers, beacon, canaryecho, extanchor);
  · node.x25519: what the network wraps for this node as a juror (the content key of a sample: sealbox.unwrap_key);
  · logchain.key, logchain.tree and logchain.sign: the seals of the incident log (logchain.py: the evolving HMAC key and the public
    seal of each epoch).

They are read and written only by the gate (arx-gate.service). With self-protection and the BPF LSM the pinned set
lists them next to the account secrets (selfprotect.Keeper._keys_guard): only the registered gate, or the relay of an
upgrade, opens them. Everyone else asks the gate over its socket, and the gate signs only the kinds of message it
expects, with their fields checked, never bytes it is handed:

  · the guardian (the verified main process of arx.service): its heartbeats, its node's network messages, the seals of
    the incident log and the log anchor that goes in a heartbeat;
  · the ExecStopPost of arx.service (its ControlPID, asked to systemd at that moment): the last heartbeat and the last
    lines of a stop;
  · the CLI, with an account permission (or the word, on a server without accounts): pairing with a witness, a
    heartbeat now, a pause, removing a witness, the log anchor and a network sync.

When the gate does not answer there is no signature, and the key is not read in its place: the witness hears nothing
and says so. A MAC check (yes or no, nothing signed) is open to anyone, with a cap per process and minute.

On a host without the gate (no arx-gate.service: a container, a build without systemd) the keys stay where they were
and whoever needs one reads it, as before. Once a gate holds them (its unit is installed, or its sealed state says
so), the other processes never read them again, and a key the kernel refuses to open is never taken for a missing one.
"""
from __future__ import annotations

import base64
import contextlib
import errno
import json
import os
import secrets
import threading
import time

from arx import config, ed25519
from arx.modules import keyfiles, sameinode
from arx.modules import treeops

WITNESS, NODE, X25519 = "witness", "node", "x25519"
FILES = {WITNESS: "witness.key", NODE: "node.key", X25519: "node.x25519"}
LOG_FILES = ("logchain.key", "logchain.sign", "logchain.tree")
KEY_FILES = (FILES[WITNESS], FILES[NODE], FILES[X25519], *LOG_FILES)

# what the gate answers (selfprotect.Keeper._answer hands these to the signer)
OPS = ("sign_keys", "sign_beat", "sign_pair", "sign_node", "sign_obs", "sign_seen", "sign_unwrap",
       "lc_state", "lc_seal", "lc_check", "lc_evolve", "lc_rekey", "lc_genesis", "lc_sign_start", "lc_cert",
       "lc_promote",
       "lc_discard", "lc_anchor")
BODY_OPS = ("sign_beat", "sign_node", "lc_seal", "lc_check")
SERVICE, STOP, CLI = "service", "stop", "cli"
# the network messages a node signs (peers, beacon, canaryecho, extanchor): nothing else
NODE_CTX = ("arx-beat-v1", "arx-req-v1", "arx-vote-v1", "arx-samples-v1", "arx-report-v1", "arx-anchor-v1",
            "arx-life-v1", "arx-alerts-v1")
NODE_SKEW_S = 3600
# what each account permission lets the CLI ask for (the grant's operation, accounts._slug of its action)
CLI_USES = {"beat": (("maintain", "configure"), ("witness-test", "witness-pause", "witness-remove",
                                             "canaries-own-zone")),
            "beat_stop": (("configure",), ("witness-remove",)),
            "pair": (("configure",), ("witness-add",)),
            "anchor": (("configure",), ("witness-add", "log-anchor")),
            "node": (("configure",), ("network-sync",)),
            "alerts": (("configure",), ("witness-alerts",)),
            "seen": (("configure",), ("witness-add",))}
CHECK_PER_MIN = 240          # MAC checks (lines) per process and minute for anyone but the guardian
CHECK_ALL_PER_MIN = 2400     # and for all of them together
STOP_OPS = ("sign_beat", "lc_seal", "lc_state", "lc_check")   # what the ExecStopPost of a stop may ask for
VOUCH_RECENT_S = 120.0       # a memory restart the ExecStopPost confirmed, for the reason of its last beat
CHECK_MAX = 64               # lines per check request
STARTED_TOL_S = 2.0          # a heartbeat's process start, against the one the gate reads from /proc
STOP_OK_S = 10.0             # the gate trusts a ControlPID it asked systemd about for this long
TIMEOUT_S = 3.0
SAY_S = 2.0            # el guardián que se va no espera más al gate
ON_RESTART_S = 600     # `arx protect on` reinicia Arx al ponerla: hasta cuándo, desde que se puso, se le espera
LEFT_S = 120           # dijo que se iba y sigue: la parada no llegó a ser
REPLY_MAX = 4 << 20          # a sealed answer (a heartbeat's signature, a batch of seals) fits in this
SEEN_CTX = "arx-witness-seen-v1"
NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
CLOEXEC = getattr(os, "O_CLOEXEC", 0)


STOP_DRAIN_S = 2.0      # gate-vuelve: al irse, lo que espera a que acabe lo que el firmante está contestando


class Unavailable(Exception):
    """The gate did not sign: it is not answering, or it refused (`why`). Nothing is signed in its place."""

    def __init__(self, why: str = "silent"):
        super().__init__(why)
        self.why = why


class Waiting(Exception):
    """In the gate: a key the kernel does not let it open yet (the pinned set that lists it is handed over later)."""


# ── who holds the keys ───────────────────────────────────────────────────────
_SIGNER: list = [None]          # the signer of this process (only in the gate)
_HELD: list = [None]            # tests: force held() either way
_AUTH: dict = {}                # the CLI's account permission for this process (set_auth)
_PUBS: dict = {}                # the public keys the gate gave, per process


def in_gate() -> bool:
    return _SIGNER[0] is not None


def signer():
    return _SIGNER[0]


def _gate_unit() -> str:
    from arx.modules import gate
    return gate.UNIT_PATH


def _sealed_says_held() -> bool:
    """The gate's sealed state records that it holds the keys (it only ever adds that mark)."""
    from arx import accounts
    try:
        d = config.read_json(config.state_dir() / accounts.GATE_STATE, {})
    except Exception:  # noqa: BLE001 - unreadable: the unit decides
        return False
    return isinstance(d, dict) and isinstance(d.get("keys"), dict) and d["keys"].get("held") is True


def held() -> bool:
    """Outside the gate: do the keys live with the gate? Yes where its unit is installed, or once its sealed state says
    it holds them. In the gate itself, no: it is the one that reads them."""
    if _HELD[0] is not None:
        return bool(_HELD[0])
    if in_gate():
        return False
    try:
        if os.path.exists(_gate_unit()):
            return True
    except Exception:  # noqa: BLE001
        pass
    return _sealed_says_held()


def only_here() -> None:
    """Before reading (or making) one of these keys from its file in this process: Unavailable where the gate holds them.
    It reads its own files, and nobody else makes one or sets one aside."""
    if held():
        raise Unavailable("held")


def set_auth(gate_creds: dict | None) -> None:
    """The CLI: what accounts.authorize_creds gave for the gate (its grant, or the word), for every signature this
    process asks for."""
    _AUTH.clear()
    for k in ("grant", "word"):
        v = (gate_creds or {}).get(k)
        if isinstance(v, str) and v:
            _AUTH[k] = v


# ── asking the gate ──────────────────────────────────────────────────────────
def ask(op: str, body: dict | None = None, timeout: float = TIMEOUT_S, **fields) -> dict:
    """One request to the gate. `body`: what goes in the request's body (a heartbeat, a batch of lines). Raises
    Unavailable if the gate does not answer or does not sign."""
    from arx.modules import selfprotect
    req = {"op": op, **fields, **_AUTH}
    if body is not None:
        # en la misma línea si cabe (el gate lee hasta REQUEST_MAX del guardián y REQUEST_SMALL de los demás); si no,
        # en un cuerpo (selfprotect.exchange, W1)
        inline = (selfprotect.REQUEST_MAX if config.in_service() else selfprotect.REQUEST_SMALL) - 512
        if len(json.dumps({**req, "data": body})) <= inline:
            req["data"] = body
        else:
            req["content"] = body
    try:
        r = selfprotect.ask_gate(req, timeout=timeout, limit=REPLY_MAX)
    except Exception as e:  # noqa: BLE001 - a broken answer is no answer
        raise Unavailable(type(e).__name__) from None
    if not isinstance(r, dict):
        raise Unavailable("silent")
    if not r.get("ok"):
        if r.get("why") == "agent":
            _PUBS.clear()
        raise Unavailable(str(r.get("why") or "refused")[:80])
    return r


def pubs() -> dict:
    """The public keys of the witness and node keys: from the gate (held) or from the files (here)."""
    if not held():
        from arx import consensus, sealbox
        from arx.modules import peers, witness
        return {WITNESS: witness.public_hex(), NODE: ed25519.public_key(consensus.node_secret()).hex(),
                X25519: sealbox.x25519(peers.x25519_secret(), sealbox.BASE).hex()}
    if not _PUBS:
        r = ask("sign_keys")
        for k in (WITNESS, NODE, X25519):
            if _hex(r.get(k), 64):
                _PUBS[k] = r[k]
    if not all(_hex(_PUBS.get(k), 64) for k in (WITNESS, NODE, X25519)):
        raise Unavailable("keys")
    return dict(_PUBS)


def seal_beat(beat: dict) -> dict:
    """A heartbeat sealed by the gate: {"payload", "sig"} (consensus.seal), over what the gate read and added."""
    from arx import consensus
    sent = json.loads(json.dumps(beat))
    r = ask("sign_beat", body={"beat": sent})
    add = r.get("add") if isinstance(r.get("add"), dict) else {}
    full = {**sent, **add}
    payload = consensus.canonical(full)
    sig = str(r.get("sig") or "")
    try:
        ok = ed25519.verify(bytes.fromhex(pubs()[WITNESS]), payload, bytes.fromhex(sig))
    except ValueError:
        ok = False
    if not ok:
        raise Unavailable("sig")
    return {"payload": base64.b64encode(payload).decode(), "sig": sig}


def seal_node(obj: dict) -> dict:
    """A network message sealed with the node key by the gate: {"payload", "sig"}."""
    from arx import consensus
    sent = json.loads(json.dumps(obj))
    r = ask("sign_node", body={"obj": sent})
    add = r.get("add") if isinstance(r.get("add"), dict) else {}
    payload = consensus.canonical({**sent, **add})
    return {"payload": base64.b64encode(payload).decode(), "sig": str(r.get("sig") or "")}


def say_leaving(why: str) -> bool:
    """El guardián se va: el motivo, al gate y en este servidor, antes que a ninguna red. Sin gate, a su propio disco."""
    from arx import consensus
    from arx.modules import life
    if not consensus._gate_holds():
        life.say(why)
        return True
    ask("sign_node", timeout=SAY_S, body={"obj": {"ctx": life.CTX, "net": "", "node": consensus.node_public(),
                                                  "at": int(time.time()), "ask": {"leaving": why, "only": True}}})
    return True


def unwrap_key(wrap: dict, net: str, case_id: str, sha: str) -> bytes:
    """The content key of a sample wrapped for this node (sealbox.unwrap_key), opened by the gate with the node's X25519
    key: the key of that sample, never the node's. ValueError if it is not for this node or the gate does not open it."""
    try:
        r = ask("sign_unwrap", wrap=wrap, net=net, case_id=case_id, sha=sha)
    except Unavailable as e:
        raise ValueError(f"not opened by the gate ({e.why})") from None
    try:
        key = bytes.fromhex(str(r.get("key") or ""))
    except ValueError:
        key = b""
    if len(key) != 32:
        raise ValueError("bad key")
    return key


def obs_salt(at: int) -> str:
    r = ask("sign_obs", at=int(at))
    if not _hex(r.get("salt"), 64):
        raise Unavailable("salt")
    return r["salt"]


# ── the incident log, from outside the gate ──────────────────────────────────
_checks_lock = threading.Lock()


def lc_check(bodies: list) -> list:
    """Do these lines carry the seal of the key of now? [True | False | None (not of this epoch, or not checkable)]."""
    out: list = []
    for i in range(0, len(bodies), CHECK_MAX):
        part = bodies[i:i + CHECK_MAX]
        try:
            r = ask("lc_check", body={"bodies": part})
        except Unavailable:
            out += [None] * len(part)
            continue
        got = r.get("checks") if isinstance(r.get("checks"), list) else []
        out += [g if isinstance(g, bool) else None for g in got[:len(part)]] + [None] * (len(part) - len(got))
    return out


# ── in the gate ──────────────────────────────────────────────────────────────
def _hex(v, n: int) -> bool:
    return isinstance(v, str) and len(v) == n and all(c in "0123456789abcdef" for c in v)


def _read_hex(path) -> bytes:
    """A key file of 64 hex characters. FileNotFoundError, PermissionError or ValueError (not a key)."""
    fd = os.open(path, os.O_RDONLY | NOFOLLOW | CLOEXEC)
    try:
        raw = os.read(fd, 256)
    finally:
        os.close(fd)
    key = bytes.fromhex(raw.decode("ascii").strip())
    if len(key) != 32:
        raise ValueError("not a key")
    return key


HOLD_OWNER = keyfiles.OWNER   # sus retenciones en el conjunto (bpflsm.SecretGuard.hold_file): solo las suelta keyfiles
ORPHAN_AGE_S = 300.0   # un temporal más reciente puede ser de un gate que aún vive (un relevo): no se toca


def _drop_orphans(now: float | None = None, young: bool = False, held=None) -> int:
    """The temporary key files a gate before this one left behind (it ended between creating one and putting it in its
    place): claimed first (renamed to a name of this gate), checked again (the same file, one name, a regular file) and
    only then overwritten with zeros and removed. Only names that are Arx's own temporaries for its keys
    (statefile.KEY_TEMP, the same pattern the walkers of the state leave alone) in the state directory, never one this
    gate holds (`held(dev, ino)`: it is writing it now), and older than ORPHAN_AGE_S unless `young` (the first sweep
    after this gate starts, with its set: nothing of another gate is being written then); the caller does not run it
    while another gate is registered (Signer.tick). How many."""
    import stat as _stat
    from arx import statefile
    now = time.time() if now is None else now
    d = config.state_dir()
    n = 0
    try:
        names = os.listdir(d)
    except OSError:
        return 0
    for name in names:
        if not statefile.KEY_TEMP.match(name):
            continue
        try:
            st = os.stat(d / name, follow_symlinks=False)
        except OSError:
            continue
        claimed = name.startswith(".arx-orphan.")       # N2: ya reclamado (y comprobado) antes: sin esperar más
        if not _stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or \
                (not claimed and not young and now - st.st_mtime < ORPHAN_AGE_S):
            continue
        if held is not None and held(st.st_dev, st.st_ino):
            continue                                     # lo está escribiendo este gate
        claim = d / f".arx-orphan.{secrets.token_hex(8)}"
        try:
            os.rename(d / name, claim)           # nadie más lo pone ya en su ruta con ese nombre
        except OSError:
            continue
        try:
            fd = os.open(claim, os.O_RDWR | NOFOLLOW | CLOEXEC)
        except OSError:
            continue
        try:
            fst = os.fstat(fd)
            if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino) or fst.st_nlink != 1 or \
                    not _stat.S_ISREG(fst.st_mode):
                os.rename(claim, d / name)       # otro fichero: se deja como estaba
                continue
            if fst.st_size:
                os.pwrite(fd, bytes(fst.st_size), 0)
                os.fsync(fd)
            treeops.remove(claim, missing_ok=False)
            n += 1
        except OSError:
            pass
        finally:
            os.close(fd)
    return n


def _create_hex(path, signer=None, raw: bytes | None = None) -> bytes:
    """A new key (0600), unless another one appeared meanwhile (then that one), written apart (keyfiles.Apart): held in
    the pinned set while still empty (`signer`: its guard_new and its set) and linked into place (never over another).
    `raw`: the key (a key put back from memory)."""
    from arx.modules import keyfiles
    raw = os.urandom(32) if raw is None else raw
    guard, sec = (signer.guard_new, signer._sec()) if signer is not None else (None, None)
    there = False
    with keyfiles.Apart(path, guard, sec, suffix="tmp") as w:   # N3: un nombre que no se adivina
        os.write(w.fd, (raw.hex() + "\n").encode("ascii"))
        os.fsync(w.fd)
        try:
            w.place(link=True)
        except FileExistsError:
            there = True                 # otra apareció entretanto: esa (lo de aquí sale, cerrado, del conjunto)
    if there:
        return _read_hex(path)
    config._fsync_dir(os.path.dirname(path))   # con ella se firma desde ya: que un corte de luz no traiga otra
    return raw


def proc_started(pid: int) -> float | None:
    """When that process started, as witness._started computes it for itself (wall clock minus uptime plus its start)."""
    try:
        with open(f"/proc/{int(pid)}/stat", "rb") as f:
            ticks = int(f.read().rsplit(b")", 1)[1].split()[19])
        with open("/proc/uptime", "rb") as f:
            up = float(f.read().split()[0])
    except (OSError, ValueError, IndexError):
        return None
    return round(time.time() - up + ticks / os.sysconf("SC_CLK_TCK"), 1)


def _boot_id() -> str | None:
    try:
        with open("/proc/sys/kernel/random/boot_id", "rb") as f:
            return f.read().decode("ascii", "replace").strip()
    except OSError:
        return None


def seen_statement(code: str, pub: str, pin: str, host: str, seen) -> bytes:
    """What a witness signs with its own key when a host pairs again: what it saw of that host's previous Arx."""
    from arx import consensus
    return consensus.canonical({"ctx": SEEN_CTX, "code": str(code).strip().upper(), "pub": pub, "pin": pin,
                                "host": str(host)[:128], "seen": seen})


class Signer:
    """In the gate: the five keys, and what it signs (or opens) for whom."""

    def __init__(self, keeper=None, starting: bool = False):
        self.keeper = keeper
        # el gate que arranca, hasta su primer repaso (note_held): aún no sabe si le van a pasar un conjunto
        self.starting = bool(starting)
        self.lock = threading.RLock()
        self.cache: dict[str, bytes] = {}
        self.waiting: str | None = None
        self.checks: dict = {}
        self._stops: dict = {}
        self._pubs: dict[str, tuple[bytes, str]] = {}     # la pública de cada llave (calcularla cuesta milisegundos)
        self.pause: dict | None = None                     # la pausa que firmó en un latido de la CLI (G2)
        self.log_copy: dict[str, bytes] = {}               # lo último escrito de logchain.key y logchain.sign (G3)
        self._swept = False                                # el primer repaso de los temporales, con su conjunto
        self._failed: set[str] = set()                     # las que no se pudieron reponer (dicho una vez)
        self.full: dict | None = None                      # el conjunto sin sitio para una llave (hasta reiniciar)
        self.log_ident: dict[str, tuple[int, int]] = {}    # el fichero (dispositivo, inodo) que escribió (M1b)
        self._retiring: list[tuple] = []                   # los sustituidos que falta poner a ceros o soltar (K1c)
        self.orphans_gone: int | None = None               # los temporales de un gate de antes, ya quitados (O1)
        self.leaving = False                               # gate-vuelve: el gate se va; desde aquí, «leaving»
        self._flight = threading.Condition()
        self._busy = 0                                     # las peticiones que está contestando
        self._life = None                                  # la llave de vida de este gate (life.Life), solo en memoria
        # por qué dijo el guardián que se iba, si el gate lo avala: {id del guardián, why, until, at}
        self._left: dict | None = None
        # con la autoprotección apagada arrancó este gate (note_held), y desde cuándo la ve puesta (see_protection)
        self.began_off = False
        self._on_at: float | None = None
        self._said = False                                 # su adiós ya está en el disco
        _SIGNER[0] = self
        from arx.modules import logchain
        logchain._KEY_HOOKS.update(new=self.guard_new, written=self._log_written, listed=self.listed,
                                   set=self._sec, retire_later=self._retire_later, room=self.tree_room)


    def close(self) -> None:
        if _SIGNER[0] is self:
            _SIGNER[0] = None
            from arx.modules import logchain
            logchain._KEY_HOOKS.update(new=None, written=None, listed=None, set=None, retire_later=None,
                                       room=None)
        for entry in self._retiring:
            with contextlib.suppress(OSError):
                os.close(entry[0])
        self._retiring.clear()
        self._life = None
        self.cache.clear()
        self.log_copy.clear()

    # G3: a new key file goes to the pinned set empty, before the key is written into it
    def _sec(self):
        k = self.keeper
        return getattr(k, "sec", None) if k is not None else None

    @staticmethod
    def _ident(fd: int) -> tuple[int, int, int]:
        from arx.modules import bpflsm
        st = os.fstat(fd)
        return bpflsm.kernel_dev_of(fd, st.st_dev), st.st_ino, bpflsm.file_generation(fd)

    # TOTP_ROOM: lo que las llaves dejan siempre libre en el conjunto: el fichero de los secretos de las cuentas se
    # reescribe poniendo el nuevo antes de soltar el de antes (Keeper._write_totp), y eso no puede quedarse sin sitio
    TOTP_ROOM = 1

    def guard_new(self, fd: int, old: int | None = None, path=None):
        """The pinned set keeps this (still empty) file before anything is written into it, and no update of the set
        drops it while it is written apart (hold_file): only keyfiles lets it go, once its descriptor is closed. `old`,
        the file it replaces, stays in the set until it is overwritten and closed (keyfiles.retire). The keys leave
        TOTP_ROOM free; a key that replaces another may use it for that while (the secrets file waits a turn): with no
        room even so, nothing is written (OSError, said in the gate's status until the next reboot): the set never drops
        another file to make room. Without a set there is nothing to wait for. Its key in the set, or None."""
        sec = self._sec()
        if sec is None:
            return None
        from arx.modules import bpflsm
        new = self._ident(fd)
        cap = getattr(sec, "files_cap", None)
        cap = cap if isinstance(cap, int) else bpflsm.MAX_SEC_FILES   # el tope de ESE conjunto (uno de antes, menor)
        room = cap if old is not None else cap - self.TOTP_ROOM
        if len(sec.files) >= room:
            self.full = {"at": time.time(), "cap": cap}
            raise OSError(errno.ENOSPC, "the pinned set has no room for another key file")
        if isinstance(sec, bpflsm.SecretGuard):
            st = os.fstat(fd)
            sec.hold_file(*new, owner=HOLD_OWNER, ident=(st.st_dev, st.st_ino))
        else:
            sec.add_file(*new)
        self.full = None
        return new

    def tree_room(self) -> bool:
        """0.1.3 (fsseal): does the pinned set hold every file Arx keeps in it (the accounts' secrets, tpm-auth.key and
        KEY_FILES) and still leave room to replace one? A set of an earlier version, adopted until the reboot, may be
        smaller: logchain.tree is not made then."""
        sec = self._sec()
        cap = getattr(sec, "files_cap", None)
        return sec is None or not isinstance(cap, int) or cap >= len(KEY_FILES) + 2 + self.TOTP_ROOM

    def listed(self, fd: int) -> bool:
        """Is this one of the key files the pinned set keeps? (only those are written in place, and only those are
        overwritten and released when a key replaces them). Never the gate's other files there (tpm-auth.key, the
        accounts' secrets file, its sealed state), whatever path they are reached by."""
        sec = self._sec()
        if sec is None:
            return True
        d, i, _g = self._ident(fd)
        return bool(sec.lists(d, i)) and (d, i) not in self._others()

    def _others(self) -> set:
        """(device, inode) of what the gate keeps in the set or seals that is not a signing key."""
        k = self.keeper
        out: set = set()
        if k is None:
            return out
        with contextlib.suppress(Exception):
            out |= {(f[0], f[1]) for f in k._auth_guard()}
        ino = getattr(k, "totp_inode", None)
        if ino:
            out.add((ino[0], ino[1]))
        from arx import accounts
        for path in (config.state_dir() / accounts.GATE_STATE,):
            try:
                fd = os.open(path, os.O_RDONLY | NOFOLLOW | CLOEXEC)
            except OSError:
                continue
            try:
                d, i, _g = self._ident(fd)
                out.add((d, i))
            finally:
                os.close(fd)
        return out

    def _log_written(self, name: str, data: bytes, ident: tuple[int, int] | None = None) -> None:
        self.log_copy[name] = bytes(data)
        if ident is not None:
            self.log_ident[name] = (int(ident[0]), int(ident[1]))

    def _retire_later(self, fd: int, d=None) -> None:
        self._retiring.append((fd, d))

    def _other_gate(self) -> bool:
        """Is another gate registered in the pinned set (the one before, in a handover)?"""
        from arx.modules import bpflsm
        sec = self._sec()
        me = os.getpid()
        for entry in list(getattr(sec, "who", None) or ()):
            try:
                tgid, role = int(entry[0]), int(entry[1])
            except (TypeError, ValueError, IndexError):
                continue
            if role != getattr(bpflsm, "ROLE_GATE", -1) or tgid == me:
                continue
            from arx.modules import selfprotect
            st = selfprotect._stat(tgid)
            born = entry[2] if len(entry) > 2 else None
            if st is None or (born is not None and int(born) != st[1]):
                continue         # ya no vive, o su número es ahora de otro proceso
            return True
        return False

    def tick(self) -> None:
        """Every turn of the gate: a key file that disappeared while the gate runs is put back from memory (guarded,
        as a new one), and it is said; what a replaced key file still needs (zeros, out of the set) is tried again; and
        the temporaries a gate before left behind go (O1), once no other gate is registered."""
        from arx.modules import logchain
        for _ in range(len(self._retiring)):   # los de ahora (otro hilo puede añadir uno: va a la vuelta siguiente)
            logchain._retire(*self._retiring.pop(0))
        if self.waiting_for_set():
            return      # sin registrar aún: ni se repone nada (iría fuera del conjunto) ni se abre un temporal suyo
        with contextlib.suppress(OSError, ValueError, Unavailable, Waiting):
            self.life()     # cada gate que arranca es una vida, pregunte o no un testigo
        if not self._other_gate():   # O1: en cada vuelta (uno reciente se mira otra vez cuando ya no lo es)
            sec = self._sec()
            # el primer repaso con su conjunto, también los recientes: lo que dejó a medias un gate que ya no está
            # (los del que aún viviera los ve _other_gate) no se queda fuera del conjunto hasta ORPHAN_AGE_S
            young = sec is not None and not self._swept
            held = getattr(sec, "holds", None)
            self.orphans_gone = (self.orphans_gone or 0) + _drop_orphans(young=young,
                                                                         held=held if callable(held) else None)
            self._swept = self._swept or sec is not None
        for name in (WITNESS, NODE, X25519):
            key = self.cache.get(name)
            if key is None:
                continue
            path = config.state_dir() / FILES[name]
            if not os.path.lexists(path):
                try:
                    _create_hex(path, self, raw=key)
                except OSError as err:
                    self._unrestored(FILES[name], err)   # N3: dicho; se intenta otra vez en la vuelta siguiente
                    continue
                self._restored(FILES[name])
        from arx.modules import logchain
        for name, data in list(self.log_copy.items()):
            path = config.state_dir() / name
            if os.path.lexists(path):
                continue
            try:
                logchain._put_back(path, data)
            except OSError as err:
                self._unrestored(name, err)
                continue
            self._restored(name)

    def _restored(self, name: str) -> None:
        self._failed.discard(name)
        k = self.keeper
        if k is not None:
            try:
                k._event("self_key_restored", key=name)
            except Exception:  # noqa: BLE001
                pass

    def _unrestored(self, name: str, err: OSError) -> None:
        """A key file that disappeared and could not be put back: said once (until it is back)."""
        if name in self._failed:
            return
        self._failed.add(name)
        k = self.keeper
        if k is not None:
            try:
                k._event("self_key_unrestored", key=name, why=errno.errorcode.get(err.errno or 0, type(err).__name__))
            except Exception:  # noqa: BLE001
                pass

    # the witness and node keys
    def seed(self, name: str) -> bytes:
        with self.lock:
            got = self.cache.get(name)
            if got is not None:
                return got
            path = config.state_dir() / FILES[name]
            created = False
            if self.waiting_for_set():
                self.waiting = name
                raise Waiting(name)   # sin registrar aún, el núcleo le negaría abrirla; una nueva iría fuera del conjunto
            try:
                key = _read_hex(path)
            except FileNotFoundError:
                key = _create_hex(path, self)
                created = True
            except PermissionError:
                self.waiting = name
                raise Waiting(name) from None
            self.waiting = None
            self.cache[name] = key
        self._pubs[name] = (key, _public(name, key))
        self._note(name, self._pubs[name][1], created)
        return key

    def _note(self, name: str, pub: str, created: bool) -> None:
        """The gate's sealed state keeps that it holds the keys and their public halves; a key it held that comes back
        different (deleted and made again) is said."""
        k = self.keeper
        if k is None or not isinstance(getattr(k, "auth", None), dict):
            return
        rec = k.auth.get("keys") if isinstance(k.auth.get("keys"), dict) else {}
        before = rec.get(name)
        if before == pub and rec.get("held") is True:
            return
        if before and before != pub:
            try:
                k._event("self_key_replaced", key=FILES[name], created=created)
            except Exception:  # noqa: BLE001
                pass
        k.auth["keys"] = {**rec, "held": True, name: pub}
        try:
            k._persist_auth()
        except Exception:  # noqa: BLE001 - kept in memory; written with the next change
            pass

    def waiting_for_set(self) -> bool:
        """Does this gate wait for the pinned set that guards the keys (handed over by the guardian or the relay)? Then
        it neither opens a key file (the kernel refuses it to a gate not registered yet) nor makes a new key (it would
        be outside the set). Also while it starts, before its first turn tells it. Without the BPF LSM or with
        self-protection off there is no set to wait for."""
        k = self.keeper
        if k is None or getattr(k, "sec", None) is not None:
            return False
        return self.starting or str(getattr(k, "sec_state", "") or "").startswith("waiting")

    def pub(self, name: str) -> str:
        seed = self.seed(name)
        hit = self._pubs.get(name)
        if hit is None or hit[0] != seed:
            hit = (seed, _public(name, seed))
            self._pubs[name] = hit
        return hit[1]

    def pubs(self) -> dict:
        return {n: self.pub(n) for n in (WITNESS, NODE, X25519)}

    def note_held(self) -> None:
        """The gate starts: what is already there is now the gate's (its public halves recorded, nothing created). From
        here, after its first turn, the gate knows whether it waits for a set (waiting_for_set)."""
        self.starting = False
        self.began_off = self._protected() is False
        for name in (WITNESS, NODE, X25519):
            if os.path.exists(config.state_dir() / FILES[name]):
                try:
                    self.seed(name)
                except (Waiting, OSError, ValueError):
                    pass

    # who asks
    def _grant_ok(self, req: dict, pid, use: str) -> dict | None:
        """The CLI's account permission for `use` ({"account"}), or None. Without accounts, the word."""
        k = self.keeper
        if k is None:
            return None
        perms, ops = CLI_USES[use]
        lock = getattr(k, "state_lock", None)
        if isinstance(req.get("grant"), str):
            with lock if lock is not None else _Nolock():
                g = k._grant(req.get("grant"), pid)
            if g and g.get("perm") in perms and any(str(g.get("op") or "").startswith(o) for o in ops):
                return {"account": g.get("account"), "op": str(g.get("op") or "")}
            return None
        if isinstance(req.get("word"), str) and not (getattr(k, "accts", None) or {}).get("accounts"):
            if getattr(k, "word", None) and config.verify_word(req["word"], k.word or {}):
                return {"account": None}
        return None

    def role(self, pid, req: dict | None = None) -> str | None:
        """«service» (the guardian's main process), «stop» (the ExecStopPost of arx.service) or None."""
        from arx.modules import selfprotect
        if pid is None:
            return None
        if selfprotect._main_pid("arx.service") == pid:
            return SERVICE
        st = selfprotect._stat(pid)
        key = (pid, st[1] if st else None)
        seen = self._stops.get(key)
        if seen is not None and time.monotonic() - seen < STOP_OK_S:
            return STOP
        k = self.keeper
        pidfd = k._peer_pidfd_of(pid) if k is not None and hasattr(k, "_peer_pidfd_of") else None
        accepted = (getattr(k, "auth", None) or {}).get("unit_limits") if k is not None else None
        accepted = selfprotect.clean_unit_limits(accepted) if accepted else None
        proxy = k.vouched_proxies() if hasattr(k, "vouched_proxies") else None
        if selfprotect.verified_stop_post(pid, pidfd, accepted, proxy=proxy):
            self._stops = {k2: v for k2, v in self._stops.items() if time.monotonic() - v < STOP_OK_S}
            self._stops[key] = time.monotonic()
            return STOP
        # un guardián recién (re)arrancado que la caché de systemd aún no tiene: se relee (is_service_now)
        return SERVICE if selfprotect.is_service_now(pid) else None

    def body_ok(self, op: str, req: dict, pid) -> bool:
        """Selfprotect._body_why: may this request send a body?"""
        if op not in BODY_OPS:
            return False
        if op == "lc_check":
            return self.role(pid) is not None
        if self.role(pid) is not None:
            return op != "sign_node" or self.role(pid) == SERVICE
        uses = {"sign_beat": ("beat",), "sign_node": ("node", "alerts")}.get(op, ())
        return any(self._grant_ok(req, pid, use) is not None for use in uses)

    # the answers
    def stop(self, wait: float = STOP_DRAIN_S, own: bool = False) -> bool:
        """El gate se va: desde aquí contesta «leaving» (quien pide espera al gate siguiente) y espera, hasta `wait`, a
        que acaben las que está contestando. True si acabaron. `own`: es él quien vuelve a arrancar, por un cambio de su
        configuración."""
        import time as _time
        deadline = _time.monotonic() + max(0.0, wait)
        with self._flight:
            self.leaving = True
            while self._busy and _time.monotonic() < deadline:
                self._flight.wait(max(0.0, deadline - _time.monotonic()))
            done = self._busy == 0
        self._farewell(own)
        return done

    # la llave de vida (life.py)
    def life(self):
        """La vida de este gate: su llave se crea aquí, en memoria, y su número queda en el disco."""
        from arx.modules import life
        with self.lock:
            if self._life is None:
                self._life = life.Life(lambda b: ed25519.sign(self.seed(NODE), b).hex(), lambda: self.pub(NODE))
            return self._life

    def _protected(self) -> bool | None:
        ask = getattr(self.keeper, "protected_now", None)
        return bool(ask()) if callable(ask) else None

    def see_protection(self) -> None:
        """Cada vuelta del gate: desde cuándo ve puesta la autoprotección, si arrancó sin ella."""
        if not self.began_off:
            return
        if not self._protected():
            self._on_at = None
        elif self._on_at is None:
            self._on_at = time.monotonic()

    def _just_on(self) -> bool:
        """¿Se acaba de poner la autoprotección con este gate en marcha? `arx protect on` lo reinicia entonces, y al
        guardián, para que arranquen con ella: hasta ese reinicio la parada de este gate sigue siendo la de uno sin
        autoprotección. Lo sabe el gate por sí mismo (cómo arrancó y lo que ve en la configuración que rige)."""
        self.see_protection()
        return self._on_at is not None and time.monotonic() - self._on_at < ON_RESTART_S

    def _own_restart(self, k) -> bool:
        """El gate vuelve a arrancar por la configuración que rige: vale como motivo si la avaló una cuenta."""
        return bool((getattr(k, "accts", None) or {}).get("accounts"))

    def _life_st(self) -> dict:
        from arx.modules import selfprotect
        k = self.keeper
        last = getattr(k, "_sealed_last", None)
        return {"nv": getattr(k, "_auth_nv", None), "sum": selfprotect._sealed_print(last) if last else None}

    def _leaving_why(self, said: str) -> tuple[str, float | None] | None:
        """El motivo con el que el guardián dice que se va, si el gate lo comprueba por sí mismo: (motivo, hasta
        cuándo)."""
        from arx.modules import life, selfprotect
        k = self.keeper
        if said == "optout":
            from arx.modules import extanchor
            off = k is not None and not extanchor.settings(getattr(k, "cfg", None) or {})["enabled"]
            return ("optout", None) if off else None
        if k is None:
            return None
        if said in ("package", "unlocked", "off") and self._going(k):
            return "remove", None
        if said == "shutdown":
            return (life.shutdown_kind(), None) if self.vouched({"why": "shutdown"}, {}) else None
        if said == "memory":
            return ("memory", None) if self.vouched({"why": "memory"}, {}) else None
        if said == "package":
            return ("package", None) if self._upgrade_stop(k) else None
        if said == "unlocked" and float(getattr(k, "unlocked_until", 0) or 0) > time.time():
            return "window", float(k.unlocked_until)
        if said in ("off", "unlocked") and not selfprotect.settings(getattr(k, "cfg", None))["enabled"]:
            return "off", None
        if said == "off" and self._just_on():
            return "restart", None
        return None

    def _going(self, k) -> bool:
        """¿Se está quitando Arx? Con el permiso de una cuenta, o su desinstalación cuando el guardián deja pasar
        cualquier parada. Una actualización deja su propia marca: no es esto."""
        from arx.modules import life, selfprotect
        if os.path.exists(selfprotect.UPGRADE_ACTIVE):
            return False
        return k._exit_reason() == "remove" or self.removed() is not None or (self._free(k) and life.being_removed())

    def _life_mark(self, ask, pid) -> dict:
        """La marca de vida para el testigo que pregunta, con el guardián que la pide. Con `only`, solo se apunta por qué
        se va. Lo apuntado vale para ese guardián (una marca suya posterior no lo borra) hasta que pide otro o pasa
        LEFT_S sin que se haya ido."""
        from arx.modules import selfprotect
        if not isinstance(ask, dict):
            raise ValueError("ask")
        me = self.life()
        st = selfprotect._stat(pid)
        me.note_guard(pid, st[1] if st else None, (self._left or {}).get("why"))
        who, now = me.guard["id"], time.monotonic()
        said = ask.get("leaving")
        got = self._leaving_why(said) if isinstance(said, str) else None
        if got is not None and got[0] != "optout":
            self._left = {"id": who, "why": got[0], "until": got[1], "at": now}
        elif self._left is not None and (self._left["id"] != who or now - self._left["at"] > LEFT_S):
            self._left = None        # ya es el siguiente, o al final no se fue
        if ask.get("only") is True:
            return {}
        left = got or (self._left and (self._left["why"], self._left["until"]))
        return me.mark(ask, self._life_st(), {"why": left[0], "until": left[1]} if left else None)

    def _farewell(self, own: bool = False) -> None:
        """El gate se va: si su salida es una de las aceptadas, el adiós queda firmado en el disco."""
        k = self.keeper
        if k is None or self._life is None or self._said:
            return
        why = until = None
        try:
            left = (self._left or {}).get("why")
            if self.vouched({"why": "shutdown"}, {}):
                from arx.modules import life
                why = left if left in ("reboot", "poweroff") else life.shutdown_kind()
            elif left == "remove" or self._going(k):
                why = "remove"
            else:
                why = k._exit_reason()
                if why == "soft-reboot":
                    why = "reboot"
                if why == "window":
                    until = float(k.unlocked_until)
                elif why is None and self._upgrade_stop(k):
                    why = "package"          # la que el guardián anunció, aunque su transacción ya haya acabado
                elif why is None and (self._just_on() or (own and self._own_restart(k))):
                    why = "restart"
            if why:
                self._said = self._life.farewell(why, until, self._life_st())
        except Exception as err:  # noqa: BLE001 - irse no espera a esto; sin adiós, el testigo lo dice
            from arx.modules import vitals
            vitals.swallowed("gatesign.Signer._farewell", err)
            self._life.not_said(why, err)

    def answer(self, op: str, req: dict, pid) -> dict:
        with self._flight:
            if self.leaving:
                return {"ok": False, "why": "leaving"}
            self._busy += 1
        try:
            return self._answer_now(op, req, pid)
        finally:
            with self._flight:
                self._busy -= 1
                self._flight.notify_all()

    def _answer_now(self, op: str, req: dict, pid) -> dict:
        if op.startswith("lc_") and self.waiting_for_set():
            return {"ok": False, "why": "waiting"}   # las llaves del registro: tampoco se abren antes del conjunto
        try:
            return self._answer(op, req, pid)
        except (Waiting, PermissionError):
            return {"ok": False, "why": "waiting"}
        except Unavailable as e:
            return {"ok": False, "why": e.why}
        except (OSError, ValueError, TypeError, KeyError) as e:
            return {"ok": False, "why": f"error: {type(e).__name__}"}

    def _answer(self, op: str, req: dict, pid) -> dict:
        from arx.modules import logchain
        if op == "sign_keys":
            return {"ok": True, **self.pubs()}
        if op == "lc_state":
            return {"ok": True, **logchain.gate_state(), "rekey": self.lc_rekey_wanted()}
        if op == "lc_check":
            return self._check(req, pid)
        if op == "sign_beat":
            return self._beat(req, pid)
        if op == "sign_pair":
            return self._pair(req, pid)
        if op == "sign_seen":
            return self._seen(req, pid)
        if op == "sign_unwrap":
            if self.role(pid) != SERVICE and self._grant_ok(req, pid, "node") is None:
                return {"ok": False, "why": "who"}
            return self._unwrap(req)
        if op in ("sign_node", "sign_obs"):
            role = self.role(pid)
            obj = _content(req).get("obj") if op == "sign_node" else None
            ctx = obj.get("ctx") if isinstance(obj, dict) else None
            if ctx == "arx-alerts-v1":       # a quién se avisa, solo con el permiso de una cuenta
                ok = self._grant_ok(req, pid, "alerts") is not None
            elif ctx == "arx-life-v1":       # las marcas de vida, solo el guardián
                ok = role == SERVICE
            else:
                ok = role == SERVICE or self._grant_ok(req, pid, "node") is not None
            if not ok:
                return {"ok": False, "why": "who"}
            if op == "sign_obs":
                from arx import beaconstats
                at = req.get("at")
                if type(at) is not int:
                    return {"ok": False, "why": "at"}
                return {"ok": True, "salt": beaconstats.obs_salt(self.seed(NODE), at)}
            return self._node(req, pid)
        if op == "lc_anchor":
            role = self.role(pid)
            if role != SERVICE and self._grant_ok(req, pid, "anchor") is None:
                return {"ok": False, "why": "who"}
            got = logchain.gate_anchor_key()
            return {"ok": bool(got), **(got or {})}
        role = self.role(pid)
        if role is None or (role == STOP and op not in STOP_OPS):
            return {"ok": False, "why": "who"}   # lo que mueve o rehace llaves, solo el guardián
        out = logchain.gate_op(op, _content(req))
        if op in ("lc_genesis", "lc_rekey") and out.get("ok") and not self._lc_own():
            return {"ok": False, "why": "replaced"}   # M1b: lo que hay en su ruta no es lo que escribió el gate
        return out

    def _check(self, req: dict, pid) -> dict:
        from arx.modules import logchain
        bodies = _content(req).get("bodies")
        if not isinstance(bodies, list) or len(bodies) > CHECK_MAX:
            return {"ok": False, "why": "bodies"}
        if self.role(pid) is None:
            from arx.modules import selfprotect
            st = selfprotect._stat(pid) if pid is not None else None
            who = (pid, st[1] if st else None)
            now = time.monotonic()
            with _checks_lock:
                self.checks = {k: v for k, v in self.checks.items() if now - v[0] < 60.0}
                start, n = self.checks.get(who, (now, 0))
                total = sum(v[1] for v in self.checks.values())
                if n + len(bodies) > CHECK_PER_MIN or total + len(bodies) > CHECK_ALL_PER_MIN:
                    return {"ok": False, "why": "cap"}   # no «busy»: ask_gate lo reintentaría
                self.checks[who] = (start, n + len(bodies))
        return {"ok": True, **logchain.gate_check(bodies)}

    def _beat(self, req: dict, pid) -> dict:
        from arx.modules import witness
        beat = _content(req).get("beat")
        role = self.role(pid)
        grant = None
        if role is None:
            grant = self._grant_ok(req, pid, "beat")
            if grant is None:
                return {"ok": False, "why": "who"}
            role = CLI
        why = self.beat_problem(beat, role, pid)
        if why:
            return {"ok": False, "why": why}
        if role == CLI and beat.get("state") == "stopped" and self._grant_ok(req, pid, "beat_stop") is None:
            return {"ok": False, "why": "who"}
        seed = self.seed(WITNESS)
        add = {"signer": "gate"}
        leaving = role in (SERVICE, STOP) and beat.get("state") == "stopped"   # quien se va: el guardián, o el de antes
        if leaving and beat.get("why") == "uninstall":
            removed = self.removed()
            if removed is not None:
                add["removed"] = removed
        if leaving:
            add["vouched"] = self.vouched(beat, add)
        elif role == CLI and beat.get("state") == "stopped":
            add["vouched"] = True     # `arx witness remove`: lo avala el permiso de la cuenta (beat_stop, arriba)
        if role == CLI and isinstance(beat.get("pause"), dict) and \
                (grant or {}).get("op", "witness-pause").startswith("witness-pause"):
            # la pausa que declara esa orden (`arx witness pause`), la que el gate firma y después avala
            self._remember_pause({k2: beat["pause"].get(k2) for k2 in ("since", "until")})
        if role == SERVICE and isinstance(beat.get("life_ask"), dict):
            add.update(self._life_mark(beat["life_ask"], pid))
        from arx import consensus
        sig = ed25519.sign(seed, consensus.canonical({**beat, **add})).hex()
        return {"ok": True, "sig": sig, "add": add, "agent": witness.agent_id(self.pub(WITNESS))}

    def beat_problem(self, beat, role: str, pid) -> str | None:
        """Why the gate does not sign this heartbeat for this caller; None if it does."""
        from arx.modules import witness
        if not isinstance(beat, dict) or beat.get("v") != 1 or beat.get("type") != "beat":
            return "beat"
        if any(x in beat for x in ("removed", "signer", "vouched", "life", "lsig")):
            return "beat"            # only the gate says those
        pub = self.pub(WITNESS)
        if beat.get("agent") != witness.agent_id(pub):
            return "agent"
        # el último latido (witness.final) lleva su propia cuenta, «stop», también cuando lo da el guardián al irse
        if beat.get("source") != role and not (role == SERVICE and beat.get("state") == "stopped" and
                                               beat.get("source") == STOP):
            return "source"
        if type(beat.get("pid")) is not int or beat.get("pid") != pid:
            return "pid"
        started = proc_started(pid)
        got = beat.get("started")
        if started is None or not isinstance(got, (int, float)) or isinstance(got, bool) or \
                abs(float(got) - started) > STARTED_TOL_S:
            return "started"
        if beat.get("boot_id") != _boot_id():
            return "boot"
        # 0.1.2: el guardián da él su último latido al irse (service.goodbye); el ExecStopPost de una unidad de antes,
        # todavía con su rol
        allowed = {SERVICE: ("starting", "running", "stopped"), STOP: ("stopped",), CLI: ("running", "stopped")}[role]
        if beat.get("state") not in allowed:
            return "state"
        if role == CLI and beat.get("state") == "stopped" and beat.get("why") != "witness_removed":
            return "why"
        if type(beat.get("hseq")) is not int or beat["hseq"] < 1:
            return "hseq"
        w = beat.get("why")
        if w is not None and (not isinstance(w, str) or len(w) > 400):
            return "why"
        if not isinstance(beat.get("entries", []), list) or \
                not all(isinstance(x, str) for x in beat.get("entries") or []):
            return "entries"
        return None

    def vouched(self, beat: dict, add: dict) -> bool:
        """Does the gate vouch for the reason of this last beat, with what it knows itself? A shutdown its policy sees,
        a stop for the package the guardian announced, a memory restart the guardian announced (and its ExecStopPost
        confirmed), a restart job of systemd, the pause it signed, a removal it signed. Anything else is not vouched
        for: the witness takes it as an unplanned stop."""
        from arx.modules import selfprotect
        k = self.keeper
        why = str(beat.get("why") or "")
        try:
            if why == "uninstall":
                return "removed" in add
            if why == "upgrade":
                return k is not None and self._upgrade_stop(k)
            if why == "memory":
                m = getattr(k, "mem_restart", None) or {}
                seen = float(getattr(k, "mem_confirmed_at", 0.0) or 0.0)
                # (sin ninguna confirmación, `seen` es 0: no es un momento, tampoco con la máquina recién arrancada)
                return bool(m.get("at")) or bool(seen) and 0 <= time.monotonic() - seen < VOUCH_RECENT_S
            if why == "shutdown":
                return bool(getattr(k, "shutdown", False)) or selfprotect.shutting_down() is True
            if why == "restart":
                # un trabajo de reinicio lo encola cualquiera con root: solo cuando el guardián se deja parar por él
                # (sin autoprotección, o con la ventana de una cuenta)
                return k is not None and self._free(k) and \
                    any(u == "arx.service" and "restart" in str(t) for u, t in (selfprotect.systemd_jobs() or []))
            if why == "pause":
                p, mine = beat.get("pause"), self._signed_pause()
                return isinstance(p, dict) and isinstance(mine, dict) and \
                    (p.get("since"), p.get("until")) == (mine.get("since"), mine.get("until")) and \
                    float(mine.get("until") or 0) > time.time()
        except Exception:  # noqa: BLE001 - lo que no se puede comprobar no se avala
            return False
        return False

    @staticmethod
    def _upgrade_stop(k) -> bool:
        """A stop for the package of Arx: the one the guardian announced when it left for it (package_stop). Without
        self-protection, or with the window an account opened, the guardian leaves without announcing it: then a
        transaction of the package of Arx in progress is enough."""
        from arx.modules import selfprotect
        if time.monotonic() < float(getattr(k, "package_stop_until", 0.0) or 0.0):
            return True
        return Signer._free(k) and bool(selfprotect.package_transaction())

    @staticmethod
    def _free(k) -> bool:
        """Does the guardian let any stop through now? Without self-protection, or with the window an account opened."""
        from arx.modules import selfprotect
        return not selfprotect.settings(getattr(k, "cfg", None))["enabled"] or \
            float(getattr(k, "unlocked_until", 0) or 0) > time.time()

    def _remember_pause(self, pause: dict) -> None:
        self.pause = pause
        k = self.keeper
        if k is not None and isinstance(getattr(k, "auth", None), dict):
            rec = k.auth.get("keys") if isinstance(k.auth.get("keys"), dict) else {}
            k.auth["keys"] = {**rec, "pause": pause}
            try:
                k._persist_auth()
            except Exception:  # noqa: BLE001 - en memoria vale
                pass

    def _signed_pause(self) -> dict | None:
        k = self.keeper
        rec = (getattr(k, "auth", None) or {}).get("keys") if k is not None else None
        got = rec.get("pause") if isinstance(rec, dict) else None
        return got if isinstance(got, dict) else getattr(self, "pause", None)

    def removed(self) -> dict | None:
        """Arx is being removed with a permit (cuentasfix4: Keeper._removed_with_permit), or, on a server without
        accounts, by root during a transaction of its package: what, who, when the permit was used and this boot."""
        k = self.keeper
        if k is None:
            return None
        from arx.modules import selfprotect
        p = (getattr(k, "permits", None) or {}).get("remove")
        check = getattr(k, "_removed_with_permit", None)
        if callable(check):
            ok = bool(check())
        else:
            ok = isinstance(p, dict) and bool(p.get("used_at")) and float(p.get("until") or 0) > time.time() and \
                selfprotect.package_transaction()
        if ok and isinstance(p, dict):
            return {"what": "remove", "who": p.get("by"), "used_at": p.get("used_at"), "boot_id": _boot_id()}
        if not (getattr(k, "accts", None) or {}).get("accounts") and selfprotect.package_transaction():
            return {"what": "remove", "who": None, "used_at": None, "boot_id": _boot_id()}
        return None

    def _pair(self, req: dict, pid) -> dict:
        from arx.modules import logchain, response, witness
        if self._grant_ok(req, pid, "pair") is None:
            return {"ok": False, "why": "who"}
        code = str(req.get("code") or "").strip()
        if not code or len(code) > 64:
            return {"ok": False, "why": "code"}
        url = str(req.get("url") or "")[:300]
        pin, wkey = str(req.get("pin") or "").lower(), str(req.get("wkey") or "").lower()
        if _hex(pin, 64) and _hex(wkey, 64):
            self._anchor_witness(pin, wkey)   # S1: la llave del testigo, con el permiso de este emparejamiento
        if not logchain.head():
            from arx.i18n import tr
            response.record({"kind": "witness_pair", "sev": "info", "detail": tr("pairing with a witness: {url}",
                                                                               url=url)})
        seed = self.seed(WITNESS)
        pub = self.pub(WITNESS)
        out = {"ok": True, "pub": pub, "proof": ed25519.sign(seed, witness.pair_message(code, pub)).hex(),
               "anchor": logchain.anchor_local()}
        pa = logchain.public_anchor()
        try:
            nseed = self.seed(NODE)
            out["node"] = self.pub(NODE)
            out["node_sig"] = ed25519.sign(nseed, witness.pair_node_message(code, pub, (pa or {}).get("id"),
                                                                            (pa or {}).get("pk0"))).hex()
        except (Waiting, OSError, ValueError):
            pass
        return out

    def _node(self, req: dict, pid=None) -> dict:
        obj = _content(req).get("obj")
        pub = self.pub(NODE)
        if not isinstance(obj, dict) or obj.get("ctx") not in NODE_CTX or not isinstance(obj.get("net"), str):
            return {"ok": False, "why": "ctx"}
        if (obj.get("juror") if obj.get("ctx") == "arx-vote-v1" else obj.get("node")) != pub:
            return {"ok": False, "why": "node"}
        at = obj.get("at")
        from arx import consensus
        if obj.get("ctx") == "arx-life-v1":
            # la hora es la del relevo (un reloj que saltó no calla a nadie): lo que la hace de ahora es su reto
            if type(at) is not int or "life" in obj or "lsig" in obj:
                return {"ok": False, "why": "life"}
            add = self._life_mark(obj.get("ask"), pid)
            return {"ok": True, "add": add,
                    "sig": ed25519.sign(self.seed(NODE), consensus.canonical({**obj, **add})).hex()}
        # a quién se avisa lleva el permiso de una cuenta y la hora del relevo, que es quien la comprueba
        if type(at) is not int or (obj["ctx"] != "arx-alerts-v1" and abs(at - time.time()) > NODE_SKEW_S):
            return {"ok": False, "why": "at"}
        return {"ok": True, "sig": ed25519.sign(self.seed(NODE), consensus.canonical(obj)).hex()}

    def _lc_ident(self) -> list | None:
        try:
            st = os.stat(config.state_dir() / LOG_FILES[0], follow_symlinks=False)
        except OSError:
            return None
        return [st.st_dev, st.st_ino]

    def _lc_handle(self) -> dict | None:
        return sameinode.handle(str(config.state_dir() / LOG_FILES[0]))

    def _lc_kept(self, rec: dict) -> bool:
        """Is the log key there the one the sealed state names? The disk number changes from boot to boot: its handle
        (`lcg`) decides. Once recognised, both are kept as they are now: a release that only looks at `lc` still
        finds it there."""
        lc, live = rec.get("lc"), self._lc_handle()
        try:
            st = os.stat(config.state_dir() / LOG_FILES[0], follow_symlinks=False)
        except OSError:
            return False
        if not (isinstance(lc, list) and len(lc) == 2) or \
                not sameinode.same(st, lc[0], lc[1], rec.get("lcg"), lambda: live):
            return False
        now = [st.st_dev, st.st_ino]
        if now != lc or (live and live != rec.get("lcg")):
            self.keeper.auth["keys"] = {**rec, "lc": now, **({"lcg": live} if live else {})}
            with contextlib.suppress(Exception):   # en memoria vale; se escribe con el cambio siguiente
                self.keeper._persist_auth()
        return True

    def _lc_own(self) -> bool:
        """The log key this gate just made (genesis or rekey): its sealed state keeps which file, the one the gate wrote
        (M1b: its own identity, not whatever is at the path afterwards), and only if the path still is that file; if
        not, it is said and not taken. True if kept."""
        k = self.keeper
        wrote = self.log_ident.get(LOG_FILES[0])
        now = self._lc_ident()
        if k is None or not isinstance(getattr(k, "auth", None), dict):
            return False
        if wrote is None or now is None or tuple(now) != tuple(wrote):
            with contextlib.suppress(Exception):
                k._event("self_key_replaced", key=LOG_FILES[0], created=False)
            return False
        rec = k.auth.get("keys") if isinstance(k.auth.get("keys"), dict) else {}
        k.auth["keys"] = {**rec, "held": True, "lc": list(wrote), "lcg": self._lc_handle()}
        try:
            k._persist_auth()
        except Exception:  # noqa: BLE001 - en memoria vale; se escribe con el cambio siguiente
            pass
        return True

    def lc_rekey_wanted(self) -> bool:
        """Is the log key there one this gate (or an earlier gate) did not make? Then the guardian replaces it at the
        next epoch (logchain._rekey). Not while the gate waits for its set: the new one would be outside it."""
        k = self.keeper
        ident = self._lc_ident()
        if k is None or ident is None or self.waiting_for_set():
            return False
        if getattr(k, "_auth_recheck", None) is not None:
            # con el estado del gate aún por comprobar no se sabe qué apuntó: se sustituye si no la escribió este gate
            # (una vez por arranque: la que escribe queda apuntada en log_ident)
            return tuple(ident) != tuple(self.log_ident.get(LOG_FILES[0]) or ())
        rec = k.auth.get("keys") if isinstance(getattr(k, "auth", None), dict) and \
            isinstance(k.auth.get("keys"), dict) else {}
        return not self._lc_kept(rec)

    def _anchor_witness(self, pin: str, wkey: str) -> None:
        k = self.keeper
        if k is None or not isinstance(getattr(k, "auth", None), dict):
            self._wkeys = {**getattr(self, "_wkeys", {}), pin: wkey}
            return
        rec = k.auth.get("keys") if isinstance(k.auth.get("keys"), dict) else {}
        wit = dict(rec.get("witnesses") or {}) if isinstance(rec.get("witnesses"), dict) else {}
        wit[pin] = wkey
        k.auth["keys"] = {**rec, "witnesses": dict(list(wit.items())[-16:])}
        try:
            k._persist_auth()
        except Exception:  # noqa: BLE001 - en memoria vale
            pass

    def _witness_key(self, pin: str) -> str | None:
        k = self.keeper
        rec = (getattr(k, "auth", None) or {}).get("keys") if k is not None else None
        wit = rec.get("witnesses") if isinstance(rec, dict) else None
        got = (wit or {}).get(pin) if isinstance(wit, dict) else (getattr(self, "_wkeys", None) or {}).get(pin)
        return got if _hex(got, 64) else None

    def _unwrap(self, req: dict) -> dict:
        """The content key of a sample wrapped for this node: the gate opens the wrap with the node's X25519 key, for
        this node's public key (the caller does not name the juror)."""
        from arx import sealbox
        wrap, net, case_id, sha = req.get("wrap"), req.get("net"), req.get("case_id"), req.get("sha")
        if not (isinstance(wrap, dict) and _hex(wrap.get("eph"), 64) and _hex(wrap.get("key"), 96)
                and isinstance(net, str) and 0 < len(net) <= 64 and isinstance(case_id, str) and 0 < len(case_id) <= 128
                and _hex(sha, 64)):
            return {"ok": False, "why": "form"}
        try:
            key = sealbox.unwrap_key({"eph": wrap["eph"], "key": wrap["key"]}, self.seed(X25519), net, case_id, sha,
                                     self.pub(NODE))
        except ValueError:
            return {"ok": False, "why": "wrap"}
        return {"ok": True, "key": key.hex()}

    def _seen(self, req: dict, pid) -> dict:
        """A witness that saw this host before answered a pairing with what it saw, signed with its own key. Only with
        the pairing's permission, its pin and its key; the gate checks the signature and what it says."""
        if self._grant_ok(req, pid, "seen") is None:
            return {"ok": False, "why": "who"}
        pin, sig = str(req.get("pin") or "").lower(), req.get("sig")
        st = req.get("statement")
        wkey = self._witness_key(pin)   # S1: la que el gate guardó al emparejar con ese pin, no la de la petición
        if not (_hex(pin, 64) and _hex(sig, 128) and isinstance(st, dict)):
            return {"ok": False, "why": "form"}
        if wkey is None:
            return {"ok": False, "why": "unpaired"}
        pub = self.pub(WITNESS)
        if st.get("ctx") != SEEN_CTX or st.get("pin") != pin or st.get("pub") != pub:
            return {"ok": False, "why": "bound"}
        msg = seen_statement(st.get("code") or "", pub, pin, st.get("host") or "", st.get("seen"))
        try:
            good = ed25519.verify(bytes.fromhex(wkey), msg, bytes.fromhex(sig))
        except ValueError:
            good = False
        if not good:
            return {"ok": False, "why": "sig"}
        seen = st.get("seen") if isinstance(st.get("seen"), dict) else {}
        k = self.keeper
        verdict = None
        hook = getattr(k, "witness_saw", None) if k is not None else None
        if callable(hook):
            verdict = hook(seen, wkey=wkey, pin=pin)
        return {"ok": True, "verdict": verdict}


def _content(req: dict) -> dict:
    """What a request carries: its body, the same in its line («data»), or its own fields."""
    for k in ("content", "data"):
        if isinstance(req.get(k), dict):
            return req[k]
    return req


def _public(name: str, seed: bytes) -> str:
    if name == X25519:
        from arx import sealbox
        return sealbox.x25519(seed, sealbox.BASE).hex()
    return ed25519.public_key(seed).hex()


class _Nolock:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False
