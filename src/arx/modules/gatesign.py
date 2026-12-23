"""Arx · gatesign: Arx's signing keys live with the gate (0.1.2)

Four keys sign what Arx says about itself to the outside:

  · witness.key: the heartbeats to the witnesses (witness.py) and the proof of a pairing;
  · node.key: what this node sends to the Arx network and its relay (peers, beacon, canaryecho, extanchor);
  · logchain.key and logchain.sign: the seals of the incident log (logchain.py: the evolving HMAC key and the public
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
import json
import os
import threading
import time

from arx import config, ed25519

WITNESS, NODE = "witness", "node"
FILES = {WITNESS: "witness.key", NODE: "node.key"}
LOG_FILES = ("logchain.key", "logchain.sign")
KEY_FILES = (FILES[WITNESS], FILES[NODE], *LOG_FILES)

# what the gate answers (selfprotect.Keeper._answer hands these to the signer)
OPS = ("sign_keys", "sign_beat", "sign_pair", "sign_node", "sign_obs", "sign_seen",
       "lc_state", "lc_seal", "lc_check", "lc_evolve", "lc_genesis", "lc_sign_start", "lc_cert", "lc_promote",
       "lc_discard", "lc_anchor")
BODY_OPS = ("sign_beat", "sign_node", "lc_seal", "lc_check")
SERVICE, STOP, CLI = "service", "stop", "cli"
# the network messages a node signs (peers, beacon, canaryecho, extanchor): nothing else
NODE_CTX = ("arx-beat-v1", "arx-req-v1", "arx-vote-v1", "arx-samples-v1", "arx-report-v1", "arx-anchor-v1")
NODE_SKEW_S = 3600
# what each account permission lets the CLI ask for (the grant's operation, accounts._slug of its action)
CLI_USES = {"beat": (("maintain", "configure"), ("witness-test", "witness-pause", "witness-remove")),
            "beat_stop": (("configure",), ("witness-remove",)),
            "pair": (("configure",), ("witness-add",)),
            "anchor": (("configure",), ("witness-add", "log-anchor")),
            "node": (("configure",), ("network-sync",)),
            "seen": (("configure",), ("witness-add",))}
CHECK_PER_MIN = 240          # MAC checks (lines) per process and minute for anyone but the guardian
CHECK_MAX = 64               # lines per check request
STARTED_TOL_S = 2.0          # a heartbeat's process start, against the one the gate reads from /proc
STOP_OK_S = 10.0             # the gate trusts a ControlPID it asked systemd about for this long
TIMEOUT_S = 3.0
REPLY_MAX = 4 << 20          # a sealed answer (a heartbeat's signature, a batch of seals) fits in this
SEEN_CTX = "arx-witness-seen-v1"
NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
CLOEXEC = getattr(os, "O_CLOEXEC", 0)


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
        from arx import consensus
        from arx.modules import witness
        return {WITNESS: witness.public_hex(), NODE: ed25519.public_key(consensus.node_secret()).hex()}
    if not _PUBS:
        r = ask("sign_keys")
        for k in (WITNESS, NODE):
            if _hex(r.get(k), 64):
                _PUBS[k] = r[k]
    if not (_hex(_PUBS.get(WITNESS), 64) and _hex(_PUBS.get(NODE), 64)):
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
    payload = consensus.canonical(sent)
    return {"payload": base64.b64encode(payload).decode(), "sig": str(r.get("sig") or "")}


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


def _create_hex(path) -> bytes:
    """A new key (0600), unless another one appeared meanwhile (then that one)."""
    raw = os.urandom(32)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | NOFOLLOW | CLOEXEC, 0o600)
    try:
        os.write(fd, (raw.hex() + "\n").encode("ascii"))
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        os.link(tmp, path)
    except FileExistsError:
        os.unlink(tmp)
        return _read_hex(path)
    os.unlink(tmp)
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
    """In the gate: the four keys, and what it signs for whom."""

    def __init__(self, keeper=None):
        self.keeper = keeper
        self.lock = threading.RLock()
        self.cache: dict[str, bytes] = {}
        self.waiting: str | None = None
        self.checks: dict = {}
        self._stops: dict = {}
        self._pubs: dict[str, tuple[bytes, str]] = {}     # la pública de cada llave (calcularla cuesta milisegundos)
        _SIGNER[0] = self

    def close(self) -> None:
        if _SIGNER[0] is self:
            _SIGNER[0] = None
        self.cache.clear()

    # the witness and node keys
    def seed(self, name: str) -> bytes:
        with self.lock:
            got = self.cache.get(name)
            if got is not None:
                return got
            path = config.state_dir() / FILES[name]
            created = False
            try:
                key = _read_hex(path)
            except FileNotFoundError:
                if self.waiting_for_set():
                    raise Waiting(name) from None   # una llave nueva iría fuera del conjunto que la guarda
                key = _create_hex(path)
                created = True
            except PermissionError:
                self.waiting = name
                raise Waiting(name) from None
            self.waiting = None
            self.cache[name] = key
        self._pubs[name] = (key, ed25519.public_key(key).hex())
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
        it makes no new key: it would be outside the set. Without the BPF LSM or with self-protection off there is no
        set to wait for."""
        return str(getattr(self.keeper, "sec_state", "") or "").startswith("waiting") and \
            getattr(self.keeper, "sec", None) is None

    def pub(self, name: str) -> str:
        seed = self.seed(name)
        hit = self._pubs.get(name)
        if hit is None or hit[0] != seed:
            hit = (seed, ed25519.public_key(seed).hex())
            self._pubs[name] = hit
        return hit[1]

    def pubs(self) -> dict:
        return {n: self.pub(n) for n in (WITNESS, NODE)}

    def note_held(self) -> None:
        """The gate starts: what is already there is now the gate's (its public halves recorded, nothing created)."""
        for name in (WITNESS, NODE):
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
                return {"account": g.get("account")}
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
        if selfprotect._stop_post_of_guard(pid):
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
        use = {"sign_beat": "beat", "sign_node": "node"}.get(op)
        return use is not None and self._grant_ok(req, pid, use) is not None

    # the answers
    def answer(self, op: str, req: dict, pid) -> dict:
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
            return {"ok": True, **logchain.gate_state()}
        if op == "lc_check":
            return self._check(req, pid)
        if op == "sign_beat":
            return self._beat(req, pid)
        if op == "sign_pair":
            return self._pair(req, pid)
        if op == "sign_seen":
            return self._seen(req, pid)
        if op in ("sign_node", "sign_obs"):
            role = self.role(pid)
            if role != SERVICE and self._grant_ok(req, pid, "node") is None:
                return {"ok": False, "why": "who"}
            if op == "sign_obs":
                from arx import beaconstats
                at = req.get("at")
                if type(at) is not int:
                    return {"ok": False, "why": "at"}
                return {"ok": True, "salt": beaconstats.obs_salt(self.seed(NODE), at)}
            return self._node(req)
        if op == "lc_anchor":
            role = self.role(pid)
            if role != SERVICE and self._grant_ok(req, pid, "anchor") is None:
                return {"ok": False, "why": "who"}
            got = logchain.gate_anchor_key()
            return {"ok": bool(got), **(got or {})}
        if self.role(pid) is None:
            return {"ok": False, "why": "who"}
        if op in ("lc_genesis", "lc_sign_start") and self.waiting_for_set():
            return {"ok": False, "why": "waiting"}   # llaves nuevas del registro, solo con el conjunto que las guarda
        return logchain.gate_op(op, _content(req))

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
                if n + len(bodies) > CHECK_PER_MIN:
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
        if role == STOP and beat.get("why") == "uninstall":
            removed = self.removed()
            if removed is not None:
                add["removed"] = removed
        from arx import consensus
        sig = ed25519.sign(seed, consensus.canonical({**beat, **add})).hex()
        return {"ok": True, "sig": sig, "add": add, "agent": witness.agent_id(self.pub(WITNESS))}

    def beat_problem(self, beat, role: str, pid) -> str | None:
        """Why the gate does not sign this heartbeat for this caller; None if it does."""
        from arx.modules import witness
        if not isinstance(beat, dict) or beat.get("v") != 1 or beat.get("type") != "beat":
            return "beat"
        if "removed" in beat or "signer" in beat:
            return "beat"            # only the gate says those
        pub = self.pub(WITNESS)
        if beat.get("agent") != witness.agent_id(pub):
            return "agent"
        if beat.get("source") != role:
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
        allowed = {SERVICE: ("starting", "running"), STOP: ("stopped",), CLI: ("running", "stopped")}[role]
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

    def _node(self, req: dict) -> dict:
        obj = _content(req).get("obj")
        pub = self.pub(NODE)
        if not isinstance(obj, dict) or obj.get("ctx") not in NODE_CTX or not isinstance(obj.get("net"), str):
            return {"ok": False, "why": "ctx"}
        if (obj.get("juror") if obj.get("ctx") == "arx-vote-v1" else obj.get("node")) != pub:
            return {"ok": False, "why": "node"}
        at = obj.get("at")
        if type(at) is not int or abs(at - time.time()) > NODE_SKEW_S:
            return {"ok": False, "why": "at"}
        from arx import consensus
        return {"ok": True, "sig": ed25519.sign(self.seed(NODE), consensus.canonical(obj)).hex()}

    def _seen(self, req: dict, pid) -> dict:
        """A witness that saw this host before answered a pairing with what it saw, signed with its own key. Only with
        the pairing's permission, its pin and its key; the gate checks the signature and what it says."""
        if self._grant_ok(req, pid, "seen") is None:
            return {"ok": False, "why": "who"}
        wkey, pin, sig = req.get("wkey"), str(req.get("pin") or "").lower(), req.get("sig")
        st = req.get("statement")
        if not (_hex(wkey, 64) and _hex(pin, 64) and _hex(sig, 128) and isinstance(st, dict)):
            return {"ok": False, "why": "form"}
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


class _Nolock:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False
