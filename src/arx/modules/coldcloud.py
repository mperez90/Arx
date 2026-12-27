"""0.1.3 (A19) · El disco de un servidor de Hetzner, sin contar con él: snapshot → un servidor temporal hecho con ese snapshot,
que arranca en el sistema de rescate del proveedor (el suyo no llega a arrancar) y solo acepta SSH del testigo, con una llave
de un solo uso → allí se lee el disco → se borra todo.

Cuesta dinero (céntimos): solo si el dueño lo activa. Lo que se crea lleva una etiqueta con el nombre de esta auditoría y ese
nombre se apunta antes de crear nada: si el testigo se corta a medias, al volver lo borra (`collect`)."""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import time
from pathlib import Path

from arx import config
from arx.i18n import lang, tr
from arx.modules import coldaudit, isolate
from arx.modules.coldaudit import AuditError
from arx.modules.isolate import IsolateError
from arx.redact import printable
from arx.textio import textread

LABEL = "arx-audit"
JOURNAL = "cloud.json"
SNAPSHOT_S, ACTION_S, SSH_UP_S, READ_S = 3 * 3600, 900, 600, 3 * 3600
ASKED_S = 900                            # lo que se espera a que aparezca lo que se pidió sin que contestaran
POLL_S = 10.0
TRIES = 6
TYPES_MAX = 4
HOURS = -(-(READ_S + 4 * ACTION_S) // 3600)      # lo más que dura el servidor temporal: se cobra por horas empezadas
OUT_MAX = 32 << 20
KINDS = (("server", "servers"), ("ssh_key", "ssh_keys"), ("firewall", "firewalls"), ("image", "images"))
# en el rescate la raíz es del proveedor (en memoria o por red); si no lo es, arrancó el disco que se quería mirar
REMOTE = ('case "$(findmnt -n -o FSTYPE /)" in ext*|xfs|btrfs) echo arx:not-rescue; exit 0;; esac; '
          'command -v python3 >/dev/null || { echo arx:no-python; exit 0; }; '
          'd=$(mktemp -d) && cat > "$d/arx.pyz" && '
          'disk=$(lsblk -dnbro NAME,TYPE,SIZE | awk \'$2=="disk"{print $3, $1}\' | sort -rn | head -n 1 | cut -d" " -f2) && '
          'exec env ARX_LANG=@ python3 -I -S "$d/arx.pyz" verify-disk "/dev/$disk" --view')
PYTHON = "apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y python3 >/dev/null && echo arx:ready"


def client(base: Path, request=None) -> isolate.Hetzner:
    tok = isolate.token(base)
    if not tok and request is None:
        raise AuditError(tr("no provider token: arx witness isolate SERVER --token-stdin < token"))
    return isolate.Hetzner(tok or "", request)


class Api:
    """Las llamadas, con su espera cuando el proveedor pide calma y con lo que se puede repetir sin crear dos."""

    def __init__(self, hz: isolate.Hetzner, sleep=time.sleep, once: bool = False):
        self.hz, self.sleep, self.once = hz, sleep, once    # once: sin esperas, quien llama ya vuelve cada minuto

    def __call__(self, method: str, path: str, body: dict | None = None) -> dict:
        for i in range(TRIES):
            try:
                return self.hz._request(method, path, body)
            except IsolateError as e:
                text = str(e)
                calm = text.startswith(("HTTP 429", "HTTP 409", "HTTP 423"))
                shaky = method in ("GET", "DELETE") and (text.startswith("HTTP 5") or not text.startswith("HTTP "))
                busy = method == "DELETE" and "resource_in_use" in text
                if self.once or i == TRIES - 1 or not (calm or shaky or busy) or "uniqueness_error" in text or "protected" in text:
                    raise
                self.sleep(min(60.0, POLL_S * 2 ** i))
        raise AssertionError

    def wait(self, out: dict, limit: float = ACTION_S) -> None:
        """Hasta que acabe todo lo que esa respuesta puso en marcha."""
        rows = [out.get("action"), *(out.get("actions") or []), *(out.get("next_actions") or [])]
        for n in [a["id"] for a in rows if isinstance(a, dict) and a.get("id")]:
            waited = 0.0
            while (act := self("GET", f"/actions/{int(n)}").get("action") or {}).get("status") != "success":
                if act.get("status") == "error":
                    raise AuditError(tr("the provider could not do it: {e}", e=printable(str(act.get("error")))[:200]))
                if self.once or waited >= limit:
                    raise AuditError(tr("the provider did not finish in time"))
                self.sleep(POLL_S)
                waited += POLL_S

    def pages(self, path: str, field: str) -> list[dict]:
        rows, page = [], 1
        while page and page <= 40:
            got = self("GET", f"{path}{'&' if '?' in path else '?'}page={page}&per_page=50")
            rows += [r for r in got.get(field) or [] if isinstance(r, dict)]
            page = ((got.get("meta") or {}).get("pagination") or {}).get("next_page")
        return rows


# ── lo creado, apuntado ──────────────────────────────────────────────────────
def _journal(base: Path, aid: str) -> Path:
    return coldaudit.folder(base, aid) / JOURNAL


def clean(api: Api, base: Path, aid: str) -> list[str]:
    """Borra lo que creó la auditoría apuntada. Devuelve lo que no se pudo borrar; sin nada pendiente, se borra el apunte."""
    j = config.read_json(_journal(base, aid), {})
    run = j.get("run") if isinstance(j, dict) else None
    if not run:
        return []
    left = []
    if j.get("kept"):                    # el que se conserva: uno por servidor, y el nuevo sustituye al de antes
        with coldaudit.edit(base, aid) as st:
            st["image"] = j["kept"]
        if j.get("old"):
            try:
                api.wait(api("DELETE", f"/images/{int(j['old'])}"))
            except (IsolateError, AuditError) as e:
                if not str(e).startswith("HTTP 404") and "protected" not in str(e):
                    left.append(f"image {j['old']}: {printable(str(e))[:120]}")
    for one, many in KINDS:
        if one == "image" and j.get("kept"):
            continue
        ids = {int(j[one])} if j.get(one) else set()
        try:
            # por la etiqueta también: lo que se creó y no dio tiempo a apuntar. Y se mira en cada uno que la lleve
            ids |= {int(r["id"]) for r in api.pages(f"/{many}?label_selector={LABEL}%3D%3D{run}", many)
                    if (r.get("labels") or {}).get(LABEL) == run}
        except (IsolateError, KeyError, TypeError, ValueError) as e:
            left.append(f"{many}: {printable(str(e))[:120]}")
        for n in sorted(ids):
            try:
                api.wait(api("DELETE", f"/{many}/{n}"))
            except (IsolateError, AuditError) as e:
                if not str(e).startswith("HTTP 404"):
                    left.append(f"{one} {n}: {printable(str(e))[:120]}")
    # una petición sin respuesta puede acabar creándolo después: se sigue mirando un rato antes de dar el apunte por cerrado
    if not left and abs(time.time() - float(j.get("asked") or 0)) > ASKED_S:
        _journal(base, aid).unlink(missing_ok=True)
    for p in coldaudit.folder(base, aid).glob("key-*"):
        shutil.rmtree(p, ignore_errors=True)
    return left


def collect(base: Path, request=None, sleep=time.sleep) -> list[tuple[str, list[str]]]:
    """Lo que dejó una auditoría cortada: [(servidor, lo que no se pudo borrar en una hora)]. Una en marcha no se toca."""
    out = []
    for p in sorted((Path(base) / "audits").glob(f"*/{JOURNAL}")):
        aid = p.parent.name
        try:
            with config.locked(f"audit-run-{aid[:32]}", timeout=0.2, where=base):
                at = float((config.read_json(p, {}) or {}).get("at") or 0)
                left = clean(Api(client(base, request), sleep, once=True), base, aid)
                out.append((aid, left if abs(time.time() - at) > 3600 else []))
        except config.LockTimeout:
            continue
        except AuditError as e:
            out.append((aid, [str(e)]))
    return out


# ── cuánto cuesta ────────────────────────────────────────────────────────────
def _place(server: dict) -> str:
    where = server.get("location") or (server.get("datacenter") or {}).get("location") or {}
    return str(where.get("name") or "")


def _price(row: dict, key: str) -> float:
    try:
        return float((row.get(key) or {}).get("gross") or 0)
    except (TypeError, ValueError):
        return 0.0


def sizes(api: Api, arch: str, disk: float, where: str) -> list[tuple[float, str]]:
    """(precio por hora, tipo) de los que sirven para ese disco en ese sitio, del más barato al más caro."""
    out = []
    for t in api.pages("/server_types", "server_types"):
        if t.get("architecture") != arch or float(t.get("disk") or 0) < disk or t.get("deprecated") or t.get("deprecation"):
            continue
        out += [(_price(p, "price_hourly"), str(t["name"])) for p in t.get("prices") or [] if p.get("location") == where]
    return sorted(out)


def estimate(base: Path, sid: int, weekly: bool = False, auto: bool = False, request=None, sleep=time.sleep) -> str:
    """Lo que cuesta como mucho, dicho antes: con los precios de ahora del proveedor. No crea nada."""
    api = Api(client(base, request), sleep)
    try:
        server = api("GET", f"/servers/{int(sid)}").get("server") or {}
        disk = float(server.get("primary_disk_size") or (server.get("server_type") or {}).get("disk") or 0)
        fits = sizes(api, (server.get("server_type") or {}).get("architecture") or "x86", disk, _place(server))
        pricing = api("GET", "/pricing").get("pricing") or {}
    except IsolateError as e:
        raise AuditError(printable(str(e))[:300]) from None
    if not server or not fits:
        raise AuditError(tr("the provider has no server of that kind for a disk of {n} GB there", n=int(disk)))
    gb, (hour, kind) = _price(pricing.get("image") or {}, "price_per_gb_month"), max(fits[:TYPES_MAX])
    each, cur = hour * HOURS + gb * disk / 30 + 0.01, str(pricing.get("currency") or "EUR")[:4]
    said = [tr("each audit: at most {a:.2f} {c} ({h} hours of a {t} and the snapshot for a day). One that is cut short because "
               "something was changing is repeated on its own, {r} times at most, with the same cost",
               a=each, c=cur, h=HOURS, t=kind, r=coldaudit.REPEATS_MAX)]
    if weekly:
        said.append(tr("every week: at most {m:.2f} {c} a month if none has to be repeated", m=each * 5, c=cur))
    if auto:
        said.append(tr("when it warns about its kernel: the cost of an audit each time, once a day at most; one that fails is "
                       "tried again, {n} times at most", n=coldaudit.TRIES_MAX))
    said.append(tr("if it finds something, the snapshot of the disk (at most {n} GB) is kept until you delete it: at most "
                   "{m:.2f} {c} a month. Only one is kept for each server", n=int(disk), m=gb * disk, c=cur))
    return "\n".join(said)


def _kept(api: Api, row: dict) -> tuple[bool, bool, str]:
    """(¿sigue ahí?, ¿lo protege su dueño?, lo que cuesta al mes) de un snapshot guardado."""
    try:
        img = api("GET", f"/images/{int(row['id'])}").get("image") or {}
    except (IsolateError, KeyError, TypeError, ValueError) as e:
        return not str(e).startswith("HTTP 404"), False, ""
    try:
        pricing = api("GET", "/pricing").get("pricing") or {}
        month = _price(pricing.get("image") or {}, "price_per_gb_month") * float(img.get("image_size") or img.get("disk_size") or 0)
        cost = tr("{m:.2f} {c} a month", m=month, c=str(pricing.get("currency") or "EUR")[:4]) if month else ""
    except (IsolateError, TypeError, ValueError):
        cost = ""
    return True, bool((img.get("protection") or {}).get("delete")), cost


def own_address() -> str | None:
    """La dirección pública con la que sale este equipo, si la tiene puesta (detrás de una NAT no se sabe desde dentro)."""
    import ipaddress
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("213.133.98.98", 53))           # no manda nada: solo elige la dirección de salida
            ip = s.getsockname()[0]
    except OSError:
        return None
    return f"{ip}/32" if ipaddress.ip_address(ip).is_global else None


# ── el origen ────────────────────────────────────────────────────────────────
class Cloud:
    apart = True

    def __init__(self, base: Path, aid: str, sid: int, frm: list[str], request=None, sleep=time.sleep, ssh=None):
        self.base, self.aid, self.sid, self.frm = Path(base), aid, int(sid), frm
        self.sleep, self.ssh = sleep, ssh or self._ssh
        self.api = Api(client(base, request), sleep)
        self.run = f"arx-audit-{os.urandom(5).hex()}"
        self.j: dict = {}

    def _note(self, **kw) -> None:
        self.j.update(kw)
        coldaudit.folder(self.base, self.aid).mkdir(mode=0o700, parents=True, exist_ok=True)
        config.write_json(_journal(self.base, self.aid), self.j)

    def _make(self, one: str, path: str, body: dict) -> dict:
        self._note(asked=time.time())
        try:
            out = self.api("POST", path, {**body, "labels": {LABEL: self.run}})
        except IsolateError as e:
            if str(e).startswith("HTTP 4"):
                self._note(asked=0)          # dijo que no: no hay nada creado
            raise
        row = out.get(one) or {}
        if not row.get("id"):
            raise AuditError(tr("the provider did not return what was asked for ({w})", w=one))
        self._note(**{one: int(row["id"]), "asked": 0})
        return out

    def _do(self, step):
        try:
            return step()
        except IsolateError as e:
            raise AuditError(tr("the provider answered: {e}", e=printable(str(e))[:300])) from None

    def take(self) -> None:
        self._do(self._take)

    def look(self) -> dict:
        return self._do(self._look)

    def _take(self) -> None:
        if left := clean(self.api, self.base, self.aid):     # lo de otra vez, antes que nada
            raise AuditError(tr("something from an earlier audit could not be deleted: {e}", e="; ".join(left)))
        if _journal(self.base, self.aid).exists():
            raise AuditError(tr("the provider did not answer an earlier audit: what it may still create is watched for {n} "
                                "minutes before starting another", n=ASKED_S // 60))
        self.server = self.api("GET", f"/servers/{self.sid}").get("server") or {}
        self._note(run=self.run, at=time.time())
        out = self._make("image", f"/servers/{self.sid}/actions/create_image",
                         {"type": "snapshot", "description": f"{self.run} {str(self.server.get('name') or '')[:60]}"})
        self.api.wait(out, SNAPSHOT_S)
        self.image = self.api("GET", f"/images/{self.j['image']}").get("image") or {}
        if self.image.get("status") != "available":
            raise AuditError(tr("the snapshot is not ready"))

    def _look(self) -> dict:
        keydir = coldaudit.folder(self.base, self.aid) / f"key-{self.run}"
        keydir.mkdir(mode=0o700)
        pub = _keypair(keydir)
        key = int(self._make("ssh_key", "/ssh_keys", {"name": self.run, "public_key": pub})["ssh_key"]["id"])
        wall = int(self._make("firewall", "/firewalls", {"name": self.run, "rules": self._rules()})["firewall"]["id"])
        made = self._start(key, wall)
        n = int(made["id"])
        ip = str(((made.get("public_net") or {}).get("ipv4") or {}).get("ip") or "")
        self.api.wait(self.api("POST", f"/servers/{n}/actions/enable_rescue", {"type": "linux64", "ssh_keys": [key]}))
        now = self.api("GET", f"/servers/{n}").get("server") or {}
        if not now.get("rescue_enabled") or now.get("status") != "off" or not ip:
            raise AuditError(tr("the temporary server is not ready to start in rescue mode: it was not started"))
        self.api.wait(self.api("POST", f"/servers/{n}/actions/poweron"))
        return self._read(keydir, ip, wall)

    def _rules(self, out: bool = False) -> list[dict]:
        ends = ["0.0.0.0/0", "::/0"]
        rows = [{"direction": "in", "protocol": "tcp", "port": "22", "source_ips": self.frm, "description": "the witness"},
                # con una regla de salida, lo demás no sale
                {"direction": "out", "protocol": "tcp", "port": "22", "destination_ips": self.frm, "description": "-"}]
        if out:                          # solo si a ese rescate le falta python3, y mientras se instala
            rows += [{"direction": "out", "protocol": p, "port": n, "destination_ips": ends, "description": "packages"}
                     for p, n in (("udp", "53"), ("tcp", "53"), ("tcp", "80"), ("tcp", "443"))]
        return rows

    def _start(self, key: int, wall: int) -> dict:
        kind = self.image.get("architecture") or (self.server.get("server_type") or {}).get("architecture") or "x86"
        where = _place(self.server)
        fits, last = sizes(self.api, kind, float(self.image.get("disk_size") or 0), where)[:TYPES_MAX], None
        for _price_h, name in fits:
            try:
                out = self._make("server", "/servers", {
                    "name": self.run, "server_type": name, "image": self.j["image"], "location": where, "ssh_keys": [key],
                    "start_after_create": False, "firewalls": [{"firewall": wall}],
                    "public_net": {"enable_ipv4": True, "enable_ipv6": False}})
            except IsolateError as e:
                last = e                 # sin sitio para ese tipo: el siguiente
                if not any(w in str(e) for w in ("resource_unavailable", "placement_error")):
                    raise
                continue
            self.api.wait(out)
            return out["server"]
        raise last or AuditError(tr("the provider has no server of that kind for a disk of {n} GB there",
                                    n=int(self.image.get("disk_size") or 0)))

    def _read(self, keydir: Path, ip: str, wall: int) -> dict:
        from arx.modules import coldsource
        body, waited, until = coldsource.program(), 0.0, time.monotonic() + READ_S
        while (out := self.ssh(keydir, ip, REMOTE.replace("@", lang()), body, max(1.0, until - time.monotonic()))) in (
                "", "arx:no-python"):
            if time.monotonic() >= until:            # el plazo es de todos los intentos: es lo que se dijo que costaría
                raise AuditError(tr("the temporary server did not finish reading the disk in time"))
            if out:
                self.api.wait(self.api("POST", f"/firewalls/{wall}/actions/set_rules", {"rules": self._rules(out=True)}))
                got = self.ssh(keydir, ip, PYTHON, b"", ACTION_S)
                self.api.wait(self.api("POST", f"/firewalls/{wall}/actions/set_rules", {"rules": self._rules()}))
                if got != "arx:ready":
                    raise AuditError(tr("the rescue system has no python3 and it could not be installed"))
            elif waited >= SSH_UP_S:
                raise AuditError(tr("the temporary server does not answer over SSH"))
            self.sleep(POLL_S)
            waited += POLL_S
        if out == "arx:not-rescue":
            raise AuditError(tr("the temporary server did not start in rescue mode: nothing it says counts"))
        try:
            return json.loads(out)
        except (ValueError, RecursionError):
            raise AuditError(tr("the rescue system did not read the disk: {e}", e=printable(out[-200:]))) from None

    def _ssh(self, keydir: Path, ip: str, what: str, body: bytes, limit: float) -> str:
        """Lo que contesta esa orden, con tope de tamaño; vacío si no se pudo entrar."""
        from arx import runcmd
        # el proveedor no dice la huella del rescate: se recuerda la primera de este servidor, y la respuesta va atada al
        # reto que el testigo mandó escribir en el disco, que no viaja por aquí (coldsource.look)
        argv = ["ssh", "-F", "/dev/null", "-i", str(keydir / "key"), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
                "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={keydir / 'known'}",
                "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=30", "-o", "ForwardAgent=no", f"root@{ip}", what]
        try:
            r = runcmd.run(["sh", "-c", f'"$@" | head -c {OUT_MAX}', "sh", *argv], input=body, capture_output=True, timeout=limit)
        except (OSError, subprocess.SubprocessError):
            return ""
        return r.stdout.decode("utf-8", "replace").strip()

    def done(self, verdict: str) -> str:
        return self._do(lambda: self._done(verdict))

    def _done(self, verdict: str) -> str:
        said, was, mine = [], coldaudit.load(self.base, self.aid).get("image") or {}, self.j.get("image")
        there, fixed, cost = _kept(self.api, was) if was else (False, False, "")
        if was and not there:            # lo borró su dueño
            with coldaudit.edit(self.base, self.aid) as st:
                st.pop("image", None)
        # el que se hizo cuando el servidor mentía vale más que uno posterior que ya no lo muestra
        if mine and verdict in ("lies", "review") and not (there and was.get("verdict") == "lies" != verdict):
            row = {"id": mine, "verdict": verdict, "at": time.time()}
            self._note(kept=row, old=was["id"] if there and not fixed else None)
            if there and fixed:
                said.append(tr("the snapshot {n} of an earlier audit is protected at the provider: it stays there and is paid "
                               "for ({m})", n=was["id"], m=cost or "?"))
            cost = _kept(self.api, row)[2]
            said.append(tr("the snapshot {n} of the disk is kept at the provider and is paid for until you delete it ({m}); the "
                           "next one that is kept replaces it", n=mine, m=cost or "?"))
        elif there:
            said.append(tr("the snapshot {n} of the audit of {d} is still kept at the provider and is paid for until you delete "
                           "it ({m})", n=was["id"], d=coldaudit.day(float(was.get("at") or 0)), m=cost or "?"))
        if left := clean(self.api, self.base, self.aid):
            said.append(tr("not deleted yet at the provider, it is tried again on its own: {e}", e=", ".join(left)))
        return "; ".join(said)


def _keypair(where: Path) -> str:
    from arx import runcmd
    try:
        r = runcmd.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "arx-audit", "-f", str(where / "key")],
                       capture_output=True, timeout=60, stdin=subprocess.DEVNULL)
        if r.returncode == 0:
            return textread(where / "key.pub", encoding="ascii").strip()
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    raise AuditError(tr("ssh-keygen is needed on the witness (openssh-client)"))


def restart(base: Path, sid: int, hard: bool = False, request=None, sleep=time.sleep) -> None:
    """Reinicio desde el proveedor: ordenado (como el botón de apagado) o, con `hard`, en seco."""
    api = Api(client(base, request), sleep)
    try:
        api.wait(api("POST", f"/servers/{int(sid)}/actions/{'reset' if hard else 'reboot'}"))
    except IsolateError as e:
        raise AuditError(tr("the provider answered: {e}", e=printable(str(e))[:300])) from None
