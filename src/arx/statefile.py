"""Arx · statefile: el registro de los ficheros de estado y de configuración de Arx, con versión (revisión 0.1.2, 05-B R2).

Cada fichero que Arx guarda está aquí una vez: quién lo escribe, su forma, dónde vive (estado o configuración) y cómo
se trata (si se cambia solo dentro del cerrojo de estado, si deja copia .bak, si con el disco lleno tiene capa en /run,
si su copia vuelve sola cuando está dañado). Lo que config deja al lado de un fichero (la escritura atómica a medio
hacer, la copia .bak, la copia apartada de uno dañado) no es una entrada: `covers()` lo reconoce por su forma (OUTSIDE,
con el motivo). Las pruebas exigen que todo lo que el código de Arx escribe bajo state_dir() o config_dir() lo cubra el
registro (por el código y mientras corren las pruebas) y que estas marcas digan lo mismo que config (BACKUP_NAMES,
RUN_OVERLAY_*, NO_AUTO_RESTORE) y que el cerrojo de estado.

Versión: hoy todos son la 1 (la forma que tienen), así que read() y write() son config.read_json y config.write_json y
no se escribe nada más. Cuando un fichero cambie de forma, su entrada sube `version` y añade la función que pasa de la
anterior a la siguiente (idempotente). La versión con la que se escribió no va dentro del fichero (hay ficheros lista o
mapa, y una versión anterior de Arx lee los mismos ficheros tras una bajada): va en state-versions.json, con la firma
del fichero al escribirlo, bajo su propio cerrojo (VERSIONS_LOCK: no toma ningún otro dentro, así que no puede
cruzarse con el de estado). Si la firma no coincide (lo reescribió alguien que no sabe de versiones), se toma como la 1
y se pasa por todas las migraciones.
"""
from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable, Mapping

from arx import config

VERSIONS = "state-versions.json"
VERSIONS_LOCK = "state-versions"
SHAPES = ("json", "jsonl", "text", "bin", "dir", "lock")


@dataclass(frozen=True)
class StateFile:
    name: str                       # el nombre; en una familia, «{}» donde va lo variable (sensor-window-{}.json)
    owner: str                      # el módulo que lo escribe
    shape: str = "json"             # json | jsonl | text | bin | dir | lock
    where: str = "state"            # state (config.state_dir) | config (config.config_dir)
    locked: bool = False            # se cambia solo dentro de config.locked("state"), releyendo dentro
    backup: bool = False            # cada escritura deja la anterior como .bak (config.BACKUP_NAMES)
    run_overlay: bool = False       # con el disco lleno, su capa en /run (config.RUN_OVERLAY_NAMES/PREFIXES)
    auto_restore: bool = True       # dañado, vuelve su .bak solo (config.NO_AUTO_RESTORE)
    version: int = 1
    migrations: tuple[Callable[[Any], Any], ...] = ()   # de la versión i a la i+1, en orden
    also: tuple[str, ...] = ()      # otros módulos que también lo escriben
    kernel_guarded: bool = False    # el núcleo solo deja abrirlo al gate (o al guardián): ningún recorrido de Arx lo lee
    lock: str | None = None         # el cerrojo con que se lee, cambia y escribe (config.locked), el de todos

    @property
    def family(self) -> bool:
        return "{}" in self.name

    def matches(self, filename: str) -> bool:
        return fnmatch.fnmatchcase(filename, self.name.replace("{}", "*")) if self.family else filename == self.name

    def path(self, part: str | None = None) -> Path:
        """La ruta; en una familia, `part` es lo que va en «{}»."""
        base = config.config_dir() if self.where == "config" else config.state_dir()
        if self.family:
            if part is None:
                raise ValueError(f"{self.name}: a family needs its part")
            return base / self.name.replace("{}", part)
        return base / self.name

    def read(self, default=None, part: str | None = None, path: Path | None = None):
        """config.read_json (con lo que eso hace con un fichero dañado), y si su versión es anterior, migrado. `path`:
        la ruta ya calculada (la de esta entrada), para no volver a pedirla."""
        path = self.path(part) if path is None else path
        data = config.read_json(path, default)
        if self.version <= 1:
            return data
        for step in self.migrations[recorded_version(self, path) - 1:self.version - 1]:
            data = step(data)
        return data

    def write(self, data, soft: bool = False, part: str | None = None, path: Path | None = None) -> bool:
        """config.write_json (atómica, 0600); con versión > 1, anota con qué versión y qué firma quedó."""
        path = self.path(part) if path is None else path
        ok = config.write_json(path, data, soft=soft)
        if ok and self.version > 1:
            _record(self, path)
        return ok


def _sig(path: Path) -> list | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return [st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns]


def _versions_path() -> Path:
    return config.state_dir() / VERSIONS


def recorded_version(sf: StateFile, path: Path) -> int:
    """La versión con la que se escribió ESE fichero: la anotada si la firma coincide; si no, la 1."""
    entry = (config.read_json(_versions_path(), {}) or {}).get(str(path))
    if isinstance(entry, dict) and entry.get("sig") == _sig(path) and isinstance(entry.get("v"), int):
        return max(1, min(entry["v"], sf.version))
    return 1


def _record(sf: StateFile, path: Path) -> None:
    """Anota versión y firma, releyendo dentro del cerrojo: dos escritores a la vez no se pisan la entrada. Si el
    cerrojo no llega a tiempo, no se anota (la próxima lectura lo toma como la 1 y migra otra vez: las migraciones son
    idempotentes)."""
    try:
        with config.locked(VERSIONS_LOCK):
            st = config.read_json(_versions_path(), {}) or {}
            st[str(path)] = {"v": sf.version, "sig": _sig(path)}
            config.write_json(_versions_path(), st, soft=True)
    except config.LockTimeout:
        pass


_ENTRIES = (
    StateFile(".corrupt-event-{}.json", "config"),            # un fichero dañado que vio la CLI: lo recoge el guardián
    StateFile(".reserve", "response", shape="bin"),           # el espacio de reserva para escribir con el disco lleno
    StateFile(".state-migrated", "state_migrate", shape="text"),   # la versión que ya pasó lo vigilado a forma estricta
    StateFile(".run", "config", shape="dir"),
    # los temporales de las escrituras en los árboles de Arx (treeops.TMP_NAME): nacen aquí y salen por el rename
    StateFile(".arx-tmp", "treeops", shape="dir"),
    StateFile(".arx-tmp", "treeops", shape="dir", where="config"),
    StateFile(".{}.lock", "config", shape="lock"),            # los cerrojos de config.locked (state, accounts, …)
    StateFile("act", "response", shape="dir"),                # los cerrojos por hallazgo, si no hay /run
    StateFile("accounts-summary.json", "config"),
    StateFile("actions.json", "actions"),
    StateFile("active_blocks.json", "response", locked=True, backup=True, run_overlay=True),
    StateFile("ai_actions.json", "ai.autonomy"),
    StateFile("ai_budget_notice.json", "engine", lock="ai_budget_notice"),
    StateFile("ai_health.json", "ai.health"),
    StateFile("ai_health_notice.json", "guard", run_overlay=True, lock="ai_notices"),
    StateFile("ai_hunt.json", "ai.hunter", lock="ai_hunter"),
    StateFile("ai_notices.json", "guard", run_overlay=True, lock="ai_notices"),
    StateFile("ai_pending.json", "ai.pendings"),
    StateFile("ai_pending.run.lock", "ai.pendings", shape="lock"),
    StateFile("ai_shadow.json", "ai.autonomy"),
    StateFile("ai_usage.json", "ai.usage", run_overlay=True, lock="ai_usage"),
    StateFile("ai_verdicts.json", "ai.operator", lock="ai_operator"),
    StateFile("arx-bpf-ids.json", "selfprotect"),
    StateFile("arx-maintenance.slice", "service", shape="text"),
    StateFile("arx-own-programs.json", "ownprogs", lock="own_programs"),
    StateFile("arx.service", "service", shape="text"),
    StateFile("arx.slice", "service", shape="text"),
    StateFile("audit-deferred.json", "pkgtx", run_overlay=True),
    StateFile("audit-held.json", "auditnl"),
    StateFile("audit-tail.json", "sensors", run_overlay=True),
    # auditreglas: lo que se reescribió de 50-arx.rules porque no cargaba (en este arranque): la causa al arrancar
    StateFile("audit-rules-fix.json", "sensors", lock="audit_rules_fix"),
    StateFile("authsvc-cursors.json", "authsvc", run_overlay=True, lock="authsvc"),
    StateFile("authsvc-origins.json", "authsvc", run_overlay=True, lock="authsvc"),
    StateFile("authsvc-pg.json", "authsvc", run_overlay=True, lock="authsvc"),
    StateFile("authlogs.json", "authlogs", run_overlay=True, lock="authlogs"),
    StateFile("authwatch.json", "authwatch", run_overlay=True, lock="authwatch"),
    StateFile("authwatch-applied.json", "authwatch", lock="authwatch"),
    StateFile("baseline.json", "baseline", backup=True),
    StateFile("beacon-obs.json", "beacon", lock="beacon"),
    StateFile("block-decisions.json", "response", run_overlay=True, lock="block_decisions"),
    StateFile("blocks-permanent.json", "response"),
    StateFile("bootcheck.json", "bootcheck"),
    StateFile("tpm-chip.json", "tpmchip"),
    StateFile("coldref.json", "coldref"),
    StateFile("coldref-full.json", "coldref"),
    StateFile("coldref-delta.json", "coldref"),
    StateFile("coldref-served.json", "coldref"),
    StateFile("coldref-mark.json", "coldref"),
    StateFile("box-programs.json", "boxident"),
    StateFile("canaries.json", "canaries", run_overlay=True),
    StateFile("canary-ops.json", "canaryops"),
    StateFile("canary.keys", "canaryecho", shape="bin"),
    StateFile("canary_echo.json", "canaryecho"),
    StateFile("cg2-options-boot.json", "selfprotect"),
    StateFile("cfg-writers.json", "sensors", run_overlay=True),
    StateFile("confirm.json", "confirm"),
    StateFile("confirm_told.json", "confirm"),
    StateFile("console-relay.json", "console.relay"),
    StateFile("corpus", "ai.corpus", shape="dir"),
    StateFile("crowdsec.json", "crowdsec", run_overlay=True),
    StateFile("daily_report.json", "guard", run_overlay=True, lock="daily_report"),
    StateFile("decisions.json", "ai.decisions"),
    StateFile("deferred-alerts.json", "notify", run_overlay=True, lock="notify_deferred"),
    StateFile("dns_early.json", "dnsearly"),
    StateFile("dns_seen.json", "dnstunnel"),
    StateFile("dnslong.json", "dnstunnel"),
    StateFile("egress.json", "egressbook"),
    StateFile("nft_table.json", "tablestate"),
    StateFile("sysctl_floors.json", "sysctls"),
    StateFile("exfil.json", "exfil", run_overlay=True, lock="exfil"),
    StateFile("export.json", "export.runner", run_overlay=True),
    StateFile("export_prom.json", "export.prom", run_overlay=True, lock="export_prom"),
    StateFile("extanchor.json", "extanchor"),
    StateFile("life.json", "life"),
    StateFile("findings.json", "response", locked=True, backup=True, run_overlay=True),
    StateFile("fleet.json", "fleet"),
    StateFile("flow_openings.json", "flowwatch"),
    StateFile("forensics", "forensics", shape="dir"),
    StateFile("gate-auth.json", "selfprotect"),
    StateFile("gate-seen.json", "selfprotect"),
    StateFile("set-exit.json", "setrecover"),
    StateFile("gate-totp.json", "selfprotect", kernel_guarded=True),
    # el de un gate anterior cuyo guardián sigue en bpffs
    StateFile("gate-totp.json.locked-{}", "selfprotect", kernel_guarded=True),
    StateFile("gate-totp.key", "selfprotect", shape="bin"),
    StateFile("gate_admins.json", "gate"),
    StateFile("gate_cursor.json", "gate", lock="gate_cursor"),
    StateFile("gate_events.jsonl", "gate", shape="jsonl"),
    StateFile("gate_files.jsonl", "gate", shape="jsonl"),
    StateFile("gate_files_cursor.json", "filewatch", run_overlay=True, lock="gate_files_cursor"),
    StateFile("gate_state.json", "gate", also=("gate_cli",), lock="gate_state"),
    StateFile("guard_mode.json", "guard", run_overlay=True),
    StateFile("hardening.json", "hardening", lock="hardening"),
    StateFile("human_cleared.json", "response"),
    StateFile("image-loads-seen.json", "bpfasks"),
    StateFile("decided_marks.json", "response"),   # 0.1.3: what was accepted or forgotten, in order
    # 0.1.3 (B48): the sealed book of steps of 90 days and its key
    StateFile("riskbook.json", "riskbook", run_overlay=True, lock="riskbook"),
    StateFile("riskbook.key", "riskbook", shape="bin"),
    # 0.1.3 (F2): the per-account action log, its closed days, its chain, its key, its collector and its small copies
    StateFile("contained.json", "contain"),   # 0.1.3 (F3): the containments in force and how to undo each item
    StateFile("reverted.json", "revert"),     # 0.1.3 (F4): what was reverted of each account and how to undo it
    StateFile("revert-approvals.json", "revert", lock="revert-approvals"),   # 0.1.3 (F5): the second approvals
    StateFile("arx-bindings.json", "contain"),   # 0.1.3 (F3, I5): the system accounts each Arx account was used from
    StateFile("actions.jsonl", "actionlog", shape="jsonl"),
    StateFile("actions-{}.jsonl", "actionlog", shape="jsonl"),
    StateFile("actions-{}.orphan", "actionlog", shape="jsonl"),
    StateFile("actions-chain.json", "actionlog"),
    StateFile("actions.key", "actionlog", shape="bin"),
    StateFile("actions-state.json", "actionlog"),
    StateFile("actions-arx-writes.json", "actionlog", lock="actions-arx"),
    StateFile("actions-vault", "actionlog", shape="dir"),
    StateFile("incidents-{}.jsonl", "logchain", shape="jsonl"),   # los tramos ya rotados del registro encadenado
    StateFile("incidents.jsonl", "response", shape="jsonl"),
    StateFile("integrity_bursts.json", "burst", run_overlay=True),
    StateFile("intel.json", "intel", run_overlay=True),
    StateFile("intents", "response", shape="dir"),
    StateFile("intrusions.json", "intrusion", lock="intrusion"),
    StateFile("journal-sshd.cursor", "sensors", shape="text"),
    StateFile("journal-sshd.fresh", "sensors", shape="text"),
    StateFile("kbrake-acked.json", "kbrake", lock="kbrake"),
    StateFile("kbrake-frozen.json", "kbrake"),
    StateFile("kbrake-still.json", "kbrake"),
    StateFile("kbrake-thaw.json", "kbrake", lock="kbrake"),
    StateFile("kcover-accounts.json", "lastknown"),
    StateFile("kcover-fcaps.json", "selfprotect"),
    StateFile("kcover.json", "kcover"),
    StateFile("kshield-runtimes.json", "selfprotect"),
    StateFile("kube-audit.json", "kubenode", lock="kube-audit"),
    StateFile("landlock.json", "landlock", lock="landlock"),
    StateFile("learn-auto.json", "baseline", run_overlay=True),
    StateFile("license.json", "license"),
    StateFile("llm_locks.json", "response"),
    StateFile("llm_usage.json", "guard", run_overlay=True, lock="ai_day"),
    StateFile("localnet.json", "localnet"),
    StateFile("logchain-certs.jsonl", "logchain", shape="jsonl"),
    StateFile("logchain-keysteps.json", "logchain"),
    StateFile("logchain-pieces.json", "logchain"),
    StateFile("logchain.json", "logchain"),
    StateFile("logchain.key", "logchain", shape="bin", kernel_guarded=True),
    StateFile("logchain.sign", "logchain", shape="bin", kernel_guarded=True),
    StateFile("logchain.tree", "logchain", shape="bin", kernel_guarded=True),     # 0.1.3 (fsseal)
    StateFile("maintainers.pinned", "selfprotect", shape="bin"),
    StateFile("maturation-hwm.json", "baseline", run_overlay=True, lock="baseline_hwm"),
    StateFile("memory-restarts.json", "vitals"),   # reinicios por memoria (sobreviven al reinicio)
    StateFile("mode.json", "telegram"),
    StateFile("modguard.json", "modguard"),
    StateFile("net_strikes.json", "response", locked=True, run_overlay=True),
    StateFile("netmemory.json", "response"),
    StateFile("netnew.json", "netnew"),
    StateFile("network_log.json", "relaylog", lock="network-log"),
    StateFile("network_peer.json", "peers"),
    StateFile("nft-migration.json", "response", lock="nft_migration"),
    StateFile("node.key", "consensus", shape="bin", kernel_guarded=True),
    StateFile("node.x25519", "peers", shape="bin", kernel_guarded=True),
    StateFile("notify_mute.json", "notify"),
    StateFile("notify_status.json", "notify", run_overlay=True, lock="notify_status"),
    StateFile("obstime.json", "obstime"),
    StateFile("own-artifacts.json", "integrity"),
    StateFile("own-identity-writes.json", "response", run_overlay=True),
    StateFile("past.json", "rootpast"),   # 0.1.3 (A20): what already ran as root, and what somebody accepted
    StateFile("pause.json", "pause"),
    StateFile("pending_tier2.json", "response", locked=True, run_overlay=True),
    StateFile("pkgdebs", "aptchain", shape="dir"),
    StateFile("pkg-accounts.json", "pkgaccounts"),
    StateFile("pkg-story.json", "pkgstory"),
    StateFile("pkgdebs-dl", "pkgseal", shape="dir"),
    StateFile("pkgseal-keys.gpg", "pkgseal", shape="bin"),
    StateFile("pkgseal.json", "pkgseal"),
    StateFile("smb-audit.json", "smbwatch"),   # campo rc3 (H4): la propuesta de auditoría de Samba, aplicada o no
    StateFile("smb-monitors.json", "smbwatch"),   # R7: los monitores de Samba que declaró el operador
    # S4: si los rechazos de Samba se cuentan dentro de smbd, y si no, por qué
    StateFile("smbprobe.json", "smbprobe", lock="smbprobe"),
    # 0.1.3 (libro de accesos): si se mira lo que responde libcrypt, y si no, por qué
    StateFile("cryptprobe.json", "cryptprobe"),
    StateFile("access-book.json", "accessbook"),   # y sus cuentas: lo que cuadra y lo que no se pudo comprobar
    StateFile("release-sums", "repoindex", shape="dir"),   # R2: SHA256SUMS de las publicaciones, solo si verifican
    # N8: la cabecera rpm de una candidata de Arx, sellada al primer uso
    StateFile("self-rpm.json", "rpmtrust", lock="rpmtrust"),
    # N4: la fecha del último índice firmado del repositorio de Arx visto
    StateFile("repoindex.json", "repoindex", lock="repoindex"),
    StateFile("privwatch-exit.json", "privwatch"),   # revisión A6: las credenciales al parar, para el arranque
    StateFile("profile-gate-last.json", "selfprofile", run_overlay=True),
    StateFile("profile-gate-{}.txt", "selfprofile", shape="text"),
    StateFile("profile-gate.request", "selfprofile"),
    StateFile("profile-last.json", "selfprofile", run_overlay=True),
    StateFile("profile-{}.txt", "selfprofile", shape="text"),
    StateFile("profile.request", "selfprofile"),
    StateFile("profile.seed", "profile", shape="bin"),
    StateFile("secret-bloom.key", "secretbloom", shape="bin"),   # 0.1.3: la llave de ese HMAC
    StateFile("secret-bloom.bin", "secretbloom", shape="bin"),   # 0.1.3: solo HMAC, nunca valores
    StateFile("profiles", "profile", shape="dir"),
    StateFile("profiles.json", "profile", run_overlay=True),
    StateFile("ransom-canaries.json", "ransomcanary"),
    StateFile("ransomware-touched.json", "ransomware", run_overlay=True, lock="ransomware_touched"),
    StateFile("python-modules.json", "pymods", lock="python_modules"),
    StateFile("recon-{}.json", "recon"),
    StateFile("recovery", "recovery", shape="dir"),
    StateFile("recovery-mnt", "recovery", shape="dir"),
    StateFile("recovery.json", "recovery"),
    StateFile("redact-evidence.key", "redact", shape="bin"),   # S1: la llave del HMAC del original de un repaso rápido
    StateFile("release-statements", "relsig", shape="dir"),
    StateFile("remote-origins.json", "remote"),
    StateFile("remote-queue.json", "remote"),
    StateFile("report.json", "report"),
    StateFile("retro.json", "intrusion", lock="intrusion"),
    StateFile("review-applied.json", "review", lock="review"),
    StateFile("review.json", "review"),
    StateFile("rootcheck.json", "rootcheck", run_overlay=True, lock="rootcheck"),
    StateFile("rpm-ops.json", "pkgtx", run_overlay=True),
    StateFile("self-next.json", "service", lock="self_seal"),
    StateFile("secret-readers.json", "secretreads", run_overlay=True, lock="secret_readers"),
    StateFile("self.json", "service", lock="self_seal"),
    StateFile("selfnet.json", "selfnet"),
    StateFile("sensor-window-authsvc.json", "authsvc", lock="authsvc"),
    StateFile("sensor-window-{}.json", "sensors", run_overlay=True),
    StateFile("sensor_cursors.json", "sensors", run_overlay=True, lock="sensors_cursor"),
    StateFile("snapshot-cache", "snapshot", shape="dir"),
    StateFile("ssh-peers.json", "response", run_overlay=True, lock="ssh_peers"),
    StateFile("sshd_accepted.json", "profile"),
    StateFile("start-when-sealed.json", "service"),
    StateFile("tamper-journald.json", "tamper", run_overlay=True, lock="tamper_journald"),
    StateFile("telegram.json", "telegram"),
    StateFile("telemetry.json", "telemetry", run_overlay=True, lock="telemetry"),
    StateFile("tier1_actions-{}.json", "response", locked=True, run_overlay=True),
    StateFile("tier1_actions.json", "response", locked=True, run_overlay=True),
    StateFile("tpm-auth.key", "tpmseal", shape="bin", kernel_guarded=True),
    StateFile("tpm-half.json", "tpmseal", shape="bin", kernel_guarded=True),     # lo apuntado del índice de la mitad
    StateFile("tpm-half.check", "tpmseal", shape="bin", kernel_guarded=True),    # su testigo, con las dos mitades
    # rotar la mitad del TPM: lo nuevo, al lado, hasta apuntarlo y ponerlo en su sitio (tpmseal.half_rotate_*)
    StateFile("tpm-half.json.rotating", "tpmseal", shape="bin"),
    StateFile("tpm-half.check.rotating", "tpmseal", shape="bin"),
    StateFile("gate-totp.key.rotating", "selfprotect", shape="bin"),
    StateFile("canary.keys.rotating", "selfprotect", shape="bin"),
    StateFile("gate-totp.key.gone", "selfprotect", shape="bin"),   # la que ya no abre, al rehacer los códigos
    StateFile("triage.json", "triage"),
    StateFile("trust.json", "trust", run_overlay=True, lock="trust"),
    StateFile("trusttime.json", "trusttime"),
    StateFile("unit-powers-accepted.json", "unitpowers"),
    StateFile("unit-powers-seen.json", "unitstart"),
    StateFile("upgrade-permit.json", "upgrade_permit"),
    StateFile("users-explain.json", "users", lock="users-explain"),
    StateFile("users-known.json", "users"),
    StateFile("users-tx.json", "users", lock="users-tx"),
    StateFile("work-windows.json", "workwin", lock="work-windows"),
    StateFile("vaccine-rules.json", "vaccines", lock="vaccine-rules"),
    StateFile("units-owed.json", "service", lock="self_seal"),
    StateFile("vaccines.json", "vaccines"),
    StateFile("valuable-budget.json", "vbudget"),
    StateFile("valuable-stopped.json", "selfprotect"),
    StateFile("vault", "response", shape="dir"),
    StateFile("verdict_stats.json", "metrics", run_overlay=True),
    StateFile("vulns", "vulns", shape="dir"),
    StateFile("waiting-alerts.json", "notify", run_overlay=True, lock="notify_waiting"),
    StateFile("watch.json", "guard", run_overlay=True),
    StateFile("webapps.json", "webapps"),
    StateFile("webbook.json", "webbook"),
    StateFile("webpages.json", "webpages"),
    StateFile("webroots-lap.json", "webroots", lock="webroots"),
    StateFile("webroots-signed.json", "webroots", lock="webroots"),
    StateFile("webroots.json", "webroots", run_overlay=True, lock="webroots"),
    StateFile("witness", "witness_server", shape="dir"),
    StateFile("witness.key", "witness", shape="bin", kernel_guarded=True),
    StateFile("witness_pause.json", "witness"),
    StateFile("witness_state.json", "witness", run_overlay=True),
    StateFile("{}.tpmkey", "tpmseal", shape="bin"),
    StateFile("{}.tpmkey.new", "tpmseal", shape="bin"),   # U5: la llave recién creada, hasta que su estado está escrito
    StateFile("{}.tpmkey.rotating", "selfprotect", shape="bin"),   # la llave sellada con la mitad nueva del TPM, al lado
    StateFile("accounts.json", "accounts", where="config", backup=True, auto_restore=False),
    StateFile("enroll-{}.txt", "setup", shape="text", where="config"),
    StateFile("config.json", "config", where="config", backup=True),
    StateFile("remote.json", "remote", where="config"),
    StateFile("witness_audit.json", "coldsource", where="config", lock="witness-audit"),
    StateFile("witness_audit_open.json", "coldsource", where="config", lock="witness-audit"),
    StateFile("secrets.json", "config", where="config"),
    StateFile("sigma", "sigma", where="config", shape="dir"),
    StateFile("yara", "yara", where="config", shape="dir"),
    StateFile(VERSIONS, "statefile"),
)
REGISTRY: Mapping[str, StateFile] = MappingProxyType({f"{e.where}:{e.name}": e for e in _ENTRIES})


def lookup(filename: str, where: str = "state") -> StateFile | None:
    """La entrada de un nombre de fichero (exacta o de una familia), o None."""
    exact = REGISTRY.get(f"{where}:{filename}")
    if exact is not None:
        return exact
    return next((e for e in _ENTRIES if e.where == where and e.family and e.matches(filename)), None)


# Lo que config deja al lado de un fichero de estado o de configuración y no es una entrada propia: su forma y el motivo
OUTSIDE = (
    ("{}.tmp", "la escritura atómica a medio hacer (config.write_json y las demás): existe hasta el rename"),
    (".{}.bak.{}", "la copia .bak a medio hacer (config): existe hasta el rename"),
    (".{}.rot.{}", "el tramo nuevo del registro encadenado al rotar (logchain): existe hasta el rename"),
    (".{}.cmp.{}", "el tramo compactado del registro encadenado (logchain): existe hasta el rename"),
    (".{}.old", "el fichero sustituido, apartado hasta que el núcleo suelta su inodo (selfprotect): luego se borra"),
    (".{}.new", "una llave del gate escrita aparte, ya en el conjunto fijado (logchain, gatesign): existe hasta el rename"),
    (".arx-orphan.{}", "el temporal de una llave que dejó un gate anterior, reclamado para ponerlo a ceros (gatesign): "
                       "existe hasta que se borra"),
    ("{}.corrupt-{}", "la copia apartada de un fichero dañado (config.read_json): para mirarla, no se lee como estado"),
)


def outside(filename: str) -> str | None:
    """El motivo si el nombre tiene la forma de algo de OUTSIDE; None si no."""
    return next((why for pat, why in OUTSIDE if fnmatch.fnmatchcase(filename, pat.replace("{}", "*"))), None)


# ── B111b: lo que el núcleo guarda para el gate ──────────────────────────────────────────────────────────────────────
# Los secretos de los códigos de las cuentas (y los apartados de un gate anterior) solo los abre el gate; el valor de
# autorización del TPM, el gate y el guardián. Cualquier otro proceso de Arx que intente abrirlos (el trabajador de
# fsworker al calcular una huella, el operador IA al mirar un fichero) se lo niega el núcleo y sale como un intento:
# los recorridos de Arx no los abren. Se reconocen por su inodo, sea cual sea la ruta por la que se llegue.
_GUARDED = tuple(e for e in _ENTRIES if e.kernel_guarded)
# Solo los nombres que escribe Arx (revisión B5): los dos ficheros, el apartado con el nombre de su conjunto fijado
# (gate-totp.json.locked-arx-sec-<ns>: bpflsm.set_name_ok) y sus escrituras a medio hacer, las del gate y tpmseal
# (.<nombre>.<pid>.tmp y .old) y las de config.write_json (.<nombre>.<pid>.<8 hex>.tmp)
# 0.1.2 (gatesign): y las llaves de Arx que tiene el gate (witness.key, node.key, node.x25519, logchain.key,
# logchain.sign, logchain.tree) con sus escrituras a medio hacer: las de ahora (.<nombre>.<16 hex>.tmp de gatesign._create_hex y
# .<nombre>.<16 hex>.new de logchain._key_file_new), las de antes (.<nombre>.<pid>.tmp) y el temporal de un gate
# anterior ya reclamado para ponerlo a ceros (.arx-orphan.<16 hex>). KEY_TEMP es también lo que el gate quita al
# arrancar (gatesign._drop_orphans): un solo patrón para los dos
KEY_TEMP_RE = (r"\.(?:witness\.key|node\.key|node\.x25519|logchain\.(?:key|sign|tree))\.(?:[0-9a-f]{16}|[0-9]+)"
               r"\.(?:tmp|new)|\.arx-orphan\.[0-9a-f]{16}")
KEY_TEMP = re.compile(r"^(?:" + KEY_TEMP_RE + r")$")
_GUARDED_NAME = re.compile(r"^(?:gate-totp\.json(?:\.locked-(?:arx-sec-[0-9]+|progs))?|tpm-auth\.key|tpm-half\.(?:json|check)|"
                           r"witness\.key|node\.key|node\.x25519|logchain\.(?:key|sign|tree)|"
                           r"\.(?:gate-totp\.json|tpm-auth\.key|tpm-half\.(?:json|check)(?:\.rotating)?|witness\.key|node\.key|"
                           r"node\.x25519)\.\d+"
                           r"(?:\.[0-9a-f]{8})?"
                           r"\.(?:tmp|old)|" + KEY_TEMP_RE + r")$")


def _guarded_name(filename: str) -> bool:
    """¿Es uno de ellos, o su escritura a medio hacer?"""
    return bool(_GUARDED_NAME.fullmatch(filename))


def kernel_guarded_ids() -> set[tuple[int, int]]:
    """(dispositivo, inodo) de los ficheros que el núcleo guarda para el gate, tal como están ahora en el estado."""
    base = config.existing_state_dir()   # sin crearlo: quien solo mira no deja nada
    out: set[tuple[int, int]] = set()
    if base is None:
        return out
    try:
        names = os.listdir(base)
    except OSError:
        return out
    for n in names:
        if _guarded_name(n):
            try:
                st = os.lstat(os.path.join(base, n))
            except OSError:
                continue
            out.add((st.st_dev, st.st_ino))
    return out


def kernel_guarded(dev: int, ino: int, mode: int, uid: int) -> bool:
    """¿Ese fichero (lo que da su stat) es uno de los que el núcleo guarda para el gate? Solo puede serlo un fichero
    regular de Arx (su mismo dueño, sin permisos para nadie más) en el sistema de ficheros del estado."""
    import stat as _stat
    if not _stat.S_ISREG(mode) or mode & 0o077 or uid != (os.geteuid() if hasattr(os, "geteuid") else uid):
        return False
    base = config.existing_state_dir()
    try:
        if base is None or os.stat(base).st_dev != dev:
            return False
    except OSError:
        return False
    return (dev, ino) in kernel_guarded_ids()


def guarded_path(path: str) -> bool:
    """`kernel_guarded` de una ruta, sin abrirla (lstat: lo mismo que ve un open con O_NOFOLLOW)."""
    try:
        st = os.lstat(path)
    except (OSError, ValueError, TypeError):
        return False
    return kernel_guarded(st.st_dev, st.st_ino, st.st_mode, st.st_uid)


def covers(filename: str, where: str = "state") -> bool:
    """¿Lo cubre el registro? Su entrada, la copia `.bak` de una entrada con `backup`, o algo de OUTSIDE."""
    if lookup(filename, where) is not None or outside(filename) is not None:
        return True
    if filename.endswith(".bak"):
        e = lookup(filename[:-4], where)
        return e is not None and e.backup
    return False
