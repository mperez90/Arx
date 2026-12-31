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


DECIDES = ("seal", "cache", "no")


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
    # ¿decide lo que Arx hace? Se dice siempre. «seal»: solo vale con la huella que el gate da por buena (stateseal); si no, la
    # última buena. «cache»: igual, pero si no casa se tira y se recalcula. «no»: nada decide con él, o lo firma otra cosa
    decides: str | None = None

    def __post_init__(self):
        if self.decides not in DECIDES:
            raise ValueError(f"{self.name}: say whether it decides what Arx does ({', '.join(DECIDES)})")
        if self.decides != "no" and (self.where != "state" or self.family or self.shape != "json" or self.run_overlay
                                     or self.kernel_guarded):
            raise ValueError(f"{self.name}: what decides is one JSON file of the state, without a copy in /run")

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
    StateFile(".corrupt-event-{}.json", "config", decides="no"),            # un fichero dañado que vio la CLI: lo recoge el guardián
    StateFile(".reserve", "response", shape="bin", decides="no"),           # el espacio de reserva para escribir con el disco lleno
    StateFile(".state-migrated", "state_migrate", shape="text", decides="no"),   # la versión que ya pasó lo vigilado a forma estricta
    StateFile(".run", "config", shape="dir", decides="no"),
    # los temporales de las escrituras en los árboles de Arx (treeops.TMP_NAME): nacen aquí y salen por el rename
    StateFile(".arx-tmp", "treeops", shape="dir", decides="no"),
    StateFile(".arx-tmp", "treeops", shape="dir", where="config", decides="no"),
    StateFile(".{}.lock", "config", shape="lock", decides="no"),            # los cerrojos de config.locked (state, accounts, …)
    StateFile("act", "response", shape="dir", decides="no"),                # los cerrojos por hallazgo, si no hay /run
    StateFile("accounts-summary.json", "config", decides="no"),
    StateFile("actions.json", "actions", decides="no"),
    StateFile("active_blocks.json", "response", locked=True, backup=True, run_overlay=True, decides="no"),
    StateFile("ai_actions.json", "ai.autonomy", decides="no"),
    StateFile("ai_budget_notice.json", "engine", lock="ai_budget_notice", decides="no"),
    StateFile("ai_health.json", "ai.health", decides="no"),
    StateFile("ai_health_notice.json", "guard", run_overlay=True, lock="ai_notices", decides="no"),
    StateFile("ai_hunt.json", "ai.hunter", lock="ai_hunter", decides="no"),
    StateFile("ai_notices.json", "guard", run_overlay=True, lock="ai_notices", decides="no"),
    StateFile("ai_pending.json", "ai.pendings", decides="no"),
    StateFile("ai_pending.run.lock", "ai.pendings", shape="lock", decides="no"),
    StateFile("ai_shadow.json", "ai.autonomy", decides="no"),
    StateFile("ai_usage.json", "ai.usage", run_overlay=True, lock="ai_usage", decides="no"),
    StateFile("ai_verdicts.json", "ai.operator", lock="ai_operator", decides="cache"),
    StateFile("arx-bpf-ids.json", "selfprotect", decides="no"),
    StateFile("arx-maintenance.slice", "service", shape="text", decides="no"),
    StateFile("arx-own-programs.json", "ownprogs", lock="own_programs", decides="no"),
    StateFile("arx.service", "service", shape="text", decides="no"),
    StateFile("arx.slice", "service", shape="text", decides="no"),
    StateFile("audit-deferred.json", "pkgtx", run_overlay=True, decides="no"),
    StateFile("audit-held.json", "auditnl", decides="no"),
    StateFile("audit-tail.json", "sensors", run_overlay=True, decides="no"),
    # auditreglas: lo que se reescribió de 50-arx.rules porque no cargaba (en este arranque): la causa al arrancar
    StateFile("audit-rules-fix.json", "sensors", lock="audit_rules_fix", decides="no"),
    StateFile("authsvc-cursors.json", "authsvc", run_overlay=True, lock="authsvc", decides="no"),
    StateFile("authsvc-origins.json", "authsvc", lock="authsvc", decides="seal"),
    StateFile("authsvc-pg.json", "authsvc", run_overlay=True, lock="authsvc", decides="no"),
    StateFile("authlogs.json", "authlogs", run_overlay=True, lock="authlogs", decides="no"),
    StateFile("authwatch.json", "authwatch", run_overlay=True, lock="authwatch", decides="no"),
    StateFile("authwatch-applied.json", "authwatch", lock="authwatch", decides="no"),
    StateFile("baseline.json", "baseline", backup=True, decides="seal"),
    StateFile("beacon-obs.json", "beacon", lock="beacon", decides="no"),
    StateFile("block-decisions.json", "response", run_overlay=True, lock="block_decisions", decides="no"),
    StateFile("blocks-permanent.json", "response", decides="no"),
    StateFile("bootcheck.json", "bootcheck", decides="no"),
    StateFile("tpm-chip.json", "tpmchip", decides="no"),
    StateFile("coldref.json", "coldref", decides="no"),
    StateFile("coldref-full.json", "coldref", decides="no"),
    StateFile("coldref-delta.json", "coldref", decides="no"),
    StateFile("coldref-served.json", "coldref", decides="no"),
    StateFile("coldref-mark.json", "coldref", decides="no"),
    StateFile("box-programs.json", "boxident", decides="seal"),
    StateFile("canaries.json", "canaries", decides="seal"),
    StateFile("canary-ops.json", "canaryops", decides="no"),
    StateFile("canary.keys", "canaryecho", shape="bin", decides="no"),
    StateFile("canary_echo.json", "canaryecho", decides="no"),
    StateFile("cg2-options-boot.json", "selfprotect", decides="no"),
    StateFile("cfg-writers.json", "sensors", decides="seal"),
    StateFile("confirm.json", "confirm", decides="no"),
    StateFile("confirm_told.json", "confirm", decides="no"),
    StateFile("console-relay.json", "console.relay", decides="no"),
    StateFile("corpus", "ai.corpus", shape="dir", decides="no"),
    StateFile("crowdsec.json", "crowdsec", run_overlay=True, decides="no"),
    StateFile("custody-boot.json", "custodyboot", decides="no"),   # 0.1.3: what is closed before the services start
    StateFile("daily_report.json", "guard", run_overlay=True, lock="daily_report", decides="no"),
    StateFile("decisions.json", "ai.decisions", decides="seal"),
    StateFile("deferred-alerts.json", "notify", lock="notify_deferred", decides="seal"),
    StateFile("dns-told.json", "dnsearly", decides="seal"),   # las paradas negadas del vigía que el guardián ya decidió
    StateFile("dns_early.json", "dnsearly", decides="no"),
    StateFile("dns_seen.json", "dnstunnel", decides="seal"),
    StateFile("dnslong.json", "dnstunnel", decides="seal"),
    StateFile("egress.json", "egressbook", decides="seal"),
    StateFile("nft_table.json", "tablestate", decides="seal"),
    StateFile("sysctl_floors.json", "sysctls", decides="no"),
    StateFile("exfil.json", "exfil", lock="exfil", decides="seal"),
    StateFile("export.json", "export.runner", run_overlay=True, decides="no"),
    StateFile("export_prom.json", "export.prom", run_overlay=True, lock="export_prom", decides="no"),
    StateFile("extanchor.json", "extanchor", decides="no"),
    StateFile("life.json", "life", decides="no"),
    StateFile("findings.json", "response", locked=True, backup=True, run_overlay=True, decides="no"),
    StateFile("fleet.json", "fleet", decides="no"),
    StateFile("flow_openings.json", "flowwatch", decides="seal"),
    StateFile("forensics", "forensics", shape="dir", decides="no"),
    StateFile("gate-auth.json", "selfprotect", decides="no"),
    StateFile("gate-seen.json", "selfprotect", decides="no"),
    StateFile("set-exit.json", "setrecover", decides="no"),   # lo abren las palabras de cada cuenta, no lo que diga
    StateFile("gate-totp.json", "selfprotect", kernel_guarded=True, decides="no"),
    # el de un gate anterior cuyo guardián sigue en bpffs
    StateFile("gate-totp.json.locked-{}", "selfprotect", kernel_guarded=True, decides="no"),
    StateFile("gate-totp.key", "selfprotect", shape="bin", decides="no"),
    StateFile("gate_admins.json", "gate", decides="no"),
    StateFile("gate_accounts.json", "guard", decides="no"),
    StateFile("gate_cursor.json", "gate", run_overlay=True, lock="gate_cursor", decides="no"),
    StateFile("gate_events.jsonl", "gate", shape="jsonl", decides="no"),
    StateFile("gate_files.jsonl", "gate", shape="jsonl", decides="no"),
    StateFile("gate_files_cursor.json", "filewatch", run_overlay=True, lock="gate_files_cursor", decides="no"),
    StateFile("gate_state.json", "gate", also=("gate_cli",), lock="gate_state", decides="no"),
    StateFile("guard_mode.json", "guard", run_overlay=True, decides="no"),
    StateFile("hardening.json", "hardening", lock="hardening", decides="no"),
    StateFile("human_cleared.json", "response", decides="seal"),
    StateFile("image-loads-seen.json", "bpfasks", decides="seal"),
    StateFile("decided_marks.json", "response", decides="seal"),   # 0.1.3: what was accepted or forgotten, in order
    # 0.1.3 (B48): the sealed book of steps of 90 days and its key
    StateFile("riskbook.json", "riskbook", run_overlay=True, lock="riskbook", decides="no"),
    StateFile("riskbook.key", "riskbook", shape="bin", decides="no"),
    # 0.1.3 (F2): the per-account action log, its closed days, its chain, its key, its collector and its small copies
    StateFile("contained.json", "contain", decides="no"),   # 0.1.3 (F3): the containments in force and how to undo each item
    StateFile("reverted.json", "revert", decides="no"),     # 0.1.3 (F4): what was reverted of each account and how to undo it
    StateFile("revert-approvals.json", "revert", lock="revert-approvals", decides="no"),   # 0.1.3 (F5): the second approvals
    StateFile("arx-bindings.json", "contain", decides="no"),   # 0.1.3 (F3, I5): the system accounts each Arx account was used from
    StateFile("actions.jsonl", "actionlog", shape="jsonl", decides="no"),
    StateFile("actions-{}.jsonl", "actionlog", shape="jsonl", decides="no"),
    StateFile("actions-{}.orphan", "actionlog", shape="jsonl", decides="no"),
    StateFile("actions-chain.json", "actionlog", decides="no"),
    StateFile("actions.key", "actionlog", shape="bin", decides="no"),
    StateFile("actions-state.json", "actionlog", decides="no"),
    StateFile("actions-arx-writes.json", "actionlog", lock="actions-arx", decides="no"),
    StateFile("actions-vault", "actionlog", shape="dir", decides="no"),
    StateFile("incidents-{}.jsonl", "logchain", shape="jsonl", decides="no"),   # los tramos ya rotados del registro encadenado
    StateFile("incidents.jsonl", "response", shape="jsonl", decides="no"),
    StateFile("integrity_bursts.json", "burst", decides="seal"),
    StateFile("intel.json", "intel", decides="cache"),
    StateFile("intents", "response", shape="dir", decides="no"),
    StateFile("intrusions.json", "intrusion", lock="intrusion", decides="no"),
    StateFile("journal-sshd.cursor", "sensors", shape="text", decides="no"),
    StateFile("journal-sshd.fresh", "sensors", shape="text", decides="no"),
    StateFile("kbrake-acked.json", "kbrake", lock="kbrake", decides="no"),
    StateFile("kbrake-frozen.json", "kbrake", decides="no"),
    StateFile("kbrake-still.json", "kbrake", decides="no"),
    StateFile("kbrake-thaw.json", "kbrake", lock="kbrake", decides="no"),
    StateFile("kcover-accounts.json", "lastknown", decides="no"),
    StateFile("kcover-fcaps.json", "selfprotect", decides="no"),
    StateFile("kcover.json", "kcover", decides="no"),
    StateFile("kshield-runtimes.json", "selfprotect", decides="no"),
    StateFile("kube-audit.json", "kubenode", lock="kube-audit", decides="no"),
    StateFile("landlock.json", "landlock", lock="landlock", decides="no"),
    StateFile("learn-auto.json", "baseline", decides="seal"),
    StateFile("license.json", "license", decides="no"),
    StateFile("llm_locks.json", "response", decides="no"),
    StateFile("llm_usage.json", "guard", run_overlay=True, lock="ai_day", decides="no"),
    StateFile("localnet.json", "localnet", decides="seal"),
    StateFile("logchain-certs.jsonl", "logchain", shape="jsonl", decides="no"),
    StateFile("logchain-keysteps.json", "logchain", decides="no"),
    StateFile("logchain-pieces.json", "logchain", decides="no"),
    StateFile("logchain.json", "logchain", decides="no"),
    StateFile("logchain.key", "logchain", shape="bin", kernel_guarded=True, decides="no"),
    StateFile("logchain.sign", "logchain", shape="bin", kernel_guarded=True, decides="no"),
    StateFile("logchain.tree", "logchain", shape="bin", kernel_guarded=True, decides="no"),     # 0.1.3 (fsseal)
    StateFile("maintainers.pinned", "selfprotect", shape="bin", decides="no"),
    StateFile("maturation-hwm.json", "baseline", lock="baseline_hwm", decides="seal"),
    StateFile("memory-restarts.json", "vitals", decides="no"),   # reinicios por memoria (sobreviven al reinicio)
    StateFile("mode.json", "telegram", decides="no"),
    StateFile("modguard.json", "modguard", decides="no"),
    StateFile("net_strikes.json", "response", locked=True, run_overlay=True, decides="no"),
    StateFile("netmemory.json", "response", decides="seal"),
    StateFile("netnew.json", "netnew", decides="seal"),
    StateFile("network_log.json", "relaylog", lock="network-log", decides="no"),
    StateFile("network_peer.json", "peers", decides="no"),
    StateFile("nft-migration.json", "response", lock="nft_migration", decides="no"),
    StateFile("node.key", "consensus", shape="bin", kernel_guarded=True, decides="no"),
    StateFile("node.x25519", "peers", shape="bin", kernel_guarded=True, decides="no"),
    StateFile("notify_mute.json", "notify", decides="seal"),
    StateFile("notify_status.json", "notify", run_overlay=True, lock="notify_status", decides="no"),
    StateFile("obstime.json", "obstime", decides="no"),
    StateFile("own-artifacts.json", "integrity", decides="seal"),
    StateFile("own-identity-writes.json", "response", run_overlay=True, decides="no"),
    StateFile("past.json", "rootpast", decides="seal"),   # 0.1.3 (A20): what already ran as root, and what somebody accepted
    StateFile("pause.json", "pause", decides="no"),
    StateFile("pending_tier2.json", "response", locked=True, run_overlay=True, decides="no"),
    StateFile("pkgdebs", "aptchain", shape="dir", decides="no"),
    StateFile("pkg-accounts.json", "pkgaccounts", decides="seal"),
    StateFile("pkg-story.json", "pkgstory", decides="seal"),
    StateFile("pkgdebs-dl", "pkgseal", shape="dir", decides="no"),
    StateFile("pkgseal-keys.gpg", "pkgseal", shape="bin", decides="no"),
    StateFile("pkgseal.json", "pkgseal", decides="no"),
    StateFile("smb-audit.json", "smbwatch", decides="no"),   # campo rc3 (H4): la propuesta de auditoría de Samba, aplicada o no
    StateFile("smb-monitors.json", "smbwatch", decides="seal"),   # R7: los monitores de Samba que declaró el operador
    # S4: si los rechazos de Samba se cuentan dentro de smbd, y si no, por qué
    StateFile("smbprobe.json", "smbprobe", lock="smbprobe", decides="cache"),
    # 0.1.3 (libro de accesos): si se mira lo que responde libcrypt, y si no, por qué
    StateFile("cryptprobe.json", "cryptprobe", decides="cache"),
    StateFile("access-book.json", "accessbook", decides="seal"),   # y sus cuentas: lo que cuadra y lo que no se pudo comprobar
    StateFile("release-sums", "repoindex", shape="dir", decides="no"),   # R2: SHA256SUMS de las publicaciones, solo si verifican
    # N8: la cabecera rpm de una candidata de Arx, sellada al primer uso
    StateFile("self-rpm.json", "rpmtrust", lock="rpmtrust", decides="no"),
    # N4: la fecha del último índice firmado del repositorio de Arx visto
    StateFile("repoindex.json", "repoindex", lock="repoindex", decides="no"),
    StateFile("privwatch-exit.json", "privwatch", decides="no"),   # revisión A6: las credenciales al parar, para el arranque
    StateFile("profile-gate-last.json", "selfprofile", run_overlay=True, decides="no"),
    StateFile("profile-gate-{}.txt", "selfprofile", shape="text", decides="no"),
    StateFile("profile-gate.request", "selfprofile", decides="no"),
    StateFile("profile-last.json", "selfprofile", run_overlay=True, decides="no"),
    StateFile("profile-{}.txt", "selfprofile", shape="text", decides="no"),
    StateFile("profile.request", "selfprofile", decides="no"),
    StateFile("profile.seed", "profile", shape="bin", decides="no"),
    StateFile("secret-bloom.key", "secretbloom", shape="bin", decides="no"),   # 0.1.3: la llave de ese HMAC
    StateFile("secret-bloom.bin", "secretbloom", shape="bin", decides="no"),   # 0.1.3: solo HMAC, nunca valores
    StateFile("profiles", "profile", shape="dir", decides="no"),
    StateFile("profiles.json", "profile", decides="seal"),
    StateFile("ransom-canaries.json", "ransomcanary", decides="seal"),
    StateFile("ransomware-touched.json", "ransomware", run_overlay=True, lock="ransomware_touched", decides="no"),
    StateFile("python-modules.json", "pymods", lock="python_modules", decides="seal"),
    StateFile("recon-{}.json", "recon", decides="no"),
    StateFile("recovery", "recovery", shape="dir", decides="no"),
    StateFile("recovery-mnt", "recovery", shape="dir", decides="no"),
    StateFile("recovery.json", "recovery", decides="no"),
    StateFile("redact-evidence.key", "redact", shape="bin", decides="no"),   # S1: la llave del HMAC del original de un repaso rápido
    StateFile("release-statements", "relsig", shape="dir", decides="no"),
    StateFile("remote-origins.json", "remote", decides="no"),
    StateFile("remote-queue.json", "remote", decides="no"),
    StateFile("report.json", "report", decides="no"),
    StateFile("retro.json", "intrusion", lock="intrusion", decides="no"),
    StateFile("review-applied.json", "review", lock="review", decides="no"),
    StateFile("review.json", "review", decides="no"),
    StateFile("rootcheck.json", "rootcheck", run_overlay=True, lock="rootcheck", decides="no"),
    StateFile("rpm-ops.json", "pkgtx", run_overlay=True, decides="no"),
    StateFile("self-next.json", "service", lock="self_seal", decides="no"),
    StateFile("secret-readers.json", "secretreads", lock="secret_readers", decides="seal"),
    StateFile("self.json", "service", lock="self_seal", decides="no"),
    StateFile("selfnet.json", "selfnet", decides="cache"),
    StateFile("sensor-window-authsvc.json", "authsvc", lock="authsvc", decides="no"),
    StateFile("sensor-window-{}.json", "sensors", run_overlay=True, decides="no"),
    StateFile("sensor_cursors.json", "sensors", run_overlay=True, lock="sensors_cursor", decides="no"),
    StateFile("snapshot-cache", "snapshot", shape="dir", decides="no"),
    StateFile("ssh-peers.json", "response", lock="ssh_peers", decides="seal"),
    StateFile("sshd_accepted.json", "profile", decides="seal"),
    StateFile("start-when-sealed.json", "service", decides="no"),
    StateFile("tamper-journald.json", "tamper", run_overlay=True, lock="tamper_journald", decides="no"),
    StateFile("telegram.json", "telegram", decides="no"),
    StateFile("telemetry.json", "telemetry", run_overlay=True, lock="telemetry", decides="no"),
    StateFile("tier1_actions-{}.json", "response", locked=True, run_overlay=True, decides="no"),
    StateFile("tier1_actions.json", "response", locked=True, run_overlay=True, decides="no"),
    StateFile("tpm-auth.key", "tpmseal", shape="bin", kernel_guarded=True, decides="no"),
    StateFile("tpm-half.json", "tpmseal", shape="bin", kernel_guarded=True, decides="no"),     # lo apuntado del índice de la mitad
    StateFile("tpm-half.check", "tpmseal", shape="bin", kernel_guarded=True, decides="no"),    # su testigo, con las dos mitades
    # rotar la mitad del TPM: lo nuevo, al lado, hasta apuntarlo y ponerlo en su sitio (tpmseal.half_rotate_*)
    StateFile("tpm-half.json.rotating", "tpmseal", shape="bin", decides="no"),
    StateFile("tpm-half.check.rotating", "tpmseal", shape="bin", decides="no"),
    StateFile("gate-totp.key.rotating", "selfprotect", shape="bin", decides="no"),
    StateFile("canary.keys.rotating", "selfprotect", shape="bin", decides="no"),
    StateFile("gate-totp.key.gone", "selfprotect", shape="bin", decides="no"),   # la que ya no abre, al rehacer los códigos
    StateFile("triage.json", "triage", decides="no"),
    StateFile("trust.json", "trust", lock="trust", decides="cache"),
    StateFile("trusttime.json", "trusttime", decides="no"),
    StateFile("unit-powers-accepted.json", "unitpowers", decides="seal"),
    StateFile("unit-powers-seen.json", "unitstart", decides="seal"),
    StateFile("upgrade-permit.json", "upgrade_permit", decides="no"),
    StateFile("users-explain.json", "users", lock="users-explain", decides="no"),
    StateFile("users-known.json", "users", decides="seal"),
    StateFile("users-tx.json", "users", lock="users-tx", decides="seal"),
    StateFile("work-windows.json", "workwin", lock="work-windows", decides="seal"),
    StateFile("vaccine-rules.json", "vaccines", lock="vaccine-rules", decides="no"),
    StateFile("units-owed.json", "service", lock="self_seal", decides="no"),
    StateFile("vaccines.json", "vaccines", decides="no"),
    StateFile("valuable-budget.json", "vbudget", decides="no"),
    StateFile("valuable-stopped.json", "selfprotect", decides="no"),
    StateFile("vault", "response", shape="dir", decides="no"),
    StateFile("verdict_stats.json", "metrics", run_overlay=True, decides="no"),
    StateFile("vulns", "vulns", shape="dir", decides="no"),
    StateFile("waiting-alerts.json", "notify", run_overlay=True, lock="notify_waiting", decides="no"),
    StateFile("watch.json", "guard", run_overlay=True, decides="no"),
    StateFile("webapps.json", "webapps", decides="seal"),
    StateFile("webbook.json", "webbook", decides="seal"),
    StateFile("webpages.json", "webpages", decides="seal"),
    StateFile("webroots-lap.json", "webroots", lock="webroots", decides="seal"),
    StateFile("webroots-signed.json", "webroots", lock="webroots", decides="seal"),
    StateFile("webroots.json", "webroots", lock="webroots", decides="seal"),
    StateFile("witness", "witness_server", shape="dir", decides="no"),
    StateFile("witness.key", "witness", shape="bin", kernel_guarded=True, decides="no"),
    StateFile("witness_pause.json", "witness", decides="seal"),
    StateFile("witness_state.json", "witness", run_overlay=True, decides="no"),
    StateFile("{}.tpmkey", "tpmseal", shape="bin", decides="no"),
    StateFile("{}.tpmkey.new", "tpmseal", shape="bin", decides="no"),   # U5: la llave recién creada, hasta que su estado está escrito
    StateFile("{}.tpmkey.rotating", "selfprotect", shape="bin", decides="no"),   # la llave sellada con la mitad nueva del TPM, al lado
    StateFile("accounts.json", "accounts", where="config", backup=True, auto_restore=False, decides="no"),
    StateFile("enroll-{}.txt", "setup", shape="text", where="config", decides="no"),
    StateFile("config.json", "config", where="config", backup=True, decides="no"),
    StateFile("remote.json", "remote", where="config", decides="no"),
    StateFile("witness_audit.json", "coldsource", where="config", lock="witness-audit", decides="no"),
    StateFile("witness_audit_open.json", "coldsource", where="config", lock="witness-audit", decides="no"),
    StateFile("secrets.json", "config", where="config", decides="no"),
    StateFile("sigma", "sigma", where="config", shape="dir", decides="no"),
    StateFile("yara", "yara", where="config", shape="dir", decides="no"),
    StateFile(VERSIONS, "statefile", decides="no"),
    StateFile(".good", "stateseal", shape="dir", decides="no"),   # la última buena de cada uno, comprobada al usarla
)
REGISTRY: Mapping[str, StateFile] = MappingProxyType({f"{e.where}:{e.name}": e for e in _ENTRIES})


def sealed_names() -> frozenset[str]:
    """Los que deciden (config.SEALED_NAMES, con lo recalculable)."""
    return frozenset(e.name for e in _ENTRIES if e.decides != "no")


def cache_names() -> frozenset[str]:
    """De ellos, los que se recalculan (config.CACHE_NAMES)."""
    return frozenset(e.name for e in _ENTRIES if e.decides == "cache")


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
