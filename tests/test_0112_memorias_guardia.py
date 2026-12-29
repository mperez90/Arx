"""0.1.2 · guardiana: lo que Arx recuerda guarda lo que se supo, nunca un fallo. Una memoria de módulo nueva es un
`memo.Memo` (no guarda lo desconocido y reintenta con espera creciente); las hechas a mano que quedan están en la lista
revisada, y ninguna guarda dentro de un `except`, ni un None, False o vacío, ni lo que se calculó en un `except`, salvo
los sitios de RULE_EXCEPTIONS, cada uno con su porqué.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import ast  # noqa: E402
import functools  # noqa: E402
import glob  # noqa: E402
import re  # noqa: E402
import unittest  # noqa: E402

SRC = os.path.join(os.path.dirname(__file__), "..", "src", "arx")
NAME = re.compile(r"(cache|memo|_seen$|_verified|_probe)", re.I)

KEYED = "recordado por la firma (o la clave) de lo que lo decide, sin guardar un fallo: lo comprueba la regla"
STATE = "estado de lo ya visto, avisado o en curso: no es una respuesta recordada"
# «módulo:almacén»: por qué puede seguir hecha a mano
REVIEWED = {
    "modules.gate:_deep_seen": "la ruta de un inodo, solo una vez encontrada; lo no encontrado se vuelve a buscar",
    "modules.selfprotect:_in_force_cache": "lo avalado por el gate, por la firma de config.json y su generación; sin "
                                           "respuesta se reintenta con espera creciente y no se guarda nada",
    "modules.selfprotect:_unit_code_seen": KEYED,
    "modules.selfprotect:_limits_seen": KEYED,
    "modules.doors:_cache": KEYED,
    "modules.profile:_kind_cache": "cómo está hecha una instancia, solo la que systemd contestó; la que no, falta",
    "modules.tablewatch:_seen": STATE,
    "modules.smbprobe:_touch_seen": STATE,
    "modules.uprobes:_cache": "la lista de ahora, rehecha cada TTL_S; con una fuente sin leer se rehace al poco",
    "ai.fingerprint:_hash_cache": KEYED,
    "ai.operator:_crit_seen": STATE,
    "config:_only_memory": STATE,
    "config:_run_seen": STATE,
    "modules.actionlog:_chains_seen": STATE,
    "modules.actionlog:_hash_cache": KEYED,
    "modules.actionlog:_st_cache": KEYED,
    "modules.admins:_cache": KEYED,
    "modules.admins:_includes_seen": STATE,
    "modules.admins:_nss_seen": STATE,
    "modules.aptchain:_index_cache": KEYED,
    "modules.aptchain:_keyring_cache": KEYED,
    "modules.aptchain:_release_cache": KEYED,
    "modules.baseline:_who_cache": KEYED,
    "modules.bootlock:_sig_cache": KEYED,
    "modules.burst:_cache": KEYED,
    "modules.canaryecho:_live_memo": KEYED,
    "modules.canaryops:_memo": KEYED,
    "modules.containers:_cache": KEYED,
    "modules.containers:_mounts_cache": KEYED,
    "modules.containers:_repo_cache": KEYED,
    "modules.containers:_upper_cache": KEYED,
    "modules.ctrescape:_risky_cache": KEYED,
    "modules.engineup:_seen": STATE,
    "modules.execcaps:_cache": KEYED,
    "modules.execwatch:_PAM_SEEN": STATE,
    "modules.execwatch:_seen": STATE,
    "modules.bpfasks:_seen": STATE,
    "modules.fusefence:_cache": KEYED,
    "modules.guard:_base_seen": STATE,
    "modules.guard:_sudoers_cache": KEYED,
    "modules.hangguard:_gate_seen": STATE,
    "modules.hangguard:_seen": STATE,
    "modules.integrity:_cache": KEYED,
    "modules.integrity:_local_cache": KEYED,
    "modules.netroles:_seen": STATE,
    "modules.integrity:_ssh_ca_cache": KEYED,
    "modules.integrity:_systemd_cache": KEYED,
    "modules.integrity:_unit_files_cache": KEYED,
    "modules.integrity:_venv_cache": KEYED,
    "modules.linre:_cache": KEYED,
    "modules.logchain:_skel_cache": KEYED,
    "modules.netcover:_fresh_seen": STATE,
    "modules.netguard:_cache": KEYED,
    "modules.opwrites:_dirs_cache": KEYED,
    "modules.outscan:_dnat_cache": KEYED,
    "modules.pkgdb:_div_cache": KEYED,
    "modules.pkgdb:_owner_cache": KEYED,
    "modules.pkgtx:_watched_cache": KEYED,
    "modules.pkgtx:_windows_cache": KEYED,
    "modules.privwatch:_verified": STATE,
    "modules.procid:MODIFIED_SEEN": STATE,
    "modules.procid:_fuse_cache": KEYED,
    "modules.profile:_denied_seen": STATE,
    "modules.profile:_unit_exec_cache": KEYED,
    "modules.provenance:_cache": KEYED,
    "modules.provenance:_intact_cache": KEYED,
    "modules.recon:_ports_cache": KEYED,
    "modules.recon:_services_cache": KEYED,
    "modules.recon:_sshd_cache": KEYED,
    "modules.recon:_suid_cache": KEYED,
    "modules.response.netmem:_net_memory": STATE,
    "modules.response.nft:_kernel_verified": STATE,
    "modules.response.policy:_sshd_listen_cache": KEYED,
    "modules.rootcheck:_probe": STATE,
    "modules.rootcheck:_probe_inodes": STATE,
    "modules.rpmtrust:_verified_cache": KEYED,
    "modules.sandbox:_CACHE": KEYED,
    "modules.selfprotect:_ROOT_SEEN": KEYED,
    "modules.selfprotect:_accepted_seen": STATE,
    "modules.selfprotect:_gate_seen": STATE,
    "modules.selfprotect:_identity_seen": STATE,
    "modules.selfprotect:_jobs_seen": STATE,
    "modules.selfprotect:_late_seen": STATE,
    "modules.selfprotect:_main_cache": KEYED,
    "modules.selfprotect:_mains_seen": STATE,
    "modules.selfprotect:_memory": STATE,
    "modules.selfprotect:_probe_pids": STATE,
    "modules.selfprotect:_relays_seen": STATE,
    "modules.selfprotect:_unit_cache": KEYED,
    "modules.sensors:_audit_seen": STATE,
    "modules.sensors:_cpu_seen": STATE,
    "modules.sensors:_drift_seen": STATE,
    "modules.sensors:_journal_verified": KEYED,
    "modules.sensors:_ns_seen": STATE,
    "modules.sensors:_sshd_exes_cache": KEYED,
    "modules.sigma:_cache": KEYED,
    "modules.smbwatch:_seen": STATE,
    "modules.snapshot:_index_cache": KEYED,
    "modules.trust:_memo": KEYED,
    "ai.privacy:_seen": "los accesos que el guardián vio entrar, tal cual: un dato, no una respuesta; acotada",
    "stateseal:_seen": "la huella de lo que leyó esta orden, tal cual: un dato, no una respuesta; dura la orden",
    "modules.tablestate:_seen": "lo que había en la tabla, por su generación, y solo hasta cuándo vale",
    "modules.users:_claims_memo": KEYED,
    "modules.users:_signed_memo": "lo juzgado al momento, con su porqué: solo dura un inventario (se vacía al empezar)",
    "modules.users:_tx_memo": "quién escribe ahora un paquete: solo dura un inventario (se vacía al empezar)",
    "modules.vaccines:_samples_cache": KEYED,
    "modules.witness:_started_cache": KEYED,
    "modules.yara:_cache": KEYED,
    "obstime:_synced_cache": KEYED,
    "redact:_known_cache": KEYED,
}
# «módulo:almacén:función»: por qué ahí sí guarda un vacío o lo de un except
RULE_EXCEPTIONS = {
    "modules.engineup:_seen:saw": "correr fuera de toda unidad es lo que se vio, no un fallo: hace que el programa no cuente",
    "ai.operator:_crit_seen:judge": "empieza la lista de lo avisado de un caso nuevo",
    "modules.admins:_nss_seen:network_sources": "en un fallo, lo prudente (fuentes de red: la caché de administradores "
                                                "dura menos)",
    "modules.burst:_cache:reset": "vaciarla",
    "modules.canaryops:_memo:_reset_for_tests": "vaciarla",
    "modules.integrity:_ssh_ca_cache:clear_ssh_ca_cache": "vaciarla",
    "modules.pkgtx:_windows_cache:clear_cache": "vaciarla",
    "modules.profile:_denied_seen:_reset_cadence": "vaciarla",
    "modules.recon:_sshd_cache:clear_sshd_cache": "vaciarla",
    "modules.rootcheck:_probe:_probing": "el estado del sondeo en curso",
    "modules.selfprotect:_in_force_cache:client_in_force": "desde cuándo va sin nada avalado, no una respuesta",
    "modules.selfprotect:_gate_seen:gate_restart_findings": "el estado de lo avisado del gate",
    "modules.selfprotect:_gate_seen:secrets_handover": "el estado del traspaso de los secretos",
    "modules.selfprotect:_late_seen:_seen_late": "a quién se admitió ya una vez, y cuándo",
    "modules.selfprotect:_memory:lock_memory": "si este proceso pudo fijar su memoria (mlock): su estado",
    "modules.sensors:_audit_seen:_audit_poll": "la marca de lo leído, vaciada antes de leer: sin ella se vuelve a leer",
    "modules.sensors:_drift_seen:_container_scan_now": "el estado de lo visto de un contenedor",
    "modules.sensors:_sshd_exes_cache:clear_sshd_exes_cache": "vaciarla",
    "modules.sigma:_cache:load_rules": "una carpeta ilegible da su propia firma: al leerse, otra firma y se recarga",
    "modules.smbwatch:_seen:sweep": "el estado de lo visto en el barrido",
    "modules.snapshot:_index_cache:_signed_record": "solo dura una pasada (clear al acabar)",
    "modules.tablestate:_seen:pinned": "invalida: los puertos de SSH cambiaron",
    "modules.users:_signed_memo:prime_signed_levels": "solo dura un inventario, y el informe dice por qué no se supo",
    "redact:_known_cache:invalidate_known": "vaciarla",
    "redact:_known_cache:known_secrets": "sin firma (None, None) nunca se usa lo guardado",
}


def _empty(v) -> bool:
    if isinstance(v, ast.Constant) and v.value in (None, False, "", 0):
        return True
    if isinstance(v, (ast.List, ast.Set, ast.Tuple)) and not v.elts:
        return True
    if isinstance(v, ast.Dict) and not v.keys:
        return True
    return isinstance(v, ast.Call) and getattr(v.func, "id", "") in ("set", "frozenset", "dict", "list", "tuple") \
        and not v.args


@functools.lru_cache(maxsize=1)
def _scan():
    """({«módulo:almacén»}, [«módulo:almacén:función»] que guardan un fallo o un vacío)"""
    stores_all, bad = set(), []
    for path in sorted(glob.glob(os.path.join(SRC, "**", "*.py"), recursive=True)):
        mod = os.path.relpath(path, SRC)[:-3].replace(os.sep, ".")
        with open(path, encoding="utf-8") as f:
            tree = ast.parse(f.read())
        stores = set()
        for n in tree.body:
            tgts = n.targets if isinstance(n, ast.Assign) else [n.target] if isinstance(n, ast.AnnAssign) else []
            for t in tgts:
                if isinstance(t, ast.Name) and NAME.search(t.id) and not (
                        isinstance(n.value, ast.Call) and ast.unparse(n.value.func).endswith("Memo")):
                    stores.add(t.id)
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            handlers = [h for h in ast.walk(fn) if isinstance(h, ast.ExceptHandler)]
            in_except = {id(x) for h in handlers for x in ast.walk(h)}
            from_except = {t.id for h in handlers for a in ast.walk(h) if isinstance(a, ast.Assign)
                           for t in a.targets if isinstance(t, ast.Name)}
            for n in ast.walk(fn):
                name, vals = None, []
                if isinstance(n, ast.Assign):
                    for t in n.targets:
                        if isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name) and t.value.id in stores:
                            name, vals = t.value.id, [n.value]
                elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and \
                        n.func.attr in ("update", "setdefault", "add") and isinstance(n.func.value, ast.Name) and \
                        n.func.value.id in stores:
                    name, vals = n.func.value.id, list(n.args) + [k.value for k in n.keywords]
                if not name:
                    continue
                stores_all.add(f"{mod}:{name}")
                parts = [x for v in vals for x in ([v] + (list(v.elts) if isinstance(v, ast.Tuple) else []))]
                if id(n) in in_except or any(_empty(x) or (isinstance(x, ast.Name) and x.id in from_except)
                                             for x in parts):
                    bad.append(f"{mod}:{name}:{fn.name}")
    return stores_all, sorted(set(bad))


class WhatArxRemembersIsWhatItKnew(unittest.TestCase):
    def test_no_new_hand_made_memory(self):
        stores, _bad = _scan()
        self.assertEqual(sorted(stores - set(REVIEWED)), [], "usa memo.Memo (no guarda lo que no se supo)")

    def test_the_reviewed_list_has_no_leftovers(self):
        stores, _bad = _scan()
        self.assertEqual(sorted(set(REVIEWED) - stores), [])

    def test_none_stores_a_failure_or_an_empty_answer(self):
        _stores, bad = _scan()
        self.assertEqual(sorted(set(bad) - set(RULE_EXCEPTIONS)), [])
        self.assertEqual(sorted(set(RULE_EXCEPTIONS) - set(bad)), [])


if __name__ == "__main__":
    unittest.main()
