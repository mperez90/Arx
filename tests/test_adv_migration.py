"""Pista Q · R4 — las bases selladas reales migran al formato por fichero sin falsas alarmas.

Corre siempre con una base propia, escrita aquí en el formato de entonces (las huellas de grupo, fijas), y además con
las bases selladas de servidores que haya en ARX_MIGRATION_FIXTURES (fuera del repositorio). Cada tarball trae
`baseline.json` (formato legacy por grupo), la bóveda con las copias buenas y su manifiesto.

Propiedad R4: para cada grupo cuya bóveda reproduce EXACTAMENTE el hash sellado (la copia buena == lo sellado),
`integrity.migrate` debe adoptar sus ficheros fichero a fichero y NO marcar el grupo como cambiado; y un `drift`
sobre lo adoptado no debe inventar hallazgos (contenido == sellado). Un grupo cuya bóveda NO reproduce el hash
(copia incompleta) queda legítimamente pendiente — no se exige aquí.

Ejecutar:  python3 -m pytest tests/test_adv_migration.py -q
"""
import glob
import hashlib
import io
import json
import os
import sys
import tarfile
os.environ.setdefault("ARX_LANG", "es")  # antes de importar Arx
import tempfile
import unittest
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

# Fixtures privados (bases selladas reales, fuera del repo público): ruta por entorno, nunca escrita aquí.
FIXTURE_DIR = os.environ.get("ARX_MIGRATION_FIXTURES", "")
TARBALLS = sorted(glob.glob(os.path.join(FIXTURE_DIR, "*.tar.gz"))) if FIXTURE_DIR else []


# Una base en el formato por grupo, con lo que selló: {grupo: (huella, {ruta: contenido})}
OWN_BASE = {
    "passwd": ("642e65aa1330e534", {
        "/etc/passwd": 'root:x:0:0:root:/root:/bin/bash\nana:x:1000:1000::/home/ana:/bin/bash\n',
    }),
    "sudoers": ("600ad27b8ac82026", {
        "/etc/sudoers": 'Defaults env_reset\nroot ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n',
    }),
    "cron": ("e0a71ff6b9508523", {
        "/etc/crontab": '17 * * * * root run-parts /etc/cron.hourly\n',
        "/etc/cron.d/copias": '30 3 * * * root /usr/local/bin/copias\n',
    }),
    "systemd_units": ("3e3cd542ea3f6b3c", {
        "/etc/systemd/system/web.service": '[Service]\nExecStart=/usr/bin/web\n',
        "/etc/systemd/system/copias.timer": '[Timer]\nOnCalendar=daily\n',
    }),
}


def own_base(directory: str) -> str:
    """Un tarball como los archivados: var/lib/arx con baseline.json, la bóveda y su manifiesto."""
    manifest = {p: {"key": g, "mode": 0o644} for g, (_, files) in OWN_BASE.items() for p in files}
    held = {"baseline.json": json.dumps({"integrity": {g: h for g, (h, _) in OWN_BASE.items()}}),
            "vault/manifest.json": json.dumps(manifest)}
    for _, files in OWN_BASE.values():
        for p, text in files.items():
            held[f"vault/{hashlib.sha1(p.encode()).hexdigest()[:12]}.bak"] = text
    out = os.path.join(directory, "propia.tar.gz")
    with tarfile.open(out, "w:gz") as t:
        for name, text in held.items():
            info = tarfile.TarInfo(f"servidor/var/lib/arx/{name}")
            info.size = len(text.encode())
            t.addfile(info, io.BytesIO(text.encode()))
    return out


def _new_group(path: str, legacy_key: str) -> str:
    """Grupo nuevo de una ruta a partir de su grupo legacy (apt_sources se re-separa, systemd_units→systemd)."""
    if path.startswith("/etc/apt/apt.conf"):
        return "apt_conf"
    if legacy_key == "systemd_units":
        return "systemd"
    return legacy_key


class SealedBasesMigrateWithoutFalseAlarms(unittest.TestCase):

    def _load(self, tarball, work):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        with tarfile.open(tarball) as t:
            t.extractall(work, filter="data")
        state = glob.glob(f"{work}/**/var/lib/arx", recursive=True)[0]
        os.environ["ARX_STATE_DIR"] = state
        import importlib
        from arx import config as _cfg
        importlib.reload(_cfg)  # relee ARX_STATE_DIR
        from arx.modules import integrity, baseline, response
        importlib.reload(integrity); importlib.reload(baseline); importlib.reload(response)
        sealed = json.load(open(f"{state}/baseline.json"))["integrity"]
        manifest = json.load(open(f"{state}/vault/manifest.json"))
        vault = response.vault_entries()
        by_group = {}
        for path, meta in manifest.items():
            if "quarantined_from" in meta or path not in vault:
                continue
            by_group.setdefault(meta["key"], []).append(path)
        return integrity, baseline, sealed, vault, by_group

    @staticmethod
    def _modules_back():
        """Los módulos como estaban: con el entorno de antes y sus propias funciones, para lo que corra después aquí."""
        import importlib
        from arx import config
        from arx.modules import baseline, integrity, response
        for module in (config, integrity, baseline, response):
            importlib.reload(module)

    def test_each_base_migrates_cleanly(self):
        self.addCleanup(self._modules_back)  # la primera en apuntarse es la última en correr: el entorno ya es el de antes
        made = tempfile.TemporaryDirectory()
        self.addCleanup(made.cleanup)
        own = own_base(made.name)
        for tarball in [own, *TARBALLS]:
            with self.subTest(base=os.path.basename(tarball)), tempfile.TemporaryDirectory() as work:
                integrity, baseline, sealed, vault, by_group = self._load(tarball, work)

                # grupos cuya bóveda reproduce el hash sellado (copia fiel de lo sellado)
                faithful = {g: paths for g, paths in by_group.items()
                            if g != "suid_set"
                            and baseline.legacy_group_hash(g, {p: vault[p][0] for p in paths}) == sealed.get(g)}
                self.assertTrue(faithful, f"{tarball}: ningún grupo reproduce el hash sellado")
                if tarball == own:
                    self.assertEqual(set(faithful), set(OWN_BASE))

                now_files = {}
                for g, paths in by_group.items():
                    for p in paths:
                        data, meta = vault[p]
                        now_files[p] = integrity.state_from(p, _new_group(p, g), data,
                                                            {"mode": meta.get("mode"), "uid": 0, "gid": 0})
                legacy_now = {g: baseline.legacy_group_hash(g, {p: vault[p][0] for p in paths})
                              for g, paths in by_group.items()}

                integrity.legacy_groups = lambda: {g: list(ps) for g, ps in by_group.items()}
                integrity.groups = lambda: {g: [p for p in now_files if now_files[p]["g"] == g]
                                            for g in {s["g"] for s in now_files.values()}}

                adopted, changed, newly = integrity.migrate(
                    sealed, now_files, legacy_now, vault=vault, legacy_hash=baseline.legacy_group_hash)

                # ningún grupo FIEL puede salir como cambiado (eso sería una falsa alarma)
                for g in faithful:
                    self.assertNotIn(g, changed, f"{tarball}: grupo fiel {g} marcado como cambiado (falsa alarma)")

                # los ficheros de los grupos fieles se adoptan
                for g, paths in faithful.items():
                    for p in paths:
                        self.assertIn(p, adopted, f"{tarball}: {p} ({g}) no adoptado")

                # drift sobre lo adoptado, con el mismo contenido, no inventa hallazgos
                found, _ = integrity.drift(adopted, {p: now_files[p] for p in adopted})
                noisy = [f for f in found if f["sev"] in ("crit", "high", "med")]
                self.assertEqual(noisy, [], f"{tarball}: drift tras migrar inventó {[f['detail'][:50] for f in noisy]}")


if __name__ == "__main__":
    unittest.main()
