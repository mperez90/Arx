"""Arx · admins — ¿administra esta cuenta? (interfaz compartida de 0.1.2)

ENVOLTORIO PROVISIONAL de la pista «cobertura-kernel». La decisión por cuenta es compartida y la implementa la pista
«contención-identidad» en este mismo módulo (uid 0, grupos sudo/wheel/admin y el de pam_wheel, doas.conf y
`sudo -n -l -U` sin filtro de uid). En la fusión se queda la suya: aquí no hay lógica propia, solo la firma exacta
sobre lo que había (`response._admin_accounts`).
"""
from __future__ import annotations


def account_is_admin(name: str, uid: int | None = None) -> bool | None:
    """True si administra, False si se comprobó que no, None si no se sabe."""
    if uid == 0 or name == "root":
        return True
    if not name:
        return None
    try:
        from arx.modules import response
        if name in response._admin_accounts():
            return True
        # lo de hoy solo pregunta a sudoers por las cuentas con uid >= 1000: por debajo no sabe (revisión 0.1.2, O1)
        import pwd
        return False if (uid if uid is not None else pwd.getpwnam(name).pw_uid) >= 1000 else None
    except Exception:  # noqa: BLE001 - sin poder saberlo: desconocido
        return None


def admin_names() -> set[str]:
    try:
        from arx.modules import response
        return set(response._admin_accounts())
    except Exception:  # noqa: BLE001
        return set()


def invalidate() -> None:
    try:
        from arx.modules import response
        response._admin_cache.clear()
    except Exception:  # noqa: BLE001
        pass
