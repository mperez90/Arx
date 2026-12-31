"""Arx · attack — de cada hallazgo a su técnica de MITRE ATT&CK (Enterprise, Linux).

Lo usa la exportación (W11: el campo `mitre` de `arx.event/1`, CEF `cs3`) y la tabla de cobertura (W12), que lo
comprueba con Atomic Red Team. Solo se asigna una técnica cuando el hallazgo la demuestra por sí mismo: «puerto nuevo a
la escucha» o «ejecutable nuevo» no dicen qué técnica es y se quedan sin ella. Mejor sin etiqueta que con una falsa: un
SIEM correlaciona por este campo.
"""
from __future__ import annotations

import re

ATTACK_VERSION = "20"
# ATT&CK v19 (abril de 2026) partió Defense Evasion en Stealth (TA0005) y Defense Impairment (TA0112) y revocó técnicas
# que Arx usaba. Lo que llega con un ID antiguo (una regla Sigma de antes) se traduce al vigente: un SIEM al día no
# reconoce el revocado.
REVOKED = {
    "T1562": "T1685",          # Impair Defenses → Disable or Modify Tools
    "T1562.001": "T1685",      # Disable or Modify Tools
    "T1562.006": "T1685",      # Indicator Blocking
    "T1562.004": "T1686",      # Disable or Modify System Firewall
    "T1562.012": "T1685.004",  # Disable or Modify Linux Audit System (Log)
    "T1562.003": "T1690",      # Impair Command History Logging → Prevent Command History Logging
    "T1070.002": "T1685.006",  # Clear Linux or Mac System Logs
}
# Y al revés, el más concreto de los antiguos: para un SIEM cuya base de ATT&CK es anterior a v19 (el Wazuh de la CI
# descartaba T1686 y el aviso se quedaba sin técnica). Solo se añade donde el destino lo necesita (reglas de Wazuh).
LEGACY = {"T1685": "T1562.001", "T1686": "T1562.004", "T1685.004": "T1562.012", "T1685.006": "T1070.002",
          "T1690": "T1562.003"}

NAMES = {
    "T1003": "OS Credential Dumping",
    "T1003.007": "OS Credential Dumping: Proc Filesystem",
    "T1003.008": "OS Credential Dumping: /etc/passwd and /etc/shadow",
    "T1005": "Data from Local System",
    "T1006": "Direct Volume Access",
    "T1014": "Rootkit",
    "T1037": "Boot or Logon Initialization Scripts",
    "T1037.004": "Boot or Logon Initialization Scripts: RC Scripts",
    "T1040": "Network Sniffing",
    "T1041": "Exfiltration Over C2 Channel",
    "T1046": "Network Service Discovery",
    "T1021": "Remote Services",
    "T1053.002": "Scheduled Task/Job: At",
    "T1053.003": "Scheduled Task/Job: Cron",
    "T1055": "Process Injection",
    "T1055.008": "Process Injection: Ptrace System Calls",
    "T1059": "Command and Scripting Interpreter",
    "T1070.006": "Indicator Removal: Timestomp",
    "T1059.004": "Command and Scripting Interpreter: Unix Shell",
    "T1059.006": "Command and Scripting Interpreter: Python",
    "T1068": "Exploitation for Privilege Escalation",
    "T1071": "Application Layer Protocol",
    "T1078": "Valid Accounts",
    "T1082": "System Information Discovery",
    "T1090": "Proxy",
    "T1095": "Non-Application Layer Protocol",
    "T1098": "Account Manipulation",
    "T1098.004": "Account Manipulation: SSH Authorized Keys",
    "T1105": "Ingress Tool Transfer",
    "T1110": "Brute Force",
    "T1110.003": "Brute Force: Password Spraying",
    "T1133": "External Remote Services",
    "T1136.001": "Create Account: Local Account",
    "T1195.001": "Supply Chain Compromise: Compromise Software Dependencies and Development Tools",
    "T1195.002": "Supply Chain Compromise: Compromise Software Supply Chain",
    "T1204.003": "User Execution: Malicious Image",
    "T1205": "Traffic Signaling",
    "T1219": "Remote Access Tools",
    "T1485": "Data Destruction",
    "T1486": "Data Encrypted for Impact",
    "T1489": "Service Stop",
    "T1496": "Resource Hijacking",
    "T1505.003": "Server Software Component: Web Shell",
    "T1543.002": "Create or Modify System Process: Systemd Service",
    "T1546": "Event Triggered Execution",
    "T1546.004": "Event Triggered Execution: Unix Shell Configuration Modification",
    "T1546.016": "Event Triggered Execution: Installer Packages",
    "T1546.017": "Event Triggered Execution: Udev Rules",
    "T1547.006": "Boot or Logon Autostart Execution: Kernel Modules and Extensions",
    "T1548": "Abuse Elevation Control Mechanism",
    "T1548.001": "Abuse Elevation Control Mechanism: Setuid and Setgid",
    "T1548.003": "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
    "T1552": "Unsecured Credentials",
    "T1552.001": "Unsecured Credentials: Credentials In Files",
    "T1553.004": "Subvert Trust Controls: Install Root Certificate",
    "T1554": "Compromise Host Software Binary",
    "T1556": "Modify Authentication Process",
    "T1556.003": "Modify Authentication Process: Pluggable Authentication Modules",
    "T1557": "Adversary-in-the-Middle",
    "T1557.002": "Adversary-in-the-Middle: ARP Cache Poisoning",
    "T1557.003": "Adversary-in-the-Middle: DHCP Spoofing",
    "T1560": "Archive Collected Data",
    "T1561": "Disk Wipe",
    "T1563.001": "Remote Service Session Hijacking: SSH Hijacking",
    "T1564": "Hide Artifacts",
    "T1564.013": "Hide Artifacts: Bind Mounts",
    "T1565.001": "Data Manipulation: Stored Data Manipulation",
    "T1572": "Protocol Tunneling",
    "T1574": "Hijack Execution Flow",
    "T1574.006": "Hijack Execution Flow: Dynamic Linker Hijacking",
    "T1595": "Active Scanning",
    "T1190": "Exploit Public-Facing Application",
    "T1498": "Network Denial of Service",
    "T1499": "Endpoint Denial of Service",
    "T1552.007": "Unsecured Credentials: Container API",
    "T1053.007": "Scheduled Task/Job: Container Orchestration Job",
    "T1098.006": "Account Manipulation: Additional Container Cluster Roles",
    "T1609": "Container Administration Command",
    "T1610": "Deploy Container",
    "T1620": "Reflective Code Loading",
    "T1528": "Steal Application Access Token",
    "T1685": "Disable or Modify Tools",
    "T1685.004": "Disable or Modify Tools: Disable or Modify Linux Audit System Log",
    "T1685.006": "Disable or Modify Tools: Clear Linux or Mac System Logs",
    "T1686": "Disable or Modify System Firewall",
    "T1690": "Prevent Command History Logging",
    # 0.1.2 · cobertura-red
    "T1021.004": "Remote Services: SSH",
    "T1030": "Data Transfer Size Limits",
    "T1048": "Exfiltration Over Alternative Protocol",
    "T1071.001": "Application Layer Protocol: Web Protocols",
    "T1071.004": "Application Layer Protocol: DNS",
    "T1546.018": "Event Triggered Execution: Python Startup Hooks",
    "T1552.005": "Unsecured Credentials: Cloud Instance Metadata API",
    "T1542": "Pre-OS Boot",
    "T1189": "Drive-by Compromise",
    "T1595.003": "Active Scanning: Wordlist Scanning",
    "T1611": "Escape to Host",
    "T1613": "Container and Resource Discovery",
}

# Por tipo de hallazgo (finding_kind, o el kind del registro si no es un incidente).
BY_KIND: dict[str, tuple[str, ...]] = {
    "auth_bruteforce": ("T1110",), "ssh_campaign": ("T1110.003",),
    "access_key_unknown": ("T1556", "T1098.004"), "access_unlogged": ("T1556",),
    "access_password_unmatched": ("T1556.003",),
    "credential_guessed": ("T1110", "T1078"),
    "outbound_sweep": ("T1046", "T1021"),
    "log_injection": ("T1685",),
    "bot_token_shared": ("T1528",),   # otro lee el bot de Arx con su token
    "web_log_forged": ("T1685",),   # 0.1.2 · lim-red (L2-3): líneas inventadas en el registro de acceso web
    "own_mark_foreign": ("T1685",),   # 0.1.2 · lim-red (revisión #1): pasar por los sockets de Arx
    "flow_overflow": ("T1685",),   # 0.1.2 · lim-red (revisión #8): relleno para que el C2 no se siga
    "egress_lasting": ("T1071",),   # 0.1.2 · egreso: un destino a todas horas, sin ritmo
    "egress_volume": ("T1041", "T1030"),    # y mucho más enviado en un día de lo que ese actor le manda
    "remote_access": ("T1219", "T1572"),    # 0.1.3: un programa que deja entrar desde fuera sin abrir un puerto
    "net_tunnel": ("T1572", "T1090"),    # 0.1.3: un túnel del núcleo hacia otra máquina
    "ca_root_new": ("T1553.004",), "ca_root_gone": ("T1553.004",),   # 0.1.3: en qué autoridades confía el servidor
    # 0.1.3: lo que hace una instalación de dependencias además de instalar
    "dep_install_secrets": ("T1195.001", "T1552.001"), "dep_install_persist": ("T1195.001", "T1546"),
    "dep_install_dest": ("T1195.001",),
    "data_out": ("T1005", "T1560", "T1048"), "data_gathered": ("T1005", "T1560"),   # 0.1.3: datos juntados y mandados fuera
    # 0.1.3: la red de al lado: la pasarela, quién da la dirección y una interfaz que lo escucha todo
    "gateway_changed": ("T1557.002",), "gateway_contested": ("T1557.002",), "dhcp_changed": ("T1557.003",),
    "dhcp_rogue": ("T1557.003",), "iface_promiscuous": ("T1040",),
    "box_address": ("T1557",),    # 0.1.3: un contenedor con la dirección de red de otro
    "mute_listener": ("T1205",),         # 0.1.3: quien recibe y no contesta nunca
    "nat_port": ("T1133",),               # 0.1.3: una puerta nueva desde fuera
    "raw_socket": ("T1040", "T1095"),    # 0.1.3: un socket de paquete o crudo en un servicio que no lo tenía
    "learned_bad": ("T1071",),   # 0.1.2 · egreso: lo aprendido, vuelto a contrastar
    "table_emptied": ("T1686",), "nft_table_changed": ("T1686",), "cut_late": ("T1686",),   # 0.1.2 · egreso: los servicios vigilados, sin su corte
    "sensor_flooded": ("T1685",),   # 0.1.2 · egreso: más conexiones de las que se anotan por cuenta
    "service_login_new": ("T1078",),
    "local_auth_failure": ("T1110",),
    "login_known": ("T1078",),
    "login_users": ("T1078",),
    "port_scan": ("T1595",),
    "flood": ("T1498", "T1499"),
    "reverse_shell": ("T1059.004",),
    "webshell_file": ("T1505.003",),
    "fileless_exec": ("T1620",),
    "unit_power": ("T1620", "T1059", "T1574.006"),   # 0.1.3: lo que un servicio no había hecho nunca
    "past_root": ("T1543.002", "T1554", "T1620"),    # 0.1.3: programas de root de antes de Arx, sin paquete, cambiados o en memoria
    "ptrace_attach": ("T1055.008",),
    "injected_library": ("T1574.006",),
    "python_module_new": ("T1574",),
    "cryptominer": ("T1496",),
    "ransomware": ("T1486",),
    "exfiltration": ("T1041",),
    "kernel_module_new": ("T1547.006",),
    "kernel_module_request": ("T1068",),
    "boot_content_foreign": ("T1542",), "boot_content_new": ("T1542",), "boot_unreadable": ("T1542",),   # 0.1.3 (A06)
    "boot_seal_tampered": ("T1685",),
    "kernel_module_hidden": ("T1014", "T1547.006"),
    "rootkit_taint": ("T1014", "T1547.006"),
    "rootkit_hook": ("T1014",),
    "rootkit_bpf": ("T1014",),
    "bpf_hook_new": ("T1014", "T1685"),
    "trace_watch_new": ("T1014",),
    "rootkit_process": ("T1014", "T1564"),
    "rootkit_port": ("T1014", "T1205"),
    "suid_new": ("T1548.001",),
    "sgid_new": ("T1548.001",),
    "file_caps_new": ("T1548",),
    "uid0_account": ("T1136.001",),
    "account_new_powerful": ("T1136.001", "T1098"),
    "account_new": ("T1136.001",),
    "account_level_changed": ("T1098",),
    "mac_weakened": ("T1685",),
    "firewall_reset": ("T1686",),
    "firewall_weakened": ("T1686",),
    "sysctl_weakened": ("T1685",),
    "audit_blind": ("T1685.004",),
    "self_tamper": ("T1685",),
    "self_cache_dropped": ("T1685",),
    "kernel_switch": ("T1685",),
    "self_stopped": ("T1685",),
    "self_life_gap": ("T1685",),
    "self_life_back": ("T1685",),
    "log_tamper": ("T1685.006",),
    "pkg_script_changed": ("T1546.016",),
    "custody_denied": ("T1005",),   # files in custody, tried from outside its rooms
    "canary": ("T1005",),
    "sensitive_read": ("T1552",),
    "sensitive_denied": ("T1552",),
    "intel_ip": ("T1071",),
    "canary_key_read": ("T1005",),         # el registro de los señuelos, leído por otro programa
    "self_secrets_read": ("T1552",),       # los secretos de Arx
    "actions_log_tamper": ("T1685",),      # el registro de lo que hace cada cuenta
    "risk_book_tamper": ("T1685",),        # el libro de pasos de 90 días
    "container_exec": ("T1609",),
    "kube_token_read": ("T1528", "T1552.007"), "kube_api_client": ("T1552.007", "T1613"), "kube_rbac_change": ("T1098.006",),
    "kube_job_new": ("T1053.007",), "kube_exec": ("T1609",), "kube_kubelet_open": ("T1609", "T1613"),
    "container_image_new": ("T1610", "T1204.003"),
    "container_drift": ("T1105",),
    "untrusted_update": ("T1195.002",),
    "services": ("T1543.002",),
    # 0.1.2 · cobertura-kernel (anexo 06)
    "uid_elevation": ("T1068",),
    "gid_elevation": ("T1068",),
    "memory_access": ("T1003.007",),
    "agent_hijack": ("T1563.001",),
    "disk_wipe": ("T1561",),
    "disk_read": ("T1006",),
    "data_destruction": ("T1485",),
    "service_stop": ("T1489",),
    "timestomp": ("T1070.006",),
    "system_binary_modified": ("T1554",),
    "process_code_changed": ("T1055", "T1556"),
    "auth_library_unknown": ("T1556.003", "T1574.006"),
    # 0.1.2 · cobertura-red (revisión 0.1.2, 06-H2…H12)
    "imds_access": ("T1552.005",),
    "imds_v1": ("T1552.005",),
    "beacon": ("T1071",),
    "c2_command": ("T1071", "T1059"),   # 0.1.2 · lim-red (revisión, punto 8)
    "dns_tunnel": ("T1071.004", "T1572", "T1048"),
    "dns_over_https": ("T1071.004", "T1572"),
    "ssh_lateral": ("T1021.004",),
    "container_risky": ("T1611",),
    "container_breakout_tool": ("T1611", "T1609"),
    "container_escape": ("T1611",),
    "ctr_runtime_socket": ("T1611", "T1609"),
    "webshell_invoked": ("T1505.003",),
    "web_script_modified": ("T1505.003",),
    "web_page_modified": ("T1189",),
    "web_memory_code": ("T1505.003", "T1620"),
    "web_scan": ("T1595.003",),
    "web_attack": ("T1190",),
}

# Los cambios de integridad, por el grupo del fichero (integrity.groups).
BY_GROUP: dict[str, tuple[str, ...]] = {
    "authorized_keys_root": ("T1098.004",),
    "authorized_keys_users": ("T1098.004",),
    "sudoers": ("T1548.003",),
    "sudoers_d": ("T1548.003",),
    "passwd": ("T1136.001",),
    "ld_preload": ("T1574.006",),
    "ld_conf": ("T1574.006",),
    "cron": ("T1053.003",),
    "cron_spool": ("T1053.003",),
    "anacron": ("T1053.003",),
    "at_jobs": ("T1053.002",),
    "systemd": ("T1543.002",),
    "systemd_user": ("T1543.002",),
    "unit_files": ("T1543.002",),
    "apt_sources": ("T1195.002",),
    "apt_keys": ("T1195.002",),
    "rpm_repos": ("T1195.002",),
    "rpm_keys": ("T1195.002",),
    "apt_conf": ("T1546",),
    "dnf_conf": ("T1546",),
    "dnf_plugins": ("T1546",),
    "rc_local": ("T1037.004",),
    "rc_local_rhel": ("T1037.004",),
    "shell_init": ("T1546.004",),
    "shell_init_rhel": ("T1546.004",),
    "user_shell_init": ("T1546.004",),
    "ssh_ca": ("T1556",),
    "sshd_config": ("T1556",),
    "nss": ("T1556",),
    "pam": ("T1556.003",),
    "pam_modules": ("T1556.003",),
    "pam_modules_local": ("T1556.003",),
    "udev": ("T1546.017",),
    "kmod_conf": ("T1547.006",),
    "motd": ("T1037",),
    "initramfs": ("T1037",),
    "hosts": ("T1565.001",),
    "audit_conf": ("T1685.004",),
    # 0.1.2 · cobertura-red (06-H9)
    "sshrc": ("T1546.004",),
    "python_startup": ("T1546.018",),
    "logrotate": ("T1546",),
    "net_hooks": ("T1546",),
    "pam_env": ("T1574.006",),
    "polkit": ("T1548",),
    "boot": ("T1542",),
    "boot_menu": ("T1542",),
    "fstab": ("T1564.013",),
    "gitconfig": ("T1546",),
    "net_ifupdown": ("T1546",),
    "sysctl_conf": ("T1685",),
}


# Lo que auditd ve en tiempo real (kind «auditd»), por la ruta tocada. Medido con Atomic Red Team (lab/attack): sin
# esto, «abrió /root/.ssh/authorized_keys» o «renombró /etc/shadow» salían sin técnica.
BY_PATH: tuple[tuple[re.Pattern, tuple[str, ...]], ...] = (
    (re.compile(r"/\.ssh/authorized_keys2?$"), ("T1098.004",)),
    (re.compile(r"^/etc/(?:passwd|shadow|group|gshadow)[+-]?$"), ("T1136.001", "T1098")),
    (re.compile(r"^/etc/sudoers(?:$|\.d/)"), ("T1548.003",)),
    (re.compile(r"^/etc/pam\.d/|/security/pam_[^/]+\.so$"), ("T1556.003",)),
    (re.compile(r"^/etc/ssh/sshd_config"), ("T1556",)),
    (re.compile(r"^/etc/(?:crontab|cron\.(?:d|hourly|daily|weekly|monthly)/)|^/var/spool/cron/"), ("T1053.003",)),
    (re.compile(r"^/etc/ld\.so\.preload$"), ("T1574.006",)),
    (re.compile(r"^/(?:etc|usr/lib|lib)/systemd/system/"), ("T1543.002",)),
    (re.compile(r"^/etc/rc\.local$|^/etc/rc\.d/rc\.local$"), ("T1037.004",)),
    (re.compile(r"^/etc/(?:profile|bash\.bashrc|bashrc)$|^/etc/profile\.d/"), ("T1546.004",)),
)


def technique_ids(kind: str | None, target: dict | None = None) -> list[str]:
    """Las técnicas que el hallazgo demuestra (puede no haber ninguna)."""
    out = _technique_ids(kind, target)
    # 0.1.2 (H8): un fichero nuevo con fechas falsificadas (statx: modificado antes de existir) demuestra además eso
    if isinstance(target, dict) and target.get("timestomp") and "T1070.006" not in out:
        out = [*out, "T1070.006"]
    return out


def _technique_ids(kind: str | None, target: dict | None = None) -> list[str]:
    if kind == "auditd":
        paths = (target or {}).get("paths") if isinstance(target, dict) else None
        out: list[str] = []
        for p in paths or []:
            for rx, techs in BY_PATH:
                if isinstance(p, str) and rx.search(p):
                    out += [t for t in techs if t not in out]
        return out
    if kind == "unexpected_exec":   # W12: un servicio que ejecuta un script de un sitio escribible lo demuestra
        script = (target or {}).get("script") if isinstance(target, dict) else None
        if not script:
            return []
        interp = str((target or {}).get("exe") or "").rsplit("/", 1)[-1]
        if re.match(r"^(?:sh|dash|bash|zsh|ksh|mksh|ash)$", interp):
            return ["T1059.004"]
        return ["T1059.006"] if interp.startswith("python") else ["T1059"]
    if kind == "integrity":
        group = (target or {}).get("file") if isinstance(target, dict) else None
        return list(BY_GROUP.get(group or "", ()))
    if kind == "uid_elevation" and isinstance(target, dict):
        # 0.1.2: con una capacidad abusada (setuid desde quien tenía CAP_SETUID) es T1548; el sudo -R de
        # CVE-2025-32463, además T1548.003; lo demás (un fallo del kernel, credenciales escritas), T1068
        via = target.get("via")
        return ["T1068", "T1548.003"] if via == "sudo-chroot" else ["T1548"] if via == "kernel" else ["T1068"]
    if kind == "hidden_mount" and isinstance(target, dict):   # 0.1.2: montar sobre /proc/<pid>; hidepid, ocultar
        return ["T1564.013"] if target.get("root") is not None else ["T1564"]
    if kind == "log_tamper" and isinstance(target, dict) and target.get("what") == "storage":
        return ["T1685"]   # el diario solo en memoria: debilitar el registro, no borrarlo
    if kind == "attack_tool":   # por la categoría de la herramienta (ttp.CATEGORIES), nunca por lo que diga el hallazgo
        from arx.modules import ttp
        cat = (target or {}).get("category") if isinstance(target, dict) else None
        return list(ttp.CATEGORIES.get(str(cat or ""), ("", ()))[1])
    if kind == "sigma":   # las técnicas que declara la regla importada (sus etiquetas attack.tNNNN)
        techs = (target or {}).get("techniques") if isinstance(target, dict) else None
        out = []
        for t in techs or []:
            if isinstance(t, str) and re.fullmatch(r"T\d{4}(?:\.\d{3})?", t):
                t = REVOKED.get(t, t)
                if t not in out:
                    out.append(t)
        return out
    return list(BY_KIND.get(kind or "", ()))


def techniques(kind: str | None, target: dict | None = None) -> list[dict]:
    return [{"id": t, "name": NAMES.get(t, "")} for t in technique_ids(kind, target)]
