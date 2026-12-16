"""Arx · response — motor de respuesta por niveles.

Cada hallazgo recibe SIEMPRE atención Tier 0 (registro + evidencia + alerta). Además
se propone una remediación con su nivel:

  Tier 0  observar/registrar          — siempre, sin autorización
  Tier 1  auto, REVERSIBLE, auto-expira — se aplica si `--enforce` está activo
  Tier 2  humano + palabra             — nunca automático (irreversible/sensible)

"Voluntad de acero" = Tier 0/1 sin fatiga; lo irreversible es del humano, con UNA excepción
decidida por el dueño del producto: si el modelo confirma como amenaza una cuenta que la capa
determinista ya señaló, se bloquea y se cierran sus sesiones sin esperar (`apply_verdicts`). El
modelo lee datos que controla el atacante, así que nunca elige a quién: solo confirma, y lo
acotan salvaguardas por código. Un bloqueo de cuenta no caduca: lo levanta una persona.

Salvaguardas contra el auto-daño (una defensa que tumba su propio servidor es peor que
ninguna):
  · Memoria por hallazgo (huella estable): lo ya visto no se re-ejecuta ni se re-registra
    cada barrido; solo cuenta lo NUEVO o lo que cambia de estado.
  · Intocables: el puerto SSH, PID 1, el propio Arx y lo que el operador marcó como
    fuera-de-límites nunca reciben una acción automática — solo se observan.
  · Un bloqueo que expira y cuyo hallazgo REAPARECE no se re-bloquea en bucle: escala a
    Tier 2 (lo decide el humano).
  · Freno de seguridad: más de MAX_TIER1_PER_HOUR acciones automáticas en una hora →
    Arx deja de actuar y solo observa (algo raro pasa, o es él quien se equivoca). Los
    hallazgos críticos tienen un cupo aparte: agotar el freno a propósito no debe dejar sin
    respuesta a un reverse shell.

Nota de honestidad: la EJECUCIÓN real de acciones de sistema requiere Linux + root en el
host destino. Fuera de eso se decide y se registra el plan, nunca se finge hecho.
"""
from __future__ import annotations

import atexit
import contextlib
import errno
import glob
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone

from arx import config, obstime
from arx.i18n import N_, tr
from arx.modules import admins, procid, procsig, recon, selfnet, vitals
from arx.redact import printable

DEFAULT_TTL_MIN = 60  # los bloqueos Tier 1 auto-expiran (reversibles por doctrina)
# B104 (en pruebas, 2026-12-13): el plazo nativo de nftables se contaba desde el `nft add` y el de Arx desde el
# `register_block` de después: el kernel soltaba el elemento unos segundos ANTES que Arx, y un barrido que caía en ese
# hueco lo daba por borrado («el firewall se vació», alto, falso), lo reponía 1 min y Arx lo expiraba a continuación.
# Quien levanta cada bloqueo a su hora es Arx (expire_blocks); el plazo del kernel es la red de seguridad por si Arx
# muere, y va NATIVE_MARGIN_MIN por detrás. Y un bloqueo a menos de KERNEL_GRACE_S de caducar no cuenta como «falta»:
# está a punto de irse por las dos vías (también los que puso una versión anterior, con los dos plazos iguales).
NATIVE_MARGIN_MIN = 1
KERNEL_GRACE_S = 120
# Revisión 0.1.2, 03-H5: lo que Arx deja «sin plazo» (el C2 y el origen de una intrusión, el canal de una reverse shell,
# lo que alguien mantiene o hace permanente) ya no va al kernel sin timeout: si Arx deja de correr (lo desinstalan, lo
# paran, se rompe), un elemento sin plazo se quedaba para siempre sin nadie que lo recordara. Va con un plazo nativo
# largo que Arx renueva mientras siga vigente la decisión, cambiándolo en UNA transacción de nftables (añadir, quitar y
# volver a añadir con el plazo nuevo: el elemento nunca falta; nftables no cambia el plazo de un elemento que ya está
# hasta Linux 6.12). Para Arx sigue sin plazo: lo levanta una persona.
LONG_NATIVE_MIN = 7 * 24 * 60
RENEW_AFTER_MIN = 24 * 60      # se renueva cuando ha pasado un día: siempre quedan ≥ 6 días por delante
# B105 (en pruebas, 2026-12-13): tres atacantes probaban 2-3 contraseñas por conexión cada 45-90 min durante un
# día entero y nunca llegaron a 6 fallos en 10 min. A quien ataca despacio, un bloqueo de 60 min no le hace nada: vuelve
# a los 88 y ni lo nota. El primer bloqueo de un origen lento dura SLOW_TTL_MIN; después, la escalera de reincidencia.
SLOW_TTL_MIN = 360
# Reincidencia de un origen de red (servidor de pruebas, 2026-12-10: dos IP vecinas volvían cada 2 h y, al caducar
# su bloqueo, quedaban como Tier 2 pendiente SIN bloqueo; 29 pendientes, inacción). Quien vuelve se bloquea otra vez y
# más tiempo, sin preguntar: 1 h, 6 h, 24 h, 7 días. Techo de 7 días: una IP cambia de manos. Se cuenta por IP (la
# huella de un aviso de fuerza bruta cambia con el número de fallos), y se olvida a los 30 días sin volver.
NET_ORIGIN_KINDS = frozenset({"port_scan", "auth_bruteforce", "intel_ip", "credential_guessed"})
# Solo escala (y suma para bloquear su red) lo que exige una conexión completa o viene de una vacuna validada: la fuerza
# bruta y la contraseña adivinada (sshd las escribe tras el saludo TCP). Un escaneo se cuenta por SYN sueltos, que
# cualquiera puede mandar con la IP de otro: se vuelve a bloquear, siempre 60 min (revisión de seguridad de rc8).
ESCALATE_KINDS = frozenset({"auth_bruteforce", "intel_ip", "credential_guessed"})
REPEAT_TTL_MIN = (60, 360, 1440, 10080)
REPEAT_MEMORY_S = 30 * 24 * 3600
# Una red que ataca desde varias direcciones a la vez (la del bot de B83: cuatro direcciones de una /24;
# o dos vecinas que vuelven): con NET_AGG_MIN direcciones distintas bloqueadas en 24 h, se bloquea su /24 (/64 en IPv6),
# 24 h la primera vez y 7 días después. Nunca una red con una dirección del host, del operador, fuera de límites o desde
# la que alguien entró con éxito y la base lo conoce; nunca una red privada.
NET_AGG_MIN = 3
NET_AGG_WINDOW_S = 24 * 3600
NET_TTL_MIN = (1440, 10080)
# lo que una intrusión confirmada deja bloqueado sin plazo espera a una persona: «pending» hasta que decide;
# «kept» si lo mantiene (sin plazo, sin recordatorios); «permanent» si lo hace permanente (también se repone aunque
# se pierda el registro de bloqueos). Levantarlo es deshacerlo (`arx blocks lift`, con la palabra o el código).
BLOCK_DECISIONS = ("pending", "kept", "permanent")
# Revisión 0.1.2, 03-H11: la evidencia llenaba el disco por su propio mecanismo (1 GiB por copia; el barrido de una
# intrusión, hasta 4000 ficheros de 256 MiB: 4000 ficheros dispersos con +x en /tmp eran 1 TB en el vault). Ahora: un
# tope por fichero (lo que supera el tope deja solo su hash y sus metadatos, y no se mueve de su sitio), una cuota de
# todo el vault (contada en bloques de verdad; las copias de los ficheros vigilados tienen prioridad: no se les niega
# sitio), copia que conserva los huecos de un fichero disperso y una sola copia por contenido (enlace duro). Los dos
# topes se ajustan con `arx config set vault.quota_mb|vault.max_file_mb`.
VAULT_QUOTA_MB = 2048
VAULT_FILE_MAX_MB = 64
VAULT_MEM_MAX = 64 << 20   # lo más que se lee de una vez en memoria (lo demás, por bloques)
# Tercera ronda (O-N1): la persistencia pequeña (≤ 1 MiB: un cron, una unidad, un sudoers) siempre se copia, y lo
# demás solo llena la cuota hasta dejarle una reserva: con el vault lleno de droppers, lo «neutralizado» de root
# seguía leyéndolo root (cron, systemd, profile.d).
PERSIST_SMALL = 1 << 20
VAULT_RESERVE_FRACTION = 8   # una octava parte de la cuota, para lo pequeño
# W0 (0.1.0): el freno es por clase y por origen, con un techo total. Antes era uno solo de 5 por hora y un atacante lo
# agotaba a propósito con cinco acciones baratas (cinco IP escaneando) para que lo siguiente ya no se contuviera.
MAX_TIER1_PER_HOUR = 40   # techo total: Arx nunca se desboca, venga de donde venga
CRIT_RESERVE = 3          # cupo extra por clase, solo para hallazgos críticos
PER_ORIGIN_LIMIT = 3      # una misma unidad, programa o cuenta no recibe más que esto por hora (las IP no: ver abajo)
BRAKE_CLASS = {"listen_ports": "net", "intel_ip": "net", "port_scan": "net", "auth_bruteforce": "net", "flood": "net",
               "credential_guessed": "net",
               "executables": "proc", "processes": "proc", "unexpected_exec": "proc", "reverse_shell": "proc",
               "fileless_exec": "proc", "ptrace_attach": "proc", "cryptominer": "proc", "attack_tool": "proc",
               "webshell_file": "svc",
               "container_drift": "proc", "ransomware": "proc", "exfiltration": "svc",
               "injected_library": "svc", "sensitive_read": "svc", "untrusted_update": "svc"}
CLASS_LIMIT = {"net": 20, "proc": 10, "svc": 6, "other": 6}
LLM_LOCK_MIN_CONFIDENCE = 70   # "sospecha considerable": por debajo, decide el humano
MAX_LLM_LOCKS_PER_HOUR = 2     # freno propio: el modelo puede estar siendo manipulado

# kind → (tier, acción de remediación, reversible, por qué ese nivel)
_PLAN: dict[str, tuple[int, str, bool, str]] = {
    # W5 (0.1.0): el gate ya lo paró antes de que corriera; lo que queda es avisarte y mirar quién lo intentó
    "gate_denied": (0, N_("already stopped before it ran: alert"), True,
                    N_("the gate denied the exec; the service that tried deserves a look (arx explain)")),
    "gate_would_deny": (0, N_("log (the gate is observing)"), True,
                        N_("in prevent mode this would have been denied; if it is legitimate: arx gate allow")),
    "gate_avalanche": (0, N_("log and alert"), True,
                       N_("too many denials in a minute: the gate went back to observing so it breaks nothing")),
    "integrity": (2, N_("revert the critical file to a known good copy"), True,
                  N_("altering credentials or system files is sensitive → needs your word")),
    "listen_ports": (1, N_("block the port in the firewall (temporary, auto-expires)"), True,
                     N_("blocking a port is reversible and contains new exposure")),
    "executables": (1, N_("suspend the process (SIGSTOP) for analysis"), True,
                    N_("suspending is reversible (SIGCONT); it does not destroy evidence")),
    "processes": (1, N_("suspend the process (SIGSTOP) for analysis"), True,
                  N_("suspending is reversible (SIGCONT); it does not destroy evidence")),
    "login_users": (2, N_("lock all access for the account and close its sessions (it does not "
                          "unlock on its own)"), False,
                    N_("a new connected account may be a legitimate admin → needs your word or the "
                       "model confirming it as a threat; a closed session cannot be recovered, and "
                       "root and system accounts are never touched")),
    # M4: la clave de siempre desde un origen nuevo. Se registra y se resume; no se bloquea nada ni se pregunta al modelo.
    "login_known": (0, N_("log and watch (a key the sealed authorized_keys already trusts)"), True,
                    N_("an administrator's own key from another place is normal; the key is what matters")),
    "suid_new": (2, N_("remove its SUID bit (chmod u-s); the file stays as evidence"), True,
                 N_("a new SUID gives root to whoever runs it, but it may come from a package → "
                    "needs your word")),
    # W9: SELinux o AppArmor dejaron de defender. Volver a enforcing lo decides tú (pudo ser quien depura una denegación)
    "mac_weakened": (0, N_("log and alert"), True,
                     N_("put it back:  setenforce 1  ·  semanage permissive -d <domain>  ·  aa-enforce <profile>; "
                        "if it was you, accept it:  arx accept")),
    "kernel_module_new": (0, N_("log and alert"), True,
                          N_("a module inside the kernel cannot be contained from user space; an unsigned one means "
                             "reinstalling the server")),
    "kernel_module_hidden": (0, N_("log and alert"), True,
                             N_("a hidden kernel module means the kernel is compromised: reinstall the server")),
    **{k: (0, N_("log and alert"), True,
           N_("the kernel or the system's own tools are lying: nothing inside this server can be trusted to clean it; "
              "isolate it and reinstall it from a trusted image"))
       for k in ("rootkit_taint", "rootkit_hook", "rootkit_bpf", "rootkit_port")},
    # rc10 (4d): el proceso escondido, a un scope propio sin red y congelado por el cgroup (el congelador no pasa por
    # el kill() que un rootkit engancha); la señal va por pidfd y su nacimiento. El servidor sigue sin ser de fiar.
    "rootkit_process": (1, N_("move the hidden process to its own scope, cut its network and freeze it (the cgroup "
                              "freezer does not go through the kill() a rootkit hooks)"), True,
                        N_("a hidden process is unequivocal; freezing it is reversible, and the kernel still has to be "
                           "treated as compromised (reinstall from a trusted image)")),
    "sgid_new": (2, N_("remove its SGID bit (chmod g-s); the file stays as evidence"), True,
                 N_("it may come from a package → needs your word")),
    "file_caps_new": (2, N_("remove its capabilities (setcap -r); the file stays as evidence"), True,
                      N_("it may come from a package (ping, mtr) → needs your word")),
    "uid0_account": (2, N_("lock that account (password and SSH key); root is not affected"), True,
                     N_("it may be legitimate → needs your word; if it is, accept it with arx "
                        "accept")),
    "outbound_sweep": (0, N_("log and alert; the account's story decides the containment"), True,
                       N_("a scan from an account is one step: with a login from an unknown place or anything run from "
                          "a writable place, it is an intrusion and the account is contained")),
    "canary_tampered": (0, N_("log and alert; Arx puts a new bait in place"), True,
                        N_("nobody is stopped for a bait someone altered: it may be a trap for another user")),
    "canary": (1, N_("raise the alert level and capture the context of the canary access"), True,
               N_("a touched canary is a strong sign of an intruder; raising and capturing is "
                  "reversible")),
    # 0.1.2 · canarios (idea A): el eco externo de un cebo. Nada se bloquea solo: la IP de quien lo usó pudo ser la del
    # administrador probando el cebo desde su portátil (doctrina: nunca dejarlo fuera); la historia propone el bloqueo
    "canary_echo": (0, N_("log and alert outside the host, with the bait's story"), True,
                    N_("credentials taken from this server were used elsewhere: change the real ones of that account; "
                       "blocking the address is your call (it may be yours testing the bait)")),
    "canary_echo_hijack": (0, N_("log and alert"), True,
                           N_("only this server's state knows the bait's secret: the state left this server")),
    # revisión de la pista: los avisos de que el eco no puede funcionar, y la lectura ajena de su llave o su registro
    "canary_echo_stale": (0, N_("log and alert"), True,
                          N_("without a fresh signed channel, a use of a bait would not reach this server")),
    "canary_echo_key": (0, N_("log and alert"), True,
                        N_("without its key, a bait's echo cannot be opened: plant new ones with a new key")),
    "canary_echo_flooded": (0, N_("log and alert outside the host, with the bait's story"), True,
                            N_("the bait is in use: someone flooded the relay after its first uses")),
    "canary_key_read": (0, N_("log and alert; with the key on disk, rotate the echo baits with a new key"), True,
                        N_("whoever read it knows which files are baits")),
    "intel_ip": (1, N_("block the IP in the firewall (temporary, auto-expires)"), True,
                 N_("it comes from a vaccine validated on this host: blocking it is reversible")),
    # B1: con --enforce el núcleo ya la frena en el instante; aquí se registra (arx unblock) y se asegura
    "flood": (1, N_("throttle that source in the kernel (it keeps getting in, slowly; auto-expires)"), True,
              N_("throttling one source keeps everyone else served and cuts nobody off")),
    "port_scan": (1, N_("block the source IP in the firewall (temporary, auto-expires)"), True,
                  N_("cutting reconnaissance is reversible and touches nothing local")),
    "credential_guessed": (1, N_("block the source IP in the firewall (temporary, auto-expires) and tell you"), True,
                           N_("the password worked after a burst of failures: change it; the block buys time")),
    "service_login_new": (0, N_("log and alert"), True,
                          N_("a new place for a known account can be travel or a stolen password: you know which")),
    "auth_bruteforce": (1, N_("block the source IP in the firewall (temporary, auto-expires)"), True,
                        N_("stops the brute force without touching the attacked account (that is "
                           "Tier 2)")),
    "cryptominer": (1, N_("suspend the miner and keep a copy of its program as evidence (auto-expires)"), True,
                    N_("suspending stops the mining at once and is reversible; the copy keeps the evidence")),
    "attack_tool": (1, N_("suspend the tool and keep a copy of its program as evidence"), True,
                    N_("suspending stops it at once and is reversible; the copy keeps the evidence")),
    "webshell_file": (1, N_("move the script to quarantine: the web can no longer run it (arx restore puts it "
                            "back)"), True,
                      N_("moving a file is reversible and stops the webshell from being called at once")),
    "ptrace_attach": (1, N_("suspend the process that attached (auto-expires)"), True,
                      N_("suspending is reversible and stops the memory reading at once")),
    "fileless_exec": (1, N_("suspend the process and keep a copy of what it runs as evidence (auto-expires)"), True,
                      N_("suspending is reversible; the copy preserves the evidence even if it only exists in memory")),
    "container_drift": (1, N_("keep a copy as evidence and stop it: the process, or the whole container if it is "
                              "critical (auto-expires)"), True,
                        N_("freezing a container is like docker pause: reversible, nothing is deleted")),
    "reverse_shell": (1, N_("block the C2 channel in nftables and suspend the owning process "
                            "(auto-expires)"), True,
                      N_("both actions undo themselves on expiry: no evidence destroyed, no flow "
                         "lost")),
    # A4: el cortafuegos del host y los sysctl del núcleo. Ponerlos como estaban lo decides tú (pudo ser quien depura)
    "firewall_weakened": (0, N_("log and alert"), True,
                          N_("put the rules back (iptables-restore / nft -f / ufw enable / firewall-cmd --reload); "
                             "if it was you, it stays as a record")),
    "sysctl_weakened": (0, N_("log and alert"), True,
                        N_("put it back with the sysctl -w the alert shows; if it was you, accept it:  arx accept")),
    "log_tamper": (0, N_("log and alert: someone is wiping traces"), True,
                   N_("wiping logs is a sign of an intruder INSIDE: observe and escalate, do not "
                      "act blindly")),
    "gauge": (0, N_("log and watch the trend"), True, N_("weak signal; observe first")),
    "egress_profile": (0, N_("cut in the kernel at its first packet; the service keeps running"), True,
                       N_("outside the behavior Arx observed for it; if it is legitimate, accept it")),
    "exfiltration": (1, N_("limit its outbound traffic for an hour (it keeps working, slowly) and alert"), True,
                     N_("data leaving at that rate is what a breach looks like; a limit buys time without breaking "
                        "the service")),
    "sigma": (0, N_("log and alert"), True,
              N_("a rule you imported: it can only warn, never make Arx act on its own")),
    "ransomware": (1, N_("freeze the process that is encrypting, what it launched and its scope, and cut its network"),
                   True, N_("every second it runs is more data lost; freezing keeps it intact for you to decide")),
    "unexpected_exec": (1, N_("isolate that process: no network, and suspended if there are signs of harm"), True,
                        N_("a program its service never started: the service keeps running")),
    "self_unlocked": (0, N_("log"), True, N_("you opened Arx's self-protection with your word")),
    # 0.1.2 · cobertura-kernel (anexo 06: H1, H5, H7, H8, H11, T1554)
    "uid_elevation": (1, N_("freeze the process that became root, what it launched and its scope, and cut its network "
                            "(it does not expire: you decide)"), True,
                      N_("becoming root with no reason the system gives is an exploit; freezing keeps it intact")),
    "gid_elevation": (1, N_("freeze the process that took the group, what it launched and its scope, and cut its "
                            "network (it does not expire: you decide)"), True,
                      N_("taking shadow, disk or docker without newgrp or a set-gid program is an exploit")),
    "memory_access": (1, N_("suspend the process that opened the memory (ended instead, if it left its victim "
                            "stopped)"), True,
                      N_("suspending stops the reading at once; a stopped sshd would lock everyone out")),
    "agent_hijack": (1, N_("suspend the process that used another person's SSH agent"), True,
                     N_("suspending stops it from signing with keys that are not its own")),
    "disk_wipe": (1, N_("freeze the process that opened a mounted disk for writing and cut its network"), True,
                  N_("every second it runs is more of the filesystem gone")),
    "data_destruction": (1, N_("freeze the process that is destroying files, what it launched and its scope"), True,
                         N_("every second it runs is more data lost; freezing keeps it intact for you to decide")),
    "service_stop": (0, N_("log and alert"), True,
                     N_("stopping services can be maintenance: the alert says from where; what follows decides")),
    "timestomp": (0, N_("log and alert"), True, N_("a forged date proves nothing alone; it adds to the story")),
    "hidden_mount": (0, N_("log and alert"), True,
                     N_("unmount it after keeping the evidence (umount <mount point>); a mount that hides processes "
                        "means someone with root is hiding something")),
    "system_binary_modified": (0, N_("log and alert"), True,
                               N_("reinstall the package from your distribution and treat the server as compromised: "
                                  "Arx does not replace system binaries on its own")),
    "bpf_load": (0, N_("log and alert (the kernel already refused it if it came from a session without "
                       "administration)"), True, N_("what the program does (its helpers) is checked at once")),
    "io_uring_use": (0, N_("log and alert"), True,
                     N_("a database or a program of yours may use io_uring: if it is yours, arx accept")),
    # C1: una vulnerabilidad conocida. Con el arreglo ya en tu repositorio, actualizar (con tu palabra: cambia un
    # paquete del sistema); si no, saberlo
    "vuln_known": (0, N_("log and alert (no installable fix yet)"), True,
                   N_("without a fix in your repositories, what helps is knowing it and limiting who reaches it")),
    "vuln_fixable": (2, N_("update the package from your distribution's repository, check the service and go back "
                           "if it fails"), True,
                     N_("updating changes a system package: your word")),
    "self_tamper": (0, N_("log and alert outside the host"), True,
                    N_("someone changed Arx itself: it may be an attempt to blind it")),
    "sensor_loss": (1, N_("limit the CPU of the flood's source (reversible, expires by itself); never a system "
                          "service"), True,
                    N_("slowing the flood's source lets every sensor see everything again")),
    "saturation": (0, N_("log and alert"), True, N_("saturation alone can be legitimate: who causes it decides")),
    "audit_blind": (0, N_("log and alert: Arx's audit rules are put back by itself"), True,
                    N_("without them Arx loses authorship, canaries and denied reads")),
    "injected_library": (1, N_("confine the service: no outbound network, it keeps running (until you decide)"), True,
                         N_("a library injected into a service: cutting its network stops it from calling home")),
    "sensitive_read": (1, N_("confine the service: no outbound network, it keeps running (until you decide)"), True,
                       N_("whatever it read cannot leave: the service keeps running")),
    "dns_new": (0, N_("log and alert"), True,
                N_("a domain this service never used: its connection is cut by the behavior profile")),
    "update_check": (0, N_("log and alert"), True,
                     N_("an update many services load: checked first, cut only with an untrusted verdict")),
    "untrusted_update": (1, N_("confine the service: no outbound network, it keeps running (until you decide)"),
                         True, N_("a signed update below the minimum trust: cutting its network stops a backdoor "
                                  "from calling home without stopping the service")),
    "profile_extended": (0, N_("log and alert"), True, N_("Arx keeps observing while it has doubts")),
    "profile_doc": (0, N_("log and alert"), True, N_("the model compared what it did with its documentation")),
    "log_injection": (0, N_("log and alert: nothing in those lines is acted upon"), True,
                      N_("fake log lines are an attempt to steer the defense: you decide")),
    "own_mark_foreign": (0, N_("log and alert"), True,
                         N_("a process outside Arx sets Arx's own socket mark: it gains nothing, but it tried")),
    # 0.1.2 · lim-red (L2-3): alguien que no es el servidor web escribió en su registro de acceso
    "web_log_forged": (0, N_("log and alert: nothing in those lines is acted upon"), True,
                       N_("fake log lines are an attempt to steer the defense: you decide")),
    "firewall_reset": (0, N_("log and alert: active containment was already put back"), True,
                       N_("it may be a legitimate reboot: your call")),
    "protected_modified": (0, N_("log and alert: it stays protected"), True,
                           N_("a protected daemon whose binary differs from its package: you decide")),
    "protected_unusual": (0, N_("log and alert: it stays protected"), True,
                          N_("something unusual in a protected root daemon: you decide")),
    "block_decisions": (0, N_("remind you: they stay blocked until you decide"), True,
                        N_("an attacker's server cut for a week would be back after it: you decide when it ends")),
}
# 0.1.2 · cobertura-red (revisión 0.1.2, 06-H2, H3, H4, H6, H10, H12): lo nuevo solo actúa donde es inequívoco o con
# --enforce; lo demás es una señal en la historia de su cuenta (intrusion.py), que es quien decide contener.
_PLAN.update({
    "imds_access": (0, N_("log and alert; the account's story decides the containment"), True,
                    N_("asking for the machine's cloud credentials is one step: with a web shell or a reverse shell in "
                       "the same story, it is an intrusion and the account is contained")),
    "imds_v1": (0, N_("log and alert"), True, N_("a setting of the cloud instance: only its owner can change it")),
    "beacon": (0, N_("log and alert; the account's story decides the containment"), True,
               N_("a regular call home is a weak signal on its own (agents do it too): never contained alone")),
    "c2_command": (0, N_("log and alert; the account's story decides the containment"), True,
                   N_("a command that arrives and a shell right after: a remote management agent does it too, so the "
                      "account's story decides")),
    "dns_tunnel": (0, N_("log and alert; the account's story decides the containment"), True,
                   N_("a DNS tunnel cannot be cut without cutting DNS: the account's story decides")),
    "dns_over_https": (0, N_("log and alert"), True, N_("hidden DNS is a weak signal on its own")),
    "ssh_lateral": (0, N_("log and alert; the account's story decides the containment"), True,
                    N_("an SSH jump is one step: with an unknown login or a dropped program, the account is contained")),
    "container_risky": (0, N_("log and alert"), True,
                        N_("how a container was deployed is the owner's decision: Arx says what it allows")),
    "container_breakout_tool": (0, N_("log and alert"), True,
                                N_("one escape tool is a step: the escape itself freezes the container")),
    "container_escape": (1, N_("keep a copy as evidence and freeze the whole container (like docker pause); in "
                               "Kubernetes, cut its network and suspend the process (auto-expires)"), True,
                         N_("a process already outside its container acts on the host: freezing is reversible")),
    "ctr_runtime_socket": (0, N_("log and alert"), True,
                           N_("some tools talk to the runtime by design: if it is not one of yours, stop that "
                              "container")),
    "webshell_invoked": (1, N_("move the script to quarantine and block the address that calls it (temporary, "
                               "auto-expires)"), True,
                         N_("a web shell in use is unequivocal; both actions are reversible (arx restore, arx "
                            "unblock)")),
    "web_script_modified": (2, N_("move the script to quarantine, if you confirm (that page of the site stops working "
                                  "until it is restored or replaced)"), True,
                            N_("code injected into an existing page: taking it out also takes the page down, so it "
                               "is your call")),
    "web_scan": (0, N_("log and alert"), True, N_("a scan of the site is noise until something answers it")),
    "web_attack": (0, N_("log"), True, N_("attack attempts are recorded for that address's story")),
    "landlock_reverted": (0, N_("log and alert"), True,
                          N_("the confinement was removed so the service runs: propose it again later")),
})
BRAKE_CLASS.update({"container_escape": "proc", "webshell_invoked": "svc"})
# 0.1.2 (L4-7, L4-8): montajes FUSE de usuario e hilos atascados
_PLAN.update({
    "fuse_user_mount": (0, N_("log and alert"), True,
                        N_("an account's FUSE filesystem that root can enter may answer anything, or never answer")),
    "sensor_hung": (0, N_("log and alert"), True,
                    N_("Arx frees its own thread (or restarts itself); the filesystem's owner can mount it again")),
    # decisión 0.1.2: con lockdown=integrity aprobado, lo que no cargaría tras reiniciar
    "boot_module_unsigned": (0, N_("log and alert"), True,
                             N_("signing the module or undoing the proposal before rebooting is your call")),
})

# Procesos que jamás se suspenden automáticamente (dejarían el host inaccesible o a Arx ciego). Revisión 0.1.2, 03-H1:
# estos NOMBRES solo dicen qué se protegería; que un proceso lo sea lo dice su identidad (procid.protected: el PID 1, o
# un binario del sistema, de root, intacto según su paquete y que es el mismo fichero que corre). `cp cifrador
# /tmp/.x/sshd` ya no queda intocable por llamarse así.
_PROTECTED_EXES = set(procid.DAEMON_NAMES) | {"python3"}

# W3 (0.1.0): para las reverse shells, «python3» no protege por su nombre: Arx ya reconoce las escritas en Python, y
# un atacante que llamara python3 a su shell remota no puede quedar intocable. Al propio Arx se le reconoce por su pid
# y por el cgroup de su servicio, no por el intérprete.
_PROTECTED_DAEMONS = set(procid.DAEMON_NAMES)


try:
    _OWN_EXE = os.path.realpath(sys.executable)   # el intérprete de Arx, resuelto una vez: lo que da /proc/<pid>/exe
except (OSError, ValueError):
    _OWN_EXE = sys.executable


def protected_daemon(exe, pid=None) -> str | None:
    """El nombre del demonio protegido si este proceso (o este ejecutable) lo es DE VERDAD; None si no (03-H1)."""
    try:
        return procid.protected(str(exe or "") or None, pid)
    except Exception as _err:  # noqa: BLE001 - sin poder comprobarlo, no se protege por un nombre
        vitals.swallowed("response.protected_daemon", _err)
        return None


def protected_target(exe: str, given: list[int] | None, pids=()) -> str | None:
    """Fusión de contención-identidad con contención-acciones: si la acción va sobre los procesos CONCRETOS del hallazgo
    (`given`, de _given_pids), cada uno se juzga por su identidad (protected_daemon), nunca el programa entero: con
    protected_program volvería S4 (un proceso de Python suelto quedaría protegido por ser un intérprete). Solo cuando no
    trae procesos y se actuaría sobre todos los de ese ejecutable (_pids_for_exe), protected_program."""
    if given is not None:
        return next((b for p in given if (b := protected_daemon(exe, p))), None)
    return protected_program(exe, pids)


def protected_program(exe, pids=()) -> str | None:
    """Lo mismo para las acciones sobre un programa ENTERO (suspender o terminar todos sus procesos): también el
    intérprete del sistema (python3, python3.12…), el de Arx y el de media distribución, y el propio ejecutable de Arx.
    Lo que se juzga es el PROGRAMA (la ruta: se actuaría sobre todos sus procesos, también los legítimos) y, además, el
    proceso que trae el hallazgo: basta con uno de los dos (revisión O4)."""
    exe = str(exe or "")
    if exe and exe in (sys.executable, _OWN_EXE):
        return os.path.basename(exe)
    pid = next((p for p in pids or () if isinstance(p, int) and not isinstance(p, bool) and p > 0), None)
    try:
        return (procid.protected(exe or None, None, interpreters=True) if exe else None) or \
            (procid.protected(exe or None, pid) if pid else None)
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response.protected_program", _err)
        return None


def protected_notices(now: float | None = None) -> list[dict]:
    """Revisión O3: un demonio protegido cuyo binario está MODIFICADO respecto a su paquete (un sshd con parches, o un
    troyano) sigue protegido dentro de su unidad (nunca dejar fuera al operador), y se avisa alto para que lo mire una
    persona. Un aviso por binario y día mientras se siga viendo."""
    now = time.time() if now is None else now
    out = []
    for key, e in list(procid.MODIFIED_SEEN.items()):
        if now - float(e.get("seen") or 0) > 24 * 3600:
            procid.MODIFIED_SEEN.pop(key, None)
            continue
        path, what = str(e.get("path") or key), e.get("what") or "modified"
        if what == "modified":
            out.append({"kind": "protected_modified", "sev": "high",
                        "detail": tr("{name} runs a binary that differs from its package ({path}): it stays protected "
                                     "so you are never locked out; check it", name=e.get("name"), path=printable(path)),
                        "why": tr("a patched build or a trojan: only a person can tell (debsums / rpm -V)"),
                        "target": {"path": path, "name": e.get("name")},
                        "fp_key": f"protected_modified|{path}|{int(now // 86400)}"})
            continue
        # revisión S-N3/O-N1: lo raro pero legítimo en un demonio de root se acepta (no deja fuera a nadie) y se cuenta
        texts = {"anon_exec": tr("{name} runs code that is not backed by a file (a JIT, an executable stack): it stays "
                                 "protected; if you do not expect it, look at it", name=e.get("name")),
                 "group_writable": tr("{name} loads a library from a directory its group can write: it stays protected; "
                                      "check that agent", name=e.get("name")),
                 "root_tracer": tr("{name} is being traced by root (strace, gdb): it stays protected", name=e.get("name"))}
        out.append({"kind": "protected_unusual", "sev": "med" if what != "root_tracer" else "low",
                    "detail": texts.get(what, str(what)),
                    "why": tr("a root process that only root can change: accepted, so you are never locked out"),
                    "target": {"path": path, "name": e.get("name"), "what": what},
                    "fp_key": f"protected_unusual|{path}|{what}|{int(now // 86400)}"})
    return out
# Solo las unidades del SISTEMA: sin anclar, `systemd-run --user --unit=arx-minero` (de cualquier usuario, sin root)
# casaba y su proceso pasaba por el propio Arx (revisión de la fase 1). Relativo al contenedor del propio Arx.
_OWN_CGROUP_RE = re.compile(r"^(?:system\.slice/arx(?:-[a-z]+)?\.service|arx\.slice/arx-maintenance\.slice)(?:/|$)")


def _suspend_tracer(target: dict, finding: dict) -> tuple[str, dict | None]:
    """W3: suspende al que se enganchó. NUNCA pasa por la cuarentena: su ejecutable existe en disco (gdb, o el binario
    del atacante) y quarantine_file lo movería; aquí solo se para el proceso, con su identidad comprobada."""
    pid, exe = target.get("pid"), str(target.get("exe") or "")
    base = exe.rsplit("/", 1)[-1]
    if not isinstance(pid, int) or pid <= 1 or _is_own_process(pid) or protected_daemon(exe, pid):
        return tr("critical process ({base}): observed only", base=base or "?"), None
    birth = procsig.birth_of(pid)   # con su nacimiento: retenerlo después (03-H10) es a ESE proceso
    revert = {"tool": "sigstop", "exe": exe, "pids": [pid], "pid_only": True,
              **({"births": {str(pid): birth}} if birth is not None else {})}
    with _write_ahead(finding, revert) as w:   # 03-H8: anotado antes de pararlo
        if not w.ok:
            return w.refusal, None
        _prepare_hold(finding)
        if not _signal(pid, signal.SIGSTOP, exe=exe, **({"birth": birth} if birth is not None else {})):
            return tr("could not suspend (race or permissions)"), None
        # Revisión de la fase 1: si la víctima quedó parada por el rastreo (estado «t»), suspender al rastreador la deja
        # parada toda la hora (sshd sin aceptar a nadie). Solo terminar al rastreador la suelta: el núcleo lo
        # desengancha. Antes, la copia de su programa como evidencia.
        victim = target.get("victim_pid")
        if isinstance(victim, int) and victim > 1 and _proc_state(victim) == "t":
            q = quarantine_file(exe, source=f"/proc/{pid}/exe", remove=False)
            if _signal(pid, signal.SIGKILL, exe=exe):
                evidence = tr("copy kept in quarantine: {q}", q=os.path.basename(q)) if q else \
                    tr("no copy could be kept")
                return tr("the process that attached was ended so that {victim} resumes (it had it stopped)",
                          victim=str(target.get("victim_exe") or victim)) + f" · {evidence}", None
        held = _hold(finding, revert)
        w.commit(revert)
    return _suspended_text(finding, revert, 1) + held, revert


def _keep_script(path: str, pid=None, root_hint: str | None = None) -> str:
    """Copia de evidencia (sin moverlo: lo ve quien investiga) del script que leyó un intérprete. La ruta la eligió el
    atacante: se abre UNA vez, sin seguir un enlace en el último tramo, vista desde la raíz de ese proceso (su espacio
    de montajes, si vive), y se copia de ese mismo descriptor: cambiarla por un enlace a /etc/shadow entre la
    comprobación y la copia no sirve (revisión de la fase 7). Primero sin abrir de verdad (O_PATH): abrir un dispositivo
    ya tiene efecto (el esclavo de un pty sin O_NOCTTY pasaría a ser el terminal de control de Arx).

    Revisión de la pista 0.1.2: dentro de un contenedor, un enlace ABSOLUTO del camino (`/tmp/x → /etc`) se seguía
    hasta el / del HOST (se copiaba su /etc al vault). Ahora se resuelve con openat2 y RESOLVE_IN_ROOT sobre la raíz del
    proceso (como la ve él); sin openat2, no se sigue ningún enlace."""
    from arx.modules import safepath
    root = f"/proc/{pid}/root" if isinstance(pid, int) and pid > 1 and _is_dir_safe(f"/proc/{pid}/root") else None
    if root is None and isinstance(pid, int) and root_hint != "host":
        # Tercera ronda (S-7): el proceso ya terminó y, al detectarlo, no veía el mismo sistema de ficheros que el host
        # (o no se supo): su ruta en el host puede ser otro fichero. Se dice, no se copia lo del host
        return tr("its root is unknown (the process already ended outside the host's view): no copy")
    got = safepath.open_in_root(root, path) if root else safepath.open_regular(path)
    if got is None:
        gone = not os.path.lexists(f"{root}{path}" if root else path)
        return tr("the script is already gone: no copy") if gone else tr("not a regular file: no copy")
    fd, _st = got
    try:
        q = quarantine_file(path, fd=fd, remove=False)   # ese mismo descriptor (03-H4)
    finally:
        os.close(fd)
    return tr("copy of the script kept in quarantine: {q}", q=os.path.basename(q)) if q else tr("no copy could be kept")


def _proc_state(pid: int) -> str:
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as f:
            return f.read().rsplit(")", 1)[1].split()[0]
    except (OSError, IndexError):
        return ""


def _contain_fileless(target: dict, finding: dict) -> tuple[str, dict | None]:
    """W3: primero la evidencia (lo que corre desde memoria solo existe en /proc/<pid>/exe), después suspender. Ningún
    fichero del sistema se borra: la ruta de un memfd no existe y la de un ejecutable borrado tampoco."""
    exe = str(target.get("exe") or "")
    pids = [p for p in target.get("pids") or [] if isinstance(p, int) and p > 1 and not _is_own_process(p)]
    if not pids:
        return tr("the process is no longer alive: nothing to suspend"), None
    q = None
    for pid in pids:
        # 0.1.2 · lim-kernel (L1-1): si lo negó el núcleo antes de correr, el programa nunca llegó a /proc/<pid>/exe (ahí
        # está el intérprete que lo intentó): la evidencia es el fichero anónimo que aún tiene abierto
        payload = _memory_payload(pid) if target.get("via") == "kernel" and target.get("how") in ("memexec", "memmap") \
            else None
        if payload:
            q = quarantine_file(f"/memfd:{target.get('memory_name') or 'payload'}", source=payload, remove=False)
            if q:
                break
        q = quarantine_file(exe, source=f"/proc/{pid}/exe", remove=False)
        if q:
            break
    births = dict(target.get("births") or {})
    for p in pids:   # sin el nacimiento del sensor, el de ahora: retenerlo o soltarlo después es a ESE proceso
        if str(p) not in births and (b := procsig.birth_of(p)) is not None:
            births[str(p)] = b
    evidence = tr("copy kept in quarantine: {q}", q=os.path.basename(q)) if q else tr("no copy could be kept")
    candidates = [p for p in pids if str(p) in births]
    planned = {"tool": "sigstop", "exe": exe, "pids": candidates, "pid_only": True,
               "births": {k: v for k, v in births.items() if int(k) in candidates}}
    with _write_ahead(finding, planned) as w:   # 03-H8: anotado antes de pararlos (los candidatos)
        if not w.ok:
            return w.refusal + f" · {evidence}", None
        _prepare_hold(finding)
        stopped = [p for p in candidates if _signal(p, signal.SIGSTOP, birth=births[str(p)])]
        if not stopped:
            return tr("could not suspend (race or permissions)") + f" · {evidence}", None
        revert = {"tool": "sigstop", "exe": exe, "pids": stopped, "pid_only": True,
                  "births": {k: v for k, v in births.items() if int(k) in stopped}}
        held = _hold(finding, revert)   # 03-H10: retenido de verdad, en el congelador del cgroup
        w.commit(revert)
    return _suspended_text(finding, revert, len(stopped)) + held + f" · {evidence}", revert


def _memory_payload(pid: int) -> str | None:
    """El descriptor de un fichero anónimo (memfd, o un fichero ya borrado de un tmpfs) que ese proceso tiene abierto:
    `/proc/<pid>/fd/N`, para guardarlo como evidencia (lo lee safepath por su inodo, sin seguir nada más)."""
    try:
        fds = sorted(int(n) for n in os.listdir(f"/proc/{pid}/fd") if n.isdigit())[:1024]
    except OSError:
        return None
    for n in fds:
        try:
            link = os.readlink(f"/proc/{pid}/fd/{n}")
        except OSError:
            continue
        if link.startswith("/memfd:") or (link.endswith(" (deleted)") and
                                          link.startswith(("/dev/shm/", "/tmp/", "/run/", "/var/tmp/"))):
            return f"/proc/{pid}/fd/{n}"
    return None


def _is_own_process(pid) -> bool:
    """¿Es el propio Arx (o algo que lanzó dentro de su servicio o de su slice de mantenimiento)?"""
    if not isinstance(pid, int) or pid <= 0:
        return False
    if pid == os.getpid():
        return True
    from arx.modules import containers
    cg, own = _cgroup_of(pid) or "", containers.own_root()
    if own and cg.startswith(own + "/"):
        cg = cg[len(own) + 1:]
    return bool(_OWN_CGROUP_RE.match(cg))


_SSHD_EXES = ("sshd", "sshd-session")
_SSH_SESSION_RE = re.compile(r"sshd(?:-session)?: [^\s@]+@\S+")

# Nombre de cuenta válido (login POSIX). Clave de seguridad: un valor que empiece por "-"
# NO casa → imposible colar una opción a `usermod` por el nombre de la cuenta.
_USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")


def classify(finding: dict, tx_wait_over: bool = False) -> dict:
    kind = finding.get("kind")
    prov = finding.get("provenance")
    if finding.get("sev") == "info":  # informativo por definición (una adopción al actualizar, una imagen nueva)
        return {"tier": 0, "action": tr("log"), "reversible": True, "why": tr("informational: nothing to contain")}
    if kind in ("auth_bruteforce", "credential_guessed") and (finding.get("target") or {}).get("unverified"):
        # W7: una IP sacada de un log que el cliente puede escribir (PostgreSQL) y que el núcleo no vio hablar con
        # este servidor: bloquearla sería obedecer a quien escribió la línea
        return {"tier": 0, "action": tr("log and alert: the kernel did not confirm that address talked to this "
                                        "server, so it is not blocked"), "reversible": True,
                "why": tr("the address comes from a log line the client can influence")}
    if kind == "ransomware" and not (finding.get("target") or {}).get("stopped"):
        t = finding.get("target") or {}
        base = protected_daemon(t.get("exe"), t.get("pid"))
        if base:
            return {"tier": 0, "action": tr("log and alert: {base} is never frozen automatically (the host would be "
                                            "left deaf or unreachable)", base=base), "reversible": True,
                    "why": str(t.get("attribution") or "")}
        if t.get("attribution"):
            # fanotify da el pid de quien cerró, no de quien escribió: congelar a otro por un descriptor pasado sería
            # obedecer al atacante. Lo decide una persona.
            return {"tier": 2, "action": tr("freeze it, if you confirm: the process that closed the files may not be "
                                            "the one that wrote them"), "reversible": True,
                    "why": str(t["attribution"])}
    if kind == "container_escape" and (finding.get("target") or {}).get("drift") is False:
        # 0.1.2 · cobertura-red (revisión O2): fuera, pero con lo que traía su imagen y nada soltado (el nsenter de un
        # driver CSI o de red): congelarlo tumbaría el almacenamiento o la red del nodo. Se avisa
        return {"tier": 0, "action": tr("log and alert: it runs what came in its image and nothing was dropped, so "
                                        "the container is not frozen"), "reversible": True,
                "why": tr("storage and network drivers enter the host by design; with something dropped, it is frozen")}
    if kind == "exfiltration" and not (finding.get("target") or {}).get("exposed"):
        # W4: un servicio que no atiende la red (una copia de seguridad, un temporizador): aviso, no se le limita
        return {"tier": 0, "action": tr("log and alert (not a network-facing service)"), "reversible": True,
                "why": tr("a backup or a scheduled job can send a lot on purpose: you decide")}
    # Un puerto que Docker publica para un contenedor (atribuido por containers.of_pids): bloquearlo rompería el
    # despliegue, y por INPUT ni siquiera lo cortaría (llega por FORWARD). Se avisa con el contenedor y la imagen.
    if kind == "listen_ports" and isinstance(finding.get("container"), dict):
        return {"tier": 0, "action": tr("log and alert (container port)"), "reversible": True,
                "why": tr("published by the Docker daemon for a container: a deployment, not blocked")}
    # Procedencia probada (decisión D): paquete de un repositorio firmado, intacto y, si atiende la
    # red, arrancado por su propio unit. Se avisa y no se toca.
    if prov and prov.get("verified") and kind in ("listen_ports", "executables", "processes"):
        return {"tier": 0, "action": tr("log and alert (verified package)"), "reversible": True,
                "why": prov.get("reason", "")}
    # B97 (rc10): mientras un gestor de paquetes instala o actualiza, su base está a medio escribir y lo que acaba de
    # poner sale «sin paquete» o «sin verificar» (Rocky 9: instalar podman confinó NetworkManager-dispatcher). Se
    # vuelve a juzgar, como nuevo, en cuanto termina la transacción.
    if kind in ("executables", "processes") and prov is not None and not prov.get("verified") \
            and not finding.get("harm") and not tx_wait_over and _package_manager_running():
        return {"tier": 0, "recheck_tx": True, "reversible": True,
                "action": tr("log; judged again when the package transaction ends"),
                "why": tr("a package manager is installing or updating right now: its database is half written")}
    # Sin esa prueba y sin señales de daño (decisión E): sigue funcionando, pero sin salir a la red.
    # Así una puerta trasera no llama a casa, y tu programa no se para. Lo decide una persona.
    if kind in ("executables", "processes") and prov is not None and not finding.get("harm"):
        return {"tier": 1, "confine": True, "reversible": True,
                "action": tr("confine it: no outbound network, it keeps running (until you decide)"),
                "why": tr("unproven origin and no sign of harm: cutting its network stops a backdoor "
                          "from calling home without stopping your program")}
    # Desde fuera no se llega a un puerto solo en localhost: bloquearlo no protege nada y rompe
    # lo que lo use (una base de datos local, un panel detrás de un proxy).
    if finding.get("kind") == "listen_ports" and (finding.get("target") or {}).get("exposed") == "local":
        return {"tier": 0, "action": tr("log and watch (local-only port)"), "reversible": True,
                "why": tr("not exposed to the network: a block would contain nothing")}
    # Un binario de sistema no visto al aprender es lo normal (un admin, una actualización).
    # Suspenderlo congelaría TODOS sus procesos, incluida la shell del operador (B9).
    if kind in ("executables", "processes") and finding.get("sev") == "low" and prov is None:
        return {"tier": 0, "action": tr("log and watch (new system binary)"),
                "reversible": True, "why": tr("low-confidence signal: it does not justify "
                                              "suspending anything")}
    if kind == "attack_tool" and (finding.get("sev") in ("info", "low", "med")
                                  or (finding.get("target") or {}).get("alert_only")):
        return {"tier": 0, "action": tr("log and alert (intruder tool run by an administrator, or with uses of its "
                                        "own)"), "reversible": True,
                "why": tr("an administrator auditing their own server, or a program with legitimate uses: it is said, "
                          "not stopped")}
    if kind == "cryptominer" and (finding.get("target") or {}).get("heuristic"):
        return {"tier": 0, "action": tr("log and alert (sustained CPU only)"), "reversible": True,
                "why": tr("CPU alone does not prove mining: a heavy program of yours looks the same. If it is yours: "
                          "arx accept")}
    if kind == "webshell_file" and finding.get("sev") in ("info", "low"):
        return {"tier": 0, "action": tr("log and alert (new script from the web server)"), "reversible": True,
                "why": tr("installing a plugin from the panel looks the same: no signature and not in an upload "
                          "directory")}
    if kind == "webshell_invoked" and finding.get("sev") != "crit":   # 0.1.2 · cobertura-red (06-H10)
        return {"tier": 0, "action": tr("log and alert (a recent script of the site, without webshell signature, was "
                                        "called)"), "reversible": True,
                "why": tr("a plugin installed from the panel and then used looks the same: you decide")}
    if kind == "web_script_modified" and finding.get("sev") != "crit":   # 0.1.2 · cobertura-red (06-H10)
        return {"tier": 0, "action": tr("log and alert (a script of the site rewritten by the web server)"),
                "reversible": True, "why": tr("a plugin updated from the panel looks the same; no webshell signature")}
    if kind == "container_drift" and finding.get("sev") == "med":
        return {"tier": 0, "action": tr("log and alert (it ran from a volume)"), "reversible": True,
                "why": tr("code mounted from a volume (development, a CI runner) does this too; from /tmp or with a "
                          "miner's name it is contained. If it is yours: arx accept")}
    if kind == "container_drift" and finding.get("sev") in ("info", "low"):
        return {"tier": 0, "action": tr("log and alert (started from outside the container)"), "reversible": True,
                "why": tr("docker exec / kubectl exec from the host: an administrator, not the application")}
    unproven = ""
    if kind == "login_users":
        # root, cuentas de sistema y la última de administración no se bloquean: no se ofrece lo que no se ejecutaría
        user, _, origin = str((finding.get("target") or {}).get("user") or "").partition("@")
        # 0.1.2 · lim-red (L2-11): quien autoriza ve si el origen está probado; si no, al ejecutar no se bloqueará
        if origin and not _vouched_origin(origin, finding):
            unproven = " · " + tr("its origin {ip} comes from utmp, which any local user can write: it is blocked only "
                                  "if sshd or the kernel confirm it when this runs", ip=origin)
        reason = _session_only_reason(user) if user else None
        if reason:
            p = _session_plan(reason)
            return {**p, "why": p["why"] + unproven}
    tier, action, reversible, why = _PLAN.get(
        finding.get("kind", ""), (0, N_("log and watch"), True, N_("weak signal; observe first"))
    )
    return {"tier": tier, "action": tr(action), "reversible": reversible, "why": tr(why) + unproven}


def _vouched_origin(origin: str, finding: dict) -> bool:
    """¿Lo escribió el sshd de root en su unidad (el acceso `vouched` del hallazgo)? Lo que se sabe sin preguntar al
    núcleo; `_origin_proven` añade la sesión viva al ejecutar."""
    c = selfnet.canon(origin)
    for access in (finding.get("access"), (finding.get("target") or {}).get("access")):
        if c and isinstance(access, dict) and access.get("vouched") and selfnet.canon(access.get("origin")) == c:
            return True
    return False


def _origin_proven(user: str, origin: str, finding: dict) -> bool:
    """0.1.2 · lim-red (L2-11): el origen de un `login_users` solo se bloquea si está probado AL EJECUTAR (la misma regla
    que la intrusión, 03-H3: el sshd de root en su unidad o una sesión viva de esa cuenta desde esa IP según el núcleo o
    logind). El origen del aviso puede venir de utmp, que cualquiera con un pty escribe (utempter): una persona que
    autorizaba el Tier 2 bloqueaba así, sin saberlo, la IP del administrador."""
    if _vouched_origin(origin, finding):
        return True
    try:
        c = selfnet.canon(origin)
        return bool(c) and has_live_session(user, c)
    except Exception as _err:  # noqa: BLE001 - sin poder comprobarlo, no se bloquea (la cuenta se contiene igual)
        vitals.swallowed("response._origin_proven", _err)
        return False


def _unproven_text(origin: str) -> str:
    return tr("its IP {origin} is not blocked: that origin is not proven (utmp can be written by any local user; "
              "neither sshd nor the kernel confirm a session from it)", origin=origin)


def fingerprint(finding: dict) -> str:
    """Huella estable de un hallazgo: misma amenaza → misma huella entre barridos."""
    basis = finding.get("fp_key") or f"{finding.get('kind', '')}|{finding.get('detail', '')}"
    return hashlib.sha1(basis.encode("utf-8", "surrogateescape")).hexdigest()[:10]


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds")


def _parse_dt(s: str | None):
    try:
        return datetime.fromisoformat(s)
    except (ValueError, TypeError):
        return None


def _incidents_path():
    return config.state_dir() / "incidents.jsonl"


def _without_secrets(value):
    """Redacción recursiva en la última frontera antes de JSONL, también dentro de resultados por canal."""
    from arx import redact
    if isinstance(value, str):
        return redact.scrub(value)
    if isinstance(value, dict):
        return {_without_secrets(k) if isinstance(k, str) else k: _without_secrets(v)
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_without_secrets(v) for v in value]
    return value


_pidfd_noted = [False]


def _note_fallback(p) -> None:
    """Sin pidfd (kernel anterior a 5.3, Python sin él, un seccomp que lo niega) las señales salen por pid, con la
    identidad comprobada justo antes de cada una: la ventana se estrecha pero no se cierra. Se dice una vez. Que sea
    una decisión del operador (`ARX_PIDFD=0`) o un sistema que no es Linux no es un hallazgo."""
    if p.mode == "pidfd" or _pidfd_noted[0] or sys.platform != "linux" or p.reason == "ARX_PIDFD=0":
        return
    _pidfd_noted[0] = True
    try:
        record({"kind": "pidfd_fallback", "sev": "info",
                "detail": tr("signals to processes go by pid, checking who it is right before each one: {why}",
                             why=p.reason)})
    except OSError:
        pass


def _signal(pid, sig: int, **identity) -> bool:
    """Una señal a UN proceso: el que tiene esa identidad (nacimiento, ejecutable, cuenta), no «quien tenga ese número
    ahora». False si ya no existe, es otro o no hay permiso (ver procsig)."""
    p = procsig.acquire(pid, **identity)
    if p is None:
        return False
    try:
        _note_fallback(p)
        return p.send(sig)
    finally:
        p.close()


def record(entry: dict) -> None:
    """Al registro de incidentes, nunca un secreto: claves de API, licencia, token del bot (DoD-9)."""
    from arx.modules import logchain

    entry = {"at": _iso(_now()), **{k: _without_secrets(v) for k, v in entry.items()}}
    # W8: sellada y encadenada (logchain); si la cadena falla, el incidente se escribe igual y la siguiente lo ata; con
    # el disco lleno, espera en memoria y se escribe al volver el sitio (revisión 0.1.2, 04-A1)
    info = logchain.record(_incidents_path(), entry)
    if "seq" not in info:   # sin sellar o en la cola: lo grave lo despierta quien la vuelque
        return
    if entry.get("sev") in ("high", "crit") or info.get("tamper"):
        logchain.written.set()  # el latido no espera a su minuto: lo grave sale del host en segundos


def _is_linux_root() -> bool:
    return sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0


# ── memoria de hallazgos (dedup + escalada) ──────────────────────────────────
def _findings_path():
    return config.state_dir() / "findings.json"


# Contar una vista más de un hallazgo que ya se conoce no cambia nada que alguien necesite al instante: el recuento y la hora se
# acumulan aquí y se vuelcan a disco cada SEEN_FLUSH_S, o en cuanto algo cambia de verdad (un hallazgo nuevo, un estado
# distinto, otro que guarda el estado), o al salir. Antes cada barrido reescribía el estado entero, con su fsync, por cada
# hallazgo persistente que nadie acepta (M5.4). Quien lee desde este proceso (`load_findings`) ve la cuenta exacta; otro
# proceso (la CLI) la ve con hasta SEEN_FLUSH_S de retraso. Si Arx muere de golpe se pierde, como mucho, ese minuto de cuenta.
SEEN_FLUSH_S = 60.0
_pending_seen: dict[str, dict] = {}   # fp → {"n": vistas sin volcar, "last": la hora de la última}
_seen_flushed = [0.0]


def _mono() -> float:
    return time.monotonic()


def _merge_pending(st: dict) -> dict:
    """Lo pendiente sumado al estado que se acaba de leer; lo de hallazgos que ya no existen se descarta."""
    for fp, p in list(_pending_seen.items()):
        e = st.get(fp)
        if isinstance(e, dict):   # una copia: la entrada puede ser la de la caché de `_read_findings`
            st[fp] = {**e, "seen": int(e.get("seen", 0)) + p["n"], "last_seen": p["last"]}
    return st


def load_findings() -> dict:
    return _merge_pending(config.read_json(_findings_path())) if _pending_seen else config.read_json(_findings_path())


# rc12: findings.json se releía y analizaba entero por cada hallazgo de cada barrido (en el señuelo, 283 entradas y
# 111 KB tras 5 días, ~57 más al día). Lo leído se guarda con la firma del fichero (statsig, con ctime y la regla
# «racy»): mientras nadie lo cambie se devuelve una copia del diccionario de fuera; las entradas se comparten y quien
# cambia una la sustituye por una copia (`handle`, `_merge_pending`, `settle_state`): lo guardado no cambia nunca. Otro
# proceso que lo escriba (la CLI) cambia la firma y se vuelve a leer.
_findings_cache: dict = {"sig": None, "data": None}


def _read_findings() -> dict:
    from arx.modules import statsig
    path = _findings_path()
    try:
        sig = statsig.sig(os.stat(path))
    except OSError:
        sig = None
    c = _findings_cache
    # con el disco lleno (0.1.2, G2) lo nuevo está en la capa en memoria de config, no en el fichero: la firma no cambia
    if sig is not None and c.get("data") is not None and sig == c.get("sig") and not config.has_overlay(path):
        return dict(c["data"])
    data = config.read_json(path)
    c["sig"], c["data"] = sig, data
    return dict(data)


# rc12: lo de una IP de internet (escaneos, fuerza bruta) dejaba una entrada para siempre: en un servidor expuesto,
# decenas al día, y el fichero entero se lee en cada barrido. Lo que lleva FINDINGS_KEEP_DAYS sin verse, sin bloqueo
# activo, sin decisión pendiente y sin que una persona lo revisara, se olvida (net_strikes guarda lo mismo: 30 días).
# Revisión 0.1.2, 04-M3: lo del host no tenía cota (integridad, ejecutables, accesos: ~57 al día en el señuelo, ~20.000
# al año, y el fichero entero se reescribe con cada hallazgo nuevo). Ahora se olvida también lo de estado que se fue
# (`gone_at`) hace más de FINDINGS_KEEP_DAYS (si vuelve, es nuevo otra vez: lo mismo que ya pasaba con `gone_at`), y
# un tope duro, FINDINGS_MAX: pasado, se olvida lo que lleva más tiempo sin verse. Nunca lo que tiene un bloqueo, una
# decisión pendiente, la revisión de una persona o espera a que acabe una transacción de paquetes. Lo de comportamiento
# del host que sigue sin irse (un ejecutable no aceptado) se queda mientras quepa: olvidarlo lo haría «nuevo» otra vez.
FINDINGS_KEEP_DAYS = 30
FINDINGS_MAX = 5000
PRUNE_EVERY_S = 3600.0
_pruned_at = [-PRUNE_EVERY_S]


def _when(s) -> datetime | None:
    try:
        t = datetime.fromisoformat(str(s))
    except ValueError:
        return None
    return t.replace(tzinfo=timezone.utc) if t.tzinfo is None else t


def _protected_findings() -> tuple[set, set]:
    blocked = {b.get("fp") for b in _load_blocks() if isinstance(b, dict)}
    pend = [p for p in _load_pending() if isinstance(p, dict)]
    pending = {p.get("id") for p in pend} | {p.get("fp") for p in pend if p.get("fp")}
    return blocked, pending


def _kept_finding(fp: str, e: dict, blocked: set, pending: set) -> bool:
    """Lo que nunca se olvida: con bloqueo, pendiente, revisado por una persona, esperando una transacción o que volvió
    tras caducar su bloqueo (`blocked_before`: si vuelve, es reincidencia y decide una persona; revisión K)."""
    return bool(e.get("human_cleared") or e.get("recheck_tx") or e.get("blocked_before") or fp in blocked
                or fp in pending or fp[:6] in pending or fp in _pending_seen)


def _cap_findings(st: dict, protected: tuple[set, set] | None = None) -> int:
    """Revisión K: el tope duro en CADA escritura (antes solo en la poda horaria: un barrido con 6.000 escaneos de
    IPv6 distintas lo pasaba). Se olvida primero el ruido de internet (lo que lleva IP), lo más antiguo antes; después
    lo del host, lo más antiguo antes; nunca lo protegido. Devuelve cuántos se olvidaron."""
    over = len(st) - FINDINGS_MAX
    if over <= 0:
        return 0
    blocked, pending = protected if protected is not None else _protected_findings()
    cand = []
    for fp, e in st.items():
        if not isinstance(e, dict):
            cand.append((0, "", fp))
            continue
        if _kept_finding(fp, e, blocked, pending):
            continue
        cand.append((0 if e.get("ip") else 1, str(e.get("last_seen") or e.get("first_seen") or ""), fp))
    cand.sort()
    for _k, _t, fp in cand[:over]:
        st.pop(fp, None)
    return min(over, len(cand))


def _prune_findings(st: dict, now: datetime) -> bool:
    cutoff = now - timedelta(days=FINDINGS_KEEP_DAYS)
    blocked, pending = _protected_findings()
    drop = []
    for fp, e in st.items():
        if not isinstance(e, dict) or _kept_finding(fp, e, blocked, pending):
            continue
        last = _when(e.get("last_seen") or e.get("first_seen"))
        gone = _when(e.get("gone_at")) if e.get("gone_at") else None
        if (e.get("ip") and last is not None and last < cutoff) or (gone is not None and gone < cutoff):
            drop.append(fp)
    for fp in drop:
        st.pop(fp, None)
    return bool(drop) | bool(_cap_findings(st, (blocked, pending)))


def _save_findings(st: dict) -> None:
    """Quien guarda lo que cargó con `load_findings` ya lleva lo pendiente dentro: no se cuenta dos veces."""
    with config.locked():   # 03-H7
        _cap_findings(st)   # revisión K: el tope, en cada escritura
        config.write_json(_findings_path(), st, soft=True)
    _pending_seen.clear()
    _seen_flushed[0] = _mono()
    if _unknown_pending["v"]:   # solo si se cargó alguno sin huella probada (sin candado de más en lo normal)
        try:
            link_unknown_pendings(st)   # revisión L4 (punto 9 de L4-4): al reaparecer el hallazgo, se enlaza
        except Exception as _err:  # noqa: BLE001 - enlazar nunca impide guardar
            vitals.swallowed("response._save_findings", _err)
            pass


# Revisión 0.1.2, 04-M3: cada hallazgo nuevo reescribía findings.json entero con fsync (con 10.000 entradas, 25 ms por
# escritura: 20 hallazgos en un barrido, ~1 s de CPU). Dentro de `findings_batch()` (el guardián lo pone alrededor de
# los hallazgos de un barrido) lo cambiado se guarda en memoria y se escribe UNA vez al cerrar, bajo el cerrojo y
# releyendo: lo que otro proceso borró mientras (arx accept, olvidar) no vuelve, y lo que marcó (levantado por una
# persona, `blocked_before`) se conserva. Si el servicio muere antes de cerrar el lote, lo de ese barrido se vuelve a
# ver como nuevo (un aviso repetido, nunca uno perdido).
_batch_tl = threading.local()


def _batch_state() -> dict:
    st = getattr(_batch_tl, "st", None)
    if st is None:
        st = _batch_tl.st = {"depth": 0, "entries": {}}
    return st


@contextlib.contextmanager
def findings_batch():
    st = _batch_state()
    st["depth"] += 1
    try:
        yield
    finally:
        st["depth"] -= 1
        if not st["depth"] and st["entries"]:
            entries, st["entries"] = st["entries"], {}
            try:
                _flush_batch(entries)
            except OSError:
                # el cerrojo ocupado demasiado tiempo (LockTimeout) o un fallo de escritura estricta: lo de este
                # barrido espera al siguiente lote en vez de tumbar el barrido (sus avisos ya salieron)
                for fp, v in entries.items():
                    st["entries"].setdefault(fp, v)


_KEEP_FLAGS = ("blocked_before", "human_cleared")


def _flush_batch(entries: dict) -> None:
    with config.locked():
        cur = _read_findings()
        for fp, (e, existed) in entries.items():
            now = cur.get(fp)
            if now is None and existed:
                continue   # otro proceso la quitó mientras (aceptada u olvidada): manda lo suyo
            e = dict(e)
            if isinstance(now, dict):
                for k in _KEEP_FLAGS:
                    if now.get(k) and not e.get(k):
                        e[k] = now[k]
            cur[fp] = e
        _merge_pending(cur)
        _save_findings(cur)


def flush_seen() -> None:
    """Vuelca a disco las vistas que esperaban (no hace nada si no hay)."""
    if not _pending_seen:
        return
    with config.locked():
        st = config.read_json(_findings_path())
        _merge_pending(st)
        config.write_json(_findings_path(), st, soft=True)
        _pending_seen.clear()
        _seen_flushed[0] = _mono()


atexit.register(flush_seen)


# ── intocables ───────────────────────────────────────────────────────────────
def ssh_ports() -> set[int]:
    """Los puertos de SSH de este host: los de la configuración EFECTIVA de sshd (`sshd -T`, con sus Include; 07-#1) y
    los que escucha de verdad un sshd del sistema que corre como root (el kernel: una unidad de socket o un `-p` en la
    línea de órdenes no salen en la configuración). La unión: proteger un puerto de más no deja a nadie fuera."""
    from arx.modules import recon

    ports = {int(p) for p in ((recon.collect_ssh() or {}).get("ports") or []) if str(p).isdigit()}
    return ports | _sshd_listen_ports() | _ssh_socket_ports() or {22}


_LISTEN_RE = re.compile(r"^Listen=(?:\S*:)?(\d{1,5}) \(Stream\)\s*$", re.M)
_ssh_socket_cache: dict = {"at": None, "v": frozenset()}


def _ssh_socket_ports() -> set[int]:
    """Revisión S9: con ssh.socket (Ubuntu ≥ 22.10) quien escucha es el PID 1 y el puerto lo dice la unidad de socket
    (`ListenStream=`), que puede no coincidir con sshd_config. Lo que systemd dice que escucha para ssh.socket o
    sshd.socket."""
    now = time.monotonic()
    at = _ssh_socket_cache["at"]
    if at is not None and 0 <= now - at < SSHD_LISTEN_TTL_S:
        return set(_ssh_socket_cache["v"])
    out = recon._run(["systemctl", "show", "-p", "Listen", "ssh.socket", "sshd.socket"]) or ""
    ports = {int(p) for p in _LISTEN_RE.findall(out) if 0 < int(p) < 65536}
    _ssh_socket_cache.update(at=now, v=frozenset(ports))
    return ports


_SSHD_LISTENER_RE = re.compile(r'\("(sshd|sshd-session)",pid=(\d+),')
SSHD_LISTEN_TTL_S = 10.0   # lo piden muchas decisiones seguidas: lo que escucha sshd no cambia de un segundo a otro
_sshd_listen_cache: dict = {"at": None, "v": frozenset()}


def _sshd_listen_ports() -> set[int]:
    """Puertos TCP en escucha de un proceso sshd que es el del sistema (identidad verificable) y corre como root: un
    usuario puede lanzar el sshd del sistema en un puerto alto, pero no como root."""
    now = time.monotonic()
    at = _sshd_listen_cache["at"]
    if at is not None and 0 <= now - at < SSHD_LISTEN_TTL_S:
        return set(_sshd_listen_cache["v"])
    out = _sshd_listen_ports_now()
    _sshd_listen_cache.update(at=now, v=frozenset(out))
    return out


def _ppid_of(pid: int) -> int | None:
    st = procid._status(pid)
    return st["ppid"] if st else None


# Verificación O-O11: en un contenedor (o con runit, s6, supervisord) el sshd principal no es hijo de pid 1 sino de su
# supervisor. Por el ejecutable que da el kernel (`exec -a` no lo cambia); supervisord es un script de Python.
SSHD_SUPERVISORS = frozenset({"s6-supervise", "s6-svscan", "runsv", "runsvdir", "runit", "supervise",
                              "supervise-daemon", "tini", "tini-static", "dumb-init", "catatonit", "docker-init"})


def _main_sshd_parent(ppid) -> bool:
    """¿El padre de un sshd de root que escucha es quien arranca servicios? pid 1, el init de un contenedor (pid 1 de
    su espacio de pids) o un supervisor conocido de root. Una sesión de sshd (el padre de un `ssh -R`) nunca lo es."""
    if ppid == 1:
        return True
    if not isinstance(ppid, int) or isinstance(ppid, bool) or ppid <= 1 or _proc_uid(ppid) != 0:
        return False
    if procid.namespace_init(ppid):
        return True
    base = (procid.running_exe(ppid) or "").removesuffix(" (deleted)").rsplit("/", 1)[-1]
    if base in SSHD_SUPERVISORS:
        return True
    argv = _proc_title(ppid).split()
    return base.startswith("python") and any(a.rsplit("/", 1)[-1] == "supervisord" for a in argv[:3])


def _sshd_listen_ports_now() -> set[int]:
    out: set[int] = set()
    try:
        listening = recon.collect_ports()
    except Exception:  # noqa: BLE001
        return out
    for p in listening:
        if not str(p.get("proto") or "").startswith("tcp"):
            continue
        try:
            port = int(str(p.get("local") or "").rsplit(":", 1)[1])
        except (IndexError, ValueError):
            continue
        for _name, pid in _SSHD_LISTENER_RE.findall(str(p.get("process") or "")):
            pid = int(pid)
            # revisión O11: solo el sshd PRINCIPAL (el que arrancó el init o un supervisor), no el X11 ni un `ssh -R`
            # de una sesión de root
            # verificación final E: y en el mismo espacio de montaje que el pid 1 (un root de contenedor con el sshd
            # del host montado no es el sshd principal del host)
            if _proc_uid(pid) == 0 and procid.same_mount_ns(pid) and _main_sshd_parent(_ppid_of(pid)) \
                    and procid.protected(None, pid, verify_package=False):
                out.add(port)
                break
    return out


def _out_of_bounds(cfg: dict) -> list[str]:
    raw = cfg.get("out_of_bounds") or ""
    if raw.strip() in ("", "(none)", "(ninguno)"):
        return []
    return [t.strip() for t in re.split(r"[,\s]+", raw) if t.strip()]


def _sshd_session_conns(ssh: set[int] | None = None) -> list[dict]:
    """Las conexiones ESTABLECIDAS a un puerto de SSH cuyo dueño es un proceso de sesión de sshd ya autenticada (un
    `nc host 22` sin autenticar no cuenta: B29) y es el sshd del sistema (03-H1: un programa llamado sshd no basta), con
    su IP ya normalizada (03-H6) y el uid al que sirve."""
    ssh = ssh_ports() if ssh is None else ssh
    out = []
    for c in recon.connection_owners():
        pid = c.get("pid")
        if c.get("state") != "ESTABLISHED" or c.get("local_port") not in ssh or not isinstance(pid, int) \
                or (c.get("exe") or "").rsplit("/", 1)[-1] not in _SSHD_EXES or not _is_ssh_session(pid):
            continue
        ip = selfnet.canon(c.get("remote_ip"))
        if ip and _verified_sshd_memo(pid, c.get("exe")):
            out.append({**c, "remote_ip": ip, "uid": _proc_uid(pid)})
    return out


def _verified_sshd_memo(pid: int, exe: str | None) -> bool:
    """`_verified_sshd` una vez por (pid, arranque) dentro de un barrido (verificación O-N6: leer los maps de cada
    sesión y de su padre en cada decisión eran cientos de ms en un bastión con 200 sesiones)."""
    from arx.modules import sweepcache
    return bool(sweepcache.memo(("verified_sshd", pid, procid.started_at(pid), exe),
                                lambda: _verified_sshd(pid, exe)))


def _verified_sshd(pid: int, exe: str | None = None) -> bool:
    """¿Es el sshd del sistema (03-H1)? `exe`: el que vio quien listó el socket, por si el proceso ya no se puede leer."""
    try:
        return procid.protected(exe, pid, verify_package=False) in ("sshd", "sshd-session")
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response._verified_sshd", _err)
        return False


def ssh_session_peers() -> set[str]:
    """Las IP de las sesiones SSH autenticadas de una cuenta ADMINISTRADORA ahora mismo. Sin efectos: lo lee también el
    freno de inundaciones para no frenar nunca a quien administra.

    Revisión 0.1.2, 03-H9: antes valía cualquier sesión autenticada. El bot que entra como `backup` con una contraseña
    débil y mantiene la sesión dos barridos se volvía «operador»: su IP ya no se bloqueaba ni por fuerza bruta ni por
    escaneo y su /24 quedaba protegida. «Operador» es una sesión cuyo uid es una cuenta que administra (uid 0, grupos
    de administración o lo que conceda sudoers); las demás no protegen nada."""
    conns = _sshd_session_conns()
    if not conns:
        return set()
    import pwd
    out = set()
    sig = admins.signature()   # una sola firma por llamada (O-N6)
    for c in conns:
        uid = c.get("uid")
        try:
            name = pwd.getpwuid(uid).pw_name if isinstance(uid, int) else None
        except KeyError:
            name = None
        # revisión O2: por la cuenta de ESA sesión (también de directorio: sssd, FreeIPA, AD), sin esperar a sudo en
        # esta ruta caliente: lo que aún no se sabe se pregunta en segundo plano y cuenta en la siguiente decisión
        if uid == 0 or (name and admins.account_is_admin(name, uid, block=False, sig=sig)):
            out.add(c["remote_ip"])
    return out


def _never_block_ips() -> set[str]:
    """IPs que JAMÁS reciben un bloqueo automático (canónicas: una IPv4 mapeada sale como IPv4).

    · Las de `selfnet` (revisión 0.1.2, 03-H2/H14): las propias del host (IPv4 e IPv6), las pasarelas, los resolvers de
      DNS y los destinos que el propio Arx necesita (Telegram, la IA, los testigos, la red de Arx, los espejos de
      paquetes): un SYN falsificado o una línea en un script no pueden dejar a Arx sin alertas, sin IA ni sin
      actualizaciones.
    · Las del OPERADOR: una sesión SSH AUTENTICADA y PERSISTENTE (vista en ≥2 decisiones) de una cuenta que
      administra (03-H9). Proteger "cualquiera conectado al 22" sería un interruptor de evasión: bastaba un
      `nc host 22` sin autenticar, que sshd mantiene vivo 2 minutos, para volverse intocable
      y seguir con la fuerza bruta (B29). Solo cuenta el proceso de una sesión ya abierta.
    """
    out = selfnet.raw()
    current = ssh_session_peers()
    path = config.state_dir() / "ssh-peers.json"
    peers = config.read_json(path, {})
    now = _now().timestamp()
    peers = {ip: p for ip, p in peers.items() if now - p.get("last", 0) < 900}
    for ip in current:
        p = peers.setdefault(ip, {"seen": 0, "last": now})
        p["seen"] += 1
        p["last"] = now
    config.write_json(path, peers, soft=True)
    return out | {ip for ip, p in peers.items() if ip in current and p["seen"] >= 2}


PKG_LOCKS = ("/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock", "/var/lib/rpm/.rpm.lock",
             "/usr/lib/sysimage/rpm/.rpm.lock")
TX_WAIT_MAX_S = 1800


def _package_manager_running(locks=PKG_LOCKS, proc_locks: str = "/proc/locks") -> bool:
    """¿Hay una transacción de paquetes de verdad ahora? La que tiene el cerrojo de dpkg o de rpm (en /proc/locks), no
    un proceso que se llame apt (revisión de rc10: `exec -a apt sleep 1d` apagaba el confinamiento) ni un PackageKit
    que espera sin hacer nada."""
    ids = set()
    for p in locks:
        try:
            st = os.stat(p)
        except OSError:
            continue
        ids.add((os.major(st.st_dev), os.minor(st.st_dev), st.st_ino))
    if not ids:
        return False
    try:
        with open(proc_locks, encoding="ascii", errors="replace") as f:
            lines = f.read(1 << 20).splitlines()
    except OSError:
        return False
    for line in lines:
        # «N: POSIX|FLOCK ADVISORY WRITE|READ <pid> <maj>:<min>:<inodo> …»: solo un cerrojo EXCLUSIVO de un gestor de
        # paquetes de verdad que corre como root (revisión de seguridad de rc10: el de rpm es 0644 y cualquier cuenta
        # podía retener uno compartido y apagar así el confinamiento)
        m = re.search(r"\b(WRITE|READ)\s+(\d+)\s+([0-9a-f]+):([0-9a-f]+):(\d+)\s", line)
        if not m or m.group(1) != "WRITE":
            continue
        if (int(m.group(3), 16), int(m.group(4), 16), int(m.group(5))) in ids and _real_pkg_manager(int(m.group(2))):
            return True
    return False


_PKG_EXES = {"dpkg", "apt", "apt-get", "aptitude", "rpm", "dnf", "dnf5", "dnf-3", "yum", "microdnf", "zypper"}
_PKG_SCRIPTS = {"unattended-upgrade", "unattended-upgrades", "dnf", "dnf-3", "yum"}


def _real_pkg_manager(pid: int, proc: str = "/proc") -> bool:
    """¿Ese proceso es un gestor de paquetes que corre como root (por su ejecutable o el script de su intérprete)?"""
    try:
        with open(f"{proc}/{pid}/status", encoding="ascii", errors="replace") as f:
            uid = next((ln.split()[1:3] for ln in f if ln.startswith("Uid:")), None)
        exe = os.path.basename(os.readlink(f"{proc}/{pid}/exe"))
        with open(f"{proc}/{pid}/cmdline", "rb") as f:
            argv = [a.decode("utf-8", "replace") for a in f.read(1024).split(b"\0") if a]
    except (OSError, StopIteration):
        return False
    if not uid or uid[0] != "0" or uid[1] != "0":
        return False
    if exe in _PKG_EXES:
        return True
    return exe.startswith("python") and any(os.path.basename(a) in _PKG_SCRIPTS for a in argv[1:3])


def _proc_title(pid: int) -> str:
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return f.read(200).replace(b"\0", b" ").decode("utf-8", "replace")
    except OSError:
        return ""


def _is_ssh_session(pid: int) -> bool:
    """`sshd: ana@pts/0`, `sshd: ana@notty`: sshd solo se pone ese título tras autenticar. Antes
    es `sshd: [accepted]`, `sshd: unknown [net]` o `sshd: root [priv]`."""
    return _SSH_SESSION_RE.match(_proc_title(pid)) is not None


def _link_local(ip: str) -> bool:
    """169.254/16 y fe80::/10, y las direcciones de metadatos de otras nubes (ronda 3: 100.100.100.200 de Alibaba,
    fd00:ec2::254 de AWS por IPv6, 192.0.0.192 de Oracle Cloud@Customer): nunca se bloquean."""
    try:
        a = ipaddress.ip_address(str(ip).removeprefix("::ffff:"))
    except ValueError:
        return False
    from arx.modules import imds
    return a.is_link_local or str(a) in imds.ADDRS4 or str(a) in imds.ADDRS6


def protected_reason(finding: dict, cfg: dict | None = None) -> str | None:
    """Por qué este objetivo NO admite acción automática (None = sí la admite)."""
    cfg = cfg if cfg is not None else config.load_config()
    kind, target = finding.get("kind"), finding.get("target") or {}
    oob = _out_of_bounds(cfg)
    if kind == "listen_ports" and target.get("port"):
        port = int(target["port"])
        if port in ssh_ports():
            return tr("SSH port: blocking it would lock you out of the server")
        if str(port) in oob:
            return tr("port marked out-of-bounds")
    if kind in ("port_scan", "auth_bruteforce", "intel_ip", "credential_guessed", "flood") and target.get("ip"):
        ip = selfnet.canon(target["ip"]) or str(target["ip"])
        if (why := _untouchable_reason(ip)):
            return why
        if _link_local(ip):   # 0.1.2 · cobertura-red (S4): 169.254/16 (los metadatos, su DNS y NTP en GCP) y fe80::/10
            return tr("link-local address (the cloud metadata service lives there): never blocked")
        if ip in oob or str(target["ip"]) in oob:
            return tr("IP marked out-of-bounds")
        if kind == "port_scan" and ip in _known_origins():   # un SYN se falsifica: nunca a quien entra de verdad
            return tr("someone this server knows logged in from that IP, and a scan can be forged: alert only")
        if target.get("web_log") and ip in _known_origins():   # cobertura-red, verificación final (nuevo 3)
            return tr("someone this server knows logged in from that IP, and the line comes from a log the web "
                      "account can write: alert only")
        if kind == "port_scan" or (kind == "intel_ip" and target.get("syn_only")):
            # revisión S6: un SYN falsificado con la IP de un proxy inverso, un balanceador, un CDN, un healthcheck o
            # un socio cortaría sus conexiones nuevas; lo legítimo de este host, y quien ya completó conexiones con
            # él ANTES de esos SYN, solo se avisa
            if _legit_source(ip):
                return tr("an address this host trusts (its own networks, sessions or learned logins), and a scan "
                          "can be forged: alert only")
            if _handshaked_before(ip):
                return tr("that address completed connections with this server before these SYN packets, and a "
                          "scan can be forged: alert only")
            if _load_balancer(ip, cfg):
                return tr("a load balancer or proxy network you configured (load_balancers), and a scan can be "
                          "forged: alert only")
        if kind == "intel_ip":
            # 02-H7: una vacuna también puede venir de un SYN falsificado (la pista de escaneo) o equivocarse: nunca
            # contra quien entra de verdad ni contra lo que este host tiene por legítimo
            if ip in _known_origins():
                return tr("someone this server knows logged in from that IP: a vaccine never blocks it")
            if _legit_source(ip):
                return tr("an address this host trusts (its own networks, sessions or learned logins): a vaccine "
                          "never blocks it")
        if kind == "auth_bruteforce" and target.get("slow") and (target.get("known") or ip in _baseline_origins()):
            # B105: la fuerza bruta lenta desde una dirección por la que alguien entra de verdad es, casi siempre, un
            # programa suyo con una contraseña vieja (o su equipo tomado): se avisa, no se le cierra la puerta sola.
            # Una ráfaga desde esa misma dirección sí se bloquea, como siempre
            return tr("someone this server knows logs in from that IP: a slow stream of failures there is usually a "
                      "stale password in a script, or their machine compromised; alert only, check that machine")
    if kind == "reverse_shell":
        ip = selfnet.canon(target.get("ip")) or str(target.get("ip") or "")
        if ip and (why := _untouchable_peer(ip)):
            return why
        if ip in oob:
            return tr("IP marked out-of-bounds")
        exe = str(target.get("exe") or "")
        pid = next((p for p in target.get("pids") or [] if isinstance(p, int)), None)
        base = protected_daemon(exe, pid)
        if base:
            return tr("critical process ({base}): observed only", base=base)
        if any(_is_own_process(p) for p in target.get("pids") or []):
            return tr("Arx itself: observed only")
    if kind == "attack_tool":
        if target.get("alert_only"):
            return str(target.get("alert_reason") or "") or tr("alert only")
        # revisión S4: se actúa sobre SUS procesos, no sobre un programa entero: el demonio, por su identidad, y nunca un
        # intérprete por llamarse python3 (una herramienta de ataque en Python se contiene)
        pid = next((p for p in target.get("pids") or [] if isinstance(p, int)), None)
        base = protected_daemon(target.get("exe"), pid)
        if base or any(_is_own_process(p) for p in target.get("pids") or []):
            return tr("critical process ({base})", base=base or str(target.get("exe") or "").rsplit("/", 1)[-1])
    if kind == "unexpected_exec" and target.get("alert_only") and not target.get("stopped"):
        return str(target.get("alert_reason") or "") or \
            tr("sshd's configuration could not be read with certainty: alert only, nothing frozen")
    if kind in ("untrusted_update", "injected_library", "sensitive_read"):
        unit = str(target.get("unit") or "")
        if _PROTECTED_UNITS.match(unit) and not _SSH_UNIT_RE.match(unit):  # ssh: sin salida, con excepciones
            return tr("critical service ({unit}): it is not confined on its own", unit=unit)
        if target.get("alert_only"):
            return tr("updater, clock or container service ({unit}): alert only", unit=unit)
        if any(t and t in unit for t in oob):
            return tr("service marked out-of-bounds")
    if kind in ("executables", "processes"):
        name = str(target.get("exe") or target.get("process") or "")
        base = protected_target(name, _given_pids(target, name, {}), target.get("pids") or ()) \
            if name.startswith("/") else None
        if base:
            return tr("critical process ({base})", base=base)
        if any(t and t in name for t in oob):
            return tr("process marked out-of-bounds")
    path = str(target.get("path") or target.get("file") or "")
    if path and any(path.startswith(t) for t in oob if t.startswith("/")):
        return tr("path marked out-of-bounds")
    return None


# ── bloqueos activos con auto-expiración (Tier 1 reversible) ──────────────────
def _blocks_path():
    return config.state_dir() / "active_blocks.json"


# Revisión 0.1.2, 03-H7 / 04-M2: active_blocks.json, pending_tier2.json y findings.json (y los contadores del freno y
# de la reincidencia) se cambian SIEMPRE leyendo y escribiendo dentro del cerrojo de estado (`config.locked()`, un
# `flock` entre procesos, reentrante por hilo desde robustez). Antes `register_block`, la intención de un bloqueo de
# cuenta, `_add_pending`, el freno y lo que guardaba `intrusion.contain` leían y escribían sin él: a la vez que un
# `arx unblock` (con cerrojo, otro proceso) se perdía una de las dos escrituras (comprobado con dos procesos: de 40
# bloqueos nuevos quedaban 17 y volvían los levantados). Una cuenta quedaba cerrada por `usermod` sin registro y
# `arx unlock` decía «no había»; un C2 quedaba en el kernel sin registro. Las funciones que cambian estos ficheros
# toman el cerrojo ellas mismas; las de guardar también (por si alguien las llama sueltas), y una prueba estructural
# (tests/test_0112_estado_locks.py) exige que cada escritura relea dentro de su `with config.locked()`.
# Sin «compare-and-swap» por firma: todos los escritores de Arx (servicio, CLI, Telegram, consola) toman el mismo
# `flock`, así que no le quedaría nada que detectar; y para un escritor ajeno (alguien editando el JSON a mano) no
# hay una fusión correcta que hacer.
def _load_blocks() -> list[dict]:
    return config.read_json(_blocks_path(), [])


def _save_blocks(blocks: list[dict]) -> None:
    with config.locked():
        config.write_json(_blocks_path(), blocks, soft=True)


def _reverted_by_you(finding: dict) -> dict | None:
    """E5: ¿revertiste tú este mismo comportamiento (misma huella, gravedad no mayor)?"""
    from arx.ai import decisions
    from arx.ai import fingerprint as bfp
    try:
        return decisions.still_reverted(bfp.of(finding), finding.get("sev"))
    except Exception as _err:  # noqa: BLE001 - sin memoria legible se actúa como siempre
        vitals.swallowed("response._reverted_by_you", _err)
        return None


def _learned_exception(finding: dict) -> dict | None:
    """E6: ¿dijiste tú que este mismo comportamiento es normal (misma huella, gravedad no mayor, sin caducar)?"""
    from arx.ai import decisions
    from arx.ai import fingerprint as bfp
    if finding.get("kind") in decisions.NEVER_LEARN:
        return None
    try:
        return decisions.learned(bfp.of(finding), finding.get("sev"))
    except Exception as _err:  # noqa: BLE001 - sin memoria legible se actúa como siempre
        vitals.swallowed("response._learned_exception", _err)
        return None


def _bfp(finding: dict) -> str | None:
    from arx.ai import fingerprint as bfp
    try:
        return bfp.of(finding)
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response._bfp", _err)
        return None


def _note_reverted(blocks: list[dict], by: str) -> None:
    """E5: lo levantado por una persona queda en la memoria de decisiones, por su huella de comportamiento. Lo que
    suelta el propio operador IA no es una decisión tuya: no se anota."""
    from arx.ai import corpus, decisions
    if by == "ai":
        return
    seen = set()
    for b in blocks:
        h = b.get("bfp")
        if h and h not in seen:
            seen.add(h)
            decisions.record_reverted(h, by, detail=b.get("detail"), kind=b.get("kind"), sev=b.get("sev"))
            try:  # lo que el operador propuso o hizo contra este comportamiento era un falso positivo
                corpus.label_by_behavior(h, "fp", by=by)
            except Exception as _err:  # noqa: BLE001
                vitals.swallowed("response._note_reverted", _err)
                pass


# En pruebas (8 de diciembre, ataque real): un bot entró por SSH con una contraseña débil, dejó su programa en
# /var/tmp/.update-logs y persistencia en cron. Arx lo suspendió a los 38 s; a los 60 min la suspensión caducó, Arx
# escaló a «decide tú» y, sin nadie que decidiera, el bot volvió a correr. Lo que se suspende con señales claras
# de daño no se reanuda solo: queda retenido hasta que una persona decida (`arx undo` lo suelta; `arx authorize`, lo
# termina y guarda su programa). Un proceso parado no gasta nada, y mientras exista, el `pgrep` de su persistencia lo
# da por vivo y no lanza otro.
_HOLD_KINDS = {"fileless_exec", "cryptominer", "ptrace_attach", "reverse_shell", "attack_tool",
               "memory_access", "agent_hijack"}   # 0.1.2 · cobertura-kernel
_STRONG_HARM = ("static analysis flagged it", "its file was deleted while it runs",
                "started by a network service (webshell pattern)", "comes from a session the baseline does not know")
# Lo que es daño SIN mirar lo normal de este servidor (rc7, minuto cero): «una sesión que la base no conoce» depende de
# la base, y mientras se aprende diría eso de cualquier programa del administrador.
_UNIVERSAL_HARM = _STRONG_HARM[:3]
# Lo que se contiene solo aunque Arx no tenga `--enforce` (doctrina de rc7, decisión de Mauricio: «en casos de
# vulneración confirmada debe actuar sin aprobación humana»): no depende de lo aprendido y no deja dudas. Lo anómalo
# (un puerto, un ejecutable o un destino nuevos sin daño) sigue esperando a `--enforce`.
# 0.1.2 · cobertura-kernel (revisión 0.1.2, anexo 06): lo que se contiene, solo cuando es crítico (lo alto es una
# sesión de administración o algo que espera a tu palabra)
KERNEL_COVER_CONTAIN = frozenset({"uid_elevation", "gid_elevation", "memory_access", "agent_hijack", "disk_wipe",
                                  "data_destruction"})
UNEQUIVOCAL_KINDS = frozenset({"auth_bruteforce", "port_scan", "credential_guessed", "flood", "intel_ip",
                               "webshell_file", "ransomware", "c2_contact", "rootkit_process"})


def unequivocal(finding: dict) -> bool:
    """¿Es esto un ataque sin necesidad de saber qué es normal aquí? Entonces se contiene aunque no haya `--enforce` (y
    también mientras Arx aprende)."""
    kind, sev = finding.get("kind"), finding.get("sev")
    t = finding.get("target") if isinstance(finding.get("target"), dict) else {}
    if kind in UNEQUIVOCAL_KINDS:
        return True
    if kind in ("reverse_shell", "fileless_exec", "attack_tool"):
        return sev in ("high", "crit")
    if kind in KERNEL_COVER_CONTAIN:   # 0.1.2 · cobertura-kernel: crítico es sin justificación posible (escalada sin
        return sev == "crit"           # razón, la memoria de sshd, el agente de otro, un disco montado, un borrado masivo)
    if kind == "cryptominer":
        return not t.get("heuristic")   # por su nombre o su línea de órdenes; la CPU sola es una sospecha
    if kind in ("executables", "processes", "unexpected_exec"):
        universal = {tr(x) for x in _UNIVERSAL_HARM} | set(_UNIVERSAL_HARM)
        return sev in ("high", "crit") and any(h in universal for h in finding.get("harm") or [])
    return False


def _suspended_text(finding: dict, revert: dict, n: int) -> str:
    if _hold_worthy(finding, revert):   # con señales claras de daño no se reanuda solo: no prometer un SIGCONT
        return tr("process suspended ({n} pid): with clear signs of harm it stays suspended until someone decides "
                  "(arx undo releases it)", n=n)
    return tr("process suspended ({n} pid): automatic SIGCONT on expiry ({m} min)", n=n, m=DEFAULT_TTL_MIN)


def _hold_worthy(finding: dict, revert: dict) -> bool:
    """¿Esta suspensión se retiene al caducar? Solo un SIGSTOP de procesos concretos, y solo con señales fuertes."""
    if not isinstance(revert, dict) or revert.get("tool") != "sigstop":
        return False
    kind = finding.get("kind")
    if kind in _HOLD_KINDS:
        return not (finding.get("target") or {}).get("heuristic") and finding.get("sev") in ("high", "crit")
    if kind in ("executables", "processes"):
        harm = [str(h) for h in finding.get("harm") or []]
        strong = {tr(x) for x in _STRONG_HARM} | set(_STRONG_HARM)
        place = {tr("runs from a temporary directory"), tr("hidden path"), "runs from a temporary directory",
                 "hidden path"}
        return any(h in strong for h in harm) and (any(h in place for h in harm) or len(harm) >= 2)
    return False


def _intend_block(finding: dict, revert: dict) -> str | None:
    """R-N6 (0.1.2): lo que sobrevive a un reinicio sin caducar solo (una cuenta bloqueada) se anota en disco ANTES de
    hacerlo, y de forma estricta: si el disco no lo admite, no se hace. Así nunca queda una cuenta cerrada sin que Arx
    sepa cómo abrirla (la capa en memoria y su copia en /run mueren con un reinicio; el bloqueo de la cuenta, no).
    Devuelve la marca de la intención, que register_block(replaces=…) sustituye por el bloqueo hecho; None si no cupo.
    Desde 03-H8 es un caso de `_write_intent` (sin plazo: la cuenta espera a una persona)."""
    return _write_intent(finding, revert, None, None, None)


# ── write-ahead (revisión 0.1.2, 03-H8) ──────────────────────────────────────────────────────────────────────────
# «Actuar y luego anotar»: el kernel recibía la acción (nft, SIGSTOP, el congelador, un confinamiento con sus drop-ins
# en /etc/systemd, ufw, systemctl) y el registro iba después. Si el servicio moría entre las dos (OOM, el watchdog, un
# SIGKILL) o el registro no cabía, quedaba algo hecho que Arx no sabía deshacer: un proceso parado para siempre, un
# servicio sin red tras cada reinicio, un elemento en el kernel durante días sin que `arx unblock` lo encontrara.
# Ahora, para toda acción:
#   1. la intención se escribe ANTES, estricta: en disco o, si no cabe, en /run/arx (`config.write_json_or_run`);
#   2. se actúa;
#   3. el registro aplicado sustituye a la intención (register_block(replaces=…)); si la acción no se hizo, la intención
#      se retira; si algo lanza a mitad, la intención SE QUEDA (pudo hacerse) y la reconcilia `reconcile_intents`.
# Sin dónde escribir (disco lleno y /run tampoco) solo se hace lo que el kernel deshace solo: un elemento de un set de
# nft con plazo, y nunca sin plazo ni más largo que DEFAULT_TTL_MIN (si Arx lo olvida, caduca en una hora; si el ataque
# sigue, el barrido siguiente lo vuelve a ver). Lo demás (SIGSTOP, congelar, confinar, ufw, una cuenta) no se hace: no
# se deja nada sin dueño. Al arrancar y en cada vuelta, `reconcile_intents` mira las intenciones de procesos que ya no
# existen: lo que el kernel confirma se adopta, lo que no está se retira y lo que no se puede comprobar se adopta
# (deshacer lo que nunca se hizo no hace nada: `_apply_revert` da por deshecho lo que ya no estaba).
INTENT_STALE_S = 3600.0   # una intención de un proceso vivo más vieja que esto también se reconcilia


_own_births: dict[int, int | None] = {}


def _own_birth() -> int | None:
    """El nacimiento de este proceso (campo 22 de /proc/self/stat), leído una vez por pid (por si hace fork)."""
    pid = os.getpid()
    if pid not in _own_births:
        try:
            fd = os.open(f"/proc/{pid}/stat", os.O_RDONLY)
            try:
                raw = os.read(fd, 4096)
            finally:
                os.close(fd)
            _own_births[pid] = int(raw.rpartition(b")")[2].split()[19])
        except (OSError, IndexError, ValueError):
            _own_births[pid] = None
    return _own_births[pid]


# Revisión independiente (E, F, 7d): las intenciones eran entradas de active_blocks.json escritas con el cerrojo de
# estado y, con el disco lleno, en la capa de /run/arx/overlay. Un cerrojo ocupado (un `arx` parado con Ctrl+Z) se
# tomaba por «disco lleno» y no se actuaba; con el disco lleno la intención competía con las cachés por los 16 MiB de
# la capa; y una intención contaba como bloqueo vigente (revisión D). Ahora cada intención es un FICHERO SUELTO, creado
# con O_EXCL, sin cerrojo y fuera de la capa:
#   · /run/arx/intents/<marca>.json, siempre (tmpfs: sobrevive a la muerte del servicio, no a un reinicio);
#   · y, si la acción sobrevive a un reinicio (una cuenta, un confinamiento con sus drop-ins, una regla de ufw, un
#     paquete), también <estado>/intents/<marca>.json (verificación final N3: en disco, o al menos en /run).
# Cada uno de los dos sistemas de ficheros guarda una reserva (`.reserve`, posix_fallocate: 256 KiB en /run, 1 MiB en
# el disco de estado) que se suelta para escribir una intención cuando no cabe, y se repone en la vuelta siguiente.
# Una intención nunca cuenta como bloqueo: lo que evita que dos procesos actúen a la vez es la reserva por huella
# (revisión H, `_reserve_fp`).
_PERSISTENT_TOOLS = frozenset({"usermod", "confine", "ufw", "ufw_ip", "pkg_rollback"})


def _tool_of(revert) -> str | None:
    """La herramienta de una reversión, solo si es un nombre (texto). Revisión 0.1.2, 05-B P2: las tablas por herramienta
    (_NFT_ELEMENT, _PERSISTENT_TOOLS) son diccionarios y conjuntos; con un valor que no es texto en el registro (una
    lista, un objeto) la consulta lanzaba TypeError y cortaba el bucle que la hacía: en expire_blocks, los bloqueos ya
    retirados del registro que venían detrás se quedaban sin deshacer. Ahora es una herramienta desconocida, como
    cualquier otro nombre que Arx no conoce."""
    tool = revert.get("tool") if isinstance(revert, dict) else None
    return tool if isinstance(tool, str) else None
RESERVE_BYTES = {"run": 256 << 10, "disk": 1 << 20}


def _intent_dirs(revert=None) -> list:
    """Dónde va (o se busca) una intención: /run/arx/intents y, si sobrevive a un reinicio, el disco de estado."""
    out = []
    rd = config.run_dir()
    if rd is not None:
        out.append(rd / "intents")
    if revert is None or _tool_of(revert) in _PERSISTENT_TOOLS or rd is None:
        out.append(config.state_dir() / "intents")
    return out


def _reserve_path(d):
    return d.parent / ".reserve"


def ensure_reserves() -> None:
    """Repone las reservas (posix_fallocate: espacio de verdad, no un fichero disperso) si faltan."""
    if not hasattr(os, "posix_fallocate"):
        return
    rd = config.run_dir()
    for kind, base in (("run", rd), ("disk", config.state_dir())):
        if base is None:
            continue
        f = base / ".reserve"
        try:
            if f.exists() and f.stat().st_size >= RESERVE_BYTES[kind]:
                continue
            base.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(f, os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                os.posix_fallocate(fd, 0, RESERVE_BYTES[kind])
            finally:
                os.close(fd)
        except OSError:
            with contextlib.suppress(OSError):
                if f.exists() and f.stat().st_size < RESERVE_BYTES[kind]:
                    f.unlink()


def _write_excl(d, name: str, raw: bytes, durable: bool) -> bool:
    """Crea `d/name` con O_EXCL (nunca pisa otro), 0600 y sin seguir enlaces. Si no cabe, suelta la reserva de ese
    sistema de ficheros y lo intenta otra vez."""
    for attempt in (0, 1):
        try:
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(d / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                view = memoryview(raw)
                while view:
                    view = view[os.write(fd, view):]
                if durable:
                    os.fsync(fd)
            except BaseException:
                os.close(fd)
                with contextlib.suppress(OSError):
                    os.unlink(d / name)
                raise
            os.close(fd)
            if durable:
                config._fsync_dir(d)
            return True
        except OSError as e:
            if attempt or e.errno not in config.UNWRITABLE_ERRNOS:
                return False
            with contextlib.suppress(OSError):
                _reserve_path(d).unlink()   # la reserva existe para esto
    return False


def _write_intent(finding: dict, revert, ttl_min: int | None, decision: str | None, group: str | None) -> str | None:
    """Anota la intención (03-H8) en su fichero suelto. Devuelve su marca, o None si no cupo en ningún sitio."""
    token = secrets.token_hex(8)
    rec = _block_record(finding, revert, ttl_min, _now(), decision, group)
    rec.update(intent=token, intent_pid=os.getpid(), intent_boot=obstime._readings()[2])
    if (birth := _own_birth()) is not None:
        rec["intent_birth"] = birth
    raw = json.dumps(rec, ensure_ascii=False).encode("utf-8", "backslashreplace")
    dirs = _intent_dirs(revert)
    wrote = [_write_excl(d, f"{token}.json", raw, durable=not str(d).startswith(str(config.run_dir() or "\0")))
             for d in dirs]
    disk = config.state_dir() / "intents"
    if not any(wrote) and disk not in dirs:   # /run/arx no admite nada (no existe, sin sitio): el disco de estado
        wrote.append(_write_excl(disk, f"{token}.json", raw, durable=True))
    return token if any(wrote) else None


def _drop_intent(token: str) -> None:
    """La acción no se hizo (o ya está registrada): fuera su intención."""
    if not isinstance(token, str) or not re.fullmatch(r"[0-9a-f]{16}", token):
        return
    for d in _intent_dirs():
        with contextlib.suppress(OSError):
            os.unlink(d / f"{token}.json")


def _load_intents() -> list[dict]:
    """Las intenciones que hay (de los dos sitios, sin repetir): solo ficheros normales de este dueño."""
    out, seen = [], set()
    for d in _intent_dirs():
        try:
            names = sorted(os.listdir(d))
        except OSError:
            continue
        for name in names:
            if not re.fullmatch(r"[0-9a-f]{16}\.json", name) or name in seen:
                continue
            try:
                st = os.lstat(d / name)
                if not stat.S_ISREG(st.st_mode) or (hasattr(os, "geteuid") and st.st_uid != os.geteuid()):
                    continue
                with open(d / name, encoding="utf-8") as fh:
                    rec = json.loads(fh.read(1 << 20))
            except (OSError, ValueError):
                continue
            if isinstance(rec, dict) and rec.get("intent") == name[:-5]:
                seen.add(name)
                out.append(rec)
    return out


def _self_expiring(revert) -> bool:
    """¿Lo deshace el kernel solo? Un elemento de un set de nft de Arx (siempre lleva plazo: B104 y 03-H5)."""
    return _tool_of(revert) in _NFT_ELEMENT


_KEEP = object()


class _WriteAhead:
    """Una acción con su intención anotada antes (03-H8). Úsese con `with _write_ahead(...) as w:`."""

    def __init__(self, finding: dict, revert, ttl_min: int | None, decision: str | None, group: str | None):
        self.finding, self.revert, self.group = finding, revert, group
        self.ttl_min, self.decision = ttl_min, decision
        self.token = _write_intent(finding, revert, ttl_min, decision, group)
        self.recorded = self.token is not None
        self.degraded = False
        self.done = False
        if not self.recorded and _self_expiring(revert):
            # sin dónde anotarlo: solo con plazo, y corto (si se olvida, caduca solo)
            self.degraded = True
            self.ttl_min = DEFAULT_TTL_MIN if ttl_min is None else min(int(ttl_min), DEFAULT_TTL_MIN)
            self.decision = None

    @property
    def ok(self) -> bool:
        """¿Se puede actuar? Con la intención anotada, o si el kernel lo deshace solo."""
        return self.recorded or self.degraded

    @property
    def refusal(self) -> str:
        return tr("Arx could not write down what it was about to do (disk full, and /run too): it does not act "
                  "without a record, because nothing would undo it")

    @property
    def note(self) -> str:
        """Lo que se añade al texto de la acción si fue sin registro."""
        if not self.degraded:
            return ""
        return tr(" · with nowhere to write it down (disk and /run full): {n} min in the kernel, it expires on its own",
                  n=self.ttl_min)

    def commit(self, revert=None, ttl_min=_KEEP, decision=_KEEP, group=_KEEP, now=None) -> None:
        """Hecho: el registro aplicado, y fuera la intención."""
        rv = self.revert if revert is None else revert
        ttl = self.ttl_min if ttl_min is _KEEP or self.degraded else ttl_min
        dec = self.decision if decision is _KEEP or self.degraded else decision
        grp = self.group if group is _KEEP else group
        try:
            register_block(self.finding, rv, ttl_min=ttl, now=now, decision=dec, group=grp)
        except OSError:
            if self.recorded:
                raise   # la intención sigue en su sitio: la reconcilia reconcile_intents
            # sin registro posible (la CLI con el disco lleno): lo hecho caduca solo en el kernel
        if self.token:
            _drop_intent(self.token)
        self.done = True


class _write_ahead:
    """Contexto de una acción con write-ahead: intención antes, `w.commit(...)` después. Salir sin commit (la acción no
    se hizo, o se vuelve antes) retira la intención. Revisión D: si algo lanza a mitad, se COMPRUEBA en el momento si
    llegó a hacerse: hecho, se registra; no hecho, se retira; sin forma de saberlo, la intención se queda para
    `reconcile_intents` (sin contar como bloqueo)."""

    def __init__(self, finding: dict, revert, ttl_min: int | None = DEFAULT_TTL_MIN, decision: str | None = None,
                 group: str | None = None):
        self.args = (finding, revert, ttl_min, decision, group)

    def __enter__(self) -> _WriteAhead:
        self.w = _WriteAhead(*self.args)
        return self.w

    def __exit__(self, exc_type, exc, tb) -> bool:
        w = self.w
        if w.done or not w.token:
            return False
        if exc_type is None:
            _drop_intent(w.token)
            return False
        try:
            rec = {**_block_record(w.finding, w.revert, w.ttl_min, _now(), w.decision, w.group), "intent": w.token}
            applied, rv = _intent_applied(rec)
            if applied is True:
                w.commit(rv)
            elif applied is False:
                _drop_intent(w.token)
        except Exception as _err:  # noqa: BLE001 - comprobar nunca tapa la excepción de la acción
            vitals.swallowed("response._write_ahead.__exit__", _err)
            pass
        return False


# Revisión independiente (baja; mejor que matizar las notas): los SIGSTOP «en caliente» (el vigía de exec, el gate y
# el de ransomware paran al instante y el barrido registra después) también llevan su intención antes de la señal. Si
# el vigía muere antes de que el barrido lo registre, reconcile_intents la encuentra (proceso parado → bloqueo con su
# plazo; ya no está → fuera). Al registrarlo el barrido, o si el vigía lo suelta, la intención se retira (por pid y
# nacimiento, sin pasar marcas de un proceso a otro).
def hot_stop_intent(pid: int, birth: int | None, exe: str | None, why: str) -> str | None:
    """La intención de un SIGSTOP en caliente, en /run/arx/intents (unos 50 µs: es el instante de la decisión)."""
    if not isinstance(pid, int) or pid <= 1:
        return None
    exe = exe or procsig.exe_of(pid) or ""
    rv = {"tool": "sigstop", "exe": exe, "pids": [pid], "pid_only": True,
          **({"births": {str(pid): birth}} if isinstance(birth, int) else {})}
    try:
        return _write_intent({"kind": "hot_stop", "sev": "high", "detail": f"{why}: pid {pid} ({exe})",
                              "fp_key": f"hot_stop|{pid}|{birth}"}, rv, DEFAULT_TTL_MIN, None, None)
    except Exception as _err:  # noqa: BLE001 - anotar nunca impide parar
        vitals.swallowed("response.hot_stop_intent", _err)
        return None


def _stopped_of(rv) -> dict:
    """{pid: nacimiento o None} de lo que una reversión deja parado (una suspensión o un confinamiento)."""
    if not isinstance(rv, dict):
        return {}
    births = rv.get("births") if isinstance(rv.get("births"), dict) else {}
    pids = rv.get("pids") if rv.get("tool") == "sigstop" else rv.get("stopped") if rv.get("tool") == "confine" else []
    return {p: births.get(str(p)) for p in pids or [] if isinstance(p, int)}


def drop_stop_intents(stopped: dict) -> None:
    """Retira las intenciones de SIGSTOP en caliente de esos procesos (registrados ya, o soltados)."""
    if not stopped:
        return
    for it in _load_intents():
        rv = it.get("revert") if isinstance(it.get("revert"), dict) else {}
        if (it.get("kind") == "hot_stop" or str(it.get("fp_key") or "").startswith("hot_stop|")) \
                and rv.get("tool") == "sigstop":
            mine = _stopped_of(rv)
            if mine and all(p in stopped and (stopped[p] is None or b is None or stopped[p] == b)
                            for p, b in mine.items()):
                _drop_intent(it.get("intent"))


def register_block(finding: dict, revert: dict, ttl_min: int | None = DEFAULT_TTL_MIN, now=None,
                   decision: str | None = None, group: str | None = None, replaces: str | None = None) -> None:
    """`decision`="pending": un bloqueo sin plazo que espera a una persona (mantener, permanente, levantar); `group`
    junta los de una misma intrusión para decidirlos de una vez (botones del aviso). `replaces`: la intención anotada
    antes de actuar (_intend_block), que este registro sustituye."""
    now = now or _decision_now() or _now()
    rec = _block_record(finding, revert, ttl_min, now, decision, group)
    with config.locked():   # 03-H7: leer y escribir dentro, o un `arx unblock` a la vez se lo come
        blocks = _load_blocks()
        if replaces:
            blocks = [b for b in blocks if b.get("intent") != replaces]
        blocks.append(rec)
        _save_blocks(blocks)
    if replaces:
        _drop_intent(replaces)   # la intención es un fichero suelto (revisión E/F)
    if (st := _stopped_of(revert)):
        drop_stop_intents(st)    # lo que un vigía paró en caliente ya está registrado


def _obs_for(dt) -> dict | None:
    """La marca de tiempo observado de una hora de pared `dt` (04-M7: el plazo, además, en tiempo observado)."""
    if dt is None:
        return None
    t = dt.timestamp() if isinstance(dt, datetime) else float(dt)
    try:
        return obstime.mark_at(t)
    except Exception as _err:  # noqa: BLE001 - sin tiempo observado, la pared de siempre
        vitals.swallowed("response._obs_for", _err)
        return None


def _block_record(finding: dict, revert: dict, ttl_min: int | None, now, decision: str | None,
                  group: str | None) -> dict:
    rec = _block_record_wall(finding, revert, ttl_min, now, decision, group)
    for k, mk in (("expires_at", "exp_o"), ("native_until", "nat_o")):
        if rec.get(k) and (m := _obs_for(_parse_dt(rec[k]))) is not None:
            rec[mk] = m
    return rec


def _block_record_wall(finding: dict, revert: dict, ttl_min: int | None, now, decision: str | None,
                       group: str | None) -> dict:
    return (
        {
            **({"decision": decision} if decision in BLOCK_DECISIONS else {}),
            **({"group": str(group)[:80]} if group else {}),
            "fp": fingerprint(finding),
            **({"bfp": h} if (h := _bfp(finding)) else {}),
            **({"kind": finding["kind"]} if finding.get("kind") else {}),
            **({"sev": finding["sev"]} if finding.get("sev") else {}),
            "detail": finding.get("detail"),
            "revert": revert,
            **({"hold": True, "fp_key": finding.get("fp_key")} if _hold_worthy(finding, revert) else {}),
            **({"origin_of": finding["origin_of"]} if finding.get("origin_of") else {}),
            # la causa viaja con el bloqueo: levantarlo no depende de que su hallazgo siga en findings.json (piloto B)
            **({"cause": {"set": finding["set"], "item": str(finding["item"])}}
               if finding.get("set") and finding.get("item") is not None else {}),
            "applied_at": _iso(now),
            "expires_at": None if ttl_min is None else _iso(now + timedelta(minutes=ttl_min)),
            # 03-H5: hasta cuándo lo guarda el kernel por su cuenta (Arx lo renueva mientras siga vigente)
            **({"native_until": _iso(now + timedelta(minutes=LONG_NATIVE_MIN))}
               if ttl_min is None and _tool_of(revert) in _NFT_ELEMENT
               and revert.get("tool") != "nft_flood" else {}),
        }
    )


# ── reincidencia de orígenes de red y redes que atacan desde varias direcciones ──────────────────────────────────
def _strikes_path():
    return config.state_dir() / "net_strikes.json"


def _net_key(ip: str) -> str | None:
    """La red de una IP pública (/24 en IPv4, /64 en IPv6); None si no es pública."""
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return None
    if not a.is_global:
        return None
    return str(ipaddress.ip_network(f"{a}/{24 if a.version == 4 else 64}", strict=False))


def _fresh(entries: dict, t: float, span: float) -> dict:
    return {k: v for k, v in (entries or {}).items() if isinstance(v, dict) and t - float(v.get("last") or 0) < span}


def repeat_ttl(ip: str, now=None) -> int:
    """El plazo del próximo bloqueo de esta IP: cuantas más veces la bloqueó Arx en los últimos 30 días, más largo
    (1 h, 6 h, 24 h, 7 días)."""
    t = (now or _now()).timestamp()
    e = _fresh((config.read_json(_strikes_path(), {}) or {}).get("ip"), t, REPEAT_MEMORY_S).get(str(ip)) or {}
    return REPEAT_TTL_MIN[min(int(e.get("n") or 0), len(REPEAT_TTL_MIN) - 1)]


def slow_ttl(ip: str, now=None) -> int:
    """El plazo de un origen LENTO: empieza un peldaño más arriba que la escalera normal (6 h, 24 h, 7 días), porque a
    quien vuelve cada hora un bloqueo de 60 min no le hace nada, y cada vuelta tiene que costarle más que la anterior."""
    t = (now or _now()).timestamp()
    e = _fresh((config.read_json(_strikes_path(), {}) or {}).get("ip"), t, REPEAT_MEMORY_S).get(str(ip)) or {}
    return REPEAT_TTL_MIN[min(int(e.get("n") or 0) + 1, len(REPEAT_TTL_MIN) - 1)]


def _strike(ip: str, now) -> dict:
    """Anota un bloqueo más de esta IP; devuelve el estado podado ({"ip": …, "net": …})."""
    t = now.timestamp()
    with config.locked():   # 03-H7
        st = config.read_json(_strikes_path(), {}) or {}
        ips = _fresh(st.get("ip"), t, REPEAT_MEMORY_S)
        e = ips.pop(str(ip), None) or {"n": 0}
        ips[str(ip)] = {"n": int(e.get("n") or 0) + 1, "last": t,   # al final: lo más antiguo es lo que se poda
                        **({"lo": m} if (m := _obs_for(t)) else {})}
        st = {"ip": dict(list(ips.items())[-5000:]), "net": _fresh(st.get("net"), t, REPEAT_MEMORY_S)}
        config.write_json(_strikes_path(), st, soft=True)
    return st


def _known_origins() -> set:
    """IP desde las que alguien entró con éxito y la base lo conoce (`cuenta@IP`), y las de las sesiones de
    administración vistas en los últimos 15 min (ssh-peers.json: desde 03-H9, solo las de cuentas que administran):
    su red nunca se bloquea entera. Canónicas (03-H6)."""
    out = set()
    try:
        from arx.modules import baseline
        b = baseline.load() or {}
        for item in (b.get("sets") or {}).get("login_users") or []:
            origin = str(item).rpartition("@")[2]
            out.add(selfnet.canon(origin) or origin)
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response._known_origins", _err)
        pass
    for ip in (config.read_json(config.state_dir() / "ssh-peers.json", {}) or {}).keys():
        out.add(selfnet.canon(ip) or ip)
    return out


def _untouchable_reason(ip: str) -> str | None:
    """Por qué esta IP nunca recibe un bloqueo automático (selfnet o una sesión de administración), o None."""
    why = selfnet.untouchable(ip)
    if why:
        return tr("untouchable IP: {why}", why=why)
    if (selfnet.canon(ip) or ip) in _never_block_ips():
        return tr("untouchable IP (the host's own or with an active operator session)")
    return None


def _untouchable_peer(ip: str) -> str | None:
    """Lo mismo, dicho del otro extremo de un canal (una reverse shell, un C2)."""
    why = selfnet.untouchable(ip)
    if why:
        return tr("the peer is untouchable: {why}", why=why)
    if (selfnet.canon(ip) or ip) in _never_block_ips():
        return tr("the peer is untouchable (the host's own or an operator session)")
    return None


def _legit_source(ip: str) -> bool:
    """¿Lo tiene este host por legítimo (sus IP, sesiones de administración, pasarelas, accesos aprendidos y las redes
    de los servicios que lo usan)? Lo mismo que las vacunas consultan para no bloquear nunca a los de casa."""
    try:
        from arx.modules import vaccines
        ips, nets = vaccines._legit_sources()
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response._legit_source", _err)
        return False
    c = selfnet.canon(ip)
    if c is None:
        return False
    if c in {selfnet.canon(x) or x for x in ips}:
        return True
    a = ipaddress.ip_address(c)
    return any(a.version == n.version and a in n for n in nets)


def syn_only(finding: dict) -> bool:
    """¿Su única evidencia son paquetes SYN (que cualquiera manda con la IP de otro)? Un escaneo, o una vacuna vista
    solo en la pista de SYN. Eso se frena (conexiones nuevas) y nunca sale de este host (revisión D2/S7)."""
    t = finding.get("target") if isinstance(finding.get("target"), dict) else {}
    return finding.get("kind") == "port_scan" or (finding.get("kind") == "intel_ip" and bool(t.get("syn_only")))


# Quién completó conexiones ENTRANTES con este servidor (un SYN falsificado no completa ninguna), en memoria: lo anota
# cada barrido (note_inbound_peers). Revisión S6: lo que ya hablaba con el servidor antes de unos SYN sueltos (un proxy,
# un balanceador, un healthcheck) no se frena por ellos. Verificación S-N5/O-N3: no basta un GET, esperar diez minutos
# y escanear: hace falta tráfico SOSTENIDO (visto en barridos distintos a lo largo de al menos HANDSHAKE_BEFORE_S), y la
# última vista se renueva (un balanceador que sigue hablando no caduca a las 24 h de la primera).
INBOUND_MAX, INBOUND_KEEP_S, HANDSHAKE_BEFORE_S = 4096, 24 * 3600, 600
_COMPLETED = ("ESTABLISHED", "FIN_WAIT1", "FIN_WAIT2", "TIME_WAIT", "CLOSE_WAIT", "LAST_ACK", "CLOSING")
_inbound: dict[str, dict] = {}   # ip → {"first", "last", "sweeps"}


def _inbound_key(ip: str | None) -> str | None:
    """La clave de _inbound: la IPv4 tal cual; una IPv6, su /64 (verificación final D: un atacante tiene millones de
    direcciones en su /64 y con ellas vaciaba la memoria; un /64 es de un mismo sitio)."""
    c = selfnet.canon(ip)
    if c is None or ":" not in c:
        return c
    return str(ipaddress.ip_network(f"{c}/64", strict=False))


def _long_peer(e: dict) -> bool:
    """Trato largo: visto en al menos dos barridos a lo largo de al menos HANDSHAKE_BEFORE_S."""
    return int(e.get("sweeps") or 0) >= 2 and float(e.get("last") or 0) - float(e.get("first") or 0) >= HANDSHAKE_BEFORE_S


# 0.1.2 · lim-red (L2-9): los puertos PÚBLICOS del host, los que reciben conexiones completadas (un SYN falsificado no
# completa ninguna) desde redes distintas de Internet. Un escaneo, que solo tiene SYN, no corta lo nuevo hacia ellos: si
# alguien falsifica la IP de un visitante de la web, el visitante sigue entrando; el escáner no puede seguir mapeando lo
# que no es público. Por redes (/24, /48) y no por direcciones: mil IP de una misma red no lo hacen público.
PUBLIC_MIN_NETS, PUBLIC_KEEP_S, PUBLIC_PORTS_MAX, PUBLIC_NETS_MAX = 3, 7 * 24 * 3600, 128, 64
_public: dict[int, dict[str, float]] = {}   # puerto → {red: última vez}
# revisión #11: los puertos UDP públicos (un DNS, WireGuard, QUIC), aparte: un SYN falsificado con la IP de un par de
# WireGuard cortaba su UDP. Y los puertos que publica Docker llegan con DNAT: en FORWARD `tcp dport` es ya el del
# contenedor; las reglas miran `ct original proto-dst` y lo público se aprende también de conntrack (flujos asegurados
# con DNAT o hacia un puerto UDP en escucha), cada PUBLIC_CT_EVERY_S y acotado
_public_udp: dict[int, dict[str, float]] = {}
PUBLIC_CT_EVERY_S, PUBLIC_CT_MAX = 600, 50000
_public_ct = {"at": 0.0}


def _public_net(ip) -> str | None:
    c = selfnet.canon(ip)
    if c is None:
        return None
    a = ipaddress.ip_address(c)
    if not a.is_global:
        return None   # lo interno no hace público un puerto (una base de datos de la red privada)
    return str(ipaddress.ip_network(f"{c}/{24 if a.version == 4 else 48}", strict=False))


def _note_public(port: int, ip, now: float, udp: bool = False) -> None:
    net = _public_net(ip)
    if net is None or not isinstance(port, int) or not 0 < port < 65536:
        return
    memory = _public_udp if udp else _public
    nets = memory.get(port)
    if nets is None:
        if len(memory) >= PUBLIC_PORTS_MAX:
            return
        nets = memory[port] = {}
    if net in nets or len(nets) < PUBLIC_NETS_MAX:
        nets[net] = now


def note_public_conntrack(now: float | None = None, flows=None, udp_listening=None) -> int:
    """Lo público que solo conntrack ve: un puerto publicado por Docker (DNAT: la respuesta sale de otra dirección
    que el destino original) con flujos ASEGURADOS (un SYN o un UDP falsificados no aseguran nada: hace falta la
    respuesta y otro paquete de vuelta), y los puertos UDP en escucha que contestan a Internet."""
    from arx.modules import ctdump
    now = time.time() if now is None else now
    if flows is None:
        if now - _public_ct["at"] < PUBLIC_CT_EVERY_S:
            return 0
        _public_ct["at"] = now
        flows = ctdump.flows(limit=PUBLIC_CT_MAX)
    if udp_listening is None:
        try:
            udp_listening = {int(str(p.get("local") or "").rsplit(":", 1)[-1]) for p in recon.collect_ports()
                             if str(p.get("proto") or "").startswith("udp")
                             and str(p.get("local") or "").rsplit(":", 1)[-1].isdigit()}
        except Exception:  # noqa: BLE001
            udp_listening = set()
    n = 0
    for f in flows or ():
        if not f.get("assured") or f.get("proto") not in ("tcp", "udp"):
            continue
        dnat = f.get("rsrc") and f.get("rsrc") != f.get("dst")
        udp = f["proto"] == "udp"
        if dnat or (udp and f.get("dport") in udp_listening):
            _note_public(f.get("dport"), f.get("src"), now, udp=udp)
            n += 1
    return n


def _configured_ports(cfg: dict | None) -> set:
    out = set()
    for p in ((cfg or {}).get("public_ports") or [])[:256] if isinstance((cfg or {}).get("public_ports"), list) else []:
        try:
            p = int(p)
        except (TypeError, ValueError):
            continue
        if 0 < p < 65536:
            out.add(p)
    return out


def public_ports(cfg: dict | None = None, now: float | None = None, udp: bool = False) -> list[int]:
    """Los puertos públicos (TCP o, `udp`, UDP): los configurados (`public_ports`, valen para los dos) y los que
    recibieron conexiones completadas (o flujos asegurados) desde al menos PUBLIC_MIN_NETS redes de Internet en la
    última semana."""
    now = time.time() if now is None else now
    out = _configured_ports(cfg)
    for port, nets in list((_public_udp if udp else _public).items()):
        if sum(1 for t in nets.values() if now - float(t) <= PUBLIC_KEEP_S) >= PUBLIC_MIN_NETS:
            out.add(port)
    return sorted(out)


_public_synced = {"ports": None, "epoch": None}


def sync_public_ports(cfg: dict | None = None) -> bool:
    """Lleva `public_ports` a los sets del núcleo (pub_ports, pub_udp; solo si cambió o la tabla se recreó). Solo
    donde ya existe el set de escaneo: no crea nada en un host que nunca frenó un escaneo."""
    ports = (public_ports(cfg), public_ports(cfg, udp=True))
    if _public_synced["ports"] == ports and _public_synced["epoch"] == _tracking["epoch"]:
        return _public_synced.get("ok", True)
    listing = _table_listing()
    if not listing or "set pub_ports " not in listing:
        # sin el set no hay nada que llevar: no se vuelve a listar la tabla hasta que cambie algo (los puertos, la tabla
        # o el set de escaneo, que pone `ports` a None al crearse); en reposo, ningún proceso de más por barrido
        _public_synced.update(ports=ports, epoch=_tracking["epoch"], ok=False)
        return False
    script = ""
    for name, got in zip(("pub_ports", "pub_udp"), ports):
        if f"set {name} " not in listing:
            continue
        script += f"flush set inet arx {name}\n" + \
            (f"add element inet arx {name} {{ {', '.join(str(p) for p in got)} }}\n" if got else "")
    try:
        r = subprocess.run(["nft", "-f", "-"], input=script, capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return False
    if r.returncode == 0:
        _public_synced.update(ports=ports, epoch=_tracking["epoch"], ok=True)
    return r.returncode == 0


def note_inbound_peers(now: float | None = None) -> int:
    """Anota las IP con conexiones entrantes ya completadas a un puerto en escucha (la primera vez que se ven). Con el
    reloj monotónico (04-M7): es memoria de este proceso, y con la pared un salto entre dos vistas de segundos hacía
    pasar por «trato largo» a quien acababa de llegar (y un escaneo suyo dejaba de frenarse)."""
    now = time.monotonic() if now is None else now
    try:
        listening = {int(str(p.get("local") or "").rsplit(":", 1)[-1]) for p in recon.collect_ports()
                     if str(p.get("proto") or "").startswith("tcp")
                     and str(p.get("local") or "").rsplit(":", 1)[-1].isdigit()}
        conns = recon.collect_connections()
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response.note_inbound_peers", _err)
        return 0
    n = 0
    seen = set()
    for c in conns:
        if c.get("state") in _COMPLETED and c.get("local_port") in listening:
            _note_public(c.get("local_port"), c.get("remote_ip"), now)   # L2-9
            key = _inbound_key(c.get("remote_ip"))
            if not key or key in seen:
                continue
            seen.add(key)
            e = _inbound.pop(key, None) or {"first": now, "last": now, "sweeps": 0}
            e["last"], e["sweeps"] = now, int(e.get("sweeps") or 0) + 1   # una vista por barrido
            _inbound[key] = e
            n += 1
    try:
        note_public_conntrack(now)   # revisión #11: lo publicado por Docker y lo UDP
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response.note_inbound_peers", _err)
        pass
    for key in [k for k, e in _inbound.items() if now - float(e.get("last") or 0) > INBOUND_KEEP_S]:
        _inbound.pop(key, None)
    if len(_inbound) > INBOUND_MAX:
        # verificación final D: se desaloja antes lo que tiene menos barridos (lo que acaba de aparecer), y lo de trato
        # largo solo si no queda otra cosa; antes, por orden de llegada, una avalancha de un barrido echaba al
        # balanceador legítimo
        order = sorted(_inbound.items(), key=lambda kv: (_long_peer(kv[1]), int(kv[1].get("sweeps") or 0),
                                                         float(kv[1].get("last") or 0)))
        for key, _e in order[:len(_inbound) - INBOUND_MAX]:
            _inbound.pop(key, None)
    return n


# 0.1.2 · lim-red (L2-8): la memoria de pares entrantes y la de puertos públicos vivían solo en RAM; tras reiniciar
# Arx (una actualización, un reinicio del servidor) un balanceador que hablaba con él desde hacía semanas volvía a ser
# un desconocido diez minutos, y los puertos públicos se perdían. Se guardan en disco (escritura atómica, 0600, con las
# mismas cotas que en RAM) cada pocos minutos y al parar, y al arrancar se recargan validando cada campo: lo que viene
# con forma rara o caducado no se carga. Solo exime lo mismo que en RAM (trato largo: barridos y tiempo).
NET_MEMORY_EVERY_S = 300
_net_memory = {"saved": 0.0}


def _net_memory_path():
    return config.state_dir() / "netmemory.json"


def save_net_memory(now: float | None = None, force: bool = True) -> bool:
    now = time.time() if now is None else now
    if not force and now - _net_memory["saved"] < NET_MEMORY_EVERY_S:
        return False
    inbound = sorted(_inbound.items(), key=lambda kv: (_long_peer(kv[1]), float(kv[1].get("last") or 0)),
                     reverse=True)[:INBOUND_MAX]
    public = {str(p): dict(sorted(nets.items(), key=lambda kv: -float(kv[1]))[:PUBLIC_NETS_MAX])
              for p, nets in list(_public.items())[:PUBLIC_PORTS_MAX]}
    ok = config.write_json(_net_memory_path(), {"v": 1, "at": now, "inbound": dict(inbound), "public": public},
                           soft=True)
    _net_memory["saved"] = now
    return bool(ok) if ok is not None else True


def load_net_memory(now: float | None = None) -> int:
    """Recarga lo guardado (validado). Devuelve cuántas entradas se cargaron."""
    now = time.time() if now is None else now
    data = config.read_json(_net_memory_path(), {}) or {}
    if not isinstance(data, dict):
        return 0
    n = 0
    for key, e in list((data.get("inbound") or {}).items())[:INBOUND_MAX] if isinstance(data.get("inbound"), dict) \
            else []:
        if not isinstance(e, dict) or _inbound_key(str(key).split("/")[0]) != key:
            continue
        try:
            first, last, sweeps = float(e["first"]), float(e["last"]), int(e["sweeps"])
        except (KeyError, TypeError, ValueError):
            continue
        if not (0 < first <= last <= now + 60) or now - last > INBOUND_KEEP_S or not 0 < sweeps < 10 ** 7:
            continue
        cur = _inbound.get(key)
        _inbound[key] = {"first": min(first, float(cur["first"])) if cur else first,
                         "last": max(last, float(cur["last"])) if cur else last,
                         "sweeps": max(sweeps, int(cur["sweeps"])) if cur else sweeps}
        n += 1
    for port, nets in list((data.get("public") or {}).items())[:PUBLIC_PORTS_MAX] \
            if isinstance(data.get("public"), dict) else []:
        try:
            port = int(port)
        except (TypeError, ValueError):
            continue
        if not 0 < port < 65536 or not isinstance(nets, dict):
            continue
        for net, t in list(nets.items())[:PUBLIC_NETS_MAX]:
            try:
                ok_net = str(ipaddress.ip_network(str(net), strict=True)) == net and "/" in net
                t = float(t)
            except (TypeError, ValueError):
                continue
            if ok_net and 0 < t <= now + 60 and now - t <= PUBLIC_KEEP_S:
                _public.setdefault(port, {})[net] = max(t, float(_public.get(port, {}).get(net, 0)))
                n += 1
    return n


def _handshaked_before(ip: str, now: float | None = None) -> bool:
    """¿Tráfico SOSTENIDO desde esa IP antes de estos SYN? Vista en al menos dos barridos, a lo largo de al menos
    HANDSHAKE_BEFORE_S, y la primera hace más de eso."""
    e = _inbound.get(_inbound_key(ip) or ip)
    now = time.monotonic() if now is None else now
    if not e:
        return False
    return _long_peer(e) and float(e.get("first") or now) <= now - HANDSHAKE_BEFORE_S


def _load_balancer(ip: str, cfg: dict | None) -> bool:
    """¿Está en una de las redes de balanceadores o proxies que configuraste (`load_balancers`: lista de redes)?"""
    nets = (cfg or {}).get("load_balancers") or []
    c = selfnet.canon(ip)
    if c is None or not isinstance(nets, list):
        return False
    a = ipaddress.ip_address(c)
    for n in nets[:256]:
        try:
            net = ipaddress.ip_network(str(n), strict=False)
        except ValueError:
            continue
        if a.version == net.version and a in net:
            return True
    return False


def _baseline_origins() -> set[str]:
    """Solo las IP de los `cuenta@IP` de la base SELLADA: sin las sesiones vivas de ssh-peers (una sesión abierta por un
    atacante con una credencial débil no lo convierte en alguien que este servidor conoce). Para la regla del lento."""
    out = set()
    try:
        from arx.modules import baseline
        b = baseline.load() or {}
        if (b.get("meta") or {}).get("sealed"):
            for item in (b.get("sets") or {}).get("login_users") or []:
                out.add(str(item).rpartition("@")[2])
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response._baseline_origins", _err)
        pass
    return out


def _net_protected(net: str, cfg: dict | None) -> str | None:
    n = ipaddress.ip_network(net)

    def inside(x) -> bool:
        try:
            return ipaddress.ip_address(str(x)) in n
        except ValueError:
            try:
                return ipaddress.ip_network(str(x), strict=False).overlaps(n)
            except ValueError:
                return False

    if any(inside(ip) for ip in _never_block_ips()):
        return tr("an address of this host, of the operator or one Arx itself needs is in it")
    if any(inside(x) for x in _out_of_bounds(cfg if cfg is not None else config.load_config())):
        return tr("it is marked out-of-bounds")
    if any(inside(ip) for ip in _known_origins()):
        return tr("someone this server knows logged in from it")
    return None


def _net_offender(ip: str, now, cfg: dict | None, st: dict) -> str | None:
    """Con NET_AGG_MIN direcciones de la misma red bloqueadas en 24 h, se bloquea la red entera (nftables)."""
    net = _net_key(ip)
    if not net or not _nft_available():
        return None
    t = now.timestamp()
    members = sorted(k for k, v in (st.get("ip") or {}).items()
                     if t - float(v.get("last") or 0) < NET_AGG_WINDOW_S and _net_key(k) == net)
    if len(members) < NET_AGG_MIN:
        return None
    if any(isinstance(b.get("revert"), dict) and b["revert"].get("tool") == "nft_net" and b["revert"].get("net") == net
           and not ((exp := _parse_dt(b.get("expires_at"))) and exp <= now) for b in _load_blocks()):
        return None
    reason = _net_protected(net, cfg)
    if reason:
        return tr("its network {net} is not blocked as a whole: {reason}", net=net, reason=reason)
    e = (st.get("net") or {}).get(net) or {}
    ttl = NET_TTL_MIN[min(int(e.get("n") or 0), len(NET_TTL_MIN) - 1)]
    if not _nft_setup_net():
        return None
    f = {"kind": "auth_bruteforce", "sev": "high", "target": {"net": net, "ips": members[:16]},
         "fp_key": f"net_offender|{net}",
         "detail": tr("network {net}: {n} addresses attacking in 24 h ({ips})", net=net, n=len(members),
                      ips=", ".join(members[:6]))}
    with _write_ahead(f, {"tool": "nft_net", "net": net}, ttl) as w:   # 03-H8: anotado antes de tocar el kernel
        ttl = w.ttl_min
        r = _nft_put_rv({"tool": "nft_net", "net": net}, ttl)
        if r.returncode != 0:
            return tr("its network {net} could not be blocked ({v})", net=net, v=r.stderr.strip()[:48])
        w.commit(now=now)
    with config.locked():   # 03-H7: lo de ahora, no lo que se leyó antes del bloqueo
        cur = config.read_json(_strikes_path(), {}) or {}
        nets = cur.setdefault("net", {})
        nets[net] = {"n": int((nets.get(net) or e).get("n") or 0) + 1, "last": t,
                     **({"lo": m} if (m := _obs_for(t)) else {})}
        config.write_json(_strikes_path(), cur, soft=True)
    record({"kind": "net_blocked", "sev": "high", "detail": f["detail"], "net": net, "ttl_min": ttl})
    return tr("its whole network {net} blocked too: {n} addresses in 24 h ({d})", net=net, n=len(members),
              d=_span_text(ttl))


def _span_text(minutes: int) -> str:
    if minutes >= 1440:
        return tr("{n} day(s)", n=minutes // 1440)
    if minutes >= 60:
        return tr("{n} h", n=minutes // 60)
    return tr("{n} min", n=minutes)


def _net_block(finding: dict, cfg: dict | None, now, ttl_min: int | None) -> tuple[str, dict | None]:
    """Bloquea un origen de red con el plazo que le toca por reincidencia, y su red si ataca desde varias direcciones."""
    ip = str((finding.get("target") or {}).get("ip") or "")
    if finding.get("kind") not in ESCALATE_KINDS or syn_only(finding):
        return _execute_tier1(finding, cfg, ttl_min=DEFAULT_TTL_MIN)
    if (finding.get("target") or {}).get("web_log"):
        # verificación final (nuevo 3): lo que sale de un registro que la cuenta web puede escribir lo puede inventar un
        # webshell con la IP de un visitante conectado: plazo fijo, sin reincidencia y sin bloquear su red
        return _execute_tier1(finding, cfg, ttl_min=DEFAULT_TTL_MIN)
    if (finding.get("target") or {}).get("slow") and ttl_min:
        ttl_min = max(int(ttl_min), slow_ttl(ip, now))   # B105: a quien prueba cada hora, 60 min no le hacen nada
    status, revert = _execute_tier1(finding, cfg, ttl_min=ttl_min)
    if revert and ip and not revert.get("existing"):   # 07-#7: lo que ya estaba bloqueado no es reincidencia
        st = _strike(ip, now)
        if (net := _net_offender(ip, now, cfg, st)):
            status += f" · {net}"
    return status, revert


_LEGACY_REVERT = re.compile(r"^ufw delete deny (\d{1,5})/(tcp|udp)$")


_UNIT_NAME_RE = re.compile(r"^[A-Za-z0-9@_.:\\-]{1,200}\.(?:scope|service|slice)$")
THROTTLE_QUOTA = "20%"   # lo que le queda al origen de una inundación: lento, pero sigue funcionando
THROTTLE_TTL_MIN = 30


def _revert_argv(revert) -> list[str] | None:
    """Comando de reversión validado. Solo formas conocidas: nunca se ejecuta texto libre."""
    if isinstance(revert, dict) and revert.get("tool") == "cpuquota":
        unit = str(revert.get("unit") or "")
        return ["systemctl", "set-property", "--runtime", unit, "CPUQuota="] if _UNIT_NAME_RE.match(unit) else None
    if isinstance(revert, dict) and revert.get("tool") == "ufw":
        port, proto = revert.get("port"), revert.get("proto")
        if isinstance(port, int) and 0 < port < 65536 and proto in ("tcp", "udp"):
            return ["ufw", "delete", "deny", f"{port}/{proto}"]
        return None
    if _tool_of(revert) in _NFT_ELEMENT:
        # 03-H13: el mismo elemento que se puso, de la misma función estricta (sin texto libre ni zona IPv6)
        try:
            name, element = _element_of(revert)
        except ValueError:
            return None
        return ["nft", "delete", "element", "inet", "arx", name, f"{{ {element} }}"]
    if isinstance(revert, dict) and revert.get("tool") == "ufw_ip":
        try:
            ip = _ip_of(revert)
        except ValueError:
            return None
        return ["ufw", "delete", "deny", "from", str(ip)]
    if isinstance(revert, dict) and revert.get("tool") == "nft_exfil":
        h = revert.get("handle")
        return ["nft", "delete", "rule", "inet", "arx", "exfil", "handle", str(h)] \
            if isinstance(h, int) and h > 0 else None
    if isinstance(revert, str):  # formato antiguo (texto): solo si encaja exactamente
        m = _LEGACY_REVERT.match(revert)
        if m:
            return ["ufw", "delete", "deny", f"{m.group(1)}/{m.group(2)}"]
    return None


def _pids_for_exe(exe: str, births: dict | None = None) -> list[int]:
    """PIDs cuyo ejecutable REAL (readlink de /proc/<pid>/exe) es `exe`.

    Jamás se empareja por nombre de proceso: dos binarios distintos pueden llamarse
    igual y el nombre lo pone el propio programa.

    Con `births`, se rellena con el nacimiento de cada uno leído EN LA MISMA pasada (antes y después de su ejecutable, y han de
    coincidir): quien señala luego a un intérprete (python, sh, nc: otro proceso igual puede heredar el número) lo hace por
    (nacimiento + ejecutable), no por el ejecutable a secas. Sin nacimiento legible, no está en la lista.
    """
    out = []
    try:
        entries = os.listdir("/proc")
    except OSError:
        return out
    for name in entries:
        if not name.isdigit():
            continue
        pid = int(name)
        try:
            before = procsig.birth_of(pid) if births is not None else None
            # un dropper que se borra a sí mismo sigue vivo con exe "ruta (deleted)"; uno cuyo hilo principal terminó
            # (pthread_exit) se ve por sus hilos vivos (procsig.exe_of)
            if procsig.exe_of(pid) != exe:
                continue
            if _in_container(pid):
                continue  # W2: la misma ruta dentro de un contenedor es OTRO fichero; un hallazgo del host no lo toca
            if births is not None:
                if before is None or procsig.birth_of(pid) != before:
                    continue  # no se pudo leer, o el número cambió de dueño a mitad de la lectura
                births[pid] = before
            out.append(pid)
        except OSError:
            continue  # murió entre listado y lectura, o sin permiso
    return out


def _strong_harm(finding: dict) -> bool:
    strong = {tr(x) for x in _STRONG_HARM} | set(_STRONG_HARM)
    return any(str(h) in strong for h in finding.get("harm") or [])


def _packaged(exe: str) -> bool:
    """¿Lo trae un paquete instalado? (Ante la duda, sí: no suspender lo que podría ser del sistema.)"""
    try:
        from arx.modules import provenance
        return provenance.package_of(exe) is not None
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response._packaged", _err)
        return True


def _given_pids(target: dict, exe: str, births: dict) -> list[int] | None:
    """03-H12: los procesos concretos que trae el hallazgo (`pids`/`pid`, con su nacimiento si lo trae), los que
    siguen siendo ESE programa; None si el hallazgo no trae ninguno. `births` se rellena con lo que se sabe."""
    raw = [p for p in (target.get("pids") or []) if isinstance(p, int) and not isinstance(p, bool) and p > 1]
    if isinstance(target.get("pid"), int) and not isinstance(target.get("pid"), bool) and target["pid"] > 1 \
            and target["pid"] not in raw:
        raw.append(target["pid"])
    if not raw:
        return None
    known = target.get("births") if isinstance(target.get("births"), dict) else {}
    out = []
    for pid in raw:
        b = known.get(str(pid))
        if not isinstance(b, int) and pid == target.get("pid") and isinstance(target.get("start"), int):
            b = target["start"]
        if not isinstance(b, int):   # sin nacimiento: el de ahora, si sigue siendo ese programa
            b = procsig.birth_of(pid)
            if b is None or procsig.exe_of(pid) != exe:
                continue
        births[pid] = b
        out.append(pid)
    return out


def _identity_of(exe: str, births: dict, pid: int) -> dict:
    """Lo que se sabe de un proceso enumerado por ejecutable: el ejecutable y, si se leyó, su nacimiento."""
    return {"exe": exe, **({"birth": births[pid]} if births.get(pid) is not None else {})}


def _births_json(births: dict, pids) -> dict:
    return {str(pid): births[pid] for pid in pids if births.get(pid) is not None}


_GONE_RE = re.compile(r"No such file or directory|does not exist|non-existent|Could not find", re.I)


UFW_COMMENT = "arx"


def _revert_exfil(revert: dict) -> str | None:
    """Revisión G: el límite de exfiltración se quita por su comentario (validado: el de ESE servicio), no por un
    handle guardado (que falta si se adoptó tras morir Arx, y cambia si la cadena se rehace). Si la regla ya no está,
    está deshecho."""
    from arx.modules import exfil
    path = str(revert.get("path") or "")
    h = None
    if exfil._PATH_RE.match(path) and revert.get("tag") == exfil.tag_of(path):
        h = exfil.find_handle(revert["tag"])
        if h is None:
            return None   # revisión N6: no se pudo leer la cadena: sigue en vigor y se reintenta
        if h is False:
            return tr("the limit was no longer in the kernel")
    elif isinstance(revert.get("handle"), int) and revert["handle"] > 0:
        h = revert["handle"]   # una versión anterior sin comentario: el handle que guardó
    if h is None:
        return None
    argv = ["nft", "delete", "rule", "inet", "arx", exfil.CHAIN, "handle", str(int(h))]
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0 and not _GONE_RE.search(r.stderr or ""):
        return None
    return " ".join(argv)


def _ufw_has_rule(rv: dict) -> bool | None:
    """¿Está la regla de ufw de esta reversión? (`ufw status`; None si no se puede preguntar)."""
    if not shutil.which("ufw"):
        return None
    try:
        out = subprocess.run(["ufw", "status"], capture_output=True, text=True, timeout=15).stdout or ""
    except (OSError, subprocess.TimeoutExpired):
        return None
    mine = rv.get("comment") is not None   # revisión N1: un registro nuevo solo cuenta su regla, la del comentario «arx»

    def ours(ln: str) -> bool:
        return not mine or re.search(rf"#\s*{re.escape(UFW_COMMENT)}\s*$", ln) is not None
    if rv.get("tool") == "ufw_ip":
        try:
            ip = str(_strict_ip(rv.get("ip")))
        except ValueError:
            return False
        return any("DENY" in ln and re.search(rf"(?:^|\s){re.escape(ip)}(?:\s|$)", ln) and ours(ln)
                   for ln in out.splitlines())
    port, proto = rv.get("port"), rv.get("proto")
    return any("DENY" in ln and ln.split()[0] == f"{port}/{proto}" and ours(ln) for ln in out.splitlines() if ln.split())


def _apply_revert(revert) -> str | None:
    """Ejecuta una reversión y la describe. Solo formas conocidas: nunca texto libre. None si NO se pudo deshacer:
    sigue en vigor y se dice (antes se daba por levantado aunque la orden fallara, y el registro y el núcleo
    dejaban de coincidir). Lo que ya no estaba (caducó, un flush) cuenta como deshecho."""
    if isinstance(revert, dict) and revert.get("tool") == "nft_exfil":
        return _revert_exfil(revert)
    argv = _revert_argv(revert)
    if argv and isinstance(revert, dict) and revert.get("tool") in ("ufw", "ufw_ip"):
        # revisión 7d y N1: las reglas de Arx llevan el comentario «arx». Un registro nuevo (que lo dice) se quita SOLO
        # con el comentario: sin él, `ufw delete` quitaría también la regla igual del administrador. Uno de una versión
        # anterior (sin comentario) se quita como se puso. ufw sale con 0 y «Could not delete non-existent rule» si no
        # estaba: eso es «ya no está», no «quitada».
        if revert.get("comment") is not None:
            if revert.get("comment") != UFW_COMMENT:
                return None
            argv = argv + ["comment", UFW_COMMENT]
        try:
            r = subprocess.run(argv, capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            return None
        said = (getattr(r, "stdout", "") or "") + (getattr(r, "stderr", "") or "")
        if _UFW_GONE.search(said) or _GONE_RE.search(said):
            return tr("the ufw rule was no longer there")
        return " ".join(argv) if getattr(r, "returncode", 1) == 0 else None
    if argv:
        try:
            r = subprocess.run(argv, capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            return None   # la herramienta no responde: sigue en vigor
        if getattr(r, "returncode", 0) != 0 and not _GONE_RE.search(getattr(r, "stderr", "") or ""):
            return None
        return " ".join(argv)
    if isinstance(revert, dict) and revert.get("tool") == "sigstop":
        pids, exe = revert.get("pids"), revert.get("exe")
        if not (isinstance(exe, str) and exe.startswith("/") and isinstance(pids, list)
                and all(isinstance(p, int) and p > 1 for p in pids)):
            return None
        births = revert.get("births") if isinstance(revert.get("births"), dict) else {}
        _brake_thaw(pids)   # primero fuera del freno del núcleo (lo confirma el gate), después SIGCONT
        # 03-H10: fuera del congelador y de vuelta a su cgroup de origen (o terminado, si ese ya no existe)
        ended = _release_cells(revert) if revert.get("frozen") else set()
        done = 0
        for pid in pids:
            if pid in ended:
                continue
            start = births.get(str(pid))
            # con nacimiento, el mismo proceso aunque haya cambiado de programa (B52); sin él (anti reutilización de
            # PID), solo si sigue siendo el mismo binario. Y por pidfd: lo que muera entre medias no recibe nada
            done += _signal(pid, signal.SIGCONT, **({"birth": start} if isinstance(start, int) else {"exe": exe}))
        gone = tr("{n} ended: their service or session no longer exists", n=len(ended))
        if ended and all(p in ended for p in pids):   # verificación final (N4): la causa, no «SIGCONT a 0»
            return f"{exe}: {gone}"
        return tr("SIGCONT to {done} process(es) of {exe}", done=done, exe=exe) + (f" · {gone}" if ended else "")
    if isinstance(revert, dict) and revert.get("tool") == "confine":
        return _release_confinement(revert)
    if isinstance(revert, dict) and revert.get("tool") == "ctr_freeze":
        cg = str(revert.get("cgroup") or "")
        return (tr("container {cid} thawed", cid=str(revert.get("cid") or "?")[:12])
                if _freeze_container(cg, False) else None)
    if isinstance(revert, dict) and revert.get("tool") == "pkg_rollback":   # C1: deshacer una actualización
        from arx.modules import vulns
        return vulns.rollback(revert)
    if isinstance(revert, dict) and revert.get("tool") == "usermod":
        import pwd

        user, uid = revert.get("user"), revert.get("uid")
        expire = str(revert.get("expire") or "")
        if not (isinstance(user, str) and _USERNAME_RE.fullmatch(user) and isinstance(uid, int)
                and (expire == "" or expire.isdigit())):
            return None
        try:
            # anti recreación de cuenta: solo se desbloquea si sigue siendo el mismo uid
            if pwd.getpwnam(user).pw_uid != uid:
                return tr("account '{user}' was recreated with another uid: not unlocked",
                          user=user)
        except KeyError:
            return tr("account '{user}' no longer exists: nothing to unlock", user=user)
        # se restaura el estado PREVIO: una cuenta que el admin ya tenía bloqueada sigue así
        argv = ["usermod", "-e", expire, user]
        if not revert.get("was_locked"):
            argv.insert(1, "-U")
        try:
            note_own_write(shutil.which("usermod") or "usermod")
            r = subprocess.run(argv, capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            return tr("could not restore account '{user}': usermod did not respond", user=user)
        if r.returncode != 0:
            return tr("could not restore account '{user}' ({v})",
                      user=user, v=r.stderr.strip()[:60])
        if revert.get("samba") and not _samba_enable(user):
            return tr("account '{user}' restored, but its Samba access could not be enabled again: smbpasswd -e "
                      "{user}", user=user)
        return tr("{argv} (previous account state restored)", argv=' '.join(argv)) + \
            (tr(" · Samba access enabled again") if revert.get("samba") else "")
    return None


# Lo que Arx escribe en los ficheros de identidad al contener o al deshacer (usermod, restaurar /etc/shadow del vault)
# también lo ve auditd: salía como cuatro «auditd · identity» altos tras cada cuenta contenida (lab B2). Cada
# escritura propia se anota antes (quién: el pid de Arx que lanza la herramienta, o que escribe él mismo) y el lector de
# auditd la reconoce por su ppid/pid, su programa y su hora. Nadie fuera de Arx puede tener a Arx de padre.
OWN_WRITES = "own-identity-writes.json"
OWN_WRITES_TTL_S = 900
OWN_WRITE_WINDOW_S = 120


def note_own_write(tool: str, self_write: bool = False, at: float | None = None) -> None:
    """Antes de que Arx escriba un fichero de identidad: `tool` lanzado por este proceso (o, con `self_write`, este
    mismo proceso escribiendo)."""
    at = time.time() if at is None else at
    path = config.state_dir() / OWN_WRITES
    with config.locked("own-writes"):
        items = config.read_json(path, [])
        items = [e for e in items if isinstance(e, dict) and at - float(e.get("at") or 0) < OWN_WRITES_TTL_S] \
            if isinstance(items, list) else []
        items.append({("pid" if self_write else "ppid"): os.getpid(), "tool": os.path.basename(tool), "at": at})
        config.write_json(path, items[-64:], soft=True)


def own_write(pid, ppid, exe, at) -> bool:
    """¿Es este evento de auditd una escritura que Arx anotó como suya?"""
    try:
        pid, ppid, at = int(pid), int(ppid), float(at)
    except (TypeError, ValueError):
        return False
    items = config.read_json(config.state_dir() / OWN_WRITES, [])
    base = os.path.basename(str(exe or ""))
    for e in items if isinstance(items, list) else []:
        if not isinstance(e, dict) or e.get("tool") != base:
            continue
        try:
            t = float(e.get("at") or 0)
        except (TypeError, ValueError):
            continue
        if not t - 5 <= at <= t + OWN_WRITE_WINDOW_S:
            continue
        if ("pid" in e and e["pid"] == pid) or ("ppid" in e and e["ppid"] == ppid):
            return True
    return False


def _is_account_lock(block: dict) -> bool:
    revert = block.get("revert")
    return isinstance(revert, dict) and revert.get("tool") == "usermod"


def _holds_until_human(block: dict) -> bool:
    """No caduca: lo levanta una persona, nunca el reloj. Un bloqueo de cuenta (`arx unlock`), un
    confinamiento (`arx accept`): este no para el programa, así que no hay prisa por soltarlo. Y lo que una
    intrusión confirmada dejó bloqueado sin plazo (su C2, su origen): a los 7 días volverían (decisión de Mauricio,
    2026-12-10), así que espera a que alguien lo mantenga, lo haga permanente o lo levante.
    Se decide por el tipo y no por la fecha: la v0.0.2 registró los de cuenta con caducidad."""
    revert = block.get("revert")
    return (_is_account_lock(block) or (isinstance(revert, dict) and revert.get("tool") == "confine")
            or block.get("decision") in BLOCK_DECISIONS)


def _until(block: dict) -> str:
    if _holds_until_human(block) or (block.get("held_at") and not block.get("expires_at")):
        return tr("until you decide")
    return tr("until {v} UTC", v=str(block.get('expires_at'))[11:16])


# ── saltos del reloj de pared (revisión 0.1.2, 04-M7; revisión independiente B, A, C, R y 7c) ───────────────────
# Los plazos de Arx que deben sobrevivir a un reinicio (cuándo vence un bloqueo, cuándo renovar el plazo largo en el
# kernel, la hora del freno, de la reincidencia y lo visto de cada hallazgo) se guardan con la hora de PARED (la leen la
# CLI y las pruebas) y además con una marca de TIEMPO OBSERVADO (`arx.obstime`: CLOCK_BOOTTIME acumulado entre
# arranques; no la mueve ningún salto de la pared). En cada vuelta del guardián, `note_clock` vuelve a calcular la pared
# de cada plazo desde su marca y la reescribe si se ha ido (idempotente: da igual el tamaño del salto, si llega troceado
# o si dos procesos lo hacen a la vez). Así:
#   · NTP adelanta dos días: los bloqueos no vencen todos a la vez; atrás: no duran de más;
#   · arrancar sin RTC (la pared meses atrás) y sincronizar después: lo de antes del reinicio sigue con lo que le quedaba
#     de tiempo observado, y lo creado con el reloj mal se corrige al sincronizar (no se «desplaza todo»);
#   · tras un reinicio el plazo continúa desde lo observado antes (el tiempo apagado no cuenta: un bloqueo dura lo
#     decidido de tiempo encendido; a favor de la contención).
# Un plazo de antes de este mecanismo (sin marca) se ancla solo con el reloj sincronizado y por encima del suelo
# (obstime.trustworthy_wall). Si la pared se va más de 5 min de lo observado (acumulado en el arranque), se dice
# (`clock_jump`). Lo que vive en memoria de un proceso va por el monotónico.
REANCHOR_TOLERANCE_S = 2.0


def _implied(m, n, wall: float) -> float | None:
    """La pared que corresponde ahora a la marca `m` (n = obstime.now()), o None si no es de esta época."""
    if not isinstance(m, dict) or n is None or m.get("e") != n[0] or not isinstance(m.get("o"), (int, float)):
        return None
    return wall - (n[1] - float(m["o"]))


def _reanchor_iso(e: dict, key: str, mkey: str, n, wall: float, trust: bool) -> bool:
    """Reescribe `e[key]` (ISO) desde su marca `e[mkey]`; sin marca de esta época, la crea si la pared es de fiar."""
    cur = _parse_dt(e.get(key))
    if cur is None:
        return False
    implied = _implied(e.get(mkey), n, wall)
    if implied is None:
        if trust and n is not None:
            e[mkey] = {"e": n[0], "o": round(n[1] + (cur.timestamp() - wall), 3)}
            return True
        return False
    if abs(implied - cur.timestamp()) <= REANCHOR_TOLERANCE_S:
        return False
    e[key] = _iso(datetime.fromtimestamp(implied, timezone.utc))
    return True


_clock_noted = [None]   # monotónico de la última vez que este proceso reancló


def note_clock(wall: float | None = None) -> float | None:
    """En cada vuelta del guardián: reancla los plazos persistidos a su tiempo observado. Devuelve el desvío de la pared
    que se dijo (`clock_jump`), o None."""
    _clock_noted[0] = time.monotonic()
    w = obstime.wall_now() if wall is None else wall
    info = obstime.observe(w)
    n = obstime.now()
    if n is None:
        return None
    trust = obstime.trustworthy_wall(w)
    with config.locked():   # revisión C: dentro del cerrojo (y además es idempotente)
        blocks = _load_blocks()
        changed = False
        for b in blocks if isinstance(blocks, list) else []:
            if isinstance(b, dict):
                changed |= _reanchor_iso(b, "expires_at", "exp_o", n, w, trust)
                changed |= _reanchor_iso(b, "native_until", "nat_o", n, w, trust)
        if changed:
            _save_blocks(blocks)
        for budget in ("", *sorted(set(OWN_BUDGET.values()))):
            entries = config.read_json(_actions_path(budget), []) or []
            moved = False
            out = []
            for e in entries if isinstance(entries, list) else []:
                e = dict(e) if isinstance(e, dict) else {"at": e, "cls": "other", "origin": ""}
                moved |= _reanchor_iso(e, "at", "o", n, w, trust)
                out.append(e)
            if moved:
                config.write_json(_actions_path(budget), out, soft=True)
        st = config.read_json(_strikes_path(), {}) or {}
        moved = False
        for part in ("ip", "net"):
            for v in (st.get(part) or {}).values() if isinstance(st, dict) else ():
                if not isinstance(v, dict) or not isinstance(v.get("last"), (int, float)):
                    continue
                implied = _implied(v.get("lo"), n, w)
                if implied is None:
                    if trust:
                        v["lo"] = {"e": n[0], "o": round(n[1] + (float(v["last"]) - w), 3)}
                        moved = True
                elif abs(implied - float(v["last"])) > REANCHOR_TOLERANCE_S:
                    v["last"] = implied
                    moved = True
        if moved:
            config.write_json(_strikes_path(), st, soft=True)
        fst = _read_findings()
        moved = False
        for fp, e in list(fst.items()):
            if not isinstance(e, dict):
                continue
            e2 = dict(e)
            c = _reanchor_iso(e2, "last_seen", "seen_o", n, w, trust)
            c |= _reanchor_iso(e2, "gone_at", "gone_o", n, w, trust)
            if c:
                fst[fp] = e2
                moved = True
        if moved:
            _save_findings(fst)
    if info.get("drift"):
        record({"kind": "clock_jump", "sev": "med", "seconds": round(info["drift"]),
                "detail": tr("the system clock jumped by {s} s (NTP or a restored virtual machine): Arx moved its "
                             "time limits by the same amount, so no block ends early or lasts longer than "
                             "decided", s=round(info["drift"]))})
    return info.get("drift")


def expire_blocks(now=None) -> list[dict]:
    """Revierte los bloqueos Tier 1 vencidos. En Linux+root ejecuta el revert real.

    Revisión 0.1.2, 03-H15: bajo el cerrojo del estado solo se decide y se guarda; las reversiones (nft, ufw, usermod,
    SIGCONT y, la de una actualización, `apt-get`/`dnf` con hasta 1800 s) van después, fuera: con el cerrojo tomado,
    `arx unblock`, Telegram y el propio barrido esperaban media hora a que terminara un paquete. Justo antes de cada una
    se vuelve a mirar si otro bloqueo vigente comparte el elemento (pudo llegar mientras)."""
    now = now or _now()
    held: list[dict] = []
    resumed: list[tuple[dict, list[int]]] = []
    with config.locked():
        keep, expired = [], []
        for b in _load_blocks():
            exp = _parse_dt(b.get("expires_at"))
            if exp and exp <= now and not _holds_until_human(b) and b.get("hold") and _still_held(b):
                b["expires_at"], b["held_at"] = None, _iso(now)   # retenido: ya no caduca, decide una persona
                b.pop("exp_o", None)
                keep.append(b)
                held.append(b)
                continue
            if exp and exp <= now and not _holds_until_human(b):
                expired.append(b)   # su reversión, abajo: si otro bloqueo vigente comparte el elemento, no se toca
            elif b.get("held_at") and not exp and not (alive := _held_alive(b)):
                # lo retenido ya no existe (lo terminó una decisión, la contención de una intrusión o un reinicio):
                # no queda nada que soltar; si vuelve, nace otra vez y se juzga de nuevo
                record({"kind": "hold_ended", "detail": b.get("detail")})
                for cell in (b.get("revert") or {}).get("frozen") or []:
                    _drop_cell(cell)   # su celda de retención, vacía ya
                expired.append(b)
            elif b.get("held_at") and not exp and not any(h for _p, h in alive):
                # alguien con la misma cuenta lo reanudó (kill -CONT) y no estaba en el congelador: se vuelve a parar
                # (y a congelar) abajo, fuera del cerrojo
                resumed.append((b, [p for p, _h in alive]))
                keep.append(b)
            else:
                keep.append(b)
        if expired or held:
            _save_blocks(keep)
        if expired:
            st = load_findings()
            for b in expired:  # si reaparece, ya no se re-bloquea: escala al humano
                if b.get("fp") in st:
                    st[b["fp"]]["blocked_before"] = True
            _save_findings(st)
    for b in expired:
        if "held_at" in b and not b.get("expires_at"):
            continue   # lo retenido que ya no existe: no hay reversión que hacer
        with config.locked():   # la misma IP con un bloqueo más largo (reincidente, intrusión), quizá recién puesto
            shared = repr(b.get("revert")) in {repr(x.get("revert")) for x in _load_blocks()}
        done = _apply_revert(b.get("revert")) if _is_linux_root() and not shared else None
        record({"kind": "block_expired", "detail": b.get("detail"), "reverted": done,
                **({"kept_by": "a longer block of the same element"} if shared else {})})
    for b, alive in resumed:
        rv = b.get("revert") or {}
        births = rv.get("births") or {}
        n = sum(_signal(p, signal.SIGSTOP, **({"birth": births[str(p)]} if str(p) in births
                                              else {"exe": str(rv.get("exe") or "")}))
                for p in alive)
        froze = _freeze_again(b)
        record({"kind": "hold_reapplied", "sev": "high", "detail": b.get("detail"),
                "result": tr("someone resumed a held process: suspended again ({n} pid)", n=n)
                + (tr(" · frozen in its cgroup: a kill -CONT does not resume it") if froze else "")})
    for b in held:
        if not (b.get("revert") or {}).get("frozen"):
            _freeze_again(b)   # retenido por una versión anterior (solo SIGSTOP): al congelador
        _hold_pending(b)
    return expired


def _freeze_again(block: dict) -> bool:
    """Lo retenido de `block`, al congelador; si entra, se guarda en su registro (03-H10)."""
    rv = dict(block.get("revert") or {})
    if rv.get("tool") != "sigstop" or not _freeze_held(rv):
        return False
    with config.locked():
        blocks = _load_blocks()
        for x in blocks:
            if x.get("fp") == block.get("fp") and x.get("revert") == block.get("revert"):
                x["revert"] = rv
        _save_blocks(blocks)
    block["revert"] = rv
    return True


def _held_alive(block: dict) -> list[tuple[int, bool]]:
    """(pid, ¿sigue retenido?) de los procesos de esta suspensión que siguen vivos (los mismos: por su nacimiento).
    Retenido: parado por SIGSTOP o en su cgroup de Arx congelado (03-H10).

    Verificación final (N2): un zombi sin hilos vivos ya terminó. Antes contaba como vivo y no retenido: tras
    «terminar» (o el OOM) con un padre que no lo recoge, cada barrido avisaba de que «alguien lo reanudó», abría una
    celda nueva para nada y la suya, vacía, nunca se quitaba (hold_ended no llegaba)."""
    from arx.modules import execwatch
    revert = block.get("revert") or {}
    births = revert.get("births") or {}
    out = []
    for pid in revert.get("pids") or []:
        if not isinstance(pid, int) or pid <= 1:
            continue
        st = execwatch._stat(pid)
        if not st or (str(pid) in births and st[1] != births[str(pid)]) or not _live_tasks(pid):
            continue
        out.append((pid, _pid_held(pid, revert)))
    return out


def _still_held(block: dict) -> bool:
    """¿Sigue ahí, retenido, alguno de los procesos de esta suspensión (el mismo: por su nacimiento)?"""
    return any(held for _pid, held in _held_alive(block))


def _hold_pending(block: dict) -> None:
    """Lo retenido se dice y queda pendiente la decisión de terminarlo (con su programa como evidencia). Con sus pids y
    su nacimiento: «terminarlo» es terminar ESOS procesos, nunca todos los de ese programa (03-H12)."""
    revert = block.get("revert") or {}
    births = revert.get("births") if isinstance(revert.get("births"), dict) else {}
    finding = {"kind": "processes", "sev": block.get("sev") or "high", "detail": block.get("detail"),
               "fp_key": block.get("fp_key") or f"held|{block.get('fp')}",
               "target": {"exe": revert.get("exe"), "pids": revert.get("pids") or [],
                          **({"births": births} if births else {})}}
    pid = _add_pending(finding, {"action": tr("it is still there and still suspended: end it and keep its "
                                              "program as evidence")})
    record({"kind": "block_held", "sev": block.get("sev"), "detail": block.get("detail"), "pending_id": pid,
            "result": tr("kept suspended: it does not resume on its own. Release it with  arx undo  or end it "
                         "with  arx authorize {pid}", pid=pid)})


def _lock_of(finding: dict) -> dict | None:
    """El bloqueo vigente de la cuenta de este hallazgo, aunque venga de otro origen."""
    if finding.get("kind") != "login_users":
        return None
    user = str((finding.get("target") or {}).get("user") or "").partition("@")[0]
    return next((b for b in _load_blocks() if _is_account_lock(b) and b["revert"].get("user") == user), None)


def active_blocks(now=None) -> list[dict]:
    """Los bloqueos temporales vigentes (IP, puerto): lo que `arx unblock` puede levantar ya.
    Los que no caducan solos (cuenta, confinamiento) van por unlock/accept, no por aquí."""
    now = now or _now()
    return [b for b in _load_blocks() if not _holds_until_human(b)
            and not ((exp := _parse_dt(b.get("expires_at"))) and exp <= now)]


def blocks_in_force(now=None) -> list[dict]:
    """Todo bloqueo de red o proceso vigente: los temporales sin caducar y los que esperan o tienen una decisión (el C2
    y el origen de una intrusión, sin plazo). Sin cuentas ni confinamientos. Lo que cuentan las métricas y lo que
    reparten los indicadores; `active_blocks` es solo lo que `arx unblock` levanta."""
    now = now or _now()
    return [b for b in _load_blocks() if (not _holds_until_human(b) or b.get("decision") in BLOCK_DECISIONS)
            and not ((exp := _parse_dt(b.get("expires_at"))) and exp <= now)]


def _liftable(block: dict) -> bool:
    """Lo que `unblock`/`arx undo` levanta: todo bloqueo, también los que esperan una decisión (C2 y origen de una
    intrusión). Una cuenta bloqueada (`arx unlock`) y un confinamiento (`arx accept`) tienen su propio camino."""
    return not _holds_until_human(block) or block.get("decision") in BLOCK_DECISIONS


# ── decisiones sobre lo que una intrusión dejó bloqueado sin plazo (rc7) ─────────────────────────────────────────
DECISION_REMIND_S = 7 * 24 * 3600


def _permanent_path():
    return config.state_dir() / "blocks-permanent.json"


def _permanent() -> list[dict]:
    data = config.read_json(_permanent_path(), [])
    return [e for e in data if isinstance(e, dict) and isinstance(e.get("revert"), dict)] if isinstance(data, list) \
        else []


def _add_permanent(blocks: list[dict]) -> None:
    keep = _permanent()
    have = {repr(e["revert"]) for e in keep}
    for b in blocks:
        if isinstance(b.get("revert"), dict) and repr(b["revert"]) not in have:
            keep.append({k: b.get(k) for k in ("fp", "kind", "sev", "detail", "revert", "group", "decided_by",
                                               "decided_at") if b.get(k) is not None})
            have.add(repr(b["revert"]))
    config.write_json(_permanent_path(), keep)


def _drop_permanent(blocks: list[dict]) -> None:
    gone = {repr(b.get("revert")) for b in blocks}
    keep = _permanent()
    left = [e for e in keep if repr(e["revert"]) not in gone]
    if len(left) != len(keep):
        config.write_json(_permanent_path(), left)


def ensure_permanent(now=None) -> int:
    """Lo que alguien hizo permanente vuelve al registro si se perdió (estado borrado o reconstruido): el kernel lo
    repone después con todo lo demás. Devuelve cuántos se recuperaron."""
    perm = _permanent()
    if not perm:
        return 0
    now = now or _now()
    with config.locked():
        blocks = _load_blocks()
        have = {repr(b.get("revert")) for b in blocks}
        back = [e for e in perm if repr(e["revert"]) not in have]
        for e in back:
            blocks.append({**{k: v for k, v in e.items() if k != "exp_o"}, "decision": "permanent",
                           "applied_at": _iso(now), "expires_at": None,
                           "restored_from": "permanent"})
        if back:
            _save_blocks(blocks)
    return len(back)


_upgraded = [False]
_C2_USER = re.compile(r"\b(?:on|en) ([a-z_][a-z0-9_.-]{0,31}\$?): [0-9a-fA-F.:\[\]]+:\d+$")


def upgrade_blocks(now=None) -> dict:
    """Lo que una versión anterior dejó registrado con otras reglas, a las de ahora (una vez por arranque):
    · el C2 de una intrusión confirmada que rc5/rc6 cortaron 7 días pasa a sin plazo, esperando tu decisión (en
      pruebas: el corte de su C2 caducaba el 17-dic y el bot volvería a llamar);
    · el origen de una intrusión cuya cuenta sigue bloqueada, igual;
    · los Tier 2 pendientes de orígenes de red («reapareció tras caducar el bloqueo») se retiran: ahora quien vuelve se
      bloquea solo y más tiempo, así que esperar tu palabra ya no tiene sentido.
    Devuelve {"c2": n, "origins": n, "pending": n}."""
    out = {"c2": 0, "origins": 0, "pending": 0}
    if _upgraded[0]:
        return out
    _upgraded[0] = True
    now = now or _now()
    with config.locked():
        blocks = _load_blocks()
        locked = {b["revert"].get("user") for b in blocks if _is_account_lock(b)}
        changed = []
        for b in blocks:
            rv = b.get("revert") if isinstance(b.get("revert"), dict) else {}
            exp = _parse_dt(b.get("expires_at"))
            if b.get("decision") in BLOCK_DECISIONS or not exp or exp <= now or b.get("intent"):
                continue
            if rv.get("tool") == "nft_c2" and b.get("kind") == "c2_contact":
                m = _C2_USER.search(str(b.get("detail") or ""))   # rc6 no guardaba la cuenta: va en el detalle
                user = m.group(1) if m else ""
                b["group"] = b.get("group") or (f"intrusion:{user}" if user else "intrusion")
                out["c2"] += 1
            elif rv.get("tool") in ("nft_ip", "ufw_ip") and b.get("origin_of") in locked:
                b["group"] = b.get("group") or f"intrusion:{b['origin_of']}"
                out["origins"] += 1
            else:
                continue
            b["decision"], b["expires_at"], b["made_indefinite_at"] = "pending", None, _iso(now)
            b.pop("exp_o", None)
            b["native_until"] = _iso(now + timedelta(minutes=LONG_NATIVE_MIN))
            b["nat_o"] = _obs_for(now + timedelta(minutes=LONG_NATIVE_MIN))
            changed.append(b)
        if changed:
            _save_blocks(blocks)
    # en el kernel: el elemento con plazo se cambia por uno con el plazo largo que Arx renueva (03-H5), en una sola
    # transacción (nft no cambia el plazo de uno que ya está)
    if changed and _is_linux_root() and _nft_available() and _nft_setup():
        for b in changed:
            try:
                name, element = _element_of(b["revert"])
            except (KeyError, ValueError):
                continue
            _nft_put(name, element, None)
    for b in changed:
        record({"kind": "block_made_indefinite", "sev": "info", "detail": b.get("detail"), "group": b.get("group")})
    if _is_linux_root() and (_nft_available() or (shutil.which("ufw") and _ufw_active())):   # si aquí se puede bloquear
        stale = drop_pending(lambda p: p.get("kind") in NET_ORIGIN_KINDS,
                             tr("network origins that come back are now blocked again on their own, for longer each "
                                "time"))
        out["pending"] = len(stale)
    return out


def _decidable_matches(ref: str, blocks: list[dict]) -> list[dict]:
    """Los bloqueos con decisión que nombra `ref`: el grupo de una intrusión (`intrusion:<cuenta>`), un prefijo de su
    huella (≥ 6), su IP o «IP:puerto»."""
    ref = str(ref or "").strip()
    if not ref:
        return []
    out = []
    for b in blocks:
        if b.get("decision") not in BLOCK_DECISIONS:
            continue
        rv = b.get("revert") if isinstance(b.get("revert"), dict) else {}
        names = {str(b.get("group") or ""), str(rv.get("ip") or "")}
        if rv.get("port") is not None:
            names.add(f"{rv.get('ip')}:{rv.get('port')}")
        if ref in names or (len(ref) >= 6 and str(b.get("fp") or "").startswith(ref)):
            out.append(b)
    return out


def pending_decisions() -> list[dict]:
    """Los bloqueos sin plazo que esperan a que alguien decida, agrupados: [{group, n, details, since}]."""
    groups: dict[str, dict] = {}
    for b in _load_blocks():
        if b.get("decision") != "pending":
            continue
        g = str(b.get("group") or str(b.get("fp") or "")[:10])
        e = groups.setdefault(g, {"group": g, "n": 0, "details": [], "since": b.get("applied_at")})
        e["n"] += 1
        if len(e["details"]) < 5:
            e["details"].append(str(b.get("detail") or ""))
        e["since"] = min(str(e["since"] or ""), str(b.get("applied_at") or "")) or e["since"]
    return sorted(groups.values(), key=lambda e: str(e["since"]))


def decide_blocks(ref: str, decision: str, by: str, now=None) -> tuple[bool, str]:
    """Mantener («kept») o hacer permanente un bloqueo sin plazo (o todos los de una intrusión). Endurece: no pide
    palabra. Levantarlo es `lift_blocks` (afloja: con palabra o código)."""
    if decision not in ("kept", "permanent", "shared"):
        return False, tr("unknown decision")
    now = now or _now()
    shared = decision == "shared"   # rc10: permanente y, además, avisado a la red de Arx con su informe
    if shared:
        decision = "permanent"
    with config.locked():
        blocks = _load_blocks()
        hits = _decidable_matches(ref, blocks)
        if not hits:
            return False, tr("no block waiting for a decision matches {q}", q=ref)
        for b in hits:
            b.update(decision=decision, decided_by=str(by)[:60], decided_at=_iso(now),
                     **({"shared": True} if shared else {}))
        _save_blocks(blocks)
        if decision == "permanent":
            _add_permanent(hits)
    n_shared = 0
    if shared:   # rc11: a la red por pares (la IA de este host lo revisa y un jurado de otros Arx lo valida)
        from arx.modules import peers
        n_shared = sum(1 for b in hits if peers.consider(b, by))
    what = tr("kept with no time limit") if decision == "kept" else (
        tr("made permanent and handed to the Arx network ({n} report(s) for the AI on this host to review)",
           n=n_shared) if shared and n_shared else
        tr("made permanent; not reported: this host is not in the Arx network or nothing here is reportable "
           "(arx network status)") if shared else tr("made permanent"))
    record({"kind": "block_decision", "sev": "info", "decision": decision, "by": str(by)[:60],
            "detail": tr("{n} block(s) {what}: {d}", n=len(hits), what=what,
                         d="; ".join(str(b.get("detail") or "") for b in hits[:3]))})
    return True, tr("{n} block(s) {what}.", n=len(hits), what=what)


def lift_blocks(ref: str, by: str, now=None) -> tuple[bool, str]:
    """Levantar un bloqueo con decisión (o todos los de una intrusión). Quien llama ya comprobó la palabra o el código."""
    hits = _decidable_matches(ref, _load_blocks())
    if not hits:
        return False, tr("no block waiting for a decision matches {q}", q=ref)
    msgs, ok_all = [], True
    for fp in dict.fromkeys(str(b.get("fp") or "") for b in hits):
        ok, msg = unblock(fp, now, by=str(by)[:60] or "lift")
        ok_all &= ok
        msgs.append(msg)
    return ok_all, " · ".join(msgs)


def remind_decisions(cfg: dict | None = None, now=None) -> dict | None:
    """Una vez por semana, mientras haya bloqueos sin plazo esperando: un aviso con lo que espera y sus botones."""
    pend = pending_decisions()
    if not pend:
        return None
    now = now or _now()
    path = config.state_dir() / "block-decisions.json"
    st = config.read_json(path, {}) or {}
    last = _parse_dt(st.get("reminded_at")) if isinstance(st, dict) else None
    if last is not None and (now - last).total_seconds() < DECISION_REMIND_S:
        return None
    config.write_json(path, {"reminded_at": _iso(now)}, soft=True)
    n = sum(e["n"] for e in pend)
    return {"sev": "med", "kind": "block_decisions",
            "detail": tr("{n} block(s) with no time limit are waiting for your decision (keep, make permanent or "
                         "lift): arx blocks", n=n),
            "why": tr("they stay until someone decides: an attacker's server, cut for a week, would be back after it"),
            "target": {"groups": [e["group"] for e in pend[:10]]},
            "fp_key": f"block_decisions|{now:%Y-%W}"}


def unblock(query: str, now=None, by: str = "unblock", exact: bool = False) -> tuple[bool, str]:
    """Levanta YA un bloqueo temporal por IP exacta o por huella (prefijo, como accept; `exact`: la huella entera,
    como la pide el operador IA, 02-H9).
    Lo decide una persona; si reaparece, ya no se re-bloquea solo: escala al humano (como al expirar)."""
    now = now or _now()
    with config.locked():
        blocks = _load_blocks()
        try:
            ip = str(ipaddress.ip_address(str(query)))
            hits = [b for b in blocks if _liftable(b)
                    and isinstance(b.get("revert"), dict) and str(b["revert"].get("ip") or "") == ip]
        except ValueError:
            hits = [b for b in blocks if _liftable(b)
                    and (str(b.get("fp") or "") == str(query) if exact
                         else str(b.get("fp") or "").startswith(str(query)))]
        if not hits:
            held = [b for b in blocks if not _liftable(b)
                    and (str(b.get("fp") or "").startswith(str(query))
                         or str((b.get("revert") or {}).get("ip") or "") == str(query))]
            if held:
                return False, tr("that one does not expire on its own: lift it with arx unlock "
                                 "(account) or arx accept (confinement)")
            return False, tr("no block in force matches {q}", q=query)
        if len({b.get("fp") for b in hits}) > 1:
            return False, tr("several blocks match {q}: be more specific", q=query)
        # B85: un hallazgo puede tener varias acciones (el canal C2 y la suspensión de una reverse shell, las dos
        # direcciones de un contenedor aislado): levantarlo es levantarlas todas, no quedarse a medias
        lifted, dones = [], []
        for b in hits:
            done = _apply_revert(b.get("revert")) if _is_linux_root() else None
            if _is_linux_root() and done is None:
                continue  # su reversión no es válida: sigue en vigor y se dice
            lifted.append(b)
            dones.append(done)
        if not lifted:
            return False, tr("the revert of that block is not valid: it stays in force")
        for b in lifted:
            blocks.remove(b)
        _save_blocks(blocks)
        _drop_permanent(lifted)
        _note_reverted(lifted, by)
        st = load_findings()
        if lifted[0].get("fp") in st:
            st[lifted[0]["fp"]]["blocked_before"] = True
            _save_findings(st)
    b = lifted[0]
    record({"kind": "block_lifted", "detail": b.get("detail"), "by": "operator",
            "reverted": dones[0] if len(dones) == 1 else dones})
    if len(lifted) < len(hits):
        return True, tr("block lifted: {detail} ({n} action(s) could not be reverted and stay in force)",
                        detail=b.get("detail"), n=len(hits) - len(lifted))
    return True, tr("block lifted: {detail}", detail=b.get("detail"))


# ── deshacer (W0, 0.1.0): un solo sitio para todo lo que Arx hizo por su cuenta ─────────────────────────────────
# `arx unblock`, `arx unlock`, `arx accept` (confinamiento) y `arx restore` siguen; `arx undo` los reúne y es lo que
# usarán el botón «Revertir» del operador IA y la consola. Deshacer es aflojar: quien llama comprueba la palabra (o el
# código de un solo uso) antes. Lo deshecho queda anotado como decisión del dueño: si vuelve, se observa y se avisa.
UNDO_KINDS = ("block", "confinement", "account", "quarantine")


def undoable(now=None) -> list[dict]:
    """[{id, kind, detail, since, until, user?, ip?}] de lo vigente que Arx aplicó y se puede deshacer."""
    now = now or _now()
    out = []
    seen: dict[str, dict] = {}
    for b in _load_blocks():
        held = _holds_until_human(b)
        exp = _parse_dt(b.get("expires_at"))
        if not held and exp and exp <= now:
            continue
        revert = b.get("revert") if isinstance(b.get("revert"), dict) else {}
        kind = "account" if _is_account_lock(b) else "confinement" if revert.get("tool") == "confine" else "block"
        item = {"id": str(b.get("fp") or "")[:10], "kind": kind, "detail": b.get("detail"),
                "since": b.get("applied_at"), "until": None if held else b.get("expires_at")}
        if kind == "block" and b.get("fp") and (prev := seen.get(str(b["fp"]))):
            prev["actions"] += 1  # B85: las acciones de un mismo hallazgo se deshacen juntas
            if revert.get("ip") and not prev.get("ip"):
                prev["ip"] = str(revert["ip"])
            continue
        if kind == "account":
            item["user"] = revert.get("user")
        if revert.get("ip"):
            item["ip"] = str(revert.get("ip"))
        if kind == "block":
            item["actions"] = 1
            if b.get("fp"):
                seen[str(b["fp"])] = item
        out.append(item)
    for q in list_quarantine():
        if q.get("copy"):
            continue  # una copia de evidencia no quitó nada: no hay nada que deshacer
        out.append({"id": q["id"], "kind": "quarantine", "detail": q.get("origin"), "since": q.get("at"),
                    "until": None})
    return out


def release_confinement(fp_prefix: str, now=None) -> tuple[bool, str]:
    """Suelta un confinamiento sin enseñárselo a la base (eso es `arx accept`): si vuelve, se observa y se avisa."""
    now = now or _now()
    with config.locked():
        blocks = _load_blocks()
        hits = [b for b in blocks if isinstance(b.get("revert"), dict) and b["revert"].get("tool") == "confine"
                and str(b.get("fp") or "").startswith(fp_prefix)]
        if len(hits) != 1:
            return False, (tr("several confinements match {q}: be more specific", q=fp_prefix) if hits
                           else tr("no confinement matches {q}", q=fp_prefix))
        b = hits[0]
        done = _release_confinement(b["revert"]) if _is_linux_root() else None
        blocks.remove(b)
        _save_blocks(blocks)
        _note_reverted([b], "release")
    if b.get("fp"):
        _mark_cleared(b["fp"], now)
    record({"kind": "confinement_lifted", "detail": b.get("detail"), "by": "operator", "reverted": done})
    return True, tr("confinement lifted: {detail}", detail=b.get("detail"))


def undo(ref: str, now=None) -> tuple[bool, str]:
    """Deshace UNA acción por su id (prefijo de huella), id de cuarentena, IP o cuenta."""
    ref = str(ref or "").strip()
    if not ref:
        return False, tr("say what to undo:  arx undo  lists it")
    items = undoable(now)
    exact = [i for i in items if i["id"] == ref or i.get("user") == ref or i.get("ip") == ref]
    hits = exact or [i for i in items if i["kind"] != "quarantine" and i["id"].startswith(ref)]
    if not hits:
        return False, tr("nothing Arx did matches {q}", q=ref)
    if len(hits) > 1:
        return False, tr("several actions match {q}: be more specific", q=ref)
    it = hits[0]
    if it["kind"] == "quarantine":
        done = restore_quarantined(it["id"])
        ok = bool(done) and done.startswith(tr("restored"))
        return ok, str(done)
    if it["kind"] == "account":
        done = unlock_account(it["user"])
        if revert_failed(done):
            return False, tr("{done}. The account stays locked.", done=done)
        if it["id"]:
            _mark_cleared_prefix(it["id"], now)
        return True, tr("account '{user}' unlocked: {done}", user=it["user"], done=done)
    if it["kind"] == "confinement":
        return release_confinement(it["id"], now)
    # por la huella del elemento elegido, no por su IP: la misma IP puede estar bloqueada por otro hallazgo, y
    # `unblock(ip)` se negaría por ambigua (revisión de la fase 1)
    return unblock(it["id"] or it.get("ip"), now, by="undo")


def _mark_cleared_prefix(prefix: str, now=None) -> None:
    for fp in load_findings():
        if isinstance(fp, str) and fp.startswith(prefix):
            _mark_cleared(fp, now)
            return


def _active_block(fp: str, now=None) -> dict | None:
    now = now or _now()
    for b in _load_blocks():
        exp = _parse_dt(b.get("expires_at"))
        if b.get("fp") == fp and (_holds_until_human(b) or (exp and exp > now)):
            return b
    return None


# ── freno de seguridad ───────────────────────────────────────────────────────
# Frenar el origen de una inundación tiene su propio cupo: si gastara el freno general, un atacante lo agotaría con
# cinco acciones baratas (un oyente, un fichero) y después dejaría ciego a Arx sin que nadie lo frenase.
OWN_BUDGET = {"sensor_loss": "throttle"}
MAX_THROTTLES_PER_HOUR = 5


def _actions_path(budget: str = ""):
    return config.state_dir() / (f"tier1_actions-{budget}.json" if budget else "tier1_actions.json")


def brake_class(finding: dict | None) -> str:
    return BRAKE_CLASS.get((finding or {}).get("kind"), "other")


def brake_origin(finding: dict | None) -> str:
    """Quién provoca la acción, en lo que el atacante no puede multiplicar gratis dentro de un mismo ataque: la IP
    de origen; si no hay, la unidad, el ejecutable o la cuenta; si no, la propia huella del hallazgo."""
    f = finding or {}
    t = f.get("target") or {}
    for key in ("ip", "unit", "exe", "user", "path"):
        if t.get(key):
            return f"{key}:{t[key]}"
    return f"fp:{fingerprint(f)}" if f else ""


def _action_entries(now=None, budget: str = "") -> list[dict]:
    """Acciones de la última hora como {at, cls, origin}. Una entrada antigua (solo la hora) cuenta en «other»."""
    now = now or _now()
    cutoff = now - timedelta(hours=1)
    out = []
    for e in config.read_json(_actions_path(budget), []) or []:
        e = e if isinstance(e, dict) else {"at": e, "cls": "other", "origin": ""}
        if (_parse_dt(e.get("at")) or cutoff) > cutoff:
            out.append(e)
    return out


def recent_actions(now=None, budget: str = "") -> list[str]:
    return [e.get("at") for e in _action_entries(now, budget)]


def breaker_tripped(now=None, sev: str | None = None, finding: dict | None = None) -> bool:
    """¿Se frena esta acción? Sin hallazgo, solo el techo total (lo que muestran status y Telegram)."""
    entries = _action_entries(now)
    reserve = CRIT_RESERVE if sev == "crit" else 0
    if len(entries) >= MAX_TIER1_PER_HOUR + reserve:
        return True
    if finding is None:
        return False
    cls, origin = brake_class(finding), brake_origin(finding)
    if sum(1 for e in entries if e.get("cls") == cls) >= CLASS_LIMIT.get(cls, CLASS_LIMIT["other"]) + reserve:
        return True
    # El límite por origen acota el daño de un falso positivo en algo LOCAL (una unidad, un programa, una cuenta). A la IP
    # de un atacante no se le aplica: volver a cortarla no añade riesgo, y frenarla dejaba sin contener la cuarta fase
    # de un ataque encadenado desde una sola IP (lab 6b de la 0.1.0: escaneo, fuerza bruta, shell bash, shell python).
    if not origin or origin.startswith("ip:"):
        return False
    return sum(1 for e in entries if e.get("origin") == origin) >= PER_ORIGIN_LIMIT + reserve


def _note_action(now=None, budget: str = "", finding: dict | None = None) -> None:
    now = now or _now()
    entry = {"at": _iso(now), "cls": brake_class(finding) if finding else "other",
             "origin": brake_origin(finding) if finding else "", **({"o": m} if (m := _obs_for(now)) else {}),
             **({"fp": fingerprint(finding), "by": f"{os.getpid()}:{threading.get_ident()}"} if finding else {})}
    with config.locked():   # 03-H7: el origen de una intrusión (sin cerrojo) y el barrido a la vez se comían acciones
        entries = _action_entries(now, budget)
        # revisión H: la misma huella en el mismo minuto anotada por OTRO actor (otro proceso u otro hilo: el de exec y
        # el barrido) es la misma acción vista dos veces; el mismo actor repitiendo es otra acción
        if entry.get("fp") and any(e.get("fp") == entry["fp"] and str(e.get("at"))[:16] == entry["at"][:16]
                                   and e.get("by") and e.get("by") != entry["by"] for e in entries):
            return
        config.write_json(_actions_path(budget), entries + [entry], soft=True)


# ── vault: respaldo de ficheros críticos y cuarentena ─────────────────────────
def _vault_dir():
    d = config.state_dir() / "vault"
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    return d


def _vault_manifest_path():
    return _vault_dir() / "manifest.json"


def backup_critical(paths: dict[str, list[str]]) -> int:
    """Copia los ficheros cubiertos por integridad al vault (0600, solo root).

    Sin copia buena conocida no hay restauración posible: se hace al sellar la base.
    Con el contenido van su modo, su dueño y su etiqueta SELinux (W9): lo que vuelve del vault vuelve como era (un
    /etc/shadow de root:shadow con shadow_t; el ~/.bashrc de su usuario). Lo que cambió solo de metadatos se
    actualiza sin reescribir la copia: respaldar es un momento de confianza (sellar, aceptar).
    Devuelve cuántos ficheros quedaron respaldados (nuevos o cambiados).

    Revisión de la pista 0.1.2: se respalda leyendo por bloques (con `vault.max_file_mb` subido a 1 GiB, cargarlo
    entero tumbaba a Arx con sus 512 MiB de memoria) y, si la ruta es un enlace de root (authselect, alternatives), se
    guarda también su destino para devolverlo como enlace. Las copias de lo vigilado no cuentan contra la cuota.
    """
    manifest = config.read_json(_vault_manifest_path(), {})
    n = 0
    for key, files in paths.items():
        for path in files:
            src = _vault_source(path)
            if src is None:
                continue
            fd, st, label, link = src
            try:
                full, _sparse = _sha_fd(fd, st.st_size)
                meta = {"mode": st.st_mode & 0o777, "uid": st.st_uid, "gid": st.st_gid}
                if label:
                    meta["selinux"] = label
                entry = manifest.get(path)
                if entry and entry.get("sha256") == full and entry.get("link_target") == link:
                    if any(entry.get(k) != v for k, v in meta.items()) or ("selinux" in entry) != ("selinux" in meta):
                        entry.pop("selinux", None)
                        entry.update(meta)
                    continue
                q = _vault_dir() / f"{hashlib.sha1(path.encode()).hexdigest()[:12]}.bak"
                tmp = q.with_name(q.name + f".{secrets.token_hex(4)}.tmp")
                out = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
                digest = hashlib.sha256()
                try:
                    _copy_sparse(fd, out, st.st_size, digest, full_hash=True)
                finally:
                    os.close(out)
                os.replace(tmp, q)
            except OSError:
                continue
            finally:
                os.close(fd)
            manifest[path] = {"key": key, "sha256": digest.hexdigest(), **meta, "backed_at": _iso(_now()),
                              **({"link_target": link} if link else {})}
            n += 1
    config.write_json(_vault_manifest_path(), manifest)
    return n


def _sealed_files() -> set[str] | None:
    """Los ficheros de la base sellada (por fichero, B77), o None si no se puede saber."""
    from arx.modules import baseline  # perezoso: baseline importa response (gancho de sellado)
    try:
        files = (baseline.load() or {}).get("integrity_files")
    except Exception as _err:  # noqa: BLE001 - sin base legible no se decide nada con ella
        vitals.swallowed("response._sealed_files", _err)
        return None
    return set(files) if isinstance(files, dict) else None


_SHADOW_FILES = ("/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/gshadow-")


def _vault_source(path: str) -> tuple[int, os.stat_result, str | None, str | None] | None:
    """(fd, stat, etiqueta, destino si la ruta es un enlace) de un fichero a respaldar, todo del MISMO descriptor: leer
    por ruta y mirar sus metadatos por ruta otra vez dejaba a un usuario emparejar el contenido de un secreto con su
    propio dueño. Un enlace en el último tramo solo se sigue si es de root y vive en un directorio de root que nadie más
    puede escribir (la regla de safepath): un ~/.ssh/authorized_keys → /etc/shadow no se respalda.

    Revisión 0.1.2, 03-H4: el descriptor es el de `safepath.open_regular` (O_PATH y `fstat` antes de abrir de verdad;
    los directorios del camino, sin enlaces de usuario): con `~/.config/systemd/user/x.wants` cambiado por un enlace a
    /dev entre mirar y abrir, el `open()` de `…/x.wants/watchdog` armaba el watchdog del servidor. Con el tope por
    fichero (03-H11). El que llama cierra el fd."""
    from arx.modules import safepath, selinux
    link = safepath.read_link(path)
    got = safepath.open_regular(path, trusted_link=True)
    if got is None:
        return None
    fd, st = got
    if st.st_size > _vault_limits()[1]:
        os.close(fd)
        return None
    try:
        label = selinux.label_of(fd)
    except OSError:
        label = None
    return fd, st, label, (link[0] if link else None)


def _read_for_vault(path: str) -> tuple[bytes, os.stat_result, str | None] | None:
    """(contenido, stat, etiqueta) de un fichero vigilado (ver `_vault_source`): solo para lo pequeño, la copia de
    seguridad se hace por bloques."""
    from arx.modules import safepath
    src = _vault_source(path)
    if src is None:
        return None
    fd, st, label, _link = src
    try:
        if st.st_size > VAULT_MEM_MAX:
            return None
        data = safepath.read_fd(fd, VAULT_MEM_MAX + 1)
        return (data, st, label) if len(data) <= VAULT_MEM_MAX else None
    except OSError:
        return None
    finally:
        os.close(fd)


def _restore_owner(path: str, meta: dict) -> tuple[int, int] | None:
    """El dueño con el que vuelve: el respaldado. En un respaldo de antes de 0.1.0 (sin dueño), root: NUNCA el del
    fichero que hay ahora (es el que dejó el atacante: un chown a su usuario le daría /etc/passwd) ni el del directorio
    (esas versiones respaldaban siguiendo enlaces: un ~/.ssh/authorized_keys → /etc/shadow volvería a manos del
    usuario). Los de contraseñas, root con el grupo shadow si existe. El sellado siguiente guarda el dueño de verdad."""
    if isinstance(meta.get("uid"), int) and isinstance(meta.get("gid"), int):
        return meta["uid"], meta["gid"]
    if path in _SHADOW_FILES:
        import grp
        try:
            return 0, grp.getgrnam("shadow").gr_gid
        except KeyError:
            return 0, 0
    return None


def _restore_label(path: str, meta: dict, mode: int) -> str | None:
    """La etiqueta SELinux con la que vuelve: la respaldada; si el respaldo no la guardó, la que da la política a esa
    ruta. Sin SELinux, ninguna."""
    from arx.modules import selinux
    if not selinux.enabled():
        return None
    if selinux.valid(meta.get("selinux")):
        return meta["selinux"]
    return selinux.default_label(path, stat.S_IFREG | (mode & 0o777))


def _vault_limits(cfg: dict | None = None) -> tuple[int, int]:
    """(cuota del vault, tope por fichero) en bytes: los de `arx config` (vault.quota_mb, vault.max_file_mb) o los de
    por defecto. Un valor raro no desactiva nada: se queda en sus límites."""
    if cfg is None:
        try:
            cfg = config.load_config() or {}
        except Exception:  # noqa: BLE001 - sin configuración legible, los de por defecto
            cfg = {}
    v = cfg.get("vault") if isinstance(cfg.get("vault"), dict) else {}

    def mb(key, default, lo, hi):
        try:
            n = int(v.get(key, default))
        except (TypeError, ValueError):
            n = default
        return min(max(n, lo), hi) << 20
    return mb("quota_mb", VAULT_QUOTA_MB, 64, 1 << 20), mb("max_file_mb", VAULT_FILE_MAX_MB, 1, 1024)


_usage: dict = {"t": None, "n": 0}
USAGE_TTL_S = 30


def vault_usage(fresh: bool = False) -> int:
    """Lo que ocupa la evidencia del vault en disco (bloques de verdad: un fichero disperso cuenta lo que tiene, y un
    contenido repetido, enlazado, una vez; los respaldos de lo vigilado, no: tienen su propio tope por fichero y nunca
    se les niega sitio). Se mide como mucho cada USAGE_TTL_S y se suma lo que Arx copia entre medias: el barrido de
    una intrusión no recorre el vault una vez por fichero."""
    if not fresh and _usage["t"] is not None and time.monotonic() - _usage["t"] < USAGE_TTL_S:
        return _usage["n"]
    seen, total = set(), 0
    try:
        with os.scandir(_vault_dir()) as it:
            for e in it:
                if not e.name.startswith("q-"):
                    continue   # la cuota es de la evidencia: los respaldos de lo vigilado (*.bak) no cuentan (O-11)
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and (st.st_dev, st.st_ino) not in seen:
                    seen.add((st.st_dev, st.st_ino))
                    total += st.st_blocks * 512
    except OSError:
        pass
    _usage.update(t=time.monotonic(), n=total)
    return total


_ZEROS = bytes(1 << 20)


class _TooBig(Exception):
    """Lo copiado ya pasa del tope por fichero (un sistema de ficheros sin SEEK_DATA que devuelve los huecos como
    datos, o un fichero que crece mientras se copia)."""


HASH_CPU_S = 5.0   # tercera ronda (O-N8): lo más que se gasta en el sha256 entero de UN fichero (CPU)


class _Hashes:
    """El sha256 del contenido entero (huecos incluidos, como ceros) mientras quepa en su presupuesto de CPU, y el de
    los tramos con datos y su posición, siempre (por si el entero no llega). `full` es None si se pasó del tope."""

    def __init__(self, budget: float | None = HASH_CPU_S):
        self.full, self.sparse = hashlib.sha256(), hashlib.sha256()
        self.deadline = None if budget is None else time.process_time() + budget

    def _check(self):
        if self.full is not None and self.deadline is not None and time.process_time() > self.deadline:
            self.full = None

    def zeros(self, n: int) -> None:
        if self.full is not None:
            while n > 0 and self.full is not None:
                k = min(len(_ZEROS), n)
                self.full.update(memoryview(_ZEROS)[:k])
                n -= k
                self._check()

    def data(self, off: int, chunk: bytes) -> None:
        if self.full is not None:
            self.full.update(chunk)
            self._check()
        if chunk.count(0) != len(chunk):
            self.sparse.update(off.to_bytes(8, "little") + chunk)

    def result(self) -> dict:
        return {"sha256": self.full.hexdigest() if self.full is not None else None,
                "sparse_sha256": self.sparse.hexdigest()}


def _copy_sparse(src: int, dst: int, size: int, digest, full_hash: bool = True, limit: int | None = None) -> int:
    """Copia `size` bytes de `src` a `dst` sin escribir los huecos (SEEK_DATA/SEEK_HOLE, y un trozo que es todo ceros
    tampoco se escribe: 03-H11, un fichero disperso de 256 MiB con 4 KiB de datos ocupa 4 KiB en el vault). `digest`:
    un hashlib (el contenido entero, huecos como ceros) o un `_Hashes` (el entero con tope de CPU, y el de los datos).
    Lee por pread. `limit`: lo escrito no pasa de ahí (`_TooBig`). Devuelve los bytes copiados (si el fichero menguó
    mientras, menos)."""
    hashes = digest if isinstance(digest, _Hashes) else None
    seek_data, seek_hole = getattr(os, "SEEK_DATA", None), getattr(os, "SEEK_HOLE", None)
    off, written = 0, 0
    while off < size:
        data_at = off
        if seek_data is not None:
            try:
                data_at = min(os.lseek(src, off, seek_data), size)
            except OSError as e:
                data_at = size if e.errno == errno.ENXIO else off   # ENXIO: de aquí al final, hueco
        if data_at > off:   # el hueco: ceros en el hash, nada en el disco
            if hashes is not None:
                hashes.zeros(data_at - off)
            elif full_hash:
                n = data_at - off
                while n > 0:
                    k = min(len(_ZEROS), n)
                    digest.update(memoryview(_ZEROS)[:k])
                    n -= k
            off = data_at
        if off >= size:
            break
        hole_at = size
        if seek_hole is not None:
            try:
                hole_at = min(max(os.lseek(src, off, seek_hole), off + 1), size)
            except OSError:
                hole_at = size
        while off < hole_at:
            chunk = os.pread(src, min(1 << 20, hole_at - off), off)
            if not chunk:
                os.ftruncate(dst, off)
                return off
            if hashes is not None:
                hashes.data(off, chunk)
            elif full_hash:
                digest.update(chunk)
            if chunk.count(0) != len(chunk):   # lo que es todo ceros se queda en hueco también en la copia
                written += len(chunk)
                if limit is not None and written > limit:
                    raise _TooBig()
                view = memoryview(chunk)
                pos = off
                while view:
                    n = os.pwrite(dst, view, pos)
                    view, pos = view[n:], pos + n
            off += len(chunk)
    os.ftruncate(dst, size)   # el tamaño lógico (y el hueco del final, si lo hay)
    return size


def _sha_fd(fd: int, size: int) -> tuple[str, bool]:
    """(sha256 del contenido entero, False) leído por bloques: lo que se compara con el respaldo."""
    h = hashlib.sha256()
    off = 0
    while off < size:
        chunk = os.pread(fd, min(1 << 20, size - off), off)
        if not chunk:
            break
        h.update(chunk)
        off += len(chunk)
    return h.hexdigest(), False


def _hash_only(fd: int, size: int, budget: float | None = HASH_CPU_S) -> dict:
    """El hash de lo que no se copia, en streaming y saltando los huecos (tercera ronda, O-N8): el sha256 entero si cabe
    en su presupuesto de CPU (un fichero lógicamente enorme y disperso no puede tener a Arx hasheando ceros una hora);
    el de los tramos con datos, siempre; y el del primer MiB."""
    hashes = _Hashes(budget)
    seek_data, seek_hole = getattr(os, "SEEK_DATA", None), getattr(os, "SEEK_HOLE", None)
    off = 0
    while off < size:
        data_at = off
        if seek_data is not None:
            try:
                data_at = min(os.lseek(fd, off, seek_data), size)
            except OSError as e:
                data_at = size if e.errno == errno.ENXIO else off
        if data_at > off:
            hashes.zeros(data_at - off)
            off = data_at
        if off >= size:
            break
        hole_at = size
        if seek_hole is not None:
            try:
                hole_at = min(max(os.lseek(fd, off, seek_hole), off + 1), size)
            except OSError:
                hole_at = size
        while off < hole_at:
            chunk = os.pread(fd, min(1 << 20, hole_at - off), off)
            if not chunk:
                break
            hashes.data(off, chunk)
            off += len(chunk)
        else:
            continue
        break
    return {**hashes.result(), "head_sha256": hashlib.sha256(os.pread(fd, 1 << 20, 0)).hexdigest()}


def _same_blob(manifest: dict, digest: str, size: int, exclude: str) -> str | None:
    """Una copia que ya está en el vault con ese mismo contenido (para enlazarla en vez de copiarla otra vez)."""
    for q, m in manifest.items():
        if q == exclude or not isinstance(m, dict) or m.get("sha256") != digest or m.get("hash_only") \
                or m.get("link") is not None or not m.get("quarantined_from"):
            continue
        try:
            st = os.stat(q, follow_symlinks=False)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode) and st.st_size == size and os.path.dirname(q) == str(_vault_dir()):
            return q
    return None


_MAGIC_SOURCE = re.compile(r"/proc/\d+/exe|/proc/self/fd/\d+|/dev/fd/\d+")


def _open_evidence(path: str, source: str | None) -> tuple[int, os.stat_result] | None:
    """El descriptor de lo que se va a guardar (03-H4): nunca un `open()` crudo de una ruta que pueda tocar otro.
    `/proc/<pid>/exe` o `/proc/self/fd/N`: el inodo exacto, por su enlace mágico; cualquier otra ruta, por
    `safepath.open_regular` (sin enlaces de usuario, sin abrir lo que no sea un fichero regular)."""
    from arx.modules import safepath
    where = source or path
    if isinstance(where, str) and _MAGIC_SOURCE.fullmatch(where):
        return safepath.open_source(where)
    return safepath.open_regular(where)


class Kept(str):
    """La entrada del vault (su ruta) y cómo quedó lo que había en su sitio (`how`):
      · "moved": salió a la cuarentena (`arx restore` lo devuelve);
      · "copy": solo se copió, nada salió de su sitio (lo que corre desde memoria; o no se pudo quitar);
      · "link": era un enlace y salió él mismo (su destino ni se abrió);
      · "neutralized": no cabía en el vault y había que retirarlo: se quedó en su sitio sin permisos y de root
        (`arx restore` le devuelve su modo y su dueño). Nunca queda vivo y ejecutable. Con `unlinked`, el inodo tenía
        otros nombres (enlaces duros) y ESE nombre se quitó;
      · "renamed": además se apartó en su sitio a un nombre que su lector ignora."""

    how = "moved"
    unlinked = False

    def __new__(cls, value: str, how: str = "moved", unlinked: bool = False):
        obj = str.__new__(cls, value)
        obj.how = how
        obj.unlinked = unlinked
        return obj


def kept_text(q, path: str) -> str:
    """Lo que se dice de una entrada según cómo quedó (`Kept.how`)."""
    how = getattr(q, "how", "moved")
    name = os.path.basename(str(q))
    if how == "neutralized" and getattr(q, "unlinked", False):   # verificación final (N4): ese nombre ya no está
        return tr("{path} could not be kept in the vault: that name was removed, and the file (it has other names) was "
                  "left with no permissions and owned by root (arx restore {q} puts it back)", path=printable(path),
                  q=name)
    if how == "neutralized":
        return tr("{path} could not be kept in the vault: left where it is with no permissions and owned by root, so "
                  "its account can neither run nor read it (arx restore {q} gives them back)", path=printable(path),
                  q=name)
    if how == "renamed":
        return tr("{path} could not be kept in the vault: renamed in place to a name its reader ignores, with no "
                  "permissions and owned by root (arx restore {q} puts it back)", path=printable(path), q=name)
    if how == "copy":
        return tr("copy kept in quarantine: {q}; the file could not be removed from {path}", q=name,
                  path=printable(path))
    return tr("{path} moved to quarantine (arx restore {q} puts it back)", path=printable(path), q=name)


def quarantine_file(path: str, source: str | None = None, remove: bool = True,
                    restorable: bool | None = None, bfp: str | None = None,
                    fd: int | None = None, no_copy: bool = False, persistence: bool = False,
                    hash_budget: float | None = HASH_CPU_S) -> Kept | None:
    """Mueve un fichero al vault en cuarentena (evidencia preservada). Devuelve su entrada (`Kept`).

    `source` es de dónde leerlo si ya no está en `path`: un dropper que se borró a sí mismo solo
    sigue en /proc/<pid>/exe. `fd`, un descriptor ya validado por quien llama (lo cierra él). Lo que
    controla el atacante no debe colgar a Arx: un FIFO en la ruta bloquearía `open()` para siempre, un
    enlace a un dispositivo lo abriría (03-H4), y un fichero enorme llenaría el disco de evidencia (03-H11).

    Un ENLACE en `path` (una unidad habilitada como persistencia: `*.wants/x.service → …`) se pone en cuarentena él
    mismo: su destino se anota y nunca se abre (revisión de la pista: 0.1.2 lo rechazaba y la persistencia se quedaba).
    Lo que no cabe en el vault (tope por fichero contado en bloques de verdad, o la cuota aun liberando copias de solo
    evidencia) deja su hash; si había que retirarlo, se neutraliza en su sitio (`Kept.how`); si no, None.
    `no_copy`: el barrido de una intrusión ya copió su cupo. `persistence`: lo plantado en un sitio que lee root (cron,
    systemd, sudoers.d, profile.d): si es pequeño se copia siempre; si no cabe, se aparta con un nombre que su lector
    ignora (tercera ronda, O-N1)."""
    if fd is None and source is None:
        from arx.modules import safepath
        link = safepath.read_link(path)
        if link is not None:
            return _keep_link(path, link[0], link[1], remove, restorable, bfp)
    own = None
    if fd is None:
        got = _open_evidence(path, source)
        if got is None:
            return None
        own, st = got
        fd = own
    else:
        try:
            st = os.fstat(fd)
        except OSError:
            return None
        if not stat.S_ISREG(st.st_mode):
            return None
    try:
        return _keep(fd, st, path, remove, restorable, bfp, no_copy, persistence, hash_budget)
    except OSError:
        return None
    finally:
        if own is not None:
            os.close(own)


def _stamp(path: str) -> str:
    return f"{_now().strftime('%Y%m%d%H%M%S')}-{secrets.token_hex(2)}-{os.path.basename(path)[:100]}"


def _manifest_put(q, entry: dict) -> None:
    manifest = config.read_json(_vault_manifest_path(), {})
    manifest[str(q)] = entry
    config.write_json(_vault_manifest_path(), manifest)


def _keep_link(path: str, target: str, lst: os.stat_result, remove: bool, restorable: bool | None,
               bfp: str | None) -> Kept:
    from arx.modules import safepath
    q = _vault_dir() / f"q-{_stamp(path)}"
    entry = {"quarantined_from": path, "link": target, "uid": lst.st_uid, "gid": lst.st_gid, "sha256": None,
             "at": _iso(_now()), **({"bfp": bfp} if bfp else {})}
    how = "copy"
    if remove and safepath.unlink(path, expect=(lst.st_dev, lst.st_ino)):
        how = "link"
    elif not (remove if restorable is None else restorable):
        entry["copy"] = True
    if remove and how == "copy":
        entry["copy"] = True
    _manifest_put(q, entry)
    return Kept(str(q), how)


ROTATE_KEEP_PER_INCIDENT = 2   # las copias más recientes de cada incidente nunca se rotan


def _make_room(need: int, quota: int, bfp: str | None = None) -> int:
    """Para retirar algo que no cabe: las copias de SOLO evidencia más antiguas (lo que corría desde memoria, un minero
    copiado sin quitar nada) se quedan en su hash y salen del vault, hasta que quepa. Nunca un respaldo de lo vigilado
    ni lo que `arx restore` tiene que devolver. Devuelve cuántas se rotaron.

    Tercera ronda (S-D): la cuenta podía provocarlo a demanda para borrar las pruebas de otros incidentes. Ahora nunca
    se rotan las del incidente en curso (`bfp`), cada incidente conserva sus ROTATE_KEEP_PER_INCIDENT copias más
    recientes, y lo rotado se avisa (alto) con qué era."""
    manifest = config.read_json(_vault_manifest_path(), {})
    groups: dict[str, list[tuple[str, int, str]]] = {}
    for i, (q, m) in enumerate(manifest.items()):   # el orden del manifiesto desempata (la hora va por segundos)
        if isinstance(m, dict) and m.get("quarantined_from") and m.get("copy") and not m.get("hash_only") \
                and m.get("link") is None and not m.get("neutralized"):
            groups.setdefault(str(m.get("bfp") or m.get("quarantined_from")), []).append((str(m.get("at") or ""), i, q))
    olds = []
    for key, items in groups.items():
        if bfp and key == bfp:
            continue   # las pruebas del incidente que se está conteniendo, nunca
        items.sort()
        olds += items[:-ROTATE_KEEP_PER_INCIDENT] if len(items) > ROTATE_KEEP_PER_INCIDENT else []
    olds.sort()
    rotated = []
    for _at, _i, q in olds:
        if vault_usage(fresh=True) + need <= quota:
            break
        try:
            os.unlink(q)
        except OSError:
            continue
        manifest[q] = {**manifest[q], "hash_only": True, "rotated": _iso(_now()),
                       "why": tr("rotated out of the vault to make room for something that had to be removed")}
        rotated.append(str(manifest[q].get("quarantined_from")))
    if rotated:
        config.write_json(_vault_manifest_path(), manifest)
        record({"kind": "vault_rotated", "sev": "high",
                "detail": tr("{n} evidence-only copies rotated out of the vault", n=len(rotated)),
                "result": rotated[:20]})
    return len(rotated)


def _keep(fd: int, st: os.stat_result, path: str, remove: bool, restorable: bool | None,
          bfp: str | None, no_copy: bool = False, persistence: bool = False,
          hash_budget: float | None = HASH_CPU_S) -> Kept | None:
    from arx.modules import safepath, selinux
    quota, cap = _vault_limits()
    stamp = _stamp(path)
    meta = {"quarantined_from": path, "mode": stat.S_IMODE(st.st_mode), "uid": st.st_uid, "gid": st.st_gid,
            "size": st.st_size, "at": _iso(_now()), **({"bfp": bfp} if bfp else {})}
    label = selinux.label_of(fd)  # la del fichero que se leyó, para devolverlo como era
    if label:
        meta["selinux"] = label
    caps = _file_caps(fd)   # tercera ronda (O-N6): sus capacidades vuelven con él (un chown las borra)
    if caps:
        meta["caps"] = caps
    # Revisión de la pista: el tope era por tamaño lógico y `truncate -s 65M` (4 KiB de verdad) dejaba en su sitio una
    # webshell o un dropper. Ahora cuenta lo que ocupa (bloques); el hash, aparte y acotado.
    alloc = st.st_blocks * 512
    # lo pequeño de persistencia se copia siempre; lo demás deja libre la reserva (O-N1)
    small = persistence and alloc <= PERSIST_SMALL and st.st_size <= PERSIST_SMALL
    limit = quota if small else quota - quota // VAULT_RESERVE_FRACTION
    why = None
    if no_copy and not small:
        why = tr("the copy limit of this containment was reached")
    elif alloc > cap:
        why = tr("larger than the per-file limit of the vault ({n} MiB)", n=cap >> 20)
    elif not small and vault_usage() + alloc > limit:
        if remove:
            _make_room(alloc, limit, bfp)
        if vault_usage(fresh=True) + alloc > limit:
            why = tr("the vault is at its quota ({n} MiB)", n=quota >> 20)
    if why is None:
        q = _vault_dir() / f"q-{stamp}"
        digest = _Hashes(hash_budget)   # el sha256 entero en streaming, con tope de CPU (tercera ronda, O-N8)
        out = os.open(q, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            size = _copy_sparse(fd, out, st.st_size, digest, limit=cap)
        except _TooBig:
            os.close(out)
            os.unlink(q)
            why = tr("larger than the per-file limit of the vault ({n} MiB)", n=cap >> 20)
        except OSError:
            os.close(out)
            os.unlink(q)
            raise
    if why is not None:
        if remove:   # 0.1.2 · límites (L4-6): lo que no cabe se MUEVE sin copiar (mismo montaje), antes que dejarlo
            moved = _move_without_copy(fd, st, path, meta, why, stamp, hash_budget)
            if moved is not None:
                return moved
        return _keep_without_copy(fd, st, path, meta, remove, cap, why, stamp, persistence, hash_budget)
    meta.update(**digest.result(), size=size)
    manifest = config.read_json(_vault_manifest_path(), {})
    same = _same_blob(manifest, meta["sha256"], size, str(q)) if meta["sha256"] else None
    if same:   # el mismo contenido ya está: un enlace duro en vez de otra copia (cada entrada sigue con su id)
        os.close(out)
        try:
            os.unlink(q)
            os.link(same, q)
            meta["dedup"] = os.path.basename(same)
        except OSError:
            if not os.path.exists(q):
                return None
    else:
        try:
            _usage["n"] += os.fstat(out).st_blocks * 512
        finally:
            os.close(out)
    how = "moved" if remove else "copy"
    # solo una copia (memfd, contenedor, minero): nada salió de su sitio y nada vuelve a él. La ruta puede ser la de
    # dentro de un contenedor: «restaurarla» crearía el binario en el host
    if not (remove if restorable is None else restorable):
        meta["copy"] = True
    # sin seguir enlaces por el camino, y solo si ese nombre sigue siendo lo que se copió (03-H4); si no se pudo, no
    # se dice «en cuarentena»: queda como copia y se avisa
    if remove and not safepath.unlink(path, expect=(st.st_dev, st.st_ino)):
        meta["copy"], how = True, "copy"
        record({"kind": "quarantine_not_removed", "sev": "high", "detail": path,
                "result": tr("a copy was kept, but the file could not be removed from its place (it changed, or the "
                             "path is not safe)")})
    manifest[str(q)] = meta
    config.write_json(_vault_manifest_path(), manifest)
    return Kept(str(q), how)


# ── mover sin copiar lo que no cabe en el vault (0.1.2 · límites, L4-6) ─────────────────────────────────────────────
# Lo que pasaba de 64 MiB reales (o no cabía en la cuota) se neutralizaba en su sitio: sin permisos y de root, pero ahí.
# Copiarlo cuesta lo que ocupa y la cuota existe para que la evidencia no llene el disco; pero MOVERLO dentro del mismo
# sistema de ficheros no cuesta nada: un `rename` cambia un nombre de sitio y los bloques son los mismos (ni un byte más
# de disco, ni lectura, ni tiempo). Por orden:
#   1. `rename` al vault, si está en el mismo montaje (un servidor de una sola partición: lo normal);
#   2. FICLONE (reflink) al vault y quitar el nombre: mismo sistema de ficheros por otro montaje (un bind mount, un
#      subvolumen), en Btrfs, XFS con reflink, bcachefs u OCFS2; los bloques se comparten (copy-on-write) y, al quitar
#      el original, son solo de la copia: tampoco ocupa más (ioctl_ficlone(2); entre montajes del mismo superbloque desde
#      Linux 5.18);
#   3. `rename` a una carpeta de cuarentena de root (0700) en la raíz de SU montaje (`<montaje>/.arx-quarantine`), si
#      esa raíz es de root y nadie más puede escribirla (o tiene el bit pegajoso, como /tmp): mismo montaje, sin copiar.
# Además el inodo queda de root y sin permisos (sus otros nombres, si los tiene, ya no sirven). Lo movido no cuenta en
# la cuota (ocupa lo que ya ocupaba) ni se rota nunca. `arx restore` lo devuelve con su dueño y su modo.
# Lo único que no se puede mover sin copiar es lo que vive en un sistema de ficheros de solo lectura, en un fichero
# montado por bind, o bajo una raíz de montaje que escribe otro: ahí sigue la neutralización en su sitio (copiarlo
# exigiría tanto sitio libre como ocupa, que es justo lo que no hay).
FICLONE = 0x40049409
QUARANTINE_DIR = ".arx-quarantine"


def _mount_point_of(fd: int) -> str | None:
    """El punto de montaje del montaje de `fd` (por su mnt_id en fdinfo: sin tocar el sistema de ficheros)."""
    from arx.modules import fusefence
    m = fusefence.mount_of_fd(fd)
    return m["point"] if m and not m.get("foreign_ns") else None


def _mount_quarantine_dir(point: str) -> int | None:
    """La carpeta de cuarentena de root (0700) en la raíz del montaje `point`, abierta; None si esa raíz no es de fiar
    (no es de root, o la puede escribir otro sin bit pegajoso) o la carpeta no es la de Arx."""
    from arx.modules import safepath
    rfd = safepath.open_dir(point) if point != "/" else os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    if rfd is None:
        return None
    try:
        rst = os.fstat(rfd)
        if rst.st_uid != 0 or (rst.st_mode & 0o022 and not rst.st_mode & stat.S_ISVTX):
            return None
        try:
            os.mkdir(QUARANTINE_DIR, 0o700, dir_fd=rfd)
        except FileExistsError:
            pass
        qfd = os.open(QUARANTINE_DIR, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0), dir_fd=rfd)
        qst = os.fstat(qfd)
        if qst.st_uid != 0 or stat.S_IMODE(qst.st_mode) != 0o700 or qst.st_dev != rst.st_dev:
            os.close(qfd)
            return None
        return qfd
    except OSError:
        return None
    finally:
        os.close(rfd)


MOVED_MAX = 512   # revisión L4 (B2): lo apartado sin copiar, como mucho (después, neutralizado en su sitio)
VOLATILE_FS = ("tmpfs", "ramfs", "devtmpfs")


def _copy_xattrs(src_fd: int, dst_fd: int) -> int:
    """Revisión L4 (B2): FICLONE copia los datos, no los atributos: ACL (system.posix_acl_*), capacidades
    (security.capability), etiquetas y user.*. Se copian todos los que se puedan leer. Devuelve cuántos."""
    if not hasattr(os, "listxattr"):
        return 0
    n = 0
    try:
        names = os.listxattr(src_fd)
    except OSError:
        return 0
    for name in names:
        try:
            os.setxattr(dst_fd, name, os.getxattr(src_fd, name))
            n += 1
        except OSError:
            continue
    return n


def _ficlone_into(src_fd: int, vdir: int, name: str) -> tuple[int, int] | None:
    """La copia por reflink en `vdir/name`, con sus atributos: su (dev, ino), o None si no se pudo."""
    import fcntl
    try:
        out = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=vdir)
    except OSError:
        return None
    try:
        fcntl.ioctl(out, FICLONE, src_fd)
        _copy_xattrs(src_fd, out)
        os.fsync(out)
        st = os.fstat(out)
        return (st.st_dev, st.st_ino)
    except OSError:
        with contextlib.suppress(OSError):
            os.unlink(name, dir_fd=vdir)
        return None
    finally:
        os.close(out)


def _handle_of(dirfd: int, name: str) -> dict | None:
    """Revisión L4 (punto 9 de L4-6): el file handle del inodo apartado (name_to_handle_at): con él, `arx restore` lo
    encuentra aunque su nombre en la carpeta de root haya desaparecido. None fuera de Linux o si el sistema de ficheros
    no los da."""
    if not sys.platform.startswith("linux"):
        return None
    import ctypes
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        buf = ctypes.create_string_buffer(8 + 128)
        ctypes.memmove(buf, (128).to_bytes(4, sys.byteorder), 4)
        mnt = ctypes.c_int()
        if libc.name_to_handle_at(dirfd, os.fsencode(name), buf, ctypes.byref(mnt), 0) != 0:
            return None
        size = int.from_bytes(buf.raw[:4], sys.byteorder)
        htype = int.from_bytes(buf.raw[4:8], sys.byteorder, signed=True)
        return {"type": htype, "bytes": buf.raw[8:8 + size].hex()}
    except (OSError, AttributeError, ValueError):
        return None


def _open_by_handle(mount_fd: int, handle: dict) -> int | None:
    """El inodo de un file handle (open_by_handle_at, O_PATH), o None."""
    if not (sys.platform.startswith("linux") and isinstance(handle, dict)):
        return None
    import ctypes
    try:
        raw = bytes.fromhex(str(handle.get("bytes")))
        buf = ctypes.create_string_buffer(len(raw).to_bytes(4, sys.byteorder)
                                          + int(handle.get("type")).to_bytes(4, sys.byteorder, signed=True) + raw)
        fd = ctypes.CDLL(None, use_errno=True).open_by_handle_at(mount_fd, buf, getattr(os, "O_PATH", 0))
        return fd if fd >= 0 else None
    except (OSError, AttributeError, ValueError, TypeError):
        return None


def _relink_by_handle(dirfd: int, name: str, handle: dict, expect: tuple[int, int]) -> bool:
    """Le vuelve a dar `name` (en `dirfd`) al inodo del handle, si es `expect` (linkat con AT_EMPTY_PATH)."""
    fd = _open_by_handle(dirfd, handle)
    if fd is None:
        return False
    try:
        st = os.fstat(fd)
        if (st.st_dev, st.st_ino) != tuple(expect):
            return False
        import ctypes
        at_empty_path = 0x1000
        return ctypes.CDLL(None, use_errno=True).linkat(fd, b"", dirfd, os.fsencode(name), at_empty_path) == 0
    except OSError:
        return False
    finally:
        os.close(fd)


_EMPTY = "vault-empty"


_HOST_NS = r"""
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
op, src, target, other = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4] == "1"
dev, ino = int(sys.argv[5]), int(sys.argv[6])
if other:   # el espacio de montajes de PID 1: lo que se monta ahí lo ve todo el sistema (y llega al del servicio)
    fd = os.open("/proc/1/ns/mnt", os.O_RDONLY)
    if libc.setns(fd, 0x20000) != 0:
        sys.exit(3)
    os.chdir("/")
t = os.fsencode(target)
if op == "mount":
    # por el inodo, no por el texto: O_PATH sin seguir enlaces, se comprueba que es ESE fichero y se monta encima de
    # su descriptor (/proc/self/fd/N); un enlace o un cambio de nombre en medio no lleva el tapado a otro sitio
    fd = os.open(target, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    st = os.fstat(fd)
    if (st.st_dev, st.st_ino) != (dev, ino):
        sys.exit(7)
    if libc.mount(os.fsencode(src), os.fsencode(f"/proc/self/fd/{fd}"), None, 4096, None) != 0:
        sys.exit(4)
    if libc.mount(None, t, None, 4096 | 32 | 1, None) != 0:
        libc.umount2(t, 2 | 8)
        sys.exit(5)
elif libc.umount2(t, 8) != 0:   # UMOUNT_NOFOLLOW
    sys.exit(6)
"""


def _host_mount(op: str, target: str, src: str = "", expect: tuple[int, int] = (0, 0)) -> bool:
    """Revisión L4 ronda 2 (N3): montar (o desmontar) en el espacio de montajes de PID 1, no en el del servicio. Con
    ReadOnlyPaths=, systemd da al servicio su propio espacio en propagación «slave»: lo montado ahí no lo veía nadie
    más, y fuera el fichero seguía ejecutándose. Un proceso auxiliar de un solo hilo entra (setns) y lo hace; lo que se
    monta en el de PID 1 llega también al del servicio."""
    try:
        other = os.readlink("/proc/self/ns/mnt") != os.readlink("/proc/1/ns/mnt")
    except OSError:
        other = False
    try:
        r = subprocess.run([sys.executable, "-I", "-S", "-c", _HOST_NS, op, src, target, "1" if other else "0",
                            str(int(expect[0])), str(int(expect[1]))],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=15, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0


def _is_dir_safe(path: str) -> bool:
    """¿Es un directorio? Por el trabajador con plazo (la raíz de otro proceso puede estar en su FUSE: ronda 2, N8)."""
    from arx.modules import fsworker
    st = fsworker.stat(path)
    return bool(st) and stat.S_ISDIR(st["mode"])


def _overmount(path: str, st: os.stat_result) -> bool:
    """Revisión L4 (punto 9 de L4-6): lo que no se puede mover ni cambiar (un sistema de ficheros de solo lectura) se
    tapa sin copiar: se monta encima, en solo lectura, un fichero vacío de root sin permisos. Quien abra esa ruta ve
    eso; el original sigue intacto debajo (evidencia) y `arx restore` lo destapa (umount). Solo root y en Linux; en el
    espacio de montajes de todo el sistema (ronda 2, N3)."""
    if not (sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0):
        return False
    run = config.run_dir()
    if run is None:
        return False
    try:
        os.makedirs(run, mode=0o700, exist_ok=True)
        empty = os.path.join(run, _EMPTY)
        fd = os.open(empty, os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0)
        os.fchown(fd, 0, 0)
        os.fchmod(fd, 0)
        os.close(fd)
    except OSError:
        return False
    return _host_mount("mount", path, empty, (st.st_dev, st.st_ino))


def reapply_overmounts() -> int:
    """Al arrancar el servicio (revisión L4 ronda 3): lo que el vault dice «tapado» y ya no lo está (un reinicio del
    equipo deshace los montajes) se vuelve a tapar si sigue siendo ESE fichero (dev e inodo); si no, se avisa."""
    from arx.modules import fsworker, fusefence
    n = 0
    fusefence.invalidate()
    for _q, meta in (config.read_json(_vault_manifest_path(), {}) or {}).items():
        if not (isinstance(meta, dict) and meta.get("overmounted") and meta.get("quarantined_from")):
            continue
        dest = str(meta["quarantined_from"])
        m = fusefence.mount_for(dest)
        if m and m.get("point") == os.path.normpath(dest) and str(m.get("root", "")).endswith(_EMPTY):
            continue
        st = fsworker.stat(dest, follow=False)
        same = st is not None and (st["dev"], st["ino"]) == (meta.get("dev"), meta.get("ino"))
        if same and _overmount(dest, os.stat_result((st["mode"], st["ino"], st["dev"], st["nlink"], st["uid"],
                                                     st["gid"], st["size"], 0, 0, 0))):
            n += 1
            continue
        record({"kind": "evidence_overmount_lost", "sev": "high", "detail": dest,
                "result": tr("what Arx had covered on a read-only filesystem is no longer covered and could not be "
                             "covered again ({why}): review it", why=tr("it is no longer the same file") if not same
                             else tr("the mount failed"))})
    return n


def _unovermount(path: str) -> bool:
    """Quita lo que `_overmount` puso encima de `path` (solo si lo que hay montado ahí es el fichero vacío de Arx)."""
    from arx.modules import fusefence
    fusefence.invalidate()
    m = fusefence.mount_for(path)
    if not m or m.get("point") != os.path.normpath(path) or not str(m.get("root", "")).endswith(_EMPTY):
        return False
    return _host_mount("umount", path)


def _move_without_copy(fd: int, st: os.stat_result, path: str, meta: dict, why: str, stamp: str,
                       hash_budget: float | None = HASH_CPU_S) -> Kept | None:
    """Lo que no cabe en el vault, fuera de su sitio sin copiar (ver arriba). None si no se pudo (el que llama lo
    neutraliza en su sitio)."""
    from arx.modules import fusefence, safepath
    if not isinstance(path, str) or not path.startswith("/") or _MAGIC_SOURCE.fullmatch(path) \
            or fusefence.risky(path) is not None:
        return None
    if st.st_nlink > 1 and st.st_uid == 0:
        return None   # de root con otros nombres: puede ser de otro (la regla de `_keep_without_copy`)
    if sum(1 for e in (config.read_json(_vault_manifest_path(), {}) or {}).values()
           if isinstance(e, dict) and e.get("moved")) >= MOVED_MAX:
        return None   # revisión L4 (B2): con tope; lo que pase, neutralizado en su sitio
    expect = (st.st_dev, st.st_ino)
    entry = {**meta, **_hash_only(fd, st.st_size, hash_budget), "moved": True, "why": why, "dev": st.st_dev,
             "ino": st.st_ino}
    if st.st_nlink > 1:
        entry["other_names"] = _other_names(path, st)
    name = f"m-{stamp}"
    vdir = os.open(_vault_dir(), os.O_RDONLY | os.O_DIRECTORY)
    try:
        how = safepath.move_out(path, expect, vdir, name)
        where = str(_vault_dir() / name)
        clone = _ficlone_into(fd, vdir, name) if how == "xdev" else None
        if how == "ok":
            entry["move"] = "rename"
            entry["handle"] = _handle_of(vdir, name)
        elif clone:
            entry["move"] = "reflink"
            entry["copy_dev"], entry["copy_ino"] = clone
            if not safepath.unlink(path, expect=expect):
                entry["copy"] = True   # la copia (sin coste) queda; el original no se pudo quitar
        elif how == "xdev":
            from arx.modules import fusefence
            m = fusefence.mount_of_fd(fd)
            if m is None or m.get("fstype") in VOLATILE_FS:
                return None   # revisión L4 (B2): en un tmpfs se perdería con el arranque (y ocupa memoria)
            point = _mount_point_of(fd)
            qfd = _mount_quarantine_dir(point) if point else None
            if qfd is None:
                return None
            try:
                if safepath.move_out(path, expect, qfd, name) != "ok":
                    return None
                entry["handle"] = _handle_of(qfd, name)
            finally:
                os.close(qfd)
            entry["move"] = "mount"
            where = os.path.join(point, QUARANTINE_DIR, name)
        else:
            return None
    finally:
        os.close(vdir)
    entry["moved_to"] = where
    try:   # el inodo, de root y sin permisos (también para sus otros nombres); su modo y dueño quedan anotados
        try:
            os.fchown(fd, 0, 0)
        except PermissionError:
            if hasattr(os, "geteuid") and os.geteuid() == 0:
                raise
        os.fchmod(fd, 0)
    except OSError:
        pass
    q = _vault_dir() / name
    _manifest_put(q, entry)
    record({"kind": "evidence_moved", "sev": "med", "detail": path,
            "result": tr("it did not fit in the vault ({why}): moved without copying to {where} (same filesystem, no "
                         "extra disk), with no permissions and owned by root; arx restore {q} puts it back", why=why,
                         where=printable(where), q=os.path.basename(str(q)))})
    return Kept(str(q), "copy" if entry.get("copy") else "moved")


def _keep_without_copy(fd: int, st: os.stat_result, path: str, meta: dict, remove: bool, cap: int, why: str,
                       stamp: str, persistence: bool = False, hash_budget: float | None = HASH_CPU_S) -> Kept | None:
    """Lo que no cabe: su hash (acotado) y sus metadatos. Si había que retirarlo, se neutraliza por su descriptor:
    sin permisos y de root (su modo y dueño quedan anotados: `arx restore` se los devuelve). Nunca queda en su sitio
    vivo y ejecutable para su cuenta.

    Revisión de la pista (S-B): con un `ln` la cuenta subía nlink a 2 y ya nada se neutralizaba. Un inodo de la cuenta
    (no de root) con otros nombres se neutraliza igual (el modo es del inodo: vale para todos sus nombres) y además se
    quita ESTE nombre (unlink del mismo inodo); los otros nombres del mismo directorio quedan anotados para que
    `arx restore` lo devuelva. Uno de root con otros nombres no se toca (puede ser de otro): se avisa."""
    from arx.modules import safepath
    entry = {**meta, **_hash_only(fd, st.st_size, hash_budget), "hash_only": True, "why": why,
             "dev": st.st_dev, "ino": st.st_ino}
    neutralized = False
    if remove and (st.st_nlink == 1 or st.st_uid != 0):
        if st.st_nlink > 1:
            entry["other_names"] = _other_names(path, st)
        try:
            try:
                os.fchown(fd, 0, 0)
            except PermissionError:
                if hasattr(os, "geteuid") and os.geteuid() == 0:
                    raise
            os.fchmod(fd, 0)
            neutralized = True
        except OSError as e:
            neutralized = False
            # revisión L4 (punto 9 de L4-6): en un sistema de ficheros de solo lectura ni se mueve ni se cambia: se
            # tapa montando encima un fichero vacío de root, en solo lectura; el original queda intacto debajo
            if e.errno == errno.EROFS and _overmount(path, st):
                neutralized = True
                entry["overmounted"] = True
        if neutralized and not entry.get("overmounted") and st.st_nlink > 1 \
                and safepath.unlink(path, expect=(st.st_dev, st.st_ino)):
            entry["unlinked"] = True
        elif neutralized and not entry.get("overmounted") and (persistence or st.st_uid == 0):
            # Tercera ronda (O-N1): el modo 0 no detiene a root, y root es quien lee cron, systemd, sudoers.d o
            # profile.d. Se aparta en su mismo directorio a un nombre que esos lectores ignoran (empieza por «.»,
            # lleva «.» y acaba en «~»: cron, sudo, *.sh y los sufijos de systemd lo descartan) y se comprueba
            hidden = safepath.hide_in_place(path, (st.st_dev, st.st_ino))
            if hidden:
                entry["renamed_to"] = hidden
                entry["effect"] = _check_removed(path)
    elif remove:
        record({"kind": "evidence_not_neutralized", "sev": "high", "detail": path,
                "result": tr("it did not fit in the vault ({why}) and it is owned by root with other names (hard "
                             "links): not touched, review it", why=why)})
    if neutralized:
        q = _vault_dir() / f"n-{stamp}"
        entry["neutralized"] = True
    else:
        q = _vault_dir() / f"h-{stamp}"
        entry["copy"] = True
    _manifest_put(q, entry)
    if neutralized and entry.get("renamed_to"):
        ok = entry.get("effect") in (None, "gone", "not-found")
        record({"kind": "evidence_neutralized", "sev": "high" if ok else "crit", "detail": path,
                "result": tr("it did not fit in the vault ({why}): renamed in place to {name}, a name its reader "
                             "ignores, with no permissions and owned by root; arx restore {q} puts it back",
                             why=why, name=os.path.basename(entry["renamed_to"]), q=os.path.basename(str(q)))
                + ("" if ok else tr(" · CHECK IT: its reader still has it loaded ({effect})",
                                    effect=str(entry.get("effect"))))})
        return Kept(str(q), "renamed")
    if neutralized:
        record({"kind": "evidence_neutralized", "sev": "high", "detail": path,
                "result": tr("it did not fit in the vault ({why}): that name was removed, and the file (it has other "
                             "names) was left with no permissions and owned by root; arx restore {q} puts it back",
                             why=why, q=os.path.basename(str(q))) if entry.get("unlinked") else
                tr("it did not fit in the vault ({why}): left where it is with no permissions and owned by "
                   "root, so its account can neither run nor read it; arx restore {q} gives them back",
                   why=why, q=os.path.basename(str(q)))})
        return Kept(str(q), "neutralized", unlinked=bool(entry.get("unlinked")))
    record({"kind": "evidence_hash_only", "sev": "high" if remove else "med", "detail": path,
            "result": tr("only its hash and metadata were kept ({why}); the file was not moved", why=why)})
    return None


_SYSTEMD_UNIT_DIRS = ("/etc/systemd/system/", "/run/systemd/system/", "/usr/lib/systemd/system/",
                      "/lib/systemd/system/", "/usr/local/lib/systemd/system/", "/etc/systemd/user/")


def _check_removed(path: str) -> str:
    """Después de apartar algo: ¿su lector lo ha dejado? Una unidad de systemd: se recarga y su LoadState tiene que ser
    «not-found» (si sigue «loaded», se dice). Lo demás: que el nombre ya no exista."""
    if os.path.lexists(path):
        return "still-there"
    if os.path.dirname(path) + "/" in _SYSTEMD_UNIT_DIRS and shutil.which("systemctl"):   # una unidad, no un drop-in
        unit = os.path.basename(path)
        if not re.fullmatch(r"[A-Za-z0-9@_.:\\-]{1,200}\.(?:service|timer|socket|path|mount|automount|target|"
                            r"slice|scope|swap|device)", unit):
            return "gone"
        try:
            subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=60)
            r = subprocess.run(["systemctl", "show", "-p", "LoadState", "--value", unit], capture_output=True,
                               text=True, timeout=15)
            return (r.stdout or "").strip() or "?"
        except (OSError, subprocess.TimeoutExpired):
            return "?"
    return "gone"


def _file_caps(fd: int) -> str | None:
    """Las capacidades de fichero (security.capability) en base64, o None. El fchown que neutraliza las borra."""
    if not hasattr(os, "getxattr"):
        return None
    try:
        import base64
        return base64.b64encode(os.getxattr(fd, "security.capability")).decode("ascii")
    except OSError:
        return None


def _caps_bytes(meta: dict) -> bytes | None:
    try:
        import base64
        return base64.b64decode(meta["caps"]) if meta.get("caps") else None
    except (ValueError, TypeError):
        return None


def _other_names(path: str, st: os.stat_result, limit: int = 4096) -> list[str]:
    """Los otros nombres de ese mismo inodo en su directorio (lo habitual de un `ln` del atacante), para devolverlo."""
    d, base = os.path.dirname(path), os.path.basename(path)
    out = []
    try:
        with os.scandir(d) as it:
            for n, e in enumerate(it):
                if n >= limit or len(out) >= 16:
                    break
                try:
                    est = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if e.name != base and (est.st_dev, est.st_ino) == (st.st_dev, st.st_ino):
                    out.append(os.path.join(d, e.name))
    except OSError:
        pass
    return out


def list_quarantine() -> list[dict]:
    manifest = config.read_json(_vault_manifest_path(), {})
    out = []
    for q, m in manifest.items():
        if not (isinstance(m, dict) and m.get("quarantined_from")):
            continue
        item = {"id": os.path.basename(q), "origin": m.get("quarantined_from"), "sha256": m.get("sha256"),
                "at": m.get("at"), "copy": bool(m.get("copy")), "bfp": m.get("bfp")}
        if m.get("link") is not None:
            item["link"] = m["link"]
        if m.get("neutralized"):
            item["neutralized"] = True
            if m.get("renamed_to"):
                item["renamed_to"] = m["renamed_to"]
            if m.get("unlinked"):
                item["unlinked"] = True
        elif m.get("hash_only"):
            item.update(hash_only=True, size=m.get("size"))
        if m.get("moved"):   # L4-6: movido sin copiar
            item.update(moved_to=m.get("moved_to"), size=m.get("size"))
        out.append(item)
    return out


def forget_quarantined(qid: str) -> str | None:
    """`arx restore --forget <id>` (la palabra la verifica el llamador): la entrada sale del vault y su copia se borra
    (libera sitio). Lo puesto en cuarentena ya no se podrá devolver; lo neutralizado se queda como está."""
    with config.locked():
        manifest = config.read_json(_vault_manifest_path(), {})
        q = next((k for k, m in manifest.items()
                  if os.path.basename(k) == qid and isinstance(m, dict) and m.get("quarantined_from")), None)
        if q is None:
            return None
        meta = manifest.pop(q)
        try:
            os.unlink(str(meta.get("moved_to") or q) if meta.get("moved") else q)   # L4-6: donde se movió
        except OSError:
            pass
        config.write_json(_vault_manifest_path(), manifest)
    _usage["t"] = None
    record({"kind": "quarantine_forgotten", "sev": "med", "detail": meta.get("quarantined_from"), "result": qid})
    return tr("{q} forgotten: it is no longer in the vault", q=qid)


def restore_quarantined(qid: str) -> str | None:
    """Devuelve un fichero de la cuarentena a su sitio (la palabra la verifica el llamador).

    Nunca pisa lo que haya ahora en esa ruta. None si no hay nada con ese id.
    """
    from arx.modules import safepath
    with config.locked():
        manifest = config.read_json(_vault_manifest_path(), {})
        q = next((k for k, m in manifest.items()
                  if os.path.basename(k) == qid and m.get("quarantined_from")), None)
        if q is None:
            return None
        meta = manifest[q]
        dest = meta["quarantined_from"]
        if meta.get("overmounted"):   # tapado con un montaje encima (solo lectura): se destapa
            if not _unovermount(dest):
                return tr("{dest} is no longer the file Arx neutralized: nothing to give back", dest=printable(dest))
        elif meta.get("neutralized"):   # se quedó en su sitio sin permisos: se le devuelven su modo y su dueño
            done = _unneutralize(dest, meta)
            if done is not None:
                return done
        elif meta.get("moved") and not meta.get("copy"):   # L4-6: se movió sin copiar: vuelve con un rename
            done = _move_back(dest, meta)
            if done is not None:
                return done
        elif meta.get("hash_only"):   # 03-H11: no cupo; nada se movió y no hay copia que devolver
            return tr("{dest}: only its hash was kept ({why}); the file was never moved, so nothing goes back",
                      dest=printable(dest), why=str(meta.get("why") or "?"))
        elif meta.get("copy"):
            return tr("{dest}: this is only an evidence copy; nothing was removed, so nothing goes back",
                      dest=printable(dest))
        elif os.path.lexists(dest):
            return tr("{dest} already exists: not overwritten. Move it first if you want this one "
                      "back", dest=printable(dest))
        elif meta.get("link") is not None:   # un enlace en cuarentena vuelve como enlace, con su dueño
            if not safepath.make_link(dest, str(meta["link"]), owner=_restore_owner(dest, meta)):
                return tr("could not restore {dest} ({strerror})", dest=printable(dest),
                          strerror=tr("the path goes through a link someone else controls"))
        else:
            mode = int(meta.get("mode", 0o600))
            try:
                with open(q, "rb") as src:
                    # sin seguir enlaces y con el modo sobre el propio descriptor: el directorio puede ser de
                    # www-data. Vuelve con su dueño y su etiqueta de entonces (W9)
                    ok = safepath.write_file(dest, src, mode, exclusive=True, owner=_restore_owner(dest, meta),
                                             label=_restore_label(dest, meta, mode), caps=_caps_bytes(meta))
                if not ok:
                    return tr("could not restore {dest} ({strerror})", dest=printable(dest),
                              strerror=tr("the path goes through a link someone else controls"))
                os.unlink(q)
            except OSError as e:
                return tr("could not restore {dest} ({strerror})",
                          dest=printable(dest), strerror=e.strerror)
        del manifest[q]
        config.write_json(_vault_manifest_path(), manifest)
    done = tr("restored to {dest}", dest=printable(dest))
    if meta.get("bfp"):  # E5: lo devolviste tú; si el mismo fichero vuelve a aparecer, se avisa sin moverlo
        from arx.ai import decisions
        decisions.record_reverted(meta["bfp"], "restore", detail=dest)
    record({"kind": "quarantine_restored", "detail": dest, "result": done})
    return done


def _move_back(dest: str, meta: dict) -> str | None:
    """Devuelve a su sitio lo que `_move_without_copy` apartó (un rename si es del mismo montaje; si no, lo que hay en el
    vault se escribe en su sitio, con sus atributos, y se quita). None si se hizo; si no, el porqué.

    Revisión L4 (B1): lo apartado se comprueba ANTES de moverlo (su dev e inodo, los anotados al apartarlo, no los que
    tenga hoy), por descriptores y sin pisar nunca el destino; si su nombre en la carpeta de root ya no está, se le
    vuelve a dar por su file handle. Al vaciarse, la carpeta de cuarentena de su montaje se quita."""
    from arx.modules import safepath
    src = str(meta.get("moved_to") or "")
    gone = tr("{dest}: what Arx moved is no longer there: nothing to give back", dest=printable(dest))
    try:
        expect = (int(meta["dev"]), int(meta["ino"]))
        owner, mode = (int(meta.get("uid", 0)), int(meta.get("gid", 0))), int(meta.get("mode", 0o600))
    except (KeyError, TypeError, ValueError):
        return gone
    if os.path.lexists(dest):
        return tr("{dest} already exists: not overwritten. Move it first if you want this one back",
                  dest=printable(dest))
    sdir = safepath.open_dir(os.path.dirname(src)) if src.startswith("/") else None
    if sdir is None:
        return gone
    sname = os.path.basename(src)
    try:
        if meta.get("move") == "reflink":   # la copia es otro inodo: se escribe en su sitio (con sus atributos)
            try:
                cfd = os.open(sname, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=sdir)
            except OSError:
                return gone
            try:
                cst = os.fstat(cfd)
                if meta.get("copy_ino") is not None and (cst.st_dev, cst.st_ino) != (int(meta.get("copy_dev")),
                                                                                    int(meta["copy_ino"])):
                    return gone
                with os.fdopen(os.dup(cfd), "rb") as fh:
                    ok = safepath.write_file(dest, fh, mode, exclusive=True, owner=_restore_owner(dest, meta),
                                             label=_restore_label(dest, meta, mode), caps=_caps_bytes(meta))
                if not ok:
                    return tr("could not restore {dest} ({strerror})", dest=printable(dest),
                              strerror=tr("the path goes through a link someone else controls"))
                hit = safepath.open_parent(dest)
                if hit is not None:
                    dfd, dname = hit
                    try:
                        out = os.open(dname, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=dfd)
                        try:
                            _copy_xattrs(cfd, out)   # ACL, etiquetas, user.* (las capacidades, también)
                        finally:
                            os.close(out)
                    except OSError:
                        pass
                    finally:
                        os.close(dfd)
            finally:
                os.close(cfd)
            os.unlink(sname, dir_fd=sdir)
            _drop_empty_quarantine(src)
            return None
        try:
            cur = os.stat(sname, dir_fd=sdir, follow_symlinks=False)
            here = (cur.st_dev, cur.st_ino) == expect
        except FileNotFoundError:
            here = False
        if not here and not (meta.get("handle") and _relink_by_handle(sdir, sname, meta["handle"], expect)):
            return gone
        if not safepath.move_back(sdir, sname, dest, expect):
            return gone
    except OSError as e:
        return tr("could not restore {dest} ({strerror})", dest=printable(dest), strerror=e.strerror)
    finally:
        os.close(sdir)
    _drop_empty_quarantine(src)
    if not safepath.chmod_inode(dest, expect, mode, owner=owner, caps=_caps_bytes(meta)):
        return tr("{dest} is no longer the file Arx neutralized: nothing to give back", dest=printable(dest))
    return None


def _drop_empty_quarantine(src: str) -> None:
    """Revisión L4 (B2): la carpeta de cuarentena de un montaje, cuando ya no guarda nada, no se queda huérfana."""
    d = os.path.dirname(src)
    if os.path.basename(d) == QUARANTINE_DIR:
        with contextlib.suppress(OSError):
            os.rmdir(d)


def _unneutralize(dest: str, meta: dict) -> str | None:
    """Devuelve su modo y su dueño a lo neutralizado, si sigue siendo ESE inodo. None si se hizo (el llamador borra la
    entrada y lo dice); si no, el porqué."""
    from arx.modules import safepath
    try:
        expect = (int(meta["dev"]), int(meta["ino"]))
        owner, mode = (int(meta.get("uid", 0)), int(meta.get("gid", 0))), int(meta.get("mode", 0o600))
    except (KeyError, TypeError, ValueError):
        return tr("{dest} is no longer the file Arx neutralized: nothing to give back", dest=printable(dest))
    if meta.get("renamed_to") and not os.path.lexists(dest):
        # apartado con un nombre que su lector ignora: vuelve a su nombre (si nadie lo ha ocupado y sigue siendo él)
        if not safepath.rename_back(str(meta["renamed_to"]), dest, expect):
            return tr("{dest} is no longer the file Arx neutralized: nothing to give back", dest=printable(dest))
    if meta.get("unlinked") and not os.path.lexists(dest):
        # se quitó ese nombre (tenía otros enlaces duros): vuelve a tenerlo, desde uno de sus otros nombres
        if not any(safepath.link_existing(str(o), dest, expect) for o in meta.get("other_names") or []):
            return tr("{dest}: its other names are gone, so it cannot be given back", dest=printable(dest))
    if not safepath.chmod_inode(dest, expect, mode, owner=owner, caps=_caps_bytes(meta)):
        return tr("{dest} is no longer the file Arx neutralized: nothing to give back", dest=printable(dest))
    return None


def _kill_and_quarantine(finding: dict) -> str:
    """Termina un proceso y guarda su binario como evidencia. Lo autoriza un humano: es lo que
    queda cuando suspenderlo no bastó (reapareció). El fichero se recupera con `arx restore`.

    Revisión 0.1.2: si el hallazgo trae sus procesos (lo retenido los trae, con su nacimiento), se terminan ESOS y
    ninguno más (03-H12: «terminar lo retenido» de una reverse shell en /usr/bin/bash terminaba todas las bash del
    servidor); «todos los de ese programa» solo para uno que no es compartido ni del sistema. La evidencia es el
    programa que corre (/proc/<pid>/exe) y de su sitio solo sale si sigue siendo ESE inodo (03-H4: entre el readlink y
    el open, la ruta se podía cambiar por un FIFO, un enlace a un dispositivo o a /etc/shadow)."""
    from arx.modules import baseline, safepath  # perezoso: baseline importa response (gancho de sellado)

    target = finding.get("target") or {}
    exe = str(target.get("exe") or target.get("process") or "")
    if not exe.startswith("/"):
        return tr("no resolved executable path: nothing is killed by name")
    births: dict = {}
    given = _given_pids(target, exe, births)
    base = protected_target(exe, given)
    if base:
        return tr("critical process ({base}): never killed", base=base)
    base = exe.rsplit("/", 1)[-1]
    system = exe.startswith(baseline._SYSTEM_DIRS)
    if given is None and (shared_exe(exe) or system):
        return tr("{base} is a shared or system program: nothing is ended by its name, only the concrete processes "
                  "Arx held", base=base)
    pids = [p for p in (given if given is not None else _pids_for_exe(exe, births))
            if p > 1 and p != os.getpid() and not _is_own_process(p)]
    parts = []
    if system:
        parts.append(tr("lives in a system directory: the file is not touched"))
    else:
        # primero la evidencia: si se borró a sí mismo, al morir se pierde con él
        running = next(((p, st) for p in pids if (st := _running_exe(p, births.get(p))) is not None), None)
        q = None
        if running is None:
            q = quarantine_file(exe)   # nada corre ya: la ruta, sin enlaces ni nada que no sea un fichero
        else:
            pid, st = running
            got = safepath.open_regular(exe, expect=(st.st_dev, st.st_ino))
            if got is not None:   # la ruta sigue siendo el programa que corre: a la cuarentena
                try:
                    q = quarantine_file(exe, fd=got[0], remove=True)
                finally:
                    os.close(got[0])
            else:   # ya no está, o es otra cosa: la copia es la del proceso y la ruta no se toca
                q = quarantine_file(exe, source=f"/proc/{pid}/exe", remove=False, restorable=False)
        if q is None:
            parts.append(tr("the file could not be quarantined"))
        elif getattr(q, "how", "moved") in ("moved", "link"):
            parts.append(tr("file quarantined (recover it with: arx restore {q})", q=os.path.basename(q)))
        elif getattr(q, "how", "moved") in ("neutralized", "renamed"):
            parts.append(kept_text(q, exe))
        else:
            parts.append(tr("copy kept in quarantine: {q}", q=os.path.basename(q)))
    killed = sum(_signal(pid, signal.SIGKILL, **_identity_of(exe, births, pid)) for pid in pids)
    parts.insert(0, tr("{killed} process(es) terminated", killed=killed) if pids else tr("no process left alive"))
    return " · ".join(parts)


def _running_exe(pid: int, birth: int | None) -> os.stat_result | None:
    """El inodo que ejecuta ESE proceso (stat de /proc/<pid>/exe), leído entre dos lecturas de su nacimiento: si el
    número cambió de dueño entre medias, nada."""
    from arx.modules import fusefence
    b0 = procsig.birth_of(pid)
    if b0 is None or (birth is not None and b0 != birth):
        return None
    st = fusefence.stat_proc_exe(pid)   # L4-7: sin preguntar a un FUSE de usuario (ni quedarse esperándolo)
    if st is None:
        return None
    return st if procsig.birth_of(pid) == b0 and stat.S_ISREG(st.st_mode) else None


def _open_privileged_file(path: str) -> tuple[int | None, str | None]:
    """(fd, error) de un fichero al que se le va a quitar un privilegio, abierto SIN seguir enlaces de usuario en
    ningún tramo de la ruta (safepath.open_parent; O_NOFOLLOW solo protegía el último): `~/d/sudo` con `~/d` cambiado
    por un enlace a /usr/bin quitaba el SUID a sudo (revisión de seguridad de P0). Y nunca uno con varios enlaces
    duros: el mismo inodo con otro nombre puede ser un binario del sistema."""
    from arx.modules import safepath
    opened = safepath.open_parent(path)
    if opened is None:
        return None, tr("{path} passes through a link that is not trusted, or is gone: not touched",
                        path=printable(path))
    pfd, name = opened
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=pfd)
    except OSError as e:
        return None, tr("could not open {path} ({strerror})", path=printable(path), strerror=e.strerror)
    finally:
        os.close(pfd)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        return None, tr("{path} is no longer a regular file: not touched", path=printable(path))
    if st.st_nlink > 1:
        os.close(fd)
        return None, tr("{path} has other hard links (the same file under another name): not touched",
                        path=printable(path))
    return fd, None


def _drop_suid(path: str) -> str:
    """Quita el bit SUID sin borrar nada: deja de dar root y sigue ahí como evidencia."""
    fd, err = _open_privileged_file(path)
    if fd is None:
        return err or ""
    try:
        st = os.fstat(fd)
        os.fchmod(fd, stat.S_IMODE(st.st_mode) & ~0o6000)
    except OSError as e:
        return tr("could not change {path} ({strerror})", path=printable(path), strerror=e.strerror)
    finally:
        os.close(fd)
    return tr("SUID bit removed from {path}: it no longer gives privileges. If it was legitimate: "
              "chmod u+s", path=printable(path))


def _drop_caps(path: str) -> str:
    """W6: quita las capacidades de un fichero sin borrarlo (sigue ahí como evidencia)."""
    fd, err = _open_privileged_file(path)
    if fd is None:
        return err or ""
    try:
        os.removexattr(fd, "security.capability")
    except (OSError, AttributeError) as e:
        return tr("could not change {path} ({strerror})", path=printable(path),
                  strerror=getattr(e, "strerror", None) or type(e).__name__)
    finally:
        os.close(fd)
    return tr("capabilities removed from {path}: it no longer gives privileges. If they were legitimate, put them "
              "back with setcap", path=printable(path))


def vault_copy(path: str) -> bytes | None:
    """La copia buena de un fichero vigilado, si la hay (para el diff de una alerta)."""
    manifest = config.read_json(_vault_manifest_path(), {})
    if path not in manifest or path.startswith(str(_vault_dir())):
        return None
    try:
        return open(_vault_dir() / f"{hashlib.sha1(path.encode()).hexdigest()[:12]}.bak", "rb").read()
    except OSError:
        return None


def vault_entries() -> dict[str, tuple[bytes, dict]]:
    """{ruta: (copia buena, {"mode": …})} de los ficheros respaldados (sin la cuarentena)."""
    out = {}
    for path, meta in config.read_json(_vault_manifest_path(), {}).items():
        if path.startswith(str(_vault_dir())) or "quarantined_from" in meta:
            continue
        data = vault_copy(path)
        if data is not None:
            out[path] = (data, {"mode": meta.get("mode")})
    return out


def _restore_from_vault(key: str, current_files: list[str] | None = None, only: str | None = None) -> str:
    """Restaura el estado sellado de una clave de integridad desde el vault.

    Dos casos, ambos con evidencia preservada:
      · fichero CON copia buena alterado o ausente → cuarentena de la versión hostil
        (si existe) + restauración del respaldo con su modo original;
      · fichero SIN copia buena presente ahora bajo la clave → no existía al sellar:
        es un intruso (persistencia plantada) → cuarentena directa, no hay nada que
        restaurar.

    Lo intacto no se toca: restaurar ficheros que no cambiaron sería ruido forense.
    `current_files` se puede inyectar en pruebas; por defecto se deriva de la clave.
    """
    manifest = config.read_json(_vault_manifest_path(), {})
    own = _arx_own_paths()
    note_own_write(os.path.realpath(sys.executable), self_write=True)   # lo que escribe este proceso no es un intruso
    if only is not None and only in own:
        return tr("'{path}' belongs to Arx itself: it is not restored or quarantined", path=only)
    if only is not None:  # B77: la alerta es de un fichero; se restaura ese y nada más
        current_files = [only] if os.path.lexists(only) else []
        known = {only: manifest[only]} if only in manifest and not only.startswith(str(_vault_dir())) else {}
    else:
        if current_files is None:
            from arx.modules import baseline  # perezoso: baseline importa response (gancho de sellado)
            current_files = baseline.integrity_paths().get(key, [])
        known = {p: m for p, m in manifest.items()
                 if m.get("key") == key and not p.startswith(str(_vault_dir()))}
    # las piezas de Arx nunca: instaladas después de sellar parecerían intrusas y se pondrían en cuarentena
    known = {p: m for p, m in known.items() if p not in own}
    current_files = [p for p in current_files if p not in own]
    restored, quarantined = [], []
    from arx.modules import safepath
    for path, meta in known.items():
        bak = _vault_dir() / f"{hashlib.sha1(path.encode()).hexdigest()[:12]}.bak"
        if not bak.is_file():
            continue
        state = _vault_state(path, meta, bak)
        if state == "intact":
            continue  # intacto: no tocar (también un enlace de root que sigue siendo el que era: authselect, *.wants)
        if state == "changed":
            # la versión hostil no se pierde: es evidencia (un enlace, como enlace). Se copia y la buena la sustituye de
            # golpe (W9): antes se quitaba primero y había un instante sin /etc/shadow
            q = quarantine_file(path, remove=False, restorable=True, persistence=True)
            if q:
                quarantined.append(q)
        # revisión de seguridad de la fase 1: los grupos nuevos vigilan rutas de usuarios (~/.bashrc, sus unidades de
        # systemd). Escribir siguiendo enlaces dejaba al usuario redirigir la escritura de root a /etc/passwd: se
        # sustituye el nombre (también un enlace que alguien puso), nunca se escribe a través de él. Lo que era un
        # enlace de root al respaldarlo vuelve como ese enlace; lo demás, por bloques desde su copia.
        mode = int(meta.get("mode", 0o600))
        if meta.get("link_target"):
            done = safepath.replace_link(path, str(meta["link_target"]), owner=_restore_owner(path, meta))
        else:
            with open(bak, "rb") as good:
                done = safepath.replace_file(path, good, mode, owner=_restore_owner(path, meta),
                                             label=_restore_label(path, meta, mode))
        if done == "unsafe":
            record({"kind": "restore_refused", "detail": path,
                    "result": tr("the path goes through a link someone else controls: not restored")})
            continue
        if done == "error":
            record({"kind": "restore_refused", "detail": path, "result": tr("could not be written: not restored")})
            continue
        if done == "label":
            record({"kind": "restore_label", "sev": "high", "detail": path,
                    "result": tr("restored, but its SELinux label could not be set: run  restorecon -v {path}",
                                 path=printable(path))})
        restored.append(path)
    sealed = _sealed_files()
    for path in sorted(set(current_files) - set(known)):
        # Intruso: lo que no estaba al sellar. Lo dice la base sellada (fichero a fichero); lo que estaba y no se pudo
        # respaldar no es intruso. Sin base por fichero, solo si el vault conoce esta clave: sin ninguna copia suya,
        # «sin copia» no distingue lo plantado de lo legítimo (se ponían en cuarentena TODOS los sudoers del host)
        if sealed is not None:
            if path in sealed:
                continue
        elif not known and only is None:
            continue
        q = quarantine_file(path, persistence=True)   # lo plantado: lo lee root (cron, systemd, sudoers.d…)
        if q:
            quarantined.append(q)
    if not restored and not quarantined:
        if not known and only is not None and not os.path.lexists(only):
            # ya no está porque Arx lo puso en cuarentena (la contención quita la crontab de la cuenta antes de llegar
            # aquí): no falta nada que restaurar a mano (señuelo, 9-dic: el incidente pedía restaurar «cron»)
            at = max((str(m.get("at") or "") for m in manifest.values() if m.get("quarantined_from") == only),
                     default=None)
            if at is not None:
                return tr("'{path}' is already in quarantine (since {at}): nothing to restore", path=printable(only),
                          at=at)
        if not known:
            return tr("no backup in the vault for '{key}': manual restore needed", key=key)
        return tr("'{key}' already matches the sealed version: nothing to restore", key=key)
    return (tr("restored {n} file(s) of '{key}' from the vault; hostile versions quarantined: {n2}",
               n=len(restored), key=key, n2=len(quarantined)))


def _vault_state(path: str, meta: dict, bak) -> str:
    """«intact», «changed» o «absent»: lo que hay ahora en `path` frente a su copia buena del vault.

    Revisión 0.1.2, 03-H4: lo que hay ahora en una ruta que puede escribir su usuario (~/.bashrc,
    ~/.ssh/authorized_keys) se mira sin seguir enlaces ni quedarse esperando (antes, `open(path).read()` seguía un enlace
    a /dev/zero, se colgaba para siempre en un FIFO y abría /dev/watchdog), por bloques y con el sha del fichero entero.
    Revisión de la pista: un enlace de root que sigue siendo el que era (authselect: /etc/pam.d/system-auth, las
    unidades habilitadas en *.wants) es «intacto» aunque no sea un fichero: restaurar el grupo entero lo convertía en
    una copia y rompía authselect."""
    from arx.modules import integrity, safepath
    cur, _data = integrity._read_safely(path)
    if cur is None:
        return "absent"
    try:
        good_size = os.path.getsize(bak)
    except OSError:
        return "changed"
    good_sha = meta.get("sha256")
    if "link" in cur:
        if meta.get("link_target") is not None and cur["link"] == meta["link_target"]:
            return "intact"
        src = _vault_source(path)   # solo un enlace de root en un directorio de root; el de un usuario, cambio
        if src is None:
            return "changed"
        fd, st, _label, _link = src
        try:
            same = st.st_size == good_size and _sha_fd(fd, st.st_size)[0] == good_sha
        except OSError:
            same = False
        finally:
            os.close(fd)
        return "intact" if same else "changed"
    if "special" in cur or cur.get("size") != good_size or meta.get("link_target"):
        return "changed"
    got = safepath.open_regular(path, strict=False)
    if got is None:
        return "changed"
    fd, st = got
    try:
        return "intact" if st.st_size == good_size and _sha_fd(fd, st.st_size)[0] == good_sha else "changed"
    except OSError:
        return "changed"
    finally:
        os.close(fd)


SHADOW_PATH = "/etc/shadow"


def _shadow_entry(user: str) -> list[str] | None:
    """Campos de la cuenta en /etc/shadow. None si no se puede leer."""
    try:
        with open(SHADOW_PATH, encoding="utf-8", errors="replace") as f:
            for line in f:
                fields = line.rstrip("\n").split(":")
                if fields[0] == user and len(fields) >= 8:
                    return fields
    except OSError:
        pass
    return None


# Revisión independiente (7d): lo que Arx deja en el sistema y sobrevive a un reinicio, sin registro (el servicio murió
# entre actuar y registrar, o el registro se perdió): los drop-ins de confinamiento (`90-arx-confine.conf`), el
# `NFTSet=` de un set de Arx (systemd ≥ 254) y las reglas de ufw que llevan el comentario «arx». Al arrancar se
# quitan los que ningún bloqueo ni intención pendiente nombra, y se dice (alto): dejar un servicio sin red o un origen
# bloqueado para siempre sin que nadie lo decidiera es peor que soltarlo; si el ataque sigue, se vuelve a ver.


def _orphan_refs() -> tuple[set, set, set]:
    """(unidades confinadas, reglas de ufw, comentarios de exfil) que nombra algún bloqueo o intención: lo que NO es
    huérfano. Se relee justo antes de cada borrado (revisión N8: un bloqueo nuevo pudo llegar entre medias)."""
    blocks = [b for b in _load_blocks() if isinstance(b, dict)] + _load_intents()
    units, ufw_refs, tags = set(), set(), set()
    for b in blocks:
        rv = b.get("revert") if isinstance(b.get("revert"), dict) else {}
        if rv.get("tool") == "confine":
            units |= {str(u.get("unit")) for u in rv.get("units") or [] if isinstance(u, dict)}
            units |= {f"{t.get('template')}@.service" for t in rv.get("templates") or [] if isinstance(t, dict)}
        elif rv.get("tool") == "ufw_ip":
            ufw_refs.add(("ip", str(rv.get("ip"))))
        elif rv.get("tool") == "ufw":
            ufw_refs.add(("port", f"{rv.get('port')}/{rv.get('proto')}"))
        elif rv.get("tool") == "nft_exfil":
            tags.add(str(rv.get("tag")))
    return units, ufw_refs, tags


def _still_orphan(kind: str, key) -> bool:
    with config.locked():
        units, ufw_refs, tags = _orphan_refs()
    return {"unit": key not in units, "ufw": key not in ufw_refs, "exfil": key not in tags}[kind]


def sweep_orphans() -> list[dict]:
    if not _is_linux_root():
        return []
    out = []
    reload = False
    # drop-ins de confinamiento: el de ExecStartPre y el de NFTSet= (revisión N2)
    for name in (_CONFINE_DROPIN, _NFTSET_DROPIN):
        for path in sorted(glob.glob(os.path.join(_SYSTEMD_DIR, "*.d", name))):
            unit = os.path.basename(os.path.dirname(path))[:-2]
            if not _UNIT_NAME_RE.match(unit) or not _still_orphan("unit", unit):
                continue
            with contextlib.suppress(OSError):
                with open(path, encoding="utf-8", errors="replace") as fh:
                    text = fh.read(65536)
                m = re.search(r"add element inet arx (confined\d) '\{ \"([^\"]+)\" \}'", text)
                if m:
                    _nft_cgroup("delete", m.group(1), m.group(2).replace("\\\\", "\\").replace("%%", "%"))
            if _remove_own_dropin(path):
                reload = True
                out.append({"what": "dropin", "unit": unit})
    # NFTSet= de una versión anterior (set-property): sin las líneas de Arx, el resto del administrador intacto
    for path in sorted(glob.glob(os.path.join(_SYSTEMD_CONTROL_DIR, "*.d", "50-NFTSet.conf"))):
        unit = os.path.basename(os.path.dirname(path))[:-2]
        if _UNIT_NAME_RE.match(unit) and _still_orphan("unit", unit) and _strip_arx_nftset(unit):
            reload = True
            out.append({"what": "nftset", "unit": unit})
    if reload:
        subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=30)
    out += _sweep_ufw()
    out += _sweep_exfil()
    for o in out:
        record({"kind": "orphan_released", "sev": "high", "detail": tr(
            "something Arx had left in the system without a record was removed ({what}: {who}); if it was needed, "
            "Arx will see the attack again", what=o["what"], who=o.get("unit") or o.get("rule") or "?")})
    return out


_UFW_ARX = re.compile(r"^\[\s*(\d+)\]\s+(\S+)(?:\s+\(v6\))?\s+DENY(?:\s+IN)?\s+(\S+)(?:\s+\(v6\))?\s+#\s*arx\s*$")
_UFW_GONE = re.compile(r"non-existent|Could not delete", re.I)


def _sweep_ufw() -> list[dict]:
    """Las reglas de ufw con el comentario «arx» que ningún bloqueo nombra. Revisión N8: se borran por su
    especificación CON el comentario (nunca por número, que se corre, ni sin comentario, que podría ser la del
    administrador), releyendo los registros justo antes."""
    if not shutil.which("ufw"):
        return []
    try:
        listing = subprocess.run(["ufw", "status", "numbered"], capture_output=True, text=True, timeout=15).stdout or ""
    except (OSError, subprocess.TimeoutExpired):
        return []
    specs = []
    for line in listing.splitlines():
        m = _UFW_ARX.match(line.strip())
        if not m:
            continue
        to, frm = m.group(2), m.group(3)
        if to == "Anywhere":
            try:
                ref, argv = ("ip", str(_strict_ip(frm))), ["deny", "from", str(_strict_ip(frm))]
            except ValueError:
                continue
        elif re.fullmatch(r"\d{1,5}/(?:tcp|udp)", to) and frm == "Anywhere":
            ref, argv = ("port", to), ["deny", to]
        else:
            continue
        if (ref, argv) not in specs:
            specs.append((ref, argv))
    out = []
    for ref, argv in specs:
        if not _still_orphan("ufw", ref):
            continue
        try:
            r = subprocess.run(["ufw", "delete", *argv, "comment", UFW_COMMENT], capture_output=True, text=True,
                               timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if r.returncode == 0 and not _UFW_GONE.search((r.stdout or "") + (r.stderr or "")):
            out.append({"what": "ufw", "rule": " ".join(argv)})
    return out


def _sweep_exfil() -> list[dict]:
    """Revisión N6: las reglas de límite de exfiltración de Arx (comentario arx-exfil-…) que ningún bloqueo nombra."""
    from arx.modules import exfil
    rules = exfil.limit_rules() or {}
    out = []
    for tag, handle in sorted(rules.items()):
        if not _still_orphan("exfil", tag):
            continue
        h = exfil.find_handle(tag)   # el handle de ahora (la cadena pudo cambiar)
        if not isinstance(h, int) or isinstance(h, bool):
            continue
        r = subprocess.run(["nft", "delete", "rule", "inet", "arx", exfil.CHAIN, "handle", str(h)],
                           capture_output=True, text=True, timeout=15)
        if r.returncode == 0:
            out.append({"what": "exfil", "rule": tag})
    return out


def orphan_account_locks() -> list[dict]:
    """Verificación final N3: al arrancar, las cuentas cerradas como las cierra Arx (`usermod -L -e 1`: un hash con «!»
    delante y caducidad 1) sin un bloqueo suyo registrado. Pasa si Arx la cerró con el disco lleno y el servidor se
    reinició antes de que el registro, que esperaba en /run, llegara al disco. No se reconstruye (pudo cerrarla otro con
    el mismo comando): se avisa con cómo abrirla."""
    try:
        with open(SHADOW_PATH, encoding="utf-8", errors="replace") as f:
            rows = [line.rstrip("\n").split(":") for line in f]
    except OSError:
        return []
    mine = {b["revert"].get("user") for b in _load_blocks() if _is_account_lock(b)}
    out = []
    for fields in rows:
        if len(fields) < 8 or fields[0] in mine or fields[0] == "root":
            continue
        pw, expire = fields[1], fields[7]
        if not (pw.startswith("!$") and len(pw) > 4 and expire == "1"):
            continue
        user = fields[0]
        out.append({"sev": "high", "kind": "account_lock_orphan", "item": user, "target": {"user": user},
                    "fp_key": f"account_lock_orphan|{user}",
                    "detail": tr("the account '{user}' is locked the way Arx locks accounts but Arx has no record of "
                                 "it (locked with the disk full and restarted before the record reached the disk?). "
                                 "If you want it open:  sudo usermod -U {user} && sudo chage -E -1 {user}", user=user),
                    "why": tr("a lock without its record cannot be undone with arx unlock; it can also be someone "
                              "else's lock")})
    return out


def _shadow_state(user: str) -> tuple[bool, str] | None:
    """(contraseña ya bloqueada, caducidad en días) de /etc/shadow. None si no se puede leer."""
    fields = _shadow_entry(user)
    return None if fields is None else (fields[1].startswith("!"), fields[7])


def _can_log_in(user: str) -> bool:
    """¿Esta cuenta puede entrar hoy, con contraseña o con llave SSH?"""
    import pwd

    fields = _shadow_entry(user)
    if fields is None:
        return False
    if fields[7].isdigit() and int(fields[7]) <= int(time.time() // 86400):
        return False
    if fields[1] and fields[1][0] not in "!*":
        return True
    try:
        keys = os.path.join(pwd.getpwnam(user).pw_dir, ".ssh", "authorized_keys")
        return os.path.getsize(keys) > 0
    except (KeyError, OSError):
        return False


_ADMIN_SOURCES = ("/etc/passwd", "/etc/group", "/etc/sudoers", "/etc/sudoers.d")
_ADMIN_MAX_AGE_S = 600
_admin_cache: dict = {}


def _admin_signature() -> tuple:
    out = []
    for p in _ADMIN_SOURCES:
        try:
            st = os.stat(p)
            out.append((p, st.st_ino, st.st_mtime_ns, st.st_size))
            if os.path.isdir(p):
                for e in sorted(os.scandir(p), key=lambda e: e.name):
                    est = e.stat(follow_symlinks=False)
                    out.append((e.name, est.st_ino, est.st_mtime_ns, est.st_size))
        except OSError:
            out.append((p, None))
    return tuple(out)


def _admin_accounts() -> set[str]:
    """Cuentas con administración: uid 0, grupos de admin y lo que conceda sudoers. Se recuerda mientras passwd, group
    y sudoers no cambien (10 min como mucho): en el señuelo (rc9) eran ~5 `sudo -l -U` por minuto, uno por cuenta y
    por cada señal de una intrusión."""
    sig, now = _admin_signature(), time.monotonic()
    hit = _admin_cache.get("v")
    if hit and hit[0] == sig and 0 <= now - hit[1] < _ADMIN_MAX_AGE_S:
        return set(hit[2])
    admins = _admin_accounts_now()
    _admin_cache["v"] = (sig, now, frozenset(admins))
    return admins


def _admin_accounts_now() -> set[str]:
    """Las cuentas locales que administran: lo decide `admins` (revisión O2, una sola implementación: grupos con
    NSS, pam_wheel, doas y sudo sin filtro de uid)."""
    return admins.admin_names()


def _leaves_no_admin(user: str) -> bool:
    """¿Bloquear esta cuenta dejaría el servidor sin nadie que pueda administrarlo?

    Una defensa que te deja fuera de tu propio servidor es peor que ninguna: pase lo que pase,
    siempre queda otra puerta. Sin poder comprobarlo, se asume que no queda.
    """
    admins = _admin_accounts()
    return user in admins and not any(_can_log_in(a) for a in admins - {user})


def _session_only_reason(user: str) -> str | None:
    """Por qué la cuenta NO se puede bloquear pero SÍ se puede responder a un acceso nuevo suyo: «system» (root y las
    cuentas de sistema, que no se bloquean nunca) o «last_admin» (bloquearla te dejaría fuera del servidor).

    Para esas cuentas el Tier 2 no ofrece bloquearlas (no se ejecutaría): ofrece bloquear el origen del acceso y cerrar
    esa sesión. None para cualquier otra, o si no se puede saber (se queda con el plan de siempre)."""
    import pwd

    if not _USERNAME_RE.fullmatch(user):
        return None
    try:
        uid = pwd.getpwnam(user).pw_uid
    except KeyError:
        return None
    if user == "root" or uid < 1000:
        return "system"
    if _is_linux_root() and _leaves_no_admin(user):
        return "last_admin"
    return None


def _session_plan(reason: str) -> dict:
    why = (tr("it is the last administration account with access: locking it would lock you out of the server. An "
              "unknown access to it is answered by blocking where it comes from (the block expires on its own) and "
              "closing that session. It needs your word") if reason == "last_admin" else
           tr("root and system accounts are never locked: an unknown access to one is answered by blocking where it "
              "comes from (the block expires on its own) and closing that session. It needs your word"))
    return {"tier": 2, "reversible": False, "why": why,
            "action": tr("block the origin IP and close that session (the account itself is not locked)")}


def _lock_account(user: str, finding: dict, allow_uid0: bool = False) -> tuple[bool, str]:
    """Bloquea los accesos NUEVOS de una cuenta y devuelve (bloqueada, explicación).

    `usermod -L` solo bloquea la contraseña: una llave SSH sigue entrando (comprobado con
    UsePAM yes). Por eso se caduca también la cuenta (-e 1). Se guarda el estado previo para
    restaurarlo tal cual, y el bloqueo no caduca: decide una persona con `arx unlock`.

    Jamás root, ni cuentas de sistema sin shell de entrada, ni cuentas fuera-de-límites, ni la última
    con administración: bloquear una de esas dejaría el host sin acceso. De una cuenta de sistema con shell
    (uid < 1000) se cierra la contraseña (y la cuenta solo si tiene llaves): su servicio y su cron siguen. `allow_uid0` es para
    un alias de root que un humano ha decidido bloquear: `usermod` lo hace por nombre.
    """
    import pwd

    if not _USERNAME_RE.fullmatch(user):
        return False, tr("invalid account name ({user}): not locked", user=user)
    try:
        uid = pwd.getpwnam(user).pw_uid
    except KeyError:
        return False, tr("account '{user}' no longer exists: nothing to lock", user=user)
    # Una cuenta de sistema sin shell de entrada no se bloquea (nadie entra con ella y bloquearla tumbaría su servicio).
    # Con shell y contraseña SÍ es una puerta (servidor de pruebas: `backup`, uid 34, /bin/bash, contraseña adivinada
    # desde dentro): se cierra su contraseña y, si tiene llaves, también la cuenta; sus servicios y su cron siguen.
    system = 0 < uid < 1000
    if user == "root" or (uid == 0 and not allow_uid0) or (system and not _login_shell(user)):
        return False, tr("system account ({user}, uid {uid}): never locked automatically",
                         user=user, uid=uid)
    if user in _out_of_bounds(config.load_config()):
        return False, tr("account '{user}' marked out-of-bounds: not locked", user=user)
    if not shutil.which("usermod"):
        return False, tr("no usermod on this host: no safe account-lock executor")
    state = _shadow_state(user)
    prior = next((b for b in _load_blocks() if _is_account_lock(b) and b["revert"].get("user") == user), None)
    if prior and (state is None or _still_locked(state, prior)):
        # bloquear otra vez guardaría "bloqueada" como estado previo y nunca se restauraría
        return True, tr("account '{user}' was already locked by Arx. Your call:  arx unlock {user}",
                        user=user)
    if state is None:
        return False, tr("could not read the state of '{user}' in /etc/shadow: not locked",
                         user=user)
    if _leaves_no_admin(user):
        return False, (tr("'{user}' is the last admin account with access: locking it would lock "
                          "you out of the server. Not locked", user=user))
    was_locked, expire = state
    if prior:   # Arx la bloqueó y alguien la abrió por fuera de `arx unlock` (o es otra cuenta con el mismo nombre):
        # se vuelve a cerrar y se conserva el estado de ANTES del primer bloqueo, que es lo que `unlock` restaura
        was_locked, expire = bool(prior["revert"].get("was_locked")), str(prior["revert"].get("expire") or "")
    keys = system and _has_keys(user)
    base_revert = {"tool": "usermod", "user": user, "uid": uid, "was_locked": was_locked, "expire": expire,
                   **({"system": True} if system else {}), **({"samba": True} if prior and prior["revert"].get("samba")
                                                              else {})}
    intent = _intend_block(finding, base_revert)   # R-N6: en disco antes de cerrarla, o no se cierra
    if intent is None:
        return False, tr("could not write the record of the account lock to disk (disk full?): '{user}' was NOT "
                         "locked, so it can never stay locked without Arx knowing how to open it", user=user)
    argv = ["usermod", "-L", *(["-e", "1"] if not system or keys else []), user]
    note_own_write(shutil.which("usermod") or "usermod")
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=15)
    except subprocess.TimeoutExpired:
        raise   # 03-H8: pudo cerrarla: la intención se queda y reconcile_intents mira /etc/shadow
    except (OSError, subprocess.SubprocessError):
        _drop_intent(intent)
        raise
    if r.returncode != 0:   # el registro previo sigue: `arx unlock` sabrá restaurar el estado de antes
        _drop_intent(intent)
        return False, tr("could not lock the account ({v})", v=r.stderr.strip()[:48])
    if prior:
        record({"kind": "lock_reapplied", "sev": "high", "detail": tr("account '{user}' was locked by Arx and is "
                                                                       "open again: locked again", user=user)})
        with config.locked():   # 03-H7
            _save_blocks([b for b in _load_blocks() if not (_is_account_lock(b) and b["revert"].get("user") == user
                                                            and b.get("intent") != intent)])
    # Samba autentica con su propia base: sin esto, un PC infectado vuelve a entrar. Al volver a cerrarla, lo que Arx
    # ya deshabilitó la primera vez sigue siendo suyo (unlock lo devuelve)
    samba = _samba_disable(user) or bool(prior and prior["revert"].get("samba"))
    register_block(finding, {"tool": "usermod", "user": user, "uid": uid,
                             "was_locked": was_locked, "expire": expire,
                             **({"system": True} if system else {}), **({"samba": True} if samba else {})},
                   ttl_min=None, replaces=intent)
    if system and not keys:
        return True, (tr("system account '{user}' (uid {uid}) was used to log in: its password is locked, its "
                         "services and scheduled jobs keep running. It does not unlock on its own: your call with  "
                         "arx unlock {user}", user=user, uid=uid))
    return True, (tr("account '{user}' locked: no entry by password or SSH key. It does not unlock "
                     "on its own: your call with  arx unlock {user}", user=user)
                  + (tr(" · its Samba access is disabled too") if samba else ""))


# Samba guarda sus propias contraseñas (passdb): bloquear la de Unix no le quita el acceso a una cuenta por SMB
# (señuelo, rc9: `compras` contenida tras un ransomware por Samba seguía con «Account Flags: [U]»).
_SMB_FLAGS = re.compile(r"^Account Flags:\s*\[([A-Z ]*)\]", re.M)


def _samba_flags(user: str) -> str | None:
    """Las banderas de la cuenta en la base de Samba, o None si Samba no la tiene (o no hay Samba)."""
    if not shutil.which("pdbedit"):
        return None
    try:
        r = subprocess.run(["pdbedit", "-L", "-v", "-u", user], capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = _SMB_FLAGS.search(r.stdout or "") if r.returncode == 0 else None
    return m.group(1) if m else None


def _samba_disable(user: str) -> bool:
    """Deshabilita la cuenta en Samba si la tiene y estaba habilitada. True si Arx la deshabilitó (para devolverla)."""
    flags = _samba_flags(user)
    if flags is None or "D" in flags or not shutil.which("smbpasswd"):
        return False
    try:
        r = subprocess.run(["smbpasswd", "-d", user], capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0


def _samba_enable(user: str) -> bool:
    if not shutil.which("smbpasswd"):
        return False
    try:
        return subprocess.run(["smbpasswd", "-e", user], capture_output=True, text=True, timeout=15).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _still_locked(state: tuple, block: dict) -> bool:
    """¿Sigue como Arx la dejó? Caducada (-e 1) o, si solo se cerró la contraseña (cuenta de sistema), con «!»."""
    was_locked, expire = state
    if block["revert"].get("system") and not str(expire) == "1":
        return bool(was_locked)
    return str(expire) == "1"


def _login_shell(user: str) -> bool:
    import pwd
    try:
        shell = getattr(pwd.getpwnam(user), "pw_shell", "") or ""
    except KeyError:
        return False
    return bool(shell) and not shell.endswith(("nologin", "false", "/sync", "/shutdown", "/halt"))


def _has_keys(user: str) -> bool:
    import pwd
    try:
        return os.path.getsize(os.path.join(getattr(pwd.getpwnam(user), "pw_dir", "") or "/nonexistent", ".ssh",
                                            "authorized_keys")) > 0
    except (KeyError, OSError):
        return False


def _proc_uid(pid: int) -> int | None:
    try:
        return os.stat(f"/proc/{pid}").st_uid
    except OSError:
        return None


def _is_zombie(pid: int) -> bool:
    """Un zombi ya murió: solo espera a que su padre lo recoja, y contarlo como vivo sería falso."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            return f.read().rpartition(b")")[2].split()[0] == b"Z"
    except (OSError, IndexError):
        return True  # ya no está


def _account_processes(uid: int) -> list[dict]:
    """Procesos de la cuenta: los suyos y los nacidos de su sesión (loginuid), como un `sudo -i`."""
    out = []
    try:
        entries = os.listdir("/proc")
    except OSError:
        return out
    for name in entries:
        if not name.isdigit():
            continue
        pid = int(name)
        birth = procsig.birth_of(pid)  # lo primero: el nacimiento del proceso que se enumera, para señalar a ESE
        try:
            with open(f"/proc/{name}/loginuid", encoding="ascii") as f:
                loginuid = int(f.read().strip() or -1)
        except (OSError, ValueError):
            loginuid = -1
        if (_proc_uid(pid) != uid and loginuid != uid) or _is_zombie(pid):
            continue
        try:
            with open(f"/proc/{name}/cmdline", "rb") as f:
                cmd = f.read(200).replace(b"\0", b" ").decode("utf-8", "backslashreplace").strip()
        except OSError:
            continue  # murió entre listado y lectura
        out.append({"pid": pid, "cmd": printable(cmd), "birth": birth})
    return out


def _stop_and_kill(targets: dict) -> None:
    """SIGSTOP a todos y luego SIGKILL a todos, por pidfd: lo que muera y vea su número reutilizado entre una y otra no
    recibe nada. `targets` es {pid: nacimiento o None}; None sin nacimiento (sin identidad que comprobar) solo si el
    llamador no lo conoce, no si el proceso ya no estaba."""
    handles = []
    try:
        for pid, birth in targets.items():
            h = procsig.acquire(pid, birth=birth)
            if h is not None:
                _note_fallback(h)
                handles.append(h)
        for sig in (signal.SIGSTOP, signal.SIGKILL):
            for h in handles:
                h.send(sig)
    finally:
        for h in handles:
            h.close()


def _close_sessions(uid: int) -> tuple[list[dict], list[int]]:
    """Cierra todo lo que corre bajo la cuenta. Devuelve (procesos cerrados, supervivientes).

    SIGSTOP antes de SIGKILL para que nada se reproduzca mientras se recorre la lista. Nunca
    con uid < 1000: compartirlo con root o con un servicio mataría lo que no toca.
    """
    if uid < 1000:
        return [], []
    spared = {1, os.getpid(), os.getppid()}
    closed: dict[int, dict] = {}
    for _ in range(3):
        procs = [p for p in _account_processes(uid) if p["pid"] not in spared]
        if not procs:
            break
        _stop_and_kill({p["pid"]: p.get("birth") for p in procs if "birth" not in p or p["birth"] is not None})
        closed.update({p["pid"]: p for p in procs})
        time.sleep(0.2)
    alive = [p["pid"] for p in _account_processes(uid) if p["pid"] not in spared]
    return [p for pid, p in closed.items() if pid not in alive], alive


def _block_origin(origin: str, user: str, cfg: dict | None, locked: bool = True,
                  indefinite: bool = False) -> str | None:
    """También se cierra la IP de origen: con una credencial robada, el atacante probaría otra
    cuenta. Respeta a quien nunca se bloquea. Con `indefinite` (una intrusión CONFIRMADA) no caduca: espera a que una
    persona lo mantenga, lo haga permanente o lo levante (una IP cambia de manos, por eso decide alguien y no el reloj).
    `locked` False: la cuenta no se bloqueó (root, última de administración), solo se cerró esa sesión."""
    origin = selfnet.canon(origin)
    if origin is None:
        return None
    f = {"kind": "auth_bruteforce", "sev": "high", "target": {"ip": origin}, "origin_of": user,
         "fp_key": f"auth_bruteforce|origen de la cuenta bloqueada {user}: {origin}",
         "detail": tr("origin of locked account {user}: {origin}", user=user, origin=origin)}
    if not locked:
        f["fp_key"] = f"auth_bruteforce|origen de la sesión cerrada de {user}: {origin}"
        f["detail"] = tr("origin of the session closed for {user}: {origin}", user=user, origin=origin)
    reason = protected_reason(f, cfg)
    if reason:
        return tr("its IP {origin} is not blocked: {reason}", origin=origin, reason=reason)
    if indefinite:
        f["group"] = f"intrusion:{user}"
    status, revert = _execute_tier1(f, cfg, ttl_min=None if indefinite else DEFAULT_TTL_MIN)
    if revert and not revert.get("existing"):   # 07-#7: lo que ya estaba bloqueado no gasta freno
        _note_action(finding=f)
    return status


# el C2 de una intrusión confirmada: SIN plazo (decisión de Mauricio, 2026-12-10: a los 7 días volverían, y con algo
# peor). Queda hasta que una persona lo mantenga, lo haga permanente o lo levante; se le recuerda cada semana.
C2_TTL_MIN = None
# 0.1.2 · lim-red (L2-6): la marca de conntrack de una conexión que se corta solo para la cuenta del actor. Valor exacto
# (no por bits) y en bits que no usan kube-proxy, Cilium, Calico ni Tailscale (como selfnet.OWN_MARK): solo la llevan
# los flujos que se están cortando.
C2U_CTMARK = 0x000030A6


def c2_keep_reason(ip: str, port: int, uid: int | None = None, pids=(), since: float | None = None,
                   proven: bool = True) -> str | None:
    """Por qué NO se corta el par (dirección . puerto) aunque lo use el atacante, o None (revisión 0.1.2, 03-H5).

    · Lo intocable (selfnet: el host, sus pasarelas y resolvers, lo que el propio Arx necesita; el operador).
    · Que otra cuenta o un servicio del sistema (root incluido) tenga AHORA un flujo con ese mismo par (los sockets del
      kernel, con su dueño): cortar el par es cortarlo para todo el host. Un flujo es DEL ACTOR si lo tiene uno de sus
      procesos o de sus descendientes, o comparte el socket (el inodo) con ellos (un hijo con otro programa que heredó el
      descriptor); o si es de su misma cuenta y: fuera de una unidad del sistema (su sesión), o dentro de la misma
      unidad que sus procesos y nacido después de `since` (la primera señal). Revisión de la pista: con un webshell todo
      es www-data dentro de php-fpm.service, y tratar «la misma cuenta en una unidad» como ajena dejaba el C2 sin cortar
      nunca; un flujo de servicio de esa cuenta anterior a la primera señal sí se respeta. Root nunca es del actor salvo
      por sus procesos.
    · Que otra cuenta lo haya usado según la memoria de conexiones nuevas del kernel (netnew)."""
    return _c2_keep(ip, port, uid, pids, since, proven)[0]


def _c2_keep(ip: str, port: int, uid: int | None = None, pids=(), since: float | None = None,
             proven: bool = True) -> tuple[str | None, bool]:
    """(por qué no se corta para todo el host, ¿se puede cortar solo para la cuenta del actor?). 0.1.2 · lim-red (L2-6):
    un destino de Arx (con sus sockets marcados, cortarlo no le quita el canal) o un destino que comparten OTRAS cuentas
    (nunca la misma) se corta solo para la cuenta del actor (`c2u_out`); lo del host (sus IP, pasarelas, resolvers, el
    operador) y lo que la misma cuenta usaba antes, nunca."""
    c = selfnet.canon(ip)
    if c is None:
        return tr("not an IP address"), False
    if (why := _untouchable_peer(c)):
        return why, selfnet.arx_destination(c) and (selfnet.canon(c) or c) not in _never_block_ips()
    mine, inodes, units = _actor_tree(pids)
    try:
        flows = recon.connection_owners()
    except Exception:  # noqa: BLE001
        flows = []
    for f in flows:
        if f.get("state") not in ("ESTABLISHED", "SYN_SENT") or f.get("remote_port") != port \
                or selfnet.canon(f.get("remote_ip")) != c:
            continue
        pid = f.get("pid")
        if (isinstance(pid, int) and pid in mine) or (f.get("inode") and str(f.get("inode")) in inodes):
            continue
        if not _actors_flow(pid, uid, units, since, c, port, proven):
            owner = _proc_uid(pid) if isinstance(pid, int) else None
            return tr("another account or a system service also has a connection to it now: cutting it would cut "
                      "it for them too"), owner is not None and owner != uid
    # 0.1.2 · lim-red (L2-8): lo que conntrack ve y los sockets del host no: un contenedor con su red (FORWARD) que usa
    # ese destino. Cortarlo para todo el host (c2_out también corta en FORWARD) lo cortaría a él; por cuenta, no
    # revisión #2 (regresión de W2): el flujo del PROPIO actor, si es un contenedor con su red, también va por FORWARD; no
    # es «otro» que comparta el destino (antes, la reverse shell de un contenedor bridge dejó de cortarse)
    if _forwarded_flow(c, port, exclude=_actor_sources(pids)):
        return tr("a container or a host routed through this one also has a connection to it now: cutting it would "
                  "cut it for them too"), True
    if uid is not None:
        from arx.modules import netnew
        window = time.time() - netnew.KEEP_S   # revisión S5: todo lo que se recuerda, no solo desde la primera señal
        if netnew.shared(c, port, uid, min(since, window) if since is not None else window):
            return tr("another account or a system service talked to it recently: cutting it would cut it for them "
                      "too"), True   # netnew.shared solo mira OTRAS cuentas
    return None, False


def _actor_sources(pids) -> set[str]:
    """Las IP propias de los contenedores (con su red) de los procesos del actor: su tráfico sale por FORWARD con ellas."""
    from arx.modules import containers
    out: set[str] = set()
    for p in list(pids or ())[:16]:
        if isinstance(p, int) and not isinstance(p, bool) and p > 1:
            try:
                out |= {selfnet.canon(a) or a for a in containers.addresses(p)}
            except Exception as _err:  # noqa: BLE001
                vitals.swallowed("response._actor_sources", _err)
                continue
    return out


def _forwarded_flow(ip: str, port: int, exclude=()) -> bool:
    """¿Tiene conntrack un flujo vivo hacia ese destino cuyo origen NO es este host (un contenedor con su red, una VM, un
    equipo enrutado a través de este) ni el propio actor (`exclude`: sus IP de contenedor)? Lo de este host ya lo dicen
    sus sockets."""
    exclude = {selfnet.canon(x) or x for x in exclude or ()}
    from arx.modules import ctdump
    try:
        own = {selfnet.canon(x) for x in recon.local_ips()}
    except Exception:  # noqa: BLE001
        own = set()
    for f in ctdump.flows():
        if f.get("dport") != port or selfnet.canon(f.get("dst")) != ip:
            continue
        if f.get("state") not in (None, "ESTABLISHED", "SYN_SENT", "SYN_RECV") and not f.get("assured"):
            continue
        src = selfnet.canon(f.get("src"))
        if src and src not in own and src not in exclude and not ipaddress.ip_address(src).is_loopback:
            return True
    return False


def _actor_tree(pids) -> tuple[set[int], set[str], set[str]]:
    """(procesos del actor con sus descendientes, inodos de los sockets que tienen, unidades del sistema en que
    corren)."""
    roots = {p for p in pids or () if isinstance(p, int) and not isinstance(p, bool) and p > 1}
    if not roots:
        return set(), set(), set()
    tree = _tree(roots) | roots
    inodes: set[str] = set()
    units: set[str] = set()
    for p in tree:
        inodes |= recon._socket_inodes(p) or set()
        if (u := _unit_name(p)):
            units.add(u)
    return tree, inodes, units


def _actors_flow(pid, uid: int | None, units: set[str], since: float | None, ip: str = "", port: int = 0,
                 proven: bool = True) -> bool:
    """¿Es del actor un flujo que no tienen sus procesos ni sus descendientes? Solo si es de su misma cuenta (nunca
    root): en su sesión, sí. En una unidad del sistema (una cuenta de servicio, que se comparte):
      · con un C2 probado, si ese destino es NUEVO para la cuenta desde `since` (la primera señal): el worker de php-fpm
        que nació antes del ataque y abre el canal es del atacante; lo que ya estaba en el historial de conexiones nuevas
        de esa cuenta antes de la primera señal es de la aplicación (verificación S-S1/O-O6). El nacimiento del proceso
        ya no cuenta: lo controla el atacante;
      · sin prueba de C2, nunca (verificación O-N2: compartir la unidad no basta; lo prueba descender del actor)."""
    owner = _proc_uid(pid) if isinstance(pid, int) else None
    if uid is None or owner is None or owner != uid or owner == 0:
        return False
    unit = _unit_name(pid)
    if unit is None:
        return True
    if not proven or (units and unit not in units):
        return False
    from arx.modules import netnew
    first = netnew.first_seen(uid, ip, port) if ip and port else None
    return first is None or (since is not None and first >= since)


def attack_since(uid: int | None, ip: str = "", port: int = 0) -> float | None:
    """El comienzo del ataque para una cuenta (verificación S-S1): su primera señal en la historia de intrusiones, o la
    primera vez que esa cuenta habló con ese destino según netnew; lo más antiguo de los dos. Nunca el nacimiento del
    proceso, que elige el atacante."""
    import pwd
    found = []
    try:
        from arx.modules import intrusion
        name = pwd.getpwuid(uid).pw_name if isinstance(uid, int) else None
        actor = (intrusion.load().get("actors") or {}).get(name) if name else None
        for sig in (actor or {}).get("signals") or []:
            try:
                found.append(datetime.fromisoformat(str(sig.get("at"))).timestamp())
            except ValueError:
                continue
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response.attack_since", _err)
        pass
    try:
        from arx.modules import netnew
        if isinstance(uid, int) and ip and port and (t := netnew.first_seen(uid, ip, port)) is not None:
            found.append(t)
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response.attack_since", _err)
        pass
    return min(found) if found else None


def flow_of_actor(ip: str, port: int, pids) -> bool:
    """¿Tiene AHORA un proceso del actor (o un descendiente, o un socket compartido con ellos) un flujo con ese par?"""
    c = selfnet.canon(ip)
    mine, inodes, _units = _actor_tree(pids)
    if not mine:
        return False
    try:
        flows = recon.connection_owners()
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response.flow_of_actor", _err)
        return False
    return any(f.get("state") in ("ESTABLISHED", "SYN_SENT") and f.get("remote_port") == port
               and selfnet.canon(f.get("remote_ip")) == c
               and ((isinstance(f.get("pid"), int) and f["pid"] in mine) or str(f.get("inode") or "") in inodes)
               for f in flows)


def _unit_name(pid) -> str | None:
    try:
        from arx.modules import provenance
        u = provenance.unit_of(pid)
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response._unit_name", _err)
        return None
    return u[1] if u else None


def cut_c2(ip: str, port: int, user: str, ttl_min: int | None = C2_TTL_MIN, uid: int | None = None,
           since: float | None = None, pids=(), proven: bool | None = None) -> str | None:
    """Corta la salida hacia un C2 de una intrusión confirmada (dirección . puerto, en salida y reenvío), con su
    reversión registrada. Nunca una dirección no pública, una intocable (selfnet, el operador) ni un par que use otra
    cuenta o un servicio (`c2_keep_reason`: con `uid`, lo de esa cuenta es del actor). En el kernel lleva el plazo
    largo que Arx renueva (03-H5); para Arx, sin plazo hasta que decida una persona."""
    c = selfnet.canon(ip)
    if c is None:
        return None
    addr = ipaddress.ip_address(c)
    if not addr.is_global or not (isinstance(port, int) and 0 < port < 65536):
        return None
    proven = ttl_min is None if proven is None else proven
    why, scopable = _c2_keep(c, port, uid, pids, since=since, proven=proven)
    # 0.1.2 · lim-red (L2-6): compartido con otra cuenta o con Arx → solo para la cuenta del actor (nunca root: con ella
    # corren el sistema y sus servicios)
    srcs = sorted(_actor_sources(pids)) if why and scopable else []
    # un contenedor con su red: lo compartido se corta solo para SUS direcciones, en FORWARD (c2s_out); un proceso del
    # host, para su cuenta (c2u_out; nunca root)
    scoped = bool(why) and scopable and (bool(srcs) or (isinstance(uid, int) and not isinstance(uid, bool) and uid > 0))
    if why and not scoped:
        record({"kind": "c2_not_cut", "sev": "info", "detail": tr("C2 of the intrusion on {user}: {ip}:{port}",
                                                                   user=user, ip=c, port=port), "why": why})
        return tr("the channel to {ip}:{port} is not cut: {why}", ip=c, port=port, why=why)
    if not (_nft_available() and _nft_setup()):
        return tr("the channel to {ip}:{port} is STILL OPEN (no usable nftables)", ip=ip, port=port)
    srcs = [x for x in srcs if ipaddress.ip_address(x).version == addr.version]
    if scoped and srcs:
        reverts = [{"tool": "nft_c2s", "ip": str(addr), "port": port, "src": src} for src in srcs[:8]]
    else:
        reverts = [{"tool": "nft_c2u", "ip": str(addr), "port": port, "uid": uid} if scoped else
                   {"tool": "nft_c2", "ip": str(addr), "port": port}]
    f = {"kind": "c2_contact", "sev": "crit", "target": {"ip": str(addr), "port": port, "user": user},
         "detail": tr("C2 of the intrusion on {user}: {ip}:{port}", user=user, ip=addr, port=port),
         "fp_key": f"c2_contact|{user}|{addr}|{port}"}
    note = ""
    for revert in reverts:   # cada corte con su intención anotada antes (03-H8), como el de siempre
        with _write_ahead(f, revert, ttl_min, decision=None if ttl_min else "pending",
                          group=f"intrusion:{user}") as w:
            r = _nft_put_rv(revert, w.ttl_min)
            if r.returncode != 0:
                return tr("could not cut {ip}:{port} ({e})", ip=ip, port=port, e=r.stderr.strip()[:48])
            w.commit()
        note = note or w.note
    if scoped and not srcs:   # y el par, para tirar lo que entra por esa conexión (sync_c2u_peers lo mantiene)
        _nft_put_rv({"tool": "nft_c2u_peer", "ip": str(addr), "port": port}, w.ttl_min)
    if scoped:
        return tr("channel to {ip}:{port} cut only for the account {user} ({why}; the rest of the host and Arx keep "
                  "it)", ip=addr, port=port, user=user, why=why) + note
    if w.degraded:
        return tr("channel to {ip}:{port} cut", ip=addr, port=port) + w.note
    if ttl_min:
        return tr("channel to {ip}:{port} cut (it spoke with it; {d} days, arx undo lifts it)", ip=addr, port=port,
                  d=max(1, ttl_min // 1440))
    return tr("channel to {ip}:{port} cut with no time limit, until you decide: keep it, make it permanent or lift "
              "it (arx blocks)", ip=addr, port=port)


def block_source(ip: str, by: str, detail: str | None = None, cfg: dict | None = None) -> tuple[bool, str]:
    """E7: «bloquear el origen», decidido por una persona (botón o terminal). Endurecer: sin código, pero con las
    mismas salvaguardas que lo automático (tu IP de gestión, las del host, la lista que nunca se bloquea) y con
    caducidad. No gasta el freno de lo automático: no lo decidió Arx."""
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError:
        return False, tr("{ip} is not an IP address", ip=ip)
    f = {"kind": "auth_bruteforce", "sev": "high", "target": {"ip": str(addr)}, "by_operator": by,
         "fp_key": f"operator_block|{addr}", "detail": detail or tr("origin blocked by you: {ip}", ip=str(addr))}
    cfg = cfg if cfg is not None else config.load_config()
    reason = protected_reason(f, cfg)
    if reason:
        return False, tr("{ip} is not blocked: {reason}", ip=str(addr), reason=reason)
    if not _is_linux_root():
        return False, tr("only the service (root on Linux) can block")
    status, revert = _execute_tier1(f, cfg)
    record({"kind": "operator_block", "sev": "info", "detail": f["detail"], "target": {"ip": str(addr)}, "by": by,
            "result": status})
    return bool(revert), status


def _identity_summary(rep: dict) -> str:
    lines = [tr("Account '{user}': ", user=rep['user']) + (tr("ALL ACCESS CLOSED") if rep["locked"] else tr("no action taken")),
             tr("  Detected: {detail}", detail=rep['detail']), tr("  Decided by: {decided_by}",
                                                 decided_by=rep['decided_by'])]
    v = rep.get("verdict")
    if v:
        lines.append(tr("  Model verdict: {verdict} ({confidence}%). {reason}",
                        verdict=tr(v['verdict']), confidence=v['confidence'], reason=v['reason']))
    lines.append(f"  {rep['lock']}")
    if rep["locked"]:
        cmds = [p["cmd"] or f"pid {p['pid']}" for p in rep["closed"]]
        lines.append(tr("  Sessions and processes closed: {n}. A closed session cannot be "
                        "recovered.", n=len(cmds)))
        lines += [f"    · {c[:70]}" for c in cmds[:8]]
        if len(cmds) > 8:
            lines.append(tr("    · and {v} more (arx forensics)", v=len(cmds) - 8))
        if rep["survivors"]:
            lines.append(tr("  ⚠ STILL ALIVE: {v}. Check them by hand.", v=rep['survivors'][:8]))
        if rep.get("origin_block"):
            lines.append(f"  {rep['origin_block']}")
        lines.append(tr("  Also rotate the API tokens and keys this account could reach, and review the server "
                        "(arx forensics)."))
        lines.append(tr("  Your call:  arx unlock {user}   ·   if it was legitimate, then:  arx "
                        "accept", user=rep['user']))
    return "\n".join(lines)


def _proc_stat_map() -> dict[int, tuple[int, int]]:
    """{pid: (pid del padre, nacimiento)} de todo lo que corre, de una sola lectura de /proc."""
    out: dict[int, tuple[int, int]] = {}
    try:
        entries = os.listdir("/proc")
    except OSError:
        return out
    for name in entries:
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat", "rb") as f:
                rest = f.read().rpartition(b")")[2].split()
            out[int(name)] = (int(rest[1]), int(rest[19]))
        except (OSError, IndexError, ValueError):
            continue
    return out


def _ppid_map() -> dict[int, int]:
    """{pid: pid del padre} de todo lo que corre."""
    return {pid: ppid for pid, (ppid, _) in _proc_stat_map().items()}


def _tree(roots: set[int], births: dict[int, int] | None = None) -> set[int]:
    """Los procesos dados y todo lo que nació de ellos (su shell, lo que lanzó esa shell…). Si se da `births`, se rellena
    con el nacimiento de cada proceso del árbol, leído en la MISMA pasada por /proc que lo enumera."""
    children: dict[int, list[int]] = {}
    table = _proc_stat_map()
    for pid, (ppid, birth) in table.items():
        children.setdefault(ppid, []).append(pid)
        if births is not None:
            births[pid] = birth
    seen, todo = set(roots), list(roots)
    while todo:
        for child in children.get(todo.pop(), ()):
            if child not in seen:
                seen.add(child)
                todo.append(child)
    return seen


def _pid_alive(pid: int) -> bool:
    return os.path.isdir(f"/proc/{pid}") and not _is_zombie(pid)


def _ssh_session_pids(user: str, uid: int, origin: str) -> set[int]:
    """Los procesos de sshd que sostienen una conexión ESTABLECIDA de esa cuenta desde ese origen. Nunca el que
    escucha (no es dueño de ninguna conexión establecida) ni las sesiones de otro origen u otra cuenta."""
    origin = selfnet.canon(origin) or ""
    if not origin:
        return set()
    return {c["pid"] for c in recon.connection_owners()
            if selfnet.canon(c.get("remote_ip")) == origin and c.get("state") == "ESTABLISHED"
            and (c.get("exe") or "").rsplit("/", 1)[-1] in _SSHD_EXES
            and isinstance(c.get("pid"), int) and _sshd_serves(c["pid"], user, uid)}


def _close_ssh_session(user: str, origin: str) -> tuple[list[dict], list[int]]:
    """Cierra UNA sesión: el sshd de esa conexión y lo que nació de él, nada más. Devuelve (cerrados, supervivientes).

    Para root no se puede cerrar «todo lo de la cuenta» (compartiría uid con el sistema entero); la sesión sí
    es separable. SIGSTOP antes de SIGKILL, como en `_close_sessions`, para que nada se reproduzca mientras se recorre.
    Jamás el proceso 1, Arx ni su padre."""
    import pwd

    try:
        uid = pwd.getpwnam(user).pw_uid
    except KeyError:
        return [], []
    spared = {1, os.getpid(), os.getppid()}
    closed: dict[int, dict] = {}
    for _ in range(3):
        roots = _ssh_session_pids(user, uid, origin) - spared
        if not roots:
            break
        births: dict[int, int] = {}
        pids = _tree(roots, births) - spared
        for pid in pids:
            closed.setdefault(pid, {"pid": pid, "cmd": printable(_proc_title(pid).strip())})
        # el nacimiento es el de la pasada que armó el árbol; sin tabla de procesos (nada que comprobar) no hay identidad
        _stop_and_kill({pid: births.get(pid) for pid in sorted(pids) if not births or pid in births})
        time.sleep(0.2)
    alive = [pid for pid in closed if _pid_alive(pid)]
    return [p for pid, p in closed.items() if pid not in alive], alive


def _session_summary(rep: dict) -> str:
    lines = [tr("Account '{user}': not locked, only that session is closed", user=rep["user"]),
             tr("  Why not the account: it is the last administration account with access, and locking it would "
                "lock you out") if rep["reason"] == "last_admin" else
             tr("  Why not the account: root and system accounts are never locked"),
             tr("  Detected: {detail}", detail=rep["detail"]),
             tr("  Decided by: {decided_by}", decided_by=rep["decided_by"])]
    if rep["origin_block"]:
        lines.append(f"  {rep['origin_block']}")
    elif not rep["origin"]:
        lines.append(tr("  No origin blocked: this login has no usable IP"))
    if rep["closed"] or rep["survivors"]:
        cmds = [p["cmd"] or f"pid {p['pid']}" for p in rep["closed"]]
        lines.append(tr("  Sessions and processes closed: {n}. A closed session cannot be recovered.", n=len(cmds)))
        lines += [f"    · {c[:70]}" for c in cmds[:8]]
        if len(cmds) > 8:
            lines.append(tr("    · and {v} more (arx forensics)", v=len(cmds) - 8))
        if rep["survivors"]:
            lines.append(tr("  ⚠ STILL ALIVE: {v}. Check them by hand.", v=rep["survivors"][:8]))
    elif rep["origin"]:
        lines.append(tr("  No live session from {origin} was found to close", origin=rep["origin"]))
    lines.append(tr("  Then review the server (arx forensics)."))
    if rep["origin"]:
        lines.append(tr("  If it was you:  arx unblock {origin}", origin=rep["origin"]))
    return "\n".join(lines)


def contain_session(finding: dict, decided_by: str, reason: str, cfg: dict | None = None) -> dict:
    """Para root, las cuentas de sistema y la última de administración: bloquea el ORIGEN del acceso (caduca solo) y
    cierra esa sesión. La cuenta no se toca. Solo lo ejecuta una persona con su palabra (Tier 2): el modelo nunca
    llega aquí, ni con --enforce (ver `apply_verdicts`)."""
    user, _, origin = str((finding.get("target") or {}).get("user") or "").partition("@")
    # primero el origen: que no vuelva a entrar mientras se cierra (solo si está probado: L2-11)
    block = _block_origin(origin, user, cfg, locked=False) if not origin or _origin_proven(user, origin, finding) \
        else _unproven_text(origin)
    closed, survivors = _close_ssh_session(user, origin)
    rep = {"user": user, "origin": origin, "reason": reason, "decided_by": decided_by,
           "detail": finding.get("detail"), "origin_block": block, "closed": closed, "survivors": survivors}
    rep["summary"] = _session_summary(rep)
    record({"kind": "session_closed", "sev": finding.get("sev"), "detail": finding.get("detail"),
            "result": rep["summary"], "decided_by": decided_by, "closed": closed, "survivors": survivors,
            "origin_block": block})
    return rep


def contain_identity(finding: dict, decided_by: str, verdict: dict | None = None,
                     cfg: dict | None = None, indefinite_origin: bool = False, origin_proven: bool = False) -> dict:
    """Cierra todo acceso de una cuenta: contraseña, llave SSH, sesiones abiertas e IP de origen.

    Si no se puede bloquear (root, última cuenta admin…) no se cierra nada: cortarle la sesión a
    alguien a quien no se puede impedir que vuelva solo avisa. El informe es para el dueño: debe
    bastarle para decidir sin abrir otra pantalla.
    """
    import pwd

    user, _, origin = str((finding.get("target") or {}).get("user") or "").partition("@")
    locked, lock_msg = _lock_account(user, finding)
    rep = {"user": user, "origin": origin, "locked": locked, "decided_by": decided_by,
           "verdict": verdict, "detail": finding.get("detail"), "lock": lock_msg,
           "closed": [], "survivors": [], "origin_block": None}
    if locked:
        rep["closed"], rep["survivors"] = _close_sessions(pwd.getpwnam(user).pw_uid)
        # 0.1.2 · lim-red (L2-11): solo la intrusión confirmada pide el origen sin plazo (`indefinite_origin`), y sus IP
        # ya salen de _verified_origins; lo autorizado (una persona o el modelo) se comprueba ahora
        rep["origin_block"] = _block_origin(origin, user, cfg, indefinite=indefinite_origin) \
            if not origin or origin_proven or indefinite_origin or _origin_proven(user, origin, finding) \
            else _unproven_text(origin)
    rep["summary"] = _identity_summary(rep)
    record({"kind": "identity_contained" if locked else "identity_refused", "sev": finding.get("sev"),
            "detail": finding.get("detail"), "result": rep["summary"], "decided_by": decided_by,
            "verdict": verdict, "closed": rep["closed"], "survivors": rep["survivors"]})
    return rep


LOGIND_SESSIONS = "/run/systemd/sessions"


def _kv_file(path: str) -> dict[str, str] | None:
    """Un fichero «CLAVE=valor» de logind, solo si lo escribió root (fichero y directorio de root, regular, sin
    enlaces). Los valores pueden ir entre comillas con escapes de shell (env_file_fputs_assignment)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid not in procid.TRUSTED_UIDS or st.st_mode & 0o022:
            return None
        data = os.read(fd, 65536).decode("utf-8", "replace")
    except OSError:
        return None
    finally:
        os.close(fd)
    out: dict[str, str] = {}
    for line in data.splitlines():
        key, sep, val = line.partition("=")
        if not sep or not re.fullmatch(r"[A-Z_]{1,40}", key):
            continue
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
            val = val[1:-1]
        out[key] = re.sub(r"\\(.)", r"\1", val)
    return out


def _proc_int(pid: int, name: str) -> int | None:
    try:
        with open(f"{procid.PROC}/{pid}/{name}", encoding="ascii", errors="replace") as f:
            return int(f.read(32).strip())
    except (OSError, ValueError):
        return None


def logind_sessions(uid: int | None = None, root: str | None = None) -> list[dict]:
    """Las sesiones de logind (revisión 0.1.2, 03-H3) que se pueden creer: el fichero lo escribe logind (root) desde
    PAM (pam_systemd, que corre en sshd o login, nunca en algo que maneje un usuario), y se cruza con el kernel: el
    proceso líder vive, su `loginuid` es el uid de la sesión y su `sessionid` de auditoría es el de la sesión (sin
    auditoría, basta el loginuid). [{"id", "uid", "service", "remote", "remote_host", "leader", "state"}]."""
    root = root or LOGIND_SESSIONS
    try:
        dst = os.stat(root)
        names = sorted(os.listdir(root))[:512] if dst.st_uid in procid.TRUSTED_UIDS and not dst.st_mode & 0o022 \
            else []
    except OSError:
        names = []
    out = []
    for name in names:
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", name):
            continue
        kv = _kv_file(os.path.join(root, name))
        if not kv or not kv.get("UID", "").isdigit() or not kv.get("LEADER", "").isdigit():
            continue
        suid, leader = int(kv["UID"]), int(kv["LEADER"])
        if uid is not None and suid != uid:
            continue
        if kv.get("STATE") not in ("active", "online") or leader <= 1:
            continue
        if _proc_int(leader, "loginuid") != suid:
            continue
        audit = kv.get("AUDIT")
        if audit and audit.isdigit() and _proc_int(leader, "sessionid") != int(audit):
            continue
        out.append({"id": name, "uid": suid, "service": kv.get("SERVICE", ""), "remote": kv.get("REMOTE") == "1",
                    "audit": int(audit) if audit and audit.isdigit() else None,
                    "remote_host": selfnet.canon(kv.get("REMOTE_HOST")) or kv.get("REMOTE_HOST", ""),
                    "leader": leader, "state": kv.get("STATE")})
    return out


def _sshd_session_from(uid: int, user: str, origin: str) -> bool:
    """El kernel: una conexión ESTABLECIDA a un puerto de SSH desde ese origen, cuyo dueño es el sshd del sistema
    (identidad verificable, 03-H1) sirviendo a esa cuenta."""
    ssh = ssh_ports()
    for c in recon.connection_owners():
        pid = c.get("pid")
        if c.get("state") != "ESTABLISHED" or c.get("local_port") not in ssh or not isinstance(pid, int) \
                or selfnet.canon(c.get("remote_ip")) != origin \
                or (c.get("exe") or "").rsplit("/", 1)[-1] not in _SSHD_EXES:
            continue
        if _sshd_serves(pid, user, uid) and _verified_sshd(pid, c.get("exe")):
            return True
    return False


def _logind_session_from(uid: int, origin: str) -> bool:
    """logind: una sesión de sshd de esa cuenta cuyo origen remoto es ese, con su líder (el sshd de la sesión) vivo y
    siendo el sshd del sistema. Sin origen: cualquier sesión viva de la cuenta (la consola)."""
    for sess in logind_sessions(uid):
        if not origin:
            return True
        if sess["remote"] and sess["service"] == "sshd" and sess["remote_host"] == origin \
                and _verified_sshd(sess["leader"]):
            return True
    return False


def has_live_session(user: str, origin: str = "") -> bool:
    """¿Existe de verdad una sesión de esta cuenta desde ese origen?

    Cualquier usuario local puede escribir en auth.log con `logger`, así que una línea no basta
    para cerrarle el paso a nadie. Revisión 0.1.2, 03-H3: utmp (`who`) TAMPOCO es prueba: con utempter (sgid utmp,
    estándar en RHEL/Fedora, presente en Debian con libutempter0) un usuario con un pty escribe `x pts/1 (IP_DEL_ADMIN)`
    y Arx bloqueaba esa IP (incluso sin plazo, por la intrusión). Ahora solo cuentan el kernel (el sshd del sistema con
    una conexión ESTABLECIDA desde ese origen sirviendo a esa cuenta) o logind (su sesión, cruzada con el loginuid y el
    sessionid del kernel). `who` queda como pista de novedad, nunca como autoridad.
    """
    import pwd

    try:
        uid = pwd.getpwnam(user).pw_uid
    except KeyError:
        return False
    if origin:
        origin = selfnet.canon(origin) or ""
        if not origin:
            return False   # «mosh», «local»… no es una IP que se pueda comprobar
        return _sshd_session_from(uid, user, origin) or _logind_session_from(uid, origin)
    return _logind_session_from(uid, "")


def session_origin_of_pid(pid, uid: int | None = None) -> str | None:
    """El origen de la sesión de ESTE proceso (revisión O5): su `sessionid` y `loginuid` del kernel llevan a la sesión
    de logind de sshd que los tiene, con su líder (el sshd de la sesión) vivo y verificado. None si no se puede ligar.

    Verificación S-N2/O-N7: solo si el `loginuid` es la cuenta del actor (`uid`). Un servicio que otra persona lanzó
    desde su sesión (tmux, pm2, `sudo -u app …`) hereda su loginuid y su sessionid: si ese servicio se compromete, su
    IP no es el origen de la intrusión. El caso de quien entra con su cuenta y hace `sudo -u <cuenta comprometida>`
    queda igual: sus procesos llevan SU loginuid, no el de la cuenta, y no se toma su IP.

    Verificación final F: sin `uid` (la cuenta del actor no se resolvió) no hay con qué comparar el loginuid: None."""
    if not isinstance(pid, int) or pid <= 1 or not isinstance(uid, int):
        return None
    sid, luid = _proc_int(pid, "sessionid"), _proc_int(pid, "loginuid")
    if sid is None or luid is None or 4294967295 in (sid, luid) or luid != uid:
        return None
    for sess in logind_sessions(luid):
        if sess.get("audit") == sid and sess["remote"] and sess["service"] == "sshd" \
                and selfnet.canon(sess["remote_host"]) and _verified_sshd(sess["leader"]):
            return selfnet.canon(sess["remote_host"])
    return None


def session_origins(user: str) -> set[str]:
    """Las IP desde las que la cuenta tiene AHORA una sesión que se puede creer (kernel o logind; 03-H3): lo que vale
    como origen de un acceso, nunca lo que diga utmp."""
    import pwd

    try:
        uid = pwd.getpwnam(user).pw_uid
    except KeyError:
        return set()
    out = {c["remote_ip"] for c in _sshd_session_conns()
           if isinstance(c.get("pid"), int) and _sshd_serves(c["pid"], user, uid)}
    for sess in logind_sessions(uid):
        if sess["remote"] and sess["service"] == "sshd" and selfnet.canon(sess["remote_host"]) \
                and _verified_sshd(sess["leader"]):
            out.add(sess["remote_host"])
    return out


def _sshd_serves(pid: int, user: str, uid: int) -> bool:
    """El sshd de la sesión corre como la cuenta. Su monitor `[priv]`, que nace antes, corre como
    root y es lo único que hay al principio: solo root puede tener un proceso así con ese título."""
    owner = _proc_uid(pid)
    if owner == uid:
        return True
    if owner != 0:
        return False
    return re.match(rf"sshd(?:-session)?: {re.escape(user)} \[priv\]", _proc_title(pid)) is not None


def _llm_locks_path():
    return config.state_dir() / "llm_locks.json"


def _recent_llm_locks(now: datetime) -> list[str]:
    cutoff = now - timedelta(hours=1)
    return [t for t in config.read_json(_llm_locks_path(), []) if (_parse_dt(t) or cutoff) > cutoff]


# `accept()` de un acceso borra el hallazgo; que una persona lo aceptó queda aquí (como `human_cleared` de `unlock`) para que,
# si el mismo hallazgo vuelve a aparecer, nazca ya decidido y el modelo no lo pueda contradecir. Acotado en tiempo y en número.
CLEARED_DAYS = 30
CLEARED_MAX = 500


def _cleared_path():
    return config.state_dir() / "human_cleared.json"


def _read_cleared() -> dict:
    data = config.read_json(_cleared_path(), {})
    return data if isinstance(data, dict) else {}


def _mark_cleared(fp: str, now=None) -> None:
    now = now or _now()
    horizon = now - timedelta(days=CLEARED_DAYS)
    with config.locked():
        marks = {k: v for k, v in _read_cleared().items()
                 if isinstance(k, str) and (_parse_dt(v) or horizon) > horizon}
        marks[fp] = _iso(now)
        if len(marks) > CLEARED_MAX:
            marks = dict(sorted(marks.items(), key=lambda kv: kv[1])[-CLEARED_MAX:])
        config.write_json(_cleared_path(), marks)


def _was_cleared(fp: str) -> bool:
    return fp in _read_cleared()


def _verdict_refusal(user: str, origin: str, entry: dict | None, enforce: bool,
                     cfg: dict, now: datetime) -> str | None:
    """Por qué NO se actúa sobre un veredicto del modelo. Todo esto lo decide el código."""
    if not enforce:
        return tr("observe mode: with --enforce its access would have been closed")
    if cfg.get("llm_identity_actions") is False:
        return tr("disabled in the configuration (llm_identity_actions)")
    if entry is None:  # aceptado u olvidado mientras el modelo pensaba (hasta 180 s): una persona ya decidió
        return tr("it is no longer open (you accepted or forgot it): the model does not overrule you")
    if entry.get("human_cleared"):
        return tr("you already unlocked it: the model does not overrule you")
    if not has_live_session(user, origin):
        return tr("no verifiable live session from that origin (auth.log can be forged)")
    if len(_recent_llm_locks(now)) >= MAX_LLM_LOCKS_PER_HOUR:
        return tr("it already locked {MAX_LLM_LOCKS_PER_HOUR} accounts in an hour: it may be "
                  "manipulated", MAX_LLM_LOCKS_PER_HOUR=MAX_LLM_LOCKS_PER_HOUR)
    return None


def apply_verdicts(pairs: list[tuple[dict, dict]], verdicts: list[dict], enforce: bool = False,
                   cfg: dict | None = None, now=None) -> list[dict]:
    """Aplica los veredictos del modelo sobre cuentas señaladas. Devuelve un informe por cada una.

    El modelo lee datos que un atacante puede escribir, así que nunca elige a quién: solo cuenta
    su veredicto sobre un hallazgo `login_users` de este lote, que ya señaló la capa determinista.
    Sin modelo, o por debajo del umbral, sigue siendo Tier 2 y decide el humano.
    """
    cfg = cfg if cfg is not None else {}
    now = now or _now()
    threshold = int(cfg.get("llm_lock_min_confidence", LLM_LOCK_MIN_CONFIDENCE))
    by_fp = {o.get("fp"): f for f, o in pairs}
    reports = []
    with config.locked():
        for v in verdicts:
            finding = by_fp.get(v["id"])
            if not finding or finding.get("kind") != "login_users":
                continue
            if v["verdict"] not in ("threat", "suspicion") or v["confidence"] < threshold:
                continue
            st = load_findings()
            item = str((finding.get("target") or {}).get("user") or "")
            user, _, origin = item.partition("@")
            refusal = _verdict_refusal(user, origin, st.get(v["id"]), enforce, cfg, now)
            decided = tr("the model, without waiting for your word (--enforce allows it)")
            if refusal:
                rep = {"user": user, "origin": origin, "locked": False, "decided_by": decided,
                       "verdict": v, "detail": finding.get("detail"), "lock": refusal,
                       "closed": [], "survivors": [], "origin_block": None}
                rep["summary"] = _identity_summary(rep) + tr("\n  Still waiting on you:  arx "
                                                             "authorize {v}", v=pending_id_of(v['id']))
                record({"kind": "identity_refused", "sev": finding.get("sev"), "detail": finding.get("detail"),
                        "result": rep["summary"], "verdict": v})
                reports.append(rep)
                continue
            rep = contain_identity(finding, decided, v, cfg)
            if not rep["locked"] and _session_only_reason(user):
                # el modelo nunca actúa sobre root ni la última cuenta de administración, ni con --enforce: eso
                # solo lo hace una persona con su palabra (`arx authorize`), y se le dice cómo
                rep["summary"] += tr("\n  To block its origin and close that session:  arx authorize {v}",
                                     v=pending_id_of(v["id"]))
            if rep["locked"]:
                config.write_json(_llm_locks_path(), _recent_llm_locks(now) + [_iso(now)])
                _save_pending([p for p in _load_pending() if not pending_is(p, v["id"])])
                if v["id"] in st:
                    st[v["id"]]["status"] = tr("locked by model verdict → your call: arx unlock "
                                               "{user}", user=user)
                    _save_findings(st)
            reports.append(rep)
    return reports


def locked_accounts() -> list[dict]:
    """Cuentas que Arx mantiene bloqueadas. `kept_by`: alguien (la IA o una persona) decidió mantenerla bloqueada; ya no
    es un recordatorio, pero solo una persona la desbloquea."""
    return [{"user": b["revert"].get("user"), "since": b.get("applied_at"), "detail": b.get("detail"),
             **({"kept_by": b["kept_by"], "kept_at": b.get("kept_at")} if b.get("kept_by") else {})}
            for b in _load_blocks() if _is_account_lock(b)]


def keep_account_locked(user: str, by: str, now=None) -> tuple[bool, str]:
    """rc13: «mantener la cuenta bloqueada». No cambia nada en el sistema: la cuenta sigue cerrada y deja de esperar
    una decisión (sin recordatorios). Endurece: no pide palabra."""
    now = now or _now()
    with config.locked():
        blocks = _load_blocks()
        mine = [b for b in blocks if _is_account_lock(b) and b["revert"].get("user") == user]
        if not mine:
            return False, tr("Arx has not locked account {user}.", user=user)
        for b in mine:
            b.update(kept_by=str(by)[:40], kept_at=_iso(now))
        _save_blocks(blocks)
    record({"kind": "account_kept_locked", "sev": "info", "user": user, "by": str(by)[:40],
            "detail": tr("account {user} stays locked by decision of {by}", user=user, by=str(by)[:40])})
    return True, tr("account {user} stays locked; it is no longer waiting for a decision", user=user)


def unkeep_account(user: str) -> tuple[bool, str]:
    """Deshace «mantener bloqueada»: la cuenta sigue bloqueada y vuelve a esperar una decisión."""
    with config.locked():
        blocks = _load_blocks()
        mine = [b for b in blocks if _is_account_lock(b) and b["revert"].get("user") == user]
        if not mine:
            return False, tr("Arx has not locked account {user}.", user=user)
        for b in mine:
            b.pop("kept_by", None)
            b.pop("kept_at", None)
        _save_blocks(blocks)
    return True, tr("account {user} is still locked and waiting for your decision again", user=user)


def undecide_blocks(ref: str) -> tuple[bool, str]:
    """Deshace «mantener» o «permanente» de un bloqueo con decisión: sigue bloqueado y vuelve a esperar una decisión.
    Lo permanente deja de serlo (sale de la lista que lo repone)."""
    with config.locked():
        blocks = _load_blocks()
        hits = [b for b in _decidable_matches(ref, blocks) if b.get("decision") in ("kept", "permanent")]
        if not hits:
            return False, tr("no decided block matches {q}", q=ref)
        if any(b.get("decision") == "permanent" for b in hits):
            _drop_permanent([b for b in hits if b.get("decision") == "permanent"])
        for b in hits:
            b["decision"] = "pending"
            for k in ("decided_by", "decided_at", "shared"):
                b.pop(k, None)
        _save_blocks(blocks)
    return True, tr("{n} block(s) still in force and waiting for your decision again", n=len(hits))


def restore_pending(item: dict) -> bool:
    """Vuelve a poner un pendiente de nivel 2 que se había cerrado (deshacer «cerrarlo»)."""
    if not isinstance(item, dict) or not item.get("id"):
        return False
    with config.locked():
        pend = _load_pending()
        if not any(p.get("id") == item["id"] for p in pend):
            pend.append(item)
            _save_pending(pend)
    return True


def revert_failed(done: str | None) -> bool:
    """¿El revert dice que no pudo? Todo mensaje de ese fallo empieza por este texto."""
    return bool(done) and done.startswith(tr("could not"))


def unlock_account(user: str) -> str | None:
    """Levanta un bloqueo de cuenta (la palabra la verifica el llamador). None si no había.

    Es la decisión de una persona, y manda: el modelo no vuelve a bloquear esa cuenta por el
    mismo hallazgo, ni se vuelve a pedir autorización para ello.
    """
    with config.locked():
        blocks = _load_blocks()
        mine = [b for b in blocks if _is_account_lock(b) and b["revert"].get("user") == user]
        if not mine:
            return None
        done = _apply_revert(mine[0]["revert"]) if _is_linux_root() else tr("ready to run on the target")
        if revert_failed(done):
            return done  # sigue bloqueada: no se finge
        # su IP de origen tampoco debe seguir cerrada una hora más; lo que alguien decidió mantener o hacer
        # permanente es otra decisión, sobre esa IP: se respeta (se levanta con arx blocks lift)
        origin = [b for b in blocks if b.get("origin_of") == user and b.get("decision") not in ("kept", "permanent")]
        for b in origin:
            if _is_linux_root():
                _apply_revert(b.get("revert"))
        _save_blocks([b for b in blocks if b not in mine and b not in origin])
        _note_reverted(mine, "unlock")
        st = load_findings()
        for e in st.values():
            if e.get("kind") == "login_users" and str(e.get("item", "")).partition("@")[0] == user:
                e["human_cleared"] = True
        _save_findings(st)
        _save_pending([p for p in _load_pending() if not (
            p.get("kind") == "login_users"
            and str((p.get("target") or {}).get("user", "")).partition("@")[0] == user)])
    # B100 (señuelo, 11-dic): la prueba que tenía la cuenta queda juzgada; fuera del bloqueo del estado (ver intrusion)
    try:
        from arx.modules import intrusion
        intrusion.human_cleared(user)
    except Exception as _err:  # noqa: BLE001 - el desbloqueo ya está hecho; esto solo evita que vuelva por lo mismo
        vitals.swallowed("response.unlock_account", _err)
        pass
    record({"kind": "identity_unlocked", "detail": tr("account '{user}' unlocked by human decision",
                                                      user=user),
            "result": done})
    return done


def _execute_tier2(finding: dict) -> str:
    """Ejecuta una remediación Tier 2 ya autorizada por el humano. Nunca antes."""
    kind, target = finding.get("kind"), finding.get("target") or {}
    if not _is_linux_root():
        return tr("ready to run on the target (requires Linux + root)")
    if kind == "integrity" and target.get("path"):
        return _restore_from_vault(str(target.get("file") or ""), only=str(target["path"]))
    if kind == "integrity" and target.get("file"):
        return _restore_from_vault(str(target["file"]))
    if kind == "login_users" and target.get("user"):
        by = tr("you, with your authorization word")
        reason = _session_only_reason(str(target["user"]).partition("@")[0])
        if reason:  # root, de sistema o la última de administración: origen + esa sesión, la cuenta no se toca
            return contain_session(finding, by, reason, config.load_config())["summary"]
        return contain_identity(finding, by)["summary"]
    if kind in ("listen_ports", "port_scan", "auth_bruteforce", "reverse_shell", "intel_ip", "credential_guessed",
                "flood"):
        # reapareció tras expirar y decidiste tú: la misma contención, otra hora
        cfg = config.load_config()
        reason = protected_reason(finding, cfg)
        return tr("protected ({reason}): no action taken", reason=reason) if reason else _execute_tier1(finding, cfg)[0]
    if kind in ("executables", "processes"):
        return _kill_and_quarantine(finding)
    if kind == "web_script_modified" and target.get("path"):   # 0.1.2 · cobertura-red: lo autorizaste tú
        return _quarantine_webshell({**target, "bfp": _bfp(finding)})[0]
    if kind == "vuln_fixable":   # C1: actualizar el paquete vulnerable (lo autorizaste tú)
        from arx.modules import vulns
        # revisión b: la vuelta atrás, anotada antes de tocar el gestor de paquetes (write-ahead); el registro lo hace
        # el contexto cuando la actualización quedó hecha y comprobada
        status, _revert = vulns.upgrade(target, guard=lambda plan: _write_ahead(finding, plan, None))
        return status
    if kind == "ransomware":   # W6: la atribución era dudosa y lo confirmaste tú; un demonio crítico, nunca
        base = protected_daemon(target.get("exe"), target.get("pid"))
        if base:
            return tr("protected ({reason}): no action taken", reason=tr("critical process ({base})", base=base))
        return _contain_process(target, {**finding, "harm": True})[0]
    if kind == "suid_new" and target.get("path"):
        return _drop_suid(str(target["path"]))
    if kind == "sgid_new" and target.get("path"):
        return _drop_suid(str(target["path"]))  # quita SUID y SGID: lo mismo
    if kind == "file_caps_new" and target.get("path"):
        return _drop_caps(str(target["path"]))
    if kind == "uid0_account" and target.get("user"):
        locked, msg = _lock_account(str(target["user"]), finding, allow_uid0=True)
        # comparte uid con root: cerrar por uid mataría todo lo de root
        return msg + (tr(". Its open sessions are NOT closed: they share a uid with root. Find "
                         "them with `who` and close them by hand") if locked else "")
    return tr("plan logged: no Tier 2 executor yet for this type")


# ── cola de acciones Tier 2 pendientes de autorización humana ─────────────────
def _pending_path():
    return config.state_dir() / "pending_tier2.json"


_migrated: dict = {"sig": None, "data": None}   # lo migrado, por la firma del fichero de pendientes


_unknown_pending = {"v": False}   # ¿hay pendientes antiguos sin huella probada? (los enlaza `link_unknown_pendings`)


def _load_pending() -> list[dict]:
    pend = config.read_json(_pending_path(), [])
    if isinstance(pend, list) and any(isinstance(p, dict) and p.get("fp_unknown") for p in pend):
        _unknown_pending["v"] = True
    if isinstance(pend, list) and any(isinstance(p, dict) and not p.get("fp")
                                      and (not p.get("fp_unknown") or p.get("fp_checked") != FP_CHECK)
                                      for p in pend):
        # tercera ronda (C-10): cargar no escribe (lo hace sin el candado de estado); lo migrado se guarda con el
        # siguiente `_save_pending`, que va bajo el candado. Mientras el fichero no cambie, no se migra otra vez (ni se
        # relee `findings`)
        from arx.modules import statsig
        try:
            sig = statsig.sig(os.stat(_pending_path()))
        except OSError:
            sig = None
        if sig is not None and _migrated["sig"] == sig:
            return [dict(p) for p in _migrated["data"]]
        pend = _migrate_pending(pend)
        _migrated.update(sig=sig, data=[dict(p) for p in pend])
    return pend


def _migrate_pending(pend: list[dict]) -> list[dict]:
    """0.1.2 (02-H9, revisor de corrección): los pendientes de antes no llevan la huella completa. Se les pone (la
    propuesta de la IA la tenía en `ai_incident`; uno determinista, por su prefijo si solo casa con UN hallazgo) y un
    id repetido (las propuestas «a» + 5 hex podían duplicarse) se cambia por uno único. No escribe: lo devuelve
    (tercera ronda, C-10).

    0.1.2 · límites (L4-4): con un prefijo ambiguo ya no se rinde. La huella se recalcula de lo que guarda el propio
    pendiente (`_legacy_fp_by_content`) o se toma del registro de incidentes (`_legacy_fp_from_log`). Solo lo que de
    verdad no se puede probar (sin fp_key, con el detalle cambiado, el hallazgo olvidado y el registro rotado, o dos
    huellas que casan igual) queda en `fp_unknown`: nunca casa con una huella por su id y sigue ahí para ti
    (`arx authorize` con su id)."""
    keys = None
    log: list | None = None
    out, used = [], set()
    for p in pend:
        if not isinstance(p, dict):
            continue
        p = dict(p)
        if not p.get("fp"):
            if p.get("ai_action") and isinstance(p.get("ai_incident"), str) and p["ai_incident"]:
                p["fp"] = p["ai_incident"]
            else:
                # 0.1.2 · límites (L4-4): primero por su contenido, que no se adivina (la huella es el sha1 de lo que
                # el pendiente guarda y el id tiene que ser su prefijo); después, por el prefijo si es de UN hallazgo;
                # y si no, por el registro de incidentes, que llevó la huella entera desde el principio
                p["fp"] = _legacy_fp_by_content(p)
                if not p["fp"] and isinstance(p.get("id"), str) and len(p["id"]) >= 6 and not p.get("ai_action"):
                    # revisión L4 (M8): 24 bits de prefijo se fuerzan; además, el MISMO tipo y el mismo objetivo
                    # estable (ruta, IP, cuenta, unidad, puerto: nunca un pid, que se reutiliza)
                    keys = load_findings() if keys is None else keys
                    hits = [k for k, f in keys.items() if k.startswith(p["id"]) and _same_finding(p, f)]
                    p["fp"] = hits[0] if len(hits) == 1 else None
                if not p["fp"]:
                    log = _legacy_incidents() if log is None else log
                    p["fp"] = _legacy_fp_from_log(p, log)
            if p.get("fp"):
                p.pop("fp_unknown", None)
                p.pop("fp_checked", None)
            else:
                p.pop("fp", None)
                p.update(fp_unknown=True, fp_checked=FP_CHECK)   # lo que no se pudo probar no se vuelve a buscar
                _unknown_pending["v"] = True
        if str(p.get("id")) in used and p.get("fp"):
            p["id"] = pending_id_for(p["fp"], out, prefix="ai" if p.get("ai_action") else "")
        used.add(str(p.get("id")))
        out.append(p)
    return out


# 0.1.2 · límites (L4-4): la versión de la reconciliación por contenido; un `fp_unknown` de la tercera ronda (sin esta
# marca) se vuelve a intentar una vez, y lo que tampoco así se prueba ya no se busca más
FP_CHECK = "content-1"
LEGACY_LOG_MAX = 64 << 20   # lo más que se lee del registro de incidentes para reconciliar (una vez por migración)
_HEX = frozenset("0123456789abcdef")


def _legacy_prefix(p: dict) -> str | None:
    """El trozo de huella que lleva el id de un pendiente de antes de 0.1.2: `fp[:6]`, o «a» + `fp[:5]` en una propuesta
    de la IA. None si el id no tiene esa forma (un id nuevo, más largo, ya lleva su huella)."""
    pid = p.get("id")
    if not isinstance(pid, str):
        return None
    if p.get("ai_action"):
        return pid[1:] if len(pid) == 6 and pid[0] == "a" and set(pid[1:]) <= _HEX else None
    return pid if len(pid) == 6 and set(pid) <= _HEX else None


def _legacy_fp_by_content(p: dict) -> str | None:
    """La huella de un pendiente antiguo recalculada de lo que él mismo guarda: `fingerprint` es el sha1 de su `fp_key` o
    de «kind|detail», y su id es el prefijo de esa huella. Si el prefijo cuadra, es ESA (24 o 20 bits de comprobación
    sobre un contenido que escribió Arx, no una búsqueda por parecido); si no cuadra (el detalle cambió con una ráfaga,
    o el fp_key no es el de entonces), None."""
    prefix = _legacy_prefix(p)
    if prefix is None:
        return None
    basis = {"kind": p.get("kind"), "detail": p.get("detail", ""), "fp_key": p.get("fp_key")}
    cand = fingerprint(basis)
    return cand if cand.startswith(prefix) else None


def _legacy_incidents() -> list[dict]:
    """Lo que el registro de incidentes dice de cada huella con un pendiente (tier 2): huella, tipo, detalle y objetivo.
    Del fichero actual y de sus apartados, hasta LEGACY_LOG_MAX; solo se analizan las líneas que llevan una huella."""
    from arx.modules import logchain
    path = _incidents_path()
    try:
        files = [path, *reversed(logchain.rotated_files(path))]
    except Exception:  # noqa: BLE001 - sin apartados legibles, el actual
        files = [path]
    out, budget = [], LEGACY_LOG_MAX
    for f in files:
        try:
            with open(f, "rb") as fh:
                raw = fh.read(budget)
        except OSError:
            continue
        budget -= len(raw)
        for line in raw.splitlines():
            if b'"fp"' not in line or b'"finding_kind"' not in line:
                continue
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if isinstance(e, dict) and isinstance(e.get("fp"), str):
                out.append({"fp": e["fp"], "kind": e.get("finding_kind"), "detail": e.get("detail"),
                            "target": e.get("target") if isinstance(e.get("target"), dict) else {}})
        if budget <= 0:
            break
    return out


_TARGET_KEYS = ("path", "file", "exe", "ip", "user", "unit", "port")   # revisión L4 (M8): sin pid (se reutiliza)


def _same_finding(p: dict, f) -> bool:
    """¿Es este hallazgo el de ese pendiente? El mismo tipo y el mismo objetivo estable (todas las claves que el
    pendiente tiene), o el mismo detalle exacto. Sin objetivo ni detalle, no se puede decir: no."""
    if not isinstance(f, dict):
        return False
    if (f.get("kind") if f.get("kind") is not None else f.get("set")) != p.get("kind"):
        return False
    target = p.get("target") if isinstance(p.get("target"), dict) else {}
    wanted = {k: target.get(k) for k in _TARGET_KEYS if target.get(k) not in (None, "", [])}
    if wanted:
        ft = f.get("target") if isinstance(f.get("target"), dict) else {}
        if ft and all(ft.get(k) == v for k, v in wanted.items()):
            return True
        # en findings.json el objetivo de un hallazgo es su «item» (ruta, cuenta, unidad…) o su IP
        ids = {str(f.get(k)) for k in ("item", "ip") if f.get(k) not in (None, "")}
        if ids & {str(v) for v in wanted.values()}:
            return True
    return bool(p.get("detail")) and f.get("detail") == p.get("detail")


def link_unknown_pendings(st: dict) -> int:
    """Punto 9 de la revisión (L4-4): un pendiente antiguo sin huella probada se enlaza SOLO cuando su hallazgo vuelve:
    uno (y solo uno) con el prefijo de su id, el mismo tipo y el mismo objetivo estable. Lo llama quien guarda los
    hallazgos; no hace nada si no hay pendientes así. Devuelve cuántos enlazó. Leer y escribir, bajo el candado de
    estado (reentrante: quien guarda los hallazgos suele tenerlo ya)."""
    linked = 0
    with config.locked():
        pend = config.read_json(_pending_path(), [])
        if not isinstance(pend, list) or not any(isinstance(p, dict) and p.get("fp_unknown") for p in pend):
            _unknown_pending["v"] = False
            return 0
        for p in pend:
            if not (isinstance(p, dict) and p.get("fp_unknown") and not p.get("fp")):
                continue
            prefix = _legacy_prefix(p)
            if prefix is None:
                continue
            hits = [k for k, f in st.items() if isinstance(k, str) and k.startswith(prefix) and _same_finding(p, f)]
            if len(hits) == 1:
                p["fp"] = hits[0]
                p.pop("fp_unknown", None)
                p.pop("fp_checked", None)
                linked += 1
        if linked:
            _save_pending(pend)
    if linked:
        record({"kind": "pending_linked", "detail": tr("{n} pending action(s) from before 0.1.2 found their finding "
                                                      "again and were linked to it", n=linked)})
    return linked


def _legacy_fp_from_log(p: dict, log: list[dict]) -> str | None:
    """La huella de un pendiente antiguo por el registro de incidentes: la de un incidente con el prefijo de su id, el
    mismo tipo y el mismo objetivo (o el mismo detalle). Solo si es UNA: con dos que casan igual de bien no se elige."""
    prefix = _legacy_prefix(p)
    if prefix is None:
        return None
    target = p.get("target") if isinstance(p.get("target"), dict) else {}
    wanted = {k: target.get(k) for k in _TARGET_KEYS if target.get(k) not in (None, "", [])}
    found = set()
    for e in log:
        if not e["fp"].startswith(prefix) or e.get("kind") != p.get("kind"):
            continue
        same_target = bool(wanted) and all(e["target"].get(k) == v for k, v in wanted.items())
        if same_target or (e.get("detail") and e.get("detail") == p.get("detail")):
            found.add(e["fp"])
    return next(iter(found)) if len(found) == 1 else None


def _save_pending(pend: list[dict]) -> None:
    with config.locked():   # 03-H7
        config.write_json(_pending_path(), pend, soft=True)


def pending_id_for(fp: str, pend: list[dict], prefix: str = "") -> str:
    """Revisión 0.1.2, 02-H9 (CWE-694): el id corto de un pendiente, ÚNICO entre los que hay. Antes era `fp[:6]` (y el
    del operador IA, «a» + 5 hex: también hex), y dos huellas con el mismo prefijo se pisaban: un pendiente humano
    desaparecía y `arx authorize` ejecutaba otra cosa. Se alarga hasta no chocar; la huella completa va en `fp`."""
    used = {str(p.get("id")) for p in pend if isinstance(p, dict)}
    for n in range(6, len(fp) + 1):
        pid = prefix + fp[:n]
        if pid not in used:
            return pid
    return prefix + fp + "-" + str(len(pend))


def pending_is(p: dict, fp: str) -> bool:
    """¿Este pendiente es el de esa huella? Solo por igualdad con la huella completa. Los de antes de 0.1.2 la reciben
    al cargarse (`_migrate_pending`) si su prefijo es de UN hallazgo; con un prefijo ambiguo, nunca casan por su id
    (tercera ronda, C-10: `id == fp[:6]` casaba con otro hallazgo que empezara igual)."""
    if not isinstance(p, dict) or not fp:
        return False
    return bool(p.get("fp")) and p.get("fp") == fp


def pending_id_of(fp: str) -> str:
    """El id con el que se autoriza el pendiente de esa huella (02-H9: puede ser más largo que 6)."""
    return next((str(p["id"]) for p in _load_pending() if pending_is(p, fp) and not p.get("ai_action")), fp[:6])


def _add_pending(finding: dict, plan: dict) -> str:
    fp = fingerprint(finding)   # estable por amenaza → dedup natural (por la huella completa, 02-H9)
    finding = _with_seen_pids(finding)   # los pids de cuando se pidió (contención-acciones): «terminar» termina esos
    with config.locked():   # 03-H7: leer y escribir dentro (dos procesos añadiendo a la vez perdían la mitad)
        pend = _load_pending()
        mine = next((p for p in pend if pending_is(p, fp) and not p.get("ai_action")), None)
        if mine is not None:
            if finding.get("burst"):  # una ráfaga del mismo fichero: el pendiente cuenta el último estado (el mismo incidente)
                mine.update(sev=finding.get("sev"), detail=finding.get("detail", ""), target=finding.get("target"))
                mine.setdefault("fp", fp)
                _save_pending(pend)
            return mine["id"]
        pid = pending_id_for(fp, pend)
        pend.append(
            {
                "id": pid,
                "fp": fp,
                "sev": finding.get("sev"),
                "kind": finding.get("kind"),
                "detail": finding.get("detail", ""),
                "target": finding.get("target"),  # el ejecutor Tier 2 lo necesita
                "fp_key": finding.get("fp_key"),  # sin ella, lo contenido no se reconocería después
                "remediation": plan["action"],
                "at": _iso(_now()),
            }
        )
        _save_pending(pend)
    return pid


def _with_seen_pids(finding: dict) -> dict:
    """Un `executables`/`processes` que espera tu palabra lleva los procesos que había al decidir (pid + nacimiento):
    «terminarlo» termina ESOS, también los de un programa del sistema o compartido, que nunca se terminan por su nombre
    (revisión de la pista: sin esto, autorizarlo no hacía nada)."""
    t = finding.get("target")
    exe = str((t or {}).get("exe") or (t or {}).get("process") or "") if isinstance(t, dict) else ""
    if finding.get("kind") not in ("executables", "processes") or not exe.startswith("/") or t.get("pids") \
            or not _is_linux_root():
        return finding
    births: dict = {}
    pids = [p for p in _pids_for_exe(exe, births) if p > 1 and p != os.getpid() and not _is_own_process(p)][:64]
    if not pids:
        return finding
    return {**finding, "target": {**t, "pids": pids, "births": _births_json(births, pids)}}


def list_pending() -> list[dict]:
    return _load_pending()


_stale_at = [0.0]
STALE_EVERY_S = 600


def retire_stale_pending(now: float | None = None, exists=os.path.exists, running: set | None = None) -> list[str]:
    """Lo pendiente que ya no tiene objeto (señuelo, rc9: 10 pendientes, 6 sin nada detrás): un programa que ya no
    está ni en disco ni corriendo, o un acceso de una cuenta que Arx ya contuvo entera. Se retira y queda registrado."""
    now = time.monotonic() if now is None else now
    if 0 <= now - _stale_at[0] < STALE_EVERY_S:
        return []
    _stale_at[0] = now
    locked = {b["revert"].get("user") for b in _load_blocks() if _is_account_lock(b)}

    running = _running_exes() if running is None else running

    def program_gone(p: dict) -> bool:
        t = p.get("target") or {}
        exe = str(t.get("exe") or t.get("path") or "")
        if p.get("kind") not in ("executables", "processes") or not exe.startswith("/") or exists(exe):
            return False
        if exe.endswith(" (deleted)") or exe in running or f"{exe} (deleted)" in running:
            return False     # borrado de disco y aún corriendo: lo típico de un malware, no se retira
        return not any(isinstance(pid, int) and exists(f"/proc/{pid}") for pid in t.get("pids") or [])

    def account_contained(p: dict) -> bool:
        t = p.get("target") or {}
        user = str(t.get("user") or "").partition("@")[0]
        return p.get("kind") in ("login_users", "credential_guessed") and bool(user) and user in locked

    out = drop_pending(program_gone, tr("the program is gone: neither on disk nor running"))
    out += drop_pending(account_contained, tr("Arx already contained that account"))
    return out


def _running_exes(proc: str = "/proc") -> set[str]:
    out = set()
    try:
        pids = [p for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        return out
    for p in pids:
        try:
            out.add(os.readlink(f"{proc}/{p}/exe"))
        except OSError:
            continue
    return out


def drop_pending(pred, reason: str) -> list[str]:
    """Retira los pendientes que ya no tienen sentido (y lo deja registrado). Devuelve sus ids."""
    with config.locked():
        pend = _load_pending()
        gone = [p for p in pend if pred(p)]
        if gone:
            _save_pending([p for p in pend if not pred(p)])
    for p in gone:
        record({"kind": "tier2_superseded", "detail": p.get("detail"), "id": p.get("id"), "reason": reason})
    return [p.get("id") for p in gone]


def _arx_own_paths() -> set[str]:
    """Ficheros de Arx en el sistema (sus unidades, sus drop-ins): una restauración jamás los toca."""
    from arx.modules import integrity, service  # perezoso: ambos importan este módulo
    own = set((config.read_json(config.state_dir() / "self.json", {}) or {}).keys())
    own.update(integrity.own_artifacts())
    own.update(service._units())
    for d in service.DROPIN_DIRS:
        own.update(glob.glob(f"{d}/*"))
    return own


def authorize_pending(pid: str, fp: str | None = None) -> dict | None:
    """Quita el pendiente de la cola, lo registra como autorizado y lo EJECUTA.

    La autorización la verifica el llamador (CLI pide la palabra; Telegram pedirá TOTP).
    La ejecución es siempre reversible o restauradora, y queda auditada. Con `fp` (la IA, que decidió sobre UN hallazgo),
    solo si el pendiente con ese id es el de esa huella (02-H9, revisor de seguridad).
    """
    with config.locked():
        pend = _load_pending()
        item = next((p for p in pend if p["id"] == pid), None)
        if item is None:
            return None
        if fp and item.get("fp") != fp:   # sin huella (prefijo ambiguo), tampoco: solo tú, por su id (C-10)
            return None
        # revisión b: el pendiente se marca «ejecutándose» (quién, en qué arranque) en vez de borrarse antes: si Arx
        # muere a mitad, sigue en la lista; y si otro proceso vivo ya lo ejecuta, no se ejecuta dos veces
        ex = item.get("executing") if isinstance(item.get("executing"), dict) else None
        if ex and _intent_writer_alive({"intent_pid": ex.get("pid"), "intent_birth": ex.get("birth"),
                                        "intent_boot": ex.get("boot")}):
            return None
        item["executing"] = {"at": _iso(_now()), "pid": os.getpid(), "birth": _own_birth(),
                             "boot": obstime._readings()[2]}
        _save_pending(pend)
    try:
        return _authorized_run(pid, item)
    except BaseException:
        with config.locked():   # falló a mitad: vuelve a la cola sin la marca (se puede autorizar otra vez)
            pend = _load_pending()
            for p in pend:
                if p.get("id") == pid:
                    p.pop("executing", None)
            _save_pending(pend)
        raise


def _authorized_run(pid: str, item: dict) -> dict:
    record({"kind": "tier2_authorized", "detail": item["detail"], "remediation": item["remediation"]})
    finding = {"kind": item.get("kind"), "target": item.get("target"), "fp_key": item.get("fp_key"),
               "detail": item.get("detail"), "sev": item.get("sev")}
    if item.get("ai_action"):  # lo que propuso el operador IA y autorizaste: su acción, no la del tipo
        from arx.ai import corpus, operator
        j = {"execute": True, "decided": item["ai_action"], "verdict": item.get("ai_verdict") or "threat",
             "certainty": item.get("ai_certainty"), "reason": item.get("ai_reason") or "", "bfp": item.get("bfp"),
             "model": item.get("ai_model")}
        item["executed"] = operator.execute(j, finding, {"fp": fingerprint(finding)}, config.load_config(),
                                            authorized=True)[1]
        if item.get("ai_incident"):
            corpus.label(item["ai_incident"], "tp", by="authorize")
    else:
        item["executed"] = _execute_tier2(finding)
    with config.locked():   # ejecutado: fuera de la cola
        _save_pending([p for p in _load_pending() if p.get("id") != pid])
    item.pop("executing", None)
    record({"kind": "tier2_executed", "detail": item["detail"], "result": item["executed"]})
    return item


def accept(fp: str, scope: str | None = None, by: str = "human") -> str | None:
    """Incorpora a la base un cambio legítimo y levanta lo que lo contenía. Devuelve qué pasó, o
    None si no hay un hallazgo aceptable con ese id. La autorización, si hace falta, es del llamador. `by`: quién
    acepta; si es la IA («ai»), el paso sigue en la historia de ataque de su autor (revisión de pista D, HZ#15)."""
    from arx.modules import baseline, vaccines  # perezoso: ambos importan este módulo

    from arx.modules import profile

    e = load_findings().get(fp)
    if not e or not e.get("set"):
        return None
    from arx.modules import trust
    accepted = (profile.accept(e["item"]) if e["set"] == "egress_profile"
                else profile.accept_exec(e["item"], scope) if e["set"] == "unexpected_exec"
                else profile.accept_domain(e["item"]) if e["set"] == "dns_profile"
                else profile.accept_library(e["item"]) if e["set"] == "library_profile"
                else profile.accept_read(e["item"]) if e["set"] == "read_profile"
                else profile.accept_writable_script(e["item"]) if e["set"] == "writable_script"
                else trust.accept(e["item"]) if e["set"] == "untrusted_update"
                else baseline.accept(e["set"], e["item"]))
    if not accepted:
        return tr("Could not update the baseline (does it exist and contain that set?).")
    contained = _active_block(fp)
    if e["set"] == "login_users":
        _mark_cleared(fp)  # una persona lo decidió: si vuelve, nace decidido, y el modelo no lo contradice (como `unlock`)
    forget(fp)
    if by != "ai":   # rc14 (señuelo): lo que acepta una persona deja de contar en la historia de ataque de su autor
        try:
            from arx.modules import intrusion
            who = intrusion.forget_signal(fp)
        except Exception:  # noqa: BLE001 - la historia no impide aceptar
            who = None
        if who:   # nunca en silencio: el paso que deja de contar, y en qué cuenta (pista D, HZ#14b)
            record({"kind": "story_step_accepted", "sev": "info", "fp": fp, "account": who, "by": by,
                    "detail": tr("{fp} accepted by {by}: it no longer counts in the attack story of {user}",
                                 fp=fp, by=by, user=who)})
    if e["set"] == "untrusted_update":  # el preventivo y el veredicto de esa versión: los dos se levantan
        for other, oe in list(load_findings().items()):
            if oe.get("set") == "untrusted_update" and oe.get("item") == e["item"]:
                contained = _active_block(other) or contained
                forget(other)
    record({"kind": "accepted", "detail": e.get("detail")})
    out = [tr("✓ Accepted as normal: {item}", item=e['item']) + (tr("  ·  its block has been lifted") if contained else "")]
    if e.get("vaccine") and vaccines.note_false_positive(e["vaccine"]):  # a la tercera se retira sola
        out.append(tr("⚠ Vaccine {vaccine} removed: you have refuted it several times.",
                      vaccine=e['vaccine']))
    if str(e["item"]).partition("@")[0] in {a["user"] for a in locked_accounts()}:
        out.append(tr("⚠ That account stays locked: accepting does not unlock it. Use:  arx unlock"))
    return "\n".join(out)


def untrusted_causes(path: str, versions: dict) -> list[dict]:
    """Lo que confina al servicio `path` por una actualización no fiable de alguno de los paquetes de `versions`
    ({paquete: versión instalada o None}), de cualquier versión: [{"fp", "package", "version", "applied_at"}].
    La causa sale del propio bloqueo; los de antes de 0.0.9.1, de su hallazgo y, si ya no está (findings.json vacío o
    perdido), de su huella, que es la de `untrusted_update|path|paquete=versión` (o `…|verdict`) con la versión
    instalada. Lo de otro paquete, otro servicio u otra causa no entra. Un fichero de cada, una vez."""
    blocks = [b for b in _load_blocks() if isinstance(b.get("revert"), dict) and b["revert"].get("tool") == "confine"
              and any(u.get("path") == path for u in b["revert"].get("units") or [])]
    findings, out = None, []
    for b in blocks:
        cause = b.get("cause")
        if not isinstance(cause, dict):
            if findings is None:
                findings = load_findings()
            cause = findings.get(b.get("fp")) or {}
        name, _, version = str(cause.get("item", "")).partition("=")
        if cause:
            if cause.get("set") == "untrusted_update" and name in versions:
                out.append({"fp": b["fp"], "package": name, "version": version, "applied_at": b.get("applied_at")})
            continue
        for pkg, ver in versions.items():
            key = f"untrusted_update|{path}|{pkg}={ver}"
            if ver is not None and b.get("fp") in (fingerprint({"fp_key": key}),
                                                   fingerprint({"fp_key": f"{key}|verdict"})):
                out.append({"fp": b["fp"], "package": pkg, "version": ver, "applied_at": b.get("applied_at")})
                break
    return out


def untrusted_confinements(path: str, pkg: str, version: str | None = None) -> list[dict]:
    """`untrusted_causes` de un solo paquete: [{"fp", "version", "applied_at"}]."""
    return [{k: c[k] for k in ("fp", "version", "applied_at")} for c in untrusted_causes(path, {pkg: version})]


def forget(fp: str) -> dict | None:
    """Olvida un hallazgo aceptado, su pendiente Tier 2 y lo que lo contenía: si dices que es
    normal, tu servicio no puede seguir caído una hora más. Devuelve la entrada; si ya no estaba pero contenía algo,
    una mínima con "orphan"; si no, None.
    Un bloqueo de cuenta no se levanta por aquí: eso es `arx unlock`, con tu palabra."""
    with config.locked():
        st = load_findings()
        entry = st.pop(fp, None)
        if entry is not None:
            _save_findings(st)
            _save_pending([p for p in _load_pending() if not pending_is(p, fp)])
        # lo que contiene se levanta aunque el hallazgo ya no esté (findings.json vacío o perdido): un bloqueo sin su
        # hallazgo no tenía otra salida y dejaba el servicio sin red para siempre (piloto B, u24, 39 h)
        blocks = _load_blocks()
        lifted = [b for b in blocks if b.get("fp") == fp and not _is_account_lock(b)]
        for b in lifted:
            if _is_linux_root():
                _apply_revert(b.get("revert"))
        if lifted:
            _save_blocks([b for b in blocks if b not in lifted])
    if entry is None and lifted:
        return {"fp": fp, "detail": lifted[0].get("detail"), "orphan": True}
    return entry


# ── ejecución Tier 1 ─────────────────────────────────────────────────────────
def _ufw_active() -> bool:
    try:
        r = subprocess.run(["ufw", "status"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return False
    first = (r.stdout.splitlines() or [""])[0].lower()
    return r.returncode == 0 and "inactive" not in first and "inactivo" not in first


def _ufw_has_port_rule(port: int) -> bool:
    """¿El admin ya tiene una regla en ufw para este puerto? (`ufw show added`)"""
    try:
        r = subprocess.run(["ufw", "show", "added"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return True  # sin poder comprobarlo, no se arriesga a pisar nada
    return re.search(rf"(?:^|\s){port}(?:/\w+)?(?:\s|$)", r.stdout or "", re.M) is not None


def _nft_available() -> bool:
    return shutil.which("nft") is not None


STRUCTURE_EVERY_S = 300  # la estructura de la tabla (sets, cadenas, reglas) se comprueba entera cada tanto
# …pero listarla (`nft -t list table`: 62–154 ms de CPU) solo hace falta si cambió: toda transacción de nf_tables sube la
# generación, así que con la misma generación lo listado vale. Una hora como cinturón y tirantes, no cinco minutos (M5.5).
STRUCTURE_GEN_MAX_S = 3600
_tracking = {"ok_until": 0.0, "epoch": 0}


# ¿Existe `table inet arx`? Se le pregunta al kernel por netlink (nf_tables: NFT_MSG_GETTABLE) y no con `nft list tables`:
# misma respuesta, en el mismo barrido, sin lanzar un proceso (3,7 ms de CPU por barrido; B78-b, P3).
_NFNL_SUBSYS_NFTABLES, _NFT_MSG_NEWTABLE, _NFT_MSG_GETTABLE = 10, 0, 1
_NETLINK_NETFILTER, _NLMSG_ERROR, _NLM_F_REQUEST, _NFPROTO_INET, _NFTA_TABLE_NAME = 12, 2, 1, 1, 1
_AF_NETLINK = getattr(socket, "AF_NETLINK", 16)  # Linux; en otro sistema el socket falla y se usa `nft`


def _table_by_netlink() -> bool | None:
    """True si el kernel tiene la tabla, False si dice que no existe (ENOENT), None si no contesta como se espera (otro
    error, sin permiso, sin netlink): quien llama usa `nft`."""
    name = b"arx\0"
    body = struct.pack("=BBH", _NFPROTO_INET, 0, 0) + struct.pack("=HH", 4 + len(name), _NFTA_TABLE_NAME) + name
    request = struct.pack("=IHHII", 16 + len(body), (_NFNL_SUBSYS_NFTABLES << 8) | _NFT_MSG_GETTABLE, _NLM_F_REQUEST,
                          1, 0) + body
    try:
        with socket.socket(_AF_NETLINK, socket.SOCK_RAW, _NETLINK_NETFILTER) as sock:
            sock.settimeout(2)
            sock.bind((0, 0))
            sock.send(request)
            reply = sock.recv(65536)
    except (OSError, ValueError):
        return None
    if len(reply) < 16:
        return None
    kind = struct.unpack("=IHHII", reply[:16])[1]
    if kind == (_NFNL_SUBSYS_NFTABLES << 8) | _NFT_MSG_NEWTABLE:
        return True
    if kind == _NLMSG_ERROR and len(reply) >= 20 and struct.unpack("=i", reply[16:20])[0] == -2:  # ENOENT
        return False
    return None


def _arx_table_present() -> bool | None:
    """¿Existe la tabla de Arx? Por netlink (sin proceso); si el kernel no contesta como se espera, `nft list tables`
    (~4 ms). None si no se sabe. Dentro de un barrido se pregunta una vez."""
    from arx.modules import sweepcache

    def tables() -> str | None:
        try:
            r = subprocess.run(["nft", "list", "tables"], capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            return None
        return r.stdout if r.returncode == 0 else None

    def probe() -> bool | None:
        asked = _table_by_netlink()
        if asked is not None:
            return asked
        out = tables()
        return None if out is None else "table inet arx" in out

    return sweepcache.memo(("nft", "tables"), probe)


def tracking_epoch() -> int:
    """Cuántas veces se vio que la tabla de Arx había desaparecido (un flush, un reinicio de nftables): quien cargó
    cosas en ella (los servicios fijados) sabe que tiene que volver a cargarlas."""
    return _tracking["epoch"]


def ensure_nft_tracking() -> bool:
    """Instala la tabla/sets/reglas de Arx — incluida la PISTA de escaneo — aunque aún
    no haya nada que bloquear. La pista debe existir ANTES del primer escaneo, no en
    la primera respuesta. Idempotente; sin nft o sin root: False silencioso.

    Cada barrido solo comprueba que la tabla exista (4 ms); la estructura entera, al principio y cada
    STRUCTURE_EVERY_S, o en cuanto la tabla falte (B78/A#4)."""
    if not (_is_linux_root() and _nft_available()):
        return False
    present = _arx_table_present()
    if present and time.monotonic() < _tracking["ok_until"]:
        return True
    ok = _nft_setup()  # si la tabla había desaparecido, sube la época: lo que se cargó en ella hay que volver a cargarlo
    _tracking["ok_until"] = time.monotonic() + STRUCTURE_EVERY_S if ok else 0.0
    return ok


def _ip_of(r: dict):
    """La IP de una reversión, validada y canónica (revisión S11: lo que va a `nft -f` nunca es texto libre).

    Revisión 0.1.2, 03-H13: sin ámbito. Desde Python 3.9 `ipaddress` acepta una zona IPv6 con cualquier texto
    (`fe80::1%x; flush ruleset` es una dirección válida y `str()` la devuelve tal cual), y nft acepta `;` entre órdenes:
    un registro editado metía una orden en `nft -f` o en los argumentos de `nft delete`. Un elemento de un set de nft
    nunca lleva zona, así que se rechaza; y solo un texto (no un entero que `ipaddress` convertiría)."""
    return _strict_ip(r.get("ip"))


def _strict_ip(raw):
    """Una IP para nft: un texto, sin zona IPv6 (03-H13). ValueError si no."""
    if not isinstance(raw, str) or "%" in raw:
        raise ValueError("ip")
    return ipaddress.ip_address(raw)


def _port_of(r: dict) -> int:
    port = r.get("port")
    if not isinstance(port, int) or isinstance(port, bool) or not 0 < port < 65536:
        raise ValueError("port")
    return port


def _src_of(r: dict):
    src = ipaddress.ip_address(str(r.get("src") or ""))
    if src.version != _ip_of(r).version:
        raise ValueError("family")
    return src


def _uid_of(r: dict) -> int:
    uid = r.get("uid")
    if not isinstance(uid, int) or isinstance(uid, bool) or not 0 < uid < 2 ** 32 - 1:
        raise ValueError("uid")
    return uid


def _proto_of(r: dict) -> str:
    if r.get("proto") not in ("tcp", "udp"):
        raise ValueError("proto")
    return str(r["proto"])


_NFT_ELEMENT = {"nft": lambda r: (f"block_{_proto_of(r)}", str(_port_of(r))),
                "nft_ip": lambda r: (f"block_ipv{_ip_of(r).version}", str(_ip_of(r))),
                "nft_c2": lambda r: (f"c2_out{_ip_of(r).version}", f"{_ip_of(r)} . {_port_of(r)}"),
                "nft_c2u": lambda r: (f"c2u_out{_ip_of(r).version}", f"{_uid_of(r)} . {_ip_of(r)} . {_port_of(r)}"),
                "nft_c2s": lambda r: (f"c2s_out{_ip_of(r).version}", f"{_src_of(r)} . {_ip_of(r)} . {_port_of(r)}"),
                # el par de un corte por cuenta (no es un bloqueo propio: lo mantiene sync_c2u_peers)
                "nft_c2u_peer": lambda r: (f"c2u_peer{_ip_of(r).version}", f"{_ip_of(r)} . {_port_of(r)}"),
                "nft_tarpit": lambda r: (f"tarpit{_ip_of(r).version}", str(_ip_of(r))),
                "nft_flood": lambda r: (f"{_flood_set(r)}{_ip_of(r).version}", str(_ip_of(r))),
                "nft_ctr_iso": lambda r: (f"ctr_iso{_ip_of(r).version}", str(_ip_of(r))),
                "nft_net": lambda r: (f"block_net{_net_of(r).version}", str(_net_of(r))),
                "nft_scan": lambda r: (f"scan_block{_ip_of(r).version}", str(_ip_of(r)))}


def _element_of(r) -> tuple[str, str]:
    """03-H13: (set, elemento) de una reversión de nft, de la ÚNICA función que lo valida: la usan la reversión
    (`_revert_argv`), la reposición, la renovación y el levantamiento. ValueError si algo no encaja."""
    fn = _NFT_ELEMENT.get(_tool_of(r))
    if fn is None:
        raise ValueError("tool")
    return fn(r)


def _net_of(r: dict):
    """La red de un bloqueo de red, validada (prefijo exacto, /16 a /32 en IPv4, /32 a /128 en IPv6; sin zona: 03-H13)."""
    raw = r.get("net")
    if not isinstance(raw, str) or "%" in raw:
        raise ValueError("net")
    net = ipaddress.ip_network(raw, strict=True)
    if net.prefixlen < (16 if net.version == 4 else 32):
        raise ValueError("network too wide")
    return net


def _flood_set(r: dict) -> str:
    if r.get("set") not in ("flood_r", "flood_c"):
        raise ValueError("flood set")
    return str(r["set"])


def _native_timeout(ttl_min: int | None) -> str:
    """El plazo que se le da al kernel por un bloqueo que Arx levanta a los `ttl_min`: NATIVE_MARGIN_MIN más (B104). Es
    la red de seguridad por si Arx muere, nunca quien lo levanta primero. Sin plazo de Arx (una decisión que espera a
    una persona), el largo que Arx renueva (03-H5): nunca un elemento sin timeout en el kernel."""
    return f" timeout {int(ttl_min) + NATIVE_MARGIN_MIN}m" if ttl_min else f" timeout {LONG_NATIVE_MIN}m"


def _nft_add(revert: dict, timeout: str):
    """«Poner» un elemento por la misma función que lo valida para quitarlo (03-H13, revisión independiente): el set y
    el elemento salen de `_element_of`, nunca de un texto montado aparte."""
    try:
        name, element = _element_of(revert)
    except ValueError as e:
        return subprocess.CompletedProcess(["nft"], 1, "", f"invalid element ({e})")
    return subprocess.run(["nft", "add", "element", "inet", "arx", name, f"{{ {element}{timeout} }}"],
                          capture_output=True, text=True, timeout=15)


def _nft_put_rv(revert: dict, timeout_min: int | None):
    """`_nft_put` con el set y el elemento de `_element_of`."""
    try:
        name, element = _element_of(revert)
    except ValueError as e:
        return subprocess.CompletedProcess(["nft"], 1, "", f"invalid element ({e})")
    return _nft_put(name, element, timeout_min)


def _nft_replace(name: str, element: str, timeout: str):
    """Cambia el plazo de un elemento en UNA transacción (`nft -f`, todo o nada, y el paquete ve el antes o el después,
    nunca un hueco): añadirlo (por si ya no estaba: quitar lo que no existe es un error), quitarlo y volver a ponerlo con
    el plazo nuevo. nftables no cambia el plazo de un elemento que ya está hasta Linux 6.12."""
    script = (f"add element inet arx {name} {{ {element} }}\n"
              f"delete element inet arx {name} {{ {element} }}\n"
              f"add element inet arx {name} {{ {element}{timeout} }}\n")
    try:
        return subprocess.run(["nft", "-f", "-"], input=script, capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired) as e:
        return subprocess.CompletedProcess(["nft", "-f", "-"], 1, "", str(e))


def _nft_put(name: str, element: str, timeout_min: int | None):
    """Añade un elemento a un set de Arx con su plazo. Si ya estaba, `nft add` no le cambia el plazo: se cambia en una
    sola transacción (un bloqueo largo sobre uno de 60 min caducaría a los 60 min con el viejo; quitarlo y ponerlo en
    dos órdenes dejaba un instante sin él). Los sets de redes (intervalos) siguen con las dos órdenes: los kernels
    antiguos no aceptan quitar y poner el mismo intervalo en una transacción."""
    timeout = _native_timeout(timeout_min)
    if _NftView().state(name, element):   # revisión I: por netlink, solo ese set (sin saberlo: se añade)
        if not name.startswith("block_net"):
            r = _nft_replace(name, element, timeout)
            if r.returncode == 0:
                return r
        subprocess.run(["nft", "delete", "element", "inet", "arx", name, f"{{ {element} }}"],
                       capture_output=True, text=True, timeout=15)
    return subprocess.run(["nft", "add", "element", "inet", "arx", name, f"{{ {element}{timeout} }}"],
                          capture_output=True, text=True, timeout=15)


_LIFTABLE_TOOLS = ("nft_ip", "ufw_ip", "nft_scan", "nft_c2", "nft_tarpit", "nft_net")


def _untouchable_inside(rv: dict, min_seen: int = 1) -> tuple[str | None, str | None]:
    """(la IP intocable que toca este bloqueo, por qué) o (None, None)."""
    if rv.get("tool") == "nft_net":
        try:
            net = _net_of(rv)
        except ValueError:
            return None, None
        for ip in sorted(selfnet.raw()):
            if ipaddress.ip_address(ip) in net and (why := selfnet.untouchable(ip, min_seen)):
                return ip, why
        return None, None
    ip = rv.get("ip")
    why = selfnet.untouchable(ip, min_seen) if ip else None
    return (str(ip), why) if why else (None, None)


def _never_lift(b: dict) -> bool:
    """Un corte de C2, el origen de una intrusión o un bloqueo permanente: nunca se levantan solos (verificación
    S-N4/O-N4). Un C2 comparte a menudo IP anycast con un destino de Arx (Cloudflare, donde está también el Worker de la
    red de Arx); un DNS controlado podría hacerlo coincidir a propósito. Verificación final C: el permanente se dejaba en
    suspenso solo, y quien controlara la resolución de un nombre configurado (un repositorio de terceros, un webhook)
    sacaba del kernel su propio bloqueo permanente. Se avisa y decide una persona."""
    rv = b.get("revert") if isinstance(b.get("revert"), dict) else {}
    return rv.get("tool") in ("nft_c2", "nft_c2u", "nft_c2s") or bool(b.get("origin_of")) or str(b.get("group") or "").startswith("intrusion:") \
        or b.get("decision") == "permanent"


def lift_untouchable(now=None) -> list[dict]:
    """Revisión S8: lo intocable solo se comprobaba al bloquear. Un bloqueo que ya estaba sobre una IP que ahora resuelve
    a un destino de Arx (el proveedor de IA cambió de dirección, un espejo nuevo) seguía cortando, renovado.

    Verificación S-N4/O-N4: solo cuenta una IP que ha salido en al menos dos resoluciones; un corte de C2, el origen de
    una intrusión o un bloqueo permanente no se levantan nunca solos (_never_lift: se avisa, una vez al día). El aviso es
    medio y nombra el destino de Arx y la IP compartida."""
    now = now or _now()
    blocks = _load_blocks()
    hits = []
    for b in blocks:
        rv = b.get("revert") if isinstance(b.get("revert"), dict) else {}
        if rv.get("tool") not in _LIFTABLE_TOOLS:
            continue
        ip, why = _untouchable_inside(rv, min_seen=2)
        if why:
            hits.append((b, ip, why))
    if not hits:
        return []
    lifted, notices = [], []
    with config.locked():
        blocks = _load_blocks()
        for b, ip, why in hits:
            cur = next((x for x in blocks if x.get("fp") == b.get("fp") and x.get("revert") == b.get("revert")), None)
            if cur is None:
                continue
            if _never_lift(cur):
                if cur.get("shared_notice") != _iso(now)[:10]:
                    cur["shared_notice"] = _iso(now)[:10]   # un aviso al día, no uno por barrido
                    notices.append(("kept", cur, ip, why))
                continue
            if _is_linux_root() and _apply_revert(cur.get("revert")) is None:
                continue   # no se pudo quitar del kernel: sigue y se reintenta en el barrido siguiente
            blocks.remove(cur)
            lifted.append(cur)
            notices.append(("lifted", cur, ip, why))
        if notices:
            _save_blocks(blocks)
    for what, b, ip, why in notices:
        ip, why = str(ip or ""), str(why or "")
        if what == "lifted":
            text = tr("block lifted: {ip} is also {why}", ip=ip, why=why)
        else:
            text = tr("kept, decide yourself: the blocked address {ip} is also {why} (a shared address: anycast, a CDN)",
                      ip=ip, why=why)
        record({"kind": "block_untouchable", "sev": "med", "detail": b.get("detail"), "what": what, "result": text,
                "reverted": b.get("revert") if what == "lifted" else None})
    return lifted


def renew_native(now=None) -> int:
    """03-H5: renueva en el kernel el plazo largo de lo que sigue «sin plazo» para Arx (lo que espera, se mantiene o es
    permanente), cuando ha pasado RENEW_AFTER_MIN desde la última vez; y lo que una versión anterior dejó SIN timeout
    pasa a tenerlo. Lo que falta del kernel no se toca aquí: lo repone (y lo dice) restore_kernel_blocks. Devuelve
    cuántos se renovaron."""
    if not (_is_linux_root() and _nft_available()):
        return 0
    now = now or _now()

    def due(b: dict) -> bool:
        rv = b.get("revert") if isinstance(b.get("revert"), dict) else {}
        if b.get("expires_at") is not None or _tool_of(rv) not in _NFT_ELEMENT or rv.get("tool") == "nft_flood" \
                or b.get("intent"):
            return False
        until = _parse_dt(b.get("native_until"))
        return until is None or until - now <= timedelta(minutes=LONG_NATIVE_MIN - RENEW_AFTER_MIN)

    todo = [b for b in _load_blocks() if due(b)]
    if not todo:
        return 0
    # 04-M1/M2: una lectura de la tabla y las renovaciones FUERA del cerrojo de estado (eran un `nft get` y un `nft -f`
    # por bloqueo con el cerrojo tomado); después, dentro y releyendo, solo se anota lo renovado que siga ahí
    failed, done = [], {}
    mono = time.monotonic()
    view = _NftView()
    for b in todo:
        try:
            name, element = _element_of(b["revert"])
        except (KeyError, ValueError):
            continue
        key = f"{name} {element}"
        st = _renew_fail.get(key)
        if st and mono < st["next"]:
            continue   # revisión O7: tras un fallo, se espera cada vez más antes de reintentar
        if not view.has(name, element):
            continue
        if _nft_replace(name, element, _native_timeout(None)).returncode == 0:
            done[(b.get("fp"), repr(b.get("revert")))] = True
            _renew_fail.pop(key, None)
            continue
        n = (st or {}).get("n", 0) + 1
        _renew_fail[key] = {"n": n, "next": mono + min(RENEW_RETRY_MAX_S, RENEW_RETRY_S * 2 ** (n - 1))}
        if n == RENEW_ALERT_AFTER:
            failed.append(b)
    renewed = 0
    if done:
        with config.locked():
            blocks = _load_blocks()
            for b in blocks:
                if (b.get("fp"), repr(b.get("revert"))) in done and due(b):
                    b["native_until"] = _iso(now + timedelta(minutes=LONG_NATIVE_MIN))
                    b["nat_o"] = _obs_for(now + timedelta(minutes=LONG_NATIVE_MIN))
                    renewed += 1
            if renewed:
                _save_blocks(blocks)
    for b in failed:
        record({"kind": "renew_failed", "sev": "high", "detail": b.get("detail"), "reverted": b.get("revert"),
                "result": tr("Arx could not renew this block in the firewall {n} times in a row: if it is not fixed "
                             "before {until} UTC, the kernel will drop it", n=RENEW_ALERT_AFTER,
                             until=str(b.get("native_until") or "?")[:16])})
    return renewed


# Revisión O7: reintentos de renovación con espera creciente, y aviso tras RENEW_ALERT_AFTER fallos seguidos
RENEW_RETRY_S, RENEW_RETRY_MAX_S, RENEW_ALERT_AFTER = 60.0, 6 * 3600.0, 3
_renew_fail: dict[str, dict] = {}


def _ip_blocked_until(ip: str, now=None, tools=("nft_ip", "ufw_ip")):
    """Hasta cuándo está ya bloqueada esta IP según el registro: None (no lo está), «forever» (sin plazo) o la fecha.
    `tools`: qué cuenta como bloqueada (a un escaneo le vale también su set de conexiones nuevas; a la fuerza bruta,
    solo el bloqueo pleno)."""
    now = now or _now()
    best = None
    for b in _load_blocks():
        rv = b.get("revert") if isinstance(b.get("revert"), dict) else {}
        if rv.get("tool") not in tools or str(rv.get("ip")) != str(ip):
            continue
        exp = _parse_dt(b.get("expires_at"))
        if exp is None:
            return "forever"
        if exp > now and (best is None or exp > best):
            best = exp
    return best


def _already_blocked(ip: str, ttl_min: int | None, tools=("nft_ip", "ufw_ip"), now=None):
    """07-#7: el bloqueo vigente que ya cubre esta petición: «forever», la fecha en que vence, o None si hay que
    bloquear. Una petición con plazo nunca acorta ni alarga un bloqueo vigente: es el mismo ataque visto otra vez (la
    huella de la fuerza bruta cambia con el número de fallos), y si vuelve cuando el bloqueo vence, la escalera sube
    entonces. Solo una petición sin plazo (el origen de una intrusión confirmada) sustituye a uno con plazo."""
    cur = _ip_blocked_until(ip, now or _decision_now(), tools=tools)
    if cur is None or (cur != "forever" and not ttl_min):
        return None
    return cur


def _intent_writer_alive(b: dict) -> bool:
    """¿Sigue vivo el proceso que anotó esta intención (el mismo arranque, el mismo pid y su nacimiento en /proc)?"""
    pid = b.get("intent_pid")
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    if b.get("intent_boot") and b.get("intent_boot") != obstime._readings()[2]:
        return False   # de un arranque anterior: ese pid ya es otro proceso (revisión: intención con boot_id)
    want = b.get("intent_birth")
    if pid == os.getpid():
        return want is None or want == _own_birth()
    now = procsig.birth_of(pid)
    return now is not None and (want is None or now == want)


def _intent_stale(b: dict, now) -> bool:
    at = _parse_dt(b.get("applied_at"))
    return not _intent_writer_alive(b) or (at is not None and (now - at).total_seconds() > INTENT_STALE_S)


def _cgroup_in_set(set_name: str, path: str) -> bool | None:
    """¿Está el cgroup `path` en el set de confinamiento (por netlink: sus claves son ids de cgroup)? None si no se
    sabe."""
    from arx.modules import nftnl
    if set_name not in _CONFINE_SETS.values() or not _CGROUP_PATH_RE.match(path) or ".." in path:
        return None
    try:
        ino = os.stat(f"/sys/fs/cgroup/{path}").st_ino
    except OSError:
        return False
    els = nftnl.set_elements(set_name)
    if els is nftnl.ABSENT:
        return False
    if els is None:
        return None
    return any(nftnl.cgroup_key(e.get("key") or b"") == ino for e in els)


def _unit_pinned(unit: str) -> bool:
    """¿Lleva la unidad el confinamiento persistente de Arx (su drop-in o NFTSet= con un set de Arx)?"""
    if not re.fullmatch(r"[A-Za-z0-9@_.:\\-]{1,200}\.(?:service|scope|slice)", unit):
        return False
    if os.path.exists(os.path.join(_SYSTEMD_DIR, f"{unit}.d", _CONFINE_DROPIN)) or \
            os.path.exists(os.path.join(_SYSTEMD_DIR, f"{unit}.d", _NFTSET_DROPIN)):
        return True
    try:
        out = subprocess.run(["systemctl", "show", "-p", "NFTSet", "--value", unit], capture_output=True, text=True,
                             timeout=15).stdout or ""
    except (OSError, subprocess.TimeoutExpired):
        return False
    return "inet:arx:confined" in out


def _intent_applied(b: dict, view=None) -> tuple[bool | None, dict]:
    """¿Se hizo lo que anunciaba esta intención? (True, la reversión de lo que de verdad está) si el sistema lo
    confirma; (False, …) si no está; (None, …) si no se puede saber (sin root, sin la herramienta). Decisión 2 de la
    revisión: COMPROBAR cada clase (nft, la regla de exfil por su comentario, /etc/shadow, los procesos parados, el
    confinamiento por netlink y su drop-in o NFTSet=, cgroup.freeze, CPUQuota, ufw, la versión del paquete) en vez de
    adoptar a ciegas."""
    rv = b.get("revert") if isinstance(b.get("revert"), dict) else {}
    tool = _tool_of(rv)
    if tool in _NFT_ELEMENT:
        try:
            name, element = _element_of(rv)
        except ValueError:
            return False, rv   # un elemento que no valida nunca llegó al kernel
        if not (_is_linux_root() and _nft_available()):
            return None, rv
        return (view or _NftView()).state(name, element), rv   # revisión N7: sin saberlo, sin confirmar
    if tool == "nft_exfil":   # revisión G: la regla, por su comentario (el handle no se sabía al anotar)
        from arx.modules import exfil
        path = str(rv.get("path") or "")
        if not exfil._PATH_RE.match(path) or rv.get("tag") != exfil.tag_of(path):
            return False, rv
        if not _is_linux_root():
            return None, rv
        h = exfil.find_handle(rv["tag"])   # revisión N6: no está (False) y no se sabe (None) son distintos
        if h is None:
            return None, rv
        return (True, {**rv, "handle": h}) if h is not False else (False, rv)
    if tool == "usermod":
        st = _shadow_state(str(rv.get("user") or ""))
        if st is None:
            return None, rv
        if not st[0]:
            return False, rv
        return (None if rv.get("was_locked") else True), rv   # ya estaba cerrada antes: no se sabe quién
    if tool == "sigstop":
        if not _is_linux_root():
            return None, rv
        held = [p for p, h in _held_alive(b) if h]
        return (True, {**rv, "pids": held}) if held else (False, rv)
    if tool == "confine":
        if not _is_linux_root():
            return None, rv
        unknown = False
        units, scopes = [], []
        for u in rv.get("units") or []:
            if not isinstance(u, dict):
                continue
            st = _cgroup_in_set(str(u.get("set")), str(u.get("path") or ""))
            if st or _unit_pinned(str(u.get("unit"))):
                units.append(u)
            unknown |= st is None
        for sc in rv.get("scopes") or []:
            if not isinstance(sc, dict):
                continue
            st = _cgroup_in_set(str(sc.get("set")), str(sc.get("path") or ""))
            if st:
                scopes.append(sc)
            unknown |= st is None
        held = [p for p, h in _held_alive({"revert": {"pids": rv.get("stopped") or [], "births": {}}}) if h]
        frozen = [c for c in rv.get("frozen_cgroups") or [] if isinstance(c, str) and _cgroup_frozen(c)]
        if not (units or scopes or held or frozen):
            return (None if unknown else False), rv   # revisión N7: netlink falló: sin confirmar, no «no está»
        return True, {**rv, "units": units, "scopes": scopes, "stopped": held, "frozen_cgroups": frozen}
    if tool == "ctr_freeze":
        got = _cgroup_frozen(str(rv.get("cgroup") or ""))
        return got, rv
    if tool == "cpuquota":
        unit = str(rv.get("unit") or "")
        if not _UNIT_NAME_RE.match(unit) or not _is_linux_root():
            return None, rv
        try:
            out = (subprocess.run(["systemctl", "show", "-p", "CPUQuotaPerSecUSec", "--value", unit],
                                  capture_output=True, text=True, timeout=15).stdout or "").strip()
        except (OSError, subprocess.TimeoutExpired):
            return None, rv
        return (out not in ("", "infinity")), rv
    if tool in ("ufw", "ufw_ip"):
        # una intención es siempre de 0.1.2 o posterior: su regla es la del comentario «arx», nunca una igual del
        # administrador (revisión N1, vm_ufw T7: adoptarla haría que al vencer se borrara la del administrador)
        rv = {**rv, "comment": UFW_COMMENT}
        return _ufw_has_rule(rv), rv
    if tool == "pkg_rollback":
        from arx.modules import vulns
        return vulns.upgrade_applied(rv), rv
    return None, rv


def reconcile_intents(now=None) -> list[dict]:
    """03-H8: las intenciones de procesos que ya no existen (otro arranque, otro pid, o más viejas que
    INTENT_STALE_S). Lo que el sistema confirma se registra (con lo que de verdad está); lo que no está se retira; lo
    que no se puede comprobar se registra con `unconfirmed`. Comprobar, fuera del cerrojo; registrar, dentro.
    Devuelve [{"what": adopted|unconfirmed|dropped, "block"}]."""
    now = now or _now()
    ensure_reserves()
    stale = [b for b in _load_intents() if _intent_stale(b, now)]
    if not stale:
        return []
    view = _NftView()
    out = []
    registered = [x.get("revert") for x in _load_blocks() if isinstance(x, dict)]
    covered = {p for rv0 in registered for p in _stopped_of(rv0)}
    for b in stale:
        applied, rv = _intent_applied(b, view)
        nb = {k: v for k, v in b.items() if k not in ("intent", "intent_pid", "intent_birth", "intent_boot")}
        if rv in registered or (_stopped_of(rv) and set(_stopped_of(rv)) <= covered):
            _drop_intent(b["intent"])   # ya está registrado (el barrido llegó antes): nada que adoptar ni que decir
            continue
        if applied is False:
            _drop_intent(b["intent"])
            out.append({"what": "dropped", "block": nb})
            continue
        nb["revert"] = rv
        if applied is None:
            nb["unconfirmed"] = True
        hot = b.get("kind") == "hot_stop" and rv.get("tool") == "sigstop" and applied
        if hot:
            # revisión N3: lo que un vigía paró en caliente (ransomware, el gate, exec) nunca lo juzgó el barrido: no
            # se suelta solo a los 60 min. Queda retenido hasta que alguien decida, con su pendiente y su aviso
            nb.update(expires_at=None, hold=True, held_at=_iso(now))
            nb.pop("exp_o", None)
        with config.locked():
            blocks = _load_blocks()
            blocks.append(nb)
            _save_blocks(blocks)
        _drop_intent(b["intent"])
        if hot:
            try:
                _hold_pending(nb)
            except Exception as _err:  # noqa: BLE001 - el registro ya está; el pendiente se puede pedir a mano
                vitals.swallowed("response.reconcile_intents", _err)
                pass
        out.append({"what": "adopted" if applied else "unconfirmed", "block": nb})
    for e in out:
        b = e["block"]
        text = {"adopted": tr("Arx stopped between doing this and writing it down: it is in the kernel, so it is "
                              "registered now (arx blocks / arx undo)"),
                "unconfirmed": tr("Arx stopped between doing this and writing it down and it cannot be checked: kept "
                                  "so that you can undo it (arx blocks / arx undo)"),
                "dropped": tr("Arx stopped before doing this: it is not in the system, so its note is removed")}
        record({"kind": "intent_" + e["what"], "sev": "info" if e["what"] == "dropped" else "med",
                "detail": b.get("detail"), "reverted": None, "result": text[e["what"]],
                "target": {"revert": b.get("revert")}})
    return out


# ── una lectura de la tabla de Arx por pasada (revisión 0.1.2, 04-M1) ────────────────────────────────────────────
# restore_kernel_blocks y renew_native lanzaban un `nft get element` (un proceso) por bloqueo: con 200 bloqueos, ~1 s
# de CPU cada vez que la generación de nf_tables cambia (cada transacción, la nuestra también) y cada 5 min; bajo un
# ataque continuo, hasta un 3 %. Ahora una sola lectura (`nft -j list table inet arx`) por pasada y la comparación en
# Python. Los elementos se comparan en su forma canónica (la que da `_element_of`): IPv6 comprimida, «ip . puerto»,
# redes como prefijo y la red de un solo host como dirección (así la imprime nft en un set de intervalos). Sin JSON
# (un nft sin libjansson) o si la lectura falla, se pregunta elemento a elemento como antes.
def _nft_canon(v) -> str | None:
    """La forma canónica de un elemento de la salida JSON de nft (o de un texto de `_element_of`); None si no se sabe."""
    if isinstance(v, dict):
        if "elem" in v:
            e = v["elem"]
            return _nft_canon(e.get("val") if isinstance(e, dict) and "val" in e else e)
        if "val" in v:
            return _nft_canon(v["val"])
        if isinstance(v.get("concat"), list):
            parts = [_nft_canon(x) for x in v["concat"]]
            return None if any(p is None for p in parts) else " . ".join(parts)
        if isinstance(v.get("prefix"), dict):
            try:
                return _nft_canon(str(ipaddress.ip_network(f"{v['prefix']['addr']}/{v['prefix']['len']}",
                                                           strict=False)))
            except (KeyError, ValueError):
                return None
        return None
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return str(v)
    if not isinstance(v, str):
        return None
    if " . " in v:
        parts = [_nft_canon(x.strip()) for x in v.split(" . ")]
        return None if any(p is None for p in parts) else " . ".join(parts)
    try:
        if "/" in v:
            net = ipaddress.ip_network(v, strict=False)
            return str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)
        return str(ipaddress.ip_address(v))
    except ValueError:
        return v.strip() or None


# Revisión independiente (I): `nft -j list table inet arx` volcaba TODOS los sets, también los medidores dinámicos del
# freno de inundaciones que el kernel llena con la IP de origen de cada SYN (falsificable): 65.000 SYN falsos eran
# 0,5-1 s de CPU, 122-244 MiB de memoria y 11,8 MiB de JSON por comprobación. Ahora se lee por netlink (nftnl, como el
# escaneo) SOLO cada set que hace falta, y nunca uno que llene un tercero. Los sets de redes (intervalos, que netlink da
# como pares de extremos) por `nft -j list set` de ese set solo (lo llena únicamente Arx). Sin netlink, elemento a
# elemento como antes de 04-M1.
_KEY_SHAPES = {
    **{f"{base}4": ("ip4",) for base in ("block_ipv", "scan_block", "tarpit", "ctr_iso")},
    **{f"{base}6": ("ip6",) for base in ("block_ipv", "scan_block", "tarpit", "ctr_iso")},
    "c2_out4": ("ip4", "port"), "c2_out6": ("ip6", "port"), "block_tcp": ("port",), "block_udp": ("port",),
}
_WIDTH = {"ip4": 4, "ip6": 16, "port": 2}


def _decode_key(name: str, key: bytes) -> str | None:
    """La forma canónica de la clave de un elemento de un set de Arx, según cómo se define ese set."""
    from arx.modules import nftnl
    shape = _KEY_SHAPES.get(name)
    if shape is None or not isinstance(key, bytes):
        return None
    widths = tuple(_WIDTH[t] for t in shape)
    if len(shape) == 1:
        w = widths[0]
        fields = [key[:w]] if len(key) in (w, (w + 3) & ~3) else None
    else:
        fields = nftnl._fields(key, widths)
    if not fields:
        return None
    out = []
    for t, f in zip(shape, fields):
        if t == "ip4":
            out.append(str(ipaddress.IPv4Address(f)))
        elif t == "ip6":
            out.append(str(ipaddress.IPv6Address(f)))
        else:
            out.append(str(struct.unpack("!H", f[:2])[0]))
    return " . ".join(out)


class _NftView:
    """Lo que hay en los sets de Arx que se preguntan, leído una vez por set y por pasada (04-M1, revisión I)."""

    def __init__(self):
        self._sets: dict[str, set[str] | None] = {}

    def _read(self, name: str) -> set[str] | None:
        from arx.modules import nftnl
        if name in _KEY_SHAPES:
            els = nftnl.set_elements(name)
            if els is nftnl.ABSENT:
                return set()
            if els is None:
                return None
            vals = set()
            for e in els:
                v = _decode_key(name, e.get("key"))
                if v is None:
                    return None   # una clave que no es lo esperado: se pregunta elemento a elemento
                vals.add(v)
            return vals
        if name.startswith("block_net"):
            return _json_set(name)
        return None

    def state(self, name: str, element: str) -> bool | None:
        """True / False, o None si no se puede saber (revisión N7: netlink falló y `nft get` tampoco contestó)."""
        if name not in self._sets:
            self._sets[name] = self._read(name)
        got = self._sets[name]
        if got is None:
            return _nft_has(name, element)
        return _nft_canon(element) in got

    def has(self, name: str, element: str) -> bool:
        """Para reponer: sin saberlo, se da por presente (no se anuncia un firewall vaciado sin pruebas)."""
        got = self.state(name, element)
        return True if got is None else got


def _nft_has(name: str, element: str) -> bool | None:
    """Si el elemento está, por `nft get`: True / False, o None si no se puede saber (revisión N7)."""
    try:
        r = subprocess.run(["nft", "get", "element", "inet", "arx", name, f"{{ {element} }}"],
                           capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode == 0:
        return True
    err = (r.stderr or "").strip()
    # «No such file or directory» es que no está; otro error (ocupado, sin permiso, sin la tabla a medias) no dice nada
    return False if not err or re.search(r"No such file|does not exist|not found", err, re.I) else None


def _json_set(name: str) -> set[str] | None:
    """Los elementos de UN set de Arx por `nft -j list set` (solo para los de intervalos); set() si no existe."""
    try:
        r = subprocess.run(["nft", "-j", "list", "set", "inet", "arx", name], capture_output=True, text=True,
                           timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return set() if re.search(r"No such file|does not exist", r.stderr or "") else None
    try:
        data = json.loads(r.stdout)
    except ValueError:
        return None
    for item in (data.get("nftables") or []) if isinstance(data, dict) else []:
        st = item.get("set") if isinstance(item, dict) else None
        if isinstance(st, dict) and st.get("name") == name:
            return {c for e in st.get("elem") or [] if (c := _nft_canon(e)) is not None}
    return None


_kernel_verified: dict = {"gen": None, "sig": None, "at": 0.0, "epoch": None}  # M5.3: la última vez que todo estaba


def _confined_cgroups(confines: list[dict]) -> list:
    """(ruta, inodo) del cgroup de cada confinado (None si no existe ahora): cambia si el servicio se reinicia."""
    out = []
    for b in confines:
        rv = b["revert"]
        paths = [str(e.get("path", "")) for e in (rv.get("units") or []) + (rv.get("scopes") or [])]
        paths += [f"system.slice/system-{e['template']}.slice" for e in rv.get("templates") or []
                  if isinstance(e, dict) and e.get("template")]
        for path in paths:
            try:
                out.append((path, os.stat(f"/sys/fs/cgroup/{path}").st_ino))
            except OSError:
                out.append((path, None))
    return sorted(out, key=repr)


def own_change(run):
    """Corre `run` (una transacción de Arx que no toca nada de lo que repone `restore_kernel_blocks`: la cadena de DNS
    por servicio) sin que obligue a preguntar otra vez a nft por cada bloqueo. Si todo estaba en su sitio justo antes y
    la generación subió solo en una, la nuestra, sigue en su sitio; si se coló otra transacción, la próxima comprobación
    pregunta como siempre. Piloto B, u24: un servicio nuevo por minuto (un temporizador) cargaba su regla de DNS, y con
    tres confinamientos eran 3 `nft get` y un `nft -t list` por minuto, 0,35 % de un núcleo. Devuelve lo que `run`."""
    g0, v = _ruleset_generation(), _kernel_verified
    r = run()
    if g0 is not None and v["gen"] == g0 and getattr(r, "returncode", 1) == 0 and \
            _ruleset_generation() == ((g0 + 1) & 0xFFFFFFFF or 1):  # el kernel salta el 0 al dar la vuelta
        v["gen"] = (g0 + 1) & 0xFFFFFFFF or 1
    return r


def restore_kernel_blocks(now=None) -> dict | None:
    """Repone la contención que ya no está en el kernel: un reinicio o `systemctl restart nftables`
    (su configuración empieza con `flush ruleset`) la borran sin avisar, y seguir diciendo
    "contenido" sería falso. Devuelve un hallazgo para que el dueño lo sepa, o None.

    Se comprueba elemento a elemento: lo que sigue ahí no se toca, porque re-añadirlo en cada
    barrido alargaría lo que debe expirar.
    """
    if not (_is_linux_root() and _nft_available()):
        return None
    # revisión N5: el arranque temprano (arx service restore, antes de la red) repone sin haber pasado por la vuelta del
    # guardián: primero, los plazos reanclados al tiempo observado (tras días apagada, la pared diría «vencido»)
    if _clock_noted[0] is None or time.monotonic() - _clock_noted[0] > 10:
        try:
            note_clock()
        except Exception as _err:  # noqa: BLE001 - reponer no depende de esto
            vitals.swallowed("response.restore_kernel_blocks", _err)
            pass
    now = now or _now()
    ensure_permanent(now)
    upgrade_blocks(now)
    renew_native(now)   # 03-H5: lo que sigue sin plazo para Arx, renovado en el kernel antes de que caduque allí
    try:
        selfnet.destinations()   # 03-H2: los destinos de Arx, resueltos al arrancar y cada hora (en segundo plano)
        lift_untouchable(now)    # revisión S8: lo que se bloqueó antes de saber que Arx lo necesita
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response.restore_kernel_blocks", _err)
        pass
    # 03-H8: lo que aún es una intención no se repone (si la acción falla, quedaría en el kernel sin registro): la
    # decide quien la anotó o, si murió, reconcile_intents
    blocks = [b for b in _load_blocks() if isinstance(b, dict) and not b.get("intent")]
    confines = [b for b in blocks if isinstance(b.get("revert"), dict) and b["revert"].get("tool") == "confine"]
    # lo que caduca y aún no caducó, y lo que espera una decisión sin plazo (el C2 y el origen de una intrusión): un
    # reinicio no puede devolverle su canal al atacante
    active = []
    for b in blocks:
        if _tool_of(b.get("revert")) not in _NFT_ELEMENT:
            continue
        if b["revert"].get("tool") == "nft_flood":
            # la marca de una inundación la gobierna el kernel: cae FLAG_MIN después de que PARE (su set es dinámico y
            # cada exceso la renueva), y el registro de Arx solo guarda un máximo. Que ya no esté significa que paró:
            # reponerla volvería a estrangular a quien ya no hace nada, con un aviso falso de firewall vaciado (B104)
            continue
        exp = _parse_dt(b.get("expires_at"))
        # B104: lo que está a punto de caducar no se repone ni cuenta como «falta»: el kernel pudo soltarlo ya (su plazo
        # iba a la par en versiones anteriores) y Arx lo expira en el próximo paso; reponerlo sería alargarlo
        if (exp and (exp - now).total_seconds() > KERNEL_GRACE_S) or (exp is None and b.get("decision") in BLOCK_DECISIONS):
            active.append((b, exp))
    # M5.3: un bloqueo solo sale del kernel por una transacción de nftables (un flush, un `delete element`), y cada
    # transacción sube la generación. Con la misma generación y los mismos bloqueos que la última vez que todo
    # estaba en su sitio, no hay nada que preguntar (0,12 % de un núcleo en u24: un `nft get` por bloqueo y
    # barrido). Cada STRUCTURE_EVERY_S se pregunta igual. Solo dentro del barrido: fuera, siempre se mira.
    # …y el cgroup de cada confinado: un servicio que se reinicia estrena cgroup (otro id) sin tocar nftables, y su
    # confinamiento hay que ponerlo otra vez AHORA, no dentro de 5 minutos
    from arx.modules import sweepcache
    sig = hashlib.blake2b(repr((sorted((str(b.get("fp")), str(b.get("revert")), str(b.get("expires_at")))
                                       for b in [*confines, *(b for b, _ in active)]),
                                _confined_cgroups(confines))).encode(), digest_size=8).hexdigest()
    gen, mono, v = (_ruleset_generation() if sweepcache.in_sweep() else None), time.monotonic(), _kernel_verified
    if gen is not None and v["gen"] == gen and v["sig"] == sig and mono - v["at"] < STRUCTURE_EVERY_S:
        return None
    report = {"failed": 0}
    if confines:
        if not _nft_setup_confine():
            report["failed"] += 1
        elif (n := _restore_confinements(report)):
            record({"kind": "confinement_restored", "detail": tr("{n} confinement(s) put back", n=n)})
    if not active:
        if gen is not None and not report["failed"]:
            _kernel_verified.update(gen=_ruleset_generation(), sig=sig, at=mono)
        v["epoch"] = _tracking["epoch"]   # B104: la tabla que haya ahora es la que se conoce (revisión de corrección)
        return None
    epoch = _tracking["epoch"]
    if not _nft_setup():
        return None
    # B104: la tabla de Arx no existía (la acaba de crear `_nft_setup`, aquí o en otro camino desde la última vez que se
    # miró, o es la primera mirada desde que Arx arrancó): un reinicio o un flush del firewall entero. Si seguía en pie
    # y faltan elementos con tiempo por delante, no fue un reinicio
    flushed = _tracking["epoch"] != epoch or v.get("epoch") != _tracking["epoch"]
    v["epoch"] = _tracking["epoch"]
    if any(b["revert"].get("tool") == "nft_net" for b, _exp in active):
        _nft_setup_net()
    if any(b["revert"].get("tool") == "nft_scan" for b, _exp in active):
        _nft_setup_scan()
    missing, restored = 0, 0
    view = _NftView()   # 04-M1: una lectura de la tabla para todos, no un `nft get` por bloqueo
    for b, exp in active:
        try:
            name, element = _element_of(b["revert"])
        except ValueError:
            continue
        if view.has(name, element):
            continue
        # Bajo el MISMO cerrojo que «deshacer» y releyendo el registro: si una persona lo levantó entre la lectura de
        # arriba y aquí (otro proceso: la CLI, Telegram, la consola), no se repone ni se anuncia un firewall vaciado
        # (lab de red, u24: el C2 que el operador acababa de soltar volvía a la lista con un aviso alto falso)
        with config.locked():
            if not any(x.get("fp") == b.get("fp") and x.get("revert") == b.get("revert") for x in _load_blocks()):
                continue
            if _nft_has(name, element) is not False:   # sin saberlo, no se anuncia que desapareció
                continue
            # 03-H5: lo que espera una decisión lleva el plazo largo en el kernel; si se fue porque ese plazo venció
            # (Arx estuvo parado más de una semana), faltar es lo esperado: se repone sin anunciar un firewall vaciado
            until = _parse_dt(b.get("native_until")) if exp is None else None
            expected = until is not None and until <= now + timedelta(seconds=KERNEL_GRACE_S)
            missing += not expected
            timeout = _native_timeout(max(1, int((exp - now).total_seconds() // 60) + 1)) if exp else \
                _native_timeout(None)
            try:
                r = subprocess.run(["nft", "add", "element", "inet", "arx", name, f"{{ {element}{timeout} }}"],
                                   capture_output=True, text=True, timeout=15)
            except (OSError, subprocess.TimeoutExpired):
                continue
            restored += r.returncode == 0 and not expected
            if r.returncode == 0 and exp is None:
                fresh = _load_blocks()
                for x in fresh:
                    if x.get("fp") == b.get("fp") and x.get("revert") == b.get("revert"):
                        x["native_until"] = _iso(now + timedelta(minutes=LONG_NATIVE_MIN))
                        x["nat_o"] = _obs_for(now + timedelta(minutes=LONG_NATIVE_MIN))
                _save_blocks(fresh)
    if gen is not None and restored == missing and not report["failed"]:  # todo en su sitio: la generación de después
        _kernel_verified.update(gen=_ruleset_generation(), sig=sig, at=mono)
    if not missing:
        return None
    if flushed:
        return {"sev": "high", "kind": "firewall_reset",
                "fp_key": f"firewall_reset|el firewall se vació (reinicio o flush): {restored} de {missing} bloqueos repuestos",
                "detail": tr("the firewall was emptied (reboot or flush): {restored} of {missing} "
                             "blocks put back", restored=restored, missing=missing),
                "why": tr("a reboot explains it; if you did not reboot, someone with root deleted "
                          "Arx's rules")}
    # B104: la tabla seguía ahí y faltaban elementos con tiempo por delante: no es un reinicio
    return {"sev": "high", "kind": "firewall_reset",
            "fp_key": f"firewall_reset|faltaban bloqueos en el kernel con la tabla de Arx en pie: {restored} de {missing} repuestos",
            "detail": tr("{missing} block(s) were missing from the kernel while Arx's table was still there: {restored} "
                         "put back", restored=restored, missing=missing),
            "why": tr("not a reboot: someone with root deleted elements of Arx's sets, or nftables dropped them")}


def _nft_chain(listing: str, name: str) -> str:
    """Cuerpo de una cadena en la salida de `nft list table`."""
    m = re.search(rf"chain {name} \{{(.*?)\n\s*\}}", listing, re.S)
    return m.group(1) if m else ""


def _table_listing() -> str | None:
    """`nft -t list table inet arx`: la estructura (sets, cadenas, reglas) sin elementos, que nadie de aquí lee y que
    en los sets de cgroup cuestan CPU por elemento (piloto A: 2,3 s con ellos, 0,07 s sin ellos). «» si no existe,
    None si nft no contesta. Dentro de un barrido se lee una vez; en una acción, siempre de nuevo."""
    from arx.modules import sweepcache

    def read() -> str | None:
        try:
            r = subprocess.run(["nft", "-t", "list", "table", "inet", "arx"], capture_output=True, text=True,
                               timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            return None
        return (r.stdout or "") if r.returncode == 0 else ""

    def by_generation() -> str | None:
        # En un barrido, lo listado vale mientras la generación de nf_tables sea la misma (toda transacción la sube:
        # una regla, un set o un elemento que alguien añade o quita), 5 min como mucho. La generación se lee ANTES de
        # listar: un cambio entre las dos cosas deja guardada una generación vieja y obliga a listar en el siguiente.
        if not sweepcache.in_sweep():
            return read()
        gen, now, c = _ruleset_generation(), time.monotonic(), _struct_cache
        if gen is not None and c["text"] and c["gen"] == gen and now - c["at"] < STRUCTURE_GEN_MAX_S:
            return c["text"]
        text = read()
        c.update(gen=gen if text else None, at=now, text=text if gen is not None else None)
        return text

    return sweepcache.memo(("nft", "-t", "list", "table", "inet", "arx"), by_generation)


# La generación de nf_tables (NFT_MSG_GETGEN → NFT_MSG_NEWGEN, atributo NFTA_GEN_ID): sube con cada transacción. Por
# netlink, sin proceso. Con ella, la estructura de la tabla no se lista en cada barrido (0,09 s en u24: nft resuelve
# cada cgroup de las reglas recorriendo /sys/fs/cgroup; rc10, piloto A).
_NFT_MSG_NEWGEN, _NFT_MSG_GETGEN, _NFTA_GEN_ID = 15, 16, 1
_struct_cache: dict = {"gen": None, "at": 0.0, "text": None}


def _parse_generation(reply: bytes) -> int | None:
    if len(reply) < 20 or struct.unpack("=IHHII", reply[:16])[1] != (_NFNL_SUBSYS_NFTABLES << 8) | _NFT_MSG_NEWGEN:
        return None
    end, off = min(len(reply), struct.unpack("=I", reply[:4])[0]), 20
    while off + 4 <= end:
        alen, atype = struct.unpack("=HH", reply[off:off + 4])
        if alen < 4:
            return None
        if atype & 0x3FFF == _NFTA_GEN_ID and alen >= 8 and off + 8 <= end:
            return struct.unpack("!I", reply[off + 4:off + 8])[0]
        off += (alen + 3) & ~3
    return None


def _ruleset_generation() -> int | None:
    """La generación actual de nf_tables, o None si el kernel no contesta como se espera (entonces se lista siempre)."""
    request = struct.pack("=IHHII", 20, (_NFNL_SUBSYS_NFTABLES << 8) | _NFT_MSG_GETGEN, _NLM_F_REQUEST, 1, 0) + \
        struct.pack("=BBH", 0, 0, 0)
    try:
        with socket.socket(_AF_NETLINK, socket.SOCK_RAW, _NETLINK_NETFILTER) as sock:
            sock.settimeout(2)
            sock.bind((0, 0))
            sock.send(request)
            return _parse_generation(sock.recv(65536))
    except (OSError, ValueError, struct.error):
        return None


def _nft_setup() -> bool:
    """Tabla/set/cadena de Arx en nftables, idempotente (ignora 'ya existe').

    Solo mira SU tabla: mirando todo el firewall, la `chain input` de otra tabla (la que trae la
    configuración por defecto de Debian y Ubuntu) parecía la suya y Arx quedaba sin reglas (B22).
    """
    ruleset = _table_listing()
    if ruleset is None:
        return False
    cmds = []
    if "table inet arx" not in ruleset:
        cmds.append(["nft", "add", "table", "inet", "arx"])
        # La tabla se recrea AQUÍ, la llame quien la llame: con bloqueos activos, restore_kernel_blocks llega antes que
        # ensure_nft_tracking y la volvía a crear sin que nadie supiera que había desaparecido; los sets del perfil
        # (ok, watched2, seen…) faltaban hasta 5 min (doctor-lab tras files-lab, 0.0.9.1)
        _tracking["epoch"] += 1
    if "block_tcp" not in ruleset:
        cmds += [["nft", "add", "set", "inet", "arx", "block_tcp",
                  "{", "type", "inet_service;", "flags", "timeout;", "}"],
                 ["nft", "add", "set", "inet", "arx", "block_udp",
                  "{", "type", "inet_service;", "flags", "timeout;", "}"]]
    if "block_ipv4" not in ruleset:
        cmds += [["nft", "add", "set", "inet", "arx", "block_ipv4",
                  "{", "type", "ipv4_addr;", "flags", "timeout;", "}"],
                 ["nft", "add", "set", "inet", "arx", "block_ipv6",
                  "{", "type", "ipv6_addr;", "flags", "timeout;", "}"]]
    # Parejas (origen, puerto) de cada SYN entrante: la PISTA de escaneo la guarda el
    # kernel (incluso contra puertos cerrados, donde no nace socket). La lee
    # sensors.detect_port_scan.
    if "scan4" not in ruleset:
        cmds += [["nft", "add", "set", "inet", "arx", "scan4",
                  "{", "type", "ipv4_addr", ".", "inet_service;", "flags", "timeout;",
                  "timeout", "10m;", "}"],
                 ["nft", "add", "set", "inet", "arx", "scan6",
                  "{", "type", "ipv6_addr", ".", "inet_service;", "flags", "timeout;",
                  "timeout", "10m;", "}"]]
    # Canal de un reverse shell (destino . puerto). Se corta con DROP en ambos sentidos, no
    # con RST ni `ss -K`: al expirar el flujo se reanuda por retransmisión TCP (reversible
    # de verdad) y no depende de que el kernel traiga INET_DIAG_DESTROY.
    if "c2_out4" not in ruleset:
        cmds += [["nft", "add", "set", "inet", "arx", "c2_out4",
                  "{", "type", "ipv4_addr", ".", "inet_service;", "flags", "timeout;", "}"],
                 ["nft", "add", "set", "inet", "arx", "c2_out6",
                  "{", "type", "ipv6_addr", ".", "inet_service;", "flags", "timeout;", "}"]]
    # 0.1.2 · lim-red (L2-6): el corte de un C2 SOLO para la cuenta del actor (cuenta . destino . puerto), cuando ese
    # destino lo comparte otra cuenta o es un destino de Arx. Solo en salida (`meta skuid` no existe en entrada): el
    # paquete que se corta marca su conexión en conntrack con un valor exacto y la entrada tira lo de esa conexión.
    if "c2u_out4" not in ruleset:
        cmds += [["nft", "add", "set", "inet", "arx", "c2u_out4",
                  "{", "typeof", "meta", "skuid", ".", "ip", "daddr", ".", "tcp", "dport;", "flags", "timeout;", "}"],
                 ["nft", "add", "set", "inet", "arx", "c2u_out6",
                  "{", "typeof", "meta", "skuid", ".", "ip6", "daddr", ".", "tcp", "dport;", "flags", "timeout;", "}"]]
    if "c2s_out4" not in ruleset:   # revisión #2: el corte de un contenedor con su red, por su dirección, en FORWARD
        cmds += [["nft", "add", "set", "inet", "arx", "c2s_out4", "{", "type", "ipv4_addr", ".", "ipv4_addr", ".",
                  "inet_service;", "flags", "timeout;", "}"],
                 ["nft", "add", "set", "inet", "arx", "c2s_out6", "{", "type", "ipv6_addr", ".", "ipv6_addr", ".",
                  "inet_service;", "flags", "timeout;", "}"]]
    # revisión #13: la entrada se tira solo si el par sigue cortado (al levantar el corte, una conexión que ya llevaba la
    # marca de conntrack vuelve a recibir); c2u_peer = los pares (dirección . puerto) de los cortes por cuenta vigentes
    if "c2u_peer4" not in ruleset:
        cmds += [["nft", "add", "set", "inet", "arx", "c2u_peer4",
                  "{", "type", "ipv4_addr", ".", "inet_service;", "flags", "timeout;", "}"],
                 ["nft", "add", "set", "inet", "arx", "c2u_peer6",
                  "{", "type", "ipv6_addr", ".", "inet_service;", "flags", "timeout;", "}"]]
    # W2 (0.1.0): un contenedor aislado de la red (sus IP propias, en las dos direcciones, por FORWARD)
    if "ctr_iso4" not in ruleset:
        cmds += [["nft", "add", "set", "inet", "arx", "ctr_iso4",
                  "{", "type", "ipv4_addr;", "flags", "timeout;", "}"],
                 ["nft", "add", "set", "inet", "arx", "ctr_iso6",
                  "{", "type", "ipv6_addr;", "flags", "timeout;", "}"]]
    if "chain input" not in ruleset:
        cmds.append(["nft", "add", "chain", "inet", "arx", "input",
                     "{", "type", "filter", "hook", "input", "priority", "0;",
                     "policy", "accept;", "}"])
    # Un puerto publicado por Docker llega por FORWARD, no por INPUT: sin esto, una IP "bloqueada"
    # seguiría entrando en los contenedores del host.
    if "chain forward" not in ruleset:
        cmds.append(["nft", "add", "chain", "inet", "arx", "forward",
                     "{", "type", "filter", "hook", "forward", "priority", "0;",
                     "policy", "accept;", "}"])
    if "chain output" not in ruleset:
        cmds.append(["nft", "add", "chain", "inet", "arx", "output",
                     "{", "type", "filter", "hook", "output", "priority", "0;",
                     "policy", "accept;", "}"])
    if "@c2_out4" not in ruleset:
        cmds += [["nft", "add", "rule", "inet", "arx", "output", "ip", "daddr", ".", "tcp",
                  "dport", "@c2_out4", "drop"],
                 ["nft", "add", "rule", "inet", "arx", "output", "ip6", "daddr", ".", "tcp",
                  "dport", "@c2_out6", "drop"],
                 ["nft", "add", "rule", "inet", "arx", "input", "ip", "saddr", ".", "tcp",
                  "sport", "@c2_out4", "drop"],
                 ["nft", "add", "rule", "inet", "arx", "input", "ip6", "saddr", ".", "tcp",
                  "sport", "@c2_out6", "drop"]]
    if "@c2s_out4" not in _nft_chain(ruleset, "forward"):
        for fam, n in (("ip", "4"), ("ip6", "6")):
            cmds += [["nft", "add", "rule", "inet", "arx", "forward", fam, "saddr", ".", fam, "daddr", ".", "tcp",
                      "dport", f"@c2s_out{n}", "drop"],
                     ["nft", "add", "rule", "inet", "arx", "forward", fam, "daddr", ".", fam, "saddr", ".", "tcp",
                      "sport", f"@c2s_out{n}", "drop"]]
    if "@c2u_out4" not in ruleset:
        cut = f"0x{C2U_CTMARK:08x}"
        cmds += [["nft", "add", "rule", "inet", "arx", "output", "meta", "skuid", ".", "ip", "daddr", ".", "tcp",
                  "dport", "@c2u_out4", "ct", "mark", "set", cut, "drop"],
                 ["nft", "add", "rule", "inet", "arx", "output", "meta", "skuid", ".", "ip6", "daddr", ".", "tcp",
                  "dport", "@c2u_out6", "ct", "mark", "set", cut, "drop"],
                 ["nft", "add", "rule", "inet", "arx", "input", "ip", "saddr", ".", "tcp", "sport", "@c2u_peer4", "ct",
                  "mark", cut, "drop"],
                 ["nft", "add", "rule", "inet", "arx", "input", "ip6", "saddr", ".", "tcp", "sport", "@c2u_peer6", "ct",
                  "mark", cut, "drop"]]
    # W2 (0.1.0): la reverse shell de un contenedor con red bridge sale por FORWARD, no por OUTPUT: sin esto, el canal
    # «cortado» seguía abierto. Comprobado aparte para que una instalación que ya tenía las de input/output las reciba.
    if "@c2_out4" not in _nft_chain(ruleset, "forward"):
        cmds += [["nft", "add", "rule", "inet", "arx", "forward", "ip", "daddr", ".", "tcp",
                  "dport", "@c2_out4", "drop"],
                 ["nft", "add", "rule", "inet", "arx", "forward", "ip6", "daddr", ".", "tcp",
                  "dport", "@c2_out6", "drop"],
                 ["nft", "add", "rule", "inet", "arx", "forward", "ip", "saddr", ".", "tcp",
                  "sport", "@c2_out4", "drop"],
                 ["nft", "add", "rule", "inet", "arx", "forward", "ip6", "saddr", ".", "tcp",
                  "sport", "@c2_out6", "drop"]]
    if "@ctr_iso4" not in _nft_chain(ruleset, "forward"):
        cmds += [["nft", "add", "rule", "inet", "arx", "forward", "ip", "saddr", "@ctr_iso4", "drop"],
                 ["nft", "add", "rule", "inet", "arx", "forward", "ip", "daddr", "@ctr_iso4", "drop"],
                 ["nft", "add", "rule", "inet", "arx", "forward", "ip6", "saddr", "@ctr_iso6", "drop"],
                 ["nft", "add", "rule", "inet", "arx", "forward", "ip6", "daddr", "@ctr_iso6", "drop"]]
    if "tcp dport @block_tcp" not in ruleset:
        cmds += [["nft", "add", "rule", "inet", "arx", "input", "tcp", "dport",
                  "@block_tcp", "drop"],
                 ["nft", "add", "rule", "inet", "arx", "input", "udp", "dport",
                  "@block_udp", "drop"]]
    if "ip saddr @block_ipv4" not in _nft_chain(ruleset, "input"):
        cmds += [["nft", "add", "rule", "inet", "arx", "input", "ip", "saddr",
                  "@block_ipv4", "drop"],
                 ["nft", "add", "rule", "inet", "arx", "input", "ip6", "saddr",
                  "@block_ipv6", "drop"]]
    if "ip saddr @block_ipv4" not in _nft_chain(ruleset, "forward"):
        cmds += [["nft", "add", "rule", "inet", "arx", "forward", "ip", "saddr",
                  "@block_ipv4", "drop"],
                 ["nft", "add", "rule", "inet", "arx", "forward", "ip6", "saddr",
                  "@block_ipv6", "drop"]]
    if "@scan4" not in ruleset:
        cmds += [["nft", "add", "rule", "inet", "arx", "input", "tcp", "flags", "&",
                  "(", "syn", "|", "ack", ")", "==", "syn", "add", "@scan4",
                  "{", "ip", "saddr", ".", "tcp", "dport", "}"],
                 ["nft", "add", "rule", "inet", "arx", "input", "tcp", "flags", "&",
                  "(", "syn", "|", "ack", ")", "==", "syn", "add", "@scan6",
                  "{", "ip6", "saddr", ".", "tcp", "dport", "}"]]
    # TARPIT / estrangulamiento (Core): la IP hostil entra en tarpit4/6 y DOS reglas la
    # limitan POR ORIGEN con meters dinámicos per-IP — pocas conexiones nuevas/s y poco
    # caudal/s. No es un tarpit clásico de RETENCIÓN de conexión (eso exige userspace y es
    # la vía Pro/Business del honeypot); es rate-limiting agresivo que ahoga a un escáner
    # (medido: 4061 → 2,1 conexiones/s), reversible y con timeout nativo.
    if "tarpit4" not in ruleset:
        cmds += [["nft", "add", "set", "inet", "arx", "tarpit4",
                  "{", "type", "ipv4_addr;", "flags", "timeout;", "}"],
                 ["nft", "add", "set", "inet", "arx", "tarpit6",
                  "{", "type", "ipv6_addr;", "flags", "timeout;", "}"]]
    if "@tarpit4" not in ruleset:
        cmds += [  # conexiones NUEVAS por IP: ~2/s (ráfaga 2) → el escaneo/fuerza bruta se arrastra
            ["nft", "add", "rule", "inet", "arx", "input", "ct", "state", "new", "ip",
             "saddr", "@tarpit4", "meter", "arx_tpn4", "{", "ip", "saddr", "limit", "rate",
             "over", "2/second", "burst", "2", "packets", "}", "drop"],
            ["nft", "add", "rule", "inet", "arx", "input", "ct", "state", "new", "ip6",
             "saddr", "@tarpit6", "meter", "arx_tpn6", "{", "ip6", "saddr", "limit", "rate",
             "over", "2/second", "burst", "2", "packets", "}", "drop"],
        ]
    # Revisión S7: el caudal por IP (~50 paquetes/s) solo sobre lo NUEVO que llega de ella. Sin `ct state new` frenaba
    # también las respuestas a lo que inicia este servidor: un SYN falsificado con la IP de un servicio que usa el
    # servidor lo dejaba a 50 paquetes por segundo. Las reglas de antes (meter arx_tpp) se cambian por estas.
    if "arx_tpq4" not in ruleset:
        cmds += [["nft", "add", "rule", "inet", "arx", "input", "ct", "state", "new", "ip", "saddr", "@tarpit4",
                  "meter", "arx_tpq4", "{", "ip", "saddr", "limit", "rate", "over", "50/second", "}", "drop"],
                 ["nft", "add", "rule", "inet", "arx", "input", "ct", "state", "new", "ip6", "saddr", "@tarpit6",
                  "meter", "arx_tpq6", "{", "ip6", "saddr", "limit", "rate", "over", "50/second", "}", "drop"]]
    if "arx_tpp4" in ruleset or "arx_tpp6" in ruleset:
        cmds += _old_tarpit_rules()
    ok = _run_nft_cmds(cmds)
    # 0.1.2 · lim-red (L2-6, L2-7; revisión #1 y #13): lo del propio Arx (marca Y cgroup de su servicio) en cabeza, en
    # su propio lote (si este núcleo no lo admite, lo demás ya está puesto)
    ensure_own_exemption(ruleset)
    return ok


def sync_c2u_peers() -> bool:
    """Revisión #13: c2u_peer4/6 = los pares de los cortes por cuenta vigentes (al levantar uno, su par sale si ningún
    otro lo usa). En una transacción."""
    if not (_is_linux_root() and _nft_available()):
        return False
    listing = _table_listing()
    if not listing or "set c2u_peer4 " not in listing:
        return False
    peers = {4: set(), 6: set()}
    for b in blocks_in_force():
        rv = b.get("revert") if isinstance(b.get("revert"), dict) else {}
        if rv.get("tool") == "nft_c2u":
            try:
                a = _ip_of(rv)
                peers[a.version].add(f"{a} . {_port_of(rv)}")
            except ValueError:
                continue
    script = "".join(f"flush set inet arx c2u_peer{v}\n" + (f"add element inet arx c2u_peer{v} {{ {', '.join(sorted(p))} }}\n"
                                                            if p else "") for v, p in peers.items())
    try:
        return subprocess.run(["nft", "-f", "-"], input=script, capture_output=True, text=True,
                              timeout=15).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def ensure_own_exemption(ruleset: str | None = None, fresh: bool = False) -> bool:
    """La exención de los sockets de Arx en cabeza de input y output. `fresh`: un arranque del servicio (el id de su
    cgroup cambió), se repone aunque esté."""
    if not (_is_linux_root() and _nft_available()):
        return False
    ruleset = _table_listing() if ruleset is None else ruleset
    if ruleset is None:
        return False
    cgroup = selfnet.own_cgroup()
    present = f"mark 0x{selfnet.OWN_MARK:08x}" in ruleset
    current = bool(cgroup) and present and f'cgroupv2 level 2 "{cgroup}"' in ruleset
    if not fresh and (current or (not cgroup and not present)):
        # ya está (o no puede estar y no queda nada de antes): sin listar nada. Lo que se inserta en cabeza son
        # aceptaciones o cortes de otros cgroups; CrowdSec va detrás de la exención (revisión #13)
        return True
    try:   # con handles: lo de antes se quita por su handle y se pone en cabeza
        handled = subprocess.run(["nft", "-a", "list", "chain", "inet", "arx", "input"], capture_output=True,
                                 text=True, timeout=15).stdout + \
            subprocess.run(["nft", "-a", "list", "chain", "inet", "arx", "output"], capture_output=True,
                           text=True, timeout=15).stdout
    except (OSError, subprocess.TimeoutExpired):
        handled = None
    cmds = selfnet.mark_rules(ruleset, cgroup, handled, fresh)
    return _run_nft_cmds(cmds) if cmds else True


def _old_tarpit_rules() -> list[list[str]]:
    """Las órdenes que quitan el caudal de tarpit de antes (sin `ct state new`), por su handle."""
    try:
        out = subprocess.run(["nft", "-a", "list", "chain", "inet", "arx", "input"], capture_output=True, text=True,
                             timeout=15).stdout or ""
    except (OSError, subprocess.TimeoutExpired):
        return []
    cmds = []
    for line in out.splitlines():
        m = re.search(r"# handle (\d+)\s*$", line)
        if m and re.search(r"\barx_tpp[46]\b", line):
            cmds.append(["nft", "delete", "rule", "inet", "arx", "input", "handle", m.group(1)])
    return cmds


def _run_nft_cmds(cmds: list[list[str]], own: bool = False) -> bool:
    """Ejecuta las órdenes de montaje; lo leído de la tabla antes de cambiarla ya no vale.

    `own`: un ajuste de Arx que no toca nada de lo que repone restore_kernel_blocks (la lista blanca de flood). Va en
    UNA transacción (`nft -f -`, todo o nada) y por own_change: en el señuelo (rc9) cada ajuste de esa lista eran 4
    procesos y 4 generaciones, y cada generación nueva obligaba a preguntar otra vez a nft por cada bloqueo."""
    from arx.modules import sweepcache
    if own:
        if not cmds:
            return True
        script = "\n".join(" ".join(argv[1:] if argv and argv[0] == "nft" else argv) for argv in cmds) + "\n"

        def run():
            try:
                return subprocess.run(["nft", "-f", "-"], input=script, capture_output=True, text=True, timeout=15)
            except (OSError, subprocess.TimeoutExpired):
                return None
        try:
            r = own_change(run)
            return r is not None and r.returncode == 0
        finally:
            sweepcache.forget(("nft",))
    try:
        for argv in cmds:
            try:
                r = subprocess.run(argv, capture_output=True, text=True, timeout=15)
            except (OSError, subprocess.TimeoutExpired):
                return False
            if r.returncode != 0:  # sin su regla, meter algo en un set no contiene nada
                return False
        return True
    finally:
        if cmds:
            sweepcache.forget(("nft",))


# ── confinamiento (decisión E): el programa sigue, pero no sale a la red ──────
# Se mide en el kernel por cgroup v2: un servicio con todos sus procesos, o un proceso suelto que se
# adopta en un scope propio (sus hijos lo heredan). Probado en kernel real (Lima, Ubuntu 24.04):
#  · las respuestas a quien le habla siguen saliendo (`ct direction original` solo corta lo que él
#    inicia), y el resto del host no se entera;
#  · al reiniciar un servicio, systemd crea un cgroup nuevo y una regla con la ruta deja de casar en
#    silencio. Con systemd ≥ 254, `NFTSet=` mete el cgroup nuevo en el set en cada arranque; antes,
#    cada barrido lo repone (hueco: hasta el siguiente barrido);
#  · un slice con guion se anida (`arx-x.slice` cuelga de `arx.slice`): por eso `arxconfine.slice`;
#  · tras un reinicio, el servicio confinado salió una vez a la red antes del primer barrido de Arx.
#    Por eso `NFTSet=` es persistente (no `--runtime`) y `arx-firewall.service` crea la tabla antes de
#    que haya red: systemd mete al servicio en el set desde su primer arranque.
# Sin DNS tampoco: por el resolutor local se puede sacar información.
# Un nivel por profundidad: en un contenedor que comparte el árbol del host, los servicios cuelgan más hondo
_CONFINE_SETS = {n: f"confined{n}" for n in range(2, 7)}
_CONFINE_SLICE = "arxconfine.slice"
_SYSTEMD_DIR = "/etc/systemd/system"
_CONFINE_DROPIN = "90-arx-confine.conf"
_CGROUP_PATH_RE = re.compile(r"^[A-Za-z0-9@_.:\\-]{1,200}(?:/[A-Za-z0-9@_.:\\-]{1,200}){1,5}$")
_PROTECTED_UNITS = re.compile(r"^(?:ssh|sshd|dbus|dbus-broker|arx|polkit|systemd-[\w-]+|"
                              r"getty@[\w-]*|serial-getty@[\w-]*)\.service$")


def _systemd_nftset() -> bool:
    """¿systemd ≥ 254? Desde ahí repone el cgroup de un servicio en el set al reiniciarlo."""
    out = recon._run(["systemctl", "--version"]) or ""
    m = re.match(r"systemd (\d+)", out)
    return bool(m) and int(m.group(1)) >= 254


def _pin_confinement(name: str, path: str, set_name: str) -> None:
    """Que el confinamiento de un servicio sobreviva a sus reinicios y a los de la máquina.

    systemd ≥ 254: `NFTSet=`. Antes (Ubuntu 22.04, Debian 12): un drop-in con `ExecStartPre`. systemd
    crea el cgroup antes de `ExecStartPre`, así que el set lo tiene antes de que arranque el programa
    (probado en Ubuntu 22.04 real). El `-` hace que un fallo de nft no impida arrancar el servicio."""
    from arx.modules import integrity
    d = os.path.join(_SYSTEMD_DIR, f"{name}.d")
    if _systemd_nftset():
        # revisión N2: en un drop-in PROPIO, no con `systemctl set-property … NFTSet=`: deshacer eso era
        # `set-property … NFTSet=` (vacío), que vacía la lista ENTERA, también el NFTSet= que el administrador tuviera
        # para esa unidad. El drop-in solo añade la entrada de Arx a la lista; quitarlo la quita, y nada más
        text = ("# Arx: confined without outbound network until you decide (arx accept).\n"
                f"[Service]\nNFTSet=cgroup:inet:arx:{set_name}\n")
        target = os.path.join(d, _NFTSET_DROPIN)
    else:
        text = ("# Arx: confined without outbound network until you decide (arx accept).\n"
                f"[Service]\nExecStartPre=-{shutil.which('nft') or '/usr/sbin/nft'} add element inet "
                f"arx {set_name} '{{ \"{_exec_escape(path)}\" }}'\n")
        target = os.path.join(d, _CONFINE_DROPIN)
    try:
        os.makedirs(d, exist_ok=True)
        # B98 (rc10, Rocky 9 con systemd 252): sin esto, el guardián avisaba en alto de su propio drop-in como «unidad
        # nueva» (persistencia) justo después de confinar
        integrity.register_own(target, text)
        with open(target, "w", encoding="utf-8") as f:
            f.write(text)
    except OSError:
        integrity.forget_own(target)
        return
    subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=30)


def _exec_escape(arg: str) -> str:
    """Un argumento tal cual dentro de una línea Exec*= de systemd (revisión 0.1.2, 03-H15). systemd des-escapa las
    secuencias C en esas líneas (systemd.syntax(7): «any backslashes should be doubled») y expande los `%`: el cgroup de
    una unidad con un guion escapado (`openvpn@mi\\x2dvpn.service`, como lo escribe `systemd-escape`) llegaba a nft como
    `mi-vpn`, otro cgroup, y el confinamiento no se reponía al reiniciar el servicio. Desde systemd 254 se usa `NFTSet=`
    (sin línea de órdenes)."""
    return arg.replace("\\", "\\\\").replace("%", "%%")


def _unpin_confinement(name: str) -> None:
    """Quita lo que Arx puso para que el confinamiento sobreviva a los reinicios: sus drop-ins y, de una versión
    anterior, su entrada de NFTSet= en el control de systemd (sin tocar las del administrador: revisión N2)."""
    if not _UNIT_NAME_RE.match(name):
        return
    changed = False
    for target in (os.path.join(_SYSTEMD_DIR, f"{name}.d", _CONFINE_DROPIN),
                   os.path.join(_SYSTEMD_DIR, f"{name}.d", _NFTSET_DROPIN)):
        changed |= _remove_own_dropin(target)
    changed |= _strip_arx_nftset(name)
    if changed:
        subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=30)


_NFTSET_DROPIN = "90-arx-nftset.conf"
_ARX_NFTSET = re.compile(r"^NFTSet=.*\binet:arx:confined\d.*$")


def _remove_own_dropin(target: str) -> bool:
    from arx.modules import integrity
    if not os.path.exists(target):
        return False
    integrity.retire_own(target)   # fuera de la base y de las propias ANTES de quitarlo (si no, «removed»)
    try:
        os.unlink(target)
    except OSError:
        return False
    return True


def _strip_arx_nftset(name: str) -> bool:
    """Una versión anterior usaba `systemctl set-property U NFTSet=cgroup:inet:arx:…`, que systemd guarda en
    /etc/systemd/system.control/U.d/50-NFTSet.conf. Se reescribe ese fichero sin las líneas de Arx (si no queda nada,
    se quita): la lista del administrador (en su unidad o en sus drop-ins) vuelve a valer tal cual."""
    path = os.path.join(_SYSTEMD_CONTROL_DIR, f"{name}.d", "50-NFTSet.conf")
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.read(65536).splitlines()
    except OSError:
        return False
    if not any(_ARX_NFTSET.match(ln.strip()) for ln in lines):
        return False
    keep = [ln for ln in lines if not _ARX_NFTSET.match(ln.strip())]
    meaningful = [ln for ln in keep if ln.strip().startswith("NFTSet=") and ln.strip() != "NFTSet="]
    try:
        if not meaningful:
            os.unlink(path)
        else:
            # sin el «NFTSet=» vacío que deja set-property al principio: ese vaciaría también lo del administrador
            body = [ln for ln in keep if ln.strip() != "NFTSet="]
            tmp = path + ".arx-tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                fh.write("\n".join(body) + "\n")
            os.replace(tmp, path)
    except OSError:
        return False
    return True


# ── sesiones SSH ya abiertas: confinar sshd no las corta (B43) ──────────────
_SSH_LIVE_MARK = "arx-ssh-live"


def _pin_ssh_live(levels: set[int]) -> None:
    """Las sesiones SSH ya abiertas sobreviven al confinamiento de sshd. Las reglas de corte piden
    `ct direction original`, pero si conntrack tomó la conexión a mitad de camino (el módulo cargó tarde,
    con las sesiones ya en pie) la dirección la fija el primer paquete visto — si fue uno del servidor,
    sus paquetes casan con «original» y la sesión muere (2 expulsiones reales en la prueba F2). Lo que
    sale del puerto de escucha de sshd son siempre respuestas de sesiones entrantes: pasa, confinado o
    no. Nadie inicia conexiones DESDE ese puerto (lo tiene sshd en escucha), así que la excepción no abre
    salida al servicio confinado: su tráfico nuevo usa puertos efímeros y sigue cayendo."""
    try:
        listing = subprocess.run(["nft", "list", "chain", "inet", "arx", "output"],
                                 capture_output=True, text=True, timeout=15).stdout or ""
    except (OSError, subprocess.TimeoutExpired):
        return
    ports = "{ " + ", ".join(str(p) for p in sorted(ssh_ports())) + " }"
    for level in sorted(levels):
        set_name = _CONFINE_SETS.get(level)
        if not set_name or f"{_SSH_LIVE_MARK}-{level}" in listing:
            continue
        r = subprocess.run(["nft", "insert", "rule", "inet", "arx", "output", "tcp", "sport", ports,
                            "socket", "cgroupv2", "level", str(level), f"@{set_name}", "accept",
                            "comment", f"{_SSH_LIVE_MARK}-{level}"], capture_output=True, text=True, timeout=15)
        if r.returncode != 0:  # un nft viejo sin `comment`: la regla importa más que su etiqueta
            subprocess.run(["nft", "insert", "rule", "inet", "arx", "output", "tcp", "sport", ports,
                            "socket", "cgroupv2", "level", str(level), f"@{set_name}", "accept"],
                           capture_output=True, text=True, timeout=15)


def _unpin_ssh_live() -> None:
    """Fuera la excepción de sesiones vivas (ya no queda ssh confinado)."""
    try:
        out = subprocess.run(["nft", "-a", "list", "chain", "inet", "arx", "output"],
                             capture_output=True, text=True, timeout=15).stdout or ""
    except (OSError, subprocess.TimeoutExpired):
        return
    for line in out.splitlines():
        if _SSH_LIVE_MARK not in line:
            continue
        m = re.search(r"handle (\d+)", line)
        if m:
            subprocess.run(["nft", "delete", "rule", "inet", "arx", "output", "handle", m.group(1)],
                           capture_output=True, text=True, timeout=15)


# ── ssh: sin red de salida, salvo lo que necesita para autenticar (A#1) ─────────
_SSH_UNIT_RE = re.compile(r"^sshd?\.service$")
_ALLOW_DROPIN = "91-arx-confallow.conf"
_AUTH_FILES = {  # (fichero, regex de la línea, puerto por defecto, protocolos)
    "/etc/krb5.conf": (r"^\s*(?:kdc|master_kdc)\s*=\s*(\S+)", 88, ("udp", "tcp")),
    "/etc/ldap/ldap.conf": (r"^\s*URI\s+(.+)$", 389, ("tcp",)),
    "/etc/ldap.conf": (r"^\s*uri\s+(.+)$", 389, ("tcp",)),
    "/etc/nslcd.conf": (r"^\s*uri\s+(.+)$", 389, ("tcp",)),
    "/etc/sssd/sssd.conf": (r"^\s*ldap_(?:backup_)?uri\s*=\s*(.+)$", 389, ("tcp",)),
    "/etc/pam_radius_auth.conf": (r"^\s*([^#\s]+)\s+\S+", 1812, ("udp",)),
    "/etc/raddb/server": (r"^\s*([^#\s]+)\s+\S+", 1812, ("udp",)),
}


def _resolve(host: str) -> list[str]:
    import concurrent.futures
    import socket
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    try:  # getaddrinfo no tiene límite de tiempo: que un DNS lento no frene la contención
        infos = pool.submit(socket.getaddrinfo, host, None).result(timeout=3)
    except Exception:
        return []
    finally:
        pool.shutdown(wait=False)
    return sorted({i[4][0] for i in infos})


def _read_text(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read(65536)
    except OSError:
        return ""


def auth_backends(read=_read_text, resolve=None) -> list[tuple[str, str, int]]:
    """(protocolo, IP, puerto) que sshd necesita para seguir autenticando: DNS y los servidores de
    Kerberos, LDAP o RADIUS de la configuración. Con sssd o nslcd los usa su propio servicio, no sshd:
    sobran, pero no cuestan nada."""
    out, resolve = set(), resolve or _resolve
    resolv = read("/etc/resolv.conf")
    for ip in re.findall(r"^\s*nameserver\s+(\S+)", resolv, re.M) + ["127.0.0.53"]:
        out |= {("udp", ip, 53), ("tcp", ip, 53)}
    for path, (pattern, default, protos) in _AUTH_FILES.items():
        for value in re.findall(pattern, read(path), re.M | re.I):
            for item in value.split():
                m = re.match(r"^(?:(ldaps?)://)?\[?([A-Za-z0-9.:_-]+?)\]?(?::(\d+))?/?$", item.strip(",;"))
                if not m:
                    continue
                port = int(m.group(3)) if m.group(3) else (636 if m.group(1) == "ldaps" else default)
                for ip in resolve(m.group(2)):
                    out |= {(p, ip, port) for p in protos}
    return sorted(x for x in out if 0 < x[2] < 65536)


_SSH_TEMPLATES = ("sshd", "ssh")
_UNIT_DIRS = ("/etc/systemd/system", "/run/systemd/generator", "/run/systemd/generator.late", "/usr/lib/systemd/system",
              "/lib/systemd/system")


def _ssh_templates() -> list[str]:
    """Las plantillas de sshd por conexión de este host (socket con Accept=yes; el generador de ssh de systemd)."""
    return [t for t in _SSH_TEMPLATES if os.path.isdir(f"/sys/fs/cgroup/system.slice/system-{t}.slice")
            or any(os.path.exists(os.path.join(d, f"{t}@.service")) for d in _UNIT_DIRS)]


def _confine_ssh_instances(allow: list) -> list[dict]:
    """Las conexiones por instancia (sshd@….service) viven en su slice, fuera de ssh.service: el slice entero
    queda sin salida salvo las excepciones. Lo recarga cada instancia al arrancar (ExecStartPre), así que
    vale aunque el slice desaparezca y vuelva, en cualquier versión de systemd."""
    done = []
    nft = shutil.which("nft") or "/usr/sbin/nft"
    for t in _ssh_templates():
        path, set_name = f"system.slice/system-{t}.slice", _CONFINE_SETS[2]
        if allow and not _ensure_allow_sets(2):
            continue
        lines = [f"ExecStartPre=-{nft} add element inet arx {name} '{{ {elements} }}'"
                 for name, elements in _allow_elements(path, allow).items()]
        lines.append(f"ExecStartPre=-{nft} add element inet arx {set_name} '{{ \"{path}\" }}'")
        d = os.path.join(_SYSTEMD_DIR, f"{t}@.service.d")
        try:
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, _ALLOW_DROPIN), "w", encoding="utf-8") as f:
                f.write("# Arx: connections without outbound network, except what they need to authenticate.\n"
                        "[Service]\n" + "\n".join(lines) + "\n")
        except OSError:
            continue
        for name, elements in _allow_elements(path, allow).items():  # ya, si el slice existe
            subprocess.run(["nft", "add", "element", "inet", "arx", name, f"{{ {elements} }}"], capture_output=True,
                           text=True, timeout=15)
        _nft_cgroup("add", set_name, path)
        done.append({"template": t, "path": path, "set": set_name, "allow": allow})
    if done:
        subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=30)
    return done


def _release_ssh_instances(entries) -> list[str]:
    done = []
    for e in entries if isinstance(entries, list) else []:
        t = e.get("template") if isinstance(e, dict) else None
        if t not in _SSH_TEMPLATES:
            continue
        path = f"system.slice/system-{t}.slice"
        _nft_cgroup("delete", _CONFINE_SETS[2], path)
        for name, elements in _allow_elements(path, _valid_allow(e.get("allow"))).items():
            subprocess.run(["nft", "delete", "element", "inet", "arx", name, f"{{ {elements} }}"], capture_output=True,
                           text=True, timeout=15)
        try:
            os.unlink(os.path.join(_SYSTEMD_DIR, f"{t}@.service.d", _ALLOW_DROPIN))
        except OSError:
            pass
        done.append(f"{t}@")
    if done:
        subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=30)
    return done


def _valid_allow(items) -> list:
    """Solo formas conocidas, venga de donde venga el estado: nunca texto libre a nft."""
    out = []
    for item in items if isinstance(items, list) else []:
        try:
            proto, ip, port = item
            ip = str(_strict_ip(ip))   # 03-H13: sin zona IPv6 (va a nft y a una línea ExecStartPre), canónica
            if proto in ("tcp", "udp") and isinstance(port, int) and not isinstance(port, bool) and 0 < port < 65536:
                out.append((proto, ip, port))
        except (TypeError, ValueError):
            continue
    return out


def _allow_set(level: int, fam: int) -> str:
    return f"confallow{level}v{fam}"


def _ensure_allow_sets(level: int) -> bool:
    """Sets de excepciones y su regla, ANTES del corte (se inserta al principio de la cadena)."""
    try:
        listing = subprocess.run(["nft", "-t", "list", "table", "inet", "arx"], capture_output=True, text=True,
                                 timeout=15).stdout or ""
    except (OSError, subprocess.TimeoutExpired):
        return False
    for fam, addr in ((4, "ip"), (6, "ip6")):
        name = _allow_set(level, fam)
        cmds = []
        if f"set {name} " not in listing:
            cmds.append(["nft", "add", "set", "inet", "arx", name, "{", "typeof", "socket", "cgroupv2", "level",
                         str(level), ".", "meta", "l4proto", ".", addr, "daddr", ".", "th", "dport;", "}"])
        if f"@{name}" not in _nft_chain(listing, "output"):
            cmds.append(["nft", "insert", "rule", "inet", "arx", "output", "ct", "direction", "original", "socket",
                         "cgroupv2", "level", str(level), ".", "meta", "l4proto", ".", addr, "daddr", ".", "th",
                         "dport", f"@{name}", "accept"])
        for argv in cmds:
            try:
                if subprocess.run(argv, capture_output=True, text=True, timeout=15).returncode != 0:
                    return False
            except (OSError, subprocess.TimeoutExpired):
                return False
    return True


def _allow_elements(path: str, allow: list) -> dict[str, str]:
    """{set: elementos nft} para las excepciones de un cgroup."""
    level = path.count("/") + 1
    by_set: dict[str, list[str]] = {}
    for proto, ip, port in allow:
        fam = ipaddress.ip_address(ip).version
        by_set.setdefault(_allow_set(level, fam), []).append(f'"{path}" . {proto} . {ip} . {int(port)}')
    return {name: ", ".join(items) for name, items in by_set.items()}


def _pin_allow(unit: str, path: str, allow: list) -> bool:
    """Carga las excepciones ahora y en cada arranque del servicio (su cgroup cambia al reiniciar)."""
    if not allow or not _ensure_allow_sets(path.count("/") + 1):
        return False
    nft = shutil.which("nft") or "/usr/sbin/nft"
    lines = []
    for name, elements in _allow_elements(path, allow).items():
        subprocess.run(["nft", "add", "element", "inet", "arx", name, f"{{ {elements} }}"], capture_output=True,
                       text=True, timeout=15)
        lines.append(f"ExecStartPre=-{nft} add element inet arx {name} '{{ {elements} }}'")
    d = os.path.join(_SYSTEMD_DIR, f"{unit}.d")
    try:
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, _ALLOW_DROPIN), "w", encoding="utf-8") as f:
            f.write("# Arx: what this service needs to keep authenticating while confined.\n[Service]\n"
                    + "\n".join(lines) + "\n")
    except OSError:
        return False
    subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=30)
    return True


def _unpin_allow(unit: str, path: str, allow: list) -> None:
    for name, elements in _allow_elements(path, allow).items():
        subprocess.run(["nft", "delete", "element", "inet", "arx", name, f"{{ {elements} }}"], capture_output=True,
                       text=True, timeout=15)
    try:
        os.unlink(os.path.join(_SYSTEMD_DIR, f"{unit}.d", _ALLOW_DROPIN))
    except OSError:
        return
    subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=30)


_SYSTEMD_CONTROL_DIR = "/etc/systemd/system.control"  # donde `systemctl set-property` deja NFTSet=


def _pinned_units() -> list[str]:
    """Servicios atados a un set de confinamiento de Arx, se sepa o no por qué (un estado perdido)."""
    found = set()
    for base, fnames in ((_SYSTEMD_CONTROL_DIR, None), (_SYSTEMD_DIR, (_CONFINE_DROPIN, _NFTSET_DROPIN))):
        try:
            dirs = [d for d in os.listdir(base) if d.endswith(".service.d")]
        except OSError:
            continue
        for d in dirs:
            names = list(fnames) if fnames else [n for n in os.listdir(os.path.join(base, d)) if n.endswith(".conf")]
            for n in names:
                try:
                    with open(os.path.join(base, d, n), encoding="utf-8", errors="replace") as f:
                        text = f.read(4096)
                except OSError:
                    continue
                if re.search(r"NFTSet=cgroup:inet:arx:confined\d|inet arx confined\d", text):
                    found.add(d[:-2])
    return sorted(u for u in found if re.match(r"^[A-Za-z0-9@_.:\\-]{1,200}\.service$", u))


def release_all_confinements() -> int:
    """Al desinstalar Arx: lo que confinó vuelve a tener red (lo decide quien lo desinstala) y ningún
    servicio queda atado a un set que ya nadie gestiona, ni que una reinstalación volvería a cerrar."""
    n = 0
    with config.locked():
        keep = []
        for b in _load_blocks():
            revert = b.get("revert")
            if isinstance(revert, dict) and revert.get("tool") == "confine":
                _release_confinement(revert)
                n += 1
            elif isinstance(revert, dict) and revert.get("tool") == "sigstop":
                # tercera ronda (O-N3): lo retenido, igual: sin Arx nadie lo soltaría (las celdas solo se descongelan
                # escribiendo a mano en cgroup.freeze, y parar la zona lo mata). Vuelve a su cgroup y sigue
                try:
                    _apply_revert(revert)
                except Exception as _err:  # noqa: BLE001 - una reversión que falla no puede dejar a medias la desinstalación
                    vitals.swallowed("response.release_all_confinements", _err)
                    pass
                n += 1
            else:
                keep.append(b)
        _save_blocks(keep)
    _stop_hold_area()   # y la zona, con su guardián
    for unit in _pinned_units():  # huérfanos: un estado borrado no puede dejar servicios sin red para siempre
        _unpin_confinement(unit)
        n += 1
    try:
        leftovers = [d for d in os.listdir(_SYSTEMD_DIR) if os.path.exists(os.path.join(_SYSTEMD_DIR, d, _ALLOW_DROPIN))]
    except OSError:
        leftovers = []
    for d in leftovers:
        os.unlink(os.path.join(_SYSTEMD_DIR, d, _ALLOW_DROPIN))
    if leftovers:
        try:
            subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            pass
    return n


HOLD_STOP_S = 20   # lo que se espera a que systemd pare la zona antes de matarla


def _stop_hold_area() -> None:
    """Para la zona de retención al desinstalar, sin colgarse nunca (lab systemd, release/0.1.2 con systemd 249).

    Una celda sin bloqueo que la nombre (un estado borrado o perdido: el lab lo vacía entre escenarios) seguía congelada:
    el SIGTERM de `systemctl stop` no llega a un proceso congelado, systemd esperaba su TimeoutStopSec (90 s) y el
    TimeoutExpired de los 30 s tumbaba `arx service uninstall`. Ahora, antes de parar: cada celda se descongela; lo que
    queda dentro (sin bloqueo no se sabe su origen) se termina por pidfd y nacimiento, como habría hecho parar la zona;
    las celdas vacías se quitan; y la parada tiene plazo: si no basta, `systemctl kill --signal=SIGKILL`. Un plazo
    vencido se dice, nunca lanza."""
    area = _confine_root() + _HOLD_UNIT
    base = f"{CGROUP_FS}/{area}"
    if not os.path.isdir(base):
        return
    try:
        cells = sorted(f"{area}/{d}" for d in os.listdir(base) if d.startswith("h-") and os.path.isdir(f"{base}/{d}"))
    except OSError:
        cells = []
    for cell in cells:
        _freeze_cgroup(cell, False)
    ended = []
    for cell in cells:
        for pid in _cell_procs(cell):
            b = procsig.birth_of(pid)
            proc = procsig.acquire(pid, birth=b) if isinstance(b, int) else None
            if proc is None:
                continue
            try:
                inside = (_cgroup_of(pid) or "") == cell or any(_task_cgroup(pid, t) == cell for t in _live_tasks(pid))
                if inside and proc.send(signal.SIGKILL):
                    ended.append(pid)
            finally:
                proc.close()
    deadline = time.monotonic() + 3
    for cell in cells:
        while _cell_procs(cell) and time.monotonic() < deadline:
            time.sleep(0.05)
        _drop_cell(cell)
    if ended:
        record({"kind": "hold_ended_orphan", "sev": "med", "detail": _HOLD_UNIT,
                "result": tr("{n} held process(es) with no block left (the state was lost or emptied): ended when "
                             "uninstalling, as stopping the holding area would have done", n=len(ended))})
    try:
        ok = subprocess.run(["systemctl", "stop", _HOLD_UNIT], capture_output=True,
                            timeout=HOLD_STOP_S).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        ok = False
    if not ok:
        for argv in (["systemctl", "kill", "--signal=SIGKILL", _HOLD_UNIT], ["systemctl", "stop", _HOLD_UNIT]):
            try:
                subprocess.run(argv, capture_output=True, timeout=10)
            except (OSError, subprocess.TimeoutExpired):
                pass
        record({"kind": "hold_area_stop_slow", "sev": "high", "detail": _HOLD_UNIT,
                "result": tr("the holding area did not stop within {s} s: everything in it was ended with SIGKILL",
                             s=HOLD_STOP_S)})
    try:
        subprocess.run(["systemctl", "reset-failed", _HOLD_UNIT], capture_output=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        pass


def _cell_procs(cell: str) -> list[int]:
    try:
        with open(f"{CGROUP_FS}/{cell}/cgroup.procs", encoding="ascii") as f:
            return [int(p) for p in f.read().split() if p.isdigit()]
    except OSError:
        return []


def _nft_setup_net() -> bool:
    """Los sets de redes enteras (prefijos: `interval` con `timeout`) y sus reglas. Aparte de _nft_setup: un nft o un
    kernel que no los admita no puede dejar al host sin el resto de la contención."""
    if not _nft_setup():
        return False
    listing = _table_listing()
    if listing is None:
        return False
    cmds = []
    if "set block_net4 " not in listing:
        cmds += [["nft", "add", "set", "inet", "arx", "block_net4",
                  "{", "type", "ipv4_addr;", "flags", "interval,timeout;", "}"],
                 ["nft", "add", "set", "inet", "arx", "block_net6",
                  "{", "type", "ipv6_addr;", "flags", "interval,timeout;", "}"]]
    for chain in ("input", "forward"):
        if "ip saddr @block_net4" not in _nft_chain(listing, chain):
            cmds += [["nft", "add", "rule", "inet", "arx", chain, "ip", "saddr", "@block_net4", "drop"],
                     ["nft", "add", "rule", "inet", "arx", chain, "ip6", "saddr", "@block_net6", "drop"]]
    return _run_nft_cmds(cmds)


def _nft_setup_scan() -> bool:
    """Revisión 0.1.2, 03-H2: el set de lo que SOLO tiene evidencia de SYN (un escaneo: SYN sueltos, que cualquiera
    manda con la IP de otro) y sus reglas, que solo cortan conexiones NUEVAS que llegan desde esa IP:

      · TCP: un SYN puro (sin ACK) en una conexión que conntrack ve nacer (`ct state new`). Los dos requisitos: un
        `ct state new` solo también casa con el primer paquete de un flujo que conntrack recoge a mitad de camino
        (nf_conntrack_tcp_loose=1, por defecto: un ACK tras un `conntrack -F` o con el módulo cargado tarde), y
        tirarlo mataría una sesión abierta; un SYN solo, sin `ct state new`, casaría con el SYN de una apertura
        simultánea en sentido de respuesta. Las respuestas a lo que inicia este servidor (SYN-ACK, datos) van en
        sentido de respuesta, nunca «new»: un SYN falsificado con la IP del DNS, de Telegram o del proveedor de IA ya
        no deja a Arx sin ellos.
      · Lo que no es TCP: solo lo «new» (lo que no responde a nada de este servidor); una respuesta de DNS o un ICMP
        de error de un flujo propio son «established»/«related» y pasan.

    Aparte de _nft_setup, como el de redes: un kernel o un nft que no lo acepten dejan el escaneo sin bloquear (con
    aviso), nunca al host sin el resto de la contención ni con un bloqueo pleno por SYN."""
    if not _nft_setup():
        return False
    listing = _table_listing()
    if listing is None:
        return False
    cmds = []
    if "set scan_block4 " not in listing:
        cmds += [["nft", "add", "set", "inet", "arx", "scan_block4", "{", "type", "ipv4_addr;", "flags", "timeout;",
                  "}"],
                 ["nft", "add", "set", "inet", "arx", "scan_block6", "{", "type", "ipv6_addr;", "flags", "timeout;",
                  "}"]]
    for name in ("pub_ports", "pub_udp"):   # 0.1.2 · lim-red (L2-9, revisión #11): lo nuevo hacia lo público pasa
        if f"set {name} " not in listing:
            cmds.append(["nft", "add", "set", "inet", "arx", name, "{", "type", "inet_service;", "}"])
            _public_synced.update(ports=None)
    for chain in ("input", "forward"):
        text = _nft_chain(listing, chain)
        if "@scan_block4" in text and "@pub_udp" not in text:
            # las reglas de antes (sin el paso a lo público, o con `tcp dport`, que tras el DNAT de Docker ya es el
            # puerto del contenedor), fuera por su handle
            try:
                handled = subprocess.run(["nft", "-a", "-t", "list", "chain", "inet", "arx", chain],
                                         capture_output=True, text=True, timeout=15).stdout or ""
            except (OSError, subprocess.TimeoutExpired):
                handled = ""
            for line in (handled or listing).splitlines():
                m = re.search(r"# handle (\d+)\s*$", line)
                if m and "@scan_block" in line:
                    cmds.append(["nft", "delete", "rule", "inet", "arx", chain, "handle", m.group(1)])
            text = ""
        if "@scan_block4" not in text:
            for fam, sset in (("ip", "scan_block4"), ("ip6", "scan_block6")):
                cmds += [["nft", "add", "rule", "inet", "arx", chain, fam, "saddr", f"@{sset}", "meta", "l4proto",
                          "tcp", "ct", "original", "proto-dst", "!=", "@pub_ports", "tcp", "flags", "&", "(", "syn", "|",
                          "ack", ")", "==", "syn", "ct", "state", "new", "drop"],
                         ["nft", "add", "rule", "inet", "arx", chain, fam, "saddr", f"@{sset}", "meta", "l4proto",
                          "udp", "ct", "original", "proto-dst", "!=", "@pub_udp", "ct", "state", "new", "drop"],
                         ["nft", "add", "rule", "inet", "arx", chain, fam, "saddr", f"@{sset}", "meta", "l4proto",
                          "!=", "{", "tcp,", "udp", "}", "ct", "state", "new", "drop"]]
    if not _run_nft_cmds(cmds):
        return False
    if cmds:   # revisión #11: los puertos públicos en el set ya, no en el barrido siguiente (el set nace vacío)
        try:
            sync_public_ports(config.load_config())
        except Exception as _err:  # noqa: BLE001 - sin los puertos, el corte sigue siendo solo de lo nuevo
            vitals.swallowed("response._nft_setup_scan", _err)
            pass
    return True


def _scan_block(finding: dict, ip: str, fam: int, ttl_min: int) -> tuple[str, dict | None]:
    """03-H2: un escaneo (solo SYN) se frena en su set: conexiones nuevas desde esa IP, nada más. Sin el set (un kernel
    sin conntrack, un nft viejo), no se bloquea: un bloqueo pleno por SYN es lo que deja a otro elegir a quién cortas."""
    cur = _already_blocked(ip, ttl_min, tools=("nft_ip", "ufw_ip", "nft_scan"))
    if cur is not None:
        return (tr("IP {ip} was already blocked with no time limit", ip=ip) if cur == "forever" else
                tr("IP {ip} was already blocked until {v} UTC", ip=ip, v=cur.strftime("%Y-%m-%d %H:%M"))), \
            {"tool": "nft_scan", "ip": ip, "existing": True}
    if not _nft_setup_scan():
        return tr("the scan set could not be prepared in nftables: {ip} is not blocked (a scan is only SYNs, and "
                  "anyone can forge them with another's address)", ip=ip), None
    revert = {"tool": "nft_scan", "ip": ip}
    with _write_ahead(finding, revert, ttl_min) as w:   # 03-H8
        ttl_min = w.ttl_min
        r = _nft_put_rv(revert, ttl_min)
        if r.returncode != 0:
            return tr("nft failed to block the IP ({v})", v=r.stderr.strip()[:48]), None
        w.commit()
    return tr("IP {ip}: new connections from it to ports that are not public dropped in nftables for {n} min (a scan "
              "is made of SYNs anyone can forge: its public services, replies to this server's own traffic and "
              "connections already open are never cut)", ip=ip, n=ttl_min) + w.note, revert


def _nft_setup_confine() -> bool:
    """Sets y reglas del confinamiento. Aparte de _nft_setup: un kernel o un nft sin `socket
    cgroupv2` no debe dejar al host sin el resto de la contención."""
    if not _nft_setup():
        return False
    listing = _table_listing()
    if listing is None:
        return False
    cmds = []
    for level, name in _CONFINE_SETS.items():
        if f"set {name} " not in listing:
            cmds.append(["nft", "add", "set", "inet", "arx", name,
                         "{", "typeof", "socket", "cgroupv2", "level", f"{level};", "}"])
        if f"@{name}" not in _nft_chain(listing, "output"):
            cmds += [["nft", "add", "rule", "inet", "arx", "output", "meta", "oifname", "!=", "lo",
                      "ct", "direction", "original", "socket", "cgroupv2", "level", str(level),
                      f"@{name}", "drop"],
                     ["nft", "add", "rule", "inet", "arx", "output", "ct", "direction", "original",
                      "socket", "cgroupv2", "level", str(level), f"@{name}", "meta", "l4proto",
                      "{", "tcp,", "udp", "}", "th", "dport", "53", "drop"]]
    return _run_nft_cmds(cmds)


def _can_confine() -> bool:
    return (_is_linux_root() and _nft_available() and bool(shutil.which("busctl"))
            and os.path.exists("/sys/fs/cgroup/cgroup.controllers") and _nft_setup_confine())


def _cgroup_of(pid: int) -> str | None:
    try:
        for line in open(f"/proc/{pid}/cgroup", encoding="utf-8"):
            if line.startswith("0::"):
                return line.strip()[3:].strip("/")
    except OSError:
        return None
    return None


def _nft_cgroup(action: str, set_name: str, path: str) -> bool:
    if set_name not in _CONFINE_SETS.values() or not _CGROUP_PATH_RE.match(path) or ".." in path:
        return False
    try:
        return subprocess.run(["nft", action, "element", "inet", "arx", set_name, f'{{ "{path}" }}'],
                              capture_output=True, text=True, timeout=15).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _confine_pid(pid: int) -> dict | None:
    """Confina el servicio de `pid`, o a `pid` en un scope propio. Lo hecho, o None."""
    from arx.modules import provenance  # perezoso: provenance importa este módulo

    if _in_container(pid):
        return None  # W2: nunca se confina por su unidad ni se saca de su contenedor
    unit = provenance.unit_of(pid)
    if unit:
        path, name = unit
        set_name = _CONFINE_SETS.get(path.count("/") + 1)
        if not set_name or _PROTECTED_UNITS.match(name) or not provenance._UNIT_RE.match(name):
            return None
        if not _nft_cgroup("add", set_name, path):
            return None
        _pin_confinement(name, path, set_name)
        return {"unit": name, "path": path, "set": set_name}
    return _adopt_into_scope(pid)


def _in_container(pid) -> bool:
    from arx.modules import containers  # perezoso
    return isinstance(pid, int) and containers.of_process(pid) is not None


def _move_to_scope(pid: int, also: list[int] | None = None) -> dict | None:
    """Mueve el proceso (y `also`, su familia) a un scope propio, `arxconfine-<pid>.scope` bajo arxconfine.slice:
    {"scope", "path", "pid"}, o None (en un contenedor, sin systemd, o no se movió)."""
    scope = f"arxconfine-{pid}.scope"
    pids = [pid] + [p for p in also or [] if isinstance(p, int) and p > 1 and p != pid]
    if any(_in_container(p) for p in pids):
        # W2: sacar un proceso de su contenedor lo libraría de los límites de memoria y procesos del contenedor y
        # rompería el runtime. Quien llama suspende en su lugar; el contenedor entero se contiene aparte.
        return None
    try:
        r = subprocess.run(["busctl", "call", "org.freedesktop.systemd1", "/org/freedesktop/systemd1",
                            "org.freedesktop.systemd1.Manager", "StartTransientUnit",
                            "ssa(sv)a(sa(sv))", scope, "fail", "2", "PIDs", "au", str(len(pids)), *map(str, pids),
                            "Slice", "s", _CONFINE_SLICE, "0"],
                           capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    path = _confine_root() + scope
    for _ in range(20):  # systemd mueve el proceso en segundo plano
        if _cgroup_of(pid) == path:
            break
        time.sleep(0.1)
    else:
        return None
    return {"scope": scope, "path": path, "pid": pid}


def _confine_root() -> str:
    """«<raíz de cgroups del sistema>/arxconfine.slice/»: donde viven los scopes de Arx."""
    from arx.modules import provenance as prov
    root = prov.system_root()
    return f"{root}/{_CONFINE_SLICE}/" if root else f"{_CONFINE_SLICE}/"


def _adopt_into_scope(pid: int, also: list[int] | None = None) -> dict | None:
    """Mueve el proceso (y `also`, su familia) a un scope propio y lo deja sin red: solo ellos, no su servicio."""
    sc = _move_to_scope(pid, also)
    if sc is None:
        return None
    set_name = _CONFINE_SETS.get(sc["path"].count("/") + 1)
    if not set_name or not _nft_cgroup("add", set_name, sc["path"]):
        return None
    return {"scope": sc["scope"], "path": sc["path"], "set": set_name, "pid": pid}


def _already_confined(pid: int, revert: dict) -> bool:
    cg = _cgroup_of(pid) or ""
    return f"{_CONFINE_SLICE}/" in f"/{cg}" or any(
        cg == u.get("path") or cg.startswith(str(u.get("path")) + "/") for u in revert.get("units") or [])


def boot_restore() -> str:
    """Al arrancar, antes de que haya red: lo contenido vuelve al kernel (`arx service restore`)."""
    if not (_is_linux_root() and _nft_available()):
        return tr("requires Linux + root with nftables")
    if not _nft_setup():
        return tr("nftables present but the arx table could not be prepared")
    can_confine = _nft_setup_confine()  # el set debe existir cuando systemd arranque a los confinados
    try:   # 0.1.2: la regla del vigía del DNS (arx-dnsearly), antes de que arranque él y antes que la red
        from arx.modules import dnsearly
        dnsearly.ensure_rules()
    except Exception as _err:  # noqa: BLE001 - el arranque nunca se para por esto
        vitals.swallowed("response.boot_restore", _err)
        pass
    try:   # rc10: «solo módulos firmados» antes de que arranquen los servicios (se pierde en cada reinicio)
        from arx.modules import modguard
        modguard.apply_signed(config.load_config())
    except Exception as _err:  # noqa: BLE001 - el arranque nunca se para por esto
        vitals.swallowed("response.boot_restore", _err)
        pass
    reset = restore_kernel_blocks()
    confined = _restore_confinements() if can_confine else 0
    msg = tr("containment back in the kernel: {blocks} · confinements: {confined}",
             blocks=(reset or {}).get("detail") or tr("nothing was missing"), confined=confined)
    record({"kind": "boot_restore", "detail": msg})
    return msg


def _confine_plan(pids: list[int]) -> dict:
    """03-H8: lo que `_confine_pid` haría con estos procesos, sin hacerlo (la intención que se anota antes): la unidad
    de cada uno o su scope propio. Un confinamiento de unidad sobrevive a los reinicios (NFTSet= o un drop-in en
    /etc/systemd): sin su registro, ese servicio se quedaría sin red para siempre sin que Arx lo supiera."""
    from arx.modules import provenance  # perezoso: provenance importa este módulo
    plan = {"tool": "confine", "exe": None, "units": [], "scopes": []}
    # revisión independiente: lo que ya confina OTRO bloqueo no entra en el plan (si se adoptara y se deshiciera, se
    # llevaría por delante el confinamiento del otro)
    taken = {str(e.get("path")) for b in _load_blocks() if isinstance(b, dict) and not b.get("intent")
             and isinstance(b.get("revert"), dict) and b["revert"].get("tool") == "confine"
             for e in (b["revert"].get("units") or []) + (b["revert"].get("scopes") or []) if isinstance(e, dict)}
    for pid in pids:
        if _in_container(pid) or _already_confined(pid, {}):
            continue
        unit = provenance.unit_of(pid)
        if unit:
            path, name = unit
            set_name = _CONFINE_SETS.get(path.count("/") + 1)
            if set_name and not _PROTECTED_UNITS.match(name) and provenance._UNIT_RE.match(name) \
                    and path not in taken and not any(u["unit"] == name for u in plan["units"]):
                plan["units"].append({"unit": name, "path": path, "set": set_name})
            continue
        path = _confine_root() + f"arxconfine-{pid}.scope"
        if (set_name := _CONFINE_SETS.get(path.count("/") + 1)):
            plan["scopes"].append({"scope": f"arxconfine-{pid}.scope", "path": path, "set": set_name, "pid": pid})
    return plan


def _confine(exe: str, pids: list[int], finding: dict) -> tuple[str, dict | None, list[int]]:
    """Confina lo que puede. Devuelve (estado, revert, pids que NO se pudieron confinar)."""
    revert = {"tool": "confine", "exe": exe, "units": [], "scopes": []}
    left = []
    with _write_ahead(finding, {**_confine_plan(pids), "exe": exe}, None) as w:   # 03-H8: anotado antes
        if not w.ok:
            return w.refusal, None, []
        for pid in pids:
            if _already_confined(pid, revert):
                continue
            done = _confine_pid(pid)
            if done:
                revert["units" if "unit" in done else "scopes"].append(done)
            else:
                left.append(pid)
        if not (revert["units"] or revert["scopes"]):
            return "", None, left
        w.commit(revert)
    what = [u["unit"] for u in revert["units"]] + [f"pid {s['pid']}" for s in revert["scopes"]]
    return (tr("confined without outbound network: {what}. It keeps running; it does not expire, "
               "you decide", what=", ".join(what))), revert, left


def _release_confinement(revert: dict) -> str:
    done = []
    freed_ssh = False
    for u in revert.get("units") or []:
        name = str(u.get("unit", ""))
        if not re.match(r"^[A-Za-z0-9@_.:\\-]{1,200}\.service$", name):
            continue
        _nft_cgroup("delete", str(u.get("set")), str(u.get("path", "")))
        _unpin_confinement(name)
        if isinstance(u.get("allow"), list):
            _unpin_allow(name, str(u.get("path", "")), _valid_allow(u["allow"]))
        freed_ssh = freed_ssh or bool(_SSH_UNIT_RE.match(name))
        done.append(name)
    for sc in revert.get("scopes") or []:
        _nft_cgroup("delete", str(sc.get("set")), str(sc.get("path", "")))
        done.append(f"pid {sc.get('pid')}")
    freed_ssh = freed_ssh or bool(revert.get("templates"))
    done += _release_ssh_instances(revert.get("templates"))
    if freed_ssh:  # si otro bloqueo sigue teniendo ssh confinado, el próximo barrido la repone
        _unpin_ssh_live()
    _brake_thaw(revert.get("stopped") or [])   # fuera del freno del núcleo antes de reanudar nada
    for path in revert.get("frozen_cgroups") or []:  # primero descongelar el scope, luego SIGCONT
        if isinstance(path, str):
            _freeze_cgroup(path, False)
    exe = revert.get("exe")
    exes = revert.get("stopped_exes") if isinstance(revert.get("stopped_exes"), dict) else {}
    for pid in revert.get("stopped") or []:
        mine = exes.get(str(pid), exe)  # cada miembro de la familia, con su propio programa
        # anti reutilización de PID: solo si sigue siendo el mismo programa, y por pidfd
        if isinstance(pid, int) and pid > 1 and isinstance(mine, str) and _signal(pid, signal.SIGCONT, exe=mine):
            done.append(f"pid {pid}")
    return tr("network restored to: {what}", what=", ".join(done) or "—")


def _brake_thaw(pids) -> None:
    """Lo que Arx reanuda tampoco queda frenado en el núcleo (rc9, kbrake): lo suelta el gate en un par de segundos."""
    try:
        from arx.modules import kbrake
        kbrake.request_thaw(list(pids or []))
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response._brake_thaw", _err)
        pass


# Revisión de seguridad de la fase 1: un programa compartido (una shell, un intérprete, un demonio del sistema) nunca
# se contiene «entero». Un usuario sin privilegios lanzaba `bash -c '…' xmrig` y la contención se extendía a todas las
# bash del host (las de root también); un contenedor llamaba /usr/sbin/sshd a su binario y se paraba el sshd del host.
_SHARED_EXE_RE = re.compile(r"^(?:(?:ba|da|z|k|c|tc|fi|a|mk|yash|r)?sh|busybox|toybox|python[\d.]*|pypy[\d.]*|"
                            r"perl[\d.]*|ruby[\d.]*|php[\w.-]*|node(?:js)?|deno|bun|java|lua[\d.]*|tclsh[\d.]*|"
                            r"awk|gawk|mawk|sudo|su|env|nohup|setsid|timeout|xargs|sleep|stdbuf|nice|ionice|"
                            r"systemd[\w-]*|containerd[\w-]*|runc|crun|conmon|dockerd|docker[\w-]*|kubelet|"
                            r"sshd(?:-session|-auth)?|auditd|rsyslogd|cron|crond|dbus-[\w-]+)$")


def shared_exe(exe: str) -> bool:
    """¿Un programa que usan todos (una shell, un intérprete, un demonio del sistema)? Por su nombre Y porque lo puso root
    donde solo root escribe (procid.shared: dueño root, su ruta real, sin FUSE ni sitios de usuario; revisión 0.1.2,
    03-H1, y regresión de 03-H12 en contención-acciones): un dropper en /tmp/.x/bash, /dev/shm/sleep, /tmp/.x/node o
    ~/.cache/python3 no se comparte con nadie, así que se copia como evidencia, va a la cuarentena y la contención alcanza
    a todos sus procesos. Los nombres: la lista amplia de contención-acciones (_SHARED_EXE_RE), los demonios protegidos
    (procid.DAEMON_NAMES) y los intérpretes de Python (procid.INTERPRETER_RE). Fusión de las dos pistas."""
    return procid.shared(exe, lambda base: base in procid.DAEMON_NAMES or bool(_SHARED_EXE_RE.match(base))
                         or bool(procid.INTERPRETER_RE.match(base)))


def _extend_containment(blk: dict) -> int:
    """Un proceso nuevo del mismo programa (cron, un reinicio) no se escapa de lo ya decidido. Nunca un programa
    compartido ni nada del propio Arx: lo que se decidió fue sobre UN programa soltado, no sobre /bin/bash."""
    revert = blk.get("revert") if isinstance(blk.get("revert"), dict) else {}
    exe, tool = revert.get("exe"), revert.get("tool")
    if tool not in ("sigstop", "confine") or not isinstance(exe, str) or revert.get("pid_only") \
            or not _is_linux_root() or shared_exe(exe):
        return 0
    from arx.modules import baseline  # perezoso: baseline importa response (gancho de sellado)
    if tool == "sigstop" and exe.startswith(baseline._SYSTEM_DIRS):
        return 0   # 03-H12: los procesos nuevos de un programa del sistema no se suspenden «por ser ese programa»
    births: dict = {}
    pids = [p for p in _pids_for_exe(exe, births) if p > 1 and p != os.getpid() and not _is_own_process(p)]
    new = []
    if tool == "sigstop":
        for pid in pids:
            if pid in (revert.get("pids") or []):
                continue
            if _signal(pid, signal.SIGSTOP, **_identity_of(exe, births, pid)):
                new.append(pid)
        revert["pids"] = list(revert.get("pids") or []) + new
        if _births_json(births, new):  # su SIGCONT, por nacimiento
            revert["births"] = {**(revert.get("births") or {}), **_births_json(births, new)}
        if new and blk.get("hold"):   # 03-H10: lo retenido, retenido de verdad también para los nuevos (su celda)
            part = {**revert, "pids": new, "frozen": [], "origins": {}}
            if _freeze_held(part):
                revert["frozen"] = list(dict.fromkeys([*(revert.get("frozen") or []), *part["frozen"]]))
                revert["origins"] = {**(revert.get("origins") or {}), **part["origins"]}
                revert["births"] = {**(revert.get("births") or {}), **(part.get("births") or {})}
                revert["pids"] = list(dict.fromkeys([*(revert.get("pids") or []), *part["pids"]]))
    else:
        for pid in pids:
            if _already_confined(pid, revert) or pid in (revert.get("stopped") or []):
                continue
            done = _confine_pid(pid)
            if done:
                revert["units" if "unit" in done else "scopes"].append(done)
                new.append(pid)
                continue
            # no se pudo confinar: suspendido hasta que decidas, nunca libre y con red
            if not _signal(pid, signal.SIGSTOP, **_identity_of(exe, births, pid)):
                continue
            revert["stopped"] = list(revert.get("stopped") or []) + [pid]
            new.append(pid)
    if new:
        with config.locked():   # 03-H7
            _save_blocks([{**b, "revert": revert} if b.get("fp") == blk.get("fp") else b
                          for b in _load_blocks()])
        record({"kind": "containment_extended", "detail": blk.get("detail"), "result": new})
    return len(new)


def _restore_confinements(report: dict | None = None) -> int:
    """Tras un reinicio o un `flush`, los confinamientos vuelven: no caducan. En `report["failed"]` cuenta lo que no
    se pudo comprobar o reponer (entonces no se da el estado por bueno)."""
    restored = 0
    report = report if report is not None else {}
    report.setdefault("failed", 0)
    asked: set = set()  # varios bloqueos pueden recordar el mismo confinamiento: una pregunta a nft por cada uno
    for b in _load_blocks():
        revert = b.get("revert")
        if not (isinstance(revert, dict) and revert.get("tool") == "confine") or b.get("intent"):
            continue   # 03-H8: lo que aún es una intención lo decide quien la anotó o reconcile_intents
        for entry in (revert.get("units") or []) + (revert.get("scopes") or []):
            path, set_name = str(entry.get("path", "")), str(entry.get("set", ""))
            if (path, set_name) in asked or set_name not in _CONFINE_SETS.values() \
                    or not _CGROUP_PATH_RE.match(path) or ".." in path:
                continue   # 03-H13: lo que va a nft, validado también al reponer (el registro se puede editar)
            asked.add((path, set_name))
            if not os.path.isdir(f"/sys/fs/cgroup/{path}"):
                continue  # el servicio está parado o el proceso ya no existe
            try:
                there = subprocess.run(["nft", "get", "element", "inet", "arx", set_name,
                                        f'{{ "{path}" }}'], capture_output=True, timeout=15).returncode == 0
            except (OSError, subprocess.TimeoutExpired):
                report["failed"] += 1
                continue
            if not there and not _nft_cgroup("add", set_name, path):
                report["failed"] += 1
            elif not there:
                restored += 1
                if entry.get("unit"):
                    _pin_confinement(str(entry["unit"]), path, set_name)
                if entry.get("unit") and isinstance(entry.get("allow"), list):
                    _pin_allow(str(entry["unit"]), path, _valid_allow(entry["allow"]))
        for e in revert.get("templates") or []:  # las conexiones por instancia: el slice, si ya existe
            if isinstance(e, dict) and e.get("template") in _SSH_TEMPLATES and os.path.isdir(
                    f"/sys/fs/cgroup/system.slice/system-{e['template']}.slice"):
                path = f"system.slice/system-{e['template']}.slice"
                for name, elements in _allow_elements(path, _valid_allow(e.get("allow"))).items():
                    subprocess.run(["nft", "add", "element", "inet", "arx", name, f"{{ {elements} }}"],
                                   capture_output=True, text=True, timeout=15)
                if _nft_cgroup("add", _CONFINE_SETS[2], path):
                    restored += 1
    live = set()
    for b in _load_blocks():  # con ssh confinado, la excepción de sesiones vivas vuelve también
        r = b.get("revert")
        if not (isinstance(r, dict) and r.get("tool") == "confine"):
            continue
        if any(_SSH_UNIT_RE.match(str(u.get("unit", ""))) for u in r.get("units") or []):
            live.add(str(next(iter(r.get("units") or []), {}).get("path", "")).count("/") + 1)
        if r.get("templates"):
            live.add(2)
    if live:
        _pin_ssh_live(live)
    return restored


def _confined_already(set_name: str, cgroup: str) -> bool:
    """¿Este cgroup ya está en el set? La re-aplicación (drop-in, set-property, daemon-reload de nuevo)
    no aporta nada y cada una fue una sacudida para las sesiones vivas (B43)."""
    try:
        return subprocess.run(["nft", "get", "element", "inet", "arx", set_name, f'{{ "{cgroup}" }}'],
                              capture_output=True, timeout=15).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _confine_unit(unit: str, cgroup: str, finding: dict) -> tuple[str, dict | None]:
    """Confina un servicio entero por su cgroup: lo que arranque dentro, también un intérprete compartido
    (sh, python), queda sin red, y solo eso. Si no está corriendo, `NFTSet=` lo confina al arrancar."""
    from arx.modules import provenance  # perezoso: provenance importa este módulo
    if not (provenance._UNIT_RE.match(unit) and _CGROUP_PATH_RE.match(cgroup)
            and cgroup.rsplit("/", 1)[-1] == unit):
        return tr("invalid service: nothing confined"), None
    set_name = _CONFINE_SETS.get(cgroup.count("/") + 1)
    if not set_name or not _can_confine():
        return tr("confinement is not possible on this host: decide yourself (arx accept, or stop {unit})",
                  unit=unit), None
    is_ssh = bool(_SSH_UNIT_RE.match(unit))
    if _confined_already(set_name, cgroup):
        # Ya confinado: solo se registra este hallazgo (para que también sea liberable); ni drop-ins,
        # ni set-property, ni daemon-reload otra vez.
        revert = {"tool": "confine", "exe": None, "units": [{"unit": unit, "path": cgroup, "set": set_name}],
                  "scopes": []}
        register_block(finding, revert, ttl_min=None)
        return tr("{unit} was already confined; nothing re-applied", unit=unit), revert
    entry = {"unit": unit, "path": cgroup, "set": set_name}
    if is_ssh:  # sin salida, pero con DNS y sus servidores de autenticación; la entrada, intacta
        entry["allow"] = [list(x) for x in auth_backends()]
    plan = {"tool": "confine", "exe": None, "units": [entry], "scopes": []}
    if is_ssh:   # lo que _confine_ssh_instances tocaría (sus drop-ins sobreviven a un reinicio)
        plan["templates"] = [{"template": t, "path": f"system.slice/system-{t}.slice", "set": _CONFINE_SETS[2],
                              "allow": entry["allow"]} for t in _ssh_templates()]
    with _write_ahead(finding, plan, None) as w:   # 03-H8: anotado antes de los drop-ins y del set
        if not w.ok:
            return w.refusal, None
        if is_ssh:
            if not _pin_allow(unit, cgroup, _valid_allow(entry["allow"])):
                return tr("could not prepare what {unit} needs to keep authenticating: not confined", unit=unit), None
            _pin_ssh_live({cgroup.count("/") + 1, 2})  # antes de cerrar: las sesiones abiertas no se cortan
        _nft_cgroup("add", set_name, cgroup)
        _pin_confinement(unit, cgroup, set_name)
        revert = {"tool": "confine", "exe": None, "units": [entry], "scopes": []}
        what = unit
        if is_ssh:  # y las conexiones por instancia, si las hay
            revert["templates"] = _confine_ssh_instances(_valid_allow(entry["allow"]))
            what += "".join(f", {t['template']}@" for t in revert["templates"])
        w.commit(revert)
    note = tr("; your open SSH sessions keep working") if is_ssh else ""
    return tr("confined without outbound network: {what}. It keeps running; it does not expire, "
              "you decide{note}", what=what, note=note), revert


# ── retener de verdad (revisión 0.1.2, 03-H10) ──────────────────────────────────────────────────────────────────
# Una suspensión retenida era un SIGSTOP: la misma cuenta lo deshacía con `kill -CONT` cuando quisiera, y Arx solo lo
# volvía a parar en el barrido siguiente una vez retenido (antes de la hora, nunca). Ahora lo retenido (señales claras
# de daño: lo que corre desde memoria, un minero, un `ptrace`, una reverse shell, una herramienta de intrusión, un
# dropper señalado) pasa a una celda congelada de Arx: el congelador de cgroup v2 no lo despierta ninguna señal salvo
# las que matan, su fichero es de root y sacar un proceso de ahí exige escribir en el ancestro común (la raíz).
#
# Revisión de la pista: la primera versión movía con systemd (por número de pid) a un scope que congelaba DESPUÉS, y
# esperaba solo al primer pid. Un zombi entre los pids (su cuenta mata a uno parado y no lo recoge: en cgroup v2 conserva
# su cgroup y systemd no lo mueve) hacía esperar 2 s y no congelar nada; y entre el SIGSTOP y el congelado, un
# `kill -CONT` + fork escapaba. Ahora hay UNA zona de retención delegada (`arxhold.service`, Delegate=yes, creada una vez
# por systemd con un `sleep infinity` guardián) y cada retención es una celda propia dentro (`h-<pid>-<nacimiento>-…`) que se congela ANTES
# de que entre nadie; cada pid se mueve escribiendo en su `cgroup.procs` (microsegundos, la regla de delegación de
# systemd) con su pidfd y su nacimiento comprobados antes y después, nunca un zombi; lo que ya hubiera lanzado se para y
# entra también. Cada bloqueo tiene su celda (deshacer uno no descongela otro) y al soltarlo (`arx undo`) cada proceso
# vuelve a su cgroup de origen si sigue existiendo y es el mismo proceso. Sin systemd o en un contenedor, el SIGSTOP de
# siempre (re-suspendido en cada barrido una vez retenido).
_HOLD_UNIT = "arxhold.service"
_ORIGIN_RE = re.compile(r"[A-Za-z0-9@_.:\\-]{1,200}(?:/[A-Za-z0-9@_.:\\-]{1,200}){0,15}")


def _can_freeze() -> bool:
    """Linux + root + systemd + cgroup v2 con congelador (cgroup.freeze llegó en Linux 5.2: con un 4.18 de cgroup v2 se
    creaba la zona para nada; tercera ronda, O-N5)."""
    if not (_is_linux_root() and hasattr(os, "geteuid") and os.geteuid() == 0 and bool(shutil.which("busctl"))
            and os.path.isdir("/run/systemd/system") and os.path.exists(f"{CGROUP_FS}/cgroup.controllers")):
        return False
    own = _cgroup_of(os.getpid()) or "init.scope"
    return any(os.path.exists(f"{CGROUP_FS}/{c}/cgroup.freeze") for c in (own, "init.scope") if c)


def _ours_frozen_path(path: str) -> bool:
    """¿Es un cgroup de Arx de verdad? Bajo el arxconfine.slice de la raíz del sistema (no uno con ese nombre que un
    usuario se fabrique en su parte delegada) y su `cgroup.freeze` de root (lo delegado a un usuario es suyo)."""
    if not (isinstance(path, str) and _CGROUP_PATH_RE.match(path) and ".." not in path.split("/")
            and path.startswith(_confine_root())):
        return False
    try:
        return os.stat(f"{CGROUP_FS}/{path}/cgroup.freeze").st_uid == 0
    except OSError:
        return False


_CGROUP_REL_RE = re.compile(r"[A-Za-z0-9@_.:/\\-]{1,512}")


def _cgroup_frozen(path: str) -> bool:
    """¿Está congelado este cgroup (su cgroup.freeze dice 1)? Revisión 0.1.2, 05-B P1: había dos definiciones con este
    nombre; valía la segunda (la última que se carga), sin comprobar la ruta, y la primera, con la comprobación, no la
    usaba nadie. Queda una sola: solo rutas relativas al árbol de cgroups (las mismas que aceptan `_freeze_container` y
    `_freeze_cgroup`), nunca un segmento «..»; lo que no es una ruta así no está congelado por Arx (False), igual que
    una ruta que no existe o no se puede leer."""
    if not isinstance(path, str) or not _CGROUP_REL_RE.fullmatch(path) or ".." in path.split("/"):
        return False
    try:
        with open(f"{CGROUP_FS}/{path}/cgroup.freeze", encoding="ascii") as f:
            return f.read().strip() == "1"
    except OSError:
        return False


def _hold_area() -> str | None:
    """La zona de retención (`<raíz>/arxconfine.slice/arxhold.service`, delegada a root), creándola si no está. None si
    aquí no se puede.

    Tercera ronda (O-N5): el guardián lo arranca systemd, no Arx. Antes era un `sleep` hijo de Arx: nacía dentro del
    sandbox de arx.service (mantenía vivo su espacio de montajes) y, si moría con Arx en marcha, quedaba de zombi. Ahora
    es un servicio transitorio (`ExecStart=sleep infinity`, Delegate=yes, RemainAfterExit=yes) y su `sleep` pasa al
    subgrupo `keep` para que las celdas cuelguen limpias. Parar arxhold.service (o arxconfine.slice) termina todo lo
    retenido.

    Verificación final (N1): RemainAfterExit solo bastaba si el guardián salía «bien» (SIGTERM, SIGHUP…). Con un
    `killall -9 sleep` o el OOM, systemd daba la unidad por fallida, la paraba y se llevaba todo lo retenido (en systemd
    255, en dos segundos). Por eso cualquier salida del guardián cuenta como éxito (SuccessExitStatus con todas las
    señales): la unidad queda «active (exited)» y la zona y lo retenido siguen. ExitType=cgroup (systemd >= 250) se
    valoró y no se usa: con él la unidad sigue viva, pero anota el fallo, y una propiedad que un systemd 247 o 249
    (Debian 11, Ubuntu 22.04) no conoce haría fallar StartTransientUnit y dejaría ese servidor sin congelador."""
    path = _confine_root() + _HOLD_UNIT
    try:
        if os.stat(f"{CGROUP_FS}/{path}/cgroup.procs").st_uid == 0:
            return path
    except OSError:
        pass
    sleep = shutil.which("sleep")
    if not sleep:
        return None
    sigs = [str(int(s)) for s in sorted(signal.valid_signals()) if 0 < int(s) < 65]
    start = ["busctl", "call", "org.freedesktop.systemd1", "/org/freedesktop/systemd1",
             "org.freedesktop.systemd1.Manager", "StartTransientUnit", "ssa(sv)a(sa(sv))", _HOLD_UNIT, "fail", "6",
             "Description", "s", "Arx holding area: held processes (stopping it ends them)",
             "Slice", "s", _CONFINE_SLICE, "Delegate", "b", "true", "RemainAfterExit", "b", "true",
             "SuccessExitStatus", "(aiai)", "0", str(len(sigs)), *sigs,   # muera como muera el guardián (N1)
             "ExecStart", "a(sasb)", "1", sleep, "2", sleep, "infinity", "false", "0"]
    try:
        r = subprocess.run(start, capture_output=True, text=True, timeout=15)
        if r.returncode != 0:
            # una zona anterior que se quedó «activa (exited)» sin cgroup (ya sin nada retenido): fuera y otra vez
            subprocess.run(["systemctl", "stop", _HOLD_UNIT], capture_output=True, timeout=30)
            subprocess.run(["systemctl", "reset-failed", _HOLD_UNIT], capture_output=True, timeout=15)
            r = subprocess.run(start, capture_output=True, text=True, timeout=15)
        if r.returncode != 0:
            return None
        procs: list[str] = []
        for _ in range(30):
            try:
                with open(f"{CGROUP_FS}/{path}/cgroup.procs", encoding="ascii") as f:
                    procs = f.read().split()
            except OSError:
                procs = []
            if procs:
                break
            time.sleep(0.1)
        if not procs:
            return None
        os.makedirs(f"{CGROUP_FS}/{path}/keep", exist_ok=True)
        for pid in procs:   # el guardián, a su subgrupo (Delegate: la zona es nuestra)
            with open(f"{CGROUP_FS}/{path}/keep/cgroup.procs", "w") as f:
                f.write(pid)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return path


def _task_field(pid: int, tid: int, name: str) -> str:
    try:
        with open(f"/proc/{pid}/task/{tid}/{name}", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def _live_tasks(pid: int) -> list[int]:
    """Los hilos vivos de `pid` (los de /proc/<pid>/task que no son zombis). Revisión de la pista (S-A): un proceso cuyo
    hilo principal hace pthread_exit sale «Z» en /proc/<pid>/stat pero sigue trabajando en otro hilo; tratarlo como un
    zombi lo dejaba fuera del congelador. Sin /proc/<pid>/task legible, el propio pid si no es zombi."""
    try:
        tids = sorted(int(t) for t in os.listdir(f"/proc/{pid}/task") if t.isdigit())
    except (OSError, ValueError):
        return [pid] if _proc_state(pid) not in ("Z", "X", "") else []
    live = []
    for tid in tids[:4096]:
        stat_ = _task_field(pid, tid, "stat")
        state = stat_.rsplit(")", 1)[1].split()[0] if ")" in stat_ else ""
        if state and state not in ("Z", "X"):
            live.append(tid)
    return live


def _task_cgroup(pid: int, tid: int) -> str:
    for line in _task_field(pid, tid, "cgroup").splitlines():
        if line.startswith("0::"):
            return line[3:].strip().strip("/")
    return ""


def _move_into(cell: str, pid: int, birth: int | None) -> str | None:
    """Mete ESE proceso (pid + nacimiento, por su pidfd) en `cell` escribiendo en su cgroup.procs, y comprueba después
    que es el mismo y que TODOS sus hilos vivos están dentro. Devuelve su cgroup de origen, o None (zombi sin hilos
    vivos, recogido, otro, sin permiso). Un líder zombi con hilos vivos entra: cgroup.procs mueve sus hilos."""
    if not isinstance(birth, int):
        return None
    proc = procsig.acquire(pid, birth=birth)
    if proc is None:
        return None
    try:
        live = _live_tasks(pid)
        if not live:
            return None   # un zombi de verdad conserva su cgroup: ni se mueve ni cuenta como retenido
        origin = _task_cgroup(pid, live[0]) or _cgroup_of(pid)
        if not origin or _in_container(pid):
            return None
        try:
            with open(f"{CGROUP_FS}/{cell}/cgroup.procs", "w") as f:
                f.write(str(pid))
        except OSError:
            return None
        alive = proc.fd is None or procsig._unreaped(proc.fd)
        live = _live_tasks(pid)
        if not (alive and procsig.birth_of(pid) == birth and live
                and all(_task_cgroup(pid, t) == cell for t in live)):
            return None
        return origin
    finally:
        proc.close()


def _freeze_held(revert: dict) -> list[str]:
    """Los procesos de una suspensión retenida, a una celda congelada propia de la zona de retención. Anota la celda en
    `revert["frozen"]` y los cgroups de origen en `revert["origins"]`, y añade lo que ya hubieran lanzado (parado y
    dentro). Devuelve las celdas (vacío si aquí no se puede: sigue el SIGSTOP)."""
    births = revert.get("births") if isinstance(revert.get("births"), dict) else {}
    pids = [p for p in revert.get("pids") or [] if isinstance(p, int) and not isinstance(p, bool) and p > 1
            and p != os.getpid() and not _is_own_process(p)]
    if not pids or not _can_freeze():
        return []
    area = _hold_area()
    if area is None:
        return []
    cell = f"{area}/h-{pids[0]}-{births.get(str(pids[0])) or 0}-{secrets.token_hex(2)}"
    try:
        os.mkdir(f"{CGROUP_FS}/{cell}")
    except OSError:
        return []
    if not (_ours_frozen_path(cell) and _freeze_cgroup(cell, True)):   # congelada ANTES de que entre nadie
        _drop_cell(cell)
        return []
    origins = dict(revert.get("origins") or {}) if isinstance(revert.get("origins"), dict) else {}
    held = []
    for p in pids:
        origin = _move_into(cell, p, births.get(str(p)))
        if origin:
            origins[str(p)] = origin
            held.append(p)
    from arx.modules import execwatch
    for p in list(held):   # lo que lanzó entre el SIGSTOP y la celda: parado (por pidfd y nacimiento) y dentro
        for m in execwatch.freeze_family(p):
            c, b = m.get("pid"), m.get("start")
            if isinstance(c, int) and c not in held and (origin := _move_into(cell, c, b)):
                origins[str(c)] = origin
                held.append(c)
                births[str(c)] = b
                revert["pids"] = list(revert.get("pids") or []) + [c]
    # 0.1.2 · lim-kernel (L1-8): lo que el núcleo marcó al nacer (hijos y nietos de lo marcado antes del SIGSTOP, aunque
    # hayan quedado huérfanos) y, para el resto del hueco, los huérfanos nacidos después de la marca en ese cgroup
    mark = revert.get("hold_mark")
    extra: list[tuple[int, int | None]] = []
    if isinstance(mark, int):
        extra += _hold_marked(mark)
        extra += _presumed_orphans(origins, held, revert.get("hold_marked_at"))
    for c, b in extra:
        if not isinstance(c, int) or c in held or c <= 1 or _is_own_process(c):
            continue
        b = b if isinstance(b, int) else procsig.birth_of(c)
        if not isinstance(b, int) or procsig.birth_of(c) != b:
            continue
        if not procsig.send(c, signal.SIGSTOP, birth=b):
            continue
        if (origin := _move_into(cell, c, b)):
            origins[str(c)] = origin
            held.append(c)
            births[str(c)] = b
            revert["pids"] = list(revert.get("pids") or []) + [c]
    if isinstance(mark, int):
        _hold_unmark(mark)
    if not held:
        _drop_cell(cell)
        return []
    revert["births"] = births
    revert["origins"] = origins
    revert["frozen"] = list(dict.fromkeys([*(revert.get("frozen") or []), cell]))
    return [cell]


def _drop_cell(cell: str) -> None:
    """Una celda vacía se quita (rmdir de un cgroup sin procesos)."""
    if isinstance(cell, str) and cell.startswith(_confine_root() + _HOLD_UNIT + "/"):
        try:
            os.rmdir(f"{CGROUP_FS}/{cell}")
        except OSError:
            pass


def _release_cells(revert: dict) -> set[int]:
    """Al soltar lo retenido (`arx undo`, caducidad de lo no retenido): cada celda se descongela, cada proceso vuelve a su
    cgroup de origen si sigue existiendo y sigue siendo ese proceso, y la celda vacía se quita.

    Tercera ronda (O-N2): si su cgroup de origen ya no existe (su servicio se paró, su sesión terminó mientras estaba
    retenido), no se reanuda como huérfano fuera de toda unidad: se termina, que es lo que habría hecho su
    `systemctl stop`, y se registra. Devuelve los pids terminados (quien llama no les manda SIGCONT)."""
    births = revert.get("births") if isinstance(revert.get("births"), dict) else {}
    origins = revert.get("origins") if isinstance(revert.get("origins"), dict) else {}
    cells = [c for c in revert.get("frozen") or [] if isinstance(c, str) and _ours_frozen_path(c)]
    for cell in cells:
        _freeze_cgroup(cell, False)
    ended: set[int] = set()
    for key, origin in origins.items():
        b = births.get(key)
        try:
            pid = int(key)
        except ValueError:
            continue
        if not (isinstance(origin, str) and _ORIGIN_RE.fullmatch(origin) and ".." not in origin.split("/")
                and isinstance(b, int)):
            continue
        proc = procsig.acquire(pid, birth=b)
        if proc is None:
            continue
        try:
            if (_cgroup_of(pid) or "") not in cells and not any(_task_cgroup(pid, t) in cells
                                                                 for t in _live_tasks(pid)):
                continue
            if not os.path.isdir(f"{CGROUP_FS}/{origin}"):
                if proc.send(signal.SIGKILL):
                    ended.add(pid)
                    record({"kind": "hold_ended_origin_gone", "sev": "med", "detail": str(revert.get("exe") or pid),
                            "result": tr("released, but its service or session ({origin}) no longer exists: ended "
                                         "instead of resuming it outside any unit", origin=origin)})
                continue
            with open(f"{CGROUP_FS}/{origin}/cgroup.procs", "w") as f:
                f.write(str(pid))
        except OSError:
            pass
        finally:
            proc.close()
    for cell in cells:
        _drop_cell(cell)
    return ended


def _hold(finding: dict, revert: dict) -> str:
    """Si esta suspensión se retiene (`_hold_worthy`), al congelador. Lo que añadir al estado («y congelado»)."""
    if not _hold_worthy(finding, revert):
        return ""
    if isinstance(finding.get("_hold_mark"), int):   # 0.1.2 · lim-kernel (L1-8): la marca del núcleo
        revert["hold_mark"] = finding["_hold_mark"]
        revert["hold_marked_at"] = finding.get("_hold_marked_at")
    return tr(" · frozen in its cgroup: a kill -CONT does not resume it") if _freeze_held(revert) else ""


def _prepare_hold(finding: dict) -> None:
    """Antes del SIGSTOP de algo que se va a retener: la zona de retención ya creada (la primera vez tarda lo que
    systemd), para que entre el SIGSTOP y la celda congelada pasen microsegundos.

    0.1.2 · lim-kernel (L1-8): y la MARCA de retención en el núcleo (el linaje del gate: tracepoint sched_process_fork).
    Desde este instante, todo lo que lancen esos procesos la hereda ANTES de correr: un hijo que haga doble fork y quede
    huérfano en el microsegundo entre el SIGSTOP y la celda sigue siendo de la familia, aunque el conector de procesos
    no haya contado aún su fork. Sin linaje (sin BTF), queda lo de siempre (padre de nacimiento y /proc)."""
    if not _hold_worthy(finding, {"tool": "sigstop"}):
        return
    if _can_freeze():
        _hold_area()
    target = finding.get("target") if isinstance(finding.get("target"), dict) else {}
    pids = [p for p in (target.get("pids") or [target.get("pid")]) if isinstance(p, int) and not isinstance(p, bool)
            and p > 1 and p != os.getpid()]
    if pids:
        mark = _hold_mark(pids)
        if mark is not None:
            finding["_hold_mark"] = mark
            finding["_hold_marked_at"] = _boot_ticks()


def _hold_mark(pids) -> int | None:
    try:
        from arx.modules import selfprotect
        r = selfprotect.ask_gate({"op": "hold_mark", "pids": list(pids)[:4096]}, timeout=1.0) or {}
    except Exception as _err:  # noqa: BLE001 - sin gate: lo de siempre
        vitals.swallowed("response._hold_mark", _err)
        return None
    return r.get("id") if r.get("ok") and isinstance(r.get("id"), int) else None


def _hold_marked(mark: int) -> list[tuple[int, int | None]]:
    """[(pid, nacimiento en ticks o None)] de lo que el núcleo marcó con ese id (los marcados y lo que lanzaron)."""
    try:
        from arx.modules import selfprotect
        r = selfprotect.ask_gate({"op": "hold_family", "id": mark}, timeout=1.0) or {}
    except Exception:  # noqa: BLE001
        return []
    out = []
    hz = _clk_tck()
    for item in list(r.get("family") or [])[:4096] if r.get("ok") else []:
        if isinstance(item, list) and len(item) == 2 and all(isinstance(x, int) for x in item):
            out.append((item[0], item[1] * hz // 1_000_000_000 if item[1] else None))
    return out


def _hold_unmark(mark: int) -> None:
    try:
        from arx.modules import selfprotect
        selfprotect.ask_gate({"op": "hold_clear", "id": mark}, timeout=1.0)
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response._hold_unmark", _err)
        pass


def _clk_tck() -> int:
    try:
        return os.sysconf("SC_CLK_TCK")
    except (OSError, ValueError, AttributeError):
        return 100


def _boot_ticks() -> int | None:
    """Ahora, en ticks desde el arranque (la misma escala que el nacimiento de /proc/<pid>/stat)."""
    try:
        return int(time.clock_gettime(getattr(time, "CLOCK_BOOTTIME", 7)) * _clk_tck())
    except (OSError, AttributeError, ValueError):
        return None


def _presumed_orphans(origins: dict, held: list[int], since: int | None) -> list[tuple[int, int]]:
    """Los huérfanos de la familia retenida (un hijo que ya existía antes de marcar y que, en esos microsegundos,
    lanza otro y muere): huérfanos (su padre es 1 o un subreaper que no es de la familia) que nacieron DESPUÉS de la
    marca, en el mismo cgroup de origen y con la misma cuenta que lo retenido. [(pid, nacimiento)]."""
    if since is None or not held:
        return []
    cgs = {o for o in origins.values() if isinstance(o, str)}
    uids = set()
    for p in held:
        st = _proc_status_uid(p)
        if st is not None:
            uids.add(st)
    out = []
    for cg in cgs:
        unit = _unit_pids(cg)   # revisión de L1 (#21): el proceso principal que systemd relanzó no es un huérfano
        for pid in _cgroup_procs(cg)[:4096]:
            if pid in held or pid <= 1 or pid in unit or _is_own_process(pid):
                continue
            birth = procsig.birth_of(pid)
            if not isinstance(birth, int) or birth < since:
                continue
            ppid = _ppid_of(pid)
            if ppid is None:
                continue
            if ppid != 1 and ppid in held:
                continue   # un hijo directo ya lo recoge la familia
            if ppid != 1 and not _subreaper(ppid):
                continue
            if _proc_status_uid(pid) in uids:
                out.append((pid, birth))
    return out


def _unit_pids(cg: str) -> set[int]:
    """MainPID y ControlPID de la unidad de servicio de ese cgroup (systemd los relanza al reiniciar el servicio:
    nacen después de la marca con padre 1 y no son lo que lanzó lo retenido)."""
    unit = str(cg).rstrip("/").rsplit("/", 1)[-1]
    if not unit.endswith(".service"):
        return set()
    try:
        out = subprocess.run(["systemctl", "show", "-p", "MainPID", "-p", "ControlPID", "--value", "--", unit],
                             capture_output=True, text=True, timeout=3).stdout
    except (OSError, subprocess.SubprocessError):
        return set()
    return {int(x) for x in out.split() if x.isdigit() and int(x) > 1}


def _proc_status_uid(pid: int) -> int | None:
    try:
        with open(f"/proc/{pid}/status", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith("Uid:"):
                    return int(line.split()[2])   # el efectivo
    except (OSError, ValueError, IndexError):
        return None
    return None


def _subreaper(pid: int) -> bool:
    """¿Recoge huérfanos ese proceso? (systemd --user y los gestores de sesión lo son: PR_SET_CHILD_SUBREAPER). No hay
    campo en /proc: se juzga por su nombre de proceso de sesión (systemd, init de un contenedor)."""
    try:
        with open(f"/proc/{pid}/comm", encoding="utf-8", errors="replace") as f:
            comm = f.read().strip()
    except OSError:
        return False
    return comm in ("systemd", "init", "tini", "dumb-init", "catatonit", "s6-svscan", "runit", "supervisord")


def _cgroup_procs(cg: str) -> list[int]:
    try:
        with open(f"{CGROUP_FS}/{cg}/cgroup.procs", encoding="ascii") as f:
            return [int(x) for x in f.read().split()]
    except (OSError, ValueError):
        return []


def _pid_held(pid: int, revert: dict) -> bool:
    """¿Este proceso sigue retenido? Cada hilo vivo, parado por SIGSTOP o dentro de un cgroup de Arx congelado (un
    congelado que recibió SIGCONT ya no sale como «T», pero sigue sin correr). Se mira hilo a hilo: un líder zombi con
    otro hilo trabajando no está retenido por estar «Z» (revisión de la pista, S-A)."""
    frozen = [c for c in revert.get("frozen") or [] if isinstance(c, str)]
    live = _live_tasks(pid)
    if not live:
        return False
    for tid in live:
        stat_ = _task_field(pid, tid, "stat")
        state = stat_.rsplit(")", 1)[1].split()[0] if ")" in stat_ else _proc_state(pid)
        if state in ("T", "t"):
            continue
        cg = _task_cgroup(pid, tid) or (_cgroup_of(pid) if tid == pid else "")
        if not (cg in frozen and _cgroup_frozen(cg)):
            return False
    return True


def _freeze_cgroup(path: str, on: bool) -> bool:
    """cgroup.freeze del scope de Arx: lo que hay dentro, y lo que se cree después, queda congelado; a
    diferencia de SIGSTOP, otro proceso no lo puede deshacer con un SIGCONT."""
    if not (_CGROUP_PATH_RE.match(path) and ".." not in path and f"{_CONFINE_SLICE}/" in f"{path}/"):
        return False
    try:
        with open(f"{CGROUP_FS}/{path}/cgroup.freeze", "w") as f:
            f.write("1" if on else "0")
        return True
    except OSError:
        return False


CGROUP_FS = "/sys/fs/cgroup"


def _freeze_container(cgroup: str, on: bool) -> bool:
    """W2: congela o descongela un contenedor ENTERO (lo mismo que `docker pause`): solo una ruta que
    containers.identify() reconoce como contenedor, y nada que cuelgue de ella ni de fuera."""
    from arx.modules import containers
    path = str(cgroup or "").strip("/")
    box = containers.identify(path)
    if not box or box["cgroup"] != path or ".." in path.split("/") or not re.fullmatch(r"[A-Za-z0-9@_.:/\\-]{1,512}", path):
        return False
    try:
        with open(f"{CGROUP_FS}/{path}/cgroup.freeze", "w") as f:
            f.write("1" if on else "0")
        return True
    except OSError:
        return False


def _quarantine_webshell(target: dict) -> tuple[str, dict | None]:
    """W3: el script sale de la raíz web a la cuarentena (se recupera con `arx restore`). Solo un fichero normal con
    extensión de script, dentro de la raíz web que lo declaró y sin enlaces en medio."""
    from arx.modules import webroots
    path, root = str(target.get("path") or ""), str(target.get("root") or "")
    if not (path.startswith("/") and root.startswith("/") and path.startswith(root.rstrip("/") + "/")
            and ".." not in path.split("/") and webroots.SCRIPT_EXT.search(path)
            and os.path.realpath(path) == path and root in webroots.roots()):
        return tr("invalid path: nothing moved"), None
    # El servidor web puede escribir en esos directorios: entre comprobar y borrar podría cambiar uno por un enlace y
    # hacer que root borrase fuera de la raíz. 03-H4: lo que se copia es un fichero regular de dentro de la raíz (O_PATH
    # + fstat; openat2 con RESOLVE_BENEATH donde existe) y lo que sale de su sitio es ESE inodo, sin enlaces de usuario
    # por el camino. Si no cabe en el vault, se neutraliza en su sitio (el servidor web ya no lo puede leer).
    from arx.modules import safepath
    got = safepath.open_regular(path, beneath=root.rstrip("/"))
    if got is None:
        return (tr("the file is no longer there") if not os.path.lexists(path)
                else tr("invalid path: nothing moved")), None
    fd, _st = got
    try:
        q = quarantine_file(path, fd=fd, remove=True, restorable=True, bfp=target.get("bfp"))
    finally:
        os.close(fd)
    if not q:
        return tr("could not move it to quarantine"), None
    if getattr(q, "how", "moved") == "copy":
        return tr("copy kept in quarantine: {q}", q=os.path.basename(q)), None
    _note_action(finding={"kind": "webshell_file", "target": target})  # el freno cuenta también lo que se mueve
    if getattr(q, "how", "moved") in ("neutralized", "renamed"):
        return kept_text(q, path), None
    return tr("script moved to quarantine: {q} (arx restore puts it back)", q=os.path.basename(q)), None


def _contain_webshell_invoked(target: dict, finding: dict, cfg: dict | None,
                              ttl_min: int | None) -> tuple[str, dict | None]:
    """0.1.2 · cobertura-red (revisión 0.1.2, 06-H10): el script recién escrito que alguien llama, a la cuarentena; y quien
    lo llama, bloqueado como una IP de fuerza bruta (temporal). Una IP propia o interna nunca llega aquí (webrce)."""
    status, revert = _quarantine_webshell({**target, "bfp": _bfp(finding)})
    ip = str(target.get("ip") or "")
    cfg = cfg if cfg is not None else config.load_config()   # sin cfg, también cuentan los out_of_bounds (S14)
    web_log = bool(target.get("web_log"))
    if ip and not protected_reason({"kind": "intel_ip", "target": {"ip": ip, **({"web_log": True} if web_log else {})}},
                                   cfg):
        if web_log and ip in _known_origins():
            status += " · " + tr("the caller is not blocked: someone this server knows logs in from that address, "
                                 "and the line comes from a log the web account can write")
            return status, revert
        blocked, _r = _execute_tier1({**finding, "kind": "intel_ip", "target": {"ip": ip}}, cfg,
                                     DEFAULT_TTL_MIN if web_log else ttl_min)
        status += " · " + blocked
    return status, revert


def _isolate_container(pid: int, finding: dict) -> list[str]:
    """W2: corta la red del contenedor de `pid` (sus IP propias, en las dos direcciones, por FORWARD): para lo que el
    kubelet mataría si se congela. Nada si comparte la red del host. Devuelve las IP aisladas."""
    from arx.modules import containers
    ips = []
    if not (_is_linux_root() and _nft_available() and _nft_setup()):
        return ips
    for ip in containers.addresses(pid):
        try:
            ip = str(_strict_ip(ip))   # 03-H13: la forma canónica (es la que se registra y se quita)
        except ValueError:
            continue
        with _write_ahead(finding, {"tool": "nft_ctr_iso", "ip": ip}) as w:   # 03-H8
            try:
                r = _nft_add({"tool": "nft_ctr_iso", "ip": ip}, _native_timeout(DEFAULT_TTL_MIN))
            except (OSError, subprocess.TimeoutExpired):
                continue
            if r.returncode == 0:
                w.commit()
                ips.append(ip)
    return ips


def _contain_ended_drift(exe: str, box: dict, target: dict, finding: dict,
                         q: str | None = None) -> tuple[str, dict | None]:
    """Lo vio el hilo de exec y ya terminó (un dropper de un instante): no hay proceso que parar, pero su programa sigue
    en la capa escribible (evidencia, leída sin seguir enlaces) y un crítico congela igual su contenedor."""
    from arx.modules import containers
    fd = None if q else containers.open_in_layer(target.get("upper"), exe)
    if fd is not None:
        try:
            q = quarantine_file(exe, fd=fd, remove=False)
        finally:
            os.close(fd)
    evidence = tr("copy kept in quarantine: {q}", q=os.path.basename(q)) if q else tr("no copy could be kept")
    cg = str(box.get("cgroup") or "")
    if finding.get("sev") == "crit" and box.get("runtime") in ("docker", "podman", "nerdctl") and cg \
            and _freeze_whole(finding, cg, box):
        revert = {"tool": "ctr_freeze", "cgroup": cg, "cid": str(box.get("id"))[:64]}
        return tr("container {cid} frozen whole (like docker pause): automatic thaw on expiry ({m} min)",
                  cid=str(box.get("id"))[:12], m=DEFAULT_TTL_MIN) + f" · {evidence}", revert
    return tr("the process had already ended: nothing to suspend") + f" · {evidence}", None


def _freeze_whole(finding: dict, cg: str, box: dict) -> bool:
    """Congela el contenedor entero con su intención anotada antes (03-H8); True si quedó congelado y registrado."""
    revert = {"tool": "ctr_freeze", "cgroup": cg, "cid": str(box.get("id"))[:64]}
    with _write_ahead(finding, revert) as w:
        if not w.ok or not _freeze_container(cg, True):
            return False
        w.commit()
    return True


def _contain_container_drift(target: dict, finding: dict) -> tuple[str, dict | None]:
    """W2: primero la evidencia (copia de /proc/<pid>/exe, sin borrar nada), después parar. Crítico en Docker, Podman o
    nerdctl: el contenedor entero se congela (reversible, y un SIGCONT de dentro no lo deshace). En Kubernetes no: el
    kubelet mataría el contenedor congelado y con él la evidencia; allí se suspende el proceso."""
    if finding.get("sev") in ("info", "low"):
        return tr("logged only"), None
    exe = str(target.get("exe") or "")
    box = target.get("container") if isinstance(target.get("container"), dict) else {}
    pids = [p for p in target.get("pids") or [] if isinstance(p, int) and p > 1 and not _is_own_process(p)]
    from arx.modules import containers
    if not pids:
        return _contain_ended_drift(exe, box, target, finding)
    q = next((q for p in pids if (q := quarantine_file(exe, source=f"/proc/{p}/exe", remove=False))), None)
    evidence = tr("copy kept in quarantine: {q}", q=os.path.basename(q)) if q else tr("no copy could be kept")
    live = containers.of_process(pids[0]) or {}
    if finding.get("sev") == "crit" and box.get("runtime") in ("docker", "podman", "nerdctl") \
            and live.get("cgroup") == box.get("cgroup") and _freeze_whole(finding, str(box.get("cgroup")), box):
        revert = {"tool": "ctr_freeze", "cgroup": box["cgroup"], "cid": str(box.get("id"))[:64]}
        return tr("container {cid} frozen whole (like docker pause): automatic thaw on expiry ({m} min)",
                  cid=str(box.get("id"))[:12], m=DEFAULT_TTL_MIN) + f" · {evidence}", revert
    # crítico donde no se congela (Kubernetes, CRI-O, containerd): además de parar el proceso, el contenedor sin red
    isolated = _isolate_container(pids[0], finding) if finding.get("sev") == "crit" and live else []
    net = tr("container network cut ({ips})", ips=", ".join(isolated)) if isolated else ""
    with _write_ahead(finding, {"tool": "sigstop", "exe": exe, "pids": pids, "pid_only": True}) as w:   # 03-H8
        stopped = [p for p in pids if _signal(p, signal.SIGSTOP, exe=exe)] if w.ok else []
        if not stopped and not live and box.get("cgroup"):
            # terminó entre el barrido y la respuesta (un dropper de 2 s; lab de contenedores en la CI, intermitente):
            # su contenedor sigue siendo lo que se contiene, como cuando lo ve el hilo de exec (por su ruta, que lleva
            # su id)
            return _contain_ended_drift(exe, box, target, finding, q=q)
        if not stopped:
            why = tr("could not suspend (race or permissions)") if w.ok else w.refusal
            return " · ".join(x for x in (why, net, evidence) if x), None
        revert = {"tool": "sigstop", "exe": exe, "pids": stopped, "pid_only": True}
        w.commit(revert)
    return " · ".join(x for x in (tr("process suspended ({n} pid): automatic SIGCONT on expiry ({m} min)",
                                     n=len(stopped), m=DEFAULT_TTL_MIN), net, evidence) if x), revert


def _contained_pids(fp: str) -> set:
    pids = set()
    for b in _load_blocks():
        revert = b.get("revert") if b.get("fp") == fp and isinstance(b.get("revert"), dict) else {}
        pids |= set(revert.get("stopped") or []) | {sc.get("pid") for sc in revert.get("scopes") or []}
    return pids


def _contain_process(target: dict, finding: dict) -> tuple[str, dict | None]:
    """Un proceso concreto (pid + inicio + ejecutable): a un scope sin red y, con señales de daño, congelado.
    Nunca «todos los de ese programa»: /bin/sh es de todos."""
    from arx.modules import execwatch  # perezoso
    pid, start, exe = target.get("pid"), target.get("start"), str(target.get("exe") or "")
    if not (isinstance(pid, int) and pid > 1 and pid != os.getpid() and isinstance(start, int) and exe.startswith("/")):
        return tr("invalid process: nothing contained"), None
    transitioned = False
    if not execwatch.same_process(pid, exe, start):
        # transición exec (bash -c 'sleep 60' hace exec en el mismo pid): mismo (pid, inicio) =
        # mismo proceso con otro programa; se contiene lo que corre ahora (B52, prueba real F2)
        current = execwatch.exe_now_if_same_birth(pid, start)
        if not current:
            return tr("the process is no longer alive: nothing to suspend"), None
        exe, transitioned = current, True
    if _is_own_process(pid):  # no una subcadena: una unidad de usuario «arx.service» no es Arx
        return tr("critical process ({base})", base="arx"), None
    stopped = bool(target.get("stopped"))
    family = [m for m in target.get("family") or [] if isinstance(m, dict) and isinstance(m.get("pid"), int)
              and execwatch.same_process(m["pid"], str(m.get("exe") or ""), m.get("start"))]
    given = target.get("scope") if isinstance(target.get("scope"), dict) else None
    # 03-H8: lo que se va a hacer, anotado antes (su scope, la suspensión de él y de su familia y el congelador)
    sc_path = given.get("path") if given else _confine_root() + f"arxconfine-{pid}.scope"
    plan = {"tool": "confine", "exe": exe, "pid_only": True, "units": [],
            "scopes": [{"scope": f"arxconfine-{pid}.scope", "path": sc_path,
                        "set": _CONFINE_SETS.get(str(sc_path).count("/") + 1), "pid": pid}],
            "stopped": [pid] + [m["pid"] for m in family], "stopped_exes": {str(m["pid"]): m["exe"] for m in family},
            "frozen_cgroups": [sc_path]}
    with _write_ahead(finding, plan, None) as w:
        if not w.ok:
            return w.refusal, None
        if finding.get("harm") and not stopped:
            stopped = _signal(pid, signal.SIGSTOP, birth=start)  # (pid, nacimiento): el mismo proceso, aunque haya hecho exec
            family += execwatch.freeze_family(pid)  # lo que ya lanzó, también
        if given and _CGROUP_PATH_RE.match(str(given.get("path", ""))) and _cgroup_of(pid) == given.get("path"):
            scope = {k: given[k] for k in ("scope", "path", "set", "pid") if k in given}  # ya lo hizo el vigilante
            frozen = bool(target.get("scope_frozen")) or (stopped and _freeze_cgroup(scope["path"], True))
        else:
            scope = _adopt_into_scope(pid, [m["pid"] for m in family]) if _can_confine() else None
            frozen = bool(scope and stopped and _freeze_cgroup(scope["path"], True))  # ni un SIGCONT ajeno lo despierta
        if not scope and not stopped:  # lo que no se puede aislar se congela: nunca libre y con red
            if not _signal(pid, signal.SIGSTOP, birth=start):
                return tr("could not suspend (race or permissions)"), None
            stopped = True
        revert = {"tool": "confine", "exe": exe, "pid_only": True, "units": [], "scopes": [scope] if scope else [],
                  "stopped": ([pid] + [m["pid"] for m in family]) if stopped else [],
                  "stopped_exes": {str(m["pid"]): m["exe"] for m in family},
                  "frozen_cgroups": [scope["path"]] if frozen else []}
        w.commit(revert)
    parts = [tr("pid {pid} ({exe}) without network", pid=pid, exe=exe)] if scope else []
    if stopped:
        parts.append(tr("pid {pid} suspended", pid=pid))
    if transitioned:
        parts.append(tr("it had already re-exec'd as {exe}: the transition did not save it", exe=exe))
    return " · ".join(parts) + tr(" · it does not expire, you decide"), revert


def _throttle(cgroup: str, finding: dict) -> tuple[str, dict | None]:
    """Laboratorio de saturación: una tormenta de exec de un usuario sin privilegios hacía perder eventos a Arx. Al
    origen (todo el slice de un usuario sin privilegios, un contenedor, un ámbito transitorio; nunca un servicio del
    sistema, root ni un administrador) se le deja THROTTLE_QUOTA de CPU con systemd (--runtime: no sobrevive a un
    reinicio) durante THROTTLE_TTL_MIN; Arx vuelve a ver. Con su propio cupo por hora (OWN_BUDGET)."""
    from arx.modules import pressure
    if not cgroup:
        return tr("no source of the flood could be identified: observed only"), None
    cgroup = pressure.unit_of(cgroup)  # el slice entero de un usuario: otra sesión suya no lo esquiva
    unit = cgroup.rsplit("/", 1)[-1]
    if not pressure.throttleable(cgroup):
        if cgroup.startswith("user.slice/"):
            return tr("the flood comes from an administrator or root ({unit}): never slowed down automatically, "
                      "review it", unit=unit), None
        return tr("the flood comes from a system service ({unit}): never slowed down automatically, review it",
                  unit=unit), None
    if not _UNIT_NAME_RE.match(unit):
        return tr("the source of the flood is not a unit Arx can limit: observed only"), None
    try:
        with open(f"/sys/fs/cgroup/{cgroup}/cpu.max") as f:
            if not f.read().startswith("max"):  # ya tenía un límite propio (un contenedor con --cpus): no se pisa
                return tr("{unit} already has its own CPU limit: not touched", unit=unit), None
    except OSError:
        pass  # sin controlador de CPU aún en ese subárbol: systemd lo activa
    revert = {"tool": "cpuquota", "unit": unit, "cgroup": cgroup}
    with _write_ahead(finding, revert, THROTTLE_TTL_MIN) as w:   # 03-H8: anotado antes de limitarlo
        if not w.ok:
            return w.refusal, None
        r = subprocess.run(["systemctl", "set-property", "--runtime", unit, f"CPUQuota={THROTTLE_QUOTA}"],
                           capture_output=True, text=True, timeout=15)
        if r.returncode != 0:
            return tr("could not limit {unit} ({v})", unit=unit, v=r.stderr.strip()[:60]), None
        w.commit()
    return tr("{unit} limited to {q} of one core for {m} min (reversible: arx unblock)", unit=unit, q=THROTTLE_QUOTA,
              m=THROTTLE_TTL_MIN), revert


SYNCOOKIES = "/proc/sys/net/ipv4/tcp_syncookies"


def _flood_response(finding: dict, target: dict, cfg: dict | None) -> tuple[str, dict | None]:
    """B1. Una fuente que inunda: el núcleo ya la frena (se asegura y se registra, para `arx unblock`); una inundación
    HTTP con forma de tal y confirmada por el núcleo, al tarpit; SYN con las cookies apagadas, se encienden."""
    from arx.modules import flood
    what, ip = target.get("what"), str(target.get("ip") or "")
    if what in ("rate", "concurrent") and ip:
        try:
            ip = str(_strict_ip(ip))
        except ValueError:
            return tr("invalid IP ({ip}): not throttled", ip=ip), None
        base = "flood_r" if what == "rate" else "flood_c"
        revert = {"tool": "nft_flood", "ip": ip, "set": base}
        with _write_ahead(finding, revert) as w:   # 03-H8
            r = _nft_add(revert, f" timeout {flood.FLAG_MIN}m")
            if r.returncode != 0:
                return tr("nft failed to throttle the IP ({v})", v=r.stderr.strip()[:48]), None
            w.commit()
        return tr("IP {ip} throttled in the kernel: a few new connections per second, the rest of the server "
                  "untouched (auto-expires; arx unblock {ip} lifts it now)", ip=ip), revert
    if what == "http" and ip and target.get("shaped") and not target.get("unverified"):
        try:
            ip = str(_strict_ip(ip))
        except ValueError:
            return tr("invalid IP ({ip}): not throttled", ip=ip), None
        if not _nft_setup():
            return tr("nftables present but the arx table could not be prepared"), None
        revert = {"tool": "nft_tarpit", "ip": ip}
        with _write_ahead(finding, revert) as w:   # 03-H8
            r = _nft_add(revert, _native_timeout(DEFAULT_TTL_MIN))
            if r.returncode != 0:
                return tr("nft failed to throttle the IP ({v})", v=r.stderr.strip()[:48]), None
            w.commit()
        return tr("IP {ip} THROTTLED in nftables (per-IP rate limit ~2 conn/s and ~50 pkt/s; auto-expires in "
                  "{DEFAULT_TTL_MIN} min)", ip=ip, DEFAULT_TTL_MIN=DEFAULT_TTL_MIN), revert
    if what == "syn" and target.get("syncookies") == 0:
        # Revisión 0.1.2, 03-H15: la unidad monta /proc/sys de solo lectura (ReadOnlyPaths=, lo que haría
        # ProtectKernelTunables=) y esto fallaba siempre. Desde 0.1.2 la unidad deja escribir ESTE fichero y nada más
        # de /proc/sys (ReadWritePaths= anidado, como sig_enforce); con una unidad anterior, o si el núcleo lo niega, se
        # dice como propuesta, con la orden.
        try:
            with open(SYNCOOKIES, "w") as f:
                f.write("1\n")
        except OSError as e:
            return tr("could not turn SYN cookies on ({e}): do it with  sysctl -w net.ipv4.tcp_syncookies=1  (and "
                      "net.ipv4.tcp_syncookies = 1 in /etc/sysctl.d/ to keep it)", e=type(e).__name__), None
        return tr("SYN cookies turned on (net.ipv4.tcp_syncookies=1); to turn them off again:  sysctl -w "
                  "net.ipv4.tcp_syncookies=0"), None
    return tr("log and alert"), None


def _execute_tier1(finding: dict, cfg: dict | None = None,
                   ttl_min: int | None = DEFAULT_TTL_MIN) -> tuple[str, dict | None]:
    """Ejecuta una remediación Tier 1 reversible SOLO en Linux+root.

    Devuelve (status, revert). Fuera de Linux+root NO finge: informa que queda listo para
    ejecutar en el destino. Nunca hace nada irreversible. `cfg["ip_response"]` elige la
    respuesta a escaneo/fuerza bruta: "block" (por defecto) o "tarpit" (estrangular).
    """
    if not _is_linux_root():
        return tr("ready to run on the target (requires Linux + root)"), None
    kind = finding.get("kind")
    target = finding.get("target") or {}
    if kind == "listen_ports" and target.get("port"):
        proto, port = target.get("proto", "tcp"), int(target["port"])
        if _nft_available():
            # nftables también con ufw activo: un DROP en su propia tabla manda sea cual sea el
            # orden de las reglas de ufw, no toca las del admin y expira solo aunque Arx caiga.
            if not _nft_setup():
                return tr("nftables present but the arx table could not be prepared"), None
            revert = {"tool": "nft", "port": port, "proto": proto}
            with _write_ahead(finding, revert) as w:   # 03-H8
                r = _nft_add(revert, _native_timeout(DEFAULT_TTL_MIN))
                if r.returncode == 0:
                    w.commit()
            if r.returncode == 0:
                return (tr("port {port}/{proto} blocked in nftables for {n} min (the kernel holds it a minute "
                           "longer, in case Arx is not running)", port=port, proto=proto, n=DEFAULT_TTL_MIN)), revert
            return tr("nft failed to block ({v})", v=r.stderr.strip()[:48]), None
        if shutil.which("ufw") and _ufw_active():
            # `ufw deny` sobre un puerto con regla la SOBRESCRIBE, y al revertir la borraría
            if _ufw_has_port_rule(port):
                return (tr("ufw already has a rule for port {port}: not touched (blocking would "
                           "destroy it). Install nftables to cut it without touching your rules",
                           port=port)), None
            revert = {"tool": "ufw", "port": port, "proto": proto, "comment": UFW_COMMENT}   # revisión N1
            with _write_ahead(finding, revert) as w:   # 03-H8: una regla de ufw sobrevive a un reinicio
                if not w.ok:
                    return w.refusal, None
                r = subprocess.run(["ufw", "prepend", "deny", f"{port}/{proto}", "comment", UFW_COMMENT],
                                   capture_output=True, text=True, timeout=15)
                if r.returncode == 0:
                    w.commit()
            if r.returncode == 0:
                return (tr("port {port}/{proto} blocked in ufw (auto-expires in {DEFAULT_TTL_MIN} "
                           "min)", port=port, proto=proto, DEFAULT_TTL_MIN=DEFAULT_TTL_MIN)), revert
            return tr("could not block the port ({v})", v=r.stderr.strip()[:48]), None
        if shutil.which("ufw"):
            # `ufw deny` "funciona" con ufw apagado pero no filtra nada → no fingir contención
            return tr("ufw is INACTIVE: a block would have no effect (enable it or decide yourself)"), None
        return tr("no ufw or nftables: no safe block executor on this host"), None
    if kind in ("untrusted_update", "injected_library", "sensitive_read"):
        return _confine_unit(str(target.get("unit") or ""), str(target.get("cgroup") or ""), finding)
    if kind == "sensor_loss":
        return _throttle(str(target.get("cgroup") or ""), finding)
    if kind == "unexpected_exec":
        status, revert = _contain_process(target, finding)
        if target.get("script") and not str(target["script"]).startswith("|"):   # W12: el script es la prueba
            status += " · " + _keep_script(str(target["script"]), target.get("pid"), target.get("script_root"))
        return status, revert
    if kind == "ransomware":   # W6: congelado y sin red; el vigía ya lo congeló si podía (target.stopped)
        return _contain_process(target, {**finding, "harm": True})
    if kind in KERNEL_COVER_CONTAIN:   # 0.1.2 · cobertura-kernel: solo lo crítico; lo alto es aviso
        if finding.get("sev") != "crit":
            return tr("an administrator's session or something that needs your word: alert only"), None
        if kind == "memory_access" or (kind == "agent_hijack" and not isinstance(target.get("start"), int)):
            return _suspend_tracer(target, finding)
        if not isinstance(target.get("pid"), int):
            return tr("no process to contain: alert only"), None
        return _contain_process(target, {**finding, "harm": True})
    if kind == "exfiltration":   # W4: su salida, limitada en el kernel durante una hora
        from arx.modules import exfil
        path = str(target.get("cgroup") or "")
        plan = {"tool": "nft_exfil", "handle": None, "tag": exfil.tag_of(path), "path": path}
        with _write_ahead(finding, plan, exfil.LIMIT_TTL_MIN) as w:   # 03-H8: la regla no caduca sola en el kernel
            if not w.ok:
                return w.refusal, None
            status, revert = exfil.limit(path)
            if revert:
                w.commit(revert)
        return status, revert
    if kind in ("fileless_exec", "cryptominer", "attack_tool"):  # copia de /proc/<pid>/exe (sin borrar) y suspensión
        return _contain_fileless(target, finding)
    if kind == "webshell_file":
        return _quarantine_webshell({**target, "bfp": _bfp(finding)})
    if kind == "ptrace_attach":
        if finding.get("sev") in ("info", "low"):
            return tr("debugging in a login session: logged only"), None
        if target.get("service_packaged"):   # 0.1.2 (O10): EDR, KernelCare, CRIU: aviso, sin suspender
            return tr("a packaged service reading another process's memory: alert only"), None
        return _suspend_tracer(target, finding)
    if kind == "container_drift":
        return _contain_container_drift(target, finding)
    if kind == "container_escape":   # 0.1.2 · cobertura-red (06-H3): como un drift crítico: evidencia y congelar
        return _contain_container_drift(target, {**finding, "sev": "crit"})
    if kind == "webshell_invoked":   # 0.1.2 · cobertura-red (06-H10)
        return _contain_webshell_invoked(target, finding, cfg, ttl_min)
    if kind in ("executables", "processes"):
        exe = str(target.get("exe") or target.get("process") or "")
        if not exe.startswith("/"):
            # suspender por NOMBRE es inseguro (match erróneo) → se propone, no se auto-ejecuta
            return tr("no resolved executable path: nothing is suspended by name"), None
        # Revisión 0.1.2, 03-H12: antes se suspendían TODOS los procesos de ese ejecutable, sin excluir a Arx ni a un
        # programa compartido (`sshd-session` o `python3.12` no son demonios protegidos: todas las sesiones SSH, o el
        # propio Arx, parados). Ahora: los procesos concretos del hallazgo si los trae (pid + nacimiento + ejecutable);
        # «todos los de ese programa» solo para uno que no es compartido; nunca un proceso de Arx; y de un programa de
        # un directorio del sistema, nunca la suspensión de todos (como mucho, sin red: sigue funcionando).
        births: dict = {}
        given = _given_pids(target, exe, births)
        # con procesos dados, su identidad; sin ellos (todos los de ese programa), el programa entero (protected_target)
        base = protected_target(exe, given, target.get("pids") or ())
        if base:
            return tr("critical process ({base}): never suspended", base=base), None
        base = exe.rsplit("/", 1)[-1]
        if given is None and shared_exe(exe):
            return tr("{base} is a shared program (a shell, an interpreter, a system service): nothing is contained "
                      "by its name, only a concrete process", base=base), None
        pids = given if given is not None else _pids_for_exe(exe, births)
        pids = [p for p in pids if p > 1 and p != os.getpid() and not _is_own_process(p)]
        if not pids:
            return tr("the process is no longer alive: nothing to suspend"), None
        from arx.modules import baseline  # perezoso: baseline importa response (gancho de sellado)
        system = given is None and exe.startswith(baseline._SYSTEM_DIRS)
        fallback, confined_status, pid_only = "", "", given is not None
        if (finding.get("provenance") is not None and not finding.get("harm")) or system:
            if _can_confine():
                confined_status, revert, pids = _confine(exe, pids, finding)
                if not pids:
                    return confined_status, revert
            if system and not (_strong_harm(finding) and not _packaged(exe)):
                # lo que no se pudo dejar sin red sigue: suspender a todos los de /usr/bin/x, nunca
                return " · ".join(x for x in (confined_status, tr(
                    "{exe} lives in a system directory: its processes are not all suspended at once (other services "
                    "may use it); review it", exe=exe)) if x), None
            if system:
                # revisión de la pista: sin confinamiento posible, un binario de un directorio del sistema que no es de
                # ningún paquete y con señales fuertes de daño no se queda solo en aviso: se suspenden los procesos
                # vistos, uno a uno, por pid y nacimiento (no «todos los de ese programa» a partir de ahora)
                pid_only = True
                fallback = tr(" (no confinement possible: the processes seen were suspended one by one, by pid and "
                              "birth)")
            else:
                # Sin confinamiento real (sin cgroup v2 + nftables + systemd, o un proceso que no se pudo
                # mover: medido en el kernel de GitHub, dentro de un contenedor), lo seguro es suspender.
                # Nunca queda libre y con red.
                fallback = tr(" (confinement is not possible on this host: suspended instead)")
        plan = {"tool": "sigstop", "exe": exe, "pids": pids, **({"pid_only": True} if pid_only else {}),
                **({"births": _births_json(births, pids)} if _births_json(births, pids) else {})}
        with _write_ahead(finding, plan) as w:   # 03-H8: anotado antes de pararlos
            if not w.ok:
                return " · ".join(x for x in (confined_status, w.refusal) if x), None
            _prepare_hold(finding)
            stopped_pids = [pid for pid in pids if _signal(pid, signal.SIGSTOP, **_identity_of(exe, births, pid))]
            if not stopped_pids:
                return tr("could not suspend (race or permissions)"), None
            # solo lo que de verdad se paró (revisión de la pista): un pid que ya era otro no se retiene ni se reanuda
            revert = {"tool": "sigstop", "exe": exe, "pids": stopped_pids,
                      **({"pid_only": True} if pid_only else {}),
                      **({"births": _births_json(births, stopped_pids)} if _births_json(births, stopped_pids) else {})}
            held = _hold(finding, revert)   # 03-H10: con señales claras de daño, retenido en el congelador
            w.commit(revert)
        return ((f"{confined_status} · " if confined_status else "")
                + _suspended_text(finding, revert, len(revert["pids"])) + held + fallback), revert
    if kind == "rootkit_process" and isinstance(target.get("pid"), int):
        if not (isinstance(target.get("start"), int) and str(target.get("exe") or "").startswith("/")):
            return tr("the hidden process could not be identified safely (birth or program unreadable): observed "
                      "only"), None
        return _contain_process(target, {**finding, "harm": [tr("hidden process")]})
    if kind == "canary":
        return tr("alert level raised and context captured"), None
    if kind == "flood":
        return _flood_response(finding, target, cfg)
    if kind in ("port_scan", "auth_bruteforce", "intel_ip", "credential_guessed") and target.get("ip"):
        ip = selfnet.canon(target["ip"])   # 03-H6: una IPv4 mapeada va al set de IPv4, el que casa en el cable
        if ip is None:
            return tr("invalid IP ({ip}): not blocked", ip=printable(str(target["ip"]))), None
        fam = ipaddress.ip_address(ip).version
        # Política de respuesta (Core): "tarpit" estrangula per-IP en vez de bloquear. Solo a
        # escaneos: 2 conexiones/s apenas frenan una fuerza bruta SSH (medido: de 56 a 34
        # contraseñas en 20 s), así que esa se sigue bloqueando.
        # Necesita nftables (ufw no limita por IP de origen); sin nft, se informa y se
        # cae a bloqueo honesto en vez de fingir un estrangulamiento que no existe.
        # 0.1.2 · lim-red (L2-9): un escaneo solo tiene SYN; el tarpit también frenaba (2 conexiones/s) a un visitante
        # real cuya IP alguien falsificó. Va al set de escaneo, que deja pasar lo nuevo hacia los puertos públicos: más
        # suave que el tarpit para quien es de verdad y más duro para el escáner en lo que no es público.
        if kind == "port_scan" and (cfg or {}).get("ip_response") == "tarpit" and not syn_only(finding):
            if _nft_available():
                if not _nft_setup():
                    return tr("nftables present but the arx table could not be prepared"), None
                revert = {"tool": "nft_tarpit", "ip": ip}
                with _write_ahead(finding, revert) as w:   # 03-H8
                    r = _nft_add(revert, _native_timeout(DEFAULT_TTL_MIN))
                    if r.returncode == 0:
                        w.commit()
                if r.returncode == 0:
                    return (tr("IP {ip} THROTTLED in nftables (per-IP rate limit ~2 conn/s and ~50 "
                               "pkt/s; auto-expires in {DEFAULT_TTL_MIN} min)",
                               ip=ip, DEFAULT_TTL_MIN=DEFAULT_TTL_MIN)), revert
                return tr("nft failed to throttle the IP ({v})", v=r.stderr.strip()[:48]), None
            # sin nft no hay tarpit posible → se sigue por la rama de bloqueo (honesto)
        if syn_only(finding) and _nft_available():   # un escaneo, o una vacuna vista solo por SYN (S7)
            return _scan_block(finding, ip, fam, ttl_min or DEFAULT_TTL_MIN)
        cur = _already_blocked(ip, ttl_min)
        if cur is not None:
            # ya bloqueada (un reincidente, el origen de una intrusión, el mismo ataque visto otra vez): nunca se acorta
            return (tr("IP {ip} was already blocked with no time limit", ip=ip) if cur == "forever" else
                    tr("IP {ip} was already blocked until {v} UTC", ip=ip, v=cur.strftime("%Y-%m-%d %H:%M"))), \
                {"tool": "nft_ip" if _nft_available() else "ufw_ip", "ip": ip, "existing": True}
        if _nft_available():
            if not _nft_setup():
                return tr("nftables present but the arx table could not be prepared"), None
            revert = {"tool": "nft_ip", "ip": ip}
            # el origen de una intrusión confirmada (sin plazo): hasta que alguien decida
            with _write_ahead(finding, revert, ttl_min or None, decision=None if ttl_min else "pending",
                              group=None if ttl_min else finding.get("group")) as w:   # 03-H8
                ttl_min = w.ttl_min
                r = _nft_put_rv(revert, ttl_min)
                if r.returncode == 0:
                    w.commit()
            if r.returncode == 0:
                if not ttl_min:
                    return tr("IP {ip} blocked in nftables with no time limit, until you decide: keep it, make it "
                              "permanent or lift it (arx blocks)", ip=ip), revert
                return (tr("IP {ip} blocked in nftables for {n} min (the kernel holds it a minute longer, in case "
                           "Arx is not running)", ip=ip, n=ttl_min)) + w.note, revert
            return tr("nft failed to block the IP ({v})", v=r.stderr.strip()[:48]), None
        if shutil.which("ufw") and _ufw_active():
            # prepend: ufw aplica la primera regla que casa, y un `deny` añadido al final queda
            # detrás de tu `allow 22/tcp`: la IP "bloqueada" seguiría llegando al SSH.
            revert = {"tool": "ufw_ip", "ip": ip, "comment": UFW_COMMENT}   # revisión N1
            with _write_ahead(finding, revert, ttl_min or None, decision=None if ttl_min else "pending",
                              group=None if ttl_min else finding.get("group")) as w:   # 03-H8: ufw sobrevive a reinicios
                if not w.ok:
                    return w.refusal, None
                r = subprocess.run(["ufw", "prepend", "deny", "from", ip, "comment", UFW_COMMENT],
                                   capture_output=True, text=True, timeout=15)
                if r.returncode == 0:
                    w.commit()
            if r.returncode == 0:
                if not ttl_min:
                    return tr("IP {ip} blocked in ufw with no time limit, until you decide (arx blocks); only new "
                              "connections: those already open stay up", ip=ip), revert
                return (tr("IP {ip} blocked in ufw, for new connections only: those already open "
                           "stay up (install nftables to cut them). Auto-expires in "
                           "{DEFAULT_TTL_MIN} min", ip=ip, DEFAULT_TTL_MIN=ttl_min)), revert
            return tr("could not block the IP ({v})", v=r.stderr.strip()[:48]), None
        if shutil.which("ufw"):
            return tr("ufw is INACTIVE: a block would have no effect (enable it or decide yourself)"), None
        return tr("no ufw or nftables: no safe block executor on this host"), None
    if kind == "reverse_shell" and target.get("ip"):
        ip = selfnet.canon(target["ip"])   # 03-H6: `::ffff:C2` de un socket AF_INET6 es IPv4 en el cable
        if ip is None:
            return tr("invalid IP ({ip}): no action taken", ip=printable(str(target["ip"]))), None
        fam = ipaddress.ip_address(ip).version
        port, exe = target.get("port"), str(target.get("exe") or "")
        actions, reverts = [], []
        own_pids = [p for p in target.get("pids") or [] if isinstance(p, int)]
        owner = next((u for p in own_pids if (u := _proc_uid(p)) is not None), None)
        # el comienzo del ataque (su primera señal, o la primera vez que la cuenta habló con ese destino), nunca el
        # nacimiento de la shell, que elige el atacante (verificación S-S1)
        keep = c2_keep_reason(ip, port, owner, own_pids, since=attack_since(owner, ip, port), proven=True) \
            if isinstance(port, int) else None
        # 1) cortar el canal: el rc de `nft add element` es fiable; el de `ss -K` no lo es
        #    (devuelve 0 sin cortar nada si el kernel no trae INET_DIAG_DESTROY).
        if keep:
            actions.append(tr("the channel to {ip}:{port} is not cut: {why}", ip=ip, port=port, why=keep))
        elif isinstance(port, int) and 0 < port < 65536 and _nft_available() and _nft_setup():
            # sin plazo para Arx, como el C2 de una intrusión: lo que vuelve a llamar a casa a la hora no ha terminado
            # (en el kernel, el plazo largo que Arx renueva: 03-H5). 03-H8: anotado antes de tocar el kernel
            c2 = {"tool": "nft_c2", "ip": ip, "port": port}
            with _write_ahead(finding, c2, None, decision="pending", group=f"revshell:{ip}:{port}") as w:
                r = _nft_put_rv(c2, w.ttl_min)
                if r.returncode == 0:
                    w.commit()
            if r.returncode == 0:
                reverts.append(c2)
                actions.append(tr("C2 channel cut in nftables ({ip}:{port}) with no time limit, until you decide "
                                  "(arx blocks)", ip=ip, port=port) if not w.degraded else
                               tr("C2 channel cut in nftables ({ip}:{port})", ip=ip, port=port) + w.note)
        if not reverts and not keep:
            actions.append(tr("the C2 channel IS STILL OPEN (no usable nftables)"))
        # 2) suspender SOLO el proceso dueño, nunca por nombre. Con su nacimiento (pid, inicio) es el mismo
        #    proceso aunque ya haya hecho exec a otro programa conservando el socket (B52); sin él (un target
        #    antiguo), solo si /proc/<pid>/exe sigue siendo el mismo binario.
        births = target.get("births") if isinstance(target.get("births"), dict) else {}
        stopped, kept = [], {}
        cands = [p for p in target.get("pids") or [] if isinstance(p, int) and p > 1 and p != os.getpid()]
        plan = {"tool": "sigstop", "exe": exe, "pids": cands, "pid_only": True,
                **({"births": {k: v for k, v in births.items() if k in {str(p) for p in cands}}} if births else {})}
        with _write_ahead(finding, plan) as w:   # 03-H8: anotado antes de pararlos
            if exe.startswith("/") and cands and not w.ok:
                actions.append(w.refusal)
            elif exe.startswith("/"):
                _prepare_hold(finding)
                for pid in cands:
                    start = births.get(str(pid))
                    # con su nacimiento (pid, inicio) es el mismo proceso aunque haya hecho exec (B52); sin él, solo si
                    # /proc/<pid>/exe sigue siendo el mismo binario (y su nacimiento de ahora queda anotado: retenerlo
                    # o soltarlo después es a ESE proceso, 03-H10). Por pidfd: nada llega a quien herede el número
                    ident = {"birth": start} if isinstance(start, int) else \
                        {"exe": exe, **({"birth": b} if (b := procsig.birth_of(pid)) is not None else {})}
                    if _signal(pid, signal.SIGSTOP, **ident):
                        stopped.append(pid)
                        if isinstance(ident.get("birth"), int):
                            kept[str(pid)] = ident["birth"]
            if stopped:
                revert = {"tool": "sigstop", "exe": exe, "pids": stopped, "pid_only": True,
                          **({"births": kept} if kept else {})}
                # el texto de siempre de la suspensión (retenida o con su SIGCONT a la hora) y, si entró, el congelador
                actions.append(_suspended_text(finding, revert, len(stopped))
                               + _hold(finding, revert))   # 03-H10: retenido, en el congelador
                w.commit(revert)
                reverts.append(revert)
            elif w.ok or not cands:
                actions.append(tr("no live process to suspend"))
        if not reverts:
            return " · ".join(actions), None
        return " · ".join(actions), reverts[0]
    return tr("proposal (no safe automatic executor for this type)"), None


# Un hallazgo de ESTADO (un fichero desviado, un SUID nuevo, una cuenta con uid 0) sale en cada barrido que lo mira
# mientras siga ahí. Cuando uno de esos barridos ya no lo ve, se anota que se fue (`gone_at`); si vuelve, es OTRA VEZ,
# aunque su huella ya se conociera. Piloto B, f5-lenta-2: la misma concesión de sudoers que se había limpiado 16 h antes
# volvió letra a letra con las mismas huellas (`integrity|ruta|sha`) y no dio ningún crit. Lo de comportamiento
# (puertos, procesos, ejecutables) va y viene por naturaleza: queda fuera, como antes.
def state_scope(f: dict) -> str | None:
    """Qué barrido ve este hallazgo de estado: "files" (integridad, en el completo), "suid" (cuando se miran los SUID),
    "uid0" (cuentas) o "ports" (puertos en escucha, en cada barrido); None si no es de estado. Vale para un hallazgo y para su entrada guardada (mismos kind e item)."""
    kind = f.get("kind")
    if kind == "uid0_account":
        return "uid0"
    if kind == "listen_ports":  # piloto E (d13, observe): el mismo puerto reabierto un día después no volvía a avisar
        return "ports"
    if kind == "sysctl_weakened":  # ATT&CK A5: ASLR apagado otra vez tras restaurarlo no avisaba
        return "sysctl"
    if kind in ("suid_new", "sgid_new", "file_caps_new") or kind == "integrity" and f.get("item") == "suid_set":
        return "suid"
    return "files" if kind == "integrity" else None


def settle_state(present: set, scopes: set, now=None) -> int:
    """Tras un barrido que miró `scopes`: lo de esos ámbitos que no salió en él (`present`, sus huellas) se anota como
    ido. Devuelve cuántos. Solo escribe si alguno cambia."""
    now = now or _now()
    with config.locked():
        st = _read_findings()
        if _pending_seen:
            _merge_pending(st)
        gone = [fp for fp, e in st.items() if isinstance(e, dict) and not e.get("gone_at") and fp not in present
                and state_scope(e) in scopes]
        for fp in gone:
            st[fp] = {**st[fp], "gone_at": _iso(now), **({"gone_o": m} if (m := _obs_for(now)) else {})}
        pruned = False
        if _mono() - _pruned_at[0] >= PRUNE_EVERY_S:
            _pruned_at[0] = _mono()
            pruned = _prune_findings(st, now)
        if gone or pruned:
            _save_findings(st)
    return len(gone)


# Revisión independiente (baja): la hora de la decisión viaja a las acciones (lo que ya estaba bloqueado se mide con
# ella, y el registro nace con ella), sin cambiar la firma de cada ejecutor. Por hilo.
_decision = threading.local()


def _decision_now():
    return getattr(_decision, "now", None)


# Revisión independiente (H, diseño 7a): con el cerrojo de estado suelto durante la acción (04-M2), dos `handle` del
# MISMO hallazgo a la vez (el hilo de exec y el barrido; el guardián y un `arx guard --once --enforce`) actuaban los
# dos: dos registros, dos acciones del freno (minero 1/10, fuerza bruta 2/10 en la VM). Ahora cada hallazgo reserva su
# huella mientras se decide y se actúa: un `flock` por franja (ACT_STRIPES ficheros en /run/arx/act, por el hash de la
# huella), tomado ANTES que el cerrojo de estado (orden: franja → estado, siempre igual; nadie toma una franja con el
# estado tomado). El segundo espera a que el primero termine y entonces ve «ya contenido». Si la espera vence (otro
# atascado más de ACT_WAIT_S), sigue sin reserva: nunca se queda sin contener por esperar.
ACT_STRIPES = 256
ACT_WAIT_S = 120.0
_stripe_stopped: dict[int, dict] = {}


@contextlib.contextmanager
def _reserve_fp(fp: str):
    try:
        import fcntl
    except ImportError:
        yield
        return
    base = config.run_dir() or config.state_dir()
    n = int(hashlib.sha1(str(fp).encode("utf-8", "surrogateescape")).hexdigest()[:4], 16) % ACT_STRIPES
    fd = None
    try:
        (base / "act").mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(base / "act" / f"{n:02x}.lock", os.O_RDONLY | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
        # revisión N9: un titular PARADO (un `arx` con Ctrl+Z que tiene la franja) haría esperar ACT_WAIT_S cada vez;
        # como en config.locked (R10), mientras siga siendo ese proceso y siga parado, la espera es casi cero
        wait = ACT_WAIT_S
        held = _stripe_stopped.get(n)
        if held:
            now_st = config._proc_state(held["pid"])
            if now_st and now_st.get("state") in ("T", "t") and now_st.get("start") == held.get("start"):
                wait = config.STOPPED_HOLDER_WAIT_S
            else:
                _stripe_stopped.pop(n, None)
        deadline = time.monotonic() + wait
        delay = 0.005
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                _stripe_stopped.pop(n, None)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    h = config._holder(fd)
                    if h and h.get("state") in ("T", "t"):
                        _stripe_stopped[n] = h
                    os.close(fd)
                    fd = None
                    break
                time.sleep(delay)
                delay = min(delay * 2, 0.05)
    except OSError:
        if fd is not None:
            os.close(fd)
        fd = None
    try:
        yield
    finally:
        if fd is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)


def handle(finding: dict, enforce: bool = False, authorized: bool = False,
           cfg: dict | None = None, now=None) -> dict:
    """Decide y registra la respuesta a un hallazgo (ver `_handle`)."""
    now = now or _now()
    prev = _decision_now()
    _decision.now = now
    try:
        if config.holds("state"):   # quien llama ya tiene el estado: tomar la franja después rompería el orden
            return _handle(finding, enforce, authorized, cfg, now)
        with _reserve_fp(fingerprint(finding)):
            return _handle(finding, enforce, authorized, cfg, now)
    finally:
        _decision.now = prev


def _handle(finding: dict, enforce: bool = False, authorized: bool = False,
            cfg: dict | None = None, now=None) -> dict:
    """Decide y registra la respuesta a un hallazgo. Devuelve el desenlace.

    `outcome["new"]` es True solo la primera vez que se ve esta amenaza: es la señal que
    usan las alertas y el motor LLM para no repetirse cada barrido.
    """
    now = now or _now()
    plan = classify(finding)
    if plan.get("recheck_tx"):   # esperar a que cierre la transacción, como mucho media hora (un cerrojo retenido)
        try:
            since = float((config.read_json(_findings_path(), {}).get(fingerprint(finding)) or {}).get("recheck_tx") or 0)
        except (TypeError, ValueError):
            since = 0.0
        if since and now.timestamp() - since > TX_WAIT_MAX_S:
            plan = classify(finding, tx_wait_over=True)
    tier = plan["tier"]
    fp = fingerprint(finding)
    burst = finding.get("burst") if isinstance(finding.get("burst"), dict) else None  # un estado más de la ráfaga de un fichero
    outcome = {
        "fp": fp,
        "sev": finding.get("sev"),
        "detail": finding.get("detail"),
        "tier": tier,
        "remediation": plan["action"],
        "reversible": plan["reversible"],
        "finding_kind": finding.get("kind"),
        # PID + nacimiento + ejecutable conservan la identidad del exec; también viajan las
        # razones de alerta sin contención. `record` aplica redacción recursiva a todo el outcome.
        "target": finding.get("target") or {},
        # el porqué viaja con el incidente: quien lee una alerta tiene que poder decidir con él
        "why": finding.get("why"),
    }
    from arx.modules.selfprofile import section
    batch = _batch_state()
    with config.locked():
        with section("handle.read_findings"):
            st = _read_findings()  # lo de disco; lo pendiente se suma al guardar (`_merge_pending`)
        if batch["depth"] and batch["entries"]:   # 04-M3: lo de este barrido que aún no está en disco
            st.update({k: dict(v[0]) for k, v in batch["entries"].items()})
        on_disk = fp in st and fp not in batch["entries"]
        entry = st.get(fp)
        if isinstance(entry, dict):
            entry = dict(entry)   # se cambia abajo: una copia (la de `_read_findings` es la de su caché)
        back = isinstance(entry, dict) and bool(entry.get("gone_at"))  # se fue y vuelve: otra vez (reinfección)
        # W12: un SUID/SGID puesto OTRA vez (otro acto de auditd sobre la misma ruta) es otra vez, aunque el barrido de
        # cada hora no haya llegado a ver que se fue entre medias
        act = (finding.get("target") or {}).get("act") if finding.get("kind") in ("suid_new", "sgid_new") else None
        again = bool(act) and isinstance(entry, dict) and not back and entry.get("act") != act
        # B97: lo que se dejó para cuando terminara una transacción de paquetes se juzga otra vez, como nuevo
        recheck = isinstance(entry, dict) and bool(entry.get("recheck_tx")) and not plan.get("recheck_tx")
        if recheck:
            entry.pop("recheck_tx", None)
        outcome["new"] = entry is None or back or again or recheck
        if back:
            outcome["reappeared"] = entry.pop("gone_at")
            entry.pop("gone_o", None)
        elif again:
            outcome["reappeared"] = entry.get("last_seen")
        entry = entry or {"first_seen": _iso(now), "seen": 0, "kind": finding.get("kind"),
                          "detail": finding.get("detail"), "set": finding.get("set"),
                          "item": finding.get("item"), "vaccine": finding.get("vaccine"),
                          "ip": (finding.get("target") or {}).get("ip"),
                          **({"human_cleared": True} if finding.get("kind") == "login_users" and _was_cleared(fp) else {})}
        entry["seen"] += 1
        entry["last_seen"] = _iso(now)
        if (m := _obs_for(now)) is not None:
            entry["seen_o"] = m
        if plan.get("recheck_tx") and not entry.get("recheck_tx"):
            entry["recheck_tx"] = now.timestamp()
        if act:
            entry["act"] = act
        revised = bool(burst) and not outcome["new"]
        if revised:  # el mismo incidente con el estado más reciente (lo nuevo ya lo trae `entry`)
            entry["detail"] = finding.get("detail")
            outcome["revision"] = burst.get("n")
            if burst.get("phase") in ("escalated", "closing"):
                outcome["renotify"] = burst["phase"]  # lo que el barrido siguiente avisa aunque no sea nuevo

        reason = protected_reason(finding, cfg) if tier == 1 else None
        if tier == 0:
            status = tr("observed and logged")
        elif tier == 1 and reason:
            outcome["tier"] = 0
            status = tr("protected ({reason}): observed only", reason=reason)
        elif tier == 1 and (blk := _active_block(fp, now)):
            status = tr("already contained (active block {blk})", blk=_until(blk))
            with config.released():   # 04-M2: la acción, sin retener el cerrojo (cada paso toma el suyo)
                n = _extend_containment(blk) if enforce else 0
            if n:
                status += tr(" · and {n} new process(es) of the same program", n=n)
            pid = (finding.get("target") or {}).get("pid")
            if enforce and finding.get("kind") == "unexpected_exec" and \
                    pid not in _contained_pids(fp):  # otro proceso del mismo hijo: también, bajo el mismo aviso
                with config.released():
                    more, revert = _contain_process(finding.get("target") or {}, finding)
                if revert:
                    status += f" · {more}"
        elif tier in (1, 2) and (exc := _learned_exception(finding)):
            # E6: lo confirmaste tú como normal. Queda en el registro, sin acción ni aviso, hasta que caduque
            outcome["tier"] = 0
            outcome["learned"] = exc.get("expires")
            status = tr("matches what you confirmed as normal on {at} (until {until}): logged, no action. To undo it:  "
                        "arx ai learned --forget {bfp}", at=str(exc.get("at"))[:10], until=str(exc.get("expires"))[:10],
                        bfp=finding.get("bfp"))
        elif tier == 1 and (rev := _reverted_by_you(finding)):
            # E5: lo deshiciste tú. El mismo comportamiento no se vuelve a contener solo: se vigila y se avisa
            outcome["tier"] = 0
            outcome["reverted_before"] = rev.get("at")
            status = tr("you reverted this same behavior on {at}: watching it, not acting again on my own. To have "
                        "Arx act again:  arx ai decisions --forget {bfp}", at=str(rev.get("at"))[:16],
                        bfp=finding.get("bfp"))
        elif tier == 1 and enforce and finding.get("kind") in NET_ORIGIN_KINDS \
                and (finding.get("target") or {}).get("ip") \
                and (entry.get("blocked_before") or repeat_ttl((finding.get("target") or {})["ip"], now) > DEFAULT_TTL_MIN) \
                and not breaker_tripped(now, finding.get("sev"), finding):
            # Quien vuelve (con la misma huella tras caducar su bloqueo, o con otra: la de la fuerza bruta cambia con
            # el número de fallos) se bloquea otra vez y más tiempo, sin preguntar: es el mismo ataque (servidor
            # de pruebas, 2026-12-10). Antes quedaba como Tier 2 pendiente y sin bloqueo.
            ttl = repeat_ttl((finding.get("target") or {})["ip"], now) if finding.get("kind") in ESCALATE_KINDS \
                else DEFAULT_TTL_MIN
            with config.released():   # 04-M2
                status, revert = _net_block(finding, cfg, now, ttl)
            if revert and revert.get("existing"):
                # 07-#7: sigue bloqueada (el mismo ataque, con otra cuenta de fallos): ni ha vuelto ni es otra acción
                outcome["revert"] = revert
            elif revert:
                entry.pop("blocked_before", None)
                outcome["revert"], outcome["repeat_ttl_min"] = revert, ttl
                _note_action(now, finding=finding)
                status = tr("came back: blocked again, for longer ({d}) · {done}", d=_span_text(ttl), done=status)
            elif entry.get("blocked_before"):   # no se pudo bloquear (sin nft, ufw inactivo): decide una persona
                outcome["tier"] = 2
                pid = _add_pending(finding, {"action": tr("{action}: REAPPEARED after the block expired",
                                                          action=plan['action'])})
                outcome["pending_id"] = pid
                status = tr("reappeared after the block expired → your call: arx authorize {pid}  ·  "
                            "or accept: arx accept {fp}", pid=pid, fp=fp) + f" · {status}"
        elif tier == 1 and entry.get("blocked_before") and enforce and _hold_worthy(finding, {"tool": "sigstop"}) \
                and not breaker_tripped(now, finding.get("sev"), finding):
            # Volvió tras caducar su bloqueo y sigue con señales claras de daño (en pruebas, el bot siguió
            # así). Con la retención no hay bucle de bloquear y soltar: se suspende otra vez y queda retenido hasta que
            # decidas; la decisión de terminarlo queda pendiente. También lo que se escapó con una versión anterior.
            pid = _add_pending(finding, {"action": tr("{action}: REAPPEARED after the block expired",
                                                      action=plan['action'])})
            outcome["pending_id"] = pid
            with config.released():   # 04-M2
                done, revert = _execute_tier1(finding, cfg)
            if revert:
                _note_action(now, finding=finding)
                for b in (blocks := _load_blocks()):
                    if b.get("fp") == fp and b.get("revert") == revert:   # retenido ya: no espera a otra hora
                        b["expires_at"], b["held_at"] = None, _iso(now)
                        b.pop("exp_o", None)
                _save_blocks(blocks)
                outcome["revert"] = revert
                status = tr("came back after its block expired, with clear signs of harm: {done} · arx authorize "
                            "{pid} ends it", done=done, pid=pid)
            else:
                outcome["tier"] = 2
                status = tr("reappeared after the block expired → your call: arx authorize {pid}  ·  "
                            "or accept: arx accept {fp}", pid=pid, fp=fp) + f" · {done}"
        elif tier == 1 and entry.get("blocked_before"):
            outcome["tier"] = 2
            pid = _add_pending(finding, {"action": tr("{action}: REAPPEARED after the block expired",
                                                      action=plan['action'])})
            outcome["pending_id"] = pid
            status = tr("reappeared after the block expired → your call: arx authorize {pid}  ·  "
                        "or accept: arx accept {fp}", pid=pid, fp=fp)
        elif tier == 1 and not enforce:
            outcome["would_act"] = True   # W6: el informe «esto habría bloqueado hoy» lo cuenta por este campo
            status = tr("automatic proposal: enable --enforce to apply")
        elif tier == 1 and (budget := OWN_BUDGET.get(finding.get("kind"))) and \
                len(recent_actions(now, budget)) >= MAX_THROTTLES_PER_HOUR:
            status = tr("automatic slow-downs: already {n} in the last hour → observing only",
                        n=MAX_THROTTLES_PER_HOUR)
        elif tier == 1 and not OWN_BUDGET.get(finding.get("kind")) \
                and breaker_tripped(now, finding.get("sev"), finding) \
                and not (finding.get("target") or {}).get("stopped"):
            # lo que el vigilante ya congeló se registra igual: si no, quedaría congelado sin forma de soltarlo
            status = tr("SAFETY BRAKE: too many automatic actions in the last hour for {what} → observing only",
                        what=brake_origin(finding) or brake_class(finding))
        elif tier == 1:
            with config.released():   # 04-M2: nft, systemctl o usermod, sin que la CLI y Telegram esperen detrás
                if finding.get("kind") in NET_ORIGIN_KINDS and (finding.get("target") or {}).get("ip"):
                    status, revert = _net_block(finding, cfg, now, DEFAULT_TTL_MIN)
                else:
                    status, revert = _execute_tier1(finding, cfg)
            if revert:
                outcome["revert"] = revert
                try:   # W11: a AbuseIPDB, solo si lo activaste (en otro hilo; nunca espera)
                    from arx.modules import intel
                    if not syn_only(finding):   # revisión D2: lo que solo tiene SYN es falsificable: no sale
                        intel.queue_report(finding)
                except Exception as _err:  # noqa: BLE001
                    vitals.swallowed("response._handle", _err)
                    pass
                # lo que el vigilante ya congeló no gasta el freno: en una cadena de ataque, el cupo
                # queda para lo que aún necesita decisión (B48, prueba real F2). Tampoco lo que ya estaba bloqueado
                # (07-#7): no es una acción nueva
                if not (finding.get("target") or {}).get("stopped") and not revert.get("existing"):
                    if own := OWN_BUDGET.get(finding.get("kind")):
                        _note_action(now, own, finding)
                    else:
                        _note_action(now, finding=finding)
                if finding.get("set"):  # lo primero que quiere saber quien acaba de instalar algo
                    status += tr(" · if legitimate:  arx accept {fp}", fp=fp)
        elif tier == 2 and (blk := _active_block(fp, now) or _lock_of(finding)):
            status = tr("already authorized and active {blk}", blk=_until(blk))
        elif tier == 2 and entry.get("human_cleared"):
            status = tr("you unlocked it: observed only (make it normal with: arx accept {fp})",
                        fp=fp)
        elif authorized:
            status = tr("authorized by word ✓")
        else:  # tier 2
            pid = _add_pending(finding, plan)
            outcome["pending_id"] = pid
            status = tr("PENDING (id {pid}): authorize with: arx authorize {pid}", pid=pid)
        outcome["status"] = status

        changed = entry.get("status") != status
        entry["status"] = status
        st[fp] = entry
        if outcome["new"] or changed or revised or _mono() - _seen_flushed[0] >= SEEN_FLUSH_S:
            prior = _pending_seen.pop(fp, None)  # lo que este hallazgo llevaba sin volcar, a su cuenta (con la hora de ahora)
            if prior:
                entry["seen"] += prior["n"]
            if batch["depth"]:   # 04-M3: una escritura por barrido, al cerrar el lote
                was = batch["entries"].get(fp)
                batch["entries"][fp] = (entry, was[1] if was else on_disk)
            else:
                # releyendo (04-M2): mientras se actuaba, con el cerrojo suelto, otro proceso pudo cambiar el fichero
                _flush_batch({fp: (entry, on_disk)})
        else:  # un hallazgo conocido, con el mismo estado: una vista más, sin tocar el disco
            p = _pending_seen.setdefault(fp, {"n": 0, "last": entry["last_seen"]})
            p["n"] += 1
            p["last"] = entry["last_seen"]
    if outcome["new"] or changed or revised:  # registrar solo lo nuevo o lo que cambia, no cada barrido
        from arx.modules import explain  # M1: evidencia y acciones del incidente (campos opcionales)
        inc = {"kind": "incident", **outcome}
        try:  # E6: la huella del comportamiento tal como se vio, para `arx ai learned add` (no la rehace después)
            from arx.ai import fingerprint as bfp
            beh = bfp.behavior_of(finding)
            inc["bfp"], inc["bfp_parts"] = beh["fp"], beh["parts"]
        except Exception as _err:  # noqa: BLE001
            vitals.swallowed("response._handle", _err)
            pass
        if (ev := explain.evidence_of(finding)):
            inc["evidence"] = ev
        if (acts := explain.actions_for(inc)):
            inc["actions"] = acts
        record(explain.cap_incident(inc))
    return outcome
