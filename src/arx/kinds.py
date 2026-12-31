"""Arx · kinds: el catálogo de los tipos (`kind`) de hallazgo y de línea del registro (revisión 0.1.2, 05-B R3).

Un sitio para lo que antes estaba repartido en response (el plan por tipo, la clase del freno, los conjuntos que
deciden qué se contiene sin --enforce o qué escala, y qué barrido ve cada hallazgo de estado). response deriva de aquí
sus tablas con los nombres de siempre. Las pruebas exigen que todo `kind` que el código escribe esté catalogado, y que
las tablas por tipo de otros módulos (ATT&CK, IA, aprendizaje) solo nombren tipos que existen: añadir una detección
es añadirla aquí. En ejecución nada se vuelve estricto: un tipo desconocido sigue recibiendo el plan por defecto.

Solo depende de i18n: lo pueden cargar el gate, la consola y la exportación sin traer el motor de respuesta. Los textos
del plan van con N_ y se traducen al mostrarse.
"""
from __future__ import annotations

from types import MappingProxyType
from typing import Mapping, NamedTuple, TypedDict

from arx.i18n import N_


class Plan(NamedTuple):
    """La respuesta propuesta para un tipo: nivel (0 observar, 1 automático y reversible, 2 humano), la acción, si se
    puede deshacer y por qué ese nivel. `action` y `why` son textos fuente (se traducen con tr al mostrarlos)."""
    tier: int
    action: str
    reversible: bool
    why: str


class KindSpec(NamedTuple):
    plan: Plan | None = None     # sin plan: el de por defecto (observar)
    scope: str | None = None     # qué barrido ve el hallazgo de estado (ver response.state_scope)
    brake: str | None = None     # la clase del freno de acciones automáticas (net, proc, svc)
    tags: frozenset = frozenset()


class Finding(TypedDict, total=False):
    """La forma de un hallazgo (solo para leer el código: en ejecución sigue siendo un dict)."""
    kind: str
    sev: str
    detail: str
    target: dict
    item: str
    fp_key: str
    why: str
    provenance: dict
    harm: object
    container: dict


# kind → (tier, acción de remediación, reversible, por qué ese nivel)
_PLANS: dict[str, tuple[int, str, bool, str]] = {
    # W5 (0.1.0): el gate ya lo paró antes de que corriera; lo que queda es avisarte y mirar quién lo intentó
    "gate_denied": (0, N_("already stopped before it ran: alert"), True,
                    N_("the gate denied the exec; the service that tried deserves a look (arx explain)")),
    "gate_would_deny": (0, N_("log (the gate is observing)"), True,
                        N_("in prevent mode this would have been denied; if it is legitimate: arx gate allow")),
    "gate_unknown": (0, N_("log and alert"), True,
                     N_("someone opened a sensitive file and part of who it was could not be read: worth a look (arx gate log)")),
    "gate_pending": (0, N_("it ran, and it waits for you: alert"), True,
                     N_("a service in its first week ran something that not only root could put there; it is blocked after that "
                        "week unless you accept it")),
    "gate_avalanche": (0, N_("log and alert"), True,
                       N_("something general (an update, a setting) broke several services at once: for an hour the gate watches "
                          "them instead of stopping them, and then it prevents again by itself")),
    "integrity": (2, N_("revert the critical file to a known good copy"), True,
                  N_("altering credentials or system files is sensitive → needs your word")),
    "listen_ports": (1, N_("block the port in the firewall (temporary, auto-expires)"), True,
                     N_("blocking a port is reversible and contains new exposure")),
    "executables": (1, N_("suspend the process (SIGSTOP) for analysis"), True,
                    N_("suspending is reversible (SIGCONT); it does not destroy evidence")),
    "processes": (1, N_("suspend the process (SIGSTOP) for analysis"), True,
                  N_("suspending is reversible (SIGCONT); it does not destroy evidence")),
    # M1: la siembra de un gate que arrancó sin su estado sellado: sin confirmar, no intocable, alto
    "egress_unconfirmed": (0, N_("log it; look at them, and if they are all yours:  arx accept --egress-seen"), True,
                           N_("without its sealed state Arx cannot know they were there before: anyone with root may "
                              "have put them")),
    # M1: la siembra única de los servidores de salida del sistema, al actualizar: se dice, nadie la aceptó
    "egress_seeded": (0, N_("log it; look at them, and if they are all yours:  arx accept --egress-seen"), True,
                      N_("they were in the system's files when Arx was updated: Arx took them once, without an account "
                         "accepting them")),
    # un espejo de paquetes o un proxy nuevo que declara el sistema: Arx no lo toma por uno de sus destinos hasta aceptarlo
    "egress_hosts": (0, N_("log it; if it is yours, accept it and Arx never cuts it:  arx accept"),
                     True, N_("the system declares it in a file root writes without an account: Arx does not take it "
                              "as one of its own destinations until you accept it")),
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
    "kernel_module_request": (0, N_("log and alert"), True,
                              N_("the module did not load; who asked for it is what deserves a look")),
    "kernel_module_hidden": (0, N_("log and alert"), True,
                             N_("a hidden kernel module means the kernel is compromised: reinstall the server")),
    **{k: (0, N_("log and alert"), True,
           N_("the kernel or the system's own tools are lying: nothing inside this server can be trusted to clean it; "
              "isolate it and reinstall it from a trusted image"))
       for k in ("rootkit_taint", "rootkit_hook", "rootkit_bpf", "rootkit_port")},
    # rc10 (4d): el proceso escondido, a un scope propio sin red y congelado por el cgroup; la señal va por pidfd y
    # su nacimiento. El servidor sigue sin ser de fiar.
    "rootkit_process": (1, N_("move the hidden process to its own scope, cut its network and freeze it (the cgroup "
                              "freezer does not go through the kill() a rootkit hooks)"), True,
                        N_("a hidden process is unequivocal; freezing it is reversible, and the kernel still has to be "
                           "treated as compromised (reinstall from a trusted image)")),
    "rootkit_cgroups_unseen": (0, N_("log and alert"), True,
                               N_("without a checked copy of the cgroup tree, hidden processes are not looked for")),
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
    "bot_token_shared": (0, N_("log and alert on every channel; renew the bot's token"), True,
                         N_("only you can give the bot a new token; until then, whoever has it reads the chat")),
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
    "run0_session": (0, N_("log who asked for it"), True,
                     N_("run0 is systemd's own way to open a session of another account, like sudo")),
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
    # 0.1.3 (llave de vida): lo que un testigo de fuera vio de este servidor mientras no hablaba
    "self_life_gap": (0, N_("log and alert"), True,
                      N_("what happened while Arx was not running is not in its log: review the logins, the commands and "
                         "the files of that time (arx findings, arx log verify)")),
    "self_life_back": (0, N_("log and alert"), True,
                       N_("Arx cannot tell a snapshot you restored from files someone replaced: if it was not you, "
                          "reinstall from a copy you trust and change the keys")),
    "self_life_twin": (0, N_("log and alert"), True,
                       N_("the copy has the keys of this server: reinstall Arx on it if it is yours; if it is not, change "
                          "every key and password this disk holds")),
    "self_life_quiet": (0, N_("log"), True, N_("the network was down and the same Arx kept running: nothing to do")),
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
    "disk_read": (0, N_("log and alert (after its first week, the kernel refuses it)"), True,
                  N_("a disk opened in raw gives every file in it: the kernel asks for a window, and a service of this server "
                     "that needs it is accepted once")),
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
    "process_code_changed": (0, N_("log and alert"), True,
                             N_("restarting the service gives it back the code of its files: do it from another session, "
                                "after keeping the evidence; Arx does not stop the service people log in with")),
    "auth_library_unknown": (0, N_("log and alert"), True,
                             N_("remove the library and reinstall the packages of the service, with another session open; "
                                "Arx does not stop the service people log in with")),
    "privileged_unchecked": (0, N_("log and alert"), True,
                             N_("the account's processes keep running; look at what it runs so often, and at the load of "
                                "the server")),
    "bpf_load": (0, N_("log and alert (the kernel already refused it if it came from a session without "
                       "administration)"), True, N_("what the program does (its helpers) is checked at once")),
    "bpf_hook_new": (0, N_("log and alert"), True,
                     N_("a sensor of yours may do it: if it is yours, arx accept; unloading it by hand could stop what it "
                        "protects")),
    "trace_watch_new": (0, N_("log and alert"), True,
                        N_("perf, bpftrace and monitoring agents watch the kernel this way: if it is yours, arx accept")),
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
    "untrusted_update": (1, N_("confine the service: no outbound network, it keeps running (it comes back when the "
                               "update passes the trust checks; if it fails them, until you decide)"),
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
    # 0.1.2 · cobertura-red (revisión 0.1.2, 06-H2, H3, H4, H6, H10, H12): lo nuevo solo actúa donde es inequívoco o con
    # --enforce; lo demás es una señal en la historia de su cuenta (intrusion.py), que es quien decide contener.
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
    # 0.1.2 · egreso: el corte de los servicios vigilados faltó un momento (alguien vació el firewall, o un arranque)
    "table_emptied": (0, N_("log and alert: the cut of the watched services was already put back"), True,
                      N_("reloading the host firewall does it too: if it was not you, look at who did it")),
    "nft_table_changed": (0, N_("log and alert: the table was already written again"), True,
                          N_("it takes root to change that table: if it was not you, look at who did it")),
    "cut_late": (0, N_("log and alert: the cut was already put in place"), True,
                 N_("the service is running as usual, now with its cut: look at why its list did not load before it started")),
    # 0.1.2 · egreso: una cuenta que abre más destinos de los que se anotan por cuenta
    "sensor_flooded": (0, N_("log and alert"), True,
                       N_("each account has its own room in what Arx notes: the others keep theirs; look at what opens so "
                          "many connections")),
    # y lo que se mide antes de darle peso: medio, sin acción y fuera de la historia de la cuenta
    "egress_lasting": (0, N_("log and alert"), True,
                       N_("a channel open day and night can be a new integration: look at the destination")),
    "egress_volume": (0, N_("log and alert"), True,
                      N_("a day with far more data than ever can be a new backup: look at where it goes")),
    # 0.1.3: una interfaz que lleva el tráfico a otra máquina, o un extremo suyo que no estaba
    "net_tunnel": (0, N_("log and alert"), True,
                   N_("a VPN or a link between sites is normal when somebody set it up: check who did and where it goes")),
    # 0.1.3: un servicio o un contenedor con un socket de paquete o crudo que no tenía
    "raw_socket": (0, N_("log and alert"), True,
                   N_("few services need one: check what opened it and whether it came with an update")),
    # 0.1.3: un programa que deja entrar desde fuera sin abrir un puerto
    "remote_access": (0, N_("log and alert"), True,
                      N_("a remote access program is normal when somebody of yours installed it: check who did and which account it runs as")),
    # 0.1.3: quien recibe por UDP o por ICMP y no contesta nunca
    "mute_listener": (0, N_("log and alert"), True,
                      N_("a collector of logs or metrics works like this: check what opened it and who sends to it")),
    # 0.1.3: detrás de un NAT, un puerto público que acaba aquí y antes no
    "nat_port": (0, N_("log and alert"), True,
                 N_("remove it from the router or the provider's console if nobody here asked for it")),
    # 0.1.3: las autoridades de certificación que acepta el servidor
    "ca_root_new": (0, N_("log and alert"), True,
                    N_("if nobody here added it, delete its file and rebuild the list (update-ca-certificates --fresh, or "
                       "update-ca-trust; keytool -delete for Java), and look at who wrote it; if it is yours, accept it")),
    "ca_root_gone": (0, N_("log"), True,
                     N_("if nobody removed it on purpose, install the ca-certificates package again")),
    # 0.1.3: las dependencias de un proyecto
    "dep_install_secrets": (0, N_("log and alert"), True,
                            N_("check that version of the package (when it was published, by whom); if you do not trust it, remove it, "
                               "install with the scripts off (npm ci --ignore-scripts) and change the credentials it read")),
    "dep_install_persist": (0, N_("log and alert"), True,
                            N_("look at that file: if the package has no reason to put it there, remove the file and the package; "
                               "if it is yours, accept it")),
    "dep_install_dest": (0, N_("log and alert"), True,
                         N_("check that the package downloads something from there (its documentation says it)")),
    # 0.1.3: quién junta datos y a dónde los manda
    "data_out": (0, N_("log and alert"), True,
                 N_("if it is a new backup or a move of yours, accept the destination; if not, contain that account, block the "
                    "destination, and take what was packed as known by others: change the passwords and keys in it")),
    "data_gathered": (0, N_("log"), True, N_("nothing to do if it is your backup or your export")),
    # 0.1.3: la red de al lado
    "gateway_changed": (0, N_("log and alert"), True,
                        N_("if somebody replaced the router, nothing to do; if not, find the machine with that address on the switch")),
    "gateway_contested": (0, N_("log and alert"), True,
                          N_("find the machine with that address (the switch says on which port it is) and take it off the network; "
                             "a fixed entry for the real gateway (ip neigh replace ... nud permanent) protects this server meanwhile")),
    "dhcp_changed": (0, N_("log and alert"), True,
                     N_("check that the gateway and the DNS servers it gave are yours")),
    "dhcp_rogue": (0, N_("log and alert"), True,
                   N_("take that DHCP server off the network, renew the address and check the gateway and the DNS servers")),
    "iface_promiscuous": (0, N_("log and alert"), True,
                          N_("find out which program asked for it (ss -0 -p shows who has a packet socket); if it is your monitor, "
                             "accept it")),
    # 0.1.3: dos contenedores con la misma dirección de red, o uno con demasiadas
    "box_address": (0, N_("log and alert"), True,
                    N_("a container has one address of its own: check which of them was started or changed last")),
    # lo aprendido, vuelto a mirar: contra las vacunas y la reputación cada día, y un resumen al terminar de aprender
    "learned_bad": (0, N_("log and alert"), True,
                    N_("a shared address can carry other people's reputation: look at what opens the connection")),
    "learned_odd": (0, N_("log: it is a list to go through once"), True,
                    N_("many are normal (a peer or a server configured by its address): accept the ones that are yours")),
    "ssh_lateral": (0, N_("log and alert; the account's story decides the containment"), True,
                    N_("an SSH jump is one step: with an unknown login or a dropped program, the account is contained")),
    "kube_token_read": (0, N_("log and alert"), True,
                        N_("if the application or your tools now read it, accept it; if not, look at who entered the pod and renew its service account")),
    "kube_api_client": (0, N_("log and alert"), True,
                        N_("if the workload needs it, accept it; if not, give it no token (automountServiceAccountToken: false) and limit its network")),
    "kube_rbac_change": (0, N_("log and alert"), True,
                         N_("only you know if you made it: accept it, or remove the binding and renew the credentials of whoever made it")),
    "kube_job_new": (0, N_("log and alert"), True, N_("only you know if you created it: accept it, or delete the job and look at what it ran")),
    "kube_exec": (0, N_("log and alert"), True, N_("only you know if it was you: accept it, or look at what was run in that pod and with which account")),
    "kube_kubelet_open": (0, N_("log and alert"), True, N_("close it in the kubelet configuration; if something needs it as it is, accept it")),
    "kube_audit_missing": (0, N_("log and alert"), True, N_("turn the audit log on, or accept that these changes are not followed here")),
    "container_image_new": (0, N_("log and alert"), True,
                            N_("only you know if you deployed it: accept it, or stop the container and look at who started it")),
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
    "web_page_modified": (0, N_("log and alert"), True,
                          N_("putting the page back is yours to do: only you know which copy is the good one")),
    "web_memory_code": (0, N_("log and alert"), True,
                        N_("restarting the service clears the code and the evidence with it: keep a copy of the process "
                           "first")),
    "unit_power": (0, N_("log and alert, and refuse it when the kernel shield is on and the service is already known"), True,
                   N_("only you know whether the service changed: accepting it adds it to that service alone")),
    # 0.1.3 · B50 (libro de accesos): dos fuentes sanas que no cuadran sobre un acceso por SSH
    "access_key_unknown": (0, N_("log and alert"), True,
                           N_("closing a login that sshd accepted could lock you out: look at the session first")),
    "access_unlogged": (0, N_("log and alert"), True,
                        N_("closing a login that sshd accepted could lock you out: look at the session first")),
    "access_password_unmatched": (0, N_("log and alert"), True,
                                  N_("closing a login that sshd accepted could lock you out: look at the session "
                                     "first")),
    "web_scan": (0, N_("log and alert"), True, N_("a scan of the site is noise until something answers it")),
    # H21 (campo de rc3): la fuerza bruta SSH repartida por debajo del umbral; lo que se bloquea son sus direcciones
    "ssh_campaign": (0, N_("log and alert; each address of the campaign with enough proof is blocked on its own"), True,
                     N_("blocking a whole campaign by its pattern would also cut whoever mistypes a password once: "
                        "only addresses that already failed several times like the campaign are blocked")),
    "web_attack": (0, N_("log"), True, N_("attack attempts are recorded for that address's story")),
    "landlock_reverted": (0, N_("log and alert"), True,
                          N_("the confinement was removed so the service runs: propose it again later")),
    # 0.1.2 (L4-7, L4-8): montajes FUSE de usuario e hilos atascados
    "fuse_user_mount": (0, N_("log and alert"), True,
                        N_("an account's FUSE filesystem that root can enter may answer anything, or never answer")),
    "sensor_hung": (0, N_("log and alert"), True,
                    N_("Arx frees its own thread (or restarts itself); the filesystem's owner can mount it again")),
    "kernel_switch": (0, N_("log and alert outside the host; Arx sets it back to 1 by itself"), True,
                      N_("Arx's kernel programs need it: whoever changes it is worth knowing")),
    # decisión 0.1.2: con lockdown=integrity aprobado, lo que no cargaría tras reiniciar
    "boot_module_unsigned": (0, N_("log and alert"), True,
                             N_("signing the module or undoing the proposal before rebooting is your call")),
    # 0.1.3 (A06): lo que arranca el servidor, abierto y comparado. Rehacerlo es de quien lo administra
    "boot_content_foreign": (0, N_("log and alert, with the command that rebuilds it"), True,
                             N_("rebuilding what starts the server is your call, and it has to be before it restarts")),
    "boot_content_new": (0, N_("log and alert, with the command that rebuilds it"), True,
                         N_("a hook or a module of yours is accepted once (arx accept)")),
    "boot_unreadable": (0, N_("log and alert, with the command that rebuilds it"), True,
                        N_("what Arx cannot open it compares whole")),
    # 0.1.3 (F1): una cuenta nueva que puede instalar programas o hacerlo todo; F1 solo avisa (contener es F3)
    "account_new_powerful": (0, N_("log and alert"), True,
                             N_("a new account may be one you created: look at it (arx users explain) and decide")),
    # 0.1.3 (F1, §9-5): cada cuenta nueva (de nivel 0-2) y cada cambio de nivel de una cuenta que ya existía
    "account_new": (0, N_("log and alert"), True,
                    N_("a new account may be one you created: look at it (arx users explain) and decide")),
    # 0.1.3: what a signed package did when it was installed, in one incident
    "package_installed": (0, N_("log and alert"), True,
                          N_("a signed package was installed: whether it belongs here is your call")),
    "package_removed": (0, N_("log and alert"), True,
                        N_("a package was removed with the package manager: whether it was still needed is your call")),
    # 0.1.3 (F2): the per-account action log was edited, cut, replaced or lost its chain
    # 0.1.3 (F3): each item of a containment a person ordered (arx users contain), in arx undo
    "account_contained": (0, N_("contained by a person: each item is in arx undo"), True,
                          N_("someone with an Arx account decided it after seeing the list")),
    "account_reverted": (0, N_("reverted by a person: each step is in arx undo"), True,
                         N_("what was undone was chosen item by item: arx users revert <account> --undo puts it back")),
    "actions_log_tamper": (0, N_("log and alert"), True,
                           N_("whoever hides what an account did edits its record: compare with the anchors "
                              "(arx users actions --verify)")),
    # 0.1.3 (B48): the book of steps of 90 days, and the story its separate steps tell of a service
    "risk_book_tamper": (0, N_("made again from the incident log, and alert"), True,
                         N_("whoever comes back little by little gains if the earlier steps are forgotten: look at who was "
                            "root when it changed")),
    "risk_book_clock": (0, N_("log, and nothing is forgotten until the date has held for a day"), True,
                        N_("a date that jumps must not make the earlier steps expire: if the server was running, look at "
                           "who changed it")),
    "slow_story": (0, N_("log and alert"), True,
                   N_("separate steps over days need a person: look at what the service runs, or say it is legitimate")),
    # 0.1.3 (F2 review): an account went past its daily quota in the action log (a flood pushes nobody out)
    "actions_flood": (0, N_("log and alert"), True,
                      N_("a flood of small actions is how someone tries to bury an intrusion: look at what that "
                         "account did (arx users actions)")),
    "account_level_changed": (0, N_("log and alert"), True,
                              N_("more or less power may be the change you made: look at it (arx users explain) and "
                                 "decide")),
    # 0.1.3 (F5): an account with signals that do not fit: contain it, or a person says it is legitimate
    "account_suspicious": (0, N_("log and alert"), True,
                           N_("contain it, or say it is legitimate (with your code: it is kept in the log)")),
    # 0.1.3 (B49): a visit that does not look like the account, when the server asks for it (accounts.unusual_visit)
    "account_unusual": (0, N_("log and alert"), True,
                        N_("say it is legitimate (with your code), or contain the account")),
    # 0.1.3 (decision 7): the work window of a system operator, said when it opens and summed up when it closes
    "work_window_opened": (0, N_("log and alert"), True,
                           N_("Arx keeps watching as always; if it is not that person, contain the account")),
    "work_window_closed": (0, N_("log and alert"), True,
                           N_("what the session did is in the action log; what was not accepted stays open")),
    # 0.1.3: files in custody: what was put in or taken out, who asks for a signature, the rooms, and what was refused
    "custody_changed": (0, N_("log and alert"), True,
                        N_("what is in custody and who can work in it: arx custody status")),
    "custody_request": (0, N_("log and alert"), True,
                        N_("two people above whoever asks sign it or deny it (arx custody approve / deny), and only if "
                           "they know the reason")),
    "custody_released": (0, N_("log and alert"), True,
                         N_("who asked, who signed and the fingerprint of the copy are in the log (arx custody log)")),
    "custody_denied": (0, N_("already stopped by the kernel: alert"), True,
                       N_("look at who ran that program; a service that needs those files is declared with two signatures")),
    "custody_room": (0, N_("log and alert"), True,
                     N_("what each room showed, opened and ran is in the log (arx custody log)")),
    "custody_alert": (0, N_("log and alert"), True,
                      N_("what is missing, and what to do, is in arx custody status")),
}

# la clase del freno de cada tipo que puede llevar una acción automática
_BRAKE: dict[str, str] = {
    # M5 (revisión de la pista de respuesta): un puerto nuevo (una puerta trasera) va por su propio camino, y la
    # inundación (se falsifica con SYN) por el suyo: ninguna de las dos deja sin contener a la otra
    "listen_ports": "port", "intel_ip": "net", "port_scan": "net", "auth_bruteforce": "net", "flood": "flood",
    "credential_guessed": "net",
    "executables": "proc", "processes": "proc", "unexpected_exec": "proc", "reverse_shell": "proc",
    "fileless_exec": "proc", "ptrace_attach": "proc", "cryptominer": "proc", "attack_tool": "proc",
    "container_drift": "proc", "ransomware": "proc",
    "webshell_file": "svc", "exfiltration": "svc", "injected_library": "svc", "sensitive_read": "svc",
    "untrusted_update": "svc",
}
_BRAKE.update({"container_escape": "proc", "webshell_invoked": "svc"})

# qué barrido ve cada hallazgo de estado (response.state_scope añade el caso de integrity con item suid_set). Un
# hallazgo de estado que deja de verse se cierra, y si vuelve, vuelve a avisar: el mismo puerto reabierto otro día
# (piloto E) o un sysctl debilitado otra vez tras restaurarlo (ATT&CK A5).
_SCOPE = {"uid0_account": "uid0", "listen_ports": "ports", "sysctl_weakened": "sysctl", "suid_new": "suid",
          "sgid_new": "suid", "file_caps_new": "suid", "integrity": "files", "mac_weakened": "mac",
          # lo que dice el sello de paquetes sale en cada barrido mientras dure (pkgseal.findings)
          **dict.fromkeys(("manifest_mismatch", "manifest_tamper", "pkg_distro_changed", "pkg_distro_mixed",
                           "pkg_distro_unknown", "pkg_index_unsupported", "pkg_key_revoked", "pkg_replaced_unsigned",
                           "pkg_script_changed", "pkg_seal_tampered", "pkg_seal_unconfirmed", "pkg_unverified", "repo_key_untrusted",
                           "repo_unauthenticated", "self_unsigned_build", "unverified_change"), "pkgs")}

# marcas por tipo (response las usa con sus nombres de siempre; el porqué de cada una está allí)
_TAGS = {
    "net_origin": frozenset({
        "auth_bruteforce", "credential_guessed", "intel_ip", "port_scan"
    }),
    "escalate": frozenset({
        "auth_bruteforce", "credential_guessed", "intel_ip"
    }),
    "unequivocal": frozenset({
        "auth_bruteforce", "c2_contact", "credential_guessed", "flood", "intel_ip", "port_scan", "ransomware",
        "rootkit_process", "webshell_file"
    }),
    "kernel_cover": frozenset({
        "agent_hijack", "data_destruction", "disk_wipe", "gid_elevation", "memory_access", "uid_elevation"
    }),
    # H15/B4 (revisión de la pista de respuesta): lo que solo se registra para la historia de una dirección; leve y sin
    # nada que hacer, no va al modelo
    "record_only": frozenset({
        "web_attack", "web_scan"
    }),
    "hold": frozenset({
        "agent_hijack", "attack_tool", "cryptominer", "fileless_exec", "memory_access", "ptrace_attach",
        "reverse_shell"
    }),
    # 0.1.3 (decision 7): what can be the work of an operator's window (class C), each with its condition in workwin
    "window_work": frozenset({
        "account_level_changed", "account_new", "executables", "listen_ports", "processes", "protected_modified",
        "services", "unexpected_exec"
    }),
    # 0.1.3: someone got in, by any service: where from is a person's address (ai.privacy.note_finding)
    "login": frozenset({
        "access_key_unknown", "access_password_unmatched", "credential_guessed", "login_known", "login_users",
        "service_login_new"
    }),
    # 0.1.3: what a program does on the network: the report says whose it is (report._net_owner)
    "network": frozenset({
        "beacon", "box_address", "c2_command", "data_out", "dep_install_dest", "dhcp_changed", "dhcp_rogue", "dns_over_https", "dns_tunnel", "egress_lasting", "egress_profile",
        "egress_volume", "exfiltration", "gateway_changed", "gateway_contested", "iface_promiscuous", "imds_access", "mute_listener", "nat_port", "net_tunnel", "outbound_sweep", "raw_socket", "remote_access", "ssh_lateral"
    }),
}

# tipos que se forman en ejecución (los conjuntos de la base, los eventos de la autoprotección, los de los grupos del
# gate y las propuestas de postura) y que las tablas por tipo de otros módulos nombran
_RUNTIME = ("services", "self_config_off_refused", "self_unlock_stale", "self_unlock_refused", "posture")

# tipos de hallazgo sin plan propio (reciben el de por defecto)
_NO_PLAN = (
    "account_habit", "account_lock_orphan", "account_locked", "ai_hunt", "ai_pending", "ai_shadow",
    "audit_rules_missing",
    "audit_rules_unfit", "auditd", "c2_contact", "clock_behind", "cobred_adopted", "confirm", "container_exec",
    "container_image", "dns_window_flushed", "export_test",
    "falco", "flow_overflow", "gate_dirs_capped", "gate_events_dropped", "gate_gave_up", "gate_rounds_stuck",
    "gate_thread_late", "gate_writer_stuck", "gate_zone_deep", "hot_stop", "incident",
    "incident_group",
    "integrity_watch_added", "intrusion",
    "kernel_code_denied", "kernel_code_load", "kernel_kept", "kernel_shield_degraded", "kubelet_stale", "landlock_cleared", "landlock_healed",
    "landlock_stale",
    "landlock_suspect", "local_auth_failure", "log_chain_restart", "log_compacted", "log_epoch",
    "log_gate_late", "log_keep_rule", "log_queue_overflow", "log_rekey", "log_rotated", "log_seal_bound",
    "log_seal_gap", "log_unsealed_bound", "maintainers_tampered", "manifest_mismatch", "pkg_script_changed", "manifest_tamper",
    "boot_seal_tampered", "modules_signed", "own_memory", "past_root", "pkg_distro_changed", "pkg_distro_mixed", "pkg_distro_unknown", "pkg_index_unsupported", "pkg_key_revoked", "pkg_manifest_sealed", "pkg_replaced_unsigned", "pkg_seal_tampered", "pkg_seal_unconfirmed", "pkg_unverified",
    "privileged_files", "python_module_new", "recovery", "remote_breakglass", "repo_key_untrusted", "repo_unauthenticated",
    "root_unexplained", "self_accounts", "self_authorized", "self_check_unavailable", "self_guard_incomplete", "self_image_new",
    "self_permit", "self_refused",
    "self_cache_dropped", "self_secrets_read", "self_state_signed", "self_state_unread", "self_state_unsaved", "self_unit_known",
    "self_units_enforced", "self_unsigned_build", "self_writes_untaken", "silence_ended",
    "sensitive_denied",
    "smbd_untrusted", "suid_scope_added", "unverified_change", "valuable_brake", "valuable_dir_moved",
    "valuable_dir_refused",
    "valuable_budget_fixed", "valuable_budget_sealed", "valuable_learning_peak", "valuable_stopped",
    "valuable_tree_moved", "valuable_tree_released", "valuable_window_used", "valuable_tree_unresolved",
    "valuable_btrfs_blind", "valuable_live_over", "valuable_reserve_full", "valuable_live_stranger",
    "valuable_live_unanswered",
    "valuable_no_snapshot", "valuable_refused", "web_inprocess_code"
)

# tipos de línea del registro de incidentes que no son hallazgos (record)
EVENT_KINDS: frozenset[str] = frozenset({
    "accepted", "account_kept_locked", "actor_frozen",
    # 0.1.3 (F2): the per-account action log (its own lines and what it leaves in the incident log)
    "action", "actions_anchor", "actions_chain_cont", "actions_chain_start", "actions_compacted", "actions_expired",
    "actions_gap", "actions_lost", "actions_removed", "actions_retention", "actions_size_warning",
    "adopted_while_maturing", "ai_action", "ai_budget_exhausted", "arx_uninstalled",
    "account_custodian",   # 0.1.3: an account is marked as a custodian, or is not one any more
    "account_released",   # 0.1.3 (F3): a containment undone
    "account_signals_accepted",   # 0.1.3 (F5): a person said the signals of an account are legitimate
    "account_revert_undone",   # 0.1.3 (F4): a revert undone
    "ai_hunt_error", "ai_local_url_refused", "ai_pending_choice", "ai_pending_error", "ai_pending_resolved",
    "ai_pending_undone", "ai_provider_back", "ai_provider_down", "ai_shadow_left", "ai_shadow_returned",
    "ai_verdict", "block_decision", "block_expired", "block_held", "block_lifted", "block_made_indefinite",
    "block_untouchable", "boot_restore", "boot_sealed", "c2_not_cut", "canary_echo_error", "canary_echo_received", "clock_jump",
    "coldref_sealed",
    "cobred_window_closed", "config_changed", "confinement_lifted", "confinement_restored",
    "console_action_refused", "console_actions", "contained_late", "containment_extended", "containment_extension_undone",
    "crowdsec_off", "crowdsec_on",
    "decided_alone", "detector_failed", "detector_recovered", "disk_full", "disk_low", "disk_recovered",
    "state_write_failed", "risk_forgot", "risk_step", "self_rpm_sealed",
    "evidence_hash_only", "evidence_moved", "evidence_neutralized", "evidence_not_neutralized",
    "evidence_overmount_lost", "export_added", "export_gap", "export_removed", "gate_reseal_prepared",
    "gate_state_sealed",
    "guard_restart_hung", "hold_area_stop_slow", "hold_ended", "hold_ended_origin_gone", "hold_ended_orphan",
    "hold_reapplied", "identity_refused", "identity_unlocked", "incident", "intel_key_rejected", "intel_off",
    "intel_report_off", "intel_report_on", "intel_reported", "intrusion_brake", "landlock_followed",
    "landlock_healed", "lock_reapplied", "lockout_accepted", "log_flooded", "log_foreign_file", "net_blocked", "network_error",
    "network_log_fork",   # 0.1.3: the network's public log contradicts what this host knew
    "notify_result", "operator_action", "operator_block", "orphan_released", "pending_linked", "pidfd_fallback",
    "profile_cut_open",
    "profile_shared", "profile_watching", "proposal_applied", "proposal_reverted", "quarantine_forgotten",
    "quarantine_not_removed",
    "quarantine_restored", "ransomware_recovered", "renew_failed", "repo_keys", "restore_label", "restore_refused",
    "run_overlay_refused", "script_authorized", "self_adopted", "self_down", "self_gate_seen", "self_memory_restart",
    "self_life_back", "self_life_gap", "self_life_quiet", "self_life_twin",
    "self_restarted", "self_restored", "self_stopped",
    "self_tamper", "sensor_down", "sensor_recovered", "service_recon", "session_closed", "sigma_imported", "sigma_removed",
    "state_corrupt", "story_step_accepted", "sweep_failed", "sweep_recovered", "telegram_command",
    "telegram_migrated", "telegram_nobody",
    "tier2_authorized", "tier2_executed", "tier2_superseded", "trust_confirmed", "trusttime_mark",
    "vaccine_applied", "vaccine_error", "vaccine_rejected", "vaccine_removed", "vaccine_revoked",
    "vaccine_rolled_back", "vaccine_rule_quarantined", "vault_rotated", "witness_line_skipped", "witness_pair",
    "witness_paired", "witness_removed"
})


def _spec(kind: str) -> KindSpec:
    plan = _PLANS.get(kind)
    return KindSpec(plan=Plan(*plan) if plan else None, scope=_SCOPE.get(kind), brake=_BRAKE.get(kind),
                    tags=frozenset(t for t, ks in _TAGS.items() if kind in ks))


FINDING_KINDS: Mapping[str, KindSpec] = MappingProxyType(
    {k: _spec(k) for k in dict.fromkeys((*_PLANS, *_NO_PLAN, *_RUNTIME, *_BRAKE, *_SCOPE,
                                          *(x for ks in _TAGS.values() for x in sorted(ks))))})


def tagged(tag: str) -> frozenset[str]:
    """Los tipos con esa marca."""
    return frozenset(k for k, s in FINDING_KINDS.items() if tag in s.tags)


def known(kind) -> bool:
    """¿Es un tipo catalogado (de hallazgo o de registro)?"""
    return isinstance(kind, str) and (kind in FINDING_KINDS or kind in EVENT_KINDS)
