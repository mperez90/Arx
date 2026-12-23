"""Arx · catálogo español. La clave es el texto fuente (inglés) tal como aparece en tr(...)."""

ES = {
    "Arx's gate cannot take its own copy of the cgroup tree ({why}): it keeps protecting what it protected before "
    "and takes nothing away":
        "el gate de Arx no puede tomar su propia copia del árbol de cgroups ({why}): sigue protegiendo lo que protegía "
        "y no quita nada",
    "without that copy, what is mounted under /sys/fs/cgroup in its mount namespace would hide what is under it. Look "
    "at:  sudo arx doctor":
        "sin esa copia, lo montado bajo /sys/fs/cgroup en su espacio de montajes taparía lo que hay debajo. Mira:  "
        "sudo arx doctor",
    "the gate cannot put back its limits nor those of Arx's slice: {why}":
        "el gate no puede reponer sus topes ni los del slice de Arx: {why}",
    "full": "completa",
    "partial": "parcial",
    "degraded": "degradada",
    "unavailable": "no disponible",
    "off": "desactivada",
    "  exec identity capture: {mode}":
        "  captura de identidad de exec: {mode}",
    "  process watch  {mode} · exec identity: {capture}":
        "  procesos       {mode} · identidad de exec: {capture}",
    "  capture stats  {captured} captured · {dropped} dropped · {overflow} overflow(s)":
        "  capturas       {captured} guardadas · {dropped} descartadas · {overflow} desbordamiento(s)",
    "  sensitive files {mode}":
        "  ficheros sensibles {mode}",
    "  watch status   not reported by the guard":
        "  vigilancia     sin estado publicado por el guardián",
    "{k} appeared since the baseline was sealed":
        "{k} apareció después de sellar la línea base",
    "{k} disappeared since the baseline was sealed":
        "{k} desapareció después de sellar la línea base",
    "local_url must be http(s)":
        "local_url debe ser http(s)",
    "service {unit} was updated from {old} to {new}":
        "el servicio {unit} se actualizó de {old} a {new}",
    "{unit} was updated to {new} and cannot be trusted: {reason}":
        "{unit} se actualizó a {new} y no es de fiar: {reason}",
    "an update is when a signed but poisoned version arrives":
        "una actualización es cuando llega una versión firmada pero envenenada",
    "trust {score:.2f} of {min:.2f}":
        "confianza {score:.2f} de {min:.2f}",
    "touches SSH authorized keys":
        "toca las llaves SSH autorizadas",
    "sets a SUID/SGID bit":
        "pone un bit SUID/SGID",
    "installs a scheduled task":
        "instala una tarea programada",
    "creates a second root account":
        "crea una segunda cuenta root",
    "downloads from a bare IP":
        "descarga desde una IP directa",
    "injects a library into every program":
        "inyecta una librería en todos los programas",
    "every file matches what dpkg installed":
        "todos los ficheros coinciden con lo que instaló dpkg",
    "nothing known against this version":
        "nada conocido contra esta versión",
    "its install scripts do nothing suspicious":
        "sus scripts de instalación no hacen nada sospechoso",
    "not reproducible ({status})":
        "no reproducible ({status})",
    "installed {days:.1f} days ago":
        "instalado hace {days:.1f} días",
    "dpkg --verify did not answer":
        "dpkg --verify no respondió",
    "refresh the maintenance slice after a package upgrade":
        "actualizar el slice de mantenimiento tras actualizar el paquete",
    "dpkg --verify did not complete":
        "dpkg --verify no terminó correctamente",
    "Arx could not run {tool}; file integrity is unknown":
        "Arx no pudo ejecutar {tool}; la integridad es desconocida",
    "a failed verification must not be reported as clean":
        "una verificación fallida no debe informarse como limpia",
    "Arx could not run {tool} in its isolated maintenance slice; file integrity is unknown":
        "Arx no pudo ejecutar {tool} en su slice aislado de mantenimiento; la integridad es desconocida",
    "without an isolated {tool}, Arx must not report a clean self-check":
        "sin un {tool} aislado, Arx no debe informar de una autocomprobación limpia",
    "Arx did not take its own files as intact: {what}":
        "Arx no dio sus propios ficheros por intactos: {what}",
    "the rpm database's header for arx carries no signature Arx could verify":
        "la cabecera de arx en la base de rpm no lleva una firma que Arx haya podido verificar",
    "dpkg's checksum list for arx (arx.md5sums) is not the one Arx sealed from the signed package":
        "la lista de sumas de arx de dpkg (arx.md5sums) no es la que Arx selló del paquete firmado",
    "root writes the package database: only a verified signature makes it proof. Reinstall Arx from its signed repository":
        "la base de paquetes la escribe root: solo una firma verificada la convierte en prueba. Reinstala Arx desde su repositorio firmado",
    "changed since installed: {files}":
        "cambiado desde que se instaló: {files}",
    "apt is not available":
        "apt no está disponible",
    "{n} files identical to the official package":
        "{n} ficheros idénticos al paquete oficial",
    "no vulnerability database for this distribution":
        "no hay base de vulnerabilidades para esta distribución",
    "known as malicious: {ids}":
        "conocido como malicioso: {ids}",
    "{n} known vulnerabilities, none malicious":
        "{n} vulnerabilidades conocidas, ninguna maliciosa",
    "no independent rebuilder for this distribution":
        "no hay reconstrucción independiente para esta distribución",
    "the rebuilder has not seen this version":
        "la reconstrucción independiente no ha visto esta versión",
    "independently rebuilt from source, identical":
        "reconstruido de forma independiente desde el código fuente, idéntico",
    "installed long ago":
        "instalado hace tiempo",
    "unknown package":
        "paquete desconocido",
    "could not download the official package":
        "no se pudo descargar el paquete oficial",
    "package too large to compare":
        "paquete demasiado grande para comparar",
    "differs from the official package: {files}":
        "difiere del paquete oficial: {files}",
    "no connection to the vulnerability database":
        "sin conexión con la base de vulnerabilidades",
    "no connection to the rebuilder":
        "sin conexión con la reconstrucción independiente",
    "no install log":
        "sin registro de instalación",
    "unreadable install log":
        "registro de instalación ilegible",
    "could not open the official package":
        "no se pudo abrir el paquete oficial",
    "the official package could not be read to the end":
        "el paquete oficial no se pudo leer hasta el final",
    "the model flagged {dest} of {unit} against its documentation: {reason}":
        "el modelo marcó {dest} de {unit} frente a su documentación: {reason}",
    "it will be cut the first time it is used; accept it if it is legitimate":
        "se cortará la primera vez que se use; acéptalo si es legítimo",
    "its documentation does not explain {dest} of {unit}: review it":
        "su documentación no explica {dest} de {unit}: revísalo",
    "the model compared what it did with its documentation":
        "el modelo contrastó lo que hizo con su documentación",
    "  observation    {observing} services being learned · {watching} watched":
        "  observación    {observing} servicios aprendiendo · {watching} vigilados",
    "a watched service that has restarted since":
        "un servicio vigilado que ya se reinició",
    "library package {lib}, loaded by {unit}, was updated from {old} to {new}":
        "el paquete de librería {lib}, que carga {unit}, se actualizó de {old} a {new}",
    "{unit} loads {lib} {new}, just updated, which cannot be trusted: {reason}":
        "{unit} carga {lib} {new}, recién actualizada, y no es de fiar: {reason}",
    "a signed update below the minimum trust: cutting its network stops a backdoor from calling home without stopping the service":
        "una actualización firmada por debajo de la confianza mínima: cortarle la red impide que una puerta trasera llame a casa sin parar el servicio",
    "confine the service: no outbound network, it keeps running (until you decide)":
        "confinar el servicio: sin red de salida, sigue funcionando (hasta que decidas)",
    "confinement is not possible on this host: decide yourself (arx accept, or stop {unit})":
        "en este host no se puede confinar: decide tú (arx accept, o para {unit})",
    "critical service ({unit}): it is not confined on its own":
        "servicio crítico ({unit}): no se confina solo",
    "invalid service: nothing confined":
        "servicio no válido: no se confina nada",
    " as {user}, outside what its keys command runs (sha256 {sha}, argv: {argv})":
        " como {user}, fuera de lo que ejecuta su comando de claves (sha256 {sha}, argv: {argv})",
    "it runs as the keys command's user: alert only, nothing frozen, no login is blocked":
        "corre con el usuario del comando de claves: solo se avisa, no se congela nada ni se bloquea ningún login",
    " with {vars} in its environment, which sshd never sets (argv: {argv})":
        " con {vars} en su entorno, que sshd nunca pone (argv: {argv})",
    "a declared command with code-loading variables in its environment: alert only, no login is blocked":
        "un comando declarado con variables que cargan código en su entorno: solo se avisa, no se bloquea ningún login",
    "{unit} opened {file}, which it never opened while Arx observed it":
        "{unit} abrió {file}, que nunca abrió mientras Arx lo observaba",
    "a service reaching for keys or passwords it never used is what an intruder does":
        "un servicio que busca llaves o contraseñas que nunca usó es lo que hace un intruso",
    "whatever it read cannot leave: the service keeps running":
        "lo que haya leído no puede salir: el servicio sigue funcionando",
    "  sensitive files: {mode}":
        "  ficheros sensibles: {mode}",
    "{unit} loaded {lib}, which it never loaded while Arx observed it":
        "{unit} cargó {lib}, que nunca cargó mientras Arx lo observaba",
    "a library injected into a service runs inside it with its privileges":
        "una librería inyectada en un servicio corre dentro de él, con sus privilegios",
    "a library injected into a service: cutting its network stops it from calling home":
        "una librería inyectada en un servicio: cortarle la red impide que llame a casa",
    "{unit} looked up {name}, a domain it never used while Arx observed it":
        "{unit} consultó {name}, un dominio que nunca usó mientras Arx lo observaba",
    " (it looks machine-generated)":
        " (parece generado por una máquina)",
    "a service that starts using a new domain may be calling home; the connection itself is cut by its behavior profile":
        "un servicio que empieza a usar un dominio nuevo puede estar llamando a casa; la conexión en sí la corta su perfil de comportamiento",
    "a domain this service never used: its connection is cut by the behavior profile":
        "un dominio que este servicio nunca usó: su conexión la corta el perfil de comportamiento",
    "  DNS watch: {mode}":
        "  vigilancia de DNS: {mode}",
    "on":
        "activa",
    "not available here":
        "no disponible aquí",
    "it comes from a verified package and is not a shell, interpreter or downloader: alert only":
        "viene de un paquete verificado y no es una shell, un intérprete ni un descargador: solo se avisa",
    "for a program a service started: accept its whole directory for that service":
        "para un programa que lanzó un servicio: aceptar su directorio entero para ese servicio",
    "for a program a service started: accept also what it starts":
        "para un programa que lanzó un servicio: aceptar también lo que lance",
    " (frozen {ms} ms after it started)":
        " (congelado {ms} ms después de arrancar)",
    "systemd restart {n} is scheduled in 10 seconds after {result}; arx-revive.timer retries every 15 minutes only while Arx remains failed":
        "systemd tiene programado el reinicio {n} en 10 segundos tras {result}; arx-revive.timer lo reintenta cada 15 minutos solo mientras Arx siga fallando",
    "Arx has already recovered after {result}; systemd reports it active":
        "Arx ya se ha recuperado tras {result}; systemd lo marca activo",
    "Arx is down: the systemd restart limit is exhausted after {n} restarts ({result}); arx-revive.timer will retry every 15 minutes":
        "Arx está caído: systemd agotó el límite de reinicios tras {n} intentos ({result}); arx-revive.timer lo reintentará cada 15 minutos",
    "Arx remains failed without evidence that the restart limit was exhausted ({result}); arx-revive.timer will retry every 15 minutes":
        "Arx sigue fallando sin evidencia de que se haya agotado el límite de reinicios ({result}); arx-revive.timer lo reintentará cada 15 minutos",
    "Arx failed, but its systemd restart state is unknown; check: systemctl status arx && journalctl -u arx":
        "Arx falló, pero se desconoce el estado de reinicio de systemd; revisa: systemctl status arx && journalctl -u arx",
    "🛑 Arx failure on {host}: {detail}":
        "🛑 Fallo de Arx en {host}: {detail}",
    "report Arx's real systemd restart state (systemd runs it)":
        "informar del estado real de reinicio de Arx en systemd (lo ejecuta systemd)",
    "sshd's configuration could not be read with certainty: alert only, nothing frozen":
        "la configuración de sshd no se pudo leer con certeza: solo se avisa, no se congela nada",
    "Arx's unit {path} was changed or removed":
        "la unit de Arx {path} se cambió o se borró",
    "someone added drop-ins to Arx's unit: {files}":
        "alguien añadió drop-ins a la unit de Arx: {files}",
    "Arx's own files differ from its package: {files}":
        "los ficheros de Arx no coinciden con su paquete: {files}",
    "someone changed Arx itself: it may be an attempt to blind it":
        "alguien ha tocado a Arx: puede ser un intento de dejarlo ciego",
    "Arx stopped: {why}":
        "Arx se detuvo: {why}",
    "someone tried to stop Arx's gate without an Arx account (SIGTERM from systemd: systemctl stop, restart or kill): "
    "it keeps guarding":
        "alguien intentó parar el gate de Arx sin una cuenta de Arx (SIGTERM de systemd: systemctl stop, restart o "
        "kill): sigue vigilando",
    "stopping the gate is what an intruder does to run what Arx would stop; to stop it on purpose: arx protect unlock "
    "(with an account)":
        "parar el gate es lo que hace un intruso para ejecutar lo que Arx pararía; para pararlo a propósito: arx protect "
        "unlock (con una cuenta)",
    "  Self-protection keeps the gate running: it takes the new mode within 15 s; a new backend, the next time it "
    "starts (arx protect unlock, then: systemctl restart arx-gate).":
        "  La autoprotección mantiene el gate en marcha: toma el modo nuevo en 15 s; un motor nuevo, la próxima vez que "
        "arranque (arx protect unlock y después: systemctl restart arx-gate).",
    "Arx stopped for a system shutdown: {why}":
        "Arx se detuvo por un apagado del sistema: {why}",
    "Arx stopped at {when} UTC for a system shutdown that did not happen (the shutdown was cancelled); it is running "
    "again":
        "Arx se detuvo a las {when} UTC por un apagado del sistema que no ocurrió (se canceló); vuelve a estar en marcha",
    "Arx stopped at {when} UTC for a system shutdown that did not happen (the shutdown was cancelled), and it is still "
    "stopped while the system runs":
        "Arx se detuvo a las {when} UTC por un apagado del sistema que no ocurrió (se canceló), y sigue parado con el "
        "sistema en marcha",
    "⚠ {detail} on {host}. If it wasn't you, someone may have used a shutdown to stop it.":
        "⚠ {detail} en {host}. Si no fuiste tú, alguien puede haber usado un apagado para pararlo.",
    "say whether a shutdown Arx stopped for did happen (systemd runs it)":
        "decir si ocurrió el apagado por el que se detuvo Arx (lo ejecuta systemd)",
    "it said it was shutting down {m} ago, but the server still answers (port {p}/tcp) and Arx has not said it started "
    "again: a shutdown that did not happen, or Arx did not come back after it. If it wasn't you, someone may have used "
    "a shutdown to stop it.":
        "dijo que se apagaba hace {m}, pero el servidor sigue contestando (puerto {p}/tcp) y Arx no ha dicho que haya "
        "vuelto a arrancar: un apagado que no ocurrió, o Arx no volvió después. Si no fuiste tú, alguien puede haber "
        "usado un apagado para pararlo.",
    "⚠ Arx stopped on {host}: {why}. If it wasn't you, someone may be trying to blind it.":
        "⚠ Arx se detuvo en {host}: {why}. Si no fuiste tú, alguien puede estar intentando dejarlo ciego.",
    "log and alert outside the host":
        "registrar y avisar fuera del host",
    "report that Arx was stopped (systemd runs it)":
        "avisar de que Arx se detuvo (lo ejecuta systemd)",
    "could not prepare what {unit} needs to keep authenticating: not confined":
        "no se pudo preparar lo que {unit} necesita para seguir autenticando: no se confina",
    "  process watch: {mode}":
        "  vigilancia de procesos: {mode}",
    "in the kernel, in real time":
        "en el kernel, en tiempo real",
    "  SSH log: {mode}":
        "  registro de SSH: {mode}",
    "followed live (journal)":
        "seguido en vivo (journal)",
    "read each sweep":
        "leído en cada barrido",
    "  configuration changes: {mode}":
        "  cambios de configuración: {mode}",
    "at once (inotify, {n} directories)":
        "al instante (inotify, {n} directorios)",
    "each sweep (no event watch here)":
        "en cada barrido (aquí no hay vigilancia por eventos)",
    "  ↯ change seen at once: {why}":
        "  ↯ cambio visto al instante: {why}",
    "each sweep (no kernel connector here)":
        "en cada barrido (aquí no hay conector del kernel)",
    " (the process had already exited; fanotify preserved its exec identity)":
        " (el proceso ya había terminado; fanotify conservó la identidad de su exec)",
    "the process already exited; its exec identity was captured before FAN_ALLOW, so retroactive containment is unavailable":
        "el proceso ya terminó; su identidad de exec se capturó antes de FAN_ALLOW, por lo que no hay contención retroactiva",
    "sshd ran a program before authentication (the xz backdoor pattern)":
        "sshd lanzó un programa antes de autenticar (el patrón de la puerta trasera de xz)",
    "{unit}: sshd, before authenticating anyone, ran {exe}":
        "{unit}: sshd, antes de autenticar a nadie, ejecutó {exe}",
    "a web or database service started a shell or a downloader":
        "un servicio web o de base de datos lanzó una shell o un descargador",
    "{unit} started {exe} as {user}":
        "{unit} lanzó {exe} como {user}",
    "{unit} started {exe}, which it never ran while Arx observed it":
        "{unit} lanzó {exe}, que nunca lanzó mientras Arx lo observaba",
    "a compromised program shows itself by what it starts":
        "un programa comprometido se delata por lo que lanza",
    "isolate that process: no network, and suspended if there are signs of harm":
        "aislar ese proceso: sin red, y congelado si hay señales de daño",
    "a program its service never started: the service keeps running":
        "un programa que su servicio nunca lanzaba: el servicio sigue funcionando",
    "invalid process: nothing contained":
        "proceso no válido: no se contiene nada",
    "pid {pid} ({exe}) without network":
        "pid {pid} ({exe}) sin red",
    "pid {pid} suspended":
        "pid {pid} congelado",
    "it had already re-exec'd as {exe}: the transition did not save it":
        "ya había hecho exec a {exe}: la transición no lo salvó",
    " · it does not expire, you decide":
        " · no caduca, decides tú",
    "{unit}: {pkg} {version} was just updated; no outbound network while its trust is checked":
        "{unit}: {pkg} {version} se acaba de actualizar; sin red de salida mientras se prueba su confianza",
    "{unit}: {pkg} {version} passed the trust checks; its network is back":
        "{unit}: {pkg} {version} pasó las pruebas de confianza; vuelve a tener red",
    "updater, clock or container service ({unit}): alert only":
        "servicio de actualización, hora o contenedores ({unit}): solo se avisa",
    "the trust checks did not finish in {s} s":
        "las pruebas de confianza no terminaron en {s} s",
    "too many trust checks waiting":
        "demasiadas pruebas de confianza en espera",
    "{pkg} {version} was just updated and {n} services load it: checked first, and cut only if it proves untrusted":
        "{pkg} {version} se acaba de actualizar y la cargan {n} servicios: se prueba primero, y solo se corta si resulta no fiable",
    "the trust checks of {pkg} {version} did not finish and {n} services load it: not cut automatically, review it":
        "las pruebas de confianza de {pkg} {version} no terminaron y la cargan {n} servicios: no se corta solo, revísalo",
    "an update many services load: checked first, cut only with an untrusted verdict":
        "una actualización que cargan muchos servicios: se prueba primero, solo se corta con un veredicto de no fiable",
    "  {n} confined service(s) or program(s) got their network back.":
        "  {n} servicio(s) o programa(s) confinado(s) recuperaron la red.",
    "service marked out-of-bounds":
        "servicio marcado fuera de alcance",
    "accepted by a person for this exact version":
        "aceptada por una persona para esta versión exacta",
    "{unit} tried to reach {ip}:{port}/{proto}, outside its usual behavior: cut":
        "{unit} intentó llegar a {ip}:{port}/{proto}, fuera de su comportamiento habitual: cortado",
    "{unit} reached {ip}:{port}/{proto}, outside its usual behavior: it would be cut with --enforce":
        "{unit} llegó a {ip}:{port}/{proto}, fuera de su comportamiento habitual: con --enforce se cortaría",
    "a program that starts talking somewhere new is how a compromised update calls home":
        "un programa que empieza a hablar con un sitio nuevo es como llama a casa una actualización comprometida",
    "its behavior was still changing at the end of the observation":
        "su comportamiento aún cambiaba al final de la observación",
    "it contacted addresses flagged by intelligence: {ips}":
        "contactó direcciones señaladas por inteligencia: {ips}",
    "it was updated during the observation ({old} → {new})":
        "se actualizó durante la observación ({old} → {new})",
    "observation of {unit} extended: {why}":
        "observación de {unit} alargada: {why}",
    "Arx keeps observing while it has doubts":
        "Arx sigue observando mientras tenga dudas",
    "cut in the kernel at its first packet; the service keeps running":
        "cortado en el kernel desde el primer paquete; el servicio sigue funcionando",
    "outside the behavior Arx observed for it; if it is legitimate, accept it":
        "fuera del comportamiento que Arx le observó; si es legítimo, acéptalo",
    "log and alert":
        "registrar y avisar",
    "requires Linux + root with nftables":
        "requiere Linux + root con nftables",
    "containment back in the kernel: {blocks} · confinements: {confined}":
        "contención repuesta en el kernel: {blocks} · confinamientos: {confined}",
    "the block was lifted while new processes of {exe} were being contained: undone ({done})":
        "el bloqueo se levantó mientras se contenían procesos nuevos de {exe}: deshecho ({done})",
    "nothing was missing":
        "no faltaba nada",
    "put Arx's containment back in the kernel (runs at boot)":
        "reponer en el kernel la contención de Arx (corre al arrancar)",
    "network restored to: {what}":
        "red devuelta a: {what}",
    "confined without outbound network: {what}. It keeps running; it does not expire, you decide":
        "confinado sin red saliente: {what}. Sigue funcionando; no caduca, decides tú",
    "confined without outbound network: {what}. It keeps running; it does not expire, you decide{note}":
        "confinado sin red saliente: {what}. Sigue funcionando; no caduca, decides tú{note}",
    "; your open SSH sessions keep working":
        "; tus sesiones SSH abiertas siguen funcionando",
    "{unit} was already confined; nothing re-applied":
        "{unit} ya estaba confinado; no se ha vuelto a aplicar nada",
    "signed repository; the installed version is no longer listed (an upgrade is pending)":
        "repositorio firmado; la versión instalada ya no está listada (hay una actualización pendiente)",
    "log and alert (verified package)":
        "registrar y avisar (paquete verificado)",
    "confine it: no outbound network, it keeps running (until you decide)":
        "confinarlo: sin red saliente, sigue funcionando (hasta que decidas)",
    "unproven origin and no sign of harm: cutting its network stops a backdoor from calling home without stopping your program":
        "procedencia sin probar y sin señales de daño: cortarle la red impide que una puerta trasera llame a casa sin parar tu programa",
    " (confinement is not possible on this host: suspended instead)":
        " (en este host no se puede confinar: suspendido en su lugar)",
    "{n} confinement(s) put back":
        "{n} confinamiento(s) repuesto(s)",
    " · and {n} new process(es) of the same program":
        " · y {n} proceso(s) nuevo(s) del mismo programa",
    "package {pkg} from a signed repository, intact":
        "paquete {pkg} de un repositorio firmado, intacto",
    "{unit} from package {pkg}, signed repository, intact":
        "{unit} del paquete {pkg}, repositorio firmado, intacto",
    "no package database to check it against":
        "no hay base de paquetes contra la que comprobarlo",
    "it does not belong to any package":
        "no pertenece a ningún paquete",
    "what is loaded is not the file at that path":
        "lo que tiene cargado no es el fichero de esa ruta",
    "changed since its package installed it":
        "cambió desde que lo instaló su paquete",
    "dpkg has no checksum for it: it cannot be proven intact":
        "dpkg no guarda su resumen: no se puede probar que esté intacto",
    "the process is gone or cannot be read":
        "el proceso ya no existe o no se puede leer",
    "its executable was deleted from disk":
        "su ejecutable se borró del disco",
    "not started by a system service":
        "no lo arranca un servicio del sistema",
    "its unit {unit} is not from any package":
        "su unit {unit} no es de ningún paquete",
    "its unit and its binary come from different packages":
        "su unit y su binario vienen de paquetes distintos",
    "a drop-in changes what {unit} runs: {path}":
        "un drop-in cambia lo que ejecuta {unit}: {path}",
    "runs from a temporary directory":
        "corre desde un directorio temporal",
    "hidden path":
        "ruta oculta",
    "static analysis flagged it":
        "el análisis estático lo marcó",
    "its file was deleted while it runs":
        "su fichero se borró mientras corre",
    "comes from a session the baseline does not know":
        "viene de una sesión que la línea base no conoce",
    "apt does not know this package":
        "apt no conoce este paquete",
    "installed from a local package, not from a repository":
        "instalado desde un paquete suelto, no desde un repositorio",
    "its repository is marked trusted=yes: apt does not check its signature":
        "su repositorio está marcado trusted=yes: apt no comprueba su firma",
    "an interpreter running code that is not from any package":
        "un intérprete que ejecuta código que no es de ningún paquete",
    "started by a network service (webshell pattern)":
        "lo lanzó un servicio de red (patrón de webshell)",
    "no owning process found":
        "no se encontró el proceso dueño",
    "No authorization word: setup cancelled, nothing was saved.":
        "Sin palabra de autorización: configuración cancelada, no se guardó nada.",
    "Arx cannot find a writable directory for its state ({v}). Use ARX_CONFIG_DIR / ARX_STATE_DIR.":
        "Arx no encuentra un directorio escribible para su estado ({v}). Usa ARX_CONFIG_DIR / ARX_STATE_DIR.",
    "Analysis:":
        "Análisis:",
    "empty response":
        "respuesta vacía",
    "the model declined the request":
        "el modelo declinó la petición",
    "the answer is not a JSON object":
        "la respuesta no es un objeto JSON",
    "the answer was cut off":
        "la respuesta se cortó por el límite de tokens",
    "no provider responded: ":
        "ningún proveedor respondió — ",
    "{prov}: no key or model":
        "{prov}: sin clave o modelo",
    "unknown provider: {prov}":
        "proveedor desconocido: {prov}",
    "Alert test: if you can read this, Arx can reach you. ✓":
        "Prueba de alertas: si lees esto, Arx puede avisarte. ✓",
    "  findings       {n} known  ·  accept legitimate changes: arx accept":
        "  hallazgos      {n} conocidos  ·  aceptar cambios legítimos: arx accept",
    "  Remediation: {remediation}":
        "  Remediación: {remediation}",
    "  If this was legitimate access, to stop further alerts:  arx accept":
        "  Si es un acceso legítimo, para que no vuelva a avisar:  arx accept",
    "\n▸ Arx license":
        "\n▸ Licencia de Arx",
    "Findings you can accept as normal (they are added to the baseline):":
        "Hallazgos que puedes aceptar como normales (se añaden a la línea base):",
    "\nAccept one with:  arx accept <id>":
        "\nAcepta uno con:  arx accept <id>",
    "No acceptable finding with id '{fp}'. List them:  arx accept":
        "No hay un hallazgo aceptable con id '{fp}'. Lista:  arx accept",
    "No alert channels configured. Run:  arx setup  (step 6)":
        "No hay canales de alerta configurados. Ejecuta:  arx setup  (paso 6)",
    "  baseline       missing  (arx learn)":
        "  baseline       no existe  (arx learn)",
    "  service        (systemd not available here)":
        "  servicio       (systemd no disponible aquí)",
    "  proposals      {n}   ·  review them: arx proposals":
        "  propuestas     {n}   ·  míralas: arx proposals",
    "  locked accts   {v}   ⚠ your call: arx unlock":
        "  cuentas bloq.  {v}   ⚠ decide tú: arx unlock",
    "Pending Tier 2 actions (they need your authorization word):":
        "Acciones Tier 2 pendientes (requieren tu palabra de autorización):",
    "\nAuthorize one with:  arx authorize <id>":
        "\nAutoriza una con:  arx authorize <id>",
    "No pending action with id '{pending_id}'.":
        "No hay ninguna acción pendiente con id '{pending_id}'.",
    "Wrong word. Action NOT authorized.":
        "Palabra incorrecta. Acción NO autorizada.",
    "Accounts locked by Arx (they do not unlock on their own):":
        "Cuentas bloqueadas por Arx (no se desbloquean solas):",
    "\nUnlock one with:  arx unlock <account>":
        "\nDesbloquea una con:  arx unlock <cuenta>",
    "Arx has not locked account '{user}'.":
        "Arx no tiene bloqueada la cuenta '{user}'.",
    "Wrong word. The account stays locked.":
        "Palabra incorrecta. La cuenta sigue bloqueada.",
    "No temporary blocks in force.":
        "No hay bloqueos temporales en vigor.",
    "Temporary blocks in force (they lift on their own at expiry):":
        "Bloqueos temporales en vigor (se levantan solos al caducar):",
    "  {fp}  {detail}  ·  {until}":
        "  {fp}  {detail}  ·  {until}",
    "\nLift one now with:  arx unblock <ip|fp>":
        "\nLevanta uno ya con:  arx unblock <ip|huella>",
    "Wrong word. The block stays in force.":
        "Palabra incorrecta. El bloqueo sigue en vigor.",
    "that one does not expire on its own: lift it with arx unlock (account) or arx accept (confinement)":
        "ese no caduca solo: se levanta con arx unlock (cuenta) o arx accept (confinamiento)",
    "no block in force matches {q}":
        "ningún bloqueo en vigor coincide con {q}",
    "several blocks match {q}: be more specific":
        "varios bloqueos coinciden con {q}: sé más concreto",
    "the revert of that block is not valid: it stays in force":
        "la reversión de ese bloqueo no es válida: sigue en vigor",
    "block lifted: {detail}":
        "bloqueo levantado: {detail}",
    "view/lift a temporary block (IP, port) before it expires":
        "ver/levantar un bloqueo temporal (IP, puerto) antes de que caduque",
    "exact IP or finding id (empty: list blocks in force)":
        "IP exacta o id de hallazgo (vacío: lista los bloqueos en vigor)",
    "⚠ {done}. The account stays locked.":
        "⚠ {done}. La cuenta sigue bloqueada.",
    "Quarantined files (evidence preserved, 0600, root only):":
        "Ficheros en cuarentena (evidencia preservada, 0600, solo root):",
    "\nPut one back with:  arx restore <id>":
        "\nDevuelve uno a su sitio con:  arx restore <id>",
    "Nothing in quarantine with id '{v}'.":
        "No hay nada en cuarentena con id '{v}'.",
    "Wrong word. It stays in quarantine.":
        "Palabra incorrecta. Sigue en cuarentena.",
    "Could not enroll: {reason}":
        "No se pudo enrolar: {reason}",
    "Could not sync: {reason}":
        "No se pudo sincronizar: {reason}",
    "✓ License activated on this server. Tier: {tier} ({why})":
        "✓ Licencia activada en este servidor. Tier: {tier} ({why})",
    "  last validated {last_validated_at}":
        "  últ. validación {last_validated_at}",
    "Arx: active and reactive defense":
        "Arx — defensa activa y reactiva",
    "configuration wizard (user side)":
        "wizard de configuración (lado usuario)",
    "show the current configuration (secrets redacted)":
        "mostrar la configuración actual (secretos redactados)",
    "deep initial reconnaissance of the system":
        "reconocimiento inicial profundo del sistema",
    "path of the JSON inventory (default: Arx state dir)":
        "ruta del inventario JSON (por defecto: dir de estado de Arx)",
    "only print to the console, do not write the JSON":
        "solo mostrar en consola, no escribir el JSON",
    "baseline learning window":
        "ventana de aprendizaje de la línea base",
    "number of snapshots to take in this run":
        "nº de instantáneas a integrar en esta corrida",
    "seconds between snapshots":
        "segundos entre instantáneas",
    "seal the baseline (end of learning)":
        "sellar la base (fin del aprendizaje)",
    "show the state of the learned baseline":
        "mostrar el estado de la base aprendida",
    "a single sweep and exit (cron/tests)":
        "un solo barrido y salir (cron/pruebas)",
    "open a console channel with Arx":
        "abrir canal de consola con Arx",
    "show every finding on each sweep":
        "mostrar todos los hallazgos en cada barrido",
    "static analysis of a file (is it malicious?)":
        "análisis estático de un fichero (¿es malicioso?)",
    "path of the file to analyze (it is not executed)":
        "ruta del fichero a analizar (no se ejecuta)",
    "verify the seal of a saved report":
        "verifica el sellado de un informe guardado",
    "only public IPs, hashes and attack types, nothing about this host: safe to share":
        "solo IPs públicas, hashes y tipos de ataque, sin nada de este host: para compartir",
    "overall Arx status (at a glance)":
        "estado general de Arx (un vistazo)",
    "as JSON, for scripts":
        "en JSON, para scripts",
    "view/approve pending Tier 2 actions":
        "ver/aprobar acciones Tier 2 pendientes",
    "id to authorize (no id: list pending)":
        "id a autorizar (sin id: lista los pendientes)",
    "view/unlock accounts locked by Arx":
        "ver/desbloquear cuentas bloqueadas por Arx",
    "account to unlock (no account: list locked)":
        "cuenta a desbloquear (sin cuenta: lista las bloqueadas)",
    "view/put back quarantined files":
        "ver/devolver a su sitio ficheros en cuarentena",
    "file id (no id: list the quarantine)":
        "id del fichero (sin id: lista la cuarentena)",
    "signed vaccines: what other Arx hosts learned":
        "vacunas firmadas: lo que otros Arx aprendieron",
    "show applied and rejected vaccines":
        "ver las aplicadas y las rechazadas",
    "check for new vaccines now":
        "comprobar ahora si hay vacunas nuevas",
    "remove a vaccine from this host":
        "retirar una vacuna de este host",
    "vaccine id":
        "id de la vacuna",
    "what Arx proposes you change (nothing applies on its own)":
        "lo que Arx te propone cambiar (nada se aplica solo)",
    "show the proposals":
        "ver las propuestas",
    "apply a proposal (asks for your word)":
        "aplicar una propuesta (pide tu palabra)",
    "proposal id":
        "id de la propuesta",
    "undo an applied proposal (asks for your word)":
        "deshacer una propuesta aplicada (pide tu palabra)",
    "how much noise Arx makes on this host (false positives)":
        "cuánto ruido hace Arx en este host (falsos positivos)",
    "days to count (default 7)":
        "días a contar (por defecto 7)",
    "numbers only, no paths or names: safe to share":
        "solo cifras, sin rutas ni nombres: se puede compartir",
    "canaries / honeytokens":
        "señuelos / honeytokens",
    "plant canaries (default: homes + /root)":
        "plantar señuelos (por defecto: homes + /root)",
    "where to plant (repeatable)":
        "dónde plantar (repetible)",
    "list active canaries":
        "listar señuelos activos",
    "check canary integrity":
        "verificar integridad de los señuelos",
    "install and start the service":
        "instalar y arrancar el servicio",
    "ExecStart (default: how arx is being invoked now)":
        "ExecStart (por defecto: cómo se invoca arx ahora)",
    "apply automatic Tier 1 actions (default: observe only)":
        "aplicar acciones Tier 1 automáticas (por defecto: solo observar)",
    "remove the service":
        "retirar el servicio",
    "service status":
        "estado del servicio",
    "accept a legitimate change as normal (adds it to the baseline)":
        "aceptar como normal un cambio legítimo (lo añade a la base)",
    "finding id (no id: list acceptable findings)":
        "id del hallazgo (sin id: lista los aceptables)",
    "send a test message through the configured channels":
        "enviar un mensaje de prueba por los canales configurados",
    "enroll this host in the central console":
        "enrolar este host en la consola central",
    "URL of the fleet console":
        "URL de la consola de flota",
    "enrollment status":
        "estado de enrolamiento",
    "send heartbeat + incidents to the console":
        "enviar heartbeat + incidentes a la consola",
    "activate / view / release the license":
        "activar / ver / liberar la licencia",
    "activate a Pro/Business license on this server":
        "activar una licencia Pro/Business en este servidor",
    "show status and effective tier":
        "ver estado y tier efectivo",
    "release the local activation (when reinstalling the server)":
        "liberar la activación local (al reinstalar el servidor)",
    "No baseline findings waiting to be accepted.":
        "No hay hallazgos de línea base pendientes de aceptar.",
    "  {fp}  {detail}   (seen {seen}×, last {v})":
        "  {fp}  {detail}   (visto {seen}×, últ. {v})",
    "   ⚠ SAFETY BRAKE active":
        "   ⚠ FRENO DE SEGURIDAD activo",
    "No pending Tier 2 actions.":
        "No hay acciones Tier 2 pendientes.",
    "Authorization word: ":
        "Palabra de autorización: ",
    "No accounts locked by Arx.":
        "No hay cuentas bloqueadas por Arx.",
    "The quarantine is empty.":
        "La cuarentena está vacía.",
    "  {v}\n      from {v2}  ·  {v3} UTC  ·  sha256 {v4}…":
        "  {v}\n      de {v2}  ·  {v3} UTC  ·  sha256 {v4}…",
    "✓ Host enrolled in the console. agent_id: {agent_id}":
        "✓ Host enrolado en la consola. agent_id: {agent_id}",
    "✓ Synced with the console ({events} incidents sent).":
        "✓ Sincronizado con la consola ({events} incidentes enviados).",
    "Could not activate:":
        "No se pudo activar:",
    "unknown error":
        "error desconocido",
    "✓ Activation released (in Polar and locally). Reinstall and reactivate with the same key.":
        "✓ Activación liberada (en Polar y local). Reinstala y reactiva con la misma llave.",
    "\n▸ Arx: status":
        "\n▸ Arx — estado",
    "  configured     {v}":
        "  configurado    {v}",
    "no  (arx setup)":
        "no  (arx setup)",
    "  license        {tier}  ({why})":
        "  licencia       {tier}  ({why})",
    "  canaries       {n} active, {n2} triggered":
        "  canarios       {n} activos, {n2} disparados",
    "  mode           {v}":
        "  modo           {v}",
    "has not run yet":
        "aún no ha corrido",
    "protect (--enforce)":
        "proteger (--enforce)",
    "observe":
        "observar",
    "  alerts         {v}":
        "  alertas        {v}",
    "none  (arx setup)":
        "ninguna  (arx setup)",
    "  vaccines       {n} applied":
        "  vacunas        {n} aplicadas",
    "✓ Authorized: {detail}":
        "✓ Autorizada: {detail}",
    "  Executed:    {executed}":
        "  Ejecutado:   {executed}",
    "✓ Account '{user}' unlocked: {done}":
        "✓ Cuenta '{user}' desbloqueada: {done}",
    "\n▸ Arx: fleet":
        "\n▸ Arx — flota",
    "  available      {v}":
        "  disponible     {v}",
    "yes (Business)":
        "sí (Business)",
    "no (requires a Business license)":
        "no (requiere licencia Business)",
    "  enrolled       {v}":
        "  enrolado       {v}",
    "yes":
        "sí",
    "  key             {v}":
        "  llave           {v}",
    "  activated       {v}":
        "  activada        {v}",
    "  effective tier  {tier}  ({why})":
        "  tier efectivo   {tier}  ({why})",
    "  providers      {v}":
        "  proveedores    {v}",
    "none":
        "ninguno",
    "  auth word      {v}":
        "  palabra auth   {v}",
    "configured":
        "configurada",
    "  baseline       {estado} ({samples} samples)":
        "  baseline       {estado} ({samples} muestras)",
    "sealed":
        "sellada",
    "learning":
        "aprendiendo",
    "  service        {v}":
        "  servicio       {v}",
    "inactive":
        "inactivo",
    "  T1 blocks      {n} active":
        "  bloqueos T1    {n} activos",
    "  Tier 2 pending {n}":
        "  Tier 2 pend.   {n}",
    "   ⚠ use: arx authorize":
        "   ⚠ usa: arx authorize",
    "  recent incidents:":
        "  incidentes recientes:",
    "  console        {console_url}":
        "  consola        {console_url}",
    "  expires         {expires_at}":
        "  expira          {expires_at}",
    "  {user}  since {v} UTC  ·  {detail}":
        "  {user}  desde {v} UTC  ·  {detail}",
    "operating mode: watch, detect, respond":
        "modo operativo: vigila, detecta, responde",
    "seconds between sweeps":
        "segundos entre barridos",
    "apply Tier 1 remediations (automatic, reversible)":
        "aplicar remediaciones Tier 1 (auto, reversibles)",
    "post-incident forensic report (sealed)":
        "informe forense post-incidente (firmado)",
    "only incidents since this ISO timestamp (UTC)":
        "solo incidentes desde esta marca ISO (UTC)",
    "install/remove Arx as a systemd service (24/7)":
        "instalar/retirar Arx como servicio systemd (24/7)",
    "outgoing alerts (Telegram / webhook)":
        "alertas salientes (Telegram / webhook)",
    "fleet / central console (Business)":
        "flota / consola central (Business)",
    "PATH":
        "RUTA",
    "«redacted»":
        "«redactado»",
    "no previous successful validation → Core":
        "sin validación exitosa previa → Core",
    "Polar did not return an activation_id":
        "Polar no devolvió activation_id",
    "no license activated":
        "sin licencia activada",
    "no license (Core)":
        "sin licencia (Core)",
    "tampered license cache → Core":
        "caché de licencia manipulada → Core",
    "license revoked by the server":
        "licencia revocada por el servidor",
    "rejected by the server (HTTP {http})":
        "rechazada por el servidor (HTTP {http})",
    "grace period over ({age_days} d without validating) → Core":
        "gracia agotada ({age_days} d sin validar) → Core",
    "the console rejected the activation (HTTP {code})":
        "la consola rechazó la activación (HTTP {code})",
    "no connection to Polar: {e}":
        "sin conexión con Polar: {e}",
    "no connection: {e}":
        "sin conexión: {e}",
    "clock anomaly (went backwards): keeping the tier":
        "anomalía de reloj (retroceso) — mantengo el tier",
    "license expired by date":
        "licencia expirada por fecha",
    "valid (validated {v} d ago)":
        "válida (validada hace {v} d)",
    "that key is already in use on another server: release it with 'arx license deactivate' there, or from your Polar portal":
        "esa llave ya está en uso en otro servidor — libérala con 'arx license deactivate' allí, o desde tu portal de Polar",
    "key not recognized: check that you pasted all of it":
        "llave no reconocida — revisa que la pegaste completa",
    "could not release it in Polar ({e}). Release it from your Polar portal.":
        "no se pudo liberar en Polar ({e}). Libérala desde tu portal de Polar.",
    "server {code}":
        "servidor {code}",
    "\n▸ Arx: noise on this host (last {days_covered} days)":
        "\n▸ Arx — ruido en este host (últimos {days_covered} días)",
    "  new findings          {findings_new}":
        "  hallazgos nuevos      {findings_new}",
    "  high or critical      {alerts_high}  ({alerts_high_per_day}/day)":
        "  altos o críticos      {alerts_high}  ({alerts_high_per_day}/día)",
    "  false positives       {false_positives}  ({false_positives_per_day}/day · target < {TARGET_FP_PER_DAY}/day)":
        "  falsos positivos      {false_positives}  ({false_positives_per_day}/día · objetivo < {TARGET_FP_PER_DAY}/día)",
    "  high, unreviewed      {unreviewed_high}":
        "  altos sin revisar     {unreviewed_high}",
    "  within target         {verdict}":
        "  dentro del objetivo   {verdict}",
    "  automatic actions     {automatic_actions}":
        "  acciones automáticas  {automatic_actions}",
    "  accounts locked by the model  {accounts_locked_by_model}":
        "  cuentas que bloqueó el modelo  {accounts_locked_by_model}",
    "  model verdicts        {valid}/{asked} valid  ({absent} missing)":
        "  veredictos del modelo  {valid}/{asked} válidos  ({absent} sin veredicto)",
    "\n  A false positive only counts if you mark it (arx accept, arx unlock): whatever you do not review":
        "\n  Un falso positivo solo cuenta si lo marcas (arx accept, arx unlock): lo que no revises",
    "  shows as «unreviewed», not as a hit. To share only the numbers: arx metrics --json\n":
        "  sale como «sin revisar», no como acierto. Para compartir solo las cifras: arx metrics --json\n",
    "Nothing to measure yet: Arx has not recorded any event.":
        "Aún no hay nada que medir: Arx no ha registrado ningún evento.",
    "cannot tell yet: review the alerts":
        "aún no se puede saber: revisa las alertas",
    "systemd unit generated at: {dest}":
        "Unit systemd generado en: {dest}",
    "Unit written, but systemctl failed. Check:  systemctl status arx":
        "Unit escrito, pero systemctl falló. Revisa:  systemctl status arx",
    "This is not a Linux host. On the Ubuntu server:":
        "Este no es un host Linux. En el servidor Ubuntu:",
    "⚠ Prerequisites missing to run 24/7:":
        "⚠ Prerequisitos incompletos para operar 24/7:",
    "  run  setup → recon → learn → learn --seal  before starting the service.":
        "  ejecuta  setup → recon → learn → learn --seal  antes de arrancar el servicio.",
    "✓ Arx installed as a systemd service. It starts by itself when the baseline is sealed (arx learn --seal, or arx learn --auto once it is mature).":
        "✓ Arx instalado como servicio systemd. Arranca solo cuando se selle la baseline (arx learn --seal, o arx learn --auto cuando madure).",
    "✓ The Arx service was waiting for the seal: it is guarding now.":
        "✓ El servicio de Arx esperaba el sellado: ya está vigilando.",
    "⚠ The Arx service was waiting for the seal but did not start. Check:  systemctl status arx":
        "⚠ El servicio de Arx esperaba el sellado, pero no arrancó. Revisa:  systemctl status arx",
    "Arx: auto-learn finished — the baseline is mature and sealed. To guard 24/7:  sudo arx service install":
        "Arx: aprendizaje automático terminado — la base está madura y sellada. Para vigilar 24/7:  sudo arx service install",
    "nftables: Arx's table is created when the baseline is sealed":
        "nftables: la tabla de Arx se crea al sellar la línea base",
    "arx.service is installed and waits for the baseline to be sealed":
        "arx.service está instalado y espera a que se selle la línea base",
    "it starts by itself when the baseline is sealed:  sudo arx learn --seal  (or wait for arx learn --auto)":
        "arranca solo cuando se selle la línea base:  sudo arx learn --seal  (o espera a arx learn --auto)",
    "ℹ The mode chosen earlier from Telegram (/mode) is replaced by this one.":
        "ℹ El modo elegido antes desde Telegram (/modo) queda sustituido por este.",
    "ℹ OBSERVE mode: Arx detects, logs and alerts, but does not apply Tier 1 actions.\n  Review its findings for a few days (arx status) and, if they are reliable, reinstall with:\n  arx service install --enforce\n":
        "ℹ Modo OBSERVAR: Arx detecta, registra y alerta, pero no aplica acciones Tier 1.\n  Revisa unos días sus hallazgos (arx status) y, si son fiables, reinstala con:\n  arx service install --enforce\n",
    "✓ Arx installed as a systemd service and started (enable --now).":
        "✓ Arx instalado como servicio systemd y arrancado (enable --now).",
    "{n} new destinations in one sweep from {units}: beyond {max} the kernel stops noting them in observe mode":
        "{n} destinos nuevos en un barrido desde {units}: pasados {max}, en observar el kernel deja de anotarlos",
    " (+{n} more: arx explain)":
        " (+{n} más: arx explain)",
    "a flood of connections can hide the one that matters":
        "una avalancha de conexiones puede esconder la que importa",
    "✓ Arx was already running: restarted with the new unit ({mode}).":
        "✓ Arx ya estaba en marcha: reiniciado con la unit nueva ({mode}).",
    "Requires Linux + root with systemd. On the server:":
        "Requiere Linux + root con systemd. En el servidor:",
    "✓ Arx service removed.":
        "✓ Servicio Arx retirado.",
    "Service status: requires systemd (systemctl). On the server:  systemctl status arx":
        "Estado del servicio: requiere systemd (systemctl). En el servidor:  systemctl status arx",
    "systemd not detected here. On a server with systemd:":
        "systemd no detectado aquí. En un servidor con systemd:",
    "Requires root. Install it with:":
        "Requiere root. Instálalo con:",
    "new in login_users: {item}":
        "nuevo en login_users: {item}",
    "access from an account or origin the baseline does not know":
        "acceso de una cuenta u origen que la línea base no conoce",
    "the authentication log disappeared":
        "el log de autenticación desapareció",
    "deleting the authentication log is anti-forensic: someone is wiping traces":
        "borrar el log de autenticación es anti-forense: alguien borra huellas",
    "account with uid 0 other than root: {name}":
        "cuenta con uid 0 distinta de root: {name}",
    "it has all of root's powers under another name; installed by someone who wants to come back unnoticed. If legitimate, accept it":
        "tiene todos los poderes de root con otro nombre; la instala quien quiere volver a entrar sin que se note. Si es legítima, acéptala",
    "Falco behavior rule fired":
        "regla de comportamiento de Falco disparada",
    "package update {package} ({version}): its dpkg and maintainer scripts wrote {files}":
        "actualización del paquete {package} ({version}): su dpkg y sus scripts de mantenimiento escribieron {files}",
    "written inside the transaction of the signed package that owns the files; the content is still checked "
    "against the baseline":
        "escrito dentro de la transacción del paquete firmado dueño de los ficheros; el contenido se sigue "
        "comparando con la línea base",
    "auditd · identity: {line}":
        "auditd · identidad: {line}",
    "write/attribute change on an identity or privilege file":
        "escritura/cambio de atributos en un fichero de identidad o privilegios",
    "canary accessed · {line}":
        "señuelo accedido · {line}",
    "Arx now also watches SUID binaries on {mounts}; {n} already there were taken as known: {files}":
        "Arx vigila ahora también los binarios SUID de {mounts}; {n} que ya estaban se tomaron por conocidos: "
        "{files}",
    "they were there before Arx looked at that filesystem: review them; any SUID that appears there from now on "
    "is reported as new":
        "estaban antes de que Arx mirara ese sistema de ficheros: revísalos; cualquier SUID que aparezca allí a "
        "partir de ahora se avisa como nuevo",
    "{who} tried to open {file} and the kernel denied it ({exe}, pid {pid}{unit})":
        "{who} intentó abrir {file} y el kernel se lo denegó ({exe}, pid {pid}{unit})",
    "a process reaching for passwords or keys it may not read is what an intruder probing the host does; "
    "the kernel stopped it, Arx tells you":
        "un proceso que busca contraseñas o llaves que no puede leer es lo que hace un intruso tanteando el "
        "host; el kernel lo paró, Arx te lo dice",
    "nobody legitimate opens a honeytoken: the access came from the process shown":
        "nadie legítimo abre un honeytoken: el acceso lo hizo el proceso indicado",
    "{path} was truncated (same inode, smaller size)":
        "{path} fue truncado (mismo inode, tamaño menor)",
    "emptying the authentication log is anti-forensic: someone is wiping traces":
        "vaciar el log de autenticación es anti-forense: alguien borra huellas",
    "shell with an outbound connection: {exe} → {ip}:{port} (pid {v})":
        "shell con conexión saliente: {exe} → {ip}:{port} (pid {v})",
    "a shell owning an outbound network socket is the C2 signature of a reverse shell: nobody legitimate does this":
        "un shell que posee un socket de red saliente es la firma del C2 de un reverse shell: nadie legítimo lo hace",
    "{fails} authentication failures from {ip} (most tried user: {user})":
        "{fails} fallos de autenticación desde {ip} (usuario más probado: {user})",
    "brute force against the remote access service":
        "fuerza bruta contra el servicio de acceso remoto",
    "scan from {ip} (≥{SCAN_THRESHOLD} ports in 10 min, kernel trail)":
        "escaneo desde {ip} (≥{SCAN_THRESHOLD} puertos en 10 min, pista kernel)",
    "reconnaissance ahead of an attack: nobody legitimate touches this many ports":
        "reconocimiento previo a un ataque: nadie legítimo toca tantos puertos",
    "scan from {ip} (≥{SCAN_THRESHOLD} accepted ports in 10 min)":
        "escaneo desde {ip} (≥{SCAN_THRESHOLD} puertos aceptados en 10 min)",
    "\n▸ Arx baseline":
        "\n▸ Línea base de Arx",
    "  ⚠ integrity    {n} change(s) in critical files during learning:":
        "  ⚠ integridad   {n} cambio(s) en ficheros críticos durante el aprendizaje:",
    "  integrity      no changes in critical files ✓":
        "  integridad     sin cambios en ficheros críticos ✓",
    "✓ Baseline SEALED with {samples} samples. Ready for `arx guard`.":
        "✓ Línea base SELLADA con {samples} muestras. Lista para `arx guard`.",
    "✓ Backup of {n} critical file(s) in the vault (enables Tier 2 restore).":
        "✓ Respaldo de {n} fichero(s) crítico(s) en el vault (habilita restauración Tier 2).",
    "Once the system has shown its normal behavior, seal the baseline:  arx learn --seal\n":
        "Cuando el sistema haya mostrado su comportamiento normal, sella la base:  arx learn --seal\n",
    "not in the {key} baseline ({n} known)":
        "no aparece en la línea base de {key} ({n} conocidos)",
    "No baseline yet. Run:  arx learn":
        "No hay línea base todavía. Ejecuta:  arx learn",
    "You cannot seal an empty baseline. Run `arx learn` first.":
        "No puedes sellar una base vacía. Ejecuta `arx learn` primero.",
    "✓ nft scan trail active (inet arx: scan4/scan6 + block sets).":
        "✓ Pista de escaneo nft activa (inet arx: scan4/scan6 + sets de bloqueo).",
    "new in {key}: {item}":
        "nuevo en {key}: {item}",
    "{key}={val:.1f} above the learned range [{min:.1f}, {max:.1f}]":
        "{key}={val:.1f} sobre el rango aprendido [{min:.1f}, {max:.1f}]",
    "value outside the learned normal behavior":
        "valor fuera del comportamiento normal aprendido",
    "; it also runs from a temporary directory":
        "; además corre desde un directorio temporal",
    "  samples        {samples}  ·  {v}":
        "  muestras       {samples}  ·  {v}",
    "  created        {created}   updated {updated}":
        "  creada         {created}   actualizada {updated}",
    "✓ {samples} sample(s) taken. Running total: {samples2}.":
        "✓ {samples} muestra(s) integrada(s). Total acumulado: {samples2}.",
    "  {key:<14} {n} known":
        "  {key:<14} {n} conocidos",
    "  {key:<14} range [{min:.1f}, {max:.1f}]  mean {mean:.1f}":
        "  {key:<14} rango [{min:.1f}, {max:.1f}]  media {mean:.1f}",
    "the fleet requires a Business license":
        "la flota requiere licencia Business",
    "the console did not return an agent_id":
        "la consola no devolvió agent_id",
    "not enrolled or no Business license":
        "no enrolado o sin Business",
    "could not reach the console: {e}":
        "no se pudo contactar la consola: {e}",
    "Too many failed codes: none accepted for another {v} min.":
        "Demasiados códigos fallidos: no acepto ninguno hasta dentro de {v} min.",
    "Wrong or already used code. Nothing was done.":
        "Código incorrecto o ya usado. No se ha hecho nada.",
    "Arx on guard":
        "Arx en guardia",
    "Arx without a sealed baseline":
        "Arx sin línea base sellada",
    "Mode: {v}":
        "Modo: {v}",
    "protect":
        "proteger",
    "Active blocks: {n}":
        "Bloqueos activos: {n}",
    " · ⚠ BRAKE":
        " · ⚠ FRENO",
    "Waiting on your decision: {n}":
        "Esperan tu decisión: {n}",
    "Locked accounts: ":
        "Cuentas bloqueadas: ",
    "No findings.":
        "Sin hallazgos.",
    "Nothing is waiting on your decision.":
        "Nada espera tu decisión.",
    "Authorize with: /authorize <id> <code>":
        "Autoriza con: /autorizar <id> <código>",
    "Locked account: {user}: /unlock {user} <code>":
        "Cuenta bloqueada: {user} — /desbloquear {user} <código>",
    "Last {days_covered} days: {alerts_high} high or critical alerts, {false_positives} false positives, {unreviewed_high} unreviewed, {automatic_actions} automatic actions.\nActive containment: {active_containment} · in quarantine: {quarantined_evidence}\nThe full sealed forensic report: arx forensics, on the server.":
        "Últimos {days_covered} días: {alerts_high} alertas altas o críticas, {false_positives} falsos positivos, {unreviewed_high} sin revisar, {automatic_actions} acciones automáticas.\nContención activa: {active_containment} · en cuarentena: {quarantined_evidence}\nEl informe forense sellado completo: arx forensics, en el servidor.",
    "Daily summary\n":
        "Resumen del día\n",
    "No model configured. ":
        "Sin modelo configurado. ",
    "The model query budget for today is used up.":
        "Hoy ya se agotó el presupuesto de consultas al modelo.",
    "No model provider responded.":
        "Ningún proveedor del modelo ha respondido.",
    "Usage: /mute <hours>, up to {MAX_MUTE_H}. /mute 0 turns them back on.":
        "Uso: /callar <horas>, hasta {MAX_MUTE_H}. /callar 0 las vuelve a activar.",
    "Non-critical alerts silenced for {hours} h. Critical ones still arrive.":
        "Alertas no críticas silenciadas {hours} h. Las críticas siguen llegando.",
    "Alerts on.":
        "Alertas activas.",
    "I don't know that command. ":
        "No conozco ese comando. ",
    "Usage: {cmd} <{v}> <6-digit code>":
        "Uso: {cmd} <{v}> <código de 6 dígitos>",
    "Authorized: {detail}\n{executed}":
        "Autorizada: {detail}\n{executed}",
    "No pending action with id {target}.":
        "No hay ninguna acción pendiente con id {target}.",
    "Account {target}: {done}":
        "Cuenta {target}: {done}",
    "Arx has not locked account {target}.":
        "Arx no tiene bloqueada la cuenta {target}.",
    "No acceptable finding with id {target}.":
        "No hay un hallazgo aceptable con id {target}.",
    "Usage: /mode observe|protect <code>":
        "Uso: /modo observar|proteger <código>",
    "Mode {target}: applies on the next sweep.":
        "Modo {target}: se aplica en el siguiente barrido.",
    "Could not handle it ({name}).":
        "No pude atenderlo ({name}).",
    "  ⚠ Another program is reading this bot's messages: Telegram stays for outgoing alerts only.":
        "  ⚠ Otro programa lee los mensajes de este bot: Telegram queda solo para alertas salientes.",
    "too long":
        "demasiado larga",
    "backreference":
        "referencia atrás",
    "unbounded quantifier":
        "cuantificador sin límite",
    "construct not allowed":
        "construcción no permitida",
    "quantifier too large":
        "cuantificador demasiado grande",
    "quantifier over a group":
        "cuantificador sobre un grupo",
    "unclosed class":
        "clase sin cerrar",
    "does not compile: {e}":
        "no compila: {e}",
    "no valid identifier":
        "sin identificador válido",
    "no valid version":
        "sin versión válida",
    "description missing or oversized":
        "descripción ausente o desmesurada",
    "unexpected structure":
        "estructura inesperada",
    "more indicators than a vaccine allows":
        "más indicadores de los que admite una vacuna",
    "provides no indicator or rule":
        "no aporta ningún indicador ni regla",
    "invalid IP: {ip}":
        "IP inválida: {ip}",
    "points to a non-public network: {net}":
        "apunta a una red que no es pública: {net}",
    "network too broad: {net}":
        "red demasiado amplia: {net}",
    "invalid sha256":
        "sha256 inválido",
    "malformed rule":
        "regla mal formada",
    "rule {id}: {problem}":
        "regla {id}: {problem}",
    "rule {id}: no proof (samples and negatives are missing)":
        "regla {id}: sin prueba (faltan muestras y negativos)",
    "rule {id}: does not detect its own samples":
        "regla {id}: no detecta sus propias muestras",
    "rule {id}: fires on its negatives":
        "regla {id}: dispara con sus negativos",
    "adds nothing: what it proves was already detected without it":
        "no aporta nada: lo que prueba ya se detectaba sin ella",
    "flags a binary on this host as malicious":
        "marca como malicioso un binario de este host",
    "rule {id}: matches {path} on this host":
        "regla {id}: casa con {path} de este host",
    "passed local validation":
        "superó la validación local",
    "vaccine package too large":
        "paquete de vacunas demasiado grande",
    "disabled in the configuration (vaccines_enabled)":
        "desactivadas en la configuración (vaccines_enabled)",
    "the channel is not open yet: the ASL key is missing":
        "el canal aún no está abierto: falta la clave de ASL",
    "the automatic channel is not open yet":
        "el canal automático aún no está abierto",
    "the automatic channel carries indicators only, not rules":
        "el canal automático solo lleva indicadores, no reglas",
    "more indicators than the automatic channel allows":
        "más indicadores de los que admite el canal automático",
    "network too broad for the automatic channel: {net}":
        "red demasiado amplia para el canal automático: {net}",
    "invalid delegation signature":
        "firma de delegación no válida",
    "malformed delegation":
        "delegación mal formada",
    "delegation longer than {days} days":
        "delegación de más de {days} días",
    "delegation not in force":
        "delegación fuera de vigencia",
    "automatic key revoked by ASL":
        "clave automática revocada por ASL",
    "delegation older than the one in force: possible replay":
        "delegación anterior a la vigente: posible repetición",
    "automatic channel package rejected: {why}":
        "paquete del canal automático rechazado: {why}",
    "vaccine {vid} v{version} validated and applied (automatic channel)":
        "vacuna {vid} v{version} validada y aplicada (canal automático)",
    "no channel right now ({name}); defense carries on the same":
        "sin canal ahora mismo ({name}); la defensa sigue igual",
    "vaccine package with an invalid signature: discarded unopened":
        "paquete de vacunas con firma no válida: descartado sin abrir",
    "invalid signature: discarded unopened":
        "firma no válida: descartado sin abrir",
    "package without a valid serial":
        "paquete sin serial válido",
    "old package (serial {serial} < {serial2}): possible replay":
        "paquete antiguo (serial {serial} < {serial2}): posible repetición",
    "package older than the one applied: possible replay attack":
        "paquete más antiguo que el aplicado: posible ataque de repetición",
    "vaccine {vid} withdrawn by ASL":
        "vacuna {vid} retirada por ASL",
    "vaccine {vid} {status} on this host":
        "vacuna {vid} {status} en este host",
    "vaccine {vid} v{version} validated and applied":
        "vacuna {vid} v{version} validada y aplicada",
    "vaccine update failed ({name})":
        "actualización de vacunas fallida ({name})",
    "its sha256 is that of a known sample (vaccine {vid})":
        "su sha256 es el de una muestra conocida (vacuna {vid})",
    "rule of vaccine {vid}: {v}":
        "regla de la vacuna {vid}: {v}",
    "IP flagged by vaccine {vid}: {ip}":
        "IP señalada por la vacuna {vid}: {ip}",
    "another Arx saw it attack and ASL reviewed it":
        "otro Arx la vio atacar y ASL lo revisó",
    "refuted {FP_ROLLBACK} times":
        "desmentida {FP_ROLLBACK} veces",
    "vaccine {vid} removed: the operator refuted it {FP_ROLLBACK} times":
        "vacuna {vid} retirada: el operador la desmintió {FP_ROLLBACK} veces",
    "removed by the operator":
        "retirada por el operador",
    "vaccine {vid} removed by the operator":
        "vacuna {vid} retirada por el operador",
    "No changes: {reason}":
        "Sin cambios: {reason}",
    "✓ Package {serial}: {n} applied · {n2} rejected · {n3} removed · {n4} waiting":
        "✓ Paquete {serial}: {n} aplicadas · {n2} rechazadas · {n3} retiradas · {n4} en espera",
    "✓ Vaccine {vid} removed. It will not apply again on its own.":
        "✓ Vacuna {vid} retirada. No volverá a aplicarse sola.",
    "No applied vaccine with id '{vid}'.":
        "No hay ninguna vacuna aplicada con id '{vid}'.",
    "\n▸ Arx: vaccines":
        "\n▸ Arx — vacunas",
    "  The channel is not open yet: the ASL public key is missing. Local defense does not depend on it.\n":
        "  El canal aún no está abierto: falta la clave pública de ASL. La defensa local no depende de él.\n",
    "  package        {serial}  ·  issued {v}  ·  last check {v2}":
        "  paquete        {serial}  ·  emitido {v}  ·  última comprobación {v2}",
    "  applied        {n}":
        "  aplicadas      {n}",
    "    {k} v{version}: {n} IPs · {n2} hashes · {n3} rules · {v}":
        "    {k} v{version}: {n} IPs · {n2} hashes · {n3} reglas · {v}",
    "  rejected       {k}: {status}: {reason}":
        "  rechazada      {k}: {status} — {reason}",
    "  removed        {k}: {reason}":
        "  retirada       {k}: {reason}",
    "revert the critical file to a known good copy":
        "revertir el fichero crítico a copia buena conocida",
    "altering credentials or system files is sensitive → needs your word":
        "alterar credenciales/ficheros del sistema es sensible → requiere tu palabra",
    "block the port in the firewall (temporary, auto-expires)":
        "bloquear el puerto en firewall (temporal, auto-expira)",
    "blocking a port is reversible and contains new exposure":
        "bloquear un puerto es reversible y contiene exposición nueva",
    "suspend the process (SIGSTOP) for analysis":
        "suspender el proceso (SIGSTOP) para análisis",
    "suspending is reversible (SIGCONT); it does not destroy evidence":
        "suspender es reversible (SIGCONT); no destruye evidencia",
    "lock all access for the account and close its sessions (it does not unlock on its own)":
        "bloquear todos los accesos de la cuenta y cerrar sus sesiones (no se desbloquea sola)",
    "a new connected account may be a legitimate admin → needs your word or the model confirming it as a threat; a closed session cannot be recovered, and root and system accounts are never touched":
        "una cuenta nueva conectada puede ser un admin legítimo → requiere tu palabra o que el modelo la confirme como amenaza; una sesión cerrada no se puede recuperar y jamás se toca root ni cuentas de sistema",
    "remove its SUID bit (chmod u-s); the file stays as evidence":
        "quitarle el bit SUID (chmod u-s); el fichero se queda como evidencia",
    "a new SUID gives root to whoever runs it, but it may come from a package → needs your word":
        "un SUID nuevo da root a quien lo ejecute, pero puede venir de un paquete → requiere tu palabra",
    "lock that account (password and SSH key); root is not affected":
        "bloquear esa cuenta (contraseña y llave SSH); no afecta a root",
    "it may be legitimate → needs your word; if it is, accept it with arx accept":
        "puede ser legítima → requiere tu palabra; si lo es, acéptala con arx accept",
    "raise the alert level and capture the context of the canary access":
        "elevar el nivel de alerta y capturar el contexto del acceso al señuelo",
    "a touched canary is a strong sign of an intruder; raising and capturing is reversible":
        "un señuelo tocado es señal fuerte de intruso; elevar y capturar es reversible",
    "block the IP in the firewall (temporary, auto-expires)":
        "bloquear la IP en el firewall (temporal, auto-expira)",
    "it comes from a vaccine validated on this host: blocking it is reversible":
        "viene de una vacuna validada en este host: bloquearla es reversible",
    "block the source IP in the firewall (temporary, auto-expires)":
        "bloquear la IP de origen en el firewall (temporal, auto-expira)",
    "cutting reconnaissance is reversible and touches nothing local":
        "cortar el reconocimiento es reversible y no toca nada local",
    "stops the brute force without touching the attacked account (that is Tier 2)":
        "corta la fuerza bruta sin tocar la cuenta atacada (eso es Tier 2)",
    "block the C2 channel in nftables and suspend the owning process (auto-expires)":
        "bloquear el canal C2 en nftables y suspender el proceso dueño (auto-expira)",
    "both actions undo themselves on expiry: no evidence destroyed, no flow lost":
        "ambas acciones se deshacen al expirar: ni se destruye evidencia ni se pierde el flujo",
    "log and alert: someone is wiping traces":
        "registrar y alertar — alguien está borrando huellas",
    "wiping logs is a sign of an intruder INSIDE: observe and escalate, do not act blindly":
        "borrar logs es señal de intruso DENTRO: observar y escalar, no actuar a ciegas",
    "log and watch the trend":
        "registrar y vigilar la tendencia",
    "weak signal; observe first":
        "señal débil; observar primero",
    "log and alert: active containment was already put back":
        "registrar y alertar: la contención activa ya se repuso",
    "it may be a legitimate reboot: your call":
        "puede ser un reinicio legítimo: lo decides tú",
    "log and watch (local-only port)":
        "registrar y vigilar (puerto solo local)",
    "not exposed to the network: a block would contain nothing":
        "no está expuesto a la red: un bloqueo no contendría nada",
    "log and watch (new system binary)":
        "registrar y vigilar (binario de sistema nuevo)",
    "low-confidence signal: it does not justify suspending anything":
        "señal de baja confianza: no justifica suspender nada",
    "log and watch":
        "registrar y vigilar",
    "(none)":
        "(ninguno)",
    "SSH port: blocking it would lock you out of the server":
        "puerto SSH: bloquearlo te dejaría fuera del servidor",
    "port marked out-of-bounds":
        "puerto marcado fuera-de-límites",
    "untouchable IP (the host's own or with an active operator session)":
        "IP intocable (propia del host o con sesión de operador activa)",
    "IP marked out-of-bounds":
        "IP marcada fuera-de-límites",
    "the peer is untouchable (the host's own or an operator session)":
        "la contraparte es intocable (propia del host o sesión de operador)",
    "critical process ({base}): observed only":
        "proceso crítico ({base}): solo se observa",
    "critical process ({base})":
        "proceso crítico ({base})",
    "process marked out-of-bounds":
        "proceso marcado fuera-de-límites",
    "path marked out-of-bounds":
        "ruta marcada fuera-de-límites",
    "signals to processes go by pid, checking who it is right before each one: {why}":
        "las señales a procesos salen por pid, comprobando quién es justo antes de cada una: {why}",
    "SIGCONT to {done} process(es) of {exe}":
        "SIGCONT a {done} proceso(s) de {exe}",
    "account '{user}' was recreated with another uid: not unlocked":
        "cuenta '{user}' recreada con otro uid: no se desbloquea",
    "account '{user}' no longer exists: nothing to unlock":
        "cuenta '{user}' ya no existe: nada que desbloquear",
    "could not restore account '{user}': usermod did not respond":
        "no se pudo restaurar la cuenta '{user}': usermod no respondió",
    "could not restore account '{user}' ({v})":
        "no se pudo restaurar la cuenta '{user}' ({v})",
    "{argv} (previous account state restored)":
        "{argv} (estado previo de la cuenta restaurado)",
    "until you decide":
        "hasta que lo decidas",
    "until {v} UTC":
        "hasta {v} UTC",
    "{dest} already exists: not overwritten. Move it first if you want this one back":
        "ya existe {dest}: no se pisa. Muévelo antes si quieres recuperar este",
    "could not restore {dest} ({strerror})":
        "no se pudo restaurar {dest} ({strerror})",
    "restored to {dest}":
        "restaurado en {dest}",
    "no resolved executable path: nothing is killed by name":
        "sin ruta de ejecutable resuelta: no se mata por nombre",
    "critical process ({base}): never killed":
        "proceso crítico ({base}): jamás se mata",
    "lives in a system directory: the file is not touched":
        "vive en un directorio del sistema: el fichero no se toca",
    "file quarantined (recover it with: arx restore {q})":
        "fichero en cuarentena (recupéralo con: arx restore {q})",
    "the file could not be quarantined":
        "el fichero no se pudo poner en cuarentena",
    "no process left alive":
        "no quedaba ningún proceso vivo",
    "{killed} process(es) terminated":
        "{killed} proceso(s) terminado(s)",
    "could not open {path} ({strerror})":
        "no se pudo abrir {path} ({strerror})",
    "{path} is no longer a regular file: not touched":
        "{path} ya no es un fichero normal: no se toca",
    "could not change {path} ({strerror})":
        "no se pudo cambiar {path} ({strerror})",
    "SUID bit removed from {path}: it no longer gives privileges. If it was legitimate: chmod u+s":
        "bit SUID retirado de {path}: ya no da privilegios. Si era legítimo: chmod u+s",
    "'{path}' is already in quarantine (since {at}): nothing to restore":
        "'{path}' ya está en cuarentena (desde {at}): no hay nada que restaurar",
    "no backup in the vault for '{key}': manual restore needed":
        "sin respaldo en el vault para '{key}' — restauración manual necesaria",
    "'{key}' already matches the sealed version: nothing to restore":
        "'{key}' ya coincide con el sellado — nada que restaurar",
    "restored {n} file(s) of '{key}' from the vault; hostile versions quarantined: {n2}":
        "restaurado {n} fichero(s) de '{key}' desde el vault; versiones hostiles en cuarentena: {n2}",
    "invalid account name ({user}): not locked":
        "nombre de cuenta inválido ({user}): no se bloquea",
    "account '{user}' no longer exists: nothing to lock":
        "la cuenta '{user}' ya no existe: nada que bloquear",
    "system account ({user}, uid {uid}): never locked automatically":
        "cuenta de sistema ({user}, uid {uid}): jamás se bloquea automáticamente",
    "account '{user}' marked out-of-bounds: not locked":
        "cuenta '{user}' marcada fuera-de-límites: no se bloquea",
    "no usermod on this host: no safe account-lock executor":
        "sin usermod en este host: no hay ejecutor seguro de bloqueo de cuenta",
    "account '{user}' was already locked by Arx. Your call:  arx unlock {user}":
        "la cuenta '{user}' ya estaba bloqueada por Arx. Decide tú:  arx unlock {user}",
    "could not read the state of '{user}' in /etc/shadow: not locked":
        "no se pudo leer el estado de '{user}' en /etc/shadow: no se bloquea",
    "'{user}' is the last admin account with access: locking it would lock you out of the server. Not locked":
        "'{user}' es la última cuenta de administración con acceso: bloquearla te dejaría fuera del servidor. No se bloquea",
    "could not lock the account ({v})":
        "no se pudo bloquear la cuenta ({v})",
    "account '{user}' locked: no entry by password or SSH key. It does not unlock on its own: your call with  arx unlock {user}":
        "cuenta '{user}' bloqueada: no entra ni con contraseña ni con llave SSH. No se desbloquea sola: decide tú con  arx unlock {user}",
    "origin of locked account {user}: {origin}":
        "origen de la cuenta bloqueada {user}: {origin}",
    "its IP {origin} is not blocked: {reason}":
        "su IP {origin} no se bloquea: {reason}",
    "block the origin IP and close that session (the account itself is not locked)":
        "bloquear la IP de origen y cerrar esa sesión (la cuenta en sí no se bloquea)",
    "it is the last administration account with access: locking it would lock you out of the server. An unknown "
    "access to it is answered by blocking where it comes from (the block expires on its own) and closing that "
    "session. It needs your word":
        "es la última cuenta de administración con acceso: bloquearla te dejaría fuera del servidor. Un acceso "
        "desconocido a ella se responde bloqueando de dónde viene (el bloqueo caduca solo) y cerrando esa sesión. "
        "Necesita tu palabra",
    "root and system accounts are never locked: an unknown access to one is answered by blocking where it comes "
    "from (the block expires on its own) and closing that session. It needs your word":
        "root y las cuentas de sistema no se bloquean nunca: un acceso desconocido a una se responde bloqueando de "
        "dónde viene (el bloqueo caduca solo) y cerrando esa sesión. Necesita tu palabra",
    "origin of the session closed for {user}: {origin}":
        "origen de la sesión cerrada de {user}: {origin}",
    "Account '{user}': not locked, only that session is closed":
        "Cuenta '{user}': no se bloquea, solo se cierra esa sesión",
    "  Why not the account: it is the last administration account with access, and locking it would lock you out":
        "  Por qué no la cuenta: es la última cuenta de administración con acceso, y bloquearla te dejaría fuera",
    "  Why not the account: root and system accounts are never locked":
        "  Por qué no la cuenta: root y las cuentas de sistema no se bloquean nunca",
    "  No origin blocked: this login has no usable IP":
        "  No se bloquea ningún origen: acceso sin IP utilizable",
    "  No live session from {origin} was found to close":
        "  No se encontró ninguna sesión viva desde {origin} que cerrar",
    "  Then review the server (arx forensics).":
        "  Después revisa el servidor (arx forensics).",
    "  If it was you:  arx unblock {origin}":
        "  Si eras tú:  arx unblock {origin}",
    "\n  To block its origin and close that session:  arx authorize {v}":
        "\n  Para bloquear su origen y cerrar esa sesión:  arx authorize {v}",
    "Account '{user}': ":
        "Cuenta '{user}': ",
    "ALL ACCESS CLOSED":
        "TODOS SUS ACCESOS CERRADOS",
    "no action taken":
        "no se actuó",
    "  Detected: {detail}":
        "  Detectado: {detail}",
    "  Decided by: {decided_by}":
        "  Decidió: {decided_by}",
    "  Model verdict: {verdict} ({confidence}%). {reason}":
        "  Veredicto del modelo: {verdict} ({confidence}%). {reason}",
    "  Sessions and processes closed: {n}. A closed session cannot be recovered.":
        "  Sesiones y procesos cerrados: {n}. Una sesión cerrada no se puede recuperar.",
    "    · and {v} more (arx forensics)":
        "    · y {v} más (arx forensics)",
    "  ⚠ STILL ALIVE: {v}. Check them by hand.":
        "  ⚠ SIGUEN VIVOS: {v}. Revísalos a mano.",
    "  Also rotate the API tokens and keys this account could reach, and review the server (arx forensics).":
        "  Rota también los tokens de API y las claves a los que llegaba esta cuenta, y revisa el servidor (arx "
        "forensics).",
    "  Your call:  arx unlock {user}   ·   if it was legitimate, then:  arx accept":
        "  Decide tú:  arx unlock {user}   ·   si era legítima, después:  arx accept",
    "observe mode: with --enforce its access would have been closed":
        "modo observar: con --enforce se habrían cerrado sus accesos",
    "disabled in the configuration (llm_identity_actions)":
        "desactivado en la configuración (llm_identity_actions)",
    "it is no longer open (you accepted or forgot it): the model does not overrule you":
        "ya no está abierto (lo aceptaste o lo olvidaste): el modelo no te contradice",
    "you already unlocked it: the model does not overrule you":
        "ya la desbloqueaste tú: el modelo no te lleva la contraria",
    "no verifiable live session from that origin (auth.log can be forged)":
        "sin sesión viva comprobable desde ese origen (auth.log se puede falsificar)",
    "it already locked {MAX_LLM_LOCKS_PER_HOUR} accounts in an hour: it may be manipulated":
        "ya bloqueó {MAX_LLM_LOCKS_PER_HOUR} cuentas en una hora: puede estar manipulado",
    "the model, without waiting for your word (--enforce allows it)":
        "el modelo, sin esperar tu palabra (lo permite --enforce)",
    "\n  Still waiting on you:  arx authorize {v}":
        "\n  Sigue pendiente de ti:  arx authorize {v}",
    "locked by model verdict → your call: arx unlock {user}":
        "bloqueada por veredicto del modelo → decide tú: arx unlock {user}",
    "ready to run on the target":
        "listo para ejecutar en destino",
    "account '{user}' unlocked by human decision":
        "cuenta '{user}' desbloqueada por decisión humana",
    "ready to run on the target (requires Linux + root)":
        "listo para ejecutar en destino (requiere Linux + root)",
    "you, with your authorization word":
        "tú, con tu palabra de autorización",
    "protected ({reason}): no action taken":
        "protegido ({reason}): no se actúa",
    ". Its open sessions are NOT closed: they share a uid with root. Find them with `who` and close them by hand":
        ". Sus sesiones abiertas NO se cierran: comparten uid con root. Búscalas con `who` y ciérralas a mano",
    "plan logged: no Tier 2 executor yet for this type":
        "plan registrado — aún sin ejecutor Tier 2 para este tipo",
    "Could not update the baseline (does it exist and contain that set?).":
        "No se pudo actualizar la línea base (¿existe y contiene ese conjunto?).",
    "  ·  its block has been lifted":
        "  ·  su bloqueo se ha levantado",
    "✓ Accepted as normal: {item}":
        "✓ Aceptado como normal: {item}",
    "⚠ Vaccine {vaccine} removed: you have refuted it several times.":
        "⚠ Vacuna {vaccine} retirada: la has desmentido varias veces.",
    "⚠ That account stays locked: accepting does not unlock it. Use:  arx unlock":
        "⚠ Esa cuenta sigue bloqueada: aceptar no la desbloquea. Usa:  arx unlock",
    "the firewall was emptied (reboot or flush): {restored} of {missing} blocks put back":
        "el firewall se vació (reinicio o flush): {restored} de {missing} bloqueos repuestos",
    "a reboot explains it; if you did not reboot, someone with root deleted Arx's rules":
        "un reinicio lo explica; si no reiniciaste, alguien con root borró las reglas de Arx",
    "nftables present but the arx table could not be prepared":
        "nftables presente pero no se pudo preparar la tabla arx",
    "port {port}/{proto} blocked in nftables for {n} min (the kernel holds it a minute longer, in case Arx is not running)":
        "puerto {port}/{proto} bloqueado en nftables {n} min (el kernel lo retiene un minuto más, por si Arx no está corriendo)",
    "nft failed to block ({v})":
        "nft falló al bloquear ({v})",
    "ufw already has a rule for port {port}: not touched (blocking would destroy it). Install nftables to cut it without touching your rules":
        "ufw ya tiene una regla para el puerto {port}: no se toca (bloquear la destruiría). Instala nftables para cortar sin tocar tus reglas",
    "port {port}/{proto} blocked in ufw (auto-expires in {DEFAULT_TTL_MIN} min)":
        "puerto {port}/{proto} bloqueado en ufw (auto-expira en {DEFAULT_TTL_MIN} min)",
    "could not block the port ({v})":
        "no se pudo bloquear el puerto ({v})",
    "ufw is INACTIVE: a block would have no effect (enable it or decide yourself)":
        "ufw está INACTIVO: un bloqueo no tendría efecto (actívalo o decide tú)",
    "no ufw or nftables: no safe block executor on this host":
        "sin ufw ni nftables: no hay ejecutor seguro de bloqueo en este host",
    "no resolved executable path: nothing is suspended by name":
        "sin ruta de ejecutable resuelta: no se suspende por nombre",
    "critical process ({base}): never suspended":
        "proceso crítico ({base}): jamás se suspende",
    "the process is no longer alive: nothing to suspend":
        "el proceso ya no está vivo: nada que suspender",
    "could not suspend (race or permissions)":
        "no se pudo suspender (carrera o permisos)",
    "process suspended ({stopped} pid): automatic SIGCONT on expiry ({DEFAULT_TTL_MIN} min)":
        "proceso suspendido ({stopped} pid) — SIGCONT automático al expirar ({DEFAULT_TTL_MIN} min)",
    "alert level raised and context captured":
        "nivel de alerta elevado y contexto capturado",
    "invalid IP ({ip}): not blocked":
        "IP inválida ({ip}): no se bloquea",
    "IP {ip} THROTTLED in nftables (per-IP rate limit ~2 conn/s and ~50 pkt/s; auto-expires in {DEFAULT_TTL_MIN} min)":
        "IP {ip} ESTRANGULADA en nftables (rate-limit per-IP ~2 conx/s y ~50 paq/s; auto-expira en {DEFAULT_TTL_MIN} min)",
    "nft failed to throttle the IP ({v})":
        "nft falló al estrangular la IP ({v})",
    "IP {ip} blocked in nftables for {n} min (the kernel holds it a minute longer, in case Arx is not running)":
        "IP {ip} bloqueada en nftables {n} min (el kernel la retiene un minuto más, por si Arx no está corriendo)",
    "nft failed to block the IP ({v})":
        "nft falló al bloquear la IP ({v})",
    "IP {ip} blocked in ufw, for new connections only: those already open stay up (install nftables to cut them). Auto-expires in {DEFAULT_TTL_MIN} min":
        "IP {ip} bloqueada en ufw, solo para conexiones nuevas: las ya abiertas siguen (instala nftables para cortarlas). Auto-expira en {DEFAULT_TTL_MIN} min",
    "could not block the IP ({v})":
        "no se pudo bloquear la IP ({v})",
    "invalid IP ({ip}): no action taken":
        "IP inválida ({ip}): no se actúa",
    "C2 channel cut in nftables ({ip}:{port})":
        "canal C2 cortado en nftables ({ip}:{port})",
    "the C2 channel IS STILL OPEN (no usable nftables)":
        "el canal C2 SIGUE ABIERTO (sin nftables utilizable)",
    "owning process suspended ({n} pid)":
        "proceso dueño suspendido ({n} pid)",
    "no live process to suspend":
        "sin proceso vivo que suspender",
    ": undoes itself in {DEFAULT_TTL_MIN} min":
        " — se deshace solo en {DEFAULT_TTL_MIN} min",
    "proposal (no safe automatic executor for this type)":
        "propuesta (sin ejecutor automático seguro para este tipo)",
    "observed and logged":
        "observado y registrado",
    "protected ({reason}): observed only":
        "protegido ({reason}) — solo se observa",
    "already contained (active block {blk})":
        "ya contenido (bloqueo activo {blk})",
    "{action}: REAPPEARED after the block expired":
        "{action} — REAPARECIÓ tras expirar el bloqueo",
    "reappeared after the block expired → your call: arx authorize {pid}  ·  or accept: arx accept {fp}":
        "reapareció tras expirar el bloqueo → decide tú: arx authorize {pid}  ·  o acepta: arx accept {fp}",
    "automatic proposal: enable --enforce to apply":
        "propuesta auto — activa --enforce para aplicar",
    "SAFETY BRAKE: already {MAX_TIER1_PER_HOUR} automatic actions in the last hour → observing only":
        "FRENO DE SEGURIDAD: ya hubo {MAX_TIER1_PER_HOUR} acciones automáticas en la última hora → solo observo",
    "SAFETY BRAKE: too many automatic actions in the last hour for {what} → observing only":
        "FRENO DE SEGURIDAD: demasiadas acciones automáticas en la última hora para {what} → solo observo",
    " · if legitimate:  arx accept {fp}":
        " · si es legítimo:  arx accept {fp}",
    "already authorized and active {blk}":
        "ya autorizado y activo {blk}",
    "you unlocked it: observed only (make it normal with: arx accept {fp})":
        "la desbloqueaste tú: solo se observa (hazla normal con: arx accept {fp})",
    "authorized by word ✓":
        "autorizada por palabra ✓",
    "PENDING (id {pid}): authorize with: arx authorize {pid}":
        "PENDIENTE (id {pid}) — autoriza con: arx authorize {pid}",
    "chain intact and HMAC valid":
        "cadena íntegra y HMAC válido",
    "Incidents: {incidents} · max severity: {v} · actions: {actions_taken} · quarantine: {quarantined_evidence}":
        "Incidentes: {incidents} · severidad máx: {v} · acciones: {actions_taken} · cuarentena: {quarantined_evidence}",
    "\n▸ Timeline":
        "\n▸ Cronología",
    "▸ Report saved to: {dest}  (verify it with: arx forensics --verify {dest})\n":
        "▸ Informe guardado en: {dest}  (verifícalo con: arx forensics --verify {dest})\n",
    "malformed report: the seal is missing or it lacks the expected structure":
        "informe mal formado: falta el sello o no tiene la estructura esperada",
    "the hash chain does not match: the timeline was altered":
        "la cadena de hash no cuadra: la cronología fue alterada",
    "this host does not have the sealing key: it cannot be verified here":
        "este host no tiene la clave de sellado: no se puede verificar aquí",
    "signed with another key (another host or a rotated key)":
        "firmado con otra clave (otro host o clave rotada)",
    "the HMAC does not match: the report was altered or re-signed without the key":
        "el HMAC no cuadra: el informe fue alterado o re-firmado sin la clave",
    "  (no incidents recorded in the window)":
        "  (sin incidentes registrados en la ventana)",
    "\n▸ Containment still active":
        "\n▸ Contención aún activa",
    "Could not read a report at {verify_path}":
        "No pude leer un informe en {verify_path}",
    "\n══ Forensic report {id} · {generated} ══":
        "\n══ Informe forense {id} · {generated} ══",
    "\n▸ Seal  chain={v}…  key_id={key_id}  → {msg}":
        "\n▸ Sellado  cadena={v}…  key_id={key_id}  → {msg}",
    "Window: {since} → {until}":
        "Ventana: {since} → {until}",
    "\n▸ Preserved evidence (quarantine)":
        "\n▸ Evidencia preservada (cuarentena)",
    "EICAR test file (antivirus standard)":
        "fichero de prueba EICAR (estándar antivirus)",
    "reverse shell via bash /dev/tcp":
        "reverse shell por /dev/tcp de bash",
    "netcat that runs a shell on connect":
        "netcat que ejecuta un shell al conectar",
    "reverse shell with FIFO and netcat":
        "reverse shell con FIFO y netcat",
    "Python reverse shell (socket with dup2 or a shell, or pty.spawn)":
        "reverse shell en Python (socket con dup2 o un shell, o pty.spawn)",
    "Perl reverse shell (socket with exec of a shell)":
        "reverse shell en Perl (socket con exec de un shell)",
    "PHP reverse shell (fsockopen running a shell)":
        "reverse shell en PHP (fsockopen con ejecución de un shell)",
    "download piped straight into a shell (curl|sh)":
        "descarga tubería directa a un shell (curl|sh)",
    "base64 payload run by a shell":
        "payload en base64 ejecutado por un shell",
    "cryptocurrency miner indicators":
        "indicadores de minero de criptomoneda",
    "executable with very high entropy (packed/encrypted)":
        "ejecutable con entropía muy alta (empaquetado/cifrado)",
    "empty":
        "vacío",
    "text":
        "texto",
    "data":
        "datos",
    "{why} · static analysis: {verdict}":
        "{why} · análisis estático: {verdict}",
    "\n▸ Static analysis · {v}":
        "\n▸ Análisis estático · {v}",
    "  type       {type}{shebang}":
        "  tipo       {type}{shebang}",
    "not computed":
        "no calculado",
    "  size       {v} B":
        "  tamaño     {v} B",
    "  (partial analysis)":
        "  (análisis parcial)",
    "  entropy    {entropy} bits/byte":
        "  entropía   {entropy} bits/byte",
    "  verdict    {v}":
        "  veredicto  {v}",
    "  matched rules:":
        "  reglas que casaron:",
    "  (no rule matched; no static malware indicators)":
        "  (ninguna regla casó; sin indicadores estáticos de malware)",
    "no indicators, but only {v} of {total} B were analyzed":
        "sin indicadores, pero solo se analizaron {v} de {total} B",
    "the host was too busy to finish the analysis":
        "el host estaba demasiado ocupado para terminar el análisis",
    "the analysis ran out of its {budget:g} s budget (possible trap file)":
        "el análisis agotó su presupuesto de {budget:g} s (posible fichero trampa)",
    "unnamed or duplicate rule: {rid}":
        "regla sin nombre o duplicada: {rid}",
    "{rid}: invalid severity {sev}":
        "{rid}: severidad inválida {sev}",
    "{rid}: substr needs 'needle' as bytes":
        "{rid}: substr necesita 'needle' en bytes",
    "not a regular file: not read":
        "no es un fichero regular: no se lee",
    "unreadable: {e}":
        "ilegible: {e}",
    "{rid}: entropy needs a numeric 'min_entropy'":
        "{rid}: entropy necesita 'min_entropy' numérico",
    "{rid}: invalid regex":
        "{rid}: regex inválida",
    "{rid}: unknown matcher type {t}":
        "{rid}: tipo de matcher desconocido {t}",
    "\n▸ Arx configuration":
        "\n▸ Configuración de Arx",
    "  fallback order {v}":
        "  orden fallback {v}",
    "  {prov:<12} model {model}  ·  key {v}":
        "  {prov:<12} modelo {model}  ·  clave {v}",
    "NOT configured":
        "NO configurada",
    "  scope          {scope}":
        "  alcance        {scope}",
    "(the whole host)":
        "(todo el host)",
    "  out-of-bounds  {out_of_bounds}":
        "  fuera-límites  {out_of_bounds}",
    "  baseline       seals by itself after at least {baseline_days} day(s)":
        "  baseline       se sella sola tras al menos {baseline_days} día(s)",
    "  LLM            only on new findings · max {llm_daily_budget}/day":
        "  LLM            solo ante hallazgos nuevos · máx {llm_daily_budget}/día",
    "  alerts         telegram {tg} · webhook {v} · from sev {min_sev}":
        "  alertas        telegram {tg} · webhook {v} · desde sev {min_sev}",
    "  chat control   {v}":
        "  gobierno chat  {v}",
    "yes, with a one-time code":
        "sí, con código de un solo uso",
    "  on a scan      {ip_response}":
        "  ante escaneo   {ip_response}",
    "  model locks    {v} · from {llm_lock_min_confidence}% confidence":
        "  modelo bloquea {v} · desde {llm_lock_min_confidence}% de confianza",
    "yes, with --enforce":
        "sí, con --enforce",
    "  license        {license_tier}":
        "  licencia       {license_tier}",
    "\n═ Arx · configuration ═":
        "\n═ Arx · configuración ═",
    "\n1) LLM providers  (Enter on the key = skip that provider)":
        "\n1) Proveedores LLM  (Enter en la clave = omitir ese proveedor)",
    "   API key for {prov} (empty = skip)":
        "   Clave API de {prov} (vacío = omitir)",
    "   Model for {prov}":
        "   Modelo de {prov}",
    "   No providers: Arx defends exactly the same. What would need the model to judge waits for you, and findings come "
    "without its explanation (add one later:  sudo arx setup).":
        "   Sin proveedores: Arx defiende exactamente igual. Lo que tendría que juzgar el modelo te espera a ti, y los "
        "hallazgos llegan sin su explicación (puedes añadir uno después:  sudo arx setup).",
    "\n2) Authorization word  (for irreversible actions · Tier 2)":
        "\n2) Palabra de autorización  (para acciones irreversibles · Tier 2)",
    "   Word":
        "   Palabra",
    "   It cannot be empty.":
        "   No puede quedar vacía.",
    "   Repeat the word":
        "   Repite la palabra",
    "   They do not match, try again.":
        "   No coinciden, reintenta.",
    "\n3) Scope":
        "\n3) Alcance",
    "   What Arx defends":
        "   Qué defiende Arx",
    "the whole host":
        "todo el host",
    "   Out of bounds: ports, paths, processes or accounts it must NEVER touch, comma-separated (the SSH port is already protected)":
        "   Fuera de límites — puertos, rutas, procesos o cuentas que NUNCA debe tocar, separados por coma (el puerto SSH ya está protegido)",
    "\n4) Learning and engine":
        "\n4) Aprendizaje y motor",
    "   Minimum days of learning before Arx seals the baseline by itself":
        "   Días mínimos de aprendizaje antes de que Arx selle la línea base por sí solo",
    "   Maximum LLM queries per day (only used on new findings)":
        "   Máximo de consultas al LLM por día (solo se usa ante hallazgos nuevos)",
    "\n5) License":
        "\n5) Licencia",
    "   License key (Enter to activate later)":
        "   Clave de licencia (Enter para activar más tarde)",
    "   ✓ License activated on this server · tier {et}":
        "   ✓ Licencia activada en este servidor · tier {et}",
    "   ⚠ Could not activate now ({reason}). Saved; retry:  arx license activate  (it asks for the key)":
        "   ⚠ No pude activar ahora ({reason}). Guardada; reintenta:  arx license activate  (te pide la llave)",
    "   ⚠ No connection to activate ({e}). Saved; retry:  arx license activate  (it asks for the key)":
        "   ⚠ Sin conexión para activar ({e}). Guardada; reintenta:  arx license activate  (te pide la llave)",
    "\n6) Alerts  (Enter = skip)":
        "\n6) Alertas  (Enter = omitir)",
    "   Telegram: in the app, talk to @BotFather, send it /newbot and follow its steps. It will give you a token.\n   Create a bot just for Arx: it is yours, and nobody but you goes through it.":
        "   Telegram: en la app, habla con @BotFather, envíale /newbot y sigue sus pasos. Te dará un token.\n   Crea un bot solo para Arx: es tuyo, y nadie más que tú pasa por él.",
    "   Telegram bot token (empty = keep/skip)":
        "   Token del bot de Telegram (vacío = mantener/omitir)",
    "   ✓ Bot @{name}. Send it any message from your phone now (waiting 90 s)…":
        "   ✓ Bot @{name}. Envíale ahora cualquier mensaje desde tu móvil (espero 90 s)…",
    "   ✓ Your chat is {chat}. Only this chat can talk to Arx.":
        "   ✓ Tu chat es el {chat}. Solo este chat podrá hablar con Arx.",
    "   No message arrived: type the chat_id by hand.":
        "   No llegó ningún mensaje: escribe el chat_id a mano.",
    "   ⚠ Could not check that token now (is it right? is there a connection?). Saving it anyway.":
        "   ⚠ No pude comprobar ese token ahora (¿es correcto? ¿hay conexión?). Se guarda igualmente.",
    "   Telegram chat_id to alert":
        "   chat_id de Telegram al que avisar",
    "   Control Arx from that chat? (query, and authorize with a one-time code) (y/n)":
        "   ¿Gobernar Arx desde ese chat? (consultar, y autorizar con código de un solo uso) (s/n)",
    "   Keep the key already in your authenticator app? (n = a new one, if you lost it) (y/n)":
        "   ¿Conservas la clave que ya está en tu app de autenticación? (n = una nueva, si la perdiste) (s/n)",
    "   Add this key to your authenticator app (Google Authenticator, Aegis, 1Password…):":
        "   Añade esta clave a tu app de autenticación (Google Authenticator, Aegis, 1Password…):",
    "   This is what Arx will ask for to act from the chat: your word never travels through it.":
        "   Es lo que te pedirá Arx para actuar desde el chat: tu palabra nunca viaja por él.",
    "   Webhook URL (Slack/Discord/n8n…)":
        "   URL de webhook (Slack/Discord/n8n…)",
    "   Alert from severity (crit/high/med)":
        "   Avisar desde severidad (crit/high/med)",
    "\n7) Automatic response  (the unequivocal is always contained; this is about what is only new)":
        "\n7) Respuesta automática  (lo inequívoco siempre se contiene; esto es para lo que solo es nuevo)",
    "   On a scan: block (cut the IP) or tarpit (throttle it: useful if the IP may be shared)":
        "   Ante un escaneo: block (cortar la IP) o tarpit (estrangularla: útil si la IP puede ser compartida)",
    "   If the model confirms unknown access as a threat, Arx can lock that account and\n   close its sessions without waiting for you, and alerts you with the full context. It never touches root,\n   system accounts or the last admin account.":
        "   Si el modelo confirma como amenaza un acceso desconocido, Arx puede bloquear esa cuenta y\n   cerrar sus sesiones sin esperarte, y te avisa con todo el contexto. Nunca toca root,\n   cuentas de sistema ni la última cuenta de administración.",
    "   Allow it? (y/n)":
        "   ¿Permitirlo? (s/n)",
    "\n✓ Configuration saved:":
        "\n✓ Configuración guardada:",
    "\nNext step:  arx recon\n":
        "\nSiguiente paso:  arx recon\n",
    "\nArx already guards this server. What you changed applies when the service restarts:  {cmd}  ·  see it "
    "with:  sudo arx status  ·  sudo arx doctor\n":
        "\nArx ya está de guardia en este servidor. Lo que cambiaste vale al reiniciar el servicio:  {cmd}  ·  "
        "míralo con:  sudo arx status  ·  sudo arx doctor\n",
    "\nNext step, to protect this server from now on:  sudo arx service install\n":
        "\nSiguiente paso, para proteger este servidor desde ya:  sudo arx service install\n",
    "One thing left: {name}'s first key. The configuration, the accounts and opening self-protection ask for its "
    "signature, so enroll it now (a FIDO2 key, or a key file with a passphrase):  sudo arx account key add\n":
        "Falta una cosa: la primera llave de {name}. La configuración, las cuentas y abrir la autoprotección piden su "
        "firma, así que dala de alta ya (una llave FIDO2, o un fichero de llave con contraseña):  sudo arx account key "
        "add\n",
    "   ⚠ nftables is not installed and ufw is not active: Arx sees and warns, but cannot block an address or a port here. "
    "Install it:  sudo apt install nftables  (or dnf)":
        "   ⚠ nftables no está instalado y ufw no está activo: Arx ve y avisa, pero aquí no puede bloquear una dirección ni "
        "un puerto. Instálalo:  sudo apt install nftables  (o dnf)",
    "This needs root:  sudo arx block {ip}":
        "Esto necesita root:  sudo arx block {ip}",
    "  To lift it:  arx unblock {ip}":
        "  Para levantarlo:  arx unblock {ip}",
    "block an IP address now, with an expiry (no account needed: it hardens)":
        "bloquear una dirección IP ya, con caducidad (sin pedir cuenta: endurece)",
    "the IP address (never yours, this server's or one marked out-of-bounds)":
        "la dirección IP (nunca la tuya, la de este servidor ni una marcada fuera de alcance)",
    "Arx is not configured yet. Run:  arx setup":
        "Arx no está configurado todavía. Ejecuta:  arx setup",
    "Arx · chat  (type 'exit' to finish)":
        "Arx · chat  (escribe 'salir' para terminar)",
    "▸ Arx on guard  ·  tier {tier} ({why})":
        "▸ Arx en guardia  ·  tier {tier} ({why})",
    "  ⚠ auditd is installed but cannot reach the kernel's audit (an unprivileged container?): see arx doctor":
        "  ⚠ auditd está instalado pero no llega a la auditoría del núcleo (¿un contenedor sin privilegios?): "
        "mira arx doctor",
    "  sensors: {active}  ·  enforce={v}  ·  {v2}":
        "  sensores: {active}  ·  enforce={v}  ·  {v2}",
    "one sweep":
        "un barrido",
    "every {interval}s":
        "cada {interval}s",
    "  alerts: {v}  ·  LLM: only on new findings (max {llm_daily_budget}/day)":
        "  alertas: {v}  ·  LLM: solo ante hallazgos nuevos (máx {llm_daily_budget}/día)",
    "none (configure them in arx setup)":
        "ninguna (configúralas en arx setup)",
    "base collectors (/proc)":
        "colectores base (/proc)",
    "new SUID binary: {p}":
        "binario SUID nuevo: {p}",
    "whoever runs it does so with its owner's permissions, usually root":
        "quien lo ejecute lo hace con los permisos de su dueño, normalmente root",
    "  no deviations from the baseline ✓":
        "  sin desvíos respecto a la línea base ✓",
    "  ({v} finding(s) already known, unchanged; see: arx status)":
        "  ({v} hallazgo(s) ya conocidos, sin cambios — ver: arx status)",
    "The chat needs an LLM provider. Run:  arx setup":
        "El chat necesita un proveedor LLM. Ejecuta:  arx setup",
    "Arx is not configured. Run:  arx setup":
        "Arx no está configurado. Ejecuta:  arx setup",
    "No sealed baseline. Run:  arx learn  and then  arx learn --seal":
        "No hay línea base sellada. Ejecuta:  arx learn  y luego  arx learn --seal",
    "⚠ Baseline from an earlier version: executables are not watched until you re-learn.\n  (arx learn several times and then arx learn --seal)":
        "⚠ Línea base de una versión anterior: los ejecutables no se vigilan hasta re-aprender.\n  (arx learn varias veces y luego arx learn --seal)",
    "  ⚠ {fn} failed ({name}); the rest continues.":
        "  ⚠ {fn} falló ({name}); el resto sigue.",
    "  ⏱ {n} Tier 1 block(s) expired and were reverted.":
        "  ⏱ {n} bloqueo(s) Tier 1 expiraron y se revirtieron.",
    "\n— sweep {v} —":
        "\n— barrido {v} —",
    "\n  ⚠ {n} new Tier 2 action(s) waiting for your authorization word.":
        "\n  ⚠ {n} acción(es) Tier 2 nuevas esperan tu palabra de autorización.",
    "\n▸ Engine (LLM):\n  ":
        "\n▸ Motor (LLM):\n  ",
    "{k} changed since the baseline was sealed":
        "cambió {k} desde el sellado de la línea base",
    "critical file altered → possible tampering or persistence":
        "fichero crítico alterado → posible manipulación o persistencia",
    "arx> (no response from any provider: {e})":
        "arx> (sin respuesta de ningún proveedor: {e})",
    "  ⚠ the sweep failed ({name}: {e}); still on guard.":
        "  ⚠ el barrido falló ({name}: {e}); sigo en guardia.",
    "  ⚠ the analysis failed ({name}); local defense continues.":
        "  ⚠ el análisis falló ({name}); la defensa local sigue.",
    "error processing the finding ({name})":
        "error al procesar el hallazgo ({name})",
    "you> ":
        "tú> ",
    "✓ {n} active canary(ies):":
        "✓ {n} señuelo(s) activo(s):",
    "▸ {n} canary(ies):":
        "▸ {n} señuelo(s):",
    "   {path}  (planted {v})":
        "   {path}  (plantado {v})",
    "No valid places to plant. Use: arx canaries plant --in <DIR>":
        "No hay ubicaciones válidas donde plantar. Usa: arx canaries plant --in <DIR>",
    "✓ All canaries intact.":
        "✓ Todos los señuelos intactos.",
    "canary RECREATED: {path}":
        "señuelo RECREADO: {path}",
    "the bait file was replaced (different inode)":
        "el fichero-cebo fue reemplazado (inode distinto)",
    "canary GONE: {path}":
        "señuelo DESAPARECIDO: {path}",
    "a deleted honeytoken points to tampering or an intruder's cleanup":
        "un honeytoken borrado indica manipulación o barrido de un intruso",
    "canary MODIFIED: {path}":
        "señuelo MODIFICADO: {path}",
    "nobody legitimate edits a honeytoken → attacker access":
        "nadie legítimo edita un honeytoken → acceso de atacante",
    "canary READ: {path} ({when} UTC)":
        "señuelo LEÍDO: {path} ({when} UTC)",
    "someone opened a honeytoken (possible credential hunting). Note: a backup that reads the whole disk triggers it too.":
        "alguien abrió un honeytoken (posible búsqueda de credenciales). Ojo: un backup que lea el disco entero también lo dispara.",
    "stop SSH accepting passwords, keys only":
        "que SSH no admita contraseñas, solo llaves",
    "root can only log in over SSH with a key":
        "que root solo entre por SSH con llave",
    "unknown proposal {pid}":
        "no conozco la propuesta {pid}",
    "not applied: no admin account has an SSH key, and you would be locked out":
        "no se aplica: ninguna cuenta de administración tiene llave SSH, y te quedarías fuera",
    "not applied: sshd_config does not include {SSHD_DROPIN_DIR}/ and it would have no effect":
        "no se aplica: sshd_config no incluye {SSHD_DROPIN_DIR}/ y no tendría efecto",
    "not applied: sshd does not accept it or keeps another value. It was left as it was":
        "no se aplica: sshd no lo acepta o sigue con otro valor. Se ha dejado como estaba",
    "could not reload sshd: it was left as it was":
        "no se pudo recargar sshd: se ha dejado como estaba",
    "done: {title}. Open sessions stay up. Test it from ANOTHER terminal before closing this one. Undo with:  arx proposals revert {pid}":
        "hecho: {title}. Las sesiones abiertas siguen. Pruébalo desde OTRA terminal antes de cerrar esta. Se deshace con:  arx proposals revert {pid}",
    "proposal {pid} is not applied":
        "la propuesta {pid} no está aplicada",
    ". Note: could not reload sshd, do it by hand":
        ". Ojo: no pude recargar sshd, hazlo a mano",
    "undone: {title}":
        "deshecho: {title}",
    "Arx has nothing to propose right now.":
        "Arx no tiene nada que proponerte ahora mismo.",
    "\n▸ Arx proposes (none of this applies on its own):":
        "\n▸ Arx te propone (nada de esto se aplica solo):",
    "  {id}\n      {title}\n      why: {why}":
        "  {id}\n      {title}\n      por qué: {why}",
    "      ⚠ not possible today: no admin account has an SSH key":
        "      ⚠ hoy no se puede: ninguna cuenta de administración tiene llave SSH",
    "  applied: {a}  ·  undo with:  arx proposals revert {a}":
        "  aplicada: {a}  ·  se deshace con:  arx proposals revert {a}",
    "\nApply one with:  arx proposals apply <id>\n":
        "\nAplica una con:  arx proposals apply <id>\n",
    "Wrong word. Nothing was changed.":
        "Palabra incorrecta. No se ha cambiado nada.",
    "no proposal with id {pid}":
        "no hay ninguna propuesta con id {pid}",
    "you have had {attacks} brute-force attack(s): with this they could no longer work":
        "has recibido {attacks} ataque(s) de fuerza bruta: con esto dejarían de poder funcionar",
    "keeps a weak or stolen password from being enough to get in":
        "evita que una contraseña débil o robada baste para entrar",
    "accept as normal: {v}":
        "aceptar como normal: {v}",
    "seen {seen} times since {v}, with nobody reviewing it":
        "visto {seen} veces desde {v}, sin que nadie lo revisara",
    "CRITICAL":
        "CRÍTICO",
    "\n▸ Listening ports ({n} · {n2} exposed on all interfaces)":
        "\n▸ Puertos en escucha ({n} · {n2} expuestos a todas las interfaces)",
    "\n▸ Users and access":
        "\n▸ Usuarios y accesos",
    "\n▸ Attack surface: {n} findings ({n2} high priority)":
        "\n▸ Superficie de ataque — {n} hallazgos ({n2} de prioridad alta)",
    "\n▸ Proposed defense plan":
        "\n▸ Plan de defensa propuesto",
    "Enable osquery + auditd + Falco/eBPF: system state, syscalls and kernel-level behavior.":
        "Activar osquery + auditd + Falco/eBPF: estado del sistema, syscalls y comportamiento en kernel.",
    "sensors":
        "sensores",
    "Learn what is normal in processes, network, users and schedules (conservative window) with boot integrity.":
        "Aprender lo normal de procesos, red, usuarios y horarios (ventana conservadora) con integridad de arranque.",
    "Plant honeytokens in {v} places (homes + /root) and watch access with inotify.":
        "Plantar honeytokens en {v} ubicaciones (homes + /root) y vigilar acceso con inotify.",
    "Watch for changes in authorized_keys, sudoers, cron and the SUID set; alert on any change.":
        "Vigilar cambios en authorized_keys, sudoers, cron y el conjunto SUID; alertar ante cualquier variación.",
    "integrity":
        "integridad",
    "The engine (LLM) will review this inventory asynchronously and refine the plan with current threat context.":
        "El motor (LLM) revisará este inventario async y afinará el plan con contexto de amenazas actuales.",
    "engine":
        "motor",
    "\n▸ Hardware":
        "\n▸ Hardware",
    "Memory":
        "Memoria",
    "{mem_total_gb} GB ({mem_available_gb} GB free)":
        "{mem_total_gb} GB ({mem_available_gb} GB libres)",
    "Root disk":
        "Disco raíz",
    "{root_disk_gb} GB · {root_used_pct}% used":
        "{root_disk_gb} GB · {root_used_pct}% usado",
    "\n▸ Network":
        "\n▸ Red",
    "  … (+{v} more in the JSON)":
        "  … (+{v} más en el JSON)",
    "\n▸ Active services ({n})":
        "\n▸ Servicios activos ({n})",
    "Humans":
        "Humanos",
    "{n} binaries":
        "{n} binarios",
    "\n▸ Containers ({n} running)":
        "\n▸ Contenedores ({n} en marcha)",
    "  (no deterministic findings; the engine will do the fine review)":
        "  (sin hallazgos deterministas; el motor hará la revisión fina)",
    "▸ Full inventory saved to: {dest}\n":
        "▸ Inventario completo guardado en: {dest}\n",
    "perimeter":
        "perímetro",
    "{proto} {local} listens on all interfaces ({v})":
        "{proto} {local} escucha en todas las interfaces ({v})",
    "unknown process":
        "proceso desconocido",
    "Every exposed port is attack surface; it should be watched and its traffic baselined.":
        "Cada puerto expuesto es superficie de ataque; hay que vigilarlo y basar su tráfico.",
    "Direct root login widens the impact of leaked credentials or brute force.":
        "Login directo de root amplía el impacto de credenciales filtradas o fuerza bruta.",
    "Enables brute force/credential stuffing; keys only is preferable.":
        "Habilita fuerza bruta/credential stuffing; preferible solo claves.",
    "Firewall inactive or not detected (ufw/nftables)":
        "Firewall inactivo o no detectado (ufw/nftables)",
    "Without a firewall, every open port is exposed unfiltered.":
        "Sin firewall, todo puerto abierto queda expuesto sin filtrado.",
    "users":
        "usuarios",
    "{n} SUID binaries (review for excess)":
        "{n} binarios SUID (revisar excesos)",
    "Each SUID is a potential escalation path; set the baseline and watch for changes.":
        "Cada SUID es vía potencial de escalada; conviene fijar la línea base y vigilar cambios.",
    "Root disk at {root_used_pct}%":
        "Disco raíz al {root_used_pct}%",
    "A full disk degrades logs and response; it may also be exfiltration/DoS.":
        "Disco lleno degrada logs y respuesta; también puede ser exfiltración/DoS.",
    "Monitor {n} exposed services; correlate sources and anomalous spikes against the baseline.":
        "Monitorizar {n} servicios expuestos; correlacionar orígenes y picos anómalos contra la base.",
    "Propose a default-deny firewall policy (Tier 2, needs your approval as it may be disruptive).":
        "Proponer política de firewall por defecto-denegar (Tier 2, requiere tu aprobación por ser potencialmente disruptivo).",
    "\n╔═ Arx · initial reconnaissance ":
        "\n╔═ Arx · reconocimiento inicial ",
    "could not":
        "no se pudo",
    "restored":
        "restaurado",
    "done":
        "hecho",
    "undone":
        "deshecho",
    "threat":
        "amenaza",
    "suspicion":
        "sospecha",
    "benign":
        "benigno",
    "unknown":
        "desconocido",
    "clean":
        "limpio",
    "malicious":
        "malicioso",
    "suspicious":
        "sospechoso",
    "valid":
        "válida",
    "insufficient":
        "insuficiente",
    "hostile":
        "hostil",
    "y":
        "s",
    "account":
        "cuenta",
    "id":
        "id",
    # consola interactiva (arx shell)
    "Arx commands (type them without «arx»; «<command> --help» for details):":
        "Comandos de Arx (escríbelos sin «arx»; «<comando> --help» para los detalles):",
    "Console:":
        "Consola:",
    "  cd <dir>     change directory (shown in green in the prompt)":
        "  cd <dir>     cambia de directorio (se ve en verde en el prompt)",
    "  pwd · history · clear · help · exit":
        "  pwd · history · clear · help · exit",
    "You are already in the Arx console.":
        "Ya estás en la consola de Arx.",
    "Arx {v} console · «help» lists the commands · «exit» or Ctrl+D to leave":
        "Consola de Arx {v} · «help» lista los comandos · «exit» o Ctrl+D para salir",
    "⚠ the command failed ({name}: {e})":
        "⚠ el comando falló ({name}: {e})",
    "⚠ cannot read that line: {e}":
        "⚠ no se puede leer esa línea: {e}",
    "⚠ cd: {e}":
        "⚠ cd: {e}",
    "interactive Arx console (colored prompt, history, Tab completion)":
        "consola interactiva de Arx (prompt en color, historial, completado con Tab)",
    # programa de mejora (arx telemetry)
    "never":
        "nunca",
    "  Arx would send an anonymous report every few days: its version, the system (distribution,\n  kernel, architecture), how its watchers are doing and how much noise it makes. Never host\n  names, IPs, paths, users, commands, findings or secrets. See it exactly:  arx telemetry show":
        "  Arx enviaría un informe anónimo cada pocos días: su versión, el sistema (distribución,\n  núcleo, arquitectura), cómo van sus vigilantes y cuánto ruido hace. Nunca nombres de host,\n  IPs, rutas, usuarios, comandos, hallazgos ni secretos. Míralo tal cual:  arx telemetry show",
    "\n▸ Arx improvement program (optional)":
        "\n▸ Programa de mejora de Arx (opcional)",
    "\n▸ Arx: improvement program":
        "\n▸ Arx: programa de mejora",
    "  joined         {v}":
        "  participa      {v}",
    "  reports to     {url}":
        "  informes a     {url}",
    "  every          {n} days":
        "  cada           {n} días",
    "  See exactly what would be sent:  arx telemetry show\n":
        "  Mira exactamente lo que se enviaría:  arx telemetry show\n",
    "  ✓ Thank you. Leave whenever you want:  arx telemetry disable":
        "  ✓ Gracias. Sal cuando quieras:  arx telemetry disable",
    "  Nothing will be sent. Join later with:  arx telemetry enable":
        "  No se enviará nada. Únete más adelante con:  arx telemetry enable",
    "  last report    {when}  {result}":
        "  último informe {when}  {result}",
    "  ⚠ ARX_TELEMETRY=off or DO_NOT_TRACK is set: nothing is sent.":
        "  ⚠ ARX_TELEMETRY=off o DO_NOT_TRACK está puesto: no se envía nada.",
    "✓ Joined. Arx will send an anonymous report every {n} days (installation id {id}…).":
        "✓ Te has unido. Arx enviará un informe anónimo cada {n} días (id de instalación {id}…).",
    "  See it:  arx telemetry show   ·   leave:  arx telemetry disable":
        "  Míralo:  arx telemetry show   ·   salir:  arx telemetry disable",
    "✓ Done: nothing else will be sent, and the installation id was deleted.":
        "✓ Hecho: no se enviará nada más y se borró el id de instalación.",
    "(not sent: you have not joined the improvement program)":
        "(no se envía: no te has unido al programa de mejora)",
    "Nothing sent: you have not joined. Join with:  arx telemetry enable":
        "No se envió nada: no te has unido. Únete con:  arx telemetry enable",
    "not decided (nothing is sent)":
        "sin decidir (no se envía nada)",
    "  Join? (y/N): ":
        "  ¿Te unes? (s/N): ",
    "  improvement    {v}":
        "  mejora         {v}",
    "  improvement    {v}\n":
        "  mejora         {v}\n",
    "improvement program: anonymous usage reports, only with your permission":
        "programa de mejora: informes de uso anónimos, solo con tu permiso",
    "show whether reports are sent, and when":
        "muestra si se envían informes, y cuándo",
    "print exactly the report that would be sent":
        "imprime exactamente el informe que se enviaría",
    "join the program (reports are anonymous)":
        "únete al programa (los informes son anónimos)",
    "leave the program: nothing else is sent":
        "sal del programa: no se envía nada más",
    "send a report now (only if you joined)":
        "envía un informe ahora (solo si te has unido)",
    "ask once whether to join (the installer runs it)":
        "pregunta una vez si quieres unirte (lo ejecuta el instalador)",
    "joined (arx telemetry show)":
        "participa (arx telemetry show)",
    "not joined (arx telemetry)":
        "no participa (arx telemetry)",
    "joined":
        "participa",
    "not joined":
        "no participa",
    "\n8) Improvement program  (optional · nothing is sent unless you say yes)":
        "\n8) Programa de mejora  (opcional · no se envía nada si no dices que sí)",
    "   Arx can send an anonymous usage report every few days: version, system, how its watchers\n   are doing and how much noise it makes. Never host names, IPs, paths, users, commands or\n   secrets. See it exactly:  arx telemetry show":
        "   Arx puede enviar un informe de uso anónimo cada pocos días: versión, sistema, cómo van sus\n   vigilantes y cuánto ruido hace. Nunca nombres de host, IPs, rutas, usuarios, comandos ni\n   secretos. Míralo tal cual:  arx telemetry show",
    "   Join? (y/n)":
        "   ¿Te unes? (s/n)",
    # B77 · significado de la configuración crítica
    'the file can no longer be understood ({why}): review it by hand':
        'el fichero ya no se puede interpretar ({why}): revísalo a mano',
    'the order of entries changed':
        'cambió el orden de las entradas',
    'APT repository without signature check: {repos}':
        'repositorio APT sin comprobación de firma: {repos}',
    'new APT repository, accepted with any key the system trusts: {repos}':
        'repositorio APT nuevo, aceptado con cualquier clave de confianza del sistema: {repos}',
    'new APT repository: {repos}':
        'repositorio APT nuevo: {repos}',
    'APT repository options changed: {repos}':
        'cambiaron las opciones de un repositorio APT: {repos}',
    'APT repository removed: {repos}':
        'repositorio APT retirado: {repos}',
    'APT setting that runs commands or skips signatures: {items}':
        'ajuste de APT que ejecuta órdenes o se salta las firmas: {items}',
    'APT setting changed: {items}':
        'cambió un ajuste de APT: {items}',
    'systemd unit removed':
        'unidad de systemd retirada',
    'what systemd runs changed: {items}':
        'cambió lo que ejecuta systemd: {items}',
    'systemd setting changed: {items}':
        'cambió un ajuste de systemd: {items}',
    'new SSH key accepted: {keys}':
        'nueva clave SSH aceptada: {keys}',
    'SSH key options changed: {keys}':
        'cambiaron las opciones de una clave SSH: {keys}',
    'unrecognized line in authorized_keys':
        'línea no reconocida en authorized_keys',
    'SSH key removed: {keys}':
        'clave SSH retirada: {keys}',
    '{group} grants something new: {items}':
        '{group} concede algo nuevo: {items}',
    '{group} lost entries: {items}':
        '{group} perdió entradas: {items}',
    'new scheduled command: {items}':
        'nueva orden programada: {items}',
    'scheduled command removed: {items}':
        'orden programada retirada: {items}',
    'accounts changed: {items}':
        'cambiaron las cuentas: {items}',
    'new APT signing key':
        'nueva clave de firma de APT',
    'APT signing key removed':
        'clave de firma de APT retirada',
    '{group} changed':
        'cambió {group}',
    '… ({n} more lines)':
        '… ({n} líneas más)',
    'an Arx file was altered or removed: {path}':
        'un fichero de Arx fue alterado o borrado: {path}',
    'someone changed Arx itself: it could be switched off or turned against you':
        'alguien cambió el propio Arx: podrían apagarlo o volverlo contra ti',
    'permissions or owner of {path} changed (now {mode:o}, uid {uid})':
        'cambiaron los permisos o el dueño de {path} (ahora {mode:o}, uid {uid})',
    'someone else can now write a critical file':
        'ahora alguien más puede escribir un fichero crítico',
    '{path} is no longer a regular file':
        '{path} ya no es un fichero normal',
    'a FIFO or device where configuration should be can block or fool readers':
        'un FIFO o un dispositivo donde debería haber configuración puede bloquear o engañar a quien la lee',
    'link removed: {path}':
        'enlace retirado: {path}',
    'link {path} → {target}':
        'enlace {path} → {target}',
    'a link here enables or redirects configuration':
        'un enlace aquí habilita o redirige configuración',
    'too many files in {group}: only the first {n} are watched':
        'demasiados ficheros en {group}: solo se vigilan los {n} primeros',
    'thousands of files where there are usually a few can hide one':
        'miles de ficheros donde suele haber pocos pueden esconder uno',
    'Arx now also watches {n} configuration file(s); what was already there was taken as known: {files}':
        'Arx vigila ahora también {n} fichero(s) de configuración; lo que ya había se tomó como conocido: {files}',
    'they were there before Arx looked at them: review them once; any change from now on is reported':
        'estaban antes de que Arx los mirara: revísalos una vez; cualquier cambio a partir de ahora se avisa',
    'APT setting that changes how packages are installed: {items}':
        'ajuste de APT que cambia cómo se instalan los paquetes: {items}',
    'new systemd unit or drop-in: {items}':
        'unidad o drop-in de systemd nuevo: {items}',
    ', login uid {auid}, session {ses}':
        ', uid de login {auid}, sesión {ses}',
    'by {exe} (pid {pid}, uid {uid}{session})':
        'por {exe} (pid {pid}, uid {uid}{session})',
    '{n} of them run commands or grant trust and belong to no package: {files}':
        '{n} de ellos ejecutan órdenes o dan confianza y no son de ningún paquete: {files}',
    'the installed version is not served by a signed repository':
        'la versión instalada no la sirve ningún repositorio firmado',
    "'{path}' belongs to Arx itself: it is not restored or quarantined":
        "'{path}' es del propio Arx: no se restaura ni se pone en cuarentena",
    'runs as root at every boot':
        'se ejecuta como root en cada arranque',
    'runs in every login shell':
        'se ejecuta en cada shell de inicio de sesión',
    'changes where every program loads its libraries from':
        'cambia de dónde carga sus librerías cada programa',
    'new line in a file that {what}: {items}':
        'línea nueva en un fichero que {what}: {items}',
    'line removed from a file that {what}: {items}':
        'línea retirada de un fichero que {what}: {items}',
    # ── M1: alertas que se explican solas + arx explain ──
    'Full detail:  arx explain {id}': 'Detalle completo:  arx explain {id}',
    '  id {fp} · {at} · tier {tier}': '  id {fp} · {at} · nivel {tier}',
    'give an incident id': 'da el id de un incidente',
    "no incident with id '{q}'": "no hay incidente con id '{q}'",
    "'{q}' is ambiguous: {n} incidents match": "'{q}' es ambiguo: casan {n} incidentes",
    ' …(diff truncated, see `arx explain`)': ' …(diff recortado, ver `arx explain`)',
    '… (+{n} lines)': '… (+{n} líneas)',
    'Who: {exe} (pid {pid}, uid {uid})': 'Quién: {exe} (pid {pid}, uid {uid})',
    'Why it matters: {why}': 'Por qué importa: {why}',
    '(the change is too large for one message) ': '(el cambio es demasiado grande para un mensaje) ',
    '[{sev}] {detail}  ·  arx explain {fp}': '[{sev}] {detail}  ·  arx explain {fp}',
    '  file: {path}': '  fichero: {path}',
    '  what changed:': '  qué cambió:',
    '  why it matters: {why}': '  por qué importa: {why}',
    '  model ({provider}): {verdict} ({confidence})': '  modelo ({provider}): {verdict} ({confidence})',
    '  what you can do:': '  qué puedes hacer:',
    '  related ({n}):': '  relacionados ({n}):',
    '  history ({n}):': '  historial ({n}):',
    '  who: {exe} (pid {pid}, uid {uid})': '  quién: {exe} (pid {pid}, uid {uid})',
    'What changed:': 'Qué cambió:',
    'What you can do:': 'Qué puedes hacer:',
    'explain an incident: evidence, model, actions, related, history':
        'explica un incidente: evidencia, modelo, acciones, relacionados, historial',
    'incident or pending id (prefixes ok; empty: list recent)':
        'id de incidente o pendiente (valen prefijos; vacío: lista los recientes)',
    'machine-readable output': 'salida legible por máquinas',
    'No incidents to explain yet.': 'Aún no hay incidentes que explicar.',
    'Recent incidents (explain one with:  arx explain <id>):':
        'Incidentes recientes (explica uno con:  arx explain <id>):',
    'incident too large; see `arx explain`': 'incidente demasiado grande; ver `arx explain`',
    # ── M3: madurez del aprendizaje ──
    'cover 24 h (the clock went back)': 'abarcar 24 h (el reloj retrocedió)',
    'cover 24 h (you have {h} h)': 'abarcar 24 h (llevas {h} h)',
    'a sample from {bands} UTC': 'una muestra de {bands} UTC',
    'at least {n} samples': 'al menos {n} muestras',
    '{n} new item(s) in the last 3 samples to settle': 'que las últimas 3 muestras no aporten nada ({n} nuevos)',
    '⚠ The baseline is not mature yet ({pct} %). Missing: {missing}':
        '⚠ La base aún no está madura ({pct} %). Falta: {missing}',
    'Seal it anyway? [y/N] ': '¿Sellar igualmente? [s/N] ',
    'Not sealed. Keep learning:  arx learn  (or seal automatically: arx learn --auto)':
        'No sellada. Sigue aprendiendo:  arx learn  (o sella sola: arx learn --auto)',
    '  maturity       ⚠ sealed immature ({pct} %) — missing: {missing}':
        '  madurez        ⚠ sellada inmadura ({pct} %) — falta: {missing}',
    '  maturity       {pct} %{tail}': '  madurez        {pct} %{tail}',
    '  (missing: {missing})': '  (falta: {missing})',
    '  maturity       ⚠ sealed immature ({pct} %)': '  madurez        ⚠ sellada inmadura ({pct} %)',
    '  maturity       {pct} %  (missing: {missing})': '  madurez        {pct} %  (falta: {missing})',
    'new {kind} adopted while the baseline matures: {item}':
        'nuevo {kind} adoptado mientras la base madura: {item}',
    # ── M3 parte 2: learn --auto ──
    '✓ Auto-learn started: a sample every hour; it seals by itself when mature and after {days} day(s).':
        '✓ Aprendizaje automático iniciado: una muestra cada hora; sella solo al madurar y tras {days} día(s).',
    '✓ Auto-learn state saved, but the hourly timer could not be installed (not root/systemd): '
    'run `arx learn` periodically.':
        '✓ Estado del aprendizaje automático guardado, pero no se pudo instalar el temporizador (sin root/systemd): '
        'ejecuta `arx learn` de vez en cuando.',
    "Cannot read the answers file {path}: {e}":
        "No se puede leer el fichero de respuestas {path}: {e}",
    "The answers file {path} must hold a JSON object":
        "El fichero de respuestas {path} debe contener un objeto JSON",
    "{path} holds secrets ({keys}) and others can read it: chmod 600 it":
        "{path} contiene secretos ({keys}) y otros pueden leerlo: ponle chmod 600",
    "The answers need an authorization word (\"word\", \"env:NAME\" or --word-stdin)":
        "Las respuestas necesitan una palabra de autorización (\"word\", \"env:NOMBRE\" o --word-stdin)",
    "take the answers from a JSON file instead of asking (unattended install)":
        "toma las respuestas de un fichero JSON en lugar de preguntar (instalación desatendida)",
    "with --answers: read the authorization word from standard input":
        "con --answers: lee la palabra de autorización de la entrada estándar",
    "FILE": "FICHERO",
    "  history        {n} earlier access(es) not learned (before learning started): {who}. If they are yours:  arx learn --include-history":
        "  historial      {n} acceso(s) anterior(es) sin aprender (antes de empezar el aprendizaje): {who}. Si son tuyos:  arx learn --include-history",
    "also learn the SSH accesses of the 30 days before learning started":
        "aprende también los accesos SSH de los 30 días anteriores al inicio del aprendizaje",
    'user systemd unit removed':
        'unidad systemd de usuario eliminada',
    'new user systemd unit or drop-in: {items}':
        'unidad o drop-in systemd de usuario nuevo: {items}',
    'what a user systemd unit runs changed: {items}':
        'cambió lo que ejecuta una unidad systemd de usuario: {items}',
    'SSH server setting changed: {items}':
        'cambió un ajuste del servidor SSH: {items}',
    'SSH server setting removed: {items}':
        'se quitó un ajuste del servidor SSH: {items}',
    'how the system authenticates changed (PAM): {items}':
        'cambió cómo se autentica el sistema (PAM): {items}',
    'PAM lost entries: {items}':
        'PAM perdió entradas: {items}',
    'new PAM module (code that runs at every authentication)':
        'módulo PAM nuevo (código que corre en cada autenticación)',
    'PAM module removed':
        'módulo PAM eliminado',
    'PAM module replaced (code that runs at every authentication)':
        'módulo PAM sustituido (código que corre en cada autenticación)',
    'a command runs when a kernel module loads: {items}':
        'una orden se ejecuta al cargar un módulo del kernel: {items}',
    'kernel module settings changed (loaded at boot?): {items}':
        'cambiaron ajustes de módulos del kernel (¿se cargan al arrancar?): {items}',
    'kernel module setting removed: {items}':
        'se quitó un ajuste de módulos del kernel: {items}',
    'device rule changed{runs}: {items}':
        'cambió una regla de dispositivos{runs}: {items}',
    ' (runs a command)':
        ' (ejecuta una orden)',
    'device rule removed: {items}':
        'se quitó una regla de dispositivos: {items}',
    'runs as root at every login':
        'corre como root en cada inicio de sesión',
    'runs at early boot, before the system':
        'corre al principio del arranque, antes que el sistema',
    'decides where the system looks up accounts and hosts':
        'decide dónde busca el sistema cuentas y hosts',
    "runs in that user's login shell":
        'corre en el shell de inicio de esa cuenta',
    'decides where host names point':
        'decide adónde apuntan los nombres de host',
    'several confinements match {q}: be more specific':
        'varios confinamientos coinciden con {q}: concreta más',
    'no confinement matches {q}':
        'ningún confinamiento coincide con {q}',
    'confinement lifted: {detail}':
        'confinamiento levantado: {detail}',
    'say what to undo:  arx undo  lists it':
        'di qué deshacer:  arx undo  lo lista',
    'nothing Arx did matches {q}':
        'nada de lo que hizo Arx coincide con {q}',
    'several actions match {q}: be more specific':
        'varias acciones coinciden con {q}: concreta más',
    '{done}. The account stays locked.':
        '{done}. La cuenta sigue bloqueada.',
    "account '{user}' unlocked: {done}":
        "cuenta '{user}' desbloqueada: {done}",
    'Arx has nothing in force that can be undone.':
        'Arx no tiene nada en vigor que se pueda deshacer.',
    'What Arx did on its own and is still in force:':
        'Lo que Arx hizo por su cuenta y sigue en vigor:',
    'block':
        'bloqueo',
    'confinement':
        'confinamiento',
    'account locked':
        'cuenta bloqueada',
    'quarantine':
        'cuarentena',
    'until {t} UTC':
        'hasta las {t} UTC',
    '  {id}  {kind:<14} {detail}  ·  {until}':
        '  {id}  {kind:<14} {detail}  ·  {until}',
    '\nUndo one with:  arx undo <id>':
        '\nDeshaz una con:  arx undo <id>',
    'Wrong word. Nothing was undone.':
        'Palabra incorrecta. No se deshizo nada.',
    'list or undo what Arx did on its own (blocks, confinements, accounts, quarantine)':
        'lista o deshace lo que Arx hizo por su cuenta (bloqueos, confinamientos, cuentas, cuarentena)',
    'id, IP or account (see arx undo)':
        'id, IP o cuenta (mira arx undo)',
    'inside a container':
        'dentro de un contenedor',
    'launched by {name}':
        'lanzado por {name}',
    'in service {unit}':
        'en el servicio {unit}',
    'in an interactive session':
        'en una sesión interactiva',
    'origin unknown':
        'origen desconocido',
    'process with its input and output on an outbound connection: {exe} → {ip}:{port} (pid {v}; {where})':
        'proceso con su entrada y salida en una conexión saliente: {exe} → {ip}:{port} (pid {v}; {where})',
    'terminal relay over an outbound connection: {exe} → {ip}:{port} (pid {v}; {where})':
        'relé de terminal sobre una conexión saliente: {exe} → {ip}:{port} (pid {v}; {where})',
    'a program whose input and output are a connection to the outside is a remote shell, whatever its name (python, perl, php, node…): legitimate programs do not do this':
        'un programa cuya entrada y salida son una conexión hacia fuera es una shell remota, se llame como se llame (python, perl, php, node…): los programas legítimos no hacen esto',
    'Arx itself: observed only':
        'el propio Arx: solo se observa',
    'program running from memory, with no file on disk: {path} (pid {v})':
        'programa ejecutándose desde memoria, sin fichero en disco: {path} (pid {v})',
    'program still running after its file was deleted: {path} (pid {v})':
        'programa que sigue ejecutándose tras borrarse su fichero: {path} (pid {v})',
    'running a program straight from memory leaves nothing on disk to find: it is how implants hide':
        'ejecutar un programa directamente desde memoria no deja nada en disco que encontrar: así se esconden los implantes',
    'deleting its own executable after starting is how a dropper hides; an update would have put the file back':
        'borrar su propio ejecutable tras arrancar es como se esconde un dropper; una actualización habría vuelto a poner el fichero',
    'suspend the process and keep a copy of what it runs as evidence (auto-expires)':
        'suspender el proceso y guardar una copia de lo que ejecuta como evidencia (caduca solo)',
    'suspending is reversible; the copy preserves the evidence even if it only exists in memory':
        'suspender es reversible; la copia conserva la evidencia aunque solo exista en memoria',
    'copy kept in quarantine: {q}':
        'copia guardada en cuarentena: {q}',
    'no copy could be kept':
        'la copia no se pudo guardar',
    'process suspended ({n} pid): automatic SIGCONT on expiry ({m} min)':
        'proceso suspendido ({n} pid): SIGCONT automático al caducar ({m} min)',
    '{exe} (pid {pid}) attached to {victim} (pid {vpid}) and can read its memory':
        '{exe} (pid {pid}) se enganchó a {victim} (pid {vpid}) y puede leer su memoria',
    'attaching to another process reads or changes its memory: it is how passwords are stolen from sshd or sudo and how code is injected into a service':
        'engancharse a otro proceso lee o cambia su memoria: así se roban contraseñas a sshd o sudo y se inyecta código en un servicio',
    'suspend the process that attached (auto-expires)':
        'suspender el proceso que se enganchó (caduca solo)',
    'suspending is reversible and stops the memory reading at once':
        'suspender es reversible y corta la lectura de memoria al momento',
    'debugging in a login session: logged only':
        'depuración en una sesión de login: solo se registra',
    'its command line names a miner or a mining pool':
        'su línea de órdenes nombra un minero o un pool de minería',
    'it is a known miner':
        'es un minero conocido',
    'sustained CPU from a program that is not from any package':
        'CPU sostenida de un programa que no es de ningún paquete',
    'probable cryptominer: {exe} (pid {v}, {cpu} % of a core): {why}':
        'probable criptominero: {exe} (pid {v}, {cpu} % de un núcleo): {why}',
    'mining on a server that is not yours burns its CPU and is the first thing intruders install':
        'minar en un servidor ajeno quema su CPU y es lo primero que instalan los intrusos',
    'suspend the miner and keep a copy of its program as evidence (auto-expires)':
        'suspender el minero y guardar una copia de su programa como evidencia (caduca solo)',
    'suspending stops the mining at once and is reversible; the copy keeps the evidence':
        'suspender corta la minería al momento y es reversible; la copia conserva la evidencia',
    'Auto-learn cancelled (the baseline was NOT sealed).':
        'Aprendizaje automático cancelado (la base NO se selló).',
    "  ⚠ {path} is not as Arx wrote it: not updated (run  arx learn --auto  to rewrite it)":
        "  ⚠ {path} no está como lo escribió Arx: no se actualiza (ejecuta  arx learn --auto  para reescribirlo)",
    "  ⚠ auto-learn   the hourly timer has no next run: no more samples will be taken. Fix:  sudo systemctl restart arx-learn.timer":
        "  ⚠ aprendizaje  el temporizador horario no tiene próxima ejecución: no se tomarán más muestras. Arréglalo:  sudo systemctl restart arx-learn.timer",
    'Arx: auto-learn finished — the baseline is mature and sealed. Guarding now.':
        'Arx: aprendizaje automático terminado — la base está madura y sellada. Ya vigila.',
    'learn by itself: a sample every hour, seal when mature (M3)':
        'aprende solo: una muestra cada hora, sella al madurar (M3)',
    'minimum days before --auto seals (default: the one set in arx setup, or 3)':
        'días mínimos antes de que --auto selle (por defecto: el de arx setup, o 3)',
    'stop --auto without sealing': 'parar --auto sin sellar',
    # ── M2: incidentes agrupados ──
    'package transaction: {n} change(s)': 'transacción de paquetes: {n} cambio(s)',
    'session {k}{who}: {n} change(s)': 'sesión {k}{who}: {n} cambio(s)',
    'unit {k}: {n} change(s)': 'unidad {k}: {n} cambio(s)',
    '{k}: {n} change(s)': '{k}: {n} cambio(s)',
    '  [{sev}] {detail}  · id {fp}': '  [{sev}] {detail}  · id {fp}',
    '  … and {n} more — arx status': '  … y {n} más — arx status',
    'Detail of any:  arx explain <id>': 'Detalle de cualquiera:  arx explain <id>',
    '  … ({n} in total) — arx status': '  … ({n} en total) — arx status',
    'Engine: {a}': 'Motor: {a}',
    '  … and {n} more': '  … y {n} más',
    '… — arx status': '… — arx status',
    'During quiet hours ({counts}):': 'Durante las horas de silencio ({counts}):',
    '+{n} in «{title}» (already alerted)': '+{n} en «{title}» (ya avisado)',
    '⚠ Integrity groups pending accept (migration): {g} — arx accept':
        '⚠ Grupos de integridad pendientes de aceptar (migración): {g} — arx accept',
    'Health: auditd {auditd} · process watch {pw} · sensitive files {files} · valid verdicts {rate}':
        'Salud: auditd {auditd} · vigilancia {pw} · ficheros sensibles {files} · veredictos válidos {rate}',
    'Arx consumption: {rss} MiB RSS · {cpu} s CPU total':
        'Consumo de Arx: {rss} MiB RSS · {cpu} s CPU total',
    'Deferred during quiet hours: {d}': 'Diferido en horas de silencio: {d}',
    # ── M7: resumen del día ──
    'Today: {groups} grouped incident(s); adopted {mat} while maturing, {pkg} by package update.':
        'Hoy: {groups} incidente(s) agrupado(s); adoptados {mat} durante la maduración, {pkg} por actualización.',
    '⚠ Baseline sealed immature ({pct} %): keep learning or arx learn --auto':
        '⚠ Base sellada inmadura ({pct} %): sigue aprendiendo o arx learn --auto',
    'Baseline maturity: {pct} %': 'Madurez de la base: {pct} %',
    'Health: auditd {auditd} · process watch {pw} · valid verdicts {rate}':
        'Salud: auditd {auditd} · vigilancia de procesos {pw} · veredictos válidos {rate}',
    'Arx memory: {rss} MiB': 'Memoria de Arx: {rss} MiB',
    'n/a': 'n/d',
    '(more on the server: arx status)': '(más en el servidor: arx status)',
    # RQ(ensayo): 'on' ya estaba como "activa" (vigilancia DNS); M7 lo quería como "activo" (salud). Clave duplicada
    # → se conserva la preexistente "activa". Las pistas deben desambiguar (clave propia para la salud de M7).
    # arx doctor (M6)
    '{n} d':
        '{n} d',
    '{n} s':
        '{n} s',
    '{n} min':
        '{n} min',
    '{n} h':
        '{n} h',
    'Arx {v} · {form} · Python {py}':
        'Arx {v} · {form} · Python {py}',
    'package ({fmt})':
        'paquete ({fmt})',
    'zipapp (pyz)':
        'zipapp (pyz)',
    'source code':
        'código fuente',
    ' · Python older than 3.10 is not supported':
        ' · Python anterior a 3.10 no está soportado',
    'install Python 3.10 or newer':
        'instala Python 3.10 o posterior',
    'systemd is not available here: the 24/7 service cannot be checked':
        'aquí no hay systemd: no se puede comprobar el servicio 24/7',
    'run it under a supervisor, or on a systemd host:  arx service install':
        'ejecútalo bajo un supervisor, o en un host con systemd:  arx service install',
    'could not ask systemd about arx.service':
        'no se pudo preguntar a systemd por arx.service',
    'arx.service is {state} · {mode}':
        'arx.service está {state} · {mode}',
    'sudo systemctl start arx  ·  if it does not stay up:  journalctl -u arx -n 50':
        'sudo systemctl start arx  ·  si no se queda arriba:  journalctl -u arx -n 50',
    'active':
        'activo',
    'up {age}':
        'en marcha desde hace {age}',
    'wait one sweep (30 s) and run doctor again; if it persists: journalctl -u arx -n 50':
        'espera un barrido (30 s) y vuelve a ejecutar doctor; si sigue:  journalctl -u arx -n 50',
    'the guard has not reported a sweep yet':
        'el guardián aún no ha informado de ningún barrido',
    'last sweep {age} ago':
        'último barrido hace {age}',
    'the guard is stuck:  {cmd}  ·  journalctl -u arx -n 50':
        'el guardián está colgado:  {cmd}  ·  journalctl -u arx -n 50',
    '{n} automatic restart(s)':
        '{n} reinicio(s) automático(s)',
    "find out why it restarted:  journalctl -u arx | grep -i -E 'error|killed|oom'":
        "averigua por qué se reinició:  journalctl -u arx | grep -i -E 'error|killed|oom'",
    'the guard has not reported its process watch yet':
        'el guardián aún no ha informado de su vigilancia de procesos',
    'wait one sweep and run doctor again; if the service is not running:  sudo systemctl start arx':
        'espera un barrido y vuelve a ejecutar doctor; si el servicio no corre:  sudo systemctl start arx',
    'exec watch: {mode} · identity capture: {cap} · {n} captured, {d} dropped, {o} overflow(s)':
        'vigilancia de exec: {mode} · captura de identidad: {cap} · {n} capturados, {d} perdidos, {o} desbordamiento(s)',
    ' · {n} lost event(s)':
        ' · {n} evento(s) perdido(s)',
    'the kernel connector or fanotify is not available here (a container or a locked-down kernel?): run Arx on the host, as root':
        'el conector del kernel o fanotify no está disponible aquí (¿un contenedor o un kernel restringido?): ejecuta Arx en el host, como root',
    'partial coverage: see which marks failed with  journalctl -u arx | grep -i fanotify':
        'cobertura parcial: mira qué marcas fallaron con  journalctl -u arx | grep -i fanotify',
    'the guard has not reported its sensitive-file watch yet':
        'el guardián aún no ha informado de su vigilancia de ficheros sensibles',
    'sensitive files: {mode}':
        'ficheros sensibles: {mode}',
    ' · {n} mark(s) failed':
        ' · {n} marca(s) fallaron',
    'fanotify could not watch everything: run Arx as root on the host, not in a container':
        'fanotify no pudo vigilarlo todo: ejecuta Arx como root en el host, no en un contenedor',
    'auditd is not installed: install it and Arx also sees who opens identity files, canaries and denied reads':
        'auditd no está instalado: instálalo y Arx también ve quién abre los ficheros de identidad, los señuelos y las '
        'lecturas denegadas',
    'auditd is not running: start it and Arx also sees who opens identity files, canaries and denied reads, and who '
    'wrote what':
        'auditd no está en marcha: arráncalo y Arx también ve quién abre los ficheros de identidad, los señuelos y las '
        'lecturas denegadas, y quién escribió qué',
    'auditd is running; its rules cannot be read without root':
        'auditd corre; sus reglas no se pueden leer sin root',
    'run doctor with sudo':
        'ejecuta doctor con sudo',
    'could not read the audit rules':
        'no se pudo leer las reglas de auditoría',
    "auditd is running but Arx's rules are not loaded: {keys}":
        'auditd corre pero las reglas de Arx no están cargadas: {keys}',
    "auditd running · rules loaded · {n} canary file(s) are gone: {paths}":
        "auditd corre · reglas cargadas · {n} señuelo(s) ya no están: {paths}",
    "Arx already raised a high alert; if it was not you, investigate. New ones:  sudo arx canaries plant":
        "Arx ya dio una alerta alta; si no fuiste tú, investígalo. Otros nuevos:  sudo arx canaries plant",
    'the guard installs them when it starts:  {cmd}':
        'el guardián las instala al arrancar:  {cmd}',
    'the audit log {log} cannot be read':
        'no se puede leer el registro de auditoría {log}',
    'check its permissions and that auditd writes there:  sudo ls -l {log}':
        'revisa sus permisos y que auditd escriba ahí:  sudo ls -l {log}',
    'auditd rules loaded; the reader is {mb} MiB behind the log':
        'reglas de auditd cargadas; el lector va {mb} MiB por detrás del registro',
    'the guard may be stalled:  {cmd}':
        'el guardián puede estar atascado:  {cmd}',
    'auditd running · rules loaded ({keys}) · log readable':
        'auditd corre · reglas cargadas ({keys}) · registro legible',
    "without systemd, Arx's helpers cannot be isolated from the memory limit":
        'sin systemd, los auxiliares de Arx no se pueden aislar del límite de memoria',
    'run Arx on a systemd host':
        'ejecuta Arx en un host con systemd',
    'the isolation slice {slice} is missing or has no memory limit: a heavy dpkg query could take the guard down (out of memory)':
        'falta el slice de aislamiento {slice} o no tiene límite de memoria: una consulta pesada de dpkg podría tumbar al guardián (sin memoria)',
    '{slice} exists but a test scope cannot be created in it':
        '{slice} existe pero no se puede crear en él un scope de prueba',
    'sudo arx service refresh-maintenance  ·  journalctl -u arx -n 30':
        'sudo arx service refresh-maintenance  ·  journalctl -u arx -n 30',
    '{slice} present · a test scope was created and collected':
        '{slice} presente · se creó y recogió un scope de prueba',
    'there is no baseline: Arx does not know what is normal here':
        'no hay línea base: Arx no sabe qué es normal aquí',
    'sudo arx learn  (a few times, over days)  then  sudo arx learn --seal':
        'sudo arx learn  (varias veces, durante días)  y luego  sudo arx learn --seal',
    'the baseline is not sealed ({n} samples): nothing is being compared yet':
        'la línea base no está sellada ({n} muestras): aún no se compara nada',
    'sealed · {n} samples':
        'sellada · {n} muestras',
    '{n} integrity file(s) watched':
        '{n} fichero(s) de integridad vigilados',
    'only {n} have a known-good copy in the vault':
        'solo {n} tienen una copia buena conocida en la bóveda',
    'sudo arx learn --seal  (it backs the files up again)':
        'sudo arx learn --seal  (vuelve a copiar los ficheros)',
    '{n} group(s) waiting for your decision after the migration: {names}':
        '{n} grupo(s) esperan tu decisión tras la migración: {names}',
    'review them:  arx accept   (nothing is accepted on its own)':
        'revísalos:  arx accept   (nada se acepta solo)',
    '{n} finding(s) you can accept as normal':
        '{n} hallazgo(s) que puedes aceptar como normales',
    'updated {age} ago':
        'actualizada hace {age}',
    'Arx itself was changed: {what}':
        'Arx mismo fue modificado: {what}',
    'reinstall it from a source you trust ({cmd}) and look at what changed it:  arx forensics':
        'reinstálalo desde una fuente de confianza ({cmd}) y mira qué lo cambió:  arx forensics',
    'the integrity check could not run':
        'la comprobación de integridad no pudo ejecutarse',
    "Arx's units are not sealed yet: seal them and Arx checks on every sweep that it was not changed":
        'las unidades de Arx aún no están selladas: séllalas y Arx comprueba en cada barrido que no lo han cambiado',
    'units sealed and intact':
        'unidades selladas e intactas',
    'files match their package':
        'los ficheros coinciden con su paquete',
    'file check skipped: this is not the packaged copy':
        'comprobación de ficheros omitida: no es la copia del paquete',
    'the revive timer is not active: turn it on and the guard is brought back if it ever dies':
        'el temporizador de reanimación no está activo: actívalo y el guardián vuelve si alguna vez se cae',
    'revive timer active':
        'temporizador de reanimación activo',
    'no model configured: Arx works without one (it only loses the second opinion on new logins)':
        'sin modelo configurado: Arx funciona sin él (solo pierde la segunda opinión sobre los accesos nuevos)',
    'optional:  sudo arx setup':
        'opcional:  sudo arx setup',
    'providers: {names}':
        'proveedores: {names}',
    'budget used today: {used}/{total}':
        'presupuesto usado hoy: {used}/{total}',
    'no key for {names}':
        'sin clave para {names}',
    'sudo arx setup  (step: model keys)':
        'sudo arx setup  (paso: claves del modelo)',
    'valid verdicts, last 7 days: {valid}/{asked}':
        'veredictos válidos, últimos 7 días: {valid}/{asked}',
    'some verdicts did not come back valid: try  arx doctor --model  and check the provider':
        'algunos veredictos no llegaron válidos: prueba  arx doctor --model  y revisa el proveedor',
    'live check skipped: the daily budget is spent':
        'comprobación en vivo omitida: se agotó el presupuesto del día',
    'raise llm_daily_budget or try again tomorrow':
        'sube llm_daily_budget o inténtalo mañana',
    'live check: no provider answered ({why})':
        'comprobación en vivo: ningún proveedor contestó ({why})',
    'check the keys and the network:  sudo arx setup':
        'revisa las claves y la red:  sudo arx setup',
    'live check: {prov} answered but not with a valid verdict ({how})':
        'comprobación en vivo: {prov} contestó pero sin un veredicto válido ({how})',
    'this model does not follow the verdict format: try another provider  ·  sudo arx setup':
        'este modelo no sigue el formato del veredicto: prueba otro proveedor  ·  sudo arx setup',
    'live check: valid verdict from {prov} ({how}) in {s:.0f} s':
        'comprobación en vivo: veredicto válido de {prov} ({how}) en {s:.0f} s',
    'no alert channel configured: nobody is told when Arx finds something':
        'sin canal de alertas: nadie se entera cuando Arx encuentra algo',
    'sudo arx setup  (step 6)  ·  then  arx notify test':
        'sudo arx setup  (paso 6)  ·  y luego  arx notify test',
    '{ch}: no delivery recorded yet':
        '{ch}: aún no hay ninguna entrega registrada',
    '{ch}: delivered {age} ago':
        '{ch}: entregado hace {age}',
    '{ch}: last delivery FAILED {age} ago ({why})':
        '{ch}: la última entrega FALLÓ hace {age} ({why})',
    'check the {ch} settings and run  arx notify test':
        'revisa la configuración de {ch} y ejecuta  arx notify test',
    'Arx doctor: test message. If you can read this, alerts reach you. ✓':
        'Arx doctor: mensaje de prueba. Si lo lees, las alertas te llegan. ✓',
    'test message: {r}':
        'mensaje de prueba: {r}',
    'a test message did not arrive: sudo arx setup (step 6)':
        'un mensaje de prueba no llegó: sudo arx setup (paso 6)',
    'not joined: nothing leaves this host':
        'no participas: de este host no sale nada',
    'not asked yet':
        'aún no se ha preguntado',
    'last report {age} ago':
        'último informe hace {age}',
    'no report sent yet (the first waits a day)':
        'aún no se ha enviado ningún informe (el primero espera un día)',
    'the last report failed ({r}); it retries by itself. Check the network, or: arx telemetry':
        'el último informe falló ({r}); se reintenta solo. Revisa la red, o:  arx telemetry',
    'last result: {r}':
        'último resultado: {r}',
    'collector unreachable ({why})':
        'colector inalcanzable ({why})',
    "check this host's outbound network; Arx works without the collector":
        'revisa la red saliente de este host; Arx funciona sin el colector',
    'collector answered {code}':
        'el colector contestó {code}',
    'try again later; Arx works without the collector':
        'inténtalo más tarde; Arx funciona sin el colector',
    'collector reachable':
        'colector alcanzable',
    '{mb} MiB free in the state directory':
        '{mb} MiB libres en el directorio de estado',
    'free some disk space: Arx cannot write its state (incidents, baseline) without it':
        'libera espacio en disco: sin él Arx no puede escribir su estado (incidentes, línea base)',
    'clock synchronized':
        'reloj sincronizado',
    'clock NOT synchronized':
        'reloj SIN sincronizar',
    'a wrong clock breaks incident times and licenses:  sudo timedatectl set-ntp true':
        'un reloj mal rompe las horas de los incidentes y las licencias:  sudo timedatectl set-ntp true',
    'nftables not available':
        'nftables no disponible',
    'sudo apt-get install nftables  (without it --enforce cannot contain anything)':
        'sudo apt-get install nftables  (sin él --enforce no puede contener nada)',
    'sudo apt-get install nftables  (needed to block and confine)':
        'sudo apt-get install nftables  (hace falta para bloquear y confinar)',
    'nftables: table inet arx present':
        'nftables: la tabla inet arx existe',
    "nftables: Arx's table is missing":
        'nftables: falta la tabla de Arx',
    'the guard recreates it within one sweep:  {cmd}':
        'el guardián la recrea en un barrido:  {cmd}',
    'cgroup v2':
        'cgroup v2',
    'cgroup v1 (per-service rules need v2)':
        'cgroup v1 (las reglas por servicio necesitan v2)',
    'boot with systemd.unified_cgroup_hierarchy=1':
        'arranca con systemd.unified_cgroup_hierarchy=1',
    'kernel {k}':
        'kernel {k}',
    'this check could not run ({name})':
        'esta comprobación no pudo ejecutarse ({name})',
    'run it again; if it persists, report it: arx doctor --json':
        'vuelve a ejecutarla; si persiste, repórtalo:  arx doctor --json',
    'fix:':
        'arreglo:',
    '\n▸ Arx: doctor':
        '\n▸ Arx: doctor',
    '\n  {ok} ok · {warn} warning(s) · {fail} failure(s)':
        '\n  {ok} bien · {warn} aviso(s) · {fail} fallo(s)',
    'is Arx really protecting this server? what fails and how to fix it':
        '¿Arx protege de verdad este servidor? qué falla y cómo arreglarlo',
    'the same for machines (exit code: 0 ok, 1 warnings, 2 failures)':
        'lo mismo para máquinas (código de salida: 0 bien, 1 avisos, 2 fallos)',
    'also ask the model for a real verdict (spends 1 of the daily budget)':
        'además pide al modelo un veredicto real (gasta 1 del presupuesto diario)',
    'also send a test message to the alert channels':
        'además envía un mensaje de prueba a los canales de alerta',
    'also check that the improvement collector is reachable':
        'además comprueba que el colector del programa de mejora es alcanzable',
    # arx doctor (M6)
    'the clock is behind the last sweep: it moved backwards.  sudo timedatectl set-ntp true':
        'el reloj va por detrás del último barrido: retrocedió.  sudo timedatectl set-ntp true',
    'the clock moved backwards':
        'el reloj retrocedió',
    "{slice} present, but dpkg is busy now: another package operation holds its lock and Arx's package checks wait for it":
        '{slice} presente, pero dpkg está ocupado ahora: otra operación de paquetes tiene su cerrojo y las comprobaciones de paquetes de Arx esperan',
    "wait for it to finish; if it hangs:  ps aux | grep -E 'apt|dpkg'":
        "espera a que acabe; si se cuelga:  ps aux | grep -E 'apt|dpkg'",
    # arx doctor (M6)
    'is Arx really protecting this server? what fails and how to fix it (it creates a short-lived test scope to check the maintenance isolation)':
        '¿Arx protege de verdad este servidor? qué falla y cómo arreglarlo (crea un scope de prueba efímero para comprobar el aislamiento de mantenimiento)',
    "Arx's table exists but its sets are missing (emptied?): {names}":
        'la tabla de Arx existe pero le faltan sus sets (¿vaciada?): {names}',
    "could not list the sets of Arx's table":
        'no se pudo listar los sets de la tabla de Arx',
    'sudo nft -t list sets':
        'sudo nft -t list sets',
    'the guard rebuilds it within one sweep:  {cmd}':
        'el guardián la reconstruye en un barrido:  {cmd}',
    'no answer within the time limit':
        'sin respuesta dentro del plazo',
    'run it again; if it persists, look at what that check asks the system':
        'vuelve a ejecutarlo; si persiste, mira qué le pide esa comprobación al sistema',
    # M4: identidad por clave SSH
    'with {method}':
        'con {method}',
    'with a certificate from the CA {ca} (not trusted by the sealed authorized_keys)':
        'con un certificado de la CA {ca} (que el authorized_keys sellado no autoriza)',
    'with the SSH key {fp} (not in the sealed authorized_keys)':
        'con la clave SSH {fp} (no está en el authorized_keys sellado)',
    'with a password':
        'con contraseña',
    '{user} from {origin} with a certificate from the CA {ca} (trusted since sealing)':
        '{user} desde {origin} con un certificado de la CA {ca} (autorizada desde el sellado)',
    'the key belongs to a device enrolled with arx remote: only the origin is new':
        'la clave es de un equipo dado de alta con arx remote: solo el origen es nuevo',
    '{user} from {origin} with the key of the arx remote device {name} ({fp})':
        '{user} desde {origin} con la clave del equipo de arx remote {name} ({fp})',
    'the key is one the sealed authorized_keys already trusts: only the origin is new':
        'la clave es una que el authorized_keys sellado ya autoriza: solo el origen es nuevo',
    '{user} from {origin} with the key {fp} (known since sealing)':
        '{user} desde {origin} con la clave {fp} (conocida desde el sellado)',
    '{user} from {origin} with a key known since sealing':
        '{user} desde {origin} con una clave conocida desde el sellado',
    'log and watch (a key the sealed authorized_keys already trusts)':
        'registrar y vigilar (una clave que el authorized_keys sellado ya autoriza)',
    "an administrator's own key from another place is normal; the key is what matters":
        'la clave de un administrador desde otro sitio es lo normal; lo que importa es la clave',
    # M4: las CA de certificados SSH como grupo de integridad
    'SSH certificate authority removed: {keys}':
        'autoridad de certificados SSH retirada: {keys}',
    # ── rc4: cambios seguidos del mismo fichero, un incidente ──
    'Final state after {n} successive changes in {secs} s': 'Estado final tras {n} cambios seguidos en {secs} s',
    'Severity rose after {n} successive changes in {secs} s': 'La gravedad subió tras {n} cambios seguidos en {secs} s',
    '{n} successive changes in {secs} s so far': '{n} cambios seguidos en {secs} s hasta ahora',
    '  {n} successive changes in {secs} s (the diff above is the latest state):':
        '  {n} cambios seguidos en {secs} s (el diff de arriba es el último estado):',
    '    … and {n} more changes in between': '    … y {n} cambios más entre medias',
    'new SSH certificate authority trusted: {keys}':
        'nueva autoridad de certificados SSH de confianza: {keys}',
    'new line in the SSH certificate authority files (principals?): {items}':
        'línea nueva en los ficheros de autoridades de certificados SSH (¿principales?): {items}',
    '{detail} · container {container}': '{detail} · contenedor {container}',
    'privileged': 'privilegiado',
    'host network': 'red del host',
    'bridge network': 'red puente',
    'published by the Docker daemon for a container ({flags}): alerted, not blocked':
        'lo publica el daemon de Docker para un contenedor ({flags}): se avisa, no se bloquea',
    'a container port': 'un puerto de contenedor',
    'log and alert (container port)': 'registrar y avisar (puerto de contenedor)',
    "log and alert: Arx's audit rules are put back by itself":
        'registrar y avisar: Arx repone él mismo sus reglas de auditoría',
    'without them Arx loses authorship, canaries and denied reads':
        'sin ellas Arx pierde la autoría, los señuelos y las lecturas denegadas',
    'auditd is not running: start it and Arx also sees writes to identity files, canaries, denied reads and who '
    'wrote what':
        'auditd no está en marcha: arráncalo y Arx también ve las escrituras en ficheros de identidad, los señuelos, '
        'las lecturas denegadas y quién escribió qué',
    'stopping auditd is a classic step to blind a host; it can also be an admin':
        'parar auditd es un paso clásico para dejar ciego un servidor; también puede ser un administrador',
    "auditd restarted and dropped Arx's audit rules: {n} put back":
        'auditd se reinició y perdió las reglas de auditoría de Arx: {n} repuestas',
    "restarting auditd reloads its own rules and drops Arx's: a package upgrade does it, and so does someone "
    "trying to blind Arx":
        'reiniciar auditd recarga sus propias reglas y borra las de Arx: lo hace una actualización del paquete, y '
        'también quien quiera dejar ciego a Arx',
    "Arx's audit rules were removed while auditd kept running: {n} put back":
        'las reglas de auditoría de Arx desaparecieron con auditd en marcha: {n} repuestas',
    'someone flushed the audit rules (auditctl -D?): an attempt to blind Arx':
        'alguien vació las reglas de auditoría (¿auditctl -D?): un intento de dejar ciego a Arx',
    '  new listeners (TCP and UDP): {mode}': '  oyentes nuevos (TCP y UDP): {mode}',
    'every {s} s, from the kernel': 'cada {s} s, desde el núcleo',
    'each sweep': 'en cada barrido',
    'by {exe} (pid {pid}, uid {uid})': 'por {exe} (pid {pid}, uid {uid})',
    'it listened and closed before the sweep, {who}': 'escuchó y cerró antes del barrido, {who}',
    'a listener that opens and closes between sweeps is how a bind shell hides':
        'un oyente que abre y cierra entre dos barridos es como se esconde una bind shell',
    'container {container}': 'contenedor {container}',
    'a packaged program started by its service ({unit})':
        'un programa de un paquete arrancado por su servicio ({unit})',
    'it closed before it could be checked': 'cerró antes de poder comprobarlo',
    'user {user} ({unit})': 'usuario {user} ({unit})',
    'Arx is losing events ({what}): a flood can hide a program among them · using the CPU: {who}':
        'Arx está perdiendo eventos ({what}): una inundación puede esconder un programa entre ellos · usando la CPU: {who}',
    "in normal use no sensor loses a single event; slowing the flood's source lets them see everything again":
        "en uso normal ningún sensor pierde un solo evento; frenar el origen de la inundación les deja verlo todo "
        "otra vez",
    'Arx is still losing events ({what}) · now using the CPU: {who}':
        'Arx sigue perdiendo eventos ({what}) · ahora usando la CPU: {who}',
    'host saturated ({what} of the time stalled, last minute)':
        'servidor saturado ({what} del tiempo en espera, último minuto)',
    'using the CPU: {who}': 'usando la CPU: {who}',
    'starting the most programs: {who}': 'lanzando más programas: {who}',
    'using the disk: {who}': 'usando el disco: {who}',
    'using the memory: {who}': 'usando la memoria: {who}',
    'a backup or a transcode also saturate; an attacker exhausting the host too: who it is decides':
        'una copia de seguridad o una transcodificación también saturan; un atacante que agota el servidor, también: '
        'decide quién es',
    "limit the CPU of the flood's source (reversible, expires by itself); never a system service":
        'limitar la CPU del origen de la inundación (reversible, caduca sola); nunca un servicio del sistema',
    "slowing the flood's source lets every sensor see everything again":
        "frenar el origen de la inundación deja a cada sensor verlo todo otra vez",
    'saturation alone can be legitimate: who causes it decides':
        'la saturación sola puede ser legítima: decide quién la causa',
    'no source of the flood could be identified: observed only':
        'el origen de la inundación no se pudo identificar: solo se observa',
    'the flood comes from a system service ({unit}): never slowed down automatically, review it':
        'la inundación viene de un servicio del sistema ({unit}): nunca se frena solo, revísalo',
    'the flood comes from an administrator or root ({unit}): never slowed down automatically, review it':
        'la inundación viene de un administrador o de root ({unit}): nunca se frena solo, revísalo',
    'automatic slow-downs: already {n} in the last hour → observing only':
        'frenadas automáticas: ya {n} en la última hora → solo se observa',
    'the source of the flood is not a unit Arx can limit: observed only':
        'el origen de la inundación no es una unidad que Arx pueda limitar: solo se observa',
    '{unit} already has its own CPU limit: not touched': '{unit} ya tiene su propio límite de CPU: no se toca',
    'could not limit {unit} ({v})': 'no se pudo limitar {unit} ({v})',
    '{unit} limited to {q} of one core for {m} min (reversible: arx unblock)':
        '{unit} limitado al {q} de un núcleo durante {m} min (reversible: arx unblock)',
    '  ⚠ {path} is not as Arx wrote it: not updated (run  arx service install  to rewrite it)':
        '  ⚠ {path} no está como Arx la escribió: no se actualiza (ejecuta  arx service install  para reescribirla)',
    'Arx was restarted by systemd (systemctl restart, e.g. needrestart after an update): it is coming back':
        'systemd reinició Arx (systemctl restart, por ejemplo needrestart tras una actualización): vuelve enseguida',
    "where the running guard spends its CPU (measured inside the service, without restarting it)":
        "en qué gasta CPU el guardián en marcha (medido dentro del servicio, sin reiniciarlo)",
    'how long to measure (default 300)': 'cuánto medir (por defecto 300)',
    'leave the request and return; read it later with --last': 'deja la petición y vuelve; léelo luego con --last',
    'show the last report': 'muestra el último informe',
    "arx profile needs root (it reads Arx's state)": 'arx profile necesita root (lee el estado de Arx)',
    'the guard (arx.service) is not running: there is nothing to profile':
        'el guardián (arx.service) no está en marcha: no hay nada que medir',
    'profile requested for {s} s: the guard starts it at its next sweep (30 s at most)':
        'perfilado pedido para {s} s: el guardián lo empieza en su próximo barrido (30 s como mucho)',
    'profile the gate (arx-gate.service) instead of the guard': 'mide el gate (arx-gate.service) en vez del guardián',
    'the gate (arx-gate.service) is not running: there is nothing to profile':
        'el gate (arx-gate.service) no está en marcha: no hay nada que medir',
    'profile requested for {s} s: the gate starts it within 2 s':
        'perfilado pedido para {s} s: el gate lo empieza en 2 s como mucho',
    'what memory grows instead of where the CPU goes (tracemalloc, by line of code)':
        'qué memoria crece en vez de en qué se gasta la CPU (tracemalloc, por línea de código)',
    'the memory profile is for the guard only: the gate keeps its memory locked and answers the kernel':
        'el perfil de memoria es solo del guardián: el gate tiene su memoria bloqueada y contesta al núcleo',
    # la memoria del propio guardián
    "Arx restarted itself in an orderly way because of its memory ({mem}); what it keeps when stopping was saved and "
    "systemd starts it again in seconds":
        "Arx se reinició solo, de forma ordenada, por su memoria ({mem}); lo que guarda al parar quedó guardado y "
        "systemd lo vuelve a arrancar en segundos",
    '{n} recent restarts: its memory keeps growing (see arx doctor)':
        '{n} reinicios recientes: su memoria sigue creciendo (mira arx doctor)',
    '♻ {host}: {detail}': '♻ {host}: {detail}',
    'Arx restarts itself in an orderly way before its cap; to profile what grows:  sudo arx profile --memory '
    '--seconds 3600':
        'Arx se reinicia solo, de forma ordenada, antes de llegar a su tope; para ver qué crece:  sudo arx profile '
        '--memory --seconds 3600',
    "the guard's memory: {used} MB of its {cap} MB cap": 'la memoria del guardián: {used} MB de su tope de {cap} MB',
    "the guard's memory: {used} MB": 'la memoria del guardián: {used} MB',
    'it waits for memory {p} % of the time': 'espera a la memoria el {p} % del tiempo',
    'near its cap the kernel slows the guard down and its alerts arrive late; at the cap Arx restarts itself in an '
    'orderly way (what it keeps when stopping is saved)':
        'cerca de su tope el núcleo frena al guardián y sus avisos llegan tarde; en el tope Arx se reinicia solo, de '
        'forma ordenada (lo que guarda al parar queda guardado)',
    'recent restarts of the guard because of its memory: {n} (last: {at})':
        'reinicios recientes del guardián por su memoria: {n} (el último: {at})',
    "the guard's limit {file} was lowered outside systemd: {cur} instead of {want}; Arx puts the unit's value back":
        'el límite {file} del guardián se rebajó fuera de systemd: {cur} en vez de {want}; Arx repone el de la unidad',
    "a lower limit than the unit's slows the guard down, makes it restart or leaves it without threads; nothing of Arx "
    "writes it: look at who did":
        'un límite más bajo que el de la unidad frena al guardián, lo hace reiniciarse o lo deja sin hilos; nada de Arx '
        'lo escribe: mira quién fue',
    "a cgroup above the guard limits it too: a lower limit there slows it down, makes it restart or leaves it without "
    "threads; nothing of Arx writes it: look at who did":
        'un cgroup de encima también limita al guardián: un límite más bajo ahí lo frena, lo hace reiniciarse o lo deja '
        'sin hilos; nada de Arx lo escribe: mira quién fue',
    "the guard's limit {file} is lower than the one Arx installs: {cur} instead of {want} ({where}, in systemd); Arx "
    "leaves it as it is":
        'el límite {file} del guardián es más bajo que el que pone Arx: {cur} en vez de {want} ({where}, en systemd); '
        'Arx lo deja como está',
    "with a lower limit the guard can restart over and over because of its memory, or run out of threads; if nobody "
    "lowered it on purpose: systemctl show {where}":
        'con un límite más bajo el guardián puede reiniciarse una y otra vez por su memoria, o quedarse sin hilos; si '
        'nadie lo bajó a propósito: systemctl show {where}',
    '{n} recent restarts: its cap was lowered below what Arx installs (see arx doctor)':
        '{n} reinicios recientes: su tope está por debajo del que pone Arx (mira arx doctor)',
    "the limit {file} above the guard is lower than its unit ({cur} instead of {want}); {who} writes it outside "
    "systemd, so Arx does not put it back":
        'el límite {file} de encima del guardián es más bajo que el de su unidad ({cur} en vez de {want}); lo escribe '
        '{who} fuera de systemd, así que Arx no lo repone',
    "a cgroup above the guard limits it too; with kubelet's systemd cgroup driver Arx would compare, put back and "
    "protect it":
        'un cgroup de encima también limita al guardián; con el driver de cgroups systemd de kubelet, Arx lo '
        'compararía, lo repondría y lo protegería',
    "{who} writes memory.max and pids.max of system.slice outside systemd: Arx warns about them but neither puts them "
    "back nor protects them in the kernel; the rest, and the guard's own limits, as always":
        '{who} escribe memory.max y pids.max de system.slice fuera de systemd: Arx avisa de ellos, pero ni los repone ni '
        'los protege en el núcleo; el resto, y los límites del propio guardián, como siempre',
    "memory.max and pids.max of system.slice are written by {who} outside systemd: Arx warns about them but neither "
    "puts them back nor protects them in the kernel (with kubelet's systemd cgroup driver it would; "
    "protect.slice_writer none turns it off); the rest, and the guard's own limits, as always":
        'memory.max y pids.max de system.slice los escribe {who} fuera de systemd: Arx avisa de ellos, pero ni los '
        'repone ni los protege en el núcleo (con el driver de cgroups systemd de kubelet lo haría; protect.slice_writer '
        'none lo quita); el resto, y los límites del propio guardián, como siempre',
    "who writes memory.max and pids.max of system.slice outside systemd: auto (a real kubelet with the cgroupfs "
    "driver), kubelet (said here) or none; those two are then warned about instead of put back and guarded in the "
    "kernel":
        'quién escribe memory.max y pids.max de system.slice fuera de systemd: auto (un kubelet de verdad con el driver '
        'cgroupfs), kubelet (dicho aquí) o none; esos dos se avisan entonces en vez de reponerse y guardarse en el '
        'núcleo',
    "systemd thaws {slice} every time it starts a service; the kernel holds that write from pid 1 so nobody can freeze "
    "Arx through the slice ({n} time(s)). systemd logs «Failed to thaw slice»: it is expected":
        'systemd descongela {slice} cada vez que arranca un servicio; el núcleo le retiene esa escritura a pid 1 para '
        'que nadie pueda congelar a Arx a través del slice ({n} vez/veces). systemd lo apunta como «Failed to thaw '
        'slice»: es lo esperado',
    'its cap is below the {cap} MB Arx installs: it was lowered':
        'su tope está por debajo de los {cap} MB que pone Arx: lo bajaron',
    'the guard received {sig} and ignored it: only a stop that Arx decides ends it':
        'el guardián recibió {sig} y lo ignoró: solo lo para una parada que decide Arx',
    'nothing in Arx sends that signal to its guard; look at who did':
        'nada de Arx le manda esa señal a su guardián; mira quién fue',
    'Arx restarted, by its own account because of its memory, but its gate could not confirm it: it is coming back':
        'Arx se reinició, según él por su memoria, pero su gate no lo pudo confirmar: vuelve enseguida',
    'with a memory-restart mark that does not match ({why})':
        'con una marca de reinicio por memoria que no cuadra ({why})',
    'Arx restarted itself because of its memory: it should be back in seconds':
        'Arx se reinició solo por su memoria: debería volver en segundos',
    ' · {v} from verified nodes': ' · {v} de nodos verificados',
    '  verified node  {v}': '  nodo verificado {v}',
    'off (network.attest = off)': 'apagada (network.attest = off)',
    'waiting for the authority key (it comes with the signed panels)':
        'esperando la llave de la autoridad (llega con los paneles firmados)',
    '{p} signs this instance; the proof goes sealed for the authority with each beat':
        '{p} firma esta instancia; la prueba va cifrada para la autoridad en cada latido',
    'no: its provider does not sign its identity (only Google Cloud and AWS do); it takes part the same, with the '
    'same weight':
        'no: su proveedor no firma su identidad (solo lo hacen Google Cloud y AWS); participa igual y con el mismo '
        'peso',
    'not checked yet (next beat)': 'aún sin mirar (en el próximo latido)',
    'the profile failed: {e}': 'el perfilado falló: {e}',
    'saved in {path}': 'guardado en {path}',
    'no report yet: look later with  arx profile --last': 'aún no hay informe: míralo luego con  arx profile --last',
    'there is no profile yet:  sudo arx profile --seconds 300': 'todavía no hay perfilado:  sudo arx profile --seconds 300',
    'published by the Docker daemon for a container: a deployment, not blocked':
        'lo publica el daemon de Docker para un contenedor: es un despliegue, no se bloquea',
    'container {runtime} {cid} ran a program that was not in its image: {exe} (pid {v})':
        'el contenedor {runtime} {cid} ejecutó un programa que no venía en su imagen: {exe} (pid {v})',
    'an administrator started it from outside the container (docker exec / kubectl exec)':
        'lo lanzó un administrador desde fuera del contenedor (docker exec / kubectl exec)',
    "an image does not change: an executable that appears in the container's writable layer was put there afterwards (a dropper, a miner, an attacker's tool)":
        'una imagen no cambia: un ejecutable que aparece en la capa escribible del contenedor lo puso alguien después (un dropper, un minero, la herramienta de un atacante)',
    'keep a copy as evidence and stop it: the process, or the whole container if it is critical (auto-expires)':
        'guardar una copia como evidencia y pararlo: el proceso, o el contenedor entero si es crítico (caduca solo)',
    'freezing a container is like docker pause: reversible, nothing is deleted':
        'congelar un contenedor es como docker pause: reversible, no se borra nada',
    'log and alert (started from outside the container)':
        'registrar y avisar (lanzado desde fuera del contenedor)',
    'docker exec / kubectl exec from the host: an administrator, not the application':
        'docker exec / kubectl exec desde el host: un administrador, no la aplicación',
    'container {cid} thawed':
        'contenedor {cid} descongelado',
    'logged only':
        'solo registrado',
    'container {cid} frozen whole (like docker pause): automatic thaw on expiry ({m} min)':
        'contenedor {cid} congelado entero (como docker pause): se descongela solo al caducar ({m} min)',
    'new container image started: {image} ({n} program(s) learned)':
        'arrancó una imagen de contenedor nueva: {image} ({n} programa(s) aprendido(s))',
    'a deployment: what an image runs in its first {m} minutes is learned; anything that was not in the image is still detected':
        'un despliegue: lo que una imagen ejecuta en sus primeros {m} minutos se aprende; lo que no venía en la imagen se sigue detectando',
    '{n} program(s) already running outside their container image were adopted into the baseline on upgrade: {names}':
        '{n} programa(s) que ya corrían fuera de la imagen de su contenedor se adoptaron en la línea base al actualizar: {names}',
    'the baseline predates container drift: what was already running is taken as normal once; review it with  arx status':
        'la línea base es anterior a la detección de drift en contenedores: lo que ya corría se toma como normal una vez; revísalo con  arx status',
    'container image {image} ran a program of its own not seen before: {exe}':
        'la imagen de contenedor {image} ejecutó un programa suyo que no se había visto: {exe}',
    'it came in the image (it is not drift), but this image had never run it':
        'venía en la imagen (no es drift), pero esta imagen nunca lo había ejecutado',
    '{dest}: this is only an evidence copy; nothing was removed, so nothing goes back':
        '{dest}: es solo una copia de evidencia; no se quitó nada, así que nada vuelve a su sitio',
    '      evidence copy only: nothing was removed, nothing to put back':
        '      solo copia de evidencia: no se quitó nada, no hay nada que devolver',
    'block lifted: {detail} ({n} action(s) could not be reverted and stay in force)':
        'bloqueo levantado: {detail} ({n} acción(es) no se pudieron revertir y siguen en vigor)',
    'container network cut ({ips})':
        'red del contenedor cortada ({ips})',
    'the process had already ended: nothing to suspend':
        'el proceso ya había terminado: nada que suspender',
    '{v}, already ended':
        '{v}, ya terminado',
    'it carries the signature of a webshell (code that runs what the request sends)':
        'lleva la firma de un webshell (código que ejecuta lo que manda la petición)',
    'the web server wrote a new script in {root}: {path}':
        'el servidor web escribió un script nuevo en {root}: {path}',
    'a script in an upload directory: code does not go there':
        'un script en un directorio de subidas: ahí no va código',
    'written by the web server itself; a plugin installed from the panel does this too':
        'lo escribió el propio servidor web; un plugin instalado desde el panel también lo hace',
    'move the script to quarantine: the web can no longer run it (arx restore puts it back)':
        'mover el script a la cuarentena: la web ya no puede ejecutarlo (arx restore lo devuelve)',
    'moving a file is reversible and stops the webshell from being called at once':
        'mover un fichero es reversible y deja de poder llamarse al webshell al momento',
    'script moved to quarantine: {q} (arx restore puts it back)':
        'script movido a la cuarentena: {q} (arx restore lo devuelve)',
    'log and alert (new script from the web server)':
        'registrar y avisar (script nuevo del servidor web)',
    'installing a plugin from the panel looks the same: no signature and not in an upload directory':
        'instalar un plugin desde el panel se ve igual: sin firma y fuera de un directorio de subidas',
    'invalid path: nothing moved':
        'ruta no válida: no se movió nada',
    'could not move it to quarantine':
        'no se pudo mover a la cuarentena',
    'the file is no longer there':
        'el fichero ya no está',
    'a service account does not type passwords: trying sudo or su is what someone who got in through an application does':
        'una cuenta de servicio no escribe contraseñas: intentar sudo o su es lo que hace quien entró por una aplicación',
    'an account outside sudoers trying to become {to}':
        'una cuenta fuera de sudoers intentando hacerse {to}',
    'several wrong passwords to become {to}: a typo is one or two':
        'varias contraseñas erróneas para hacerse {to}: un despiste es una o dos',
    '{user} failed to become {to} with {how} ({n} wrong password(s), {d} denied)':
        '{user} no consiguió hacerse {to} con {how} ({n} contraseña(s) errónea(s), {d} denegado(s))',
    '{n} program(s) already running with their file deleted were adopted into the baseline on upgrade: {names}':
        '{n} programa(s) que ya corrían con su fichero borrado se adoptaron en la línea base al actualizar: {names}',
    'the baseline predates this detection: what was already running is taken as normal once; review it with  arx status':
        'la línea base es anterior a esta detección: lo que ya corría se toma como normal una vez; revísalo con  arx status',
    'informational: nothing to contain':
        'informativo: nada que contener',
    'log':
        'registrar',
    '{fails} failed logins to {service} from {ip} (most tried user: {user})':
        '{fails} accesos fallidos a {service} desde {ip} (usuario más probado: {user})',
    'brute force against {service}: nobody legitimate fails this often from one place':
        'fuerza bruta contra {service}: nadie legítimo falla tanto desde un mismo sitio',
    '  cut outbound connections: {mode}':
        '  salidas cortadas: {mode}',
    'alerted within {s} s':
        'avisadas en {s} s como mucho',
    'capabilities removed from {path}: it no longer gives privileges. If they were legitimate, put them back with setcap':
        'capacidades quitadas de {path}: ya no da privilegios. Si eran legítimas, vuelve a ponerlas con setcap',
    'remove its SGID bit (chmod g-s); the file stays as evidence':
        'quitar su bit SGID (chmod g-s); el fichero queda como evidencia',
    'it may come from a package → needs your word':
        'puede venir de un paquete → necesita tu palabra',
    'remove its capabilities (setcap -r); the file stays as evidence':
        'quitar sus capacidades (setcap -r); el fichero queda como evidencia',
    'it may come from a package (ping, mtr) → needs your word':
        'puede venir de un paquete (ping, mtr) → necesita tu palabra',
    'SGID binaries and file capabilities adopted into the baseline on upgrade ({what})':
        'binarios SGID y capacidades de fichero adoptados en la línea base al actualizar ({what})',
    'the baseline predates this check: what is there now is taken as normal once':
        'la línea base es anterior a esta comprobación: lo que hay ahora se toma como normal una vez',
    'new SGID binary: {p}':
        'binario SGID nuevo: {p}',
    "whoever runs it gets its group's permissions (shadow, docker, disk…)":
        'quien lo ejecuta obtiene los permisos de su grupo (shadow, docker, disk…)',
    'new file capabilities on {p}: {caps}':
        'capacidades de fichero nuevas en {p}: {caps}',
    '{caps} on a program gives root powers to whoever runs it, with no SUID bit to notice':
        '{caps} en un programa da poderes de root a quien lo ejecute, sin un bit SUID que lo delate',
    "capabilities give part of root's powers to whoever runs it":
        'las capacidades dan parte de los poderes de root a quien lo ejecute',
    'new kernel module {name}, out of tree or unsigned (taint {flags})':
        'módulo del kernel nuevo {name}, fuera de árbol o sin firmar (taint {flags})',
    'new kernel module loaded: {name}':
        'módulo del kernel nuevo cargado: {name}',
    'a kernel rootkit is exactly this: a module that is not from your distribution':
        'un rootkit de kernel es justo esto: un módulo que no es de tu distribución',
    'the kernel loads modules of your distribution on demand: usually a new feature in use':
        'el kernel carga módulos de tu distribución bajo demanda: suele ser una función nueva en uso',
    'kernel module {name} is loaded but hidden from the module list':
        'el módulo del kernel {name} está cargado pero escondido de la lista de módulos',
    'hiding a module from /proc/modules is what kernel rootkits do: treat the server as compromised and reinstall it':
        'esconder un módulo de /proc/modules es lo que hacen los rootkits de kernel: trata el servidor como comprometido y reinstálalo',
    'a module inside the kernel cannot be contained from user space; an unsigned one means reinstalling the server':
        'un módulo dentro del kernel no se puede contener desde fuera; uno sin firmar significa reinstalar el servidor',
    'a hidden kernel module means the kernel is compromised: reinstall the server':
        'un módulo del kernel escondido significa que el kernel está comprometido: reinstala el servidor',
    'the process that attached was ended so that {victim} resumes (it had it stopped)':
        'se terminó el proceso que se enganchó para que {victim} siga (lo tenía parado)',
    'log and alert (sustained CPU only)':
        'registrar y avisar (solo CPU sostenida)',
    'CPU alone does not prove mining: a heavy program of yours looks the same. If it is yours: arx accept':
        'la CPU sola no prueba que mine: un programa tuyo pesado se ve igual. Si es tuyo: arx accept',
    'log and alert (it ran from a volume)':
        'registrar y avisar (se ejecutó desde un volumen)',
    "code mounted from a volume (development, a CI runner) does this too; from /tmp or with a miner's name it is contained. If it is yours: arx accept":
        'el código montado desde un volumen (desarrollo, un runner de CI) también lo hace; desde /tmp o con nombre de minero se contiene. Si es tuyo: arx accept',
    'it ran from a writable volume mounted into the container ({mount}): what is written there did not come with the image':
        'se ejecutó desde un volumen escribible montado en el contenedor ({mount}): lo que se escribe ahí no venía con la imagen',
    'the path goes through a link someone else controls: not restored':
        'la ruta pasa por un enlace que controla otro: no se restauró',
    'the path goes through a link someone else controls':
        'la ruta pasa por un enlace que controla otro',
    'you reverted this same behavior on {at}: watching it, not acting again on my own. To have Arx act again:  arx ai decisions --forget {bfp}':
        'revertiste este mismo comportamiento el {at}: lo vigilo y no vuelvo a actuar por mi cuenta. Para que Arx vuelva a actuar:  arx ai decisions --forget {bfp}',
    '{what} is suspended or loses its network; {unit} keeps running':
        '{what} queda suspendido o sin red; {unit} sigue funcionando',
    '{ip} cannot reach this server for an hour':
        '{ip} no puede llegar a este servidor durante una hora',
    '{what} is moved to quarantine (arx restore puts it back)':
        '{what} pasa a la cuarentena (arx restore lo devuelve)',
    '{what} goes back to its sealed version; the current one is kept in quarantine':
        '{what} vuelve a su versión sellada; la actual queda en la cuarentena',
    'account {user} cannot log in and its sessions are closed (arx unlock reverts it)':
        'la cuenta {user} no puede entrar y se cierran sus sesiones (arx unlock lo revierte)',
    '{what} ends: this cannot be undone':
        '{what} termina: esto no se puede deshacer',
    'Arx lifts what it did on {what}':
        'Arx levanta lo que hizo sobre {what}',
    'that action does not exist for this kind of finding':
        'esa acción no existe para este tipo de hallazgo',
    'the verdict and the action contradict each other':
        'el veredicto y la acción se contradicen',
    'certainty {v} below the {n} this action needs':
        'certeza {v}, por debajo de los {n} que pide esta acción',
    'irreversible actions only for critical findings at level 3':
        'lo irreversible, solo en hallazgos críticos con nivel 3',
    'the rest of the server':
        'el resto del servidor',
    'loosening needs trustworthy evidence and certainty ≥ {n}':
        'aflojar exige evidencia de fiar y certeza ≥ {n}',
    'level {lv} for {sev} does not allow this action on its own':
        'el nivel {lv} para {sev} no permite esta acción por su cuenta',
    'protected: {why}':
        'protegido: {why}',
    'a service the baseline learned: Tier 2 needs your word':
        'un servicio que aprendió la base: el Tier 2 necesita tu palabra',
    'the account has a verified live session: locking it needs your word':
        'la cuenta tiene una sesión viva verificada: bloquearla necesita tu palabra',
    'already {n} automatic actions in the last hour':
        'ya hubo {n} acciones automáticas en la última hora',
    '{what}\n→ {did}\n→ {need} · certainty {c}%':
        '{what}\n→ {did}\n→ {need} · certeza {c} %',
    'origin {ip}, blocked by the AI operator':
        'origen {ip}, bloqueado por el operador IA',
    'nothing to end (protected or already gone)':
        'nada que terminar (protegido o ya terminado)',
    '{n} process(es) ended':
        '{n} proceso(s) terminado(s)',
    'nothing':
        'nada',
    'it was already contained':
        'ya estaba contenido',
    'no valid origin IP to block':
        'no hay una IP de origen válida que bloquear',
    'shadow mode: I would have done «{a}» ({impact}). Arx applied its usual response: {s}':
        'modo sombra: habría hecho «{a}» ({impact}). Arx aplicó su respuesta de siempre: {s}',
    'I did not act on my own: {why}':
        'no actué por mi cuenta: {why}',
    "nothing more than Arx's usual response":
        'nada más que la respuesta de siempre de Arx',
    'the AI operator':
        'el operador IA',
    'keep':
        'mantener',
    'contain':
        'contener',
    'block_origin':
        'bloquear el origen',
    'restore':
        'restaurar',
    'lock_account':
        'bloquear la cuenta',
    'release':
        'soltar',
    'end_process':
        'terminar el proceso',
    'escalate':
        'preguntarte',
    'the AI operator could not act ({name})':
        'el operador IA no pudo actuar ({name})',
    '\nTo have Arx act again on one:  arx ai decisions --forget <fingerprint>':
        '\nPara que Arx vuelva a actuar sobre uno:  arx ai decisions --forget <huella>',
    '  last 7 days    {c} queries · {t} tokens · {r} reused{m}':
        '  últimos 7 días {c} consultas · {t} tokens · {r} reutilizadas{m}',
    '  levels         {v}':
        '  niveles        {v}',
    '  mode           {m}':
        '  modo           {m}',
    '  models         triage {t} · decision {d}':
        '  modelos        clasificar {t} · decidir {d}',
    '  no model configured: the deterministic layer defends on its own. Run:  arx setup':
        '  sin modelo configurado: la capa determinista defiende por su cuenta. Ejecuta:  arx setup',
    '  {at}  {id}  [{sev}] {kind}: {verdict} {c}%  {p} → {d} ({how})  label {tag}':
        '  {at}  {id}  [{sev}] {kind}: {verdict} {c} %  {p} → {d} ({how})  etiqueta {tag}',
    '  {bfp}  {at}  by {by}  ×{n}  {detail}':
        '  {bfp}  {at}  por {by}  ×{n}  {detail}',
    '  {day}  {c} queries · {i} in / {o} out tokens · {r} reused{m}':
        '  {day}  {c} consultas · {i} de entrada / {o} de salida · {r} reutilizadas{m}',
    '  {model:<14} judged {j} · threats {t} (confirmed {c}, refuted {f}) · precision {p}':
        '  {model:<14} juzgados {j} · amenazas {t} (confirmadas {c}, desmentidas {f}) · precisión {p}',
    ' (some models without a price)':
        ' (algún modelo sin precio)',
    ', precision {v}%':
        ', precisión {v} %',
    'ACTING within its levels':
        'ACTUANDO dentro de sus niveles',
    'Arx · AI operator':
        'Arx · operador IA',
    'Leaving shadow mode: within its levels the operator will act on its own, and every action can be undone with  arx undo.':
        'Salir de la sombra: dentro de sus niveles el operador actuará por su cuenta, y cada acción se puede deshacer con  arx undo.',
    'No queries to the model yet.':
        'Aún no hay consultas al modelo.',
    'SHADOW: it decides and records what it would do; Arx acts as always':
        'SOMBRA: decide y anota lo que haría; Arx actúa como siempre',
    'The operator has judged {n} incidents in shadow over {d} days{p}. If what it would have done looks right to you:  arx ai shadow off':
        'El operador ha juzgado {n} incidentes en sombra durante {d} días{p}. Si te parece bien lo que habría hecho:  arx ai shadow off',
    'The operator has not judged anything yet.':
        'El operador aún no ha juzgado nada.',
    'Use severity=level, with severity crit, high, med or low and level 0-3: {p}':
        'Usa gravedad=nivel, con gravedad crit, high, med o low y nivel 0-3: {p}',
    'Wrong word. Nothing changed.':
        'Palabra incorrecta. No se cambió nada.',
    'You have not reverted anything Arx remembers.':
        'No has revertido nada que Arx recuerde.',
    'acting':
        'actuando',
    'ask':
        'consulta',
    'explain':
        'explica',
    'operator':
        'operador',
    'reversible':
        'reversible',
    'shadow':
        'sombra',
    'autonomy level per severity (0-3)':
        'nivel de autonomía por gravedad (0-3)',
    'e.g. high=3 med=2':
        'p. ej. high=3 med=2',
    'label an incident: tp (it was a threat), fp (false positive), unsure':
        'etiqueta un incidente: tp (era una amenaza), fp (falso positivo), unsure',
    'leave (off) or enter (on) shadow mode':
        'salir (off) o entrar (on) en el modo sombra',
    'levels, shadow mode, models, spend and precision':
        'niveles, modo sombra, modelos, gasto y precisión',
    'no incident with that id':
        'ningún incidente con ese id',
    'no labels yet':
        'aún sin etiquetas',
    'nothing with that fingerprint':
        'nada con esa huella',
    'queries, tokens and cost of the last 7 days':
        'consultas, tokens y coste de los últimos 7 días',
    '  keys           {v}  (arx ai key set <provider>)':
        '  claves         {v}  (arx ai key set <proveedor>)',
    '✓ key for {prov} saved (only root can read it) · model {m} · order {o}':
        '✓ clave de {prov} guardada (solo root puede leerla) · modelo {m} · orden {o}',
    '✗ {prov} did not answer: {e}':
        '✗ {prov} no respondió: {e}',
    'your API key for OpenAI, Anthropic or Moonshot (Kimi): set, remove, test':
        'tu clave de API de OpenAI, Anthropic o Moonshot (Kimi): poner, quitar, probar',
    'save the key (asked without echo, or from standard input) and test it':
        'guarda la clave (se pide sin eco, o por la entrada estándar) y la prueba',
    'model to use (default: the recommended one for that provider)':
        'modelo a usar (por defecto, el recomendado para ese proveedor)',
    'read the key from standard input (scripts)':
        'lee la clave de la entrada estándar (scripts)',
    'save it without asking the model anything':
        'guárdala sin preguntarle nada al modelo',
    'forget the key and stop using that provider':
        'olvida la clave y deja de usar ese proveedor',
    'ask each configured provider one short question':
        'hace una pregunta corta a cada proveedor configurado',
    'That does not look like an API key. Nothing changed.':
        'Eso no parece una clave de API. No cambió nada.',
    '✓ {prov} answered: {t}':
        '✓ {prov} respondió: {t}',
    '  The key stays saved; check it, the model name and that this server can reach the provider (firewall). Undo:  arx ai key remove {prov}':
        '  La clave queda guardada; revísala, el nombre del modelo y que este servidor llega al proveedor '
        '(cortafuegos). Deshacer:  arx ai key remove {prov}',
    '  The new key stays saved; check it, the model name and that this server can reach the provider.':
        '  La clave nueva queda guardada; revísala, el nombre del modelo y que este servidor llega al proveedor.',
    '✓ {prov} removed':
        '✓ {prov} quitado',
    '{prov} was not configured':
        '{prov} no estaba configurado',
    '  No model left: the deterministic layer defends on its own.':
        '  No queda ningún modelo: la capa determinista defiende por su cuenta.',
    'Use: arx ai key set|remove|test <provider>':
        'Uso: arx ai key set|remove|test <proveedor>',
    'API key (not shown): ':
        'Clave de API (no se muestra): ',
    '✗ {prov}: no key':
        '✗ {prov}: sin clave',
    "a port that answers from outside and is yours (forwarded to another machine): stop alerting on it":
        "un puerto que contesta desde fuera y es tuyo (reenviado a otra máquina): deja de avisar",
    'No single server with that name or id (arx witness agents), or the port is not valid.':
        'No hay un único servidor con ese nombre o id (arx witness agents), o el puerto no es válido.',
    '✓ {host}: port {p} no longer alerts from outside':
        '✓ {host}: el puerto {p} ya no avisa desde fuera',
    '✓ {host}: port {p} alerts again':
        '✓ {host}: el puerto {p} vuelve a avisar',
    'from outside: not scanned (it reaches this witness through NAT)':
        'desde fuera: sin escanear (llega a este testigo a través de NAT)',
    'from outside: {o} open, {u} undeclared · {ago} min ago':
        'desde fuera: {o} abiertos, {u} sin declarar · hace {ago} min',
    "port {p}/tcp answers from outside, but the server does not list it among its own: a backdoor a rootkit hides "
    "from inside, or a port forwarded to another machine. Check it from another machine: nc -vz {addr} {p}  ·  if "
    "it is yours:  arx witness port-ok {host} {p}":
        "el puerto {p}/tcp contesta desde fuera, pero el servidor no lo cuenta entre los suyos: una puerta trasera "
        "que un rootkit esconde por dentro, o un puerto reenviado a otra máquina. Compruébalo desde otra máquina: "
        "nc -vz {addr} {p}  ·  si es tuyo:  arx witness port-ok {host} {p}",
    "the system call table has {n} entries that point outside the kernel's code (numbers {nums}): something replaced them":
        'la tabla de llamadas al sistema tiene {n} entradas que apuntan fuera del código del kernel (números {nums}): '
        'algo las sustituyó',
    'replacing system calls with its own code is how kernel module rootkits hide files, processes and themselves (Diamorphine, Reptile); nothing legitimate does it':
        'sustituir llamadas al sistema por su propio código es como los rootkits de módulo esconden ficheros, procesos y '
        'a sí mismos (Diamorphine, Reptile); nada legítimo lo hace',
    "{func} starts with a jump ({what}): code that runs before the kernel's own, on a function used to list processes, files or connections":
        '{func} empieza con un salto ({what}): código que corre antes que el del propio kernel, en una función con la '
        'que se listan procesos, ficheros o conexiones',
    'an inline hook is how rootkits that avoid ftrace intercept the kernel (khook, Reptile); the kernel itself only puts a no-op or the ftrace call there':
        'un gancho en línea es como interceptan el kernel los rootkits que evitan ftrace (khook, Reptile); el propio '
        'kernel solo pone ahí una instrucción vacía o la llamada de ftrace',
    '{n} file(s) in {d} are on the disk but the system does not list them: {names}':
        '{n} fichero(s) de {d} están en el disco pero el sistema no los lista: {names}',
    "only something inside the kernel hides a file from every program at once (a rootkit hooking the directory listing); Arx read the folder's blocks straight from the disk":
        'solo algo dentro del kernel esconde un fichero a todos los programas a la vez (un rootkit que engancha el listado '
        'de directorios); Arx leyó los bloques de la carpeta directamente del disco',
    "check a server's disk from outside it (a rescue system or another machine): packages, persistence and your manifest":
        'comprueba el disco de un servidor desde fuera de él (un sistema de rescate u otra máquina): paquetes, persistencia y tu manifiesto',
    'disk, partition or image (read-only, never mounted)':
        'disco, partición o imagen (solo lectura, nunca se monta)',
    'the manifest the healthy server made (arx verify-disk --make-manifest)':
        'el manifiesto que hizo el servidor sano (arx verify-disk --make-manifest)',
    'on the healthy server: write the hashes of what a rootkit usually touches, to keep off the server':
        'en el servidor sano: escribe los resúmenes de lo que suele tocar un rootkit, para guardarlos fuera del servidor',
    '▸ Arx · disk {d}  ({os}, file system at byte {o})':
        '▸ Arx · disco {d}  ({os}, sistema de ficheros en el byte {o})',
    '  packages ({m})   {n} files checked against their database · {c} changed':
        '  paquetes ({m})   {n} ficheros comprobados contra su base · {c} cambiados',
    '  packages         no dpkg or rpm database found':
        '  paquetes         no hay base de dpkg ni de rpm',
    '  ✗ /etc/ld.so.preload loads: {v}':
        '  ✗ /etc/ld.so.preload carga: {v}',
    'kernel modules no package installed':
        'módulos del kernel que no instaló ningún paquete',
    'SUID/SGID files no package installed':
        'ficheros SUID/SGID que no instaló ningún paquete',
    'PAM modules no package installed':
        'módulos PAM que no instaló ningún paquete',
    '  persistence no package installed (check each one is yours):':
        '  persistencia que no instaló ningún paquete (comprueba que cada una es tuya):',
    '  crontabs of accounts: {v}':
        '  crontabs de cuentas: {v}',
    '  {f}: {n} key(s) {c}':
        '  {f}: {n} llave(s) {c}',
    '  manifest of {h} ({t}): {c} changed, {x} missing, {n} new':
        '  manifiesto de {h} ({t}): {c} cambiados, {x} faltan, {n} nuevos',
    '  other ext file systems on this disk (not checked): at bytes {v}':
        '  otros sistemas ext en este disco (sin comprobar): en los bytes {v}',
    '\n  {n} thing(s) to look at.':
        '\n  {n} cosa(s) que mirar.',
    '\n  Nothing out of place.':
        '\n  Nada fuera de sitio.',
    '✓ manifest with {n} files written to {p} ({how}). Keep it off this server: on your computer or the witness. Check later from a rescue system: arx verify-disk /dev/sdX --manifest {p}':
        '✓ manifiesto con {n} ficheros en {p} ({how}). Guárdalo fuera de este servidor: en tu ordenador o en el testigo. Compruébalo después desde un sistema de rescate: arx verify-disk /dev/sdX --manifest {p}',
    'Use: arx verify-disk <disk|partition|image> [--manifest FILE]  ·  arx verify-disk --make-manifest FILE':
        'Uso: arx verify-disk <disco|partición|imagen> [--manifest FICHERO]  ·  arx verify-disk --make-manifest FICHERO',
    'no ext2/3/4 file system with /etc and /usr on {p}':
        'no hay un sistema ext2/3/4 con /etc y /usr en {p}',
    'Cannot read {d}: {e}':
        'No se puede leer {d}: {e}',
    'Cannot read the manifest: {e}':
        'No se puede leer el manifiesto: {e}',
    'read from the disk below the file system':
        'leído del disco por debajo del sistema de ficheros',
    'read through the file system':
        'leído a través del sistema de ficheros',
    "the kernel's memory (/proc/kcore) could be read earlier in this boot and now it cannot ({why}): something is blocking it":
        'la memoria del kernel (/proc/kcore) se podía leer antes en este arranque y ahora no ({why}): algo la está tapando',
    'nothing legitimate takes /proc/kcore away from root without a reboot; rootkits do it so memory forensics and checks like this one go blind':
        'nada legítimo le quita /proc/kcore a root sin reiniciar; los rootkits lo hacen para dejar ciegos el análisis forense de memoria y comprobaciones como esta',
    '{n} process(es) the kernel saw start and never saw end are not in /proc (pids {pids}): hidden from inside the kernel':
        '{n} proceso(s) que el kernel vio empezar y nunca vio terminar no están en /proc (pids {pids}): escondidos desde dentro del kernel',
    'the kernel announces every process that starts and ends; one that started, did not end and that no list, signal or lookup admits exists is hidden by a rootkit (Singularity and others on kernels 6.x)':
        'el kernel avisa de cada proceso que empieza y termina; uno que empezó, no terminó y que ninguna lista, señal o búsqueda admite que existe lo esconde un rootkit (Singularity y otros en kernels 6.x)',
    "{func} is hooked through ftrace in the kernel's code, but ftrace's own list does not show it: someone hid the hook":
        '{func} está enganchada por ftrace en el código del kernel, pero la propia lista de ftrace no lo enseña: alguien escondió el gancho',
    "a rootkit that hooks through ftrace and also hides from ftrace's list (Singularity and others on kernels 6.x); the list and the code always agree otherwise":
        'un rootkit que engancha por ftrace y además se esconde de la lista de ftrace (Singularity y otros en kernels 6.x); si no, la lista y el código siempre coinciden',
    'isolate a server from its provider when it reports a kernel rootkit (only management in, forensic snapshot): set up, --now, --undo, --off':
        'aislar un servidor desde su proveedor cuando avisa de un rootkit de kernel (solo entra la gestión, snapshot forense): preparar, --now, --undo, --off',
    'its Hetzner Cloud server id':
        'su id de servidor en Hetzner Cloud',
    'networks that keep SSH while isolated (yours); repeat for several':
        'redes que conservan SSH mientras está aislado (las tuyas); repite para varias',
    "this witness's address as the server reaches it (its beat keeps going)":
        'la dirección de este testigo tal como la alcanza el servidor (su latido sigue)',
    'isolate on its own (default: alert with the command)':
        'aislar por su cuenta (por defecto: avisar con la orden)',
    'read the provider token from standard input':
        'lee el token del proveedor de la entrada estándar',
    'No single server with that name or id (arx witness agents).':
        'No hay un único servidor con ese nombre o id (arx witness agents).',
    '✓ {host}: isolation from Hetzner ready ({mode}); SSH kept from {keep}':
        '✓ {host}: aislamiento desde Hetzner listo ({mode}); SSH se conserva desde {keep}',
    'by hand, from the witness':
        'a mano, desde el testigo',
    '✓ {host} isolated: firewall {fw}, {n} other(s) removed, snapshot {snap}. Undo: arx witness isolate {host} --undo':
        '✓ {host} aislado: cortafuegos {fw}, {n} otro(s) quitado(s), snapshot {snap}. Deshacer: arx witness isolate {host} --undo',
    '✓ {host}: its firewalls are back and the isolation firewall {fw} is gone (the snapshot stays)':
        '✓ {host}: vuelven sus cortafuegos y el de aislamiento {fw} ya no está (el snapshot se queda)',
    '✓ {host}: no isolation from the provider':
        '✓ {host}: sin aislamiento desde el proveedor',
    'Could not: {e}':
        'No se pudo: {e}',
    '  It still needs the provider token:  arx witness isolate {host} --token-stdin < token':
        '  Falta el token del proveedor:  arx witness isolate {host} --token-stdin < token',
    'It is isolated now: undo it first (--undo).':
        'Ahora está aislado: deshazlo antes (--undo).',
    'No isolation configured for {host}.':
        'No hay aislamiento configurado para {host}.',
    'automatic':
        'automático',
    'asks first':
        'pregunta antes',
    'a kernel rootkit on this server ({what}). Isolate it from the provider now (only management in, a forensic snapshot): arx witness isolate {host} --now':
        'un rootkit de kernel en este servidor ({what}). Aíslalo ya desde el proveedor (solo entra la gestión, snapshot forense): arx witness isolate {host} --now',
    'ISOLATED from the provider after a kernel rootkit ({what}): firewall {fw} (only SSH from your networks), {n} other firewall(s) removed, forensic snapshot {snap}. Undo: arx witness isolate {host} --undo':
        'AISLADO desde el proveedor tras un rootkit de kernel ({what}): cortafuegos {fw} (solo SSH desde tus redes), {n} cortafuegos más quitado(s), snapshot forense {snap}. Deshacer: arx witness isolate {host} --undo',
    'could not isolate it from the provider: {e}':
        'no se pudo aislar desde el proveedor: {e}',
    "account '{user}' restored, but its Samba access could not be enabled again: smbpasswd -e {user}":
        "cuenta '{user}' restaurada, pero su acceso por Samba no se pudo volver a habilitar: smbpasswd -e {user}",
    ' · Samba access enabled again':
        ' · acceso por Samba habilitado de nuevo',
    ' · its Samba access is disabled too':
        ' · su acceso por Samba queda deshabilitado también',
    '{comm} (pid {pid}, uid {uid})':
        '{comm} (pid {pid}, uid {uid})',
    'DKMS builds modules for this kernel (/var/lib/dkms)':
        'DKMS compila módulos para este kernel (/var/lib/dkms)',
    'this kernel cannot check module signatures':
        'este kernel no puede comprobar la firma de los módulos',
    'off in the configuration (modules.signed_only)':
        'apagado en la configuración (modules.signed_only)',
    'a kernel for kexec':
        'un kernel para kexec',
    'a kernel module':
        'un módulo del kernel',
    'unsigned module for this kernel: {p}':
        'módulo sin firma para este kernel: {p}',
    "this kernel's BTF lacks the hooks or the fields the module guard needs":
        'al BTF de este kernel le faltan los ganchos o los campos que necesita el guardián de módulos',
    "only signed kernel modules load from now on (the distribution's: Docker, iptables and disks keep working); a module built at home, every rootkit, is refused":
        'desde ahora solo cargan módulos del kernel firmados (los de la distribución: Docker, iptables y los discos siguen funcionando); uno compilado en casa, todo rootkit, se rechaza',
    'Arx did not switch on «only signed kernel modules»: {why}':
        'Arx no activó «solo módulos del kernel firmados»: {why}',
    'those would stop loading; sign them with your key (MOK) and Arx switches it on, or set modules.signed_only: on':
        'esos dejarían de cargar; fírmalos con tu llave (MOK) y Arx lo activa, o pon modules.signed_only: on',
    'module whose signature could not be checked: {p}':
        'módulo cuya firma no se pudo comprobar: {p}',
    "the kernel stopped {who} when it asked for one of Arx's own BPF programs or maps by its id ({n} time(s))":
        'el kernel paró a {who} cuando pidió por su id uno de los programas o mapas BPF de Arx ({n} vez/veces)',
    "nothing outside Arx takes a descriptor of Arx's own programs":
        "nada fuera de Arx pide un descriptor de los programas de Arx",
    'the kernel refused {who} loading {what} from an interactive session without your word':
        'el kernel le negó a {who} cargar {what} desde una sesión interactiva sin tu palabra',
    'loading code into the kernel from a shell is how kernel rootkits are installed; for a legitimate driver: arx protect modules unlock 10m':
        'cargar código en el kernel desde una shell es como se instalan los rootkits de kernel; para un driver legítimo: arx protect modules unlock 10m',
    'the kernel refused a kernel module without a valid signature: {line}':
        'el kernel rechazó un módulo sin firma válida: {line}',
    "every kernel rootkit is a module built outside the distribution; the module guard's record says who tried":
        'todo rootkit de kernel es un módulo compilado fuera de la distribución; el registro del guardián de módulos dice quién lo intentó',
    'loaded without a valid signature: {m}':
        'cargado sin firma válida: {m}',
    'module signed by another key ({s}): {p}':
        'módulo firmado con otra llave ({s}): {p}',
    '{who} loaded {what} from an interactive session (the module guard only watches here)':
        '{who} cargó {what} desde una sesión interactiva (aquí el guardián de módulos solo vigila)',
    'loading code into the kernel from a shell is how kernel rootkits are installed':
        'cargar código en el kernel desde una shell es como se instalan los rootkits de kernel',
    '{who} loaded {what} inside the window you opened with your word':
        '{who} cargó {what} dentro de la ventana que abriste con tu palabra',
    'off in the configuration (modules.guard)':
        'apagado en la configuración (modules.guard)',
    'the module guard: only signed kernel modules, none from a session without your word (status, unlock, lock, signed, guard)':
        'el guardián de módulos: solo módulos del kernel firmados, ninguno desde una sesión sin tu palabra (status, unlock, lock, signed, guard)',
    'signed: auto|on|off · guard: enforce|observe|off':
        'signed: auto|on|off · guard: enforce|observe|off',
    '▸ Arx: kernel modules':
        '▸ Arx: módulos del kernel',
    '  only signed    {v}':
        '  solo firmados  {v}',
    '  guard          {v}':
        '  guardián       {v}',
    '✓ Module guard: enforce.':
        '✓ Guardián de módulos: impedir.',
    'Use: arx protect modules signed auto|on|off · arx protect modules guard enforce|observe|off':
        'Uso: arx protect modules signed auto|on|off · arx protect modules guard enforce|observe|off',
    '✓ For {m} min a session can load kernel modules (signed ones). It closes by itself; to close it now: arx protect modules lock':
        '✓ Durante {m} min una sesión puede cargar módulos del kernel (firmados). Se cierra sola; para cerrarla ya: arx protect modules lock',
    '✓ {k}: {v}.':
        '✓ {k}: {v}.',
    ' «Only signed» stays on until the next boot.':
        ' «Solo firmados» sigue puesto hasta el próximo arranque.',
    "▸ gate: module guard in the kernel (bpf-lsm): no kernel code from a session without your word, nobody takes Arx's programs":
        '▸ gate: guardián de módulos en el kernel (bpf-lsm): ningún código en el kernel desde una sesión sin tu palabra, nadie se lleva los programas de Arx',
    '    would stop loading: {x}':
        '    dejaría de cargar: {x}',
    '✓ Only signed kernel modules from now on (until the next boot it cannot be undone; Arx applies it again at every boot).':
        '✓ Desde ahora solo módulos del kernel firmados (hasta el próximo arranque no se puede deshacer; Arx lo vuelve a aplicar en cada arranque).',
    '⚠ gate: the module guard could not load ({e})':
        '⚠ gate: el guardián de módulos no pudo cargarse ({e})',
    'yes: a module built outside the distribution is refused':
        'sí: un módulo compilado fuera de la distribución se rechaza',
    "{m}: no kernel code from a session without your word; Arx's programs cannot be taken":
        '{m}: ningún código en el kernel desde una sesión sin tu palabra; los programas de Arx no se pueden tomar',
    'not available on this kernel':
        'no disponible en este kernel',
    'no ({m})':
        'no ({m})',
    "Arx's configuration says the module guard «{m}», without the word: it stays as it was":
        'la configuración de Arx dice guardián de módulos «{m}», sin la palabra: sigue como estaba',
    "the module guard changes only with your word; on purpose: arx protect modules guard … (with your word)":
        "el guardián de módulos solo cambia con tu palabra; a propósito: arx protect modules guard … (con tu "
        "palabra)",
    'kernel modules can be loaded from a session with your word until {t} UTC':
        'con tu palabra se pueden cargar módulos del kernel desde una sesión hasta las {t} UTC',
    'log; judged again when the package transaction ends':
        'registrar; se vuelve a juzgar cuando termine la transacción de paquetes',
    'a package manager is installing or updating right now: its database is half written':
        'un gestor de paquetes está instalando o actualizando ahora: su base está a medio escribir',
    'the program is gone: neither on disk nor running':
        'el programa ya no está: ni en disco ni corriendo',
    'Arx already contained that account':
        'Arx ya contuvo esa cuenta',
    'a unit that no longer exists':
        'una unidad que ya no existe',
    "{who} loaded {what} from {unit} (a short-lived unit)":
        "{who} cargó {what} desde {unit} (una unidad efímera)",
    'Docker, udev and the kernel load modules from units that stay; a transient one (systemd-run) is unusual':
        'Docker, udev y el kernel cargan módulos desde unidades que se quedan; una efímera (systemd-run) es rara',
    'the AI operator: autonomy, shadow mode, history, spend':
        'el operador IA: autonomía, modo sombra, historial, gasto',
    'what the operator judged, proposed and did':
        'lo que el operador juzgó, propuso e hizo',
    'what you reverted and Arx remembers':
        'lo que revertiste y Arx recuerda',
    '✓ forgotten: Arx will act again on that behavior':
        '✓ olvidado: Arx volverá a actuar sobre ese comportamiento',
    '✓ labeled':
        '✓ etiquetado',
    '✓ levels: {v}':
        '✓ niveles: {v}',
    '✓ shadow mode {s}':
        '✓ modo sombra {s}',
    'the AI operator proposes: {a}':
        'el operador IA propone: {a}',
    'waiting for your word:  arx authorize {pid}':
        'espera tu palabra:  arx authorize {pid}',
    '   Use a key only for Arx, with a monthly spending limit set at your provider: that limit is the real cap. Arx counts every token the provider charges (arx ai spend).':
        '   Usa una clave solo para Arx, con un límite de gasto mensual en tu proveedor: ese límite es el tope de verdad. Arx cuenta cada token que cobra el proveedor (arx ai spend).',
    '   Daily soft budget for the AI operator, in tokens (0 = none; above it only high and critical incidents go to the model)':
        '   Tope blando diario del operador IA, en tokens (0 = sin tope; por encima solo lo alto y crítico va al modelo)',
    '   Start the AI operator in shadow mode: it decides and records what it would do while Arx acts as always (y/n)':
        '   Empezar el operador IA en modo sombra: decide y anota lo que haría mientras Arx actúa como siempre (s/n)',
    '  AI operator    {mode} · soft budget {soft}':
        '  operador IA    {mode} · tope blando {soft}',
    'shadow mode':
        'modo sombra',
    'acting within its levels':
        'actuando dentro de sus niveles',
    '{n} tokens/day':
        '{n} tokens/día',
    '  AI operator: decided «{a}»{how}':
        '  operador IA: decidió «{a}»{how}',
    ' (shadow mode: not executed)':
        ' (modo sombra: no se ejecutó)',
    ' (executed)':
        ' (ejecutado)',
    '  AI operator           {q} queries · {t} tokens · {r} reused{money}':
        '  operador IA           {q} consultas · {t} tokens · {r} reutilizadas{money}',
    '    {model:<18} precision {p} ({c} confirmed, {f} refuted)':
        '    {model:<18} precisión {p} ({c} confirmadas, {f} desmentidas)',
    'you reverted this same behavior on {at}: asking you instead':
        'revertiste este mismo comportamiento el {at}: te lo pregunto en vez de actuar',
    'the account was not locked: below the threshold or no longer pending':
        'la cuenta no se bloqueó: por debajo del umbral o ya no está pendiente',
    'nothing to end: without the process birth it could be another one now':
        'nada que terminar: sin el nacimiento del proceso, ahora podría ser otro',
    'the AI operator proposes: {a} ({impact})':
        'el operador IA propone: {a} ({impact})',
    'not executed: {why}':
        'no se ejecutó: {why}',
    "⏸ Arx stopped on {host} during the declared pause ({why}) until {until} UTC. If you didn't declare it, someone with root may be blinding it.":
        '⏸ Arx se paró en {host} durante la pausa declarada ({why}) hasta las {until} UTC. Si no la declaraste tú, alguien con root puede estar cegándolo.',
    'Arx stopped during the declared pause ({why}) until {until} UTC':
        'Arx se paró durante la pausa declarada ({why}) hasta las {until} UTC',
    'the pin is the witness certificate sha256 (64 hex characters)':
        'el pin es el sha256 del certificado del testigo (64 caracteres hexadecimales)',
    'an external witness now watches this server: {url}':
        'un testigo externo vigila ahora este servidor: {url}',
    'an external witness no longer watches this server: {url}':
        'un testigo externo ya no vigila este servidor: {url}',
    'the witness certificate is not the pinned one (someone in between, or the witness changed its certificate)':
        'el certificado del testigo no es el fijado (alguien en medio, o el testigo cambió de certificado)',
    'pairing with a witness: {url}':
        'emparejando con un testigo: {url}',
    'the witness rejected the pairing':
        'el testigo rechazó el emparejamiento',
    '{s} s ago':
        'hace {s} s',
    '\n▸ Arx: external witness':
        '\n▸ Arx: testigo externo',
    '  dead-man       {v}':
        '  dead-man       {v}',
    '\n▸ Arx: incident log check':
        '\n▸ Arx: comprobación del registro de incidentes',
    '  lines {n} · sealed {s} · from before the chain {l} · unsealed {u}':
        '  líneas {n} · selladas {s} · de antes de la cadena {l} · sin sellar {u}',
    '  seals checked {ok} · not checkable without an earlier key {un}':
        '  sellos comprobados {ok} · sin comprobar por falta de una llave anterior {un}',
    'external witness: someone outside notices if Arx is stopped, frozen or its log is touched':
        'testigo externo: alguien de fuera nota si paran o congelan Arx o tocan su registro',
    'pair this server with a witness (code from `arx witness pair` there)':
        'emparejar este servidor con un testigo (el código lo da `arx witness pair` allí)',
    'sha256 of the witness certificate':
        'sha256 del certificado del testigo',
    'stop sending to a witness (asks for your word)':
        'dejar de enviar a un testigo (pide tu palabra)',
    'URL or name':
        'URL o nombre',
    'witnesses, last beat, log cursor, dead-man':
        'testigos, último latido, cursor del registro, dead-man',
    'send a beat now':
        'enviar un latido ahora',
    'a URL called on every healthy beat (healthchecks.io, Uptime Kuma…)':
        'una URL a la que se llama en cada latido sano (healthchecks.io, Uptime Kuma…)',
    'URL called instead when the guard is stuck':
        'URL a la que se llama en su lugar cuando el guardián está atascado',
    'you are going to stop Arx: the witness does not alert on its silence (asks for your word; at most 24 h)':
        'vas a parar Arx: el testigo no avisa de su silencio (pide tu palabra; como mucho 24 h)',
    'install the witness here as a service (no root, its own user)':
        'instalar aquí el testigo como servicio (sin root, con su propio usuario)',
    'run the witness in the foreground':
        'ejecutar el testigo en primer plano',
    'a one-time code to pair a server with this witness':
        'un código de un solo uso para emparejar un servidor con este testigo',
    'the address servers use to reach this witness':
        'la dirección con la que los servidores llegan a este testigo',
    'the servers this witness watches':
        'los servidores que vigila este testigo',
    "verify this witness's copy of a server's log, from its anchor":
        'verificar la copia que guarda este testigo del registro de un servidor, desde su ancla',
    'host name or agent id':
        'nombre del host o id del agente',
    'the sealed incident log: verify it, or keep its anchor off the server':
        'el registro de incidentes sellado: verificarlo o guardar su ancla fuera del servidor',
    'check the chain and the seals of incidents.jsonl':
        'comprobar la cadena y los sellos de incidents.jsonl',
    'the current key with its epoch: write it down off this server':
        'la llave de ahora con su época: apúntala fuera de este servidor',
    'Could not pair: {e}':
        'No se pudo emparejar: {e}',
    "✓ Paused until {until} UTC. Every witness has been told (and tells you, in case it wasn't you).":
        '✓ En pausa hasta las {until} UTC. Todos los testigos lo saben (y te lo avisan, por si no fuiste tú).',
    '  witnesses      none: add one and another machine also tells you if Arx stops (arx witness add)':
        '  testigos       ninguno: añade uno y otra máquina también te avisa si Arx se para (arx witness add)',
    '✓ ok':
        '✓ bien',
    '      last beat accepted {ago} · log sent up to seq {seq} · {n} lines in total':
        '      último latido aceptado {ago} · registro enviado hasta seq {seq} · {n} líneas en total',
    '  pause          until {u} UTC ({r})':
        '  pausa          hasta las {u} UTC ({r})',
    '  incident log   sealed chain {id} · {n} lines · epoch {ep}':
        '  registro       cadena sellada {id} · {n} líneas · época {ep}',
    '  incident log   not sealed yet':
        '  registro       aún sin sellar',
    '  ⚠ line {line}: Arx noted: {d}':
        '  ⚠ línea {line}: Arx anotó: {d}',
    '  ✗ line {line}: {what}':
        '  ✗ línea {line}: {what}',
    'Anchor of the incident log (epoch {ep}, line {seq}):':
        'Ancla del registro de incidentes (época {ep}, línea {seq}):',
    "Keep it OFF this server (a password manager, paper). With it, arx log verify --anchor checks every seal written from now on; whoever takes this server later cannot forge them. Anyone who reads it can forge the current hour's lines: do not paste it in a chat.":
        'Guárdala FUERA de este servidor (un gestor de contraseñas, papel). Con ella, arx log verify --anchor comprueba cada sello escrito desde ahora; quien tome este servidor después no puede falsificarlos. Quien la lea puede falsificar las líneas de la hora actual: no la pegues en un chat.',
    "✓ Paired. The witness now receives this server's beat every minute and its incident log as it is written.":
        '✓ Emparejado. El testigo recibe ahora el latido de este servidor cada minuto y su registro de incidentes según se escribe.',
    '  agent id: {a}':
        '  id del agente: {a}',
    '✓ Witness removed (it was told).':
        '✓ Testigo quitado (se le avisó).',
    'No witness with that URL or name.':
        'No hay ningún testigo con esa URL o nombre.',
    '✓ Dead-man URL off.':
        '✓ URL dead-man desactivada.',
    '✓ Dead-man URL set: it is called on every healthy beat.':
        '✓ URL dead-man puesta: se la llama en cada latido sano.',
    '✓ Pause ended.':
        '✓ Pausa terminada.',
    'Say how long: arx witness pause 30m (s, m, h, d; at most 24 h).':
        'Di cuánto tiempo: arx witness pause 30m (s, m, h, d; como mucho 24 h).',
    'No witness and no dead-man URL configured (arx witness add …).':
        'No hay testigos ni URL dead-man configurados (arx witness add …).',
    '  ✓ the chain is intact':
        '  ✓ la cadena está intacta',
    'The incident log is not sealed yet (it starts with the next incident).':
        'El registro de incidentes aún no está sellado (empieza con el próximo incidente).',
    'The anchor is ID:EPOCH:KEY (as printed by arx log anchor).':
        'El ancla es ID:ÉPOCA:LLAVE (como la imprime arx log anchor).',
    'on · last call {ago} ({ok})':
        'activa · última llamada {ago} ({ok})',
    ' (with an anchor from off the server, the seals of every epoch are checked too: arx log verify --anchor …)':
        ' (con un ancla guardada fuera del servidor se comprueban también los sellos de todas las épocas: arx log verify --anchor …)',
    'dead-man: {v}':
        'dead-man: {v}',
    'The dead-man URL must be http(s).':
        'La URL dead-man debe ser http(s).',
    'failed':
        'falló',
    'incident log sealed from here on (chain {id})':
        'registro de incidentes sellado desde aquí (cadena {id})',
    "someone touched Arx's incident log between two writes: it may be an attempt to cover tracks":
        'alguien tocó el registro de incidentes de Arx entre dos escrituras: puede ser un intento de borrar huellas',
    "the incident log chain started over: Arx's chain state or its key disappeared (someone may be covering their tracks)":
        'la cadena del registro de incidentes empezó de nuevo: desapareció el estado de la cadena o su llave (alguien puede estar borrando huellas)',
    "a line that is not Arx's (not JSON or not sealed)":
        'una línea que no es de Arx (no es JSON o no está sellada)',
    'a sealed line without its number or epoch':
        'una línea sellada sin su número o su época',
    'lines missing or reordered: expected {a}, found {b}':
        'faltan líneas o están desordenadas: se esperaba {a} y aparece {b}',
    'the chain breaks here: this line does not follow the one before it':
        'la cadena se rompe aquí: esta línea no sigue a la anterior',
    'an epoch going backwards':
        'una época que va hacia atrás',
    '{c} unsealed line(s) at the end (Arx could not seal them yet)':
        '{c} línea(s) sin sellar al final (Arx aún no pudo sellarlas)',
    'there is no incident log':
        'no hay registro de incidentes',
    '{n} bytes were added to the incident log by something other than Arx':
        'algo que no es Arx añadió {n} bytes al registro de incidentes',
    'lines were added to the incident log by something other than Arx':
        'algo que no es Arx añadió líneas al registro de incidentes',
    'a sealed line before the start of the chain':
        'una línea sellada antes del principio de la cadena',
    'the chain started over here (a new chain {id})':
        'la cadena empezó de nuevo aquí (una cadena nueva {id})',
    'the lines before this chain began were edited after it started':
        'las líneas de antes de esta cadena se editaron después de que empezara',
    '{c} unsealed line(s) before this one were added, removed or changed':
        '{c} línea(s) sin sellar antes de esta se añadieron, quitaron o cambiaron',
    'the seal does not match: this line was forged or changed':
        'el sello no coincide: esta línea se falsificó o se cambió',
    'the log does not end where Arx left it (seq {a}): lines were removed or replaced at the end':
        'el registro no acaba donde lo dejó Arx (seq {a}): se quitaron o sustituyeron líneas al final',
    'the log file is not the one Arx left (size or inode)':
        'el fichero del registro no es el que dejó Arx (tamaño o inodo)',
    'the incident log was replaced or deleted (another file at its path)':
        'el registro de incidentes se sustituyó o se borró (otro fichero en su ruta)',
    'the incident log was cut: it is {a} bytes shorter than Arx left it':
        'el registro de incidentes fue recortado: tiene {a} bytes menos de los que dejó Arx',
    'the end of the incident log was edited':
        'se editó el final del registro de incidentes',
    '🔭 Witness · {host}: {msg}':
        '🔭 Testigo · {host}: {msg}',
    '▸ Arx witness listening on {h}:{p}  ·  certificate pin {pin}':
        '▸ Testigo de Arx escuchando en {h}:{p}  ·  pin del certificado {pin}',
    '  {n} server(s) under watch · pair a new one with:  arx witness pair':
        '  {n} servidor(es) vigilados · empareja otro con:  arx witness pair',
    '✓ Arx witness installed and running on port {p} (user {u}, no root).':
        '✓ Testigo de Arx instalado y en marcha en el puerto {p} (usuario {u}, sin root).',
    '  certificate pin: {pin}':
        '  pin del certificado: {pin}',
    '  alerts: {v}':
        '  avisos: {v}',
    '  next: arx witness pair  (here) → arx witness add … (on each server to protect)':
        '  siguiente: arx witness pair  (aquí) → arx witness add … (en cada servidor a proteger)',
    'One-time pairing code (15 minutes): {code}':
        'Código de emparejamiento de un solo uso (15 minutos): {code}',
    'On the server to protect, run:':
        'En el servidor a proteger, ejecuta:',
    'Requires Linux + root with systemd.':
        'Requiere Linux + root con systemd.',
    'There is no witness here yet: arx witness install (or arx witness serve).':
        'Aquí aún no hay testigo: arx witness install (o arx witness serve).',
    'No servers under this witness yet (arx witness pair).':
        'Este testigo aún no vigila ningún servidor (arx witness pair).',
    'now under this witness (paired{again})':
        'ahora bajo este testigo (emparejado{again})',
    'its clock is off by {s} s':
        'su reloj va desviado {s} s',
    'back after {m} without beats':
        'ha vuelto tras {m} sin latidos',
    "Arx's guard has not swept for {ago}: hung or frozen, although the process answers":
        'el guardián de Arx no barre desde hace {ago}: colgado o congelado, aunque el proceso responda',
    'Arx went to observe-only (it no longer acts on its own)':
        'Arx pasó a solo observar (ya no actúa por su cuenta)',
    'the real-time process watch is gone ({m})':
        'desapareció la vigilancia de procesos en tiempo real ({m})',
    'Arx updated: {a} → {b}':
        'Arx se actualizó: {a} → {b}',
    "pause declared until {until} ({reason}). If it wasn't you, someone with root on that server may be preparing to stop Arx.":
        'pausa declarada hasta las {until} ({reason}). Si no fuiste tú, alguien con root en ese servidor puede estar preparándose para parar Arx.',
    'its incident log went BACK: it says {a} lines, the witness already has {b}':
        'su registro de incidentes fue hacia ATRÁS: dice {a} líneas y el testigo ya tiene {b}',
    'could not create the witness certificate with openssl: {e}':
        'no se pudo crear el certificado del testigo con openssl: {e}',
    'could not create the {u} user: {e}':
        'no se pudo crear el usuario {u}: {e}',
    'last beat {s} s ago · log {n} lines (seq {seq}) · {v}':
        'último latido hace {s} s · registro {n} líneas (seq {seq}) · {v}',
    'unknown or expired pairing code':
        'código de emparejamiento desconocido o caducado',
    "a beat arrived with a signature that is not this server's: someone is impersonating it":
        'llegó un latido con una firma que no es la de este servidor: alguien lo suplanta',
    'a repeated or old beat arrived (replayed?)':
        'llegó un latido repetido o antiguo (¿reenviado?)',
    'the host rebooted and Arx is back':
        'el host se reinició y Arx ha vuelto',
    'the host rebooted without notice (a crash, power loss or a forced reboot)':
        'el host se reinició sin aviso (un fallo, un corte de luz o un reinicio forzado)',
    'Arx restarted without reporting a stop (killed?)':
        'Arx se reinició sin avisar de una parada (¿lo mataron?)',
    'Arx is restarting':
        'Arx se está reiniciando',
    'Arx is running again after the stop':
        'Arx vuelve a funcionar tras la parada',
    'the guard is sweeping again':
        'el guardián vuelve a barrer',
    'it lost its {s} sensor':
        'perdió su sensor {s}',
    'its incident log chain STARTED OVER (state or key deleted): what came before can no longer be continued. The witness keeps its copy.':
        'la cadena de su registro de incidentes EMPEZÓ DE NUEVO (estado o llave borrados): lo anterior ya no se puede continuar. El testigo conserva su copia.',
    'its incident log does not add up at line {seq}: {what}':
        'su registro de incidentes no cuadra en la línea {seq}: {what}',
    'Arx noted on that server: {what}':
        'Arx anotó en ese servidor: {what}',
    'SILENT since {since} UTC ({m} without beats){why}: Arx stopped, frozen, cut off from the network, or the host is down.':
        'CALLADO desde las {since} UTC ({m} sin latidos){why}: Arx parado, congelado, sin red, o el host caído.',
    "this host's Arx channels":
        'los canales de Arx de este host',
    'journal only (configure Arx alerts on this host with arx setup, then run install again)':
        'solo el journal (configura los avisos de Arx en este host con arx setup y vuelve a instalar)',
    'the host is shutting down or rebooting':
        'el host se está apagando o reiniciando',
    'unknown server':
        'servidor desconocido',
    ' again':
        ' de nuevo',
    'Arx stopped during the declared pause':
        'Arx se paró durante la pausa declarada',
    'it was restarting and did not come back':
        'se estaba reiniciando y no volvió',
    'the host was rebooting and did not come back':
        'el host se estaba reiniciando y no volvió',
    'the declared pause ended and it did not come back':
        'la pausa declarada terminó y no volvió',
    "Arx was uninstalled. If it wasn't you, someone with root on that server is removing its defense.":
        'Arx se desinstaló. Si no fuiste tú, alguien con root en ese servidor está quitando su defensa.',
    'it stopped using this witness (arx witness remove)':
        'dejó de usar este testigo (arx witness remove)',
    "Arx STOPPED and it was not a restart, a shutdown or your pause ({why}). If it wasn't you, someone may be blinding it.":
        'Arx SE PARÓ y no era un reinicio, un apagado ni tu pausa ({why}). Si no fuiste tú, alguien puede estar cegándolo.',
    '  external witness: {v}':
        '  testigo externo: {v}',
    '{n} witness(es), a signed beat every {s} s':
        '{n} testigo(s), un latido firmado cada {s} s',
    'none (arx witness add): add one and another machine also tells you if Arx stops':
        'ninguno (arx witness add): añade uno y otra máquina también te avisa si Arx se para',
    'Incident log: sealed chain {id} · line {seq} · {state}':
        'Registro de incidentes: cadena sellada {id} · línea {seq} · {state}',
    'intact':
        'intacto',
    '⚠ {p} problem(s), {t} tampering noted (arx log verify)':
        '⚠ {p} problema(s), {t} manipulación(es) anotadas (arx log verify)',
    'Arx is being upgraded':
        'Arx se está actualizando',
    'no external witness configured: pair one so another machine also tells you if Arx stops':
        'sin testigo externo: empareja uno y otra máquina también te avisa si Arx se para',
    'another host:  sudo arx witness install  ·  here:  sudo arx witness add …  (or a dead-man URL:  sudo arx witness deadman <url>)':
        'en otro host:  sudo arx witness install  ·  aquí:  sudo arx witness add …  (o una URL dead-man:  sudo arx witness deadman <url>)',
    'incident log sealed and intact ({n} lines)':
        'registro de incidentes sellado e intacto ({n} líneas)',
    'the incident log does not add up: {p} problem(s), {t} tampering noted':
        'el registro de incidentes no cuadra: {p} problema(s), {t} manipulación(es) anotadas',
    'sudo arx log verify  (and compare with your witness:  arx witness verify)':
        'sudo arx log verify  (y compáralo con tu testigo:  arx witness verify)',
    'witness {w}: no beat accepted for {age} ({why})':
        'testigo {w}: ningún latido aceptado desde hace {age} ({why})',
    'sudo arx witness test  ·  is the guard running? is the witness reachable?':
        'sudo arx witness test  ·  ¿corre el guardián? ¿se llega al testigo?',
    'witness {w}: beat accepted {age} ago':
        'testigo {w}: latido aceptado hace {age}',
    'dead-man URL: last call failed':
        'URL dead-man: la última llamada falló',
    'check the dead-man URL:  arx witness deadman':
        'revisa la URL dead-man:  arx witness deadman',
    'dead-man URL: on':
        'URL dead-man: activa',
    'ever':
        'nunca',
    'no error recorded':
        'sin error anotado',
    '  witness        {n} · last beat accepted {v}':
        '  testigo        {n} · último latido aceptado {v}',
    '  witness        none  (arx witness add: someone outside notices if Arx is stopped)':
        '  testigo        ninguno  (arx witness add: alguien de fuera nota si paran Arx)',
    '\n▸ Arx: gate (prevention)':
        '\n▸ Arx: gate (bloqueo previo)',
    '  mode           {req} (effective: {eff})':
        '  modo           {req} (efectivo: {eff})',
    '  decided        {d} · denied {x} · would deny {w}':
        '  decididos      {d} · denegados {x} · habría denegado {w}',
    'prevention: stop what services and containers try to run from writable places, before it runs':
        'bloqueo previo: parar lo que servicios y contenedores intentan ejecutar desde sitios escribibles, antes de que corra',
    'requested and effective mode, zones, counts, latest decisions':
        'modo pedido y efectivo, zonas, cuentas, últimas decisiones',
    'start observing (records what it would deny; denies nothing)':
        'empezar a observar (anota lo que denegaría; no deniega nada)',
    'deny for real (asks for your word; needs guard --enforce and days of observation)':
        'denegar de verdad (pide tu palabra; necesita el guardián con --enforce y días de observación)',
    'without the days of observation or with pending would-denies':
        'sin los días de observación o con «habría denegado» pendientes',
    'go back to observing (asks for your word)':
        'volver a observar (pide tu palabra)',
    'turn it off (asks for your word)':
        'apagarlo (pide tu palabra)',
    'allow a legitimate habit (asks for your word)':
        'permitir una costumbre legítima (pide tu palabra)',
    'path or glob (/tmp/*/build-helper)':
        'ruta o patrón (/tmp/*/build-helper)',
    'only for this service':
        'solo para este servicio',
    'only this exact file':
        'solo este fichero exacto',
    'allow everything observed so far':
        'permitir todo lo observado hasta ahora',
    'containers of this image: only what the image brought may run':
        'contenedores de esta imagen: solo puede correr lo que traía la imagen',
    'always deny this file in the marked places':
        'denegar siempre este fichero en los sitios marcados',
    'what it decided last':
        'lo último que decidió',
    'the service (systemd runs it)':
        'el servicio (lo lanza systemd)',
    '✓ Gate observing: it records what it WOULD deny and denies nothing. After {d} days, review arx gate log and, if all is in order, arx gate prevent.':
        '✓ Gate observando: anota lo que DENEGARÍA y no deniega nada. Pasados {d} días, revisa arx gate log y, si todo está en orden, arx gate prevent.',
    '✓ Gate in prevent mode: services, containers and accounts without administration can no longer run files from writable places (what you allowed still runs; root and administrators, always).':
        '✓ Gate en modo prevenir: servicios, contenedores y cuentas sin administración ya no pueden ejecutar ficheros desde sitios escribibles (lo que permitiste sigue corriendo; root y quien administra, siempre).',
    '✓ Allowed ({n}). The gate applies it within 15 s.':
        '✓ Permitido ({n}). El gate lo aplica en 15 s.',
    '✓ That file is denied in every marked place (applies within 15 s).':
        '✓ Ese fichero queda denegado en todos los sitios marcados (se aplica en 15 s).',
    '  ⚠ it went back to observing by itself after {n} denials in a minute (arx gate log; arx gate prevent to deny again)':
        '  ⚠ volvió a observar solo tras {n} denegaciones en un minuto (arx gate log; arx gate prevent para volver a denegar)',
    '  zones          {z}':
        '  zonas          {z}',
    '  directories    {n} marked one by one':
        '  directorios    {n} marcados uno a uno',
    '  directories    {n} marked one by one (at most {cap})':
        '  directorios    {n} marcados uno a uno (como mucho {cap})',
    '  root zones     in the kernel, by their folder: {z}':
        '  zonas raíz     en el núcleo, por su carpeta: {z}',
    '  ⚠ unwatched    {seen} directories, past the limit: account {who} has {n}':
        '  ⚠ sin vigilar  {seen} directorios, pasado el tope: la cuenta {who} tiene {n}',
    '  proposal       make /tmp a tmpfs (sudo systemctl enable --now tmp.mount, then restart): Arx watches it whole':
        '  propuesta      haz de /tmp un tmpfs (sudo systemctl enable --now tmp.mount y reinicia): Arx lo vigila entero',
    'an executable more than {depth} folders deep was counted as inside a temporary zone ({path}, {n} times)':
        'un ejecutable a más de {depth} carpetas de hondo contó como dentro de una zona temporal ({path}, {n} veces)',
    'so deep a folder hides a program from whoever looks at it; if it is yours, put it at a normal depth (arx gate log says who ran it)':
        'una carpeta tan honda esconde un programa a quien mire; si es tuyo, ponlo a una profundidad normal (arx gate log '
        'dice quién lo ejecutó)',
    'inode {ino}, run by {who}':
        'inodo {ino}, lo ejecutó {who}',
    'in the kernel, by their folder (bpf-lsm)':
        'en el núcleo, por su carpeta (bpf-lsm)',
    'by directory marks (fanotify): {n} of at most {cap}':
        'por marcas de directorio (fanotify): {n} de como mucho {cap}',
    '  root zones     {v}':
        '  zonas raíz     {v}',
    'the gate watches at most {cap} directories of {tops} one by one and there are {seen}: account {who} has {n} of them':
        'el gate vigila como mucho {cap} directorios de {tops} uno a uno y hay {seen}: la cuenta {who} tiene {n}',
    'thousands of directories of one account in a temporary folder is a signal by itself; look at what account {who} keeps there and what runs from it (arx gate log)':
        'miles de directorios de una cuenta en una carpeta temporal ya son una señal; mira qué guarda ahí la cuenta {who} '
        'y qué se ejecuta desde ahí (arx gate log)',
    '  not marked     {f}':
        '  sin marcar     {f}',
    "  learning       until {date}, the services outside system.slice: {n} learned, {p} waiting for you":
        "  aprendiendo    hasta el {date}, los servicios de fuera de system.slice: {n} aprendidas, {p} esperan por ti",
    "  waiting        they run until {date}; to keep them:":
        "  en espera      corren hasta el {date}; para que sigan:",
    "it ran, and it waits for you: alert": "corrió, y espera por ti: aviso",
    "a service in its first week ran something that not only root could put there; it is blocked after that week unless you "
    "accept it":
        "un servicio en su primera semana ejecutó algo que no solo root pudo dejar ahí; pasada esa semana se bloquea si no lo "
        "aceptas",
    "{who} runs more than {n} different programs from places where not only root can write; from {day} on they are blocked "
    "unless you allow them (the last one: {path})":
        "{who} ejecuta más de {n} programas distintos desde sitios donde no solo escribe root; desde el {day} se bloquean si no "
        "los permites (el último: {path})",
    "if they are yours, allow them with a pattern: arx gate allow '/path/*/name' --unit {unit}":
        "si son tuyos, permítelos con un patrón: arx gate allow '/ruta/*/nombre' --unit {unit}",
    "{who} ran {path}, from a place where not only root can write; from {day} on it is blocked unless you accept it":
        "{who} ejecutó {path}, desde un sitio donde no solo escribe root; desde el {day} se bloquea si no lo aceptas",
    "in its first week Arx lets it run and learns what only root could put there; this waits for you. If it is yours: arx "
    "accept, or arx gate allow {path} --unit {unit}":
        "en su primera semana Arx lo deja correr y aprende lo que solo root pudo dejar ahí; esto espera por ti. Si es tuyo: arx "
        "accept, o arx gate allow {path} --unit {unit}",
    '  would deny     {n} habit(s) in the last {d} days (arx gate log; arx gate allow …)':
        '  denegaría      {n} costumbre(s) en los últimos {d} días (arx gate log; arx gate allow …)',
    'The gate is already on ({mode}).':
        'El gate ya está activo ({mode}).',
    'The guard runs in observe-only mode: the gate only denies when Arx acts (arx service install --enforce).':
        'El guardián corre en modo solo observar: el gate solo deniega cuando Arx actúa (arx service install --enforce).',
    'Only {d} day(s) observing (it takes {n}): arx gate on, wait, and review arx gate log. --force to skip it.':
        'Solo {d} día(s) observando (hacen falta {n}): arx gate on, espera y revisa arx gate log. --force para saltártelo.',
    'In prevent mode these would be denied (allow what is legitimate first, or --force):':
        'En modo prevenir se denegaría esto (permite antes lo legítimo, o --force):',
    'Nothing to change (the gate is {mode}).':
        'Nada que cambiar (el gate está en {mode}).',
    '✓ Gate off.':
        '✓ Gate apagado.',
    '✓ Gate observing again (it applies within 15 s).':
        '✓ Gate observando de nuevo (se aplica en 15 s).',
    'Nothing new to allow.':
        'Nada nuevo que permitir.',
    '✓ {i} is no longer immutable.':
        '✓ {i} ya no es inmutable.',
    '✓ Containers of {i}: only what the image brought may run (in prevent mode).':
        '✓ Contenedores de {i}: solo puede correr lo que traía la imagen (en modo prevenir).',
    'The sha256 is 64 hexadecimal characters.':
        'El sha256 son 64 caracteres hexadecimales.',
    'Nothing decided yet.':
        'Aún no ha decidido nada.',
    'Say what: arx gate allow /tmp/*/helper [--unit x.service], or --learned.':
        'Di qué: arx gate allow /tmp/*/helper [--unit x.service], o --learned.',
    'The pattern is an absolute path (globs allowed: /tmp/*/helper).':
        'El patrón es una ruta absoluta (se admiten comodines: /tmp/*/helper).',
    'already stopped before it ran: alert':
        'ya parado antes de correr: aviso',
    'the gate denied the exec; the service that tried deserves a look (arx explain)':
        'el gate denegó el exec; el servicio que lo intentó merece una mirada (arx explain)',
    'log (the gate is observing)':
        'registrar (el gate está observando)',
    'in prevent mode this would have been denied; if it is legitimate: arx gate allow':
        'en modo prevenir se habría denegado; si es legítimo: arx gate allow',
    'too many denials in a minute: the gate went back to observing so it breaks nothing':
        'demasiadas denegaciones en un minuto: el gate volvió a observar para no romper nada',
    'a container ({c})':
        'un contenedor ({c})',
    '{who} tried to run a file from a writable place ({zone})':
        '{who} intentó ejecutar un fichero desde un sitio escribible ({zone})',
    '▸ Arx gate · {mode} · {n} zone(s): {zones}':
        '▸ Arx gate · {mode} · {n} zona(s): {zones}',
    'a known malicious file':
        'un fichero malicioso conocido',
    'The gate needs Linux (fanotify).':
        'El gate necesita Linux (fanotify).',
    'The gate is off (arx gate on to start observing).':
        'El gate está apagado (arx gate on para empezar a observar).',
    'blocked before it ran: {who} tried to run {path}':
        'bloqueado antes de correr: {who} intentó ejecutar {path}',
    'the gate would have blocked: {who} running {path} (observe mode)':
        'el gate habría bloqueado: {who} ejecutando {path} (modo observar)',
    'The gate cannot start here: {e}':
        'El gate no puede arrancar aquí: {e}',
    'the gate went back to observing: {n} denials in a minute (probably legitimate software not learned yet: arx gate log)':
        'el gate volvió a observar: {n} denegaciones en un minuto (probablemente software legítimo aún sin aprender: arx gate log)',
    'so as not to break a legitimate service, the gate does not keep denying in a storm':
        'para no romper un servicio legítimo, el gate no sigue denegando en una tormenta',
    'container {c}':
        'contenedor {c}',
    'not part of the image of an immutable container ({image})':
        'no venía en la imagen de un contenedor inmutable ({image})',
    '⚠ gate: stopping took too long; letting go of the permission group and leaving':
        '⚠ gate: parar tardaba demasiado; suelta el grupo de permiso y sale',
    '⚠ gate: its last writes took too long; leaving without them':
        '⚠ gate: lo último que escribía tardaba demasiado; sale sin ello',
    '⚠ gate: the thread that writes what it sees could not start ({e}); it tries again':
        '⚠ gate: el hilo que escribe lo que ve no pudo arrancar ({e}); lo vuelve a intentar',
    '⚠ gate: the thread that writes what it sees died ({e}); starting it again':
        '⚠ gate: el hilo que escribe lo que ve murió ({e}); se arranca otra vez',
    '⚠ gate: what it sees could not be written ({e}); it goes on deciding and tries again':
        '⚠ gate: no pudo escribir lo que ve ({e}); sigue decidiendo y lo vuelve a intentar',
    '▸ gate: what it sees is written again':
        '▸ gate: lo que ve vuelve a escribirse',
    '⚠ gate: its state could not be written ({e})':
        '⚠ gate: no pudo escribir su estado ({e})',
    '⚠ gate: its configuration could not be read again ({e}); it goes on with what it has':
        '⚠ gate: no pudo volver a leer su configuración ({e}); sigue con la que tenía',
    '⚠ gate: the thread that writes what it sees has not finished a round in {s} s with {n} waiting; what the gate sees is not reaching the disk':
        '⚠ gate: el hilo que escribe lo que ve lleva {s} s sin terminar una vuelta con {n} en espera; lo que ve el gate no llega al disco',
    '▸ gate: the thread that writes what it sees is moving again':
        '▸ gate: el hilo que escribe lo que ve vuelve a avanzar',
    '⚠ gate: its queue was full and it dropped what it had seen first ({n}); it counts what it drops':
        '⚠ gate: su cola estaba llena y descartó lo primero que había visto ({n}); cuenta lo que descarta',
    '⚠ gate: the counters of used codes and the failures could not be saved ({e}); if it restarted now it would refuse the codes of the window in progress':
        '⚠ gate: no pudo guardar los contadores de códigos usados ni los fallos ({e}); si se reiniciara ahora, rechazaría los códigos de la ventana en curso',
    '▸ gate: the gate before could not save the counters of used codes and keys; this one took them from where it left them in /run':
        '▸ gate: el gate anterior no pudo guardar los contadores de códigos usados ni de las llaves; este los tomó de donde los dejó en /run',
    "this once, the security key also needs the account's authenticator code (the gate could not keep its counter): run the command again":
        'esta vez, la llave de seguridad necesita además el código del autenticador de la cuenta (el gate no pudo conservar su contador): vuelve a ejecutar la orden',
    '▸ gate: the counters of used codes and the failures are saved again':
        '▸ gate: los contadores de códigos usados y los fallos vuelven a guardarse',
    "⚠ gate: the gate before could not save the counters of used codes and keys; this one refuses the codes of the window in progress, makes remote channels wait and asks each security key for the account's code the first time it is used":
        '⚠ gate: el gate anterior no pudo guardar los contadores de códigos usados ni de las llaves; este rechaza los códigos de la ventana en curso, hace esperar a los canales remotos y pide a cada llave de seguridad el código de la cuenta la primera vez que se use',
    "Arx's gate could not save the counters of used codes and the failed attempts ({why}) since {at}: they hold in its memory, but a restart of the gate would forget them":
        'el gate de Arx no puede guardar los contadores de códigos usados ni los intentos fallidos ({why}) desde {at}: siguen valiendo en su memoria, pero un reinicio del gate los olvidaría',
    'free space where Arx keeps its state (/var/lib/arx). Meanwhile, if the gate restarts it refuses the codes of the window in progress (the next code works)':
        'libera sitio donde Arx guarda su estado (/var/lib/arx). Mientras, si el gate se reinicia, rechaza los códigos de la ventana en curso (el siguiente código vale)',
    "Arx's gate restarted without being able to recover the counters of used codes, of the security keys and the failed attempts (unsaved since {at}): it refuses the codes of the window in progress, remote channels wait the maximum and each security key needs the account's code the first time it is used":
        'el gate de Arx se reinició sin poder recuperar los contadores de códigos usados, de las llaves de seguridad ni los intentos fallidos (sin guardar desde {at}): rechaza los códigos de la ventana en curso, los canales remotos esperan lo máximo y cada llave de seguridad pide el código de la cuenta la primera vez que se use',
    'a restart of the gate while it could not write its state: look at the free space where Arx keeps its state and at who restarted the gate':
        'un reinicio del gate mientras no podía escribir su estado: mira el sitio libre donde Arx guarda su estado y quién reinició el gate',
    "the gate's writer has not finished a round since {at} with {n} waiting: what the gate decides and sees does not reach the disk":
        'el escritor del gate no termina una vuelta desde {at} con {n} en espera: lo que el gate decide y ve no llega al disco',
    'a write that does not return (a disk or a mount that does not answer): the gate keeps deciding, but its record of what it saw waits in memory and the oldest is dropped when it fills up':
        'una escritura que no vuelve (un disco o un montaje que no contesta): el gate sigue decidiendo, pero el registro de lo que vio espera en memoria y lo más viejo se descarta cuando se llena',
    "the gate's queue was full and it dropped {n} of the oldest things it had seen since {at} (it counts what it drops)":
        'la cola del gate se llenó y descartó {n} de lo más viejo que había visto desde {at} (cuenta lo que descarta)',
    'the gate decides faster than it can write down: a burst of activity, or a slow or full disk':
        'el gate decide más deprisa de lo que puede apuntar: una ráfaga de actividad, o un disco lento o lleno',
    '⚠ gate: the permission group could not take its high descriptor ({why})':
        '⚠ gate: el grupo de permiso no pudo quedarse en su descriptor alto ({why})',
    '⚠ gate: the kernel barrier against new processes is not in place ({why}); the Python one is':
        '⚠ gate: la barrera del núcleo contra procesos nuevos no está puesta ({why}); queda la de Python',
    '⚠ gate: {where} tried to run {what}; the gate never runs processes':
        '⚠ gate: {where} intentó ejecutar {what}; el gate nunca lanza procesos',
    '⚠ gate: a decision got stuck; releasing every pending exec and restarting':
        '⚠ gate: una decisión se atascó; se sueltan todos los exec pendientes y se reinicia',
    'Arx could not decide about it ({what})':
        'Arx no pudo decidir sobre ello ({what})',
    '  ⚠ not looked at {n} directories (the first: {path}, {why})':
        '  ⚠ sin mirar    {n} directorios (el primero: {path}, {why})',
    'blocked before it ran, because Arx could not decide about it: {who} tried to run {path}':
        'bloqueado antes de ejecutarse, porque Arx no pudo decidir sobre ello: {who} intentó ejecutar {path}',
    '{who} opened {path} with {exe}, and Arx could not read who it was in full':
        '{who} abrió {path} con {exe}, y Arx no pudo leer del todo quién era',
    'someone opened a sensitive file and part of who it was could not be read: worth a look (arx gate log)':
        'alguien abrió un fichero sensible y no se pudo leer del todo quién era: merece una mirada (arx gate log)',
    '  not known      {n} could not be decided (arx gate log)':
        '  sin saber      {n} no se pudieron decidir (arx gate log)',
    '▸ Arx gate · sensitive files: {f} · exec prevention: {mode} · {n} zone(s): {zones}':
        '▸ Arx gate · ficheros sensibles: {f} · bloqueo previo: {mode} · {n} zona(s): {zones}',
    'arx-gate (a separate process holds the open; the guard never does)':
        'arx-gate (un proceso aparte retiene la apertura; el guardián nunca)',
    'gate':
        'arx-gate',
    'arx-gate is not running: sensitive-file reads are only noticed (not held) and exec prevention is off':
        'arx-gate no está en marcha: las lecturas de ficheros sensibles solo se notan (no se retienen) y el bloqueo previo está apagado',
    "nobody legitimate stops Arx's permission process without an account":
        "nadie legítimo para el proceso de permisos de Arx sin una cuenta",
    'done: {unit} can no longer run files from /tmp, /var/tmp or /dev/shm. It takes effect the next time it restarts (systemctl restart {unit} when it suits you). Undo with:  arx proposals revert {pid}':
        'hecho: {unit} ya no puede ejecutar ficheros de /tmp, /var/tmp ni /dev/shm. Tiene efecto la próxima vez que se reinicie (systemctl restart {unit} cuando te venga bien). Deshazlo con:  arx proposals revert {pid}',
    'undone: NoExecPaths for {unit} (from its next restart)':
        'deshecho: NoExecPaths para {unit} (desde su próximo reinicio)',
    'not applied: {unit} has run files from those places; it would break':
        'no se aplicó: {unit} ha ejecutado ficheros de esos sitios; se rompería',
    'not applied: systemd did not take it. It was left as it was':
        'no se aplicó: systemd no lo aceptó. Se dejó como estaba',
    'NoExecPaths for {unit}':
        'NoExecPaths para {unit}',
    '{unit} can no longer run files from /tmp, /var/tmp or /dev/shm (NoExecPaths)':
        '{unit} ya no puede ejecutar ficheros de /tmp, /var/tmp ni /dev/shm (NoExecPaths)',
    'it listens on the network (port {ports}) and never ran anything from there while Arx observed it: a web shell that drops a binary in /tmp could no longer run it':
        'escucha en la red (puerto {ports}) y nunca ejecutó nada de ahí mientras Arx lo observaba: un webshell que suelte un binario en /tmp ya no podría ejecutarlo',
    '✓ Exec prevention off (arx-gate keeps watching who opens the sensitive files).':
        '✓ Bloqueo previo apagado (arx-gate sigue vigilando quién abre los ficheros sensibles).',
    'not applied: Arx has not observed {unit} long enough to know what it runs':
        'no se aplicó: Arx aún no ha observado {unit} lo bastante para saber qué ejecuta',
    'The witness did not create its certificate: journalctl -u arx-witness':
        'El testigo no creó su certificado: journalctl -u arx-witness',
    'signed with key {k}, which this system does not trust':
        'firmado con la llave {k}, en la que este sistema no confía',
    'there is no rpm database here':
        'aquí no hay base de rpm',
    'rpm does not know this package':
        'rpm no conoce este paquete',
    'the installed package carries no signature (a local build, or installed with --nosignature)':
        'el paquete instalado no lleva firma (construido a mano, o instalado con --nosignature)',
    'signed with key {k} ({repos})':
        'firmado con la llave {k} ({repos})',
    'signed with key {k}, imported by hand: no enabled repository with gpgcheck uses it':
        'firmado con la llave {k}, importada a mano: ningún repositorio habilitado con gpgcheck la usa',
    'dnf repository removed: {repos}':
        'repositorio de dnf quitado: {repos}',
    'dnf configuration changed: {opts}':
        'configuración de dnf cambiada: {opts}',
    'dnf repository without signature check: {repos}':
        'repositorio de dnf sin comprobación de firma: {repos}',
    'new dnf repository: {repos}':
        'repositorio de dnf nuevo: {repos}',
    'dnf repository options changed: {repos}':
        'opciones de un repositorio de dnf cambiadas: {repos}',
    'dnf stops checking signatures: {opts}':
        'dnf deja de comprobar firmas: {opts}',
    'every file matches what rpm installed':
        'cada fichero coincide con lo que instaló rpm',
    'dnf is not available':
        'dnf no está disponible',
    'rpm has no record of its files':
        'rpm no tiene registro de sus ficheros',
    "package update {package} ({version}): the package manager and the package's scripts wrote {files}":
        'actualización del paquete {package} ({version}): el gestor de paquetes y los scripts del paquete escribieron {files}',
    'canary TOUCHED: {path}':
        'señuelo TOCADO: {path}',
    'its permissions or times were changed (resetting the access time hides a read). A backup that preserves times does this too.':
        'le cambiaron los permisos o las fechas (devolver la fecha de acceso oculta una lectura). Un respaldo que conserva las fechas también lo hace.',
    'could not tell which architecture is installed':
        'no se pudo saber qué arquitectura está instalada',
    'could not be written: not restored':
        'no se pudo escribir: no se restauró',
    'restored, but its SELinux label could not be set: run  restorecon -v {path}':
        'restaurado, pero no se le pudo poner su etiqueta SELinux: ejecuta  restorecon -v {path}',
    'put it back:  setenforce 1  ·  semanage permissive -d <domain>  ·  aa-enforce <profile>; if it was you, accept it:  arx accept':
        'para devolverlo:  setenforce 1  ·  semanage permissive -d <dominio>  ·  aa-enforce <perfil>; si fuiste tú, acéptalo:  arx accept',
    'if nobody set it on purpose:  sudo setenforce 1  (and SELINUX=enforcing in /etc/selinux/config)':
        'si nadie lo puso a propósito:  sudo setenforce 1  (y SELINUX=enforcing en /etc/selinux/config)',
    ' · the policy only logs':
        ' · la política solo registra',
    'see what it was denied:  sudo ausearch -m AVC -ts today | grep {t}':
        'mira qué se le denegó:  sudo ausearch -m AVC -ts today | grep {t}',
    ' · no SELinux denial for Arx ({t})':
        ' · ninguna denegación de SELinux para Arx ({t})',
    ' · Arx runs as {ctx}':
        ' · Arx corre como {ctx}',
    ' · {n} SELinux denial(s) for Arx itself':
        ' · {n} denegación(es) de SELinux para el propio Arx',
    'neither SELinux nor AppArmor is active':
        'ni SELinux ni AppArmor están activos',
    'AppArmor: {enf} profile(s) enforcing, {other} not':
        'AppArmor: {enf} perfil(es) en enforce, {other} no',
    'SELinux domain {domain} was made permissive':
        'el dominio de SELinux {domain} pasó a permissive',
    'semanage permissive leaves one service without policy while the rest keeps enforcing: it does not show in getenforce':
        'semanage permissive deja un servicio sin política mientras el resto sigue en enforcing: getenforce no lo muestra',
    'SELinux {mode} ({ptype})':
        'SELinux {mode} ({ptype})',
    'SELinux is no longer enforcing: it is {mode} now':
        'SELinux ya no está en enforcing: ahora está en {mode}',
    'with SELinux in permissive the policy only logs: nothing it would deny is denied. setenforce 0 is the first thing an intruder tries; it lasts until reboot':
        'con SELinux en permissive la política solo registra: nada de lo que negaría se niega. setenforce 0 es lo primero que prueba un intruso; dura hasta reiniciar',
    '/etc/selinux/config now says SELINUX={mode}: from the next boot':
        '/etc/selinux/config dice ahora SELINUX={mode}: desde el próximo arranque',
    'the next reboot starts without SELinux enforcing; nobody legitimate changes it without saying so':
        'el próximo reinicio arranca sin SELinux en enforcing; nadie legítimo lo cambia sin decirlo',
    ' · {n} permissive domain(s)':
        ' · {n} dominio(s) en permissive',
    'AppArmor profile {name} went from {was} to {mode}':
        'el perfil de AppArmor {name} pasó de {was} a {mode}',
    'in complain mode the profile only logs: the program it confines can do anything its user can':
        'en modo complain el perfil solo registra: el programa que confina puede hacer todo lo que pueda su usuario',
    'AppArmor profile {name} was unloaded':
        'se descargó el perfil de AppArmor {name}',
    'its program is still there and now runs unconfined (aa-disable, or apparmor_parser -R)':
        'su programa sigue ahí y ahora corre sin confinar (aa-disable, o apparmor_parser -R)',
    "the audit rules are locked until reboot (-e 2) and Arx's are not loaded: {keys}":
        'las reglas de auditoría están bloqueadas hasta reiniciar (-e 2) y las de Arx no están cargadas: {keys}',
    'they load at the next boot from {path}':
        'se cargan en el próximo arranque desde {path}',
    'write them for the next boot:  sudo arx service install  (then reboot)':
        'escríbelas para el próximo arranque:  sudo arx service install  (y reinicia)',
    'not a package name and version dnf can be asked about':
        'no es un nombre y una versión de paquete por los que se pueda preguntar a dnf',
    'AppArmor is no longer active':
        'AppArmor ya no está activo',
    'no profile confines anything (the system started without it, or its filesystem is gone)':
        'ningún perfil confina nada (el sistema arrancó sin él, o su sistema de ficheros ya no está)',
    '{n} AppArmor profiles were unloaded at once: {names}':
        'se descargaron de golpe {n} perfiles de AppArmor: {names}',
    'unloading every profile (aa-teardown, systemctl stop apparmor) leaves every program it confined unconfined':
        'descargar todos los perfiles (aa-teardown, systemctl stop apparmor) deja sin confinar a todos los programas que confinaban',
    '✓ destination {n} added ({t}). The guard starts sending within a minute.':
        '✓ destino {n} añadido ({t}). El guardián empieza a enviar en menos de un minuto.',
    'no destination called {n}':
        'no hay ningún destino llamado {n}',
    '✗ {n}: {e}':
        '✗ {n}: {e}',
    'Removing {n}: Arx stops sending its events there (it is loosening: your word).':
        'Quitar {n}: Arx deja de enviar allí sus eventos (es aflojar: tu palabra).',
    '✓ removed.':
        '✓ quitado.',
    'send Arx events out: SIEM (syslog/CEF/JSON), Slack/Discord/Teams, webhooks, email, Prometheus':
        'sacar los eventos de Arx: SIEM (syslog/CEF/JSON), Slack/Discord/Teams, webhooks, correo, Prometheus',
    'destinations, state, lag and last error':
        'destinos, estado, retraso y último error',
    'a new destination (sends a test event)':
        'un destino nuevo (manda un evento de prueba)',
    'only these kinds (comma separated)':
        'solo estos tipos (separados por comas)',
    'never these kinds (comma separated)':
        'nunca estos tipos (separados por comas)',
    'your IANA Private Enterprise Number (syslog SD-ID)':
        'tu número de empresa de IANA (SD-ID de syslog)',
    "CA file to verify the server (default: the system's)":
        'fichero de CA para verificar el servidor (por defecto, las del sistema)',
    'client certificate (mutual TLS)':
        'certificado de cliente (TLS mutuo)',
    'client key (mutual TLS)':
        'llave de cliente (TLS mutuo)',
    'sha256 of the server certificate, checked as well':
        'sha256 del certificado del servidor, que también se comprueba',
    'read the URL from standard input':
        'leer la URL de la entrada estándar',
    'sign webhooks (X-Arx-Signature); shows the key once':
        'firmar los webhooks (X-Arx-Signature); enseña la clave una vez',
    'addresses, comma separated':
        'direcciones, separadas por comas',
    'email: seconds to gather events (crit: never waits)':
        'correo: segundos para juntar eventos (lo crítico no espera nunca)',
    'include the evidence summary (never file contents)':
        'incluir el resumen de la evidencia (nunca el contenido de ficheros)',
    'also send what is already in the log':
        'enviar también lo que ya está en el registro',
    'send a test event now':
        'mandar ahora un evento de prueba',
    'remove a destination (asks for your word)':
        'quitar un destino (pide tu palabra)',
    'No export destinations. Add one with:  arx export add TYPE NAME  (arx export add -h)':
        'No hay destinos de exportación. Añade uno con:  arx export add TIPO NOMBRE  (arx export add -h)',
    'INVALID: {e}':
        'NO VÁLIDO: {e}',
    'There is already a destination called {n} (arx export rm {n} first).':
        'Ya hay un destino llamado {n} (antes: arx export rm {n}).',
    'Not valid: {e}':
        'No es válido: {e}',
    'Webhook URL (not shown): ':
        'URL del webhook (no se muestra): ',
    'SMTP password (not shown): ':
        'Contraseña SMTP (no se muestra): ',
    'export destination {n} added ({t})':
        'destino de exportación {n} añadido ({t})',
    '  signing key (give it to the receiver; it is not shown again):':
        '  clave de firma (dásela al receptor; no se vuelve a mostrar):',
    '✓ test event delivered to {n}':
        '✓ evento de prueba entregado a {n}',
    'No destination called {n}.':
        'No hay ningún destino llamado {n}.',
    'export destination {n} removed':
        'destino de exportación {n} quitado',
    'disabled':
        'desactivado',
    '{state} · sent {n} · last ok {ago} · behind {lag}':
        '{state} · enviados {n} · último bien hace {ago} · pendiente {lag}',
    'No node_exporter textfile directory here; give one with --path DIR/arx.prom':
        'Aquí no hay directorio textfile de node_exporter; indica uno con --path DIR/arx.prom',
    'FAILING: {e}':
        'FALLA: {e}',
    'retrying: {e}':
        'reintentando: {e}',
    'ok':
        'bien',
    'no destinations: events stay on this host (arx export add …)':
        'sin destinos: los eventos se quedan en este host (arx export add …)',
    '{n}: not valid ({e})':
        '{n}: no es válido ({e})',
    'arx export rm {n}  and add it again:  arx export add -h':
        'arx export rm {n}  y añádelo de nuevo:  arx export add -h',
    '{n}: disabled':
        '{n}: desactivado',
    '{n}: failing ({e}), {b} bytes of the log waiting':
        '{n}: falla ({e}), {b} bytes del registro esperando',
    'sudo arx export test {n}':
        'sudo arx export test {n}',
    '{n}: {d} event(s) refused by the destination':
        '{n}: {d} evento(s) rechazados por el destino',
    '{n}: not started yet (the guard picks it up within a minute)':
        '{n}: aún sin empezar (el guardián lo recoge en menos de un minuto)',
    '{n}: up to date · {k} sent':
        '{n}: al día · {k} enviados',
    '{n}: {b} bytes behind · {k} sent':
        '{n}: {b} bytes por detrás · {k} enviados',
    '  export: {v}':
        '  exportación: {v}',
    '{n} destination(s), from the sealed log':
        '{n} destino(s), desde el registro sellado',
    'none (arx export add: SIEM, Slack/Discord/Teams, email, Prometheus)':
        'ninguno (arx export add: SIEM, Slack/Discord/Teams, correo, Prometheus)',
    '\nTo forget one:  arx ai learned --forget <fingerprint>':
        '\nPara olvidar una:  arx ai learned --forget <huella>',
    'what you confirmed as normal (narrow, 90 days): list, add, forget':
        'lo que confirmaste como normal (estrecho, 90 días): listar, añadir, olvidar',
    'add <incident fp> (asks for your word)':
        'add <fp del incidente> (pide tu palabra)',
    'Treat as normal for {d} days exactly this: {detail}':
        'Tratar como normal durante {d} días exactamente esto: {detail}',
    'Nothing confirmed as normal. From an alert: the «It is normal» button, or  arx ai learned add <fp>':
        'Nada confirmado como normal. Desde un aviso: el botón «Es normal», o  arx ai learned add <fp>',
    '  {bfp}  until {until}  by {by}  [{anchors}]  {detail}':
        '  {bfp}  hasta {until}  por {by}  [{anchors}]  {detail}',
    '✓ forgotten: that behavior is judged again like any other':
        '✓ olvidada: ese comportamiento se juzga otra vez como cualquier otro',
    'Say which incident:  arx ai learned add <fp>  (the fp is in the alert and in arx explain)':
        'Di qué incidente:  arx ai learned add <fp>  (el fp está en el aviso y en arx explain)',
    'No incident with fp {fp}.':
        'No hay ningún incidente con fp {fp}.',
    'Not learned: {why}':
        'No se aprende: {why}',
    '✓ learned: {bfp}':
        '✓ aprendido: {bfp}',
    'a {kind} is never normal: accept it case by case, or fix it':
        'un {kind} nunca es normal: acéptalo caso a caso, o arréglalo',
    'nothing in it identifies the behavior beyond names and paths an attacker can choose: it cannot be made a narrow exception':
        'nada en él identifica el comportamiento más allá de nombres y rutas que un atacante puede elegir: no puede ser una excepción estrecha',
    'it runs from a place others can write ({exe}): not an exception':
        'se ejecuta desde un sitio que otros pueden escribir ({exe}): no es una excepción',
    'Unknown action.':
        'Acción desconocida.',
    '↩ Undo':
        '↩ Deshacer',
    '✓ It is normal':
        '✓ Es normal',
    '▶ Authorize':
        '▶ Autorizar',
    '⛔ Block the source':
        '⛔ Bloquear el origen',
    '👍 Well done':
        '👍 Bien hecho',
    'undo what Arx did':
        'deshacer lo que hizo Arx',
    'treat it as normal':
        'tratarlo como normal',
    'run the pending action {id}':
        'ejecutar la acción pendiente {id}',
    'block {ip}':
        'bloquear {ip}',
    'confirm the finding':
        'confirmar el hallazgo',
    'That button expired or was already used. Nothing was done.':
        'Ese botón caducó o ya se usó. No se hizo nada.',
    'This needs your 6-digit code.':
        'Esto necesita tu código de 6 dígitos.',
    'Learned as normal for {d} days (only this exact behavior). See or remove it:  arx ai learned':
        'Aprendido como normal durante {d} días (solo este comportamiento exacto). Verlo o quitarlo:  arx ai learned',
    'Noted: it was right to act.':
        'Anotado: actuar fue lo correcto.',
    'origin blocked by you: {ip}':
        'origen bloqueado por ti: {ip}',
    '{ip} is not blocked: {reason}':
        '{ip} no se bloquea: {reason}',
    'only the service (root on Linux) can block':
        'solo el servicio (root en Linux) puede bloquear',
    '{ip} is not an IP address':
        '{ip} no es una dirección IP',
    'matches what you confirmed as normal on {at} (until {until}): logged, no action. To undo it:  arx ai learned --forget {bfp}':
        'coincide con lo que confirmaste como normal el {at} (hasta {until}): registrado, sin acción. Para deshacerlo:  arx ai learned --forget {bfp}',
    'To {what}, send your 6-digit code now (2 minutes).':
        'Para {what}, manda ahora tu código de 6 dígitos (2 minutos).',
    '{s}/100':
        '{s}/100',
    ' · biggest gain: {t} (+{g})':
        ' · lo que más sube: {t} (+{g})',
    'nothing to measure on this host':
        'nada que medir en este host',
    'the full list:  arx proposals':
        'la lista entera:  arx proposals',
    'done: {key} = {v} now and after every reboot. Undo with:  arx proposals revert {pid}':
        'hecho: {key} = {v} ahora y tras cada reinicio. Deshazlo con:  arx proposals revert {pid}',
    'undone: {key} back to {v}':
        'deshecho: {key} vuelve a {v}',
    'inbound traffic denied by default':
        'el tráfico de entrada se deniega por defecto',
    'every service that starts listening is reachable from the internet until someone notices':
        'cualquier servicio que se ponga a escuchar queda al alcance de internet hasta que alguien se da cuenta',
    'ufw default deny incoming && ufw allow <your ports> && ufw enable  ·  or firewalld':
        'ufw default deny incoming && ufw allow <tus puertos> && ufw enable  ·  o firewalld',
    'security updates applied automatically':
        'las actualizaciones de seguridad se aplican solas',
    'most intrusions use a vulnerability that already had a patch':
        'la mayoría de las intrusiones usan una vulnerabilidad que ya tenía parche',
    'SELinux enforcing or AppArmor confining':
        'SELinux en enforcing o AppArmor confinando',
    'it limits what a compromised service can touch':
        'limita lo que puede tocar un servicio comprometido',
    'not applied: this kernel has no {key}':
        'no se aplicó: este kernel no tiene {key}',
    'SSH only with keys, no passwords':
        'SSH solo con llaves, sin contraseñas',
    'a weak or stolen password is enough to get in, and brute force never stops':
        'basta una contraseña débil o robada para entrar, y la fuerza bruta no para nunca',
    'root cannot log in over SSH with a password':
        'root no puede entrar por SSH con contraseña',
    'root is the account every attacker tries first':
        'root es la primera cuenta que prueba cualquier atacante',
    'no weak SSH algorithms':
        'sin algoritmos débiles en SSH',
    'SHA-1 key exchange, CBC ciphers and MD5/SHA-1 MACs can be attacked':
        'el intercambio de claves con SHA-1, los cifrados CBC y los MAC MD5/SHA-1 se pueden atacar',
    'remove them from KexAlgorithms, Ciphers and MACs (sshd -T shows what is in use)':
        'quítalos de KexAlgorithms, Ciphers y MACs (sshd -T enseña lo que está en uso)',
    'only signed kernel modules load':
        'solo cargan módulos del kernel firmados',
    'a rootkit usually arrives as a kernel module':
        'un rootkit suele llegar como módulo del kernel',
    'boot with module.sig_enforce=1 (or lockdown=integrity)':
        'arranca con module.sig_enforce=1 (o lockdown=integrity)',
    'kernel lockdown (integrity)':
        'kernel en modo lockdown (integrity)',
    'even root cannot write kernel memory, load unsigned code or use bpf_probe_write_user (what eBPF rootkits use to lie to programs)':
        'ni root puede escribir en la memoria del kernel, cargar código sin firmar ni usar bpf_probe_write_user (con lo que '
        'los rootkits eBPF les mienten a los programas)',
    'boot with lockdown=integrity (check that your modules are signed first)':
        'arranca con lockdown=integrity (antes comprueba que tus módulos están firmados)',
    'no new kernel modules until the next boot':
        'ningún módulo del kernel nuevo hasta el próximo arranque',
    'after boot, nobody (root included) can load a module: no kernel rootkit, also no new driver until you reboot':
        'tras el arranque nadie (ni root) puede cargar un módulo: ningún rootkit de kernel, y tampoco un driver nuevo '
        'hasta reiniciar',
    'once everything is loaded: sysctl -w kernel.modules_disabled=1 (one-way until reboot; put it in a unit that runs after systemd-modules-load)':
        'con todo cargado: sysctl -w kernel.modules_disabled=1 (sin vuelta atrás hasta reiniciar; ponlo en una unidad que '
        'corra después de systemd-modules-load)',
    'the bpf LSM is active':
        'el LSM bpf está activo',
    'it lets Arx stop in the kernel what it stopped for ransomware (no byte more, even if someone resumes it) and refuse to be killed without your word':
        'permite que Arx frene en el kernel lo que paró por ransomware (ni un byte más, aunque alguien lo reanude) y que '
        'no se le pueda matar sin tu palabra',
    'add bpf to the lsm= list on the kernel command line (Debian 13 and Rocky 9 have it on)':
        'añade bpf a la lista lsm= de la línea de arranque del kernel (Debian 13 y Rocky 9 lo traen activo)',
    'Arx contains on its own (--enforce)':
        'Arx contiene por su cuenta (--enforce)',
    'observing only, an attack is recorded but not stopped':
        'solo observando, un ataque se registra pero no se para',
    "Arx's baseline is sealed":
        'la línea base de Arx está sellada',
    'without it, Arx cannot tell new from normal':
        'sin ella, Arx no distingue lo nuevo de lo normal',
    'someone outside notices if Arx is stopped':
        'alguien de fuera nota si paran Arx',
    'an attacker with root stops Arx first':
        'un atacante con root para Arx lo primero',
    'the gate stops services running files from writable places':
        'el gate impide que los servicios ejecuten ficheros desde sitios escribibles',
    'it stops a payload before it runs, not after':
        'para la carga antes de que corra, no después',
    "Arx's alerts reach a person or a SIEM":
        'los avisos de Arx llegan a una persona o a un SIEM',
    'an alert nobody reads protects nothing':
        'un aviso que nadie lee no protege nada',
    'auditd records who changes what':
        'auditd registra quién cambia qué',
    'without it, Arx cannot say which process wrote a file':
        'sin él, Arx no puede decir qué proceso escribió un fichero',
    'exposed services cannot run files from /tmp':
        'los servicios expuestos no pueden ejecutar ficheros de /tmp',
    'a web exploit usually drops its payload in /tmp and runs it':
        'un exploit web suele dejar su carga en /tmp y ejecutarla',
    'not applied: the kernel did not take {key} = {v}. It was left as it was':
        'no se aplicó: el kernel no aceptó {key} = {v}. Se dejó como estaba',
    'SSH':
        'SSH',
    'nothing runs from {p}':
        'nada se ejecuta desde {p}',
    'downloaded malware runs from there':
        'el malware descargado se ejecuta desde ahí',
    'mount {p} with noexec (fstab or a systemd override)  ·  or the gate in prevent mode:  arx gate prevent':
        'monta {p} con noexec (fstab o un override de systemd)  ·  o el gate en prevención:  arx gate prevent',
    '{why} (now {cur}, proposed {want})':
        '{why} (ahora {cur}, se propone {want})',
    'not applied: could not write {f}. It was left as it was':
        'no se aplicó: no se pudo escribir {f}. Se dejó como estaba',
    '\n▸ Hardening: {s}/100 ({n} checks). What raises it most:':
        '\n▸ Endurecimiento: {s}/100 ({n} comprobaciones). Lo que más lo sube:',
    '  +{g:<3} {title}\n        {fix}':
        '  +{g:<3} {title}\n        {fix}',
    'only a parent process can be traced (ptrace)':
        'solo un proceso padre puede trazar a otro (ptrace)',
    'stops a compromised process from reading the memory (keys, passwords) of others':
        'impide que un proceso comprometido lea la memoria (llaves, contraseñas) de otros',
    'kernel addresses hidden from normal users':
        'las direcciones del kernel, ocultas a los usuarios normales',
    'kernel exploits need those addresses':
        'los exploits del kernel necesitan esas direcciones',
    'the kernel log only for root':
        'el registro del kernel, solo para root',
    'it leaks addresses and hardware details useful to an exploit':
        'filtra direcciones y detalles del hardware útiles para un exploit',
    'no eBPF for normal users':
        'sin eBPF para usuarios normales',
    'unprivileged eBPF has been a frequent way to root':
        'el eBPF sin privilegios ha sido un camino frecuente a root',
    'no core dumps of setuid programs':
        'sin volcados de memoria de programas setuid',
    'a dump of a privileged program can contain secrets':
        'el volcado de un programa privilegiado puede contener secretos',
    "no following other users' links in shared directories":
        'no se siguen enlaces de otros usuarios en directorios compartidos',
    'classic /tmp link attacks':
        'los clásicos ataques de enlaces en /tmp',
    'no hard links to files you do not own':
        'sin enlaces duros a ficheros que no son tuyos',
    'classic privilege escalation through hard links':
        'la clásica escalada de privilegios con enlaces duros',
    'protected FIFOs in shared directories':
        'FIFOs protegidos en directorios compartidos',
    'spoofing in /tmp':
        'suplantaciones en /tmp',
    'protected files in shared directories':
        'ficheros protegidos en directorios compartidos',
    'SYN cookies on':
        'SYN cookies activadas',
    'keeps a SYN flood from filling the queue':
        'evita que una inundación de SYN llene la cola',
    'ICMP redirects ignored':
        'se ignoran las redirecciones ICMP',
    'an attacker on the network could reroute traffic':
        'un atacante en la red podría desviar el tráfico',
    'source-routed packets refused':
        'se rechazan los paquetes con ruta de origen',
    'lets a sender choose the path of its packets':
        'deja que quien envía elija el camino de sus paquetes',
    'In protect mode, today Arx would have contained {c} and the gate denied {g}:':
        'En modo protección, hoy Arx habría contenido {c} y el gate habría denegado {g}:',
    '\nTo act instead of only watching:  arx service install --enforce  ·  arx gate prevent':
        '\nPara actuar en vez de solo mirar:  arx service install --enforce  ·  arx gate prevent',
    '  mass encryption (ransomware): {mode}':
        '  cifrado masivo (ransomware): {mode}',
    'watched live, {n} data root(s)':
        'vigilado al momento, {n} raíz(ces) de datos',
    'no data roots here':
        'aquí no hay raíces de datos',
    'not available':
        'no disponible',
    'log and alert: the kernel did not confirm that address talked to this server, so it is not blocked':
        'registrar y avisar: el núcleo no confirmó que esa dirección hablara con este servidor, así que no se bloquea',
    'the address comes from a log line the client can influence':
        'la dirección sale de una línea de log en la que el cliente puede influir',
    'log and alert: nothing in those lines is acted upon':
        'registrar y avisar: nada de esas líneas se lleva a la práctica',
    'fake log lines are an attempt to steer the defense: you decide':
        'unas líneas de log falsas son un intento de dirigir la defensa: decides tú',
    'fake line in the PostgreSQL log: connection {pid} appeared twice, from {ips}; that address is ignored':
        'línea falsa en el log de PostgreSQL: la conexión {pid} apareció dos veces, desde {ips}; esa dirección se ignora',
    'someone wrote lines into the log (a user, database or application name with line breaks) to make Arx blame or block an address of their choice: nothing from them is acted upon':
        'alguien escribió líneas en el log (un usuario, una base o un nombre de aplicación con saltos de línea) para que Arx culpe o bloquee la dirección que quiera: nada de eso se lleva a la práctica',
    '{base} is a critical process: it is never frozen on its own':
        '{base} es un proceso crítico: nunca se congela solo',
    'the process that closed these files ({exe}, uid {uid}) does not own them (uid {owner}) and has none of them open: a descriptor passed from another process is reported as its own, so the writer may be someone else':
        'el proceso que cerró estos ficheros ({exe}, uid {uid}) no es su dueño (uid {owner}) ni tiene ninguno abierto: un descriptor que le pasó otro proceso sale como suyo, así que quien escribió puede ser otro',
    'log and alert: {base} is never frozen automatically (the host would be left deaf or unreachable)':
        'registrar y avisar: {base} nunca se congela automáticamente (el host quedaría sordo o inaccesible)',
    'freeze it, if you confirm: the process that closed the files may not be the one that wrote them':
        'congelarlo, si lo confirmas: el proceso que cerró los ficheros puede no ser el que los escribió',
    'mass encryption of data: {exe} (pid {pid}) rewrote {n} files in {d} directories in {s} s; {e} of {k} sampled look encrypted':
        'cifrado masivo de datos: {exe} (pid {pid}) reescribió {n} ficheros en {d} directorios en {s} s; {e} de {k} muestreados parecen cifrados',
    ' · new extension {x}':
        ' · extensión nueva {x}',
    'many of your files rewritten at once with content that looks encrypted: this is what ransomware does; every second counts':
        'muchos de tus ficheros reescritos de golpe con un contenido que parece cifrado: es lo que hace un ransomware; cada segundo cuenta',
    'freeze the process that is encrypting, what it launched and its scope, and cut its network':
        'congelar el proceso que cifra, lo que lanzó y su scope, y cortarle la red',
    'every second it runs is more data lost; freezing keeps it intact for you to decide':
        'cada segundo que corre son más datos perdidos; congelarlo lo deja intacto para que decidas',
    '{user} logged into {service} from a new place: {ip} ({net})':
        '{user} entró en {service} desde un sitio nuevo: {ip} ({net})',
    'this account never logged into this service from that network before':
        'esta cuenta nunca había entrado en este servicio desde esa red',
    '{user} logged into {service} from {ip} right after {n} failed attempts from there':
        '{user} entró en {service} desde {ip} justo después de {n} intentos fallidos desde allí',
    'a password that was guessed: whoever tried it is now inside with that account':
        'una contraseña adivinada: quien la probaba ya está dentro con esa cuenta',
    'block the source IP in the firewall (temporary, auto-expires) and tell you':
        'bloquear la IP de origen en el cortafuegos (temporal, caduca sola) y avisarte',
    'the password worked after a burst of failures: change it; the block buys time':
        'la contraseña funcionó tras una ráfaga de fallos: cámbiala; el bloqueo da tiempo',
    'a new place for a known account can be travel or a stolen password: you know which':
        'un sitio nuevo para una cuenta conocida puede ser un viaje o una contraseña robada: tú sabes cuál',
    'AbuseIPDB: {score}% abuse confidence, {n} reports{extra}{cc}':
        'AbuseIPDB: {score} % de confianza de abuso, {n} reportes{extra}{cc}',
    'reported to AbuseIPDB: {ip}':
        'reportada a AbuseIPDB: {ip}',
    'AbuseIPDB: {state} · {n} of {max} checks today · {c} IPs in cache':
        'AbuseIPDB: {state} · {n} de {max} consultas hoy · {c} IP en caché',
    '  reporting: {v}':
        '  reportar: {v}',
    'IP reputation with AbuseIPDB (your key); reporting what Arx blocked, only if you turn it on':
        'reputación de IP con AbuseIPDB (tu clave); reportar lo que Arx bloqueó, solo si lo activas',
    'key, checks today, reporting on or off':
        'clave, consultas de hoy, reportar sí o no',
    'set up AbuseIPDB':
        'configurar AbuseIPDB',
    'read the API key from standard input':
        'leer la clave de la API de la entrada estándar',
    'ask for the API key (not shown)':
        'pedir la clave de la API (no se muestra)',
    'report what Arx blocked (off by default; turning it on warns and asks for your word)':
        'reportar lo que Arx bloqueó (apagado por defecto; encenderlo avisa y pide tu palabra)',
    'stop checking and forget the key':
        'dejar de consultar y olvidar la clave',
    'check an IP now':
        'consultar una IP ahora',
    'AbuseIPDB: off (no key). To check the reputation of the IPs in your alerts:  arx intel abuseipdb --key':
        'AbuseIPDB: apagado (sin clave). Para ver la reputación de las IP de tus avisos:  arx intel abuseipdb --key',
    '✓ AbuseIPDB off: no checks, no reports, key forgotten.':
        '✓ AbuseIPDB apagado: ni consultas ni reportes; clave olvidada.',
    '✓ key saved. The IPs in your alerts now carry their AbuseIPDB reputation. Reporting stays off.':
        '✓ clave guardada. Las IP de tus avisos llevan ya su reputación de AbuseIPDB. Reportar sigue apagado.',
    '✓ reporting on. Arx reports what it blocks (brute force, scans, guessed passwords).':
        '✓ reportar encendido. Arx reporta lo que bloquea (fuerza bruta, escaneos, contraseñas adivinadas).',
    '{ip} is not a public IP: nothing to check.':
        '{ip} no es una IP pública: nada que consultar.',
    'First the key:  arx intel abuseipdb --key':
        'Primero la clave:  arx intel abuseipdb --key',
    "No answer from AbuseIPDB (network, key or today's budget).":
        'Sin respuesta de AbuseIPDB (red, clave o el presupuesto de hoy).',
    'AbuseIPDB rejected the key (HTTP {code}): checks paused. Save a valid one with  arx intel abuseipdb --key':
        'AbuseIPDB rechazó la clave (HTTP {code}): consultas en pausa. Guarda una válida con  arx intel abuseipdb --key',
    'AbuseIPDB rejected the key': 'AbuseIPDB rechazó la clave',
    'AbuseIPDB rate limit': 'límite de consultas de AbuseIPDB',
    'AbuseIPDB unreachable': 'AbuseIPDB no responde',
    '  paused until {t} UTC: {why}': '  en pausa hasta las {t} UTC: {why}',
    'AbuseIPDB rejected the key. Save a valid one:  arx intel abuseipdb --key':
        'AbuseIPDB rechazó la clave. Guarda una válida:  arx intel abuseipdb --key',
    'AbuseIPDB turned off':
        'AbuseIPDB apagado',
    'That does not look like an AbuseIPDB key (letters and digits, about 80 characters).':
        'Eso no parece una clave de AbuseIPDB (letras y números, unos 80 caracteres).',
    'reporting to AbuseIPDB turned on':
        'reportar a AbuseIPDB encendido',
    '✓ reporting off. Checking the reputation continues.':
        '✓ reportar apagado. La consulta de reputación sigue.',
    'ON ({n} IPs reported)':
        'ENCENDIDO ({n} IP reportadas)',
    'off (arx intel abuseipdb --report on)':
        'apagado (arx intel abuseipdb --report on)',
    'To turn reporting on, your authorization word: ':
        'Para encender el reporte, tu palabra de autorización: ',
    'reporting to AbuseIPDB turned off':
        'reportar a AbuseIPDB apagado',
    'AbuseIPDB API key (not shown): ':
        'Clave de la API de AbuseIPDB (no se muestra): ',
    "Reporting sends to AbuseIPDB, for every IP that Arx blocks for brute force, a port scan or a guessed password:\n  · the IP, the attack category and the time;\n  · a fixed comment: «Blocked by Arx (arx security agent): brute force against SSH» (or the service).\nNever your server's name or address, account names, paths or anything else of yours.\nWhat you report becomes public in AbuseIPDB's database and is used by others to block that IP: a customer of\nyours who mistyped a password many times could end up listed. Each IP is reported at most once a day, and only\npublic addresses. AbuseIPDB's terms apply to your key (abuseipdb.com/legal). You can turn it off at any time:\n  arx intel abuseipdb --report off":
        'Reportar envía a AbuseIPDB, por cada IP que Arx bloquea por fuerza bruta, escaneo de puertos o contraseña adivinada:\n  · la IP, la categoría del ataque y la hora;\n  · un comentario fijo: «Blocked by Arx (arx security agent): brute force against SSH» (o el servicio).\nNunca el nombre ni la dirección de tu servidor, nombres de cuenta, rutas ni nada más tuyo.\nLo que reportas se vuelve público en la base de AbuseIPDB y otros lo usan para bloquear esa IP: un cliente\ntuyo que se equivocó muchas veces de contraseña podría acabar en la lista. Cada IP se reporta como mucho una vez\nal día, y solo direcciones públicas. Tu clave se rige por las condiciones de AbuseIPDB (abuseipdb.com/legal).\nPuedes apagarlo cuando quieras:\n  arx intel abuseipdb --report off',
    'print the Wazuh rules for Arx events (for the Wazuh manager)':
        'imprimir las reglas de Wazuh para los eventos de Arx (para el manager de Wazuh)',
    "print the agent's localfile block instead":
        'imprimir en su lugar el bloque localfile del agente',
    'CrowdSec LAPI URL (default http://127.0.0.1:8080)':
        'URL de la LAPI de CrowdSec (por defecto http://127.0.0.1:8080)',
    'CrowdSec: how long the other bouncers ban an IP Arx blocked (default 4h)':
        'CrowdSec: cuánto tiempo bloquean los demás bouncers una IP que Arx bloqueó (4h por defecto)',
    'CrowdSec: send alerts without ban decisions (nothing is blocked elsewhere)':
        'CrowdSec: enviar alertas sin decisiones de bloqueo (no se bloquea nada en otro sitio)',
    'CrowdSec machine id (cscli machines add)':
        'id de máquina de CrowdSec (cscli machines add)',
    'CrowdSec machine password (not shown): ':
        'Contraseña de la máquina de CrowdSec (no se muestra): ',
    'CrowdSec: {mode} · {n} decisions in force · {r} refused':
        'CrowdSec: {mode} · {n} decisiones vigentes · {r} rechazadas',
    'CrowdSec: off':
        'CrowdSec: apagado',
    '  CrowdSec: applying its decisions from {lapi}':
        '  CrowdSec: aplicando sus decisiones desde {lapi}',
    'apply your CrowdSec decisions (bouncer)':
        'aplicar las decisiones de tu CrowdSec (bouncer)',
    'read the bouncer key from standard input':
        'leer la clave de bouncer de la entrada estándar',
    'ask for the bouncer key (not shown)':
        'pedir la clave de bouncer (no se muestra)',
    'CA file to verify an https LAPI':
        'fichero de CA para verificar una LAPI por https',
    'stop applying CrowdSec decisions and remove them':
        'dejar de aplicar las decisiones de CrowdSec y quitarlas',
    'CrowdSec: {mode} · {lapi} · {n} decisions in force · {r} refused{err}':
        'CrowdSec: {mode} · {lapi} · {n} decisiones vigentes · {r} rechazadas{err}',
    'CrowdSec: off (arx intel crowdsec --key)':
        'CrowdSec: apagado (arx intel crowdsec --key)',
    "✓ CrowdSec off: its decisions were removed from Arx's firewall (Arx's own blocks stay).":
        '✓ CrowdSec apagado: sus decisiones se quitaron del cortafuegos de Arx (los bloqueos propios de Arx siguen).',
    '✓ CrowdSec connected ({lapi}). The guard applies its decisions within seconds; already {n} new.':
        '✓ CrowdSec conectado ({lapi}). El guardián aplica sus decisiones en segundos; ya hay {n} nuevas.',
    'CrowdSec decisions no longer applied':
        'las decisiones de CrowdSec ya no se aplican',
    'That does not look like a bouncer key (cscli bouncers add arx).':
        'Eso no parece una clave de bouncer (cscli bouncers add arx).',
    'CrowdSec decisions applied from {lapi}':
        'decisiones de CrowdSec aplicadas desde {lapi}',
    '✗ the LAPI did not answer ({e}). Saved anyway: the guard keeps trying.':
        '✗ la LAPI no contestó ({e}). Se guarda igual: el guardián lo sigue intentando.',
    'not started yet':
        'aún sin arrancar',
    'CrowdSec bouncer key (not shown): ':
        'Clave de bouncer de CrowdSec (no se muestra): ',
    'a rule you imported: it can only warn, never make Arx act on its own':
        'una regla que importaste: solo puede avisar, nunca hacer que Arx actúe solo',
    'Sigma «{title}»: {what}':
        'Sigma «{title}»: {what}',
    'a rule you imported matched (it only warns; Arx never acts on it alone)':
        'casó una regla que importaste (solo avisa; Arx nunca actúa solo por ella)',
    '{ok} imported, {bad} rejected. The guard uses them from its next sweep.':
        '{ok} importadas, {bad} rechazadas. El guardián las usa desde su próximo barrido.',
    'import Sigma rules (process_creation): they warn, they never act':
        'importar reglas Sigma (process_creation): avisan, nunca actúan',
    'validate and add Sigma rules (a file or a folder)':
        'validar y añadir reglas Sigma (un fichero o una carpeta)',
    'the imported rules':
        'las reglas importadas',
    'remove a rule (asks for your word)':
        'quitar una regla (pide tu palabra)',
    'does a rule match an event? (JSON with Image, CommandLine…)':
        '¿casa una regla con un evento? (JSON con Image, CommandLine…)',
    'No .yml rules found in {p}.':
        'No hay reglas .yml en {p}.',
    'No Sigma rules. Import some with:  arx sigma import <file|folder>':
        'No hay reglas Sigma. Importa alguna con:  arx sigma import <fichero|carpeta>',
    'No rule with id {id}.':
        'No hay ninguna regla con id {id}.',
    'Could not remove it.':
        'No se pudo quitar.',
    '✓ it matches: {title}':
        '✓ casa: {title}',
    '✗ it does not match':
        '✗ no casa',
    '  ✓ {f}':
        '  ✓ {f}',
    '  ✗ {f}: {why}':
        '  ✗ {f}: {why}',
    '{n} Sigma rule(s) imported':
        '{n} regla(s) Sigma importadas',
    'Sigma rule {id} removed':
        'regla Sigma {id} quitada',
    '✗ {e}':
        '✗ {e}',
    'YARA modules (import "pe", "elf"…) are not supported by Arx\'s engine':
        'los módulos de YARA (import "pe", "elf"…) no los entiende el motor de Arx',
    'hex string with something Arx cannot read: {{{b}}}':
        'cadena hex con algo que Arx no sabe leer: {{{b}}}',
    '«{t}» is not supported in a condition':
        '«{t}» no se admite en una condición',
    'unexpected «{t}» in the condition':
        '«{t}» inesperado en la condición',
    'the rules file is too big':
        'el fichero de reglas es demasiado grande',
    'no rule in it':
        'no tiene ninguna regla',
    'rule {n}: its braces do not close':
        'regla {n}: sus llaves no cierran',
    'string {n} is too long':
        'la cadena {n} es demasiado larga',
    'rule {r}: cannot read the string «{s}»':
        'regla {r}: no se puede leer la cadena «{s}»',
    'rule {r}: string modifier «{m}» is not supported':
        'regla {r}: el modificador de cadena «{m}» no se admite',
    'cannot read the condition at «{s}»':
        'no se puede leer la condición en «{s}»',
    "«{t}» in a condition is not supported by Arx's engine":
        '«{t}» en una condición no lo entiende el motor de Arx',
    'the condition ends badly near «{t}»':
        'la condición acaba mal cerca de «{t}»',
    'expected a comparison, got «{t}»':
        'se esperaba una comparación y llegó «{t}»',
    'the condition ends too soon':
        'la condición acaba antes de tiempo',
    'rule {r}: no condition':
        'regla {r}: sin condición',
    'hex jump {j} is too wide (at most {m})':
        'el salto hex {j} es demasiado amplio (como mucho {m})',
    'string {n}: {e}':
        'cadena {n}: {e}',
    '«{t}» is not a string name':
        '«{t}» no es un nombre de cadena',
    '«{t}» names no string of the rule':
        '«{t}» no nombra ninguna cadena de la regla',
    'YARA rule {n}{d}':
        'regla YARA {n}{d}',
    'YARA rule {n} ({f})':
        'regla YARA {n} ({f})',
    'your YARA rules for arx scan':
        'tus reglas YARA para arx scan',
    'validate and add YARA rules (a file or a folder)':
        'validar y añadir reglas YARA (un fichero o una carpeta)',
    'remove a rules file':
        'quitar un fichero de reglas',
    ' The yara program is installed: arx scan uses it.':
        ' El programa yara está instalado: arx scan lo usa.',
    'No YARA rules. Import some with:  arx yara import <file|folder>':
        'No hay reglas YARA. Importa alguna con:  arx yara import <fichero|carpeta>',
    'No .yar rules found in {p}.':
        'No hay reglas .yar en {p}.',
    '{ok} file(s) imported, {bad} rejected.':
        '{ok} fichero(s) importados, {bad} rechazados.',
    'No rules file called {n}.':
        'No hay ningún fichero de reglas llamado {n}.',
    '  ✓ {f}: {n} rule(s)':
        '  ✓ {f}: {n} regla(s)',
    'the second model does not agree ({v}, {a}): only what can be undone goes ahead':
        'el segundo modelo no está de acuerdo ({v}, {a}): solo sigue lo que se puede deshacer',
    'the second model does not agree ({v}, {a}): asking you':
        'el segundo modelo no está de acuerdo ({v}, {a}): preguntándote',
    'outbound traffic of {unit} limited to {lim} for {ttl} min (it keeps working, slowly)':
        'tráfico de salida de {unit} limitado a {lim} durante {ttl} min (sigue funcionando, despacio)',
    'invalid service: nothing limited':
        'servicio no válido: no se limita nada',
    'nft could not limit {unit}':
        'nft no pudo limitar {unit}',
    '{unit} sent {mb} MB in the last {mins} min; at this hour it never sent more than {lmb} MB in 5 min':
        '{unit} envió {mb} MB en los últimos {mins} min; a esta hora nunca envió más de {lmb} MB en 5 min',
    'a service suddenly sending far more data than ever: data leaving (a database dump, stolen files) looks like this':
        'un servicio que de pronto envía muchos más datos que nunca: así se ve una fuga (un volcado de la base de datos, ficheros robados)',
    '  new outbound connections: {mode}':
        '  conexiones salientes nuevas: {mode}',
    'seen as they open (NFLOG)':
        'vistas al abrirse (NFLOG)',
    '  auditd (SUID/SGID, ptrace, denied reads): {mode}':
        '  auditd (SUID/SGID, ptrace, lecturas negadas): {mode}',
    'seen as auditd writes them':
        'vistos en cuanto auditd los escribe',
    'a service ran a script from a place anyone can write':
        'un servicio ejecutó un script desde un sitio donde cualquiera puede escribir',
    '{unit} ran {script} with {exe}, from a place anyone can write':
        '{unit} ejecutó {script} con {exe}, desde un sitio donde cualquiera puede escribir',
    'this service runs whatever it is given (cron, at): alert only':
        'este servicio ejecuta lo que se le dé (cron, at): solo aviso',
    'the script is already gone: no copy':
        'el script ya no está: sin copia',
    'not a regular file: no copy':
        'no es un fichero normal: sin copia',
    'copy of the script kept in quarantine: {q}':
        'copia del script guardada en cuarentena: {q}',
    'auditd: a change that can blind it or runs a program with every event: {items}':
        'auditd: un cambio que puede dejarlo ciego o que ejecuta un programa con cada evento: {items}',
    '{unit}, a one-off unit (systemd-run), opened {file} with {exe}':
        '{unit}, una unidad de un solo uso (systemd-run), abrió {file} con {exe}',
    'a service piped a download or decoded text into an interpreter':
        'un servicio pasó a un intérprete, por una tubería, algo descargado o decodificado',
    '{unit} ran what came through a pipe with {exe}: {cmd}':
        '{unit} ejecutó con {exe} lo que le llegó por una tubería: {cmd}',
    ' (set by {unit})':
        ' (lo puso {unit})',
    'it is still there and still suspended: end it and keep its program as evidence':
        'sigue ahí y sigue suspendido: terminarlo y guardar su programa como evidencia',
    'kept suspended: it does not resume on its own. Release it with  arx undo  or end it with  arx authorize {pid}':
        'sigue suspendido: no se reanuda solo. Suéltalo con  arx undo  o termínalo con  arx authorize {pid}',
    'came back after its block expired, with clear signs of harm: {done} · arx authorize {pid} ends it':
        'volvió tras caducar su bloqueo, con señales claras de daño: {done} · arx authorize {pid} lo termina',
    'auditd configuration changed: {items}':
        'cambió la configuración de auditd: {items}',
    'auditd rules or settings removed (it sees less): {items}':
        'se quitaron reglas o ajustes de auditd (ve menos): {items}',
    'limit its outbound traffic for an hour (it keeps working, slowly) and alert':
        'limitar su tráfico de salida durante una hora (sigue funcionando, despacio) y avisar',
    'data leaving at that rate is what a breach looks like; a limit buys time without breaking the service':
        'datos saliendo a ese ritmo es lo que parece una brecha; un límite da tiempo sin romper el servicio',
    'log and alert (not a network-facing service)':
        'registrar y avisar (no es un servicio expuesto a la red)',
    'a backup or a scheduled job can send a lot on purpose: you decide':
        'una copia de seguridad o una tarea programada pueden enviar mucho a propósito: decides tú',
    'this host has no TOTP code configured (arx console actions on creates it)':
        'este host no tiene código TOTP (lo crea arx console actions on)',
    'alerts muted for {h} h (critical ones still go out)':
        'avisos silenciados {h} h (los críticos siguen saliendo)',
    'from the console: {a} {r}':
        'desde la consola: {a} {r}',
    'say for how many hours (1-{n})':
        'di cuántas horas (1-{n})',
    'not an IP address: {ip}':
        'no es una dirección IP: {ip}',
    'actions from the console are off on this host (arx console actions on, there)':
        'las acciones desde la consola están apagadas en este host (arx console actions on, allí)',
    'the console asked to {a} {r}: {why}':
        'la consola pidió {a} {r}: {why}',
    '  secret: {s}':
        '  secreto: {s}',
    '  screen: http://{ui}  (only on this host: ssh -L 8446:127.0.0.1:8446 <this host>)':
        '  pantalla: http://{ui}  (solo en este host: ssh -L 8446:127.0.0.1:8446 <este host>)',
    '  next: arx console pair  (here) → arx witness add … (on each server)':
        '  después: arx console pair  (aquí) → arx witness add … (en cada servidor)',
    'the light web console: your servers on one screen (self-hosted)':
        'la consola web ligera: tus servidores en una pantalla (en tu propio host)',
    'install the console here as a service (no root, its own user)':
        'instalar aquí la consola como servicio (sin root, con su propio usuario)',
    'where servers send their beats (0.0.0.0:8445)':
        'dónde mandan sus latidos los servidores (0.0.0.0:8445)',
    'the screen, only on 127.0.0.1 (127.0.0.1:8446)':
        'la pantalla, solo en 127.0.0.1 (127.0.0.1:8446)',
    'another Host name the screen answers to (behind a reverse proxy)':
        'otro nombre de Host al que responde la pantalla (detrás de un proxy inverso)',
    'the screen is behind a TLS reverse proxy':
        'la pantalla está detrás de un proxy inverso con TLS',
    'run the console in the foreground':
        'correr la consola en primer plano',
    'a one-time code to pair a server with this console':
        'un código de un solo uso para emparejar un servidor con esta consola',
    'who is logged into the screen; revoke':
        'quién ha entrado en la pantalla; revocar',
    'a new code to log into the screen':
        'un código nuevo para entrar en la pantalla',
    'on a protected server: accept actions from a console (with your word)':
        'en un servidor protegido: aceptar acciones de una consola (con tu palabra)',
    'which console (if this server has more than one)':
        'qué consola (si este servidor tiene más de una)',
    'on a protected server: its consoles and whether they may act':
        'en un servidor protegido: sus consolas y si pueden actuar',
    '▸ Arx console screen on http://{h}:{p}  (from your computer: ssh -L {p}:127.0.0.1:{p} <this host>)':
        '▸ Pantalla de la consola de Arx en http://{h}:{p}  (desde tu ordenador: ssh -L {p}:127.0.0.1:{p} <este host>)',
    'The login code was already shown. A new one:  arx console code --reset':
        'El código de acceso ya se mostró. Uno nuevo:  arx console code --reset',
    '  restart to apply the screen settings:  systemctl restart arx-witness':
        '  reinicia para aplicar los ajustes de la pantalla:  systemctl restart arx-witness',
    '✓ {n} session(s) closed.':
        '✓ {n} sesión(es) cerrada(s).',
    'Nobody is logged into the screen.':
        'Nadie ha entrado en la pantalla.',
    'The code is only shown when it is created. A new one (closes every session):  arx console code --reset':
        'El código solo se muestra al crearlo. Uno nuevo (cierra todas las sesiones):  arx console code --reset',
    'There is no console here: arx console init':
        'Aquí no hay consola: arx console init',
    'This server is not paired with any console (arx witness add …, with the code from the console).':
        'Este servidor no está emparejado con ninguna consola (arx witness add …, con el código de la consola).',
    'Say which console:  --url {u}':
        'Di qué consola:  --url {u}',
    'actions from the console {u}: {s}':
        'acciones desde la consola {u}: {s}',
    "✓ actions from {u}: {s}. Undo, authorize and mute need this server's code; blocking an IP does not.":
        '✓ acciones desde {u}: {s}. Deshacer, autorizar y silenciar piden el código de este servidor; bloquear una IP, no.',
    '✓ actions from {u}: off.':
        '✓ acciones desde {u}: apagadas.',
    'No console. On the console host: arx console init, then arx console pair; here: arx witness add …':
        'Sin consola. En el host de la consola: arx console init y luego arx console pair; aquí: arx witness add …',
    'since {a} · last seen {b} · {ua}':
        'desde {a} · último uso {b} · {ua}',
    'This server had no TOTP code: add it to your authenticator (it is also the Telegram one):':
        'Este servidor no tenía código TOTP: añádelo a tu autenticador (es también el de Telegram):',
    'actions: {a} · last beat delivered: {w}':
        'acciones: {a} · último latido entregado: {w}',
    'this console already watches {n} servers: more need an Arx Business license on the console host':
        'esta consola ya vigila {n} servidores: más necesitan una licencia Arx Business en el host de la consola',
    '▸ console created: see its login code with  arx console init  (or a new one: arx console code --reset)':
        '▸ consola creada: su código de acceso lo muestra  arx console init  (o uno nuevo: arx console code --reset)',
    'this kernel has no BTF ({p})':
        'este núcleo no tiene BTF ({p})',
    'the bpf LSM is not active (now: {l}); add it at boot: lsm={l},bpf':
        'el LSM bpf no está activo (ahora: {l}); añádelo al arranque: lsm={l},bpf',
    'unsupported architecture: {a}':
        'arquitectura no soportada: {a}',
    'needs root':
        'necesita root',
    "this kernel's BTF lacks what the program needs":
        'al BTF de este núcleo le falta lo que el programa necesita',
    'only in prevent mode':
        'solo en modo «prevent»',
    'there are allows without a service (by path or hash): the kernel cannot match them; scope them with --unit, or stay on fanotify':
        'hay permisos sin servicio (por ruta o hash): el núcleo no puede casarlos; acótalos con --unit o sigue con fanotify',
    '▸ gate: exec from tmpfs by services decided in the kernel (bpf-lsm, experimental)':
        '▸ gate: lo que los servicios ejecutan desde un tmpfs lo decide el núcleo (bpf-lsm, experimental)',
    '⚠ gate: bpf-lsm could not load ({e}); fanotify decides':
        '⚠ gate: bpf-lsm no se pudo cargar ({e}); decide fanotify',
    ' · denied in the kernel (bpf-lsm)':
        ' · denegado en el núcleo (bpf-lsm)',
    'who denies: fanotify (default) or bpf-lsm, in the kernel (experimental; asks for your word)':
        'quién deniega: fanotify (por defecto) o bpf-lsm, en el núcleo (experimental; pide tu palabra)',
    '✓ Backend {b}. In prevent mode, a service or an account without administration that runs a file from a tmpfs is denied {how}.':
        '✓ Backend {b}. En modo prevenir, a un servicio o a una cuenta sin administración que ejecuta un fichero de un tmpfs se le deniega {how}.',
    '  backend        bpf-lsm (experimental): {v}':
        '  backend        bpf-lsm (experimental): {v}',
    'Nothing to change (the backend is {b}).':
        'Nada que cambiar (el backend es {b}).',
    'bpf-lsm is not possible on this host: {why}':
        'bpf-lsm no es posible en este host: {why}',
    'There are allows without a service (by path or hash): the kernel cannot match them. Scope them with --unit first.':
        'Hay permisos sin servicio (por ruta o hash): el núcleo no puede casarlos. Acótalos antes con --unit.',
    'by the kernel itself (bpf-lsm, experimental): arx gate status says if it loaded':
        'el propio núcleo (bpf-lsm, experimental): arx gate status dice si se cargó',
    'by the gate process (fanotify)':
        'el proceso del gate (fanotify)',
    'in the kernel, {n} cgroups (services and accounts), {d} denied':
        'en el núcleo, {n} cgroups (servicios y cuentas), {d} denegados',
    'not active: {why}':
        'no activo: {why}',
    "🖥 From the console {u}: {a} {r} → {res}. If it wasn't you, turn console actions off on this server: arx console actions off":
        '🖥 Desde la consola {u}: {a} {r} → {res}. Si no fuiste tú, apaga las acciones de la consola en este servidor: arx console actions off',
    'refused':
        'rechazado',
    '{label} set on {p} by {exe} ({who}){gone}':
        '{label} puesto en {p} por {exe} ({who}){gone}',
    ' (already gone)':
        ' (ya no está)',
    'observe mode: with --enforce the account would have been locked, its processes ended and its persistence removed':
        'modo observación: con --enforce se habría bloqueado la cuenta, terminado sus procesos y quitado su persistencia',
    'programs kept as evidence: {q}':
        'programas guardados como evidencia: {q}',
    'intrusion confirmed on account {user}':
        'intrusión confirmada en la cuenta {user}',
    'Arx, on its own: intrusion confirmed by deterministic signals':
        'Arx, por sí mismo: intrusión confirmada por señales deterministas',
    'intrusion confirmed on account {user}: {classes}':
        'intrusión confirmada en la cuenta {user}: {classes}',
    'an account that gets in, runs hidden or obfuscated programs, plants persistence or reaches for privileges is not a user having a bad day':
        'una cuenta que entra, ejecuta programas ocultos u ofuscados, planta persistencia o busca privilegios no es un usuario con un mal día',
    'Arx contained an intrusion on account {user} on its own, without waiting: the signals were unambiguous ({classes}).':
        'Arx contuvo por sí mismo, sin esperar, una intrusión en la cuenta {user}: las señales no dejaban duda ({classes}).',
    'To undo: arx unlock {user} (the account) · arx restore (quarantined files) · arx undo (blocks).':
        'Para deshacerlo: arx unlock {user} (la cuenta) · arx restore (ficheros en cuarentena) · arx undo (bloqueos).',
    'intrusion confirmed on {user}, but Arx already contained {n} in the last hour: waiting for you':
        'intrusión confirmada en {user}, pero Arx ya contuvo {n} en la última hora: espera tu decisión',
    'Arx decided on its own after {s} s without an answer: {what} → {done}':
        'Arx decidió por sí mismo tras {s} s sin respuesta: {what} → {done}',
    'Intrusion confirmed on account {user} ({classes}). Observe mode: nothing was done.':
        'Intrusión confirmada en la cuenta {user} ({classes}). Modo observación: no se hizo nada.',
    'access':
        'acceso',
    'execution':
        'ejecución',
    'persistence':
        'persistencia',
    'privilege escalation':
        'escalada de privilegios',
    'evasion':
        'evasión',
    'impact':
        'impacto',
    'a command that downloads code and runs it (or opens a channel out) was planted: {items}':
        'se plantó un comando que descarga código y lo ejecuta (o abre un canal hacia fuera): {items}',
    'process suspended ({n} pid): with clear signs of harm it stays suspended until someone decides (arx undo releases it)':
        'proceso suspendido ({n} pid): con señales claras de daño sigue suspendido hasta que alguien decida (arx undo lo suelta)',
    'someone resumed a held process: suspended again ({n} pid)':
        'alguien reanudó un proceso retenido: suspendido otra vez ({n} pid)',
    'intruder tool: {exe} (pid {v}, {who}): {why}':
        'herramienta de intruso: {exe} (pid {v}, {who}): {why}',
    'tunnels, scanners, brute forcers, privilege-escalation kits, credential stealers, implants and log wipers are what an intruder runs after getting in; no service and no normal account runs them on a server':
        'túneles, escáneres, fuerza bruta, kits de escalada, robo de credenciales, implantes y borrado de huellas es lo que ejecuta un intruso tras entrar; ningún servicio ni ninguna cuenta normal los ejecuta en un servidor',
    'session of {user}':
        'sesión de {user}',
    'service {unit} as {user}':
        'servicio {unit} como {user}',
    'run as {user}':
        'ejecutado como {user}',
    'an administrator ran it (an audit of their own server?): alert only. If it was not you, that account is compromised':
        'lo ejecutó una cuenta de administración (¿una auditoría de su propio servidor?): solo aviso. Si no fuiste tú, esa cuenta está comprometida',
    'suspend the tool and keep a copy of its program as evidence':
        'suspender la herramienta y guardar una copia de su programa como evidencia',
    'suspending stops it at once and is reversible; the copy keeps the evidence':
        'suspender la detiene al instante y es reversible; la copia conserva la evidencia',
    'log and alert (intruder tool run by an administrator, or with uses of its own)':
        'registrar y avisar (herramienta de intruso ejecutada por quien administra, o con usos legítimos)',
    'an administrator auditing their own server, or a program with legitimate uses: it is said, not stopped':
        'quien administra puede estar auditando su servidor, o es un programa con usos legítimos: se avisa, no se detiene',
    'alert only':
        'solo aviso',
    'it is {what} ({name})':
        'es {what} ({name})',
    'its command line is that of {what}':
        'su línea de órdenes es la de {what}',
    'a tunnel or proxy: a way in and out that goes around the firewall':
        'un túnel o proxy: una vía de entrada y salida que esquiva el cortafuegos',
    'a network scanner: looking for more victims from your server':
        'un escáner de red: busca más víctimas desde tu servidor',
    'a password brute forcer':
        'un programa de fuerza bruta de contraseñas',
    'a privilege-escalation kit: looking for a way to become root':
        'un kit de escalada de privilegios: busca cómo hacerse root',
    'a credential stealer':
        'un ladrón de credenciales',
    'a remote-access implant':
        'un implante de acceso remoto',
    'a log wiper: erasing the traces':
        'un borrador de registros: borra las huellas',
    '{n} process(es) of {exe} ended':
        '{n} proceso(s) de {exe} terminado(s)',
    '{exe} moved to quarantine (arx restore {q} puts it back)':
        '{exe} movido a la cuarentena (arx restore {q} lo devuelve)',
    'Attack story · account {user} ({priv}) · {n} points (threshold {t})':
        'Historia del ataque · cuenta {user} ({priv}) · {n} puntos (umbral {t})',
    ' · audit session {s}':
        ' · sesión de auditoría {s}',
    'attack story on account {user}: {tactics} ({n} points)':
        'historia de un ataque en la cuenta {user}: {tactics} ({n} puntos)',
    'each step of an intruder is a finding; together they are one story, judged whole':
        'cada paso de un intruso es un hallazgo; juntos son una historia, y se juzga entera',
    '  part of an attack story:':
        '  parte de la historia de un ataque:',
    'initial access':
        'acceso inicial',
    'stealth':
        'ocultación',
    'defense impairment':
        'debilitar la defensa',
    'credential access':
        'robo de credenciales',
    'discovery':
        'reconocimiento',
    'command and control':
        'mando y control',
    'exfiltration':
        'exfiltración',
    'normal account':
        'cuenta normal',
    'service account':
        'cuenta de servicio',
    'administrator account':
        'cuenta de administración',
    '↩ Unlock the account':
        '↩ Desbloquear la cuenta',
    'unlock the account {user}':
        'desbloquear la cuenta {user}',
    'The account {user} was not locked by Arx.':
        'Arx no tenía bloqueada la cuenta {user}.',
    '  account locks  {v}':
        '  bloqueo de cuentas  {v}',
    "yes, with --enforce (by the account's story)":
        'sí, con --enforce (por la historia de la cuenta)',
    '   An account is judged by what it does after logging in. An intrusion the rules confirm is contained\n   at once, with or without a model. The AI operator may also lock an account whose session\n   behaves like an intruder, within its autonomy levels. Never root, system accounts or the\n   last admin account; always with an Unlock button.':
        '   Una cuenta se juzga por lo que hace después de entrar. Una intrusión que confirman las reglas se contiene\n   en el acto, con o sin modelo. El operador IA también puede bloquear una cuenta cuya sesión\n   se comporta como un intruso, dentro de sus niveles de autonomía. Nunca root, las cuentas de sistema ni la\n   última cuenta de administración; siempre con un botón para desbloquear.',
    '🌘 Back to the shadow':
        '🌘 Volver a la sombra',
    'send the AI operator back to the shadow':
        'devolver el operador IA a la sombra',
    'The AI operator is back in the shadow: it records what it would do and does not act on what is ambiguous. It will not leave on its own again.':
        'El operador IA vuelve a la sombra: anota lo que haría y no actúa sobre lo ambiguo. Ya no saldrá solo de ella.',
    'The AI operator leaves the shadow: {why}. From now on it acts within its levels on what is ambiguous too (what is plainly an attack it already contained). To send it back:  arx ai shadow on':
        'El operador IA sale de la sombra: {why}. Desde ahora actúa dentro de sus niveles también sobre lo ambiguo (lo que es claramente un ataque ya lo contenía). Para devolverlo:  arx ai shadow on',
    '{p} % right in {n} cases you labeled':
        '{p} % de aciertos en {n} casos que etiquetaste',
    '{d} days without a single disagreement ({n} decisions, {a} you confirmed)':
        '{d} días sin un solo desacuerdo ({n} decisiones, {a} que confirmaste)',
    '{r} disagreements in {n} cases labeled since it left the shadow':
        '{r} desacuerdos en {n} casos etiquetados desde que salió de la sombra',
    'The AI operator goes back to the shadow on its own: {why}. It acts again on what is ambiguous only when its precision earns it again.':
        'El operador IA vuelve solo a la sombra: {why}. Volverá a actuar sobre lo ambiguo solo cuando su precisión lo gane otra vez.',
    '   Shadow mode for what is ambiguous: the AI operator records what it would do until its measured precision earns acting (what is plainly harm it decides from the start) (y/n)':
        '   Modo sombra para lo ambiguo: el operador IA anota lo que haría hasta que su precisión medida le permita actuar (lo que es claramente daño lo decide desde el principio) (s/n)',
    '{path} passes through a link that is not trusted, or is gone: not touched':
        '{path} pasa por un enlace que no es de fiar, o ya no está: no se toca',
    '{path} has other hard links (the same file under another name): not touched':
        '{path} tiene otros enlaces duros (el mismo fichero con otro nombre): no se toca',
    'auditd stopped writing its log: {msg}':
        'auditd dejó de escribir su registro: {msg}',
    "with the disk of its log full, auditd suspends logging: free space there so that authorship, canaries and "
    "denied reads are recorded again":
        "con el disco de su registro lleno, auditd suspende el registro: libera espacio ahí para que la autoría, "
        "los señuelos y las lecturas denegadas se vuelvan a registrar",
    'only {mb} MB left for the audit log ({path}): auditd is about to stop writing':
        'solo quedan {mb} MB para el registro de auditoría ({path}): auditd está a punto de dejar de escribir',
    'auditd suspends logging when its disk fills up: free space, or move its log':
        'auditd suspende el registro cuando su disco se llena: libera espacio o lleva su registro a otra parte',
    'a service ran a script it had just written or downloaded, from no package':
        'un servicio ejecutó un script que acababa de escribir o de bajar, de ningún paquete',
    '{unit} ran {script} with {exe}: written {s} s before and installed by no package (downloaded and run?)':
        '{unit} ejecutó {script} con {exe}: escrito {s} s antes y sin paquete que lo instalara (¿bajado y ejecutado?)',
    '{key} changed to {cur} (it was {was}): {what}':
        '{key} cambió a {cur} (era {was}): {what}',
    "weakening the kernel's own protections prepares an exploit or a root backdoor; to put it back:  sysctl -w {key}={was}":
        'debilitar las protecciones del propio núcleo prepara un exploit o una puerta trasera de root; para dejarlo como estaba:  sysctl -w {key}={was}',
    "deleting or emptying the system's logs is anti-forensic: someone is wiping traces":
        'borrar o vaciar los registros del sistema es antiforense: alguien está borrando huellas',
    ' — by {names} (pid {pids})':
        ' — lo hizo {names} (pid {pids})',
    'taking down the host firewall is how an intruder opens a way in or out; an administrator does it too, rarely without saying so':
        'tumbar el cortafuegos del host es como un intruso se abre camino de entrada o de salida; un administrador también lo hace, rara vez sin decirlo',
    'firewall chain {chain} is gone (it had {n} drop rule(s), policy {p})':
        'la cadena del cortafuegos {chain} ya no está (tenía {n} regla(s) de drop, política {p})',
    'firewall chain {chain} went from policy drop to {p}':
        'la cadena del cortafuegos {chain} pasó de política drop a {p}',
    'firewall chain {chain} was emptied ({n} rule(s) before, {d} of them drop)':
        'la cadena del cortafuegos {chain} se vació ({n} regla(s) antes, {d} de drop)',
    '{path} was deleted (no rotation left a copy)':
        '{path} se borró (ninguna rotación dejó copia)',
    '{n} drop/reject rule(s) removed from firewall chain {chain}':
        '{n} regla(s) de drop/reject quitadas de la cadena del cortafuegos {chain}',
    '{path} was emptied ({a} → {b} bytes, no rotation)':
        '{path} se vació ({a} → {b} bytes, sin rotación)',
    'with auditing off, nothing reaches auditd: authorship, canaries, SUID bits and denied reads go blind while everything looks normal':
        'con la auditoría apagada no llega nada a auditd: autoría, canarios, bits SUID y lecturas negadas quedan a ciegas mientras todo parece normal',
    'auditing was switched off in the kernel (auditctl -e 0) with auditd running: switched back on':
        'se apagó la auditoría del núcleo (auditctl -e 0) con auditd en marcha: vuelta a encender',
    'auditing was switched off in the kernel (auditctl -e 0) and could not be switched back on':
        'se apagó la auditoría del núcleo (auditctl -e 0) y no se pudo volver a encender',
    'put the rules back (iptables-restore / nft -f / ufw enable / firewall-cmd --reload); if it was you, it stays as a record':
        'vuelve a poner las reglas (iptables-restore / nft -f / ufw enable / firewall-cmd --reload); si fuiste tú, queda como registro',
    'put it back with the sysctl -w the alert shows; if it was you, accept it:  arx accept':
        'déjalo como estaba con el sysctl -w que muestra el aviso; si fuiste tú, acéptalo:  arx accept',
    'address space randomization (ASLR)':
        'la aleatorización del espacio de direcciones (ASLR)',
    'who can trace (read the memory of) other processes':
        'quién puede trazar (leer la memoria de) otros procesos',
    "following other users' links in shared directories":
        'seguir enlaces de otros usuarios en directorios compartidos',
    'hard links to files you do not own':
        'enlaces duros a ficheros que no son tuyos',
    'eBPF for unprivileged users':
        'eBPF para usuarios sin privilegios',
    'kernel addresses hidden from users':
        'direcciones del núcleo ocultas a los usuarios',
    'files in shared directories':
        'ficheros en directorios compartidos',
    'core dumps of setuid programs':
        'volcados de memoria de programas setuid',
    'the kernel log, only for root':
        'el registro del núcleo, solo para root',
    'performance counters for users':
        'contadores de rendimiento para usuarios',
    'FIFOs in shared directories':
        'FIFOs en directorios compartidos',
    'the program the kernel runs, as root, on every crash':
        'el programa que el núcleo ejecuta, como root, en cada fallo',
    'the program the kernel runs, as root, to load a module':
        'el programa que el núcleo ejecuta, como root, para cargar un módulo',
    '{ip} opened new connections faster than {n}/s':
        '{ip} abrió conexiones nuevas a más de {n}/s',
    '{ip} held more than {n} connections open at once':
        '{ip} mantuvo más de {n} conexiones abiertas a la vez',
    ': the kernel throttles it to {t} new connections per second (no more than {c} open) until {m} min after it stops':
        ': el núcleo la frena a {t} conexiones nuevas por segundo (no más de {c} abiertas) hasta {m} min después de que pare',
    'one source flooding the server: throttling only that source keeps everyone else served; whoever shares its address still gets in, slowly':
        'un solo origen inunda el servidor: frenar solo a ese origen deja servidos a todos los demás; quien comparte su dirección sigue entrando, despacio',
    '{ip} sent {r} web requests per second ({top}: {p} %, errors: {e} %)':
        '{ip} hizo {r} peticiones web por segundo ({top}: {p} %, errores: {e} %)',
    'the connection tracking table is almost full ({n} of {m}): the kernel starts dropping new connections':
        'la tabla de seguimiento de conexiones está casi llena ({n} de {m}): el núcleo empieza a tirar conexiones nuevas',
    'a flood of connections fills it; if it is real traffic, raise it:  sysctl -w net.netfilter.nf_conntrack_max={m2}':
        'una inundación de conexiones la llena; si es tráfico real, amplíala:  sysctl -w net.netfilter.nf_conntrack_max={m2}',
    'an HTTP flood hammers one page or keeps failing; throttling that source keeps the site up for everyone else':
        'una inundación HTTP machaca una página o no para de fallar; frenar a ese origen mantiene el sitio para todos los demás',
    'SYN flood with SYN cookies off: the kernel dropped {n} connection attempts since the last sweep, legitimate ones among them':
        'inundación SYN con las SYN cookies apagadas: el núcleo tiró {n} intentos de conexión desde el último barrido, legítimos entre ellos',
    'SYN cookies let the kernel answer a SYN flood without filling its queue; with them off, the flood shuts everyone out':
        'las SYN cookies dejan al núcleo contestar a una inundación SYN sin llenar su cola; apagadas, la inundación deja fuera a todos',
    'SYN flood: the kernel answered {n} SYN cookies since the last sweep and keeps serving':
        'inundación SYN: el núcleo contestó {n} SYN cookies desde el último barrido y sigue sirviendo',
    'spoofed sources cannot be throttled one by one; SYN cookies already absorb it':
        'los orígenes falsificados no se pueden frenar uno a uno; las SYN cookies ya la absorben',
    ' — not throttled: ':
        ' — sin frenar: ',
    'varied pages without errors look like a crawler or a proxy':
        'páginas variadas y sin errores parecen un rastreador o un proxy',
    'the kernel does not see a connection from that address (a forged header?)':
        'el núcleo no ve ninguna conexión desde esa dirección (¿una cabecera falsa?)',
    'throttle that source in the kernel (it keeps getting in, slowly; auto-expires)':
        'frenar ese origen en el núcleo (sigue entrando, despacio; caduca sola)',
    'throttling one source keeps everyone else served and cuts nobody off':
        'frenar un origen deja servidos a todos los demás y no corta a nadie',
    'IP {ip} throttled in the kernel: a few new connections per second, the rest of the server untouched (auto-expires; arx unblock {ip} lifts it now)':
        'IP {ip} frenada en el núcleo: unas pocas conexiones nuevas por segundo, el resto del servidor intacto (caduca sola; arx unblock {ip} la suelta ya)',
    'SYN cookies turned on (net.ipv4.tcp_syncookies=1); to turn them off again:  sysctl -w net.ipv4.tcp_syncookies=0':
        'SYN cookies encendidas (net.ipv4.tcp_syncookies=1); para apagarlas otra vez:  sysctl -w net.ipv4.tcp_syncookies=0',
    'invalid IP ({ip}): not throttled':
        'IP no válida ({ip}): sin frenar',
    'could not turn SYN cookies on ({e})':
        'no se pudo encender las SYN cookies ({e})',
    'account {uid} (no administration) tried to run a file from a writable place ({zone})':
        'la cuenta {uid} (sin administración) intentó ejecutar un fichero de un sitio escribible ({zone})',
    'account {name}':
        'la cuenta {name}',
    'only for this account (one without administration)':
        'solo para esta cuenta (una sin administración)',
    'No account called {u}.':
        'No hay ninguna cuenta llamada {u}.',
    '  7 days: {usd} USD{plus}':
        '  7 días: {usd} USD{plus}',
    'no price: tokens only':
        'sin precio: solo tokens',
    '    {name}  {c} queries · {i}/{o} tokens · {usd} USD · {src}':
        '    {name}  {c} consultas · {i}/{o} tokens · {usd} USD · {src}',
    'your price (ai.prices)':
        'tu precio (ai.prices)',
    'price measured on {d}':
        'precio medido el {d}',
    ' (at least: a model without a price)':
        ' (como mínimo: un modelo sin precio)',
    '{n} file(s) brought back from the version {v}':
        'volvieron {n} fichero(s) desde la versión {v}',
    'no snapshot filesystem and copies are off':
        'ni sistema de ficheros con instantáneas ni copias activadas',
    '; {m} without a version from before the attack (written within the last hour, or out of budget)':
        '; {m} sin versión de antes del ataque (escritos en la última hora, o fuera del presupuesto)',
    '; what was encrypted is kept, out of sight, in {d}':
        '; lo cifrado se guarda, fuera de la vista, en {d}',
    'no mount found':
        'no se encontró su montaje',
    'no backend':
        'sin manera de guardar versiones',
    'nothing fits the copies budget ({gb} GB)':
        'nada cabe en el presupuesto de copias ({gb} GB)',
    '{n} file(s) left out (budget, size or count)':
        '{n} fichero(s) fuera (presupuesto, tamaño o número)',
    "{n} folder(s) not walked (too many or unreadable): what is inside them is not in this version":
        "{n} carpeta(s) sin recorrer (demasiadas o ilegibles): lo que tienen dentro no está en esta versión",
    'the encryptor is still running: contain it first (arx authorize) or stop it':
        'el cifrador sigue en marcha: contenlo primero (arx authorize) o páralo',
    'this incident has no list of files to bring back':
        'este incidente no tiene lista de ficheros que devolver',
    'nothing could be brought back ({m} file(s) without a version from before the attack)':
        'nada se pudo devolver ({m} fichero(s) sin versión de antes del ataque)',
    'the thin pool is {p} % full: no snapshot (it would fill it)':
        'el pool fino está al {p} %: sin instantánea (lo llenaría)',
    'versions of {root} for ransomware recovery: {err}':
        'versiones de {root} para recuperar tras un ransomware: {err}',
    'without a recent version, what an encryptor reaches before it is frozen is lost':
        'sin una versión reciente, lo que un cifrador alcanza antes de que se le congele se pierde',
    '♻ Recover the files':
        '♻ Recuperar los ficheros',
    'No ransomware incident with id {target}.':
        'No hay ningún incidente de ransomware con id {target}.',
    'Versions kept for ransomware recovery (24 hourly, one a day for 7 days):':
        'Versiones guardadas para recuperar tras un ransomware (24 horarias, una al día durante 7 días):',
    '\nAfter a ransomware alert:  arx recover <id>':
        '\nTras un aviso de ransomware:  arx recover <id>',
    '    not brought back: {p}':
        '    no volvió: {p}',
    'bring back what ransomware encrypted, from the last version before it (no id: the versions kept)':
        'devolver lo que cifró un ransomware, desde la última versión de antes (sin id: las versiones guardadas)',
    'ransomware incident id':
        'id del incidente de ransomware',
    'No data roots on this server.':
        'No hay raíces de datos en este servidor.',
    '  {root}  {kind} · {n} version(s) · last {last} UTC{err}':
        '  {root}  {kind} · {n} versión(es) · la última {last} UTC{err}',
    ' · ⚠ {e}':
        ' · ⚠ {e}',
    '✓ Self-protection off. Arx can be stopped like any service; it still reports who stops it.':
        '✓ Autoprotección apagada. Arx se puede parar como cualquier servicio; sigue avisando de quién lo para.',
    "⚠ The gate is in prevent mode in the configuration, but its state could not be updated (another Arx process holds it): the avalanche mark stays. Run  arx gate prevent  again in a moment.":
        "⚠ El gate queda en modo prevent en la configuración, pero su estado no se pudo poner al día (lo tiene otro proceso de Arx): la marca de la avalancha sigue. Repite  arx gate prevent  en un momento.",
    "⚠ gate: its state could not be written (another Arx process holds it)":
        "⚠ gate: su estado no se pudo escribir (lo tiene otro proceso de Arx)",
    "  configuration  the gate enforces what an account vouched; config.json says otherwise in {keys} (the guardian and the commands read the disk): vouch it with  sudo arx protect adopt  or put it back":
        "  configuración  el gate hace cumplir lo que avaló una cuenta; config.json dice otra cosa en {keys} (el guardián y las órdenes leen el disco): aválalo con  sudo arx protect adopt  o déjalo como estaba",
    "⚠ Arx's gate does not answer and this process never had what it vouched: it goes on with the configuration without what loosens":
        "⚠ el gate de Arx no contesta y este proceso nunca tuvo lo que avaló: sigue con la configuración sin lo que afloja",
    "  window with an account: Arx's gate is still taking the secrets of the accounts' codes ({state}, {s} s so far):  sudo arx protect status  says when":
        "  ventana con una cuenta: el gate de Arx aún está tomando los secretos de los códigos de las cuentas ({state}, {s} s hasta ahora):  sudo arx protect status  dice cuándo",
    "  code secrets   guarded in the kernel for the previous gate, and Arx's guard, the one that hands them over, is not running:  {cmd}  (meanwhile no account code can be checked)":
        "  secretos TOTP   guardados en el núcleo para el gate anterior, y el guardián de Arx, que es quien los pasa, no está en marcha:  {cmd}  (mientras, no se puede comprobar el código de ninguna cuenta)",
    "  window with an account: not yet: Arx's guard is not running, and it is the one that hands the gate the secrets of the codes:  {cmd}":
        "  ventana con una cuenta: aún no: el guardián de Arx no está en marcha, y es quien pasa al gate los secretos de los códigos:  {cmd}",
    "the gate waits for the set that guards the accounts' code secrets and Arx's guard, the one that hands it over, is not running: no account code can be checked":
        "el gate espera el conjunto que guarda los secretos de los códigos de las cuentas y el guardián de Arx, que es quien lo pasa, no está en marcha: no se puede comprobar el código de ninguna cuenta",
    "  window with an account: not yet: Arx's gate does not have the accounts: finish  sudo arx setup  (it hands them over at the end) or restart the machine (the gate takes them when it starts)":
        "  ventana con una cuenta: aún no: el gate de Arx no tiene las cuentas: termina  sudo arx setup  (se las entrega al final) o reinicia el equipo (el gate las toma al arrancar)",
    "  Arx's gate has not sealed yet what was just written to the accounts: it is not restarted now (it takes the new mode within 15 s; a new backend, the next time it starts).":
        "  el gate de Arx aún no ha sellado lo que se acaba de escribir de las cuentas: no se reinicia ahora (toma el modo nuevo en 15 s; un backend nuevo, la próxima vez que arranque).",
    "⚠ Arx did not write config.json: this command was about to save the configuration in force instead of the file. Nothing changed. Please report it (arx doctor shows the version).":
        "⚠ Arx no escribió config.json: esta orden iba a guardar la configuración en vigor en vez del fichero. No cambió nada. Avísalo, por favor (arx doctor enseña la versión).",
    "⚠ config.json has the key {k}, which Arx keeps for itself: it is ignored":
        "⚠ config.json tiene la clave {k}, que Arx se reserva: se ignora",
    "⚠ Arx cannot check its configuration yet (its gate does not vouch it): alerts wait and go out once it does; a fixed notice goes by the channels config.json names":
        "⚠ Arx aún no puede comprobar su configuración (su gate no la avala): los avisos esperan y salen cuando la avale; por los canales que dice config.json sale un aviso fijo",
    "⚠ Arx cannot check its configuration: look at  sudo arx doctor":
        "⚠ Arx no puede comprobar su configuración: mira  sudo arx doctor",
    "✓ Arx can check its configuration again: what waited goes out now":
        "✓ Arx vuelve a poder comprobar su configuración: lo que esperaba sale ahora",
    "✓ Arx can check its configuration again":
        "✓ Arx vuelve a poder comprobar su configuración",
    "Arx's gate cannot vouch the configuration yet: the alerts wait and go out once it does; meanwhile only a fixed notice goes by the channels config.json names":
        "el gate de Arx aún no puede avalar la configuración: los avisos esperan y salen cuando la avale; mientras, solo sale un aviso fijo por los canales que dice config.json",
    "look at  sudo arx protect status  and  journalctl -u arx-gate":
        "mira  sudo arx protect status  y  journalctl -u arx-gate",
    "  Arx's gate already holds active an account that accounts.json still shows pending (its code was checked; the command that activated it did not finish): the file is brought up to date and the gate is restarted.":
        "  el gate de Arx ya tiene activa una cuenta que accounts.json aún dice pendiente (su código se comprobó; la orden que la activaba no terminó): se pone al día el fichero y se reinicia el gate.",
    'off (arx protect on)':
        'apagada (arx protect on)',
    'self-protection: nobody, not even root, stops, kills or traces Arx without the word':
        'autoprotección: nadie, ni root, para, mata ni traza a Arx sin la palabra',
    'what protects Arx now':
        'qué protege a Arx ahora',
    'turn it on (hardening: no word)':
        'encenderla (endurecer: sin palabra)',
    'open it for a while, to stop or restart Arx (asks for your word)':
        'abrirla un rato, para parar o reiniciar Arx (pide tu palabra)',
    'close the window now':
        'cerrar la ventana ya',
    '▸ Arx: self-protection':
        '▸ Arx: autoprotección',
    '  state          {v}':
        '  estado         {v}',
    '  systemctl stop {v}':
        '  systemctl stop {v}',
    '  kernel         {v}':
        '  núcleo         {v}',
    '✓ Open for {m} min: you can stop or restart Arx now (systemctl stop|restart arx). It closes by itself; to close it now:  arx protect lock':
        '✓ Abierta {m} min: ya puedes parar o reiniciar Arx (systemctl stop|restart arx). Se cierra sola; para cerrarla ya:  arx protect lock',
    'the systemd drop-in that stops `systemctl stop arx` was removed without the word: {v}':
        'alguien quitó sin la palabra el drop-in de systemd que niega `systemctl stop arx`: {v}',
    "only a window opened with your word removes it (arx protect unlock)":
        "solo lo quita una ventana abierta con tu palabra (arx protect unlock)",
    '  window         open until {t} UTC':
        '  ventana        abierta hasta las {t} UTC',
    '✓ Self-protection on: systemctl stop/restart arx is refused, the guard only leaves on a shutdown, an Arx update or your word, and where the kernel allows it nobody outside Arx can kill or trace it.':
        '✓ Autoprotección encendida: systemctl stop/restart arx se niega, el guardián solo se va con un apagado, una actualización de Arx o tu palabra, y donde el núcleo lo permite nadie fuera de Arx puede matarlo ni trazarlo.',
    '⚠ Self-protection on, but the systemd drop-in could not be written.':
        '⚠ Autoprotección encendida, pero no se pudo escribir el drop-in de systemd.',
    '✓ Window closed.':
        '✓ Ventana cerrada.',
    'The gate did not answer.':
        'El gate no contestó.',
    'The gate did not open the window (is arx-gate running?).':
        'El gate no abrió la ventana (¿está arx-gate en marcha?).',
    '▸ gate: self-protection in the kernel (bpf-lsm): nobody outside Arx can kill or trace it':
        '▸ gate: autoprotección en el núcleo (bpf-lsm): nadie fuera de Arx puede matarlo ni trazarlo',
    "nobody legitimate kills or traces the guard without the word":
        "nadie legítimo mata ni traza al guardián sin la palabra",
    '⚠ gate: self-protection could not load ({e})':
        '⚠ gate: la autoprotección no pudo cargarse ({e})',
    'someone tried to stop Arx without the authorization word (SIGTERM from systemd: systemctl stop or kill): Arx keeps guarding':
        'alguien intentó parar Arx sin la palabra de autorización (SIGTERM de systemd: systemctl stop o kill): Arx sigue de guardia',
    'stopping the guard is what an intruder does first; to stop it on purpose: arx protect unlock (with your word)':
        'parar al guardián es lo primero que hace un intruso; para pararlo a propósito: arx protect unlock (con tu palabra)',
    "a wrong authorization word to unlock Arx's self-protection (from {comm})":
        'una palabra de autorización equivocada para abrir la autoprotección de Arx (desde {comm})',
    'someone is trying to stop Arx':
        'alguien intenta parar Arx',
    "Arx: {path} waits for Arx's gate to say which limits an account accepted; it is judged then":
        "Arx: {path} espera a que el gate de Arx diga qué topes aceptó una cuenta; se juzga entonces",
    'refused (drop-in)':
        'se niega (drop-in)',
    'allowed':
        'permitido',
    'bpf-lsm: nobody outside Arx can kill or trace it':
        'bpf-lsm: nadie fuera de Arx puede matarlo ni trazarlo',
    'put back':
        'repuesto',
    'could not be put back':
        'no se pudo reponer',
    "Arx's self-protection opened with your word until {t} UTC":
        'autoprotección de Arx abierta con tu palabra hasta las {t} UTC',
    'the gate is not running':
        'el gate no está en marcha',
    "this kernel's BTF lacks what self-protection needs":
        'al BTF de este núcleo le falta lo que necesita la autoprotección',
    "Arx's self-protection is on: open it first with your word (arx protect unlock, or arx protect off), then uninstall.":
        'La autoprotección de Arx está encendida: ábrela primero con tu palabra (arx protect unlock, o arx protect off) y luego desinstala.',
    "you opened Arx's self-protection with your word":
        'abriste la autoprotección de Arx con tu palabra',
    'trace Arx':
        'trazar a Arx',
    'send signal {s} to Arx':
        'mandar la señal {s} a Arx',
    "mount something over Arx's cgroup tree":
        "montar algo encima del árbol de cgroups de Arx",
    "Arx reads its cgroup tree from its root; nothing legitimate is mounted over it":
        "Arx lee su árbol de cgroups desde la raíz; nada legítimo se monta encima",
    'freeze, kill or limit Arx through its cgroup':
        'congelar, matar o limitar a Arx por su cgroup',
    'the kernel stopped {comm} (pid {pid}, uid {uid}) when it tried to {what} ({n} time(s))':
        'el núcleo frenó a {comm} (pid {pid}, uid {uid}) cuando intentó {what} ({n} vez/veces)',
    '{cve} in {pkg} {ver}':
        '{cve} en {pkg} {ver}',
    '{src} updated but {svc} stopped answering: {back}':
        '{src} actualizado, pero {svc} dejó de responder: {back}',
    'no previous version to go back to':
        'no hay versión anterior a la que volver',
    'back to the previous version':
        'de vuelta a la versión anterior',
    'could not go back ({e})':
        'no se pudo volver atrás ({e})',
    '▸ Arx: known vulnerabilities · {eco} · {when} UTC':
        '▸ Arx: vulnerabilidades conocidas · {eco} · {when} UTC',
    '  {n} in installed packages · exploited in the wild (KEV): {k} · on something listening: {e} · with a fix installable now: {i}':
        '  {n} en paquetes instalados · explotadas de verdad (KEV): {k} · en algo que escucha: {e} · con arreglo instalable ya: {i}',
    'OSV does not cover this system yet ({id} {v})':
        'OSV aún no cubre este sistema ({id} {v})',
    'no installable fix in your repositories yet: nothing to do':
        'todavía no hay un arreglo instalable en tus repositorios: nada que hacer',
    "a kernel update needs a reboot: Arx never does that on its own; run your distribution's update and reboot when it suits you":
        'actualizar el kernel pide reiniciar: Arx nunca lo hace solo; lanza la actualización de tu distribución y reinicia cuando te venga bien',
    'the package manager refused the update ({e}): nothing changed':
        'el gestor de paquetes rechazó la actualización ({e}): nada cambió',
    '{src} updated ({a} → {b}); what it served still answers':
        '{src} actualizado ({a} → {b}); lo que servía sigue respondiendo',
    'known vulnerabilities in what is installed here: exploited, exposed, fixed':
        'vulnerabilidades conocidas en lo instalado aquí: explotadas, expuestas, arregladas',
    'the report (the default)':
        'el informe (lo que hace sin más)',
    'check every day (downloads public lists; sends nothing about this server)':
        'comprobar cada día (descarga listas públicas; no envía nada de este servidor)',
    'stop checking (asks for your word)':
        'dejar de comprobar (pide tu palabra)',
    'check now':
        'comprobar ahora',
    '✓ Vulnerability checks off.':
        '✓ Comprobación de vulnerabilidades apagada.',
    '⚠ {why}':
        '⚠ {why}',
    '→ {f} (installable)':
        '→ {f} (instalable)',
    "\nWhat has a fix: your distribution's update (apt upgrade / dnf upgrade); Arx offers it as an action when it is exploited and exposed.":
        '\nLo que tiene arreglo: la actualización de tu distribución (apt upgrade / dnf upgrade); Arx la ofrece como acción cuando está explotada y expuesta.',
    ' · fixed in {f}, installable now':
        ' · arreglada en {f}, instalable ya',
    'the update could not run ({e})':
        'la actualización no pudo ejecutarse ({e})',
    'Downloading the public lists (OSV for your distribution, CISA KEV, EPSS); nothing about this server is sent…':
        'Descargando las listas públicas (OSV de tu distribución, CISA KEV, EPSS); no se envía nada de este servidor…',
    'No check yet. To check every day:  arx vulns on':
        'Aún no hay comprobación. Para comprobar cada día:  arx vulns on',
    'The first check has not finished yet; or run it now:  arx vulns update':
        'La primera comprobación aún no terminó; o lánzala ya:  arx vulns update',
    '→ {f} (not yet in your repositories)':
        '→ {f} (aún no en tus repositorios)',
    'no fix yet':
        'sin arreglo aún',
    ' · EPSS {p} %':
        ' · EPSS {p} %',
    ' · fixed in {f}, not yet in your repositories':
        ' · arreglada en {f}, aún no está en tus repositorios',
    ' · no fix published yet':
        ' · sin arreglo publicado aún',
    'a vulnerability that is being exploited, on something that listens on the network, is how servers get taken':
        'una vulnerabilidad que se está explotando, en algo que escucha en la red, es como se toman los servidores',
    'a likely-to-be-exploited vulnerability on something that listens on the network':
        'una vulnerabilidad con probabilidad de explotarse en algo que escucha en la red',
    ' · exposed: {svc}':
        ' · expuesta: {svc}',
    ' · exploited in the wild (CISA KEV)':
        ' · explotada de verdad (CISA KEV)',
    'log and alert (no installable fix yet)':
        'registrar y avisar (aún sin arreglo instalable)',
    'without a fix in your repositories, what helps is knowing it and limiting who reaches it':
        'sin un arreglo en tus repositorios, lo que ayuda es saberlo y limitar quién llega a ello',
    "update the package from your distribution's repository, check the service and go back if it fails":
        'actualizar el paquete desde el repositorio de tu distribución, comprobar el servicio y volver atrás si falla',
    'updating changes a system package: your word':
        'actualizar cambia un paquete del sistema: tu palabra',
    '→ {f} (only with Ubuntu Pro)':
        '→ {f} (solo con Ubuntu Pro)',
    "\n{n} security update(s) already waiting in your distribution's repository ({names}): apply them with your usual update (apt upgrade / dnf upgrade --security), or turn on automatic security updates (unattended-upgrades / dnf-automatic).":
        '\n{n} actualización(es) de seguridad ya esperando en el repositorio de tu distribución ({names}): aplícalas con tu actualización de siempre (apt upgrade / dnf upgrade --security), o activa las actualizaciones automáticas de seguridad (unattended-upgrades / dnf-automatic).',
    "{unit}: hardening removed and restarted":
        "{unit}: endurecimiento quitado y reiniciado",
    "updates now apply every day ({t})":
        "las actualizaciones se aplican ahora cada día ({t})",
    "automatic security updates off again (Arx's setting removed)":
        "actualizaciones automáticas de seguridad otra vez apagadas (quitado el ajuste de Arx)",
    "automatic updates off again ({t})":
        "actualizaciones automáticas otra vez apagadas ({t})",
    "{unit} did not come back healthy with the hardening: undone, and restarted as before":
        "{unit} no volvió sano con el endurecimiento: deshecho y reiniciado como estaba",
    "no AI provider configured (arx setup)":
        "no hay ningún proveedor de IA configurado (arx setup)",
    "{id} is not a proposal that applies here now":
        "{id} no es una propuesta que se aplique aquí ahora",
    "{id} was not applied by Arx":
        "{id} no lo aplicó Arx",
    "security updates now apply every day (unattended-upgrades)":
        "las actualizaciones de seguridad se aplican ahora cada día (unattended-upgrades)",
    "could not install dnf-automatic":
        "no se pudo instalar dnf-automatic",
    "not a unit name":
        "no es un nombre de unidad",
    "could not write {p}":
        "no se pudo escribir {p}",
    "{unit} hardened and healthy (active, still listening on {p})":
        "{unit} endurecido y sano (activo, sigue escuchando en {p})",
    "apply security updates automatically":
        "aplicar las actualizaciones de seguridad automáticamente",
    "make the private key {p} readable by its owner only":
        "dejar la clave privada {p} legible solo por su dueño",
    "harden the systemd unit of {unit} (kernel, cgroups and SUID protections; no file access change)":
        "endurecer la unidad systemd de {unit} (protecciones de núcleo, cgroups y SUID; sin cambiar el acceso a ficheros)",
    "the model did not answer ({e})":
        "el modelo no respondió ({e})",
    "could not enable the dnf-automatic timer":
        "no se pudo activar el temporizador de dnf-automatic",
    "update {pkg} to {f} from your distribution's repository":
        "actualizar {pkg} a {f} desde el repositorio de tu distribución",
    "permissions put back":
        "permisos restaurados",
    "could not install unattended-upgrades":
        "no se pudo instalar unattended-upgrades",
    "a git repository inside the web root: its history and secrets may be downloadable ({p})":
        "un repositorio git dentro de la raíz web: su historial y sus secretos podrían descargarse ({p})",
    "a private key readable by others ({mode}): {p}":
        "una clave privada legible por otros ({mode}): {p}",
    "could not put the permissions back ({e})":
        "no se pudo restaurar los permisos ({e})",
    "a secret-looking file inside the web root: {p}":
        "un fichero con pinta de secreto dentro de la raíz web: {p}",
    "{p} is now 0600":
        "{p} es ahora 0600",
    "unknown proposal":
        "propuesta desconocida",
    "could not change {p} ({e})":
        "no se pudo cambiar {p} ({e})",
    "\n9) Known vulnerabilities  (public lists: OSV for your distribution, CISA KEV, EPSS; nothing about this server is sent to them)":
        "\n9) Vulnerabilidades conocidas  (listas públicas: OSV de tu distribución, CISA KEV, EPSS; no se les envía nada de este servidor)",
    "\n▸ Security review of this server":
        "\n▸ Revisión de seguridad de este servidor",
    "\nThe first vulnerability check runs with the guard within the hour; or now:  arx vulns update":
        "\nLa primera comprobación de vulnerabilidades la hace el guardián antes de una hora; o ahora:  arx vulns update",
    "   Check every day what is installed here? (y/n)":
        "   ¿Comprobar cada día lo que hay instalado aquí? (s/n)",
    "   ⚠ The review could not finish ({e}). Repeat it with:  arx vulns review":
        "   ⚠ La revisión no pudo terminar ({e}). Repítela con:  arx vulns review",
    "   Security review of this server with your model now? It reads the vulnerabilities, what is exposed and what leaks, and proposes fixes; it changes nothing (y/n)":
        "   ¿Revisión de seguridad de este servidor con tu modelo ahora? Lee las vulnerabilidades, lo expuesto y lo que se filtra, y propone arreglos; no cambia nada (s/n)",
    "Asking your model for a security review of this server (a summary of verified facts, {anon})…":
        "Pidiendo a tu modelo una revisión de seguridad de este servidor (un resumen de hechos comprobados, {anon})…",
    "\n▸ Security review · {model}":
        "\n▸ Revisión de seguridad · {model}",
    "\nNothing was changed. Each proposal is tested, applied and checked, and undone if it fails; it asks for your word.":
        "\nNo se ha cambiado nada. Cada propuesta se prueba, se aplica y se comprueba, y se deshace si falla; pide tu palabra.",
    "Checking known vulnerabilities first (public lists; nothing about this server is sent)…":
        "Primero, las vulnerabilidades conocidas (listas públicas; no se envía nada de este servidor)…",
    "a security review of this server with your AI model":
        "una revisión de seguridad de este servidor con tu modelo de IA",
    "apply a proposal of the review (asks for your word)":
        "aplicar una propuesta de la revisión (pide tu palabra)",
    "undo a proposal Arx applied (asks for your word)":
        "deshacer una propuesta que aplicó Arx (pide tu palabra)",
    "     → {title}:  arx vulns apply {id}":
        "     → {title}:  arx vulns apply {id}",
    "anonymized":
        "anonimizado",
    "not anonymized; to anonymize: ai.anonymize":
        "sin anonimizar; para anonimizar: ai.anonymize",
    "Nothing changed since the last review ({when} UTC); this is it. To ask again:  arx vulns review --new":
        "Nada cambió desde la última revisión ({when} UTC); es esta. Para pedir otra:  arx vulns review --new",
    "ask the model again even if nothing changed":
        "preguntar otra vez al modelo aunque nada haya cambiado",
    "  … the model is still thinking ({s} s)":
        "  … el modelo sigue pensando ({s} s)",
    "\n  Also applicable here (Arx's own checks):":
        "\n  También aplicable aquí (comprobaciones de Arx):",
    "days to count (default 7; 30 with --public)":
        "días a contar (por defecto 7; 30 con --public)",
    "what Arx did here, to show in public: numbers and ATT&CK ids only (arx.public/1)":
        "lo que Arx hizo aquí, para enseñarlo en público: solo números e ids de ATT&CK (arx.public/1)",
    "write it as a static page (no JavaScript, strict CSP)":
        "escribirlo como una página estática (sin JavaScript, CSP estricta)",
    "a summary from another server: checked in full before it is drawn":
        "un resumen de otro servidor: se comprueba entero antes de pintarlo",
    "the page heading (default: Arx on a server exposed to the internet)":
        "el título de la página (por defecto: Arx en un servidor expuesto a internet)",
    "✓ Page written: {p} ({n} KB; no JavaScript, strict CSP)":
        "✓ Página escrita: {p} ({n} KB; sin JavaScript, CSP estricta)",
    "attacks and anomalies seen":
        "ataques y anomalías vistos",
    "high or critical":
        "altos o críticos",
    "attacking sources blocked":
        "orígenes atacantes bloqueados",
    "intrusions contained":
        "intrusiones contenidas",
    "actions taken on its own":
        "acciones tomadas por su cuenta",
    "Arx on a server exposed to the internet":
        "Arx en un servidor expuesto a internet",
    "{d} day(s) watched · Arx {v} · updated {g}":
        "{d} día(s) de vigilancia · Arx {v} · actualizado {g}",
    "Day by day":
        "Día a día",
    "Day":
        "Día",
    "Seen":
        "Vistos",
    "Critical":
        "Críticos",
    "High":
        "Altos",
    "Blocked":
        "Bloqueados",
    "Contained":
        "Contenidas",
    "Techniques seen (MITRE ATT&CK)":
        "Técnicas vistas (MITRE ATT&CK)",
    "Only numbers: no addresses, accounts, paths or text written by an attacker leave the server.":
        "Solo números: del servidor no sale ninguna dirección, cuenta, ruta ni texto escrito por un atacante.",
    "What Arx detects, measured with Atomic Red Team":
        "Lo que Arx detecta, medido con Atomic Red Team",
    "⚠ Not published: {path} is not a valid Arx public summary ({why})":
        "⚠ No publicado: {path} no es un resumen público de Arx válido ({why})",
    "Technique":
        "Técnica",
    "Times":
        "Veces",
    "None yet that a finding proves by itself.":
        "Aún ninguna que un hallazgo demuestre por sí mismo.",
    "bring back the files the encryptor touched":
        "devolver los ficheros que tocó el cifrador",
    "Arx's self-protection still holds the word from when it started: use the previous word once and it takes the new one. Nothing changed.":
        "La autoprotección de Arx sigue con la palabra de cuando arrancó: usa la anterior una vez y adoptará la nueva. No se ha cambiado nada.",
    "the new authorization word was used to unlock Arx's self-protection, which still holds the word from when it started":
        "se usó la palabra nueva para abrir la autoprotección de Arx, que aún tiene la de cuando arrancó",
    "use the previous word once: Arx then takes the new one":
        "usa la anterior una vez: Arx adopta entonces la nueva",
    "Arx's configuration says self-protection off, without the word: it stays on":
        "la configuración de Arx dice autoprotección apagada, sin la palabra: sigue puesta",
    "self-protection changes only with your word; on purpose: arx protect off (with your word)":
        "la autoprotección solo cambia con tu palabra; a propósito: arx protect off (con tu palabra)",
    "journald no longer keeps the logs on disk (Storage={v}, it was {b})":
        "journald ya no guarda los registros en disco (Storage={v}, antes {b})",
    "with the journal only in memory, a reboot erases the traces: it is how an intruder hides":
        "con el diario solo en memoria, un reinicio borra las huellas: así se esconde un intruso",
    "the system journal {path} was deleted (journald did not rotate it)":
        "se borró el diario del sistema {path} (journald no lo rotó)",
    "{n} of {m} archived journal files in {path} were deleted at once (journald only prunes the oldest)":
        "se borraron de golpe {n} de {m} ficheros archivados del diario en {path} (journald solo poda los más viejos)",
    "the decoy channel carries addresses and hashes only":
        "el canal de los señuelos solo trae direcciones y hashes",
    "more indicators than the decoy channel allows":
        "más indicadores de los que admite el canal de los señuelos",
    "decoy key revoked by ASL":
        "llave de los señuelos retirada por ASL",
    "the decoy channel carries single addresses, not networks: {net}":
        "el canal de los señuelos trae direcciones sueltas, no redes: {net}",
    "the decoy channel is not open yet":
        "el canal de los señuelos aún no está abierto",
    "  decoys         package {serial}  ·  last check {v}":
        "  señuelos       paquete {serial}  ·  última comprobación {v}",
    "decoy channel package rejected: {why}":
        "paquete del canal de los señuelos rechazado: {why}",
    "decoy channel: {n} vaccine(s) applied ({ids})":
        "canal de los señuelos: {n} vacuna(s) aplicada(s) ({ids})",
    " (decoys, until {t})":
        " (señuelos, hasta {t})",
    "{n} file(s) it left in shared places moved to quarantine: {paths}":
        "{n} fichero(s) que dejó en sitios compartidos, a la cuarentena: {paths}",
    "its crontab ({p}) moved to quarantine":
        "su crontab ({p}), a la cuarentena",
    "{n} at job(s) moved to quarantine":
        "{n} trabajo(s) at, a la cuarentena",
    "its user services no longer run without a session (linger off)":
        "sus servicios de usuario ya no corren sin sesión (linger apagado)",
    "channel to {ip}:{port} cut (it spoke with it; {d} days, arx undo lifts it)":
        "canal a {ip}:{port} cortado (habló con él; {d} días, arx undo lo levanta)",
    "the channel to {ip}:{port} is STILL OPEN (no usable nftables)":
        "el canal a {ip}:{port} SIGUE ABIERTO (sin nftables utilizable)",
    "could not cut {ip}:{port} ({e})":
        "no se pudo cortar {ip}:{port} ({e})",
    "C2 of the intrusion on {user}: {ip}:{port}":
        "C2 de la intrusión en {user}: {ip}:{port}",
    # rc7: lo bloqueado sin plazo por una intrusión, y sus decisiones
    "  decisions      {n} block(s) with no time limit wait for you   ⚠ arx blocks":
        "  decisiones     {n} bloqueo(s) sin plazo esperan tu decisión   ⚠ arx blocks",
    "waiting for you":
        "te esperan",
    "kept":
        "mantenido",
    "permanent":
        "permanente",
    "Blocked with no time limit (an intrusion's command-and-control server and origin):":
        "Bloqueado sin plazo (el servidor de control y el origen de una intrusión):",
    "\nDecide by id, IP, IP:port or a whole intrusion (intrusion:<account>):\n  arx blocks keep <ref>        keep it blocked with no time limit (no more reminders)\n  arx blocks permanent <ref>   permanent: it comes back even if the block registry is lost\n  arx blocks lift <ref>        lift it (asks for your word)":
        "\nDecide por id, IP, IP:puerto o una intrusión entera (intrusion:<cuenta>):\n  arx blocks keep <ref>        mantenerlo bloqueado sin plazo (sin más recordatorios)\n  arx blocks permanent <ref>   permanente: vuelve aunque se pierda el registro de bloqueos\n  arx blocks lift <ref>        levantarlo (pide tu palabra)",
    "Say which one:  arx blocks  lists them":
        "Di cuál:  arx blocks  los lista",
    "Wrong word. Nothing was lifted.":
        "Palabra incorrecta. No se levantó nada.",
    "what an intrusion left blocked with no time limit: keep it, make it permanent or lift it":
        "lo que una intrusión dejó bloqueado sin plazo: mantenerlo, hacerlo permanente o levantarlo",
    "id, IP, IP:port or intrusion:<account> (see arx blocks)":
        "id, IP, IP:puerto o intrusion:<cuenta> (ver arx blocks)",
    "Nothing is blocked with no time limit.":
        "No hay nada bloqueado sin plazo.",
    "  {id}  {state:<16} {group}  {detail}  ·  since {since}":
        "  {id}  {state:<16} {group}  {detail}  ·  desde {since}",
    "⏸ Keep it blocked":
        "⏸ Mantener el bloqueo",
    "🔒 Make it permanent":
        "🔒 Hacerlo permanente",
    "↩ Lift the block":
        "↩ Levantar el bloqueo",
    "keep {ref} blocked with no time limit":
        "mantener {ref} bloqueado sin plazo",
    "make the blocks of {ref} permanent":
        "hacer permanentes los bloqueos de {ref}",
    "lift the blocks of {ref}":
        "levantar los bloqueos de {ref}",
    "channel to {ip}:{port} cut with no time limit, until you decide: keep it, make it permanent or lift it (arx blocks)":
        "canal con {ip}:{port} cortado sin plazo, hasta que decidas: mantenerlo, hacerlo permanente o levantarlo (arx blocks)",
    "remind you: they stay blocked until you decide":
        "recordártelo: siguen bloqueados hasta que decidas",
    "an attacker's server cut for a week would be back after it: you decide when it ends":
        "el servidor de un atacante cortado una semana volvería al terminarla: tú decides cuándo acaba",
    "kept with no time limit":
        "mantenido(s) sin plazo",
    "made permanent":
        "convertido(s) en permanente(s)",
    "{n} block(s) {what}.":
        "{n} bloqueo(s) {what}.",
    "{n} block(s) with no time limit are waiting for your decision (keep, make permanent or lift): arx blocks":
        "{n} bloqueo(s) sin plazo esperan tu decisión (mantener, hacer permanente o levantar): arx blocks",
    "they stay until someone decides: an attacker's server, cut for a week, would be back after it":
        "siguen hasta que alguien decida: el servidor de un atacante, cortado una semana, volvería al terminarla",
    "unknown decision":
        "decisión desconocida",
    "{n} block(s) {what}: {d}":
        "{n} bloqueo(s) {what}: {d}",
    "no block waiting for a decision matches {q}":
        "ningún bloqueo que espere una decisión coincide con {q}",
    ": the suspension undoes itself in {DEFAULT_TTL_MIN} min":
        ": la suspensión se deshace sola en {DEFAULT_TTL_MIN} min",
    "C2 channel cut in nftables ({ip}:{port}) with no time limit, until you decide (arx blocks)":
        "canal C2 cortado en nftables ({ip}:{port}) sin plazo, hasta que decidas (arx blocks)",
    "IP {ip} blocked in nftables with no time limit, until you decide: keep it, make it permanent or lift it (arx blocks)":
        "IP {ip} bloqueada en nftables sin plazo, hasta que decidas: mantenerla, hacerla permanente o levantarla (arx blocks)",
    "IP {ip} blocked in ufw with no time limit, until you decide (arx blocks); only new connections: those already open stay up":
        "IP {ip} bloqueada en ufw sin plazo, hasta que decidas (arx blocks); solo las conexiones nuevas: las ya abiertas siguen",
    # rc7: minuto cero, modos de protección
    "  ⚠ not learned (it looks like an attack, not like normal): {items}":
        "  ⚠ no aprendido (parece un ataque, no lo normal): {items}",
    "protect the unequivocal (anomalies: alert only; --enforce for those too)":
        "protege lo inequívoco (lo anómalo: solo aviso; --enforce para actuar también ahí)",
    "observe only (observe_only): nothing automatic":
        "solo observar (observe_only): nada automático",
    "protect: the unequivocal and the anomalies (--enforce)":
        "protege: lo inequívoco y lo anómalo (--enforce)",
    "  sensors: {active}  ·  {v}  ·  {v2}":
        "  sensores: {active}  ·  {v}  ·  {v2}",
    "Arx: the baseline is mature and sealed. From now on it also watches what is new on this server, not only the unequivocal.":
        "Arx: la línea base está madura y sellada. Desde ahora vigila también lo nuevo en este servidor, no solo lo inequívoco.",
    "  learning: the unequivocal (an intrusion, ransomware, a reverse shell, brute force…) is contained from now on; what depends on this server's normal waits for the baseline, which seals itself when mature":
        "  aprendiendo: lo inequívoco (una intrusión, un ransomware, una reverse shell, la fuerza bruta…) se contiene desde ya; lo que depende de lo normal de este servidor espera a la línea base, que se sella sola al madurar",
    "  run  arx setup  first.":
        "  ejecuta antes  arx setup.",
    "ℹ Default mode: Arx contains the unequivocal on its own (a confirmed intrusion, ransomware, a reverse shell, brute force, a miner…) and only alerts on what is merely new. Once you trust its findings (arx status), it can act on those too:\n  arx service install --enforce\n":
        "ℹ Modo por defecto: Arx contiene por su cuenta lo inequívoco (una intrusión confirmada, un ransomware, una reverse shell, la fuerza bruta, un minero…) y de lo que solo es nuevo, avisa. Cuando te fíes de lo que informa (arx status), puede actuar también ahí:\n  arx service install --enforce\n",
    "protects the unequivocal":
        "protege lo inequívoco",
    "observe (the unequivocal is still contained)":
        "observar (lo inequívoco se sigue conteniendo)",
    "Mode {target}: applies on the next sweep. What is unequivocal (a confirmed intrusion, ransomware, a reverse shell, brute force) is still contained; what is only new is just alerted.":
        "Modo {target}: se aplica en el próximo barrido. Lo inequívoco (una intrusión confirmada, un ransomware, una reverse shell, la fuerza bruta) se sigue conteniendo; lo que solo es nuevo, solo se avisa.",
    # rc7: triaje del día 0 y protección desde ya
    "is this server already compromised? A one-time check that needs no baseline (processes, network, persistence, accounts, binaries, kernel)":
        "¿ya está comprometido este servidor? Una comprobación de una vez que no necesita línea base (procesos, red, persistencia, cuentas, binarios, núcleo)",
    "the findings as JSON":
        "los hallazgos en JSON",
    "\n10) Protection from now on  (first a check that this server is not already compromised; then Arx guards it and learns it at the same time, and seals the baseline by itself)":
        "\n10) Protección desde ya  (primero se comprueba que este servidor no esté ya comprometido; después Arx lo vigila y lo aprende a la vez, y sella la línea base por sí solo)",
    "\n▸ Protection":
        "\n▸ Protección",
    "\nArx guards this server from now on: what is unequivocal (an intrusion, ransomware, a reverse shell, brute force) is contained already, while it learns what is normal here. See it:  arx status\n":
        "\nArx vigila este servidor desde ya: lo inequívoco (una intrusión, un ransomware, una reverse shell, la fuerza bruta) ya se contiene, mientras aprende lo normal de aquí. Míralo:  arx status\n",
    "   ⚠ The check could not finish ({e}). Repeat it with:  arx triage":
        "   ⚠ La comprobación no pudo terminar ({e}). Repítela con:  arx triage",
    "   ⚠ The service could not be installed ({e}):  arx service install":
        "   ⚠ No se pudo instalar el servicio ({e}):  arx service install",
    "   Start protecting now? (y/n)":
        "   ¿Empezar a proteger ya? (s/n)",
    "▸ Arx triage: is this server already compromised? (nothing depends on a baseline)":
        "▸ Triaje de Arx: ¿está ya comprometido este servidor? (nada depende de una línea base)",
    "\n✓ No sign of a previous compromise. Arx can learn this server as it is.":
        "\n✓ Ninguna señal de un compromiso anterior. Arx puede aprender este servidor tal como está.",
    "arx triage needs root (it reads every process, /etc/shadow and the kernel)":
        "arx triage necesita root (lee todos los procesos, /etc/shadow y el núcleo)",
    "  {label:<12} {v}":
        "  {label:<12} {v}",
    "\n⚠ {n} serious sign(s): treat the server as possibly compromised. They will never be learned as normal; the guard contains what is unequivocal. If a kernel or system program was replaced, the safe way out is to reinstall the server and restore your data from a backup.":
        "\n⚠ {n} señal(es) grave(s): trata el servidor como posiblemente comprometido. Nunca se aprenderán como normales; el guardián contiene lo inequívoco. Si se sustituyó el núcleo o un programa del sistema, la salida segura es reinstalar el servidor y recuperar tus datos de una copia.",
    "the kernel is tainted ({flags}){tail}":
        "el núcleo está marcado ({flags}){tail}",
    "code that is not from your distribution was loaded into the kernel; if no visible module explains it, something is hiding there":
        "se cargó en el núcleo código que no es de tu distribución; si ningún módulo visible lo explica, algo se esconde ahí",
    "a program runs from a place anyone can write: {exe} (pid {pid})":
        "un programa corre desde un sitio en el que cualquiera escribe: {exe} (pid {pid})",
    "droppers and bots run from /tmp, /var/tmp or /dev/shm; software you install does not":
        "los droppers y los bots corren desde /tmp, /var/tmp o /dev/shm; el software que instalas, no",
    "account {user} has an empty password":
        "la cuenta {user} tiene la contraseña vacía",
    "anyone can log in as it, wherever passwords are accepted":
        "cualquiera puede entrar con ella allí donde se acepten contraseñas",
    "system program(s) no longer match package {pkg}: {files}":
        "programa(s) del sistema que ya no coinciden con el paquete {pkg}: {files}",
    "a user-space rootkit replaces ps, ls, ss or sshd so they lie or let it in":
        "un rootkit de usuario sustituye ps, ls, ss o sshd para que mientan o le dejen entrar",
    "{path} runs with its owner's privileges (SUID/SGID) and belongs to no package":
        "{path} corre con los privilegios de su dueño (SUID/SGID) y no es de ningún paquete",
    "a SUID copy of a shell is the classic way back to root":
        "una copia SUID de una shell es el camino clásico de vuelta a root",
    "{exe} listens on {local} ({proto})":
        "{exe} escucha en {local} ({proto})",
    "a listener from a temporary place or from a deleted file is a backdoor waiting for its owner":
        "un oyente desde un sitio temporal o desde un fichero borrado es una puerta trasera esperando a su dueño",
    "{path} changed {d} day(s) ago ({n} key(s)): check every key is yours":
        "{path} cambió hace {d} día(s) ({n} llave(s)): comprueba que todas son tuyas",
    "an attacker who gets in adds a key to come back without a password":
        "un atacante que entra añade una llave para volver sin contraseña",
    "the {check} check could not run ({e})":
        "la comprobación de {check} no pudo correr ({e})",
    "nothing found ✓":
        "nada encontrado ✓",
    "{n} to review":
        "{n} que revisar",
    "{path} downloads code and runs it (or opens a channel out): {items}":
        "{path} baja código y lo ejecuta (o abre un canal hacia fuera): {items}",
    "no administrator schedules that: it is what a bot leaves to come back":
        "ningún administrador programa eso: es lo que deja un bot para volver",
    "{path} runs a program from a place anyone can write: {items}":
        "{path} ejecuta un programa desde un sitio en el que cualquiera escribe: {items}",
    "a service that starts what anyone could have put there":
        "un servicio que arranca lo que cualquiera pudo dejar ahí",
    "/etc/ld.so.preload loads {items} into every program":
        "/etc/ld.so.preload carga {items} en todos los programas",
    "it is how user-space rootkits hide processes and files; it is rarely legitimate":
        "así esconden procesos y ficheros los rootkits de usuario; rara vez es legítimo",
    ": no loaded module explains it":
        ": ningún módulo cargado lo explica",
    "{path}: a repository without signature check: {items}":
        "{path}: un repositorio sin comprobación de firma: {items}",
    "anything it serves is installed as if it were from your distribution":
        "lo que sirva se instala como si fuera de tu distribución",
    "{path}: {items}":
        "{path}: {items}",
    "sshd asks a program for the keys, or accepts empty passwords: check it is yours":
        "sshd le pide las llaves a un programa, o acepta contraseñas vacías: comprueba que es cosa tuya",
    "processes":
        "procesos",
    "network":
        "red",
    "accounts":
        "cuentas",
    "binaries":
        "binarios",
    "kernel":
        "núcleo",
    # rc8: ransomware, formato destruido
    "ransomware: {exe} (pid {pid}) destroyed {n} file(s) in {s} s: they no longer start like their format (the encryption starts at the beginning of the file){bait}":
        "ransomware: {exe} (pid {pid}) destruyó {n} fichero(s) en {s} s: ya no empiezan como su formato (el cifrado empieza por el principio del fichero){bait}",
    ", after opening a bait file":
        ", después de abrir un fichero cebo",
    # rc8: cebos contra ransomware
    "ransomware stopped before it touched a byte: {exe} (pid {pid}) tried to open a bait file for writing ({path})":
        "ransomware parado antes de tocar un byte: {exe} (pid {pid}) intentó abrir para escribir un fichero cebo ({path})",
    "nothing legitimate writes into a hidden bait file Arx planted: this is what an encryptor walking your folders does, and it reached the bait first":
        "nada legítimo escribe en un fichero cebo oculto que puso Arx: es lo que hace un cifrador recorriendo tus carpetas, y llegó primero al cebo",
    "✓ {n} ransomware bait file(s) removed from your data folders.":
        "✓ {n} fichero(s) cebo contra ransomware retirados de tus carpetas de datos.",
    "ransomware baits: list, place now, or remove them (word)":
        "cebos contra ransomware: verlos, ponerlos ya o quitarlos (palabra)",
    "This needs root:  sudo arx canaries baits {a}":
        "Hace falta root:  sudo arx canaries baits {a}",
    "Wrong word. Nothing was removed.":
        "Palabra incorrecta. No se quitó nada.",
    "  ransom baits   {n} in your data folders · {first} first in their folder":
        "  cebos ransom.  {n} en tus carpetas de datos · {first} los primeros de su carpeta",
    "  ransom baits   off  (arx canaries baits place)":
        "  cebos ransom.  apagados  (arx canaries baits place)",
    "✓ Ransomware baits: {total} in your data folders ({placed} new), {first} first in their folder.":
        "✓ Cebos contra ransomware: {total} en tus carpetas de datos ({placed} nuevos), {first} los primeros de su carpeta.",
    "  They will not be planted again until:  arx canaries baits place":
        "  No se vuelven a poner hasta:  arx canaries baits place",
    "No ransomware baits.":
        "No hay cebos contra ransomware.",
    "(turned off:  arx canaries baits place)":
        "(apagados:  arx canaries baits place)",
    "Ransomware baits: {n} · first in their folder: {first} · intact: {intact}":
        "Cebos contra ransomware: {n} · los primeros de su carpeta: {first} · intactos: {intact}",
    "(touched: replaced at the next pass)":
        "(tocado: se repone en la siguiente pasada)",
    "ransomware stopped at its first encrypted file: {exe} (pid {pid}) read a bait file and wrote {path} encrypted next to it":
        "ransomware parado en su primer fichero cifrado: {exe} (pid {pid}) leyó un fichero cebo y escribió {path} cifrado a su lado",
    "a process that opened a hidden bait file Arx planted and then wrote something encrypted in that same folder is an encryptor that reads each file and writes its encrypted copy":
        "un proceso que abrió un fichero cebo oculto que puso Arx y después escribió algo cifrado en esa misma carpeta es un cifrador que lee cada fichero y escribe su copia cifrada",
    "the kernel carries the mark of a module ({ch}) that no loaded module accounts for (since boot)":
        "el núcleo lleva la marca de un módulo ({ch}) que ningún módulo cargado explica (desde el arranque)",
    "a module that was loaded and then unloaded leaves this mark too; a kernel rootkit that hid itself from the module list leaves exactly this. Check with: arx triage":
        "un módulo que se cargó y después se descargó también deja esta marca; un rootkit del núcleo que se escondió de la lista de módulos deja exactamente esto. Compruébalo con: arx triage",
    "code was just loaded into the kernel ({ch}: {what}) and no module in the list accounts for it: a hidden kernel module":
        "acaba de cargarse código en el núcleo ({ch}: {what}) y ningún módulo de la lista lo explica: un módulo del núcleo escondido",
    "loading a module marks the kernel; a module that removes itself from the list at once (what kernel rootkits like Diamorphine do) leaves the mark with no visible owner":
        "cargar un módulo marca el núcleo; un módulo que se quita de la lista al momento (lo que hacen rootkits como Diamorphine) deja la marca sin dueño visible",
    "{func}, a function used to list processes, files or connections, is hooked through ftrace{by}":
        "{func}, una función con la que se listan procesos, ficheros o conexiones, está enganchada con ftrace{by}",
    " by module {m}":
        " por el módulo {m}",
    "hooking the functions that list what runs or listens is how kernel rootkits hide (KoviD, Singularity, Reptile); legitimate tools hook execve or connect, not these":
        "enganchar las funciones que listan lo que corre o escucha es como se esconden los rootkits del núcleo (KoviD, Singularity, Reptile); las herramientas legítimas enganchan execve o connect, no estas",
    "a kprobe sits on {func}, a function used to list processes, files or connections":
        "hay un kprobe en {func}, una función con la que se listan procesos, ficheros o conexiones",
    "a probe there can change what the system shows; Arx does not use kprobes":
        "una sonda ahí puede cambiar lo que el sistema enseña; Arx no usa kprobes",
    "process {pid} ({comm}) is running but hidden from the process list{where}":
        "el proceso {pid} ({comm}) está corriendo pero escondido de la lista de procesos{where}",
    " (hidden inside the kernel)":
        " (escondido dentro del núcleo)",
    " (hidden by a library loaded into programs)":
        " (escondido por una librería cargada en los programas)",
    "it is in its control group and answers by number, but listing /proc does not show it: something is lying to every tool (ps, top) about what runs":
        "está en su grupo de control y responde por su número, pero al listar /proc no sale: algo le miente a todas las herramientas (ps, top) sobre lo que corre",
    "a BPF program ({type} «{name}») calls {helpers}":
        "un programa BPF ({type} «{name}») llama a {helpers}",
    "writing into another process's memory, changing what a kernel function returns or sending signals from inside the kernel is what eBPF rootkits do (TripleCross, ebpfkit, bad-bpf)":
        "escribir en la memoria de otro proceso, cambiar lo que devuelve una función del núcleo o mandar señales desde dentro del núcleo es lo que hacen los rootkits eBPF (TripleCross, ebpfkit, bad-bpf)",
    "BPF program {id}, held by {comm} (pid {pid}), is hidden from the kernel's own list":
        "el programa BPF {id}, que tiene abierto {comm} (pid {pid}), está escondido de la propia lista del núcleo",
    "a program a process has open always shows when the kernel lists them; one that does not means the bpf() system call itself is hooked (ebpfkit)":
        "un programa que un proceso tiene abierto siempre sale cuando el núcleo los lista; si no sale, la propia llamada bpf() está enganchada (ebpfkit)",
    "{proto} port {port} is in use but no program shows it: a hidden socket":
        "el puerto {proto} {port} está en uso pero ningún programa lo enseña: un socket escondido",
    "the port is taken (Arx could not open it) and the kernel's socket list does not include it: a rootkit hides a backdoor or its connection to its controller like this":
        "el puerto está ocupado (Arx no pudo abrirlo) y la lista de sockets del núcleo no lo incluye: así esconde un rootkit una puerta trasera o su conexión con quien lo controla",
    "out of tree":
        "fuera del árbol",
    "unsigned":
        "sin firmar",
    "proprietary":
        "propietario",
    "staging":
        "staging",
    "the kernel or the system's own tools are lying: nothing inside this server can be trusted to clean it; isolate it and reinstall it from a trusted image":
        "el núcleo o las propias herramientas del sistema mienten: nada dentro de este servidor es de fiar para limpiarlo; aíslalo y reinstálalo desde una imagen de confianza",
    "ransomware stopped at once: {exe} (pid {pid}) destroyed {n} documents in seconds ({paths})":
        "ransomware parado en el acto: {exe} (pid {pid}) destruyó {n} documentos en segundos ({paths})",
    "files that no longer start as their format promises and look encrypted, one after another by the same process: the encryption starts at the beginning of each file (intermittent and header-only encryption included)":
        "ficheros que ya no empiezan como promete su formato y parecen cifrados, uno tras otro del mismo proceso: el cifrado empieza por el principio de cada fichero (también el intermitente y el de solo la cabecera)",
    "rootkits":
        "rootkits",
    "  ⚠ in this server's history: {summary}":
        "  ⚠ en la historia de este servidor: {summary}",
    "{stamp} UTC: {user} logged in by password from {ip} right after {n} failed attempts from there":
        "{stamp} UTC: {user} entró con contraseña desde {ip} justo después de {n} intentos fallidos desde allí",
    "{stamp} UTC: {user} logged in by password from {ip}, an origin this server did not know":
        "{stamp} UTC: {user} entró con contraseña desde {ip}, un origen que este servidor no conocía",
    "{stamp} UTC: {user}, outside sudoers, tried sudo {cmd}":
        "{stamp} UTC: {user}, fuera de sudoers, intentó sudo {cmd}",
    "{stamp} UTC: {user} tried su to root and failed":
        "{stamp} UTC: {user} intentó su a root y falló",
    "its whole network {net} blocked too: {n} addresses in 24 h ({d})":
        "también su red entera {net} bloqueada: {n} direcciones en 24 h ({d})",
    "an address of this host or of the operator is in it":
        "dentro hay una dirección de este servidor o del operador",
    "it is marked out-of-bounds":
        "está marcada fuera de límites",
    "someone this server knows logged in from it":
        "desde ella entró alguien que este servidor conoce",
    "its network {net} is not blocked as a whole: {reason}":
        "su red {net} no se bloquea entera: {reason}",
    "its network {net} could not be blocked ({v})":
        "su red {net} no se pudo bloquear ({v})",
    "network {net}: {n} addresses attacking in 24 h ({ips})":
        "red {net}: {n} direcciones atacando en 24 h ({ips})",
    "{n} day(s)":
        "{n} día(s)",
    "network origins that come back are now blocked again on their own, for longer each time":
        "los orígenes de red que vuelven ahora se bloquean otra vez solos, cada vez más tiempo",
    "system account '{user}' (uid {uid}) was used to log in: its password is locked, its services and scheduled jobs keep running. It does not unlock on its own: your call with  arx unlock {user}":
        "la cuenta de sistema '{user}' (uid {uid}) se usó para entrar: su contraseña queda bloqueada; sus servicios y sus tareas programadas siguen. No se desbloquea sola: decides tú con  arx unlock {user}",
    "came back: blocked again, for longer ({d}) · {done}":
        "volvió: bloqueado otra vez, más tiempo ({d}) · {done}",
    "{fails} authentication failures from {ip}, an address of this same server (most tried user: {user}): a program here is guessing passwords":
        "{fails} fallos de autenticación desde {ip}, una dirección de este mismo servidor (usuario más probado: {user}): un programa de aquí está adivinando contraseñas",
    "no service and no normal account tries passwords against its own server; the program had already closed its connections when Arx looked":
        "ningún servicio ni ninguna cuenta normal prueba contraseñas contra su propio servidor; el programa ya había cerrado sus conexiones cuando Arx miró",
    " (and in the same act: {verbs})":
        " (y en el mismo acto: {verbs})",
    "it is guessing passwords against this server's own SSH":
        "está adivinando contraseñas contra el SSH de este mismo servidor",
    "password guessing against this server's own SSH from inside: {exe} (pid {v}, {who}), {fails} failures from {ip} (most tried user: {user})":
        "adivinación de contraseñas contra el SSH de este mismo servidor desde dentro: {exe} (pid {v}, {who}), {fails} fallos desde {ip} (usuario más probado: {user})",
    "no service and no normal account tries passwords against its own server: a program here is attacking (to reach other accounts, or other machines from this one)":
        "ningún servicio ni ninguna cuenta normal prueba contraseñas contra su propio servidor: un programa de aquí está atacando (para llegar a otras cuentas, o a otras máquinas desde esta)",
    "account {user}: logged in from the origin of the intrusion on {other} ({steps})":
        "cuenta {user}: entró desde el origen de la intrusión en {other} ({steps})",
    "account {user}: intrusion in its history ({steps})":
        "cuenta {user}: intrusión en su historia ({steps})",
    "its password is known to whoever got in: the guard locks it and removes what it left":
        "quien entró conoce su contraseña: el guardián la bloquea y retira lo que dejó",
    "history":
        "historia",
    "account '{user}' was locked by Arx and is open again: locked again":
        "la cuenta '{user}' la bloqueó Arx y vuelve a estar abierta: bloqueada otra vez",
    "IP {ip} was already blocked with no time limit":
        "la IP {ip} ya estaba bloqueada sin plazo",
    "IP {ip} was already blocked until {v} UTC":
        "la IP {ip} ya estaba bloqueada hasta las {v} UTC",
    "a bait file was altered ({why}): {path}; whoever opened it was not stopped, and Arx puts a new one in place":
        "un cebo fue alterado ({why}): {path}; a quien lo abrió no se le paró, y Arx pone uno nuevo",
    "a bait linked into another folder, with wider permissions, or opened by someone who is not its owner can be a trap set for another user: nobody is stopped for it":
        "un cebo enlazado en otra carpeta, con más permisos o abierto por alguien que no es su dueño puede ser una trampa para otro usuario: no se para a nadie por ello",
    "this kernel's BTF lacks the hooks the kernel brake needs":
        "el BTF de este núcleo no tiene los ganchos que necesita el freno",
    "log and alert; Arx puts a new bait in place":
        "registrar y avisar; Arx pone un cebo nuevo",
    "nobody is stopped for a bait someone altered: it may be a trap for another user":
        "no se para a nadie por un cebo que alguien alteró: puede ser una trampa para otro usuario",
    "someone this server knows logged in from that IP, and a scan can be forged: alert only":
        "desde esa IP entró alguien que este servidor conoce, y un escaneo se puede falsificar: solo aviso",
    "  kernel brake   on (bpf-lsm, {n} hooks) · {d} writes denied":
        "  freno núcleo   activo (bpf-lsm, {n} ganchos) · {d} escrituras negadas",
    "  kernel brake   not available: {why}":
        "  freno núcleo   no disponible: {why}",
    "▸ gate: kernel brake ready (bpf-lsm): what is stopped for ransomware cannot write a byte more":
        "▸ gate: freno del núcleo listo (bpf-lsm): lo parado por ransomware no escribe un byte más",
    "⚠ gate: the kernel brake could not load ({e}); SIGSTOP and the cgroup freezer as before":
        "⚠ gate: el freno del núcleo no se pudo cargar ({e}); SIGSTOP y el congelador de cgroups, como antes",
    "the kernel brake denied {n} writes to processes Arx had stopped for ransomware (pid {p}): something resumed them":
        "el freno del núcleo negó {n} escrituras a procesos que Arx había parado por ransomware (pid {p}): algo los reanudó",
    "a stopped encryptor only writes again if someone sends it SIGCONT or thaws its cgroup: an accomplice, or someone with its account":
        "un cifrador parado solo vuelve a escribir si alguien le manda SIGCONT o descongela su cgroup: un cómplice, o alguien con su cuenta",
    "account {user} opened new connections to {h} machines (and {p} ports of {top}) in {s} s: it is looking for where to jump ({sample})":
        "la cuenta {user} abrió conexiones nuevas a {h} máquinas (y a {p} puertos de {top}) en {s} s: busca adónde saltar ({sample})",
    "no account of a person connects to dozens of machines or ports in two minutes: that is a scan or a password sprayer running under it (lateral movement)":
        "ninguna cuenta de una persona se conecta a decenas de máquinas o puertos en dos minutos: es un escaneo o una prueba de contraseñas corriendo bajo ella (movimiento lateral)",
    "log and alert; the account's story decides the containment":
        "registrar y avisar; la historia de la cuenta decide la contención",
    "a scan from an account is one step: with a login from an unknown place or anything run from a writable place, it is an intrusion and the account is contained":
        "un escaneo desde una cuenta es un paso: con un acceso desde un sitio desconocido o algo ejecutado desde un sitio escribible, es una intrusión y la cuenta se contiene",
    "AI hunt: {summary}":
        "caza con IA: {summary}",
    "verified ({n} trusted facts): added to the story of {who}":
        "verificada ({n} hechos de fiar): sumada a la historia de {who}",
    "not verified ({n} trusted facts cited): kept as something to watch":
        "sin verificar ({n} hechos de fiar citados): queda para vigilar",
    "move the hidden process to its own scope, cut its network and freeze it (the cgroup freezer does not go through the kill() a rootkit hooks)":
        "mover el proceso escondido a un scope propio, cortarle la red y congelarlo (el congelador del cgroup no pasa por el kill() que engancha un rootkit)",
    "a hidden process is unequivocal; freezing it is reversible, and the kernel still has to be treated as compromised (reinstall from a trusted image)":
        "un proceso escondido es inequívoco; congelarlo es reversible, y el núcleo sigue debiendo tratarse como comprometido (reinstalar desde una imagen de confianza)",
    "the hidden process could not be identified safely (birth or program unreadable): observed only":
        "el proceso escondido no se pudo identificar con seguridad (nacimiento o programa ilegibles): solo observado",
    "hidden process":
        "proceso escondido",
    "\nDecide by id, IP, IP:port or a whole intrusion (intrusion:<account>):\n  arx blocks keep <ref>        keep it blocked with no time limit (no more reminders)\n  arx blocks permanent <ref>   permanent: it comes back even if the block registry is lost\n  arx blocks share <ref>       permanent, and reported to the Arx network (--preview: see it first)\n  arx blocks lift <ref>        lift it (asks for your word)":
        "\nDecide por id, IP, IP:puerto o una intrusión entera (intrusion:<cuenta>):\n  arx blocks keep <ref>        mantenerlo bloqueado sin plazo (sin más recordatorios)\n  arx blocks permanent <ref>   permanente: vuelve aunque se pierda el registro de bloqueos\n  arx blocks share <ref>       permanente, y avisado a la red de Arx (--preview: verlo antes)\n  arx blocks lift <ref>        levantarlo (pide tu palabra)",
    "share: show what would be sent, send nothing":
        "share: enseñar lo que se enviaría, sin enviar nada",
    "📣 Ban and warn the network":
        "📣 Banear y avisar a la red",
    "make the blocks of {ref} permanent and warn the Arx network":
        "hacer permanentes los bloqueos de {ref} y avisar a la red de Arx",
    "Nothing to share: only public addresses of an intrusion or a repeat offender can be reported.":
        "Nada que compartir: solo se avisan direcciones públicas de una intrusión o de un reincidente.",
    "Samples from this intrusion's quarantine that its sandbox would analyse before sending (only those it finds malicious travel): {list}":
        "Muestras de la cuarentena de esa intrusión que su sandbox analizaría antes de enviar (solo viajan las que dé por maliciosas): {list}",
    "made permanent and reported to the Arx network ({n} report(s) queued)":
        "convertido en permanente y avisado a la red de Arx ({n} informe(s) en cola)",
    "TCP port {port} is listening (the kernel's socket diagnostics say so) but /proc/net hides it":
        "el puerto TCP {port} está en escucha (lo dicen los diagnósticos de sockets del núcleo) pero /proc/net lo esconde",
    "two paths of the kernel disagree about who listens: something rewrites what /proc shows (a rootkit hiding its backdoor)":
        "dos caminos del núcleo no coinciden en quién escucha: algo reescribe lo que enseña /proc (un rootkit que esconde su puerta trasera)",
    "this kernel's BTF lacks the socket_bind hook":
        'el BTF de este kernel no tiene el gancho socket_bind',
    'off in the configuration (ports.bind_trace)':
        'apagado en la configuración (ports.bind_trace)',
    '▸ gate: port binds traced in the kernel (bpf-lsm): a listener that closes at once still has an owner':
        '▸ gate: los bind a puertos se apuntan en el kernel (bpf-lsm): un oyente que cierra al instante sigue teniendo dueño',
    '⚠ gate: the bind trace could not load ({e})':
        '⚠ gate: el registro de bind no pudo cargarse ({e})',
    '  port binds     {v}':
        '  bind a puertos {v}',
    'traced: a listener that closes at once still has an owner':
        'apuntados: un oyente que cierra al instante sigue teniendo dueño',
    'not traced: {why}':
        'no se apuntan: {why}',
    'bound by {comm} (pid {pid}, uid {uid}) {ago} s ago':
        'bind hecho por {comm} (pid {pid}, uid {uid}) hace {ago} s',
    "owner from the kernel's bind record ({ago} s before)":
        'dueño según el registro de bind del kernel ({ago} s antes)',
    'UDP ports: probed by the running guard in its deep pass (every 2 to 4 hours)':
        'puertos UDP: los sondea el guardián en marcha en su pasada profunda (cada 2 a 4 horas)',
    'a probe from here would look to the guard like new listeners without an owner':
        'una sonda desde aquí le haría creer al guardián que hay oyentes nuevos sin dueño',
    'the Arx network: report to and judge for other Arx hosts (peer jury)':
        'la red de Arx: informar a otros Arx y juzgar lo que informan (jurado de pares)',
    "participation, AI, network size and this host's reports":
        'participación, IA, tamaño de la red y los informes de este host',
    'report and judge as a peer (needs an AI provider)':
        'informar y juzgar como par (necesita un proveedor de IA)',
    'stop reporting and judging (still receive what the network approves)':
        'dejar de informar y juzgar (sigue recibiendo lo que aprueba la red)',
    'the cases this host judged':
        'los casos que juzgó este host',
    'exactly what would be reported for a block (nothing is sent)':
        'exactamente lo que se informaría de un bloqueo (no se envía nada)',
    'block id, IP or intrusion:<account>':
        'id del bloqueo, IP o intrusion:<cuenta>',
    'AI daily budget reached':
        'tope diario de la IA alcanzado',
    'the model answered outside the schema':
        'el modelo contestó fuera del esquema',
    'not a vaccine package':
        'no es un paquete de vacunas',
    'Arx network: {kind} confirmed by a jury of {n} peers ({k} signed votes)':
        'red de Arx: {kind} confirmado por un jurado de {n} pares ({k} votos firmados)',
    'disabled in the configuration (network.feed)':
        'desactivado en la configuración (network.feed)',
    'the network channel is not open yet':
        'el canal de la red aún no está abierto',
    'network key revoked by ASL':
        'llave de la red retirada por ASL',
    '  Arx network    package {serial}  ·  last check {v}':
        '  red de Arx     paquete {serial}  ·  última comprobación {v}',
    'signed object that is not a vaccine package: discarded':
        'objeto firmado que no es un paquete de vacunas: descartado',
    'network channel package rejected: {why}':
        'paquete del canal de la red rechazado: {why}',
    'network channel: {n} applied, {w} withdrawn':
        'canal de la red: {n} aplicada(s), {w} retirada(s)',
    'network channel item rejected: {why}':
        'ítem del canal de la red rechazado: {why}',
    ' (Arx network, until {t})':
        ' (red de Arx, hasta {t})',
    '▸ Arx network (peer jury)':
        '▸ Red de Arx (jurado de pares)',
    '  participating  {v}':
        '  participa      {v}',
    '  AI on this host {v}':
        '  IA en este host {v}',
    '  samples shared {v}  ·  reviews per day {n}':
        '  muestras       {v}  ·  revisiones al día {n}',
    '  network        {o} online (24 h) · jury in force {n} (needs {k})':
        '  red            {o} en línea (24 h) · jurado en vigor {n} (hacen falta {k})',
    '  last beat      {t}':
        '  último latido  {t}',
    '  reports        {n}':
        '  informes       {n}',
    '  reviews (30 d) {n}':
        '  revisiones (30 d) {n}',
    'Not reportable: {why}':
        'No se puede informar: {why}',
    'This is the report that would be sent to the Arx network if the AI on this host agrees (nothing else from your server). Which samples go with it is decided by the sandbox when it is sent: only those it finds malicious travel, encrypted, only to the jurors drawn:':
        'Este es el informe que se enviaría a la red de Arx si la IA de este host está de acuerdo (nada más de tu servidor). Qué muestras lo acompañan lo decide el sandbox al enviarlo: solo viajan las que dé por maliciosas, cifradas y solo para los jurados sorteados:',
    'Needs root (sudo).':
        'Necesita root (sudo).',
    'Left the Arx network. This host keeps receiving what the network approves (network.feed).':
        'Has salido de la red de Arx. Este host sigue recibiendo lo que aprueba la red (network.feed).',
    'No block matches {q}.':
        'Ningún bloqueo coincide con {q}.',
    'no (arx network join)':
        'no (arx network join)',
    'no: it cannot report or judge':
        'no: no puede informar ni juzgar',
    'Joined the Arx network as reporter and juror.':
        'Te has unido a la red de Arx: informa y hace de jurado.',
    'Joined, but this host has no AI provider: it cannot report or judge until you configure one (arx setup).':
        'Te has unido, pero este host no tiene proveedor de IA: no puede informar ni juzgar hasta que configures uno (arx setup).',
    'made permanent and handed to the Arx network ({n} report(s) for the AI on this host to review)':
        'convertido en permanente y entregado a la red de Arx ({n} informe(s) para que los revise la IA de este host)',
    'made permanent; not reported: this host is not in the Arx network or nothing here is reportable (arx network status)':
        'convertido en permanente; sin informe: este host no está en la red de Arx o aquí no hay nada que se pueda informar (arx network status)',
    'sample too large':
        'muestra demasiado grande',
    'the isolated analysis did not finish':
        'el análisis aislado no terminó',
    "   Arx network (peer jury): report the attackers this server confirms and, when drawn as a juror, judge\n   what other Arx report, with your AI and this server's own history. Nothing of this server leaves\n   it but the attacker's address, detector codes and sandbox verdicts (and, only if you allow it, the\n   attacker's binaries, encrypted for the jurors); at most {n} reviews a day.  See it:  arx network status":
        '   Red de Arx (jurado de pares): informar de los atacantes que confirma este servidor y, si le toca en el\n   sorteo, juzgar lo que informan otros Arx, con tu IA y la historia de este servidor. De aquí solo salen la\n   dirección del atacante, códigos de los detectores y veredictos del sandbox (y, solo si lo permites, los\n   binarios del atacante, cifrados para los jurados); como mucho {n} revisiones al día.  Míralo:  arx network status',
    '   Join the Arx network? (y/n)':
        '   ¿Entrar en la red de Arx? (s/n)',
    'one round now: beat, pending reports, panels and the network channel':
        'una vuelta ahora: latido, informes pendientes, paneles y el canal de la red',
    'beat {b} · reports sent {s} · samples {m} · reviews {r}':
        'latido {b} · informes enviados {s} · muestras {m} · revisiones {r}',
    'network channel: {r}':
        'canal de la red: {r}',
    '{n} applied, {w} withdrawn':
        '{n} aplicada(s), {w} retirada(s)',
    'usage: arx network [status|join|leave|sync|reviews|preview <ref>]':
        'uso: arx network [status|join|leave|sync|reviews|preview <ref>]',
    # rc13 · ai.pendings: la IA y lo que espera a una persona
    'Leave it for you':
        'Dejarlo para ti',
    'nothing changes; it keeps waiting for you, with this analysis':
        'no cambia nada; sigue esperándote, con este análisis',
    'unknown option':
        'opción desconocida',
    'unknown undo':
        'no se sabe cómo deshacerlo',
    'it had not been applied (shadow): nothing to undo on the server':
        'no se había aplicado (en sombra): no hay nada que deshacer en el servidor',
    "🧭 Arx's AI decided something that was waiting for you":
        '🧭 La IA de Arx decidió algo que te esperaba',
    "🧭 Arx's AI analyzed something that is waiting for you":
        '🧭 La IA de Arx analizó algo que te espera',
    'What was pending':
        'Qué estaba pendiente',
    'What I analyzed':
        'Qué analicé',
    'Options I had':
        'Qué opciones tenía',
    'What I decided':
        'Qué decidí',
    '{n}. {label}  ·  certainty {c}/100':
        '{n}. {label}  ·  certeza {c}/100',
    'What changes':
        'Qué cambia',
    'To undo it or choose another option: the buttons, or':
        'Para deshacerlo o elegir otra opción: los botones, o',
    'Accept the change as legitimate':
        'Aceptar el cambio como legítimo',
    'it becomes part of what is normal here; Arx stops offering to revert it':
        'pasa a ser parte de lo normal aquí; Arx deja de proponer revertirlo',
    'Arx can only verify who made a change to a watched file':
        'Arx solo puede verificar quién hizo un cambio en un fichero vigilado',
    'auditd did not see who wrote it':
        'auditd no vio quién lo escribió',
    'it was written outside any login session':
        'se escribió fuera de toda sesión de acceso',
    'the account {user} is part of an intrusion':
        'la cuenta {user} es parte de una intrusión',
    'the login that opened that session is no longer in the audit log':
        'el acceso que abrió esa sesión ya no está en el registro de auditoría',
    'that session had been open for more than a week':
        'esa sesión llevaba abierta más de una semana',
    'that session was not opened by sshd for {user}':
        'esa sesión no la abrió sshd para {user}',
    'that session came from an origin this server does not know':
        'esa sesión vino de un origen que este servidor no conoce',
    'that option does not exist for this pending item':
        'esa opción no existe para este pendiente',
    'already {n} decisions in the last day':
        'ya hubo {n} decisiones en el último día',
    'nothing was changed: it keeps waiting for you':
        'no se cambió nada: sigue esperándote',
    'closed by the AI: that attack is over':
        'cerrado por la IA: ese ataque ya terminó',
    'there was nothing to undo':
        'no había nada que deshacer',
    'the change is no longer accepted: on the next sweep Arx shows it again and offers to revert it':
        'el cambio ya no está aceptado: en el próximo barrido Arx lo vuelve a mostrar y a proponer revertirlo',
    'it is pending again':
        'vuelve a estar pendiente',
    'no AI decision with id {rid}':
        'no hay ninguna decisión de la IA con id {rid}',
    '(shadow: this is what it would have done; nothing was changed)':
        '(en sombra: es lo que habría hecho; no se cambió nada)',
    'Only you: {opts}':
        'Solo tú: {opts}',
    'I recommend «{label}», but I left it for you: {why}':
        'Recomiendo «{label}», pero lo dejé para ti: {why}',
    'Carry out the pending action: {what}':
        'Ejecutar la acción pendiente: {what}',
    'Keep the account locked':
        'Mantener la cuenta bloqueada',
    'the account stays locked and stops being a reminder; only you can unlock it':
        'la cuenta sigue bloqueada y deja de ser un recordatorio; solo tú puedes desbloquearla',
    'Unlock the account (only you, with your code)':
        'Desbloquear la cuenta (solo tú, con tu código)',
    'the account can log in again':
        'la cuenta puede volver a entrar',
    'the login account {auid} does not exist any more':
        'la cuenta de acceso {auid} ya no existe',
    'accepting a change needs a benign verdict with confidence ≥ {n}':
        'aceptar un cambio exige un veredicto «benigno» con confianza ≥ {n}',
    'accepting needs trustworthy evidence and certainty ≥ {n} (it was {v})':
        'aceptar exige evidencia de fiar y certeza ≥ {n} (fue {v})',
    'who made the change could not be verified: {why}':
        'sin poder verificar quién hizo el cambio: {why}',
    'no acceptable finding':
        'no hay un hallazgo aceptable',
    'no pending action with id {id}':
        'no hay ninguna acción pendiente con id {id}',
    'closed':
        'cerrado',
    'it was no longer pending':
        'ya no estaba pendiente',
    'the account {user} was not locked by Arx':
        'Arx no bloqueó la cuenta {user}',
    'that decision was already undone':
        'esa decisión ya estaba deshecha',
    'AI decision {rid} undone by {by}: {msg}':
        'decisión de la IA {rid} deshecha por {by}: {msg}',
    'for AI decision {rid}, {by} chose «{opt}»: {msg}':
        'para la decisión de la IA {rid}, {by} eligió «{opt}»: {msg}',
    'AI on pending {cid}: {d}':
        'IA sobre el pendiente {cid}: {d}',
    'it hardens the server and can be undone':
        'endurece el servidor y se puede deshacer',
    'it can affect the server: only against a serious attack in progress':
        'puede afectar al servidor: solo ante un ataque grave en curso',
    'Close it: that attack is over':
        'Cerrarlo: ese ataque ya terminó',
    'nothing changes on the server; if it comes back, Arx handles it again':
        'no cambia nada en el servidor; si vuelve, Arx lo atiende otra vez',
    'Keep it blocked with no time limit':
        'Mantenerlo bloqueado sin plazo',
    'the block stays and stops being a reminder':
        'el bloqueo sigue y deja de ser un recordatorio',
    'Make the block permanent':
        'Hacer el bloqueo permanente',
    'the block stays and comes back even if the block registry is lost':
        'el bloqueo sigue y vuelve aunque se pierda el registro de bloqueos',
    'Lift the block (only you, with your code)':
        'Levantar el bloqueo (solo tú, con tu código)',
    'that address can reach the server again':
        'esa dirección puede volver a llegar al servidor',
    'Make it permanent and warn the Arx network (only you)':
        'Hacerlo permanente y avisar a la red de Arx (solo tú)',
    'the block stays and other Arx servers can learn from it':
        'el bloqueo sigue y otros servidores con Arx pueden aprender de él',
    'hardening needs a threat or suspicion verdict':
        'endurecer exige un veredicto de amenaza o sospecha',
    'Accept it as normal (only you, with your code)':
        'Aceptarlo como normal (solo tú, con tu código)',
    'it needs a threat verdict with certainty ≥ {n}':
        'exige un veredicto de amenaza con certeza ≥ {n}',
    'autonomy level 3 for high or critical findings':
        'nivel 3 de autonomía para hallazgos altos o críticos',
    'it was not seen in the last hour':
        'no se vio en la última hora',
    'code sees no evident harm':
        'el código no ve un daño evidente',
    'only against a serious attack in progress: {why}':
        'solo ante un ataque grave en curso: {why}',
    'account {user} stays locked; it is no longer waiting for a decision':
        'la cuenta {user} sigue bloqueada; ya no espera una decisión',
    'account {user} is still locked and waiting for your decision again':
        'la cuenta {user} sigue bloqueada y vuelve a esperar tu decisión',
    '{n} block(s) still in force and waiting for your decision again':
        '{n} bloqueo(s) siguen en vigor y vuelven a esperar tu decisión',
    'account {user} stays locked by decision of {by}':
        'la cuenta {user} sigue bloqueada por decisión de {by}',
    'Arx has not locked account {user}.':
        'Arx no ha bloqueado la cuenta {user}.',
    'no decided block matches {q}':
        'ningún bloqueo decidido coincide con {q}',
    '  locked accts   {v}   (kept locked by decision)':
        '  cuentas bloq.  {v}   (se mantienen bloqueadas por decisión)',
    '  AI on pending  {mode} · {n} analyzed in 24 h · {w} waiting more than {h} h   (arx ai pending)':
        '  IA pendientes  {mode} · {n} analizados en 24 h · {w} esperan más de {h} h   (arx ai pending)',
    '  ·  kept locked by decision of {by}':
        '  ·  se mantiene bloqueada por decisión de {by}',
    "↩ Undo the AI's decision":
        '↩ Deshacer lo que decidió la IA',
    'Choose another option':
        'Elegir otra opción',
    'undo the AI decision {ref}':
        'deshacer la decisión de la IA {ref}',
    'choose «{opt}» instead':
        'elegir «{opt}» en su lugar',
    'what waits for a person and what the AI decided about it: list, run, show, undo, choose':
        'lo que espera a una persona y lo que la IA decidió: list, run, show, undo, choose',
    'id of an AI decision':
        'id de una decisión de la IA',
    'number or name of the option (choose)':
        'número o nombre de la opción (choose)',
    'Wrong word. Nothing was done.':
        'Palabra incorrecta. No se hizo nada.',
    'AI on what waits for a person: {mode} · analyzes what has waited more than {h} h':
        'La IA y lo que espera a una persona: {mode} · analiza lo que lleva más de {h} h esperando',
    'No AI decision with id {rid}. List them:  arx ai pending':
        'No hay ninguna decisión de la IA con id {rid}. Lístalas:  arx ai pending',
    '\nWaiting now:':
        '\nEsperando ahora:',
    '\nNothing is waiting for a person.':
        '\nNada espera a una persona.',
    '\nWhat the AI decided (most recent first):':
        '\nLo que decidió la IA (lo más reciente primero):',
    '\nSee one with:  arx ai pending show <id>':
        '\nVer una con:  arx ai pending show <id>',
    'This needs root:  sudo arx ai pending run':
        'Hace falta root:  sudo arx ai pending run',
    'No model configured: arx ai key set <provider>':
        'No hay ningún modelo configurado: arx ai key set <proveedor>',
    'Nothing to analyze now (or the model did not answer).':
        'Nada que analizar ahora (o el modelo no contestó).',
    '  {cid}  {h} h  ·  {detail}':
        '  {cid}  {h} h  ·  {detail}',
    '  {rid}  {at}  {cid}  →  {d} ({state}, certainty {c})':
        '  {rid}  {at}  {cid}  →  {d} ({state}, certeza {c})',
    'applied':
        'aplicada',
    'left for you':
        'dejada para ti',
    'The AI decided nothing about pending items in the last day.':
        'La IA no decidió nada sobre pendientes en el último día.',
    'the change involves the account {user}, part of an intrusion':
        'el cambio afecta a la cuenta {user}, que es parte de una intrusión',
    'Close it: Arx no longer sees it':
        'Cerrarlo: Arx ya no lo ve',
    'nothing changes on the server; if it shows up again, Arx handles it again':
        'no cambia nada en el servidor; si vuelve a aparecer, Arx lo atiende otra vez',
    # rc13 · arx config y arx remote
    '✓ {key} = {v}. It applies when the service restarts:  {cmd}':
        '✓ {key} = {v}. Se aplica al reiniciar el servicio:  {cmd}',
    'test mode: nothing automatic at all, not even what is unequivocal':
        'modo de prueba: nada automático, ni siquiera lo inequívoco',
    'a confirmed intrusion: contained at once (autonomous) or after asking you (assisted)':
        'una intrusión confirmada: se contiene en el acto (autonomous) o después de preguntarte (assisted)',
    'seconds Arx waits for you before deciding a held process on its own':
        'segundos que Arx te espera antes de decidir solo sobre un proceso retenido',
    'protection against connection floods':
        'protección contra avalanchas de conexiones',
    'networks the flood protection never limits (comma-separated CIDRs)':
        'redes que la protección contra avalanchas nunca limita (CIDR separados por comas)',
    'the kernel brake that denies an encryptor any write (bpf-lsm)':
        'el freno del núcleo que le niega toda escritura a un cifrador (bpf-lsm)',
    'bait files an encryptor finds first':
        'ficheros cebo que un cifrador encuentra primero',
    'at most this many directories get a bait file':
        'como mucho, cuántos directorios reciben un cebo',
    'extra data folders to watch against ransomware (comma-separated)':
        'carpetas de datos adicionales que vigilar contra ransomware (separadas por comas)',
    'hourly versions of the data folders, to recover what ransomware encrypted':
        'versiones cada hora de las carpetas de datos, para recuperar lo que cifre un ransomware',
    'protected copies where the filesystem has no snapshots':
        'copias protegidas donde el sistema de ficheros no tiene instantáneas',
    'disk budget for those copies, in GB (never more than 10 % of the disk)':
        'espacio para esas copias, en GB (nunca más del 10 % del disco)',
    'see in the kernel which program opens each listening port':
        'ver en el núcleo qué programa abre cada puerto en escucha',
    'address of the CrowdSec API whose decisions Arx applies':
        'dirección de la API de CrowdSec cuyas decisiones aplica Arx',
    'seconds between two reads of the CrowdSec decisions':
        'segundos entre dos lecturas de las decisiones de CrowdSec',
    'stop applying CrowdSec decisions (the key stays saved)':
        'dejar de aplicar las decisiones de CrowdSec (la clave sigue guardada)',
    'the AI decides what has waited hours for you (auto), only reports (shadow) or nothing (off)':
        'la IA decide lo que lleva horas esperándote (auto), solo informa (shadow) o nada (off)',
    'hours something waits for you before the AI looks at it':
        'horas que algo te espera antes de que la IA lo mire',
    'the AI operator may leave the shadow by itself when its measured precision earns it':
        'el operador IA puede salir de la sombra por su cuenta cuando su precisión medida lo justifica',
    'high and critical incidents also go to a second model; if they disagree, you are asked':
        'lo alto y crítico va también a un segundo modelo; si no coinciden, se te pregunta',
    'account names, host name and internal IPs go to the model as tokens':
        'los nombres de cuenta, el del servidor y las IP internas van al modelo como marcadores',
    'daily soft cap in USD: above it, low and medium incidents do not go to the model':
        'tope blando diario en USD: por encima, lo bajo y medio no va al modelo',
    'the same soft cap, in tokens a day':
        'el mismo tope blando, en tokens al día',
    'at most this many automatic actions of the AI operator per hour':
        'como mucho, cuántas acciones automáticas del operador IA por hora',
    'at most this many incident queries to the model a day':
        'como mucho, cuántas consultas de incidentes al modelo al día',
    'what is new within this many seconds goes to the model in one query':
        'lo nuevo dentro de estos segundos va al modelo en una sola consulta',
    'confidence the model needs before Arx locks an account on its word':
        'confianza que necesita el modelo para que Arx bloquee una cuenta por su juicio',
    'at most this many reviews a day for the Arx network (as a juror)':
        'como mucho, cuántas revisiones al día para la red de Arx (como jurado)',
    'which quarantined samples a report shares, encrypted, with its jurors':
        'qué muestras en cuarentena comparte un informe, cifradas, con sus jurados',
    "send the cloud's signed proof of this instance (verified node) when there is one":
        'enviar la prueba firmada por la nube de esta instancia (nodo verificado) cuando la haya',
    "networks that count as inside the server's network for arx remote (besides its own)":
        'redes que cuentan como dentro de la red del servidor para arx remote (además de las suyas)',
    'minutes a sensitive change requested from outside waits, so you can cancel it':
        'minutos que espera un cambio sensible pedido desde fuera, para que puedas cancelarlo',
    'flood protection threshold: {k}':
        'umbral de la protección contra avalanchas: {k}',
    'say true or false (on/off, yes/no)':
        'di true o false (on/off, yes/no)',
    'too long or with control characters':
        'demasiado largo o con caracteres de control',
    '{key} was already {v}':
        '{key} ya era {v}',
    'nothing was changed':
        'no se cambió nada',
    'setting {key}: {old} → {new} (by {by})':
        'ajuste {key}: {old} → {new} (por {by})',
    'every setting from the console: show, keys, get, set, unset':
        'toda la configuración desde la consola: show, keys, get, set, unset',
    'every key, with its type, default and what it does':
        'todas las claves, con su tipo, su valor por defecto y qué hacen',
    'the value in force':
        'el valor en vigor',
    'change a setting (your word, unless it only hardens)':
        'cambiar un ajuste (tu palabra, salvo que solo endurezca)',
    'back to the default value':
        'volver al valor por defecto',
    'one of: {c}':
        'uno de: {c}',
    'between {lo} and {hi}':
        'entre {lo} y {hi}',
    'absolute paths only: {p}':
        'solo rutas absolutas: {p}',
    '{key} is changed with its own command: {cmd}':
        '{key} se cambia con su propio comando: {cmd}',
    'unknown key {key}: list them with  arx config keys':
        'clave desconocida {key}: lístalas con  arx config keys',
    '{key}: {why}':
        '{key}: {why}',
    '\nWith their own command:':
        '\nCon su propio comando:',
    'Everything is at its default value. See every key:  arx config keys':
        'Todo está en su valor por defecto. Ver todas las claves:  arx config keys',
    'a number':
        'un número',
    'what you changed from the defaults (--all: every key)':
        'lo que cambiaste respecto a los valores por defecto (--all: todas las claves)',
    '{p} is not a network (CIDR)':
        '{p} no es una red (CIDR)',
    'default':
        'por defecto',
    'read and operate (with your code); never sensitive':
        'leer y operar (con tu código); nunca lo sensible',
    'Read (from anywhere): status · doctor · metrics · explain <id> · log verify · blocks · unlock · authorize · accept · undo · vaccines · proposals · protect · network status · config show|keys|get <key> · ai [status|history|spend|decisions|learned] · ai pending [list|show <id>] · remote queue|log\nOperate (your 6-digit code): blocks keep|permanent <ref> · ai pending run · ai pending undo|choose (when it does not loosen) · ai shadow on · protect on|lock · notify · remote cancel <id>\nSensitive (code + word; a trusted device inside the network, or break-glass from outside): unlock <account> · blocks lift|share <ref> · accept <id> · authorize <id> · undo <id> · unblock <ip> · ai shadow off · ai level … · protect unlock · config set|unset …':
        'Leer (desde cualquier sitio): status · doctor · metrics · explain <id> · log verify · blocks · unlock · authorize · accept · undo · vaccines · proposals · protect · network status · config show|keys|get <clave> · ai [status|history|spend|decisions|learned] · ai pending [list|show <id>] · remote queue|log\nOperar (tu código de 6 dígitos): blocks keep|permanent <ref> · ai pending run · ai pending undo|choose (si no afloja) · ai shadow on · protect on|lock · notify · remote cancel <id>\nSensible (código + palabra; un equipo de confianza dentro de la red, o rompecristales desde fuera): unlock <cuenta> · blocks lift|share <ref> · accept <id> · authorize <id> · undo <id> · unblock <ip> · ai shadow off · ai level … · protect unlock · config set|unset …',
    'arx remote: device {name} ({id}) enrolled: {lvl}':
        'arx remote: equipo {name} ({id}) dado de alta: {lvl}',
    'arx remote: device {id} removed':
        'arx remote: equipo {id} retirado',
    'read and operate from anywhere; sensitive inside the network, or from outside with break-glass':
        'leer y operar desde cualquier sitio; lo sensible dentro de la red, o desde fuera con rompecristales',
    'read and operate from anywhere; sensitive only inside the network':
        'leer y operar desde cualquier sitio; lo sensible solo dentro de la red',
    'not available remotely: do it on the server':
        'no disponible a distancia: hazlo en el servidor',
    'this device is not trusted for sensitive changes (arx remote add … --trusted)':
        'este equipo no es de confianza para cambios sensibles (arx remote add … --trusted)',
    'this server has no 6-digit code configured: run  arx remote init  on it':
        'este servidor no tiene código de 6 dígitos: ejecuta en él  arx remote init',
    'arx remote ({name}, {origin}, {where}): «{cmd}» ({level})':
        'arx remote ({name}, {origin}, {where}): «{cmd}» ({level})',
    'Arx remote · {name} · from {origin} ({where}) · {lvl}':
        'Arx remote · {name} · desde {origin} ({where}) · {lvl}',
    '«help» lists what you can do here · «exit» to leave':
        '«help» lista lo que puedes hacer aquí · «exit» para salir',
    'arx remote break-glass: {name} from {origin} asked «{cmd}»; it runs in {m} min unless cancelled (id {id})':
        'arx remote rompecristales: {name} desde {origin} pidió «{cmd}»; se ejecuta en {m} min si nadie lo cancela (id {id})',
    '🚨 Sensitive change requested from OUTSIDE the network with break-glass: «{cmd}» by {name} from {origin}. It runs at {at} UTC unless you cancel it:  arx remote cancel {id}':
        '🚨 Cambio sensible pedido desde FUERA de la red con rompecristales: «{cmd}» por {name} desde {origin}. Se ejecuta a las {at} UTC si no lo cancelas:  arx remote cancel {id}',
    'arx remote break-glass {id} cancelled by {by}':
        'arx remote rompecristales {id} cancelado por {by}',
    'cancelled: «{cmd}» will not run':
        'cancelado: «{cmd}» no se ejecutará',
    'not allowed with break-glass':
        'no permitido con rompecristales',
    'sudoers: {f}':
        'sudoers: {f}',
    'arx remote: initialized ({a})':
        'arx remote: iniciado ({a})',
    'arx remote: turned off':
        'arx remote: apagado',
    'not an accepted public key (ed25519, ecdsa, a FIDO2 sk- key, or RSA of {n} bits or more)':
        'no es una llave pública aceptada (ed25519, ecdsa, una llave FIDO2 sk- o RSA de {n} bits o más)',
    'the key does not match its type':
        'la llave no coincide con su tipo',
    'RSA keys need at least {n} bits':
        'las llaves RSA necesitan al menos {n} bits',
    'break-glass needs a FIDO2 hardware key (ssh-keygen -t ed25519-sk -O verify-required)':
        'el rompecristales exige una llave física FIDO2 (ssh-keygen -t ed25519-sk -O verify-required)',
    'that key is already enrolled as {name} ({id})':
        'esa llave ya está dada de alta como {name} ({id})',
    'no command':
        'sin comando',
    'command too long or with control characters':
        'comando demasiado largo o con caracteres de control',
    'from outside, break-glass only covers what can be undone: {ops}':
        'desde fuera, el rompecristales solo cubre lo que se puede deshacer: {ops}',
    "sensitive changes need this device connected from inside the server's network":
        'los cambios sensibles exigen este equipo conectado desde dentro de la red del servidor',
    'arx remote ({name}, {origin}): refused «{cmd}»: {why}':
        'arx remote ({name}, {origin}): rechazado «{cmd}»: {why}',
    '⏳ Scheduled for {at} UTC (in {m} min). Every alert channel was told; cancel it with:  arx remote cancel {id}':
        '⏳ Programado para las {at} UTC (dentro de {m} min). Se avisó por todos los canales; cancélalo con:  arx remote cancel {id}',
    '🔐 arx remote: {name} ran «{cmd}» from {origin} ({where}).':
        '🔐 arx remote: {name} ejecutó «{cmd}» desde {origin} ({where}).',
    'arx remote: unknown or disabled device {id} from {origin}':
        'arx remote: equipo desconocido o desactivado {id} desde {origin}',
    'arx remote break-glass {id} ran «{cmd}»: {msg}':
        'arx remote rompecristales {id} ejecutó «{cmd}»: {msg}',
    '🔐 Break-glass {id} ran «{cmd}» (asked by {name} from {origin}): {msg}':
        '🔐 El rompecristales {id} ejecutó «{cmd}» (lo pidió {name} desde {origin}): {msg}',
    'No break-glass changes.':
        'No hay cambios de rompecristales.',
    'Nothing from arx remote yet.':
        'Todavía nada por arx remote.',
    'account {a}: already there':
        'cuenta {a}: ya existía',
    '⚠ sshd_config does not include sshd_config.d/: the key options (restrict, forced command) still apply':
        '⚠ sshd_config no incluye sshd_config.d/: siguen valiendo las opciones de la llave (restrict, orden forzada)',
    '⚠ sshd has {d}: add {a} to it or it will not be able to log in':
        '⚠ sshd tiene {d}: añade {a} o no podrá entrar',
    '6-digit code: new. Add it to your authenticator (it is also the Telegram one):':
        'código de 6 dígitos: nuevo. Añádelo a tu autenticador (es también el de Telegram):',
    'account {a} removed':
        'cuenta {a} eliminada',
    'manage Arx from another terminal over SSH, safely: init, add, remove, status':
        'administrar Arx desde otra terminal por SSH, con seguridad: init, add, remove, status',
    'the channel, its devices and what is scheduled':
        'el canal, sus equipos y lo programado',
    'create the arx-admin account, its sudoers rule and its sshd block (your word)':
        'crear la cuenta arx-admin, su regla de sudoers y su bloque de sshd (tu palabra)',
    'enroll a device by its SSH public key (your word)':
        'dar de alta un equipo por su llave pública SSH (tu palabra)',
    'the public key line (ssh-ed25519 AAAA… comment)':
        'la línea de la llave pública (ssh-ed25519 AAAA… comentario)',
    'a .pub file':
        'un fichero .pub',
    "it may make sensitive changes, but only when connected from inside the server's network":
        'puede hacer cambios sensibles, pero solo conectado desde dentro de la red del servidor',
    'from outside too, delayed and announced (needs a FIDO2 sk- key with a PIN)':
        'también desde fuera, con espera y aviso (exige una llave FIDO2 sk- con PIN)',
    'remove a device (no word: it only hardens)':
        'retirar un equipo (sin palabra: solo endurece)',
    'cancel a scheduled break-glass change':
        'cancelar un cambio de rompecristales programado',
    'break-glass changes: scheduled, done, cancelled':
        'cambios de rompecristales: programados, hechos, cancelados',
    'what was done over arx remote':
        'lo que se hizo por arx remote',
    'remove the channel: keys, sudoers, sshd block and the account':
        'quitar el canal: llaves, sudoers, bloque de sshd y la cuenta',
    'This needs root:  sudo arx remote …':
        'Hace falta root:  sudo arx remote …',
    'arx remote: {v}':
        'arx remote: {v}',
    '  inside the network: {v}':
        '  dentro de la red: {v}',
    '✓ {name} enrolled as {id}: {lvl}':
        '✓ {name} dado de alta como {id}: {lvl}',
    'the key is not valid base64':
        'la llave no es base64 válido',
    '⚠ the command failed ({name})':
        '⚠ el comando falló ({name})',
    'arx remote ({name}, {origin}): wrong code for «{cmd}»':
        'arx remote ({name}, {origin}): código incorrecto para «{cmd}»',
    'arx remote ({name}, {origin}): wrong word for «{cmd}»':
        'arx remote ({name}, {origin}): palabra incorrecta para «{cmd}»',
    'unknown device':
        'equipo desconocido',
    'no scheduled change with id {id}':
        'no hay ningún cambio programado con id {id}',
    'account {a}: created (no password, key only)':
        'cuenta {a}: creada (sin contraseña, solo llave)',
    "\nYour package manager did not answer (no network, or a proxy it cannot reach): what is waiting in your distribution's repository could not be checked. It is checked again on the next update (arx vulns update).":
        "\nTu gestor de paquetes no contestó (sin red, o un proxy al que no llega): lo que espera en el repositorio de tu distribución no se pudo comprobar. Se vuelve a comprobar en la próxima actualización (arx vulns update).",
    "→ {f} (your package manager did not answer)":
        "→ {f} (tu gestor de paquetes no contestó)",
    "Arx runs itself with its own Python interpreter instead (python -m arx.cli)":
        "Arx se lanza con su propio intérprete de Python en su lugar (python -m arx.cli)",
    "{file} is not only root's: Arx does not take the proxy nor the language from it":
        "{file} no es solo de root: Arx no toma de él ni el proxy ni el idioma",
    "sudo chown root:root {file} && sudo chmod go-w {file}":
        "sudo chown root:root {file} && sudo chmod go-w {file}",
    "✗ others than root can write Arx's interpreter or package ({who}): the service is not installed (leave them to root only: chown root, chmod go-w)":
        '✗ otros además de root pueden escribir el intérprete o el paquete de Arx ({who}): no se instala el servicio (déjalos solo para root: chown root, chmod go-w)',
    "{file} is a link (to {target}): Arx does not follow links to take the proxy or the language, so it uses neither; that whole path is root's, so on a system whose /etc is made of links (NixOS) this is expected":
        '{file} es un enlace (a {target}): Arx no sigue enlaces para tomar el proxy ni el idioma, así que no usa ninguno; todo ese camino es de root, así que en un sistema con /etc hecho de enlaces (NixOS) es lo esperado',
    'nothing to do if your /etc is made of links (NixOS); otherwise, make {file} a regular file of root':
        'nada que hacer si tu /etc está hecho de enlaces (NixOS); si no, haz de {file} un fichero normal de root',
    "others than root can write Arx's interpreter or package ({who}): nothing installed (leave them to root only: chown root, chmod go-w)":
        'otros además de root pueden escribir el intérprete o el paquete de Arx ({who}): no se instala nada (déjalos solo para root: chown root, chmod go-w)',
    "others than root can write Arx's interpreter or package ({who}): they would be root through Arx's service and arx remote":
        'otros además de root pueden escribir el intérprete o el paquete de Arx ({who}): serían root a través del servicio de Arx y de arx remote',
    "leave Arx's interpreter and package (and the folders above them) to root only: chown root, chmod go-w":
        'deja el intérprete y el paquete de Arx (y las carpetas de encima) solo para root: chown root, chmod go-w',
    "others than root can write in /usr/local ({who}): the package manager runs with the system folders only":
        "en /usr/local puede escribir alguien que no es root ({who}): el gestor de paquetes corre solo con las carpetas del sistema",
    "leave /usr/local, /usr/local/bin and /usr/local/sbin to root only (chown root, chmod go-w)":
        "deja /usr/local, /usr/local/bin y /usr/local/sbin solo para root (chown root, chmod go-w)",
    "the containers are not inspected":
        "no se miran los contenedores",
    "no blocks nor confinement in the firewall":
        "sin bloqueos ni confinamiento en el cortafuegos",
    "no kernel audit rules":
        "sin reglas de auditoría del núcleo",
    "the kernel audit log is not read":
        "no se lee el registro de auditoría del núcleo",
    "the SSH settings are neither checked nor proposed":
        "la configuración de SSH ni se comprueba ni se propone",
    "what sudo grants is read from sudoers only":
        "lo que concede sudo se lee solo de sudoers",
    "no recovery snapshots of ZFS":
        "sin instantáneas de recuperación de ZFS",
    "the ZFS pools are not checked":
        "no se comprueban los pools de ZFS",
    "no recovery snapshots of Btrfs":
        "sin instantáneas de recuperación de Btrfs",
    "no recovery snapshots of LVM":
        "sin instantáneas de recuperación de LVM",
    "arx scan uses its own YARA engine":
        "arx scan usa su propio motor de YARA",
    "osquery is not queried":
        "no se consulta osquery",
    "ufw is not used for blocks":
        "no se usa ufw para los bloqueos",
    "the journal is not read":
        "no se lee el diario",
    "services are not managed":
        "no se gestionan los servicios",
    "{name} is at {path}, outside the system folders: Arx does not run it from there ({effect})":
        "{name} está en {path}, fuera de las carpetas del sistema: Arx no lo ejecuta desde ahí ({effect})",
    "install {name} from your distribution's packages: Arx runs system programs from /usr/sbin, /usr/bin, /sbin and /bin":
        "instala {name} con los paquetes de tu distribución: Arx ejecuta los programas del sistema desde /usr/sbin, /usr/bin, /sbin y /bin",
    "⚠ sshd could not be run from the system folders to check the {a} block: left out (the key options still restrict it)":
        "⚠ no se pudo ejecutar sshd desde las carpetas del sistema para probar el bloque de {a}: se deja fuera (las "
        "opciones de la llave lo siguen limitando)",
    '⚠ sshd -t rejected the {a} block: left out (the key options still restrict it)':
        '⚠ sshd -t rechazó el bloque de {a}: queda fuera (las opciones de la llave la siguen restringiendo)',
    'sshd: {f}':
        'sshd: {f}',
    'removed {f}':
        'eliminado {f}',
    '  devices: none (sudo arx remote add <name> --key-file ~/.ssh/id_ed25519.pub [--trusted])':
        '  equipos: ninguno (sudo arx remote add <nombre> --key-file ~/.ssh/id_ed25519.pub [--trusted])',
    '  ⏳ {n} break-glass change(s) scheduled: arx remote queue':
        '  ⏳ {n} cambio(s) de rompecristales programado(s): arx remote queue',
    '  connect:  ssh -t {a}@{h}   (a console)   ·   ssh {a}@{h} status   (one command)':
        '  conectar:  ssh -t {a}@{h}   (una consola)   ·   ssh {a}@{h} status   (un comando)',
    '✓ Ready. Enroll a device:  sudo arx remote add laptop --key-file ~/.ssh/id_ed25519.pub --trusted':
        '✓ Listo. Da de alta un equipo:  sudo arx remote add portatil --key-file ~/.ssh/id_ed25519.pub --trusted',
    '✓ removed':
        '✓ retirado',
    'no device {id}':
        'no hay ningún equipo {id}',
    'nothing to remove':
        'nada que quitar',
    'Your 6-digit code: ':
        'Tu código de 6 dígitos: ',
    'inside':
        'dentro',
    'outside':
        'fuera',
    'inside the network':
        'dentro de la red',
    'outside the network':
        'fuera de la red',
    '⚠ {f} already had changes waiting for your decision: the new account will show up there too':
        '⚠ {f} ya tenía cambios esperando tu decisión: la cuenta nueva también saldrá ahí',
    'visudo rejected the sudoers rule: nothing installed':
        'visudo rechazó la regla de sudoers: no se instaló nada',
    'could not read the command':
        'no se pudo leer el comando',
    'ready (account {a})':
        'listo (cuenta {a})',
    'not set up: sudo arx remote init':
        'sin configurar: sudo arx remote init',
    'none detected (remote.local_nets)':
        'ninguna detectada (remote.local_nets)',
    'cannot read {f}: {e}':
        'no se puede leer {f}: {e}',
    'could not create {a}: {e}':
        'no se pudo crear {a}: {e}',
    '✋ Cancel it':
        '✋ Cancelarlo',
    'cancel the remote change {ref}':
        'cancelar el cambio remoto {ref}',
    '⚠ arx remote: wrong authorization word from {name} ({origin}) for «{cmd}».':
        '⚠ arx remote: palabra de autorización incorrecta desde {name} ({origin}) para «{cmd}».',
    'The device is now disabled: re-enable it on the server with  arx remote enable {id}':
        'El equipo queda desactivado: reactívalo en el servidor con  arx remote enable {id}',
    'arx remote: device {id} disabled after {n} wrong words':
        'arx remote: equipo {id} desactivado tras {n} palabras incorrectas',
    'arx remote: device {id} enabled again':
        'arx remote: equipo {id} reactivado',
    'enable again a device disabled after wrong words (your word)':
        'reactivar un equipo desactivado por palabras incorrectas (tu palabra)',
    '✓ enabled':
        '✓ reactivado',
    # rc14 · cuentas de Arx
    'an account name has 3 to 32 characters: lowercase letters, digits and . - _, starting with a letter':
        'un nombre de cuenta tiene de 3 a 32 caracteres: minúsculas, dígitos y . - _, y empieza por letra',
    '{name} is reserved':
        '{name} está reservado',
    'the security key needs {lo} to {hi} characters (a phrase is fine)':
        'la clave de seguridad necesita de {lo} a {hi} caracteres (vale una frase)',
    'that key is too common or too repetitive':
        'esa clave es demasiado común o repetitiva',
    'the key cannot contain the account name':
        'la clave no puede contener el nombre de la cuenta',
    'account {name} created as superadmin (by {by})':
        'cuenta {name} creada como superadmin (por {by})',
    'account {name} ({role}) invited by {actor}':
        'cuenta {name} ({role}) invitada por {actor}',
    '👤 Arx: {actor} invited {name} as {role}.':
        '👤 Arx: {actor} invitó a {name} como {role}.',
    'account {name} completed its enrollment':
        'la cuenta {name} completó su alta',
    'account {name} created as {role} by {actor}':
        'cuenta {name} creada como {role} por {actor}',
    '👤 Arx: {actor} created the account {name} ({role}).':
        '👤 Arx: {actor} creó la cuenta {name} ({role}).',
    'account {name} removed by {actor}':
        'cuenta {name} borrada por {actor}',
    '👤 Arx: {actor} removed the account {name}.':
        '👤 Arx: {actor} borró la cuenta {name}.',
    'account {name} removed':
        'cuenta {name} borrada',
    'permissions of {name}: {old} → {new} (by {actor})':
        'permisos de {name}: {old} → {new} (por {actor})',
    'permissions of {name}: {p}':
        'permisos de {name}: {p}',
    '{o} offered the superadmin role to {t}':
        '{o} ofreció el puesto de superadmin a {t}',
    '👑 Arx: {o} offered the superadmin role to {t}. It takes effect when {t} accepts (24 h).':
        '👑 Arx: {o} ofreció el puesto de superadmin a {t}. Vale cuando {t} lo acepte (24 h).',
    'offered to {t}: it takes effect when {t} accepts with their key and code (24 h)':
        'ofrecido a {t}: vale cuando {t} lo acepte con su clave y su código (24 h)',
    '{t} is now the superadmin (handed over by {o})':
        '{t} es ahora el superadmin (lo entregó {o})',
    '👑 Arx: {t} is now the superadmin; {o} stays as admin.':
        '👑 Arx: {t} es ahora el superadmin; {o} queda como admin.',
    'you are now the superadmin; {o} stays as admin':
        'ahora eres el superadmin; {o} queda como admin',
    '{a} asked for the superadmin role ({n}/{m})':
        '{a} pidió el puesto de superadmin ({n}/{m})',
    'noted ({n} of {m} admins)':
        'anotado ({n} de {m} admins)',
    'the superadmin {o} vetoed the claim for the role':
        'el superadmin {o} vetó la petición del puesto',
    '👑 Arx: {o} vetoed the claim for the superadmin role.':
        '👑 Arx: {o} vetó la petición del puesto de superadmin.',
    'vetoed':
        'vetado',
    'emergency succession: {n} is now the superadmin':
        'sucesión de emergencia: {n} es ahora el superadmin',
    '👑 Arx: emergency succession done, {n} is now the superadmin.':
        '👑 Arx: sucesión de emergencia hecha, {n} es ahora el superadmin.',
    'account {name} recovered with its seed: new key, new code, new seed':
        'cuenta {name} recuperada con su semilla: clave, código y semilla nuevos',
    '🔑 Arx: the account {name} was recovered with its seed (new key, new authenticator code, new seed). If it was not you, act now.':
        '🔑 Arx: la cuenta {name} se recuperó con su semilla (clave nueva, código del autenticador nuevo y semilla nueva). Si no fuiste tú, actúa ya.',
    'account {name} changed its security key':
        'la cuenta {name} cambió su clave de seguridad',
    'security key changed':
        'clave de seguridad cambiada',
    'unknown or disabled account':
        'cuenta desconocida o desactivada',
    'Security key: ':
        'Clave de seguridad: ',
    '{name} authorized: {action}':
        '{name} autorizó: {action}',
    'unknown account':
        'cuenta desconocida',
    'wrong or already used code':
        'código incorrecto o ya usado',
    'the role is admin or subadmin (there is only one superadmin: use transfer)':
        'el rol es admin o subadmin (superadmin hay uno solo: usa transfer)',
    '🚨 Arx: {a} asks for the superadmin role ({n} of {m} admins). The superadmin can veto it with  arx account veto':
        '🚨 Arx: {a} pide el puesto de superadmin ({n} de {m} admins). El superadmin puede vetarlo con  arx account veto',
    'nobody is asking for the role':
        'nadie está pidiendo el puesto',
    '⛔ {name} has no «{perm}» permission for this':
        '⛔ {name} no tiene el permiso «{perm}» para esto',
    '{name} has no «{perm}» permission for {action}':
        '{name} no tiene el permiso «{perm}» para {action}',
    'there are already accounts: the superadmin is {o}':
        'ya hay cuentas: el superadmin es {o}',
    '{actor} cannot create a {role} account':
        '{actor} no puede crear una cuenta {role}',
    'the account {name} already exists':
        'la cuenta {name} ya existe',
    'there is no invitation for {name}':
        'no hay ninguna invitación para {name}',
    'wrong or expired enrollment code':
        'código de alta incorrecto o caducado',
    'no account {name}':
        'no hay ninguna cuenta {name}',
    '{actor} cannot remove {name}':
        '{actor} no puede borrar {name}',
    'only a subadmin has a list of permissions':
        'solo un subadmin tiene una lista de permisos',
    '{actor} cannot change {name}':
        '{actor} no puede cambiar {name}',
    'only the superadmin can hand over the role':
        'solo el superadmin puede entregar el puesto',
    'the role goes to an active admin account':
        'el puesto pasa a una cuenta admin activa',
    'there is no role handover waiting for {t}':
        'no hay ninguna entrega del puesto esperando a {t}',
    'only an active admin can ask for the superadmin role':
        'solo un admin activo puede pedir el puesto de superadmin',
    'only the superadmin can veto':
        'solo el superadmin puede vetar',
    'account {name}: wrong recovery seed':
        'cuenta {name}: semilla de recuperación incorrecta',
    'the recovery words do not match':
        'las palabras de recuperación no coinciden',
    'It passes at {at} UTC unless vetoed.':
        'Pasa a las {at} UTC si nadie lo veta.',
    'Arx account: ':
        'Cuenta de Arx: ',
    'Authenticator code: ':
        'Código del autenticador: ',
    '\nAdd this account to your authenticator app (Google Authenticator, Microsoft Authenticator…):':
        '\nAñade esta cuenta a tu aplicación de autenticación (Google Authenticator, Microsoft Authenticator…):',
    '  Key to type by hand: {k}':
        '  Clave para escribir a mano: {k}',
    '  Or this link: {u}':
        '  O este enlace: {u}',
    '\nYour 12 recovery words. Write them on paper NOW and keep them off this server (a safe). They are shown only once; with them and root on this server you can get back in if you lose your phone or your computer:':
        '\nTus 12 palabras de recuperación. Escríbelas en papel AHORA y guárdalas fuera de este servidor (una caja fuerte). Se muestran una sola vez; con ellas y root en este servidor puedes volver a entrar si pierdes el teléfono o el ordenador:',
    'the Arx accounts: superadmin, admins and subadmins':
        'las cuentas de Arx: superadmin, admins y subadmins',
    'the accounts, their roles and permissions':
        'las cuentas, sus roles y sus permisos',
    'create the superadmin (a new install, or moving on from the authorization word)':
        'crear el superadmin (una instalación nueva, o al dejar la palabra de autorización)',
    'invite someone as admin or subadmin: they choose their own key':
        'invitar a alguien como admin o subadmin: elige su propia clave',
    'for a subadmin: read, operate, decide, maintain, configure':
        'para un subadmin: read, operate, decide, maintain, configure',
    'complete your enrollment with the code you were given':
        'completar tu alta con el código que te dieron',
    'remove an account below yours':
        'borrar una cuenta por debajo de la tuya',
    "change a subadmin's permissions":
        'cambiar los permisos de un subadmin',
    'comma-separated: read, operate, decide, maintain, configure':
        'separados por comas: read, operate, decide, maintain, configure',
    'change your security key':
        'cambiar tu clave de seguridad',
    'offer the superadmin role to an admin':
        'ofrecer el puesto de superadmin a un admin',
    'accept the superadmin role you were offered':
        'aceptar el puesto de superadmin que te ofrecieron',
    'emergency: ask for the superadmin role (two admins, 72 h, it can be vetoed)':
        'emergencia: pedir el puesto de superadmin (dos admins, 72 h, se puede vetar)',
    'the superadmin vetoes an emergency claim':
        'el superadmin veta una petición de emergencia',
    'with your 12 recovery words and root on this server: a new key, code and words':
        'con tus 12 palabras de recuperación y root en este servidor: clave, código y palabras nuevos',
    'New security key (12-128 characters; a phrase is fine): ':
        'Clave de seguridad nueva (12-128 caracteres; vale una frase): ',
    'The account stays pending: finish it with  arx account recover {name}  and your recovery words.':
        'La cuenta queda pendiente: termínala con  arx account recover {name}  y tus palabras de recuperación.',
    'This needs root:  sudo arx account …':
        'Hace falta root:  sudo arx account …',
    '✓ {name} is the superadmin of Arx on this server.':
        '✓ {name} es el superadmin de Arx en este servidor.',
    'Enrollment code you were given: ':
        'Código de alta que te dieron: ',
    'Your 12 recovery words, separated by spaces: ':
        'Tus 12 palabras de recuperación, separadas por espacios: ',
    '✓ Recovered: new key. Now a new authenticator entry and new recovery words (the old ones stop working).':
        '✓ Recuperada: clave nueva. Ahora, una entrada nueva en el autenticador y palabras de recuperación nuevas (las anteriores dejan de valer).',
    '✓ Invited. Give {name} this enrollment code (valid 48 h, once): {code}':
        '✓ Invitación hecha. Dale a {name} este código de alta (vale 48 h, una vez): {code}',
    '  {name} completes it on this server with:  sudo arx account enroll {name}':
        '  {name} lo completa en este servidor con:  sudo arx account enroll {name}',
    'Repeat it: ':
        'Repítela: ',
    'Code your app shows now (6 digits): ':
        'Código que muestra tu aplicación ahora (6 dígitos): ',
    '✓ Authenticator verified.':
        '✓ Autenticador comprobado.',
    'Word number {n}: ':
        'Palabra número {n}: ',
    '✓ Recovery words noted.':
        '✓ Palabras de recuperación anotadas.',
    'those are not the words: look at what you wrote':
        'esas no son las palabras: mira lo que escribiste',
    'No Arx accounts yet: the authorization word still works. Create the superadmin:  sudo arx account init <name>':
        'Todavía no hay cuentas de Arx: la palabra de autorización sigue valiendo. Crea el superadmin:  sudo arx account init <nombre>',
    '⚠ Only one person governs Arx here: if they lose their phone and their recovery words, nobody can. Invite an admin:  sudo arx account invite <name> --role admin':
        '⚠ Aquí gobierna Arx una sola persona: si pierde su teléfono y sus palabras de recuperación, nadie podrá. Invita a un admin:  sudo arx account invite <nombre> --role admin',
    '\n🚨 Emergency claim for the superadmin role by {who}.':
        '\n🚨 Petición de emergencia del puesto de superadmin por {who}.',
    'There are already accounts: the superadmin is {o}.':
        'Ya hay cuentas: el superadmin es {o}.',
    'they do not match':
        'no coinciden',
    'the Arx account this device acts as (rc14; default: yours)':
        'la cuenta de Arx con la que actúa este equipo (rc14; por defecto, la tuya)',
    'this device belongs to no active account (arx remote add … --account)':
        'este equipo no pertenece a ninguna cuenta activa (arx remote add … --account)',
    'the account {a} has no «{p}» permission':
        'la cuenta {a} no tiene el permiso «{p}»',
    'you can only add devices to your own account or to accounts below yours':
        'solo puedes añadir equipos a tu cuenta o a las que están por debajo de la tuya',
    'API key (shown as ***): ':
        'Clave de la API (se ve como ***): ',
    'AbuseIPDB API key (shown as ***): ':
        'Clave de la API de AbuseIPDB (se ve como ***): ',
    'CrowdSec bouncer key (shown as ***): ':
        'Clave del bouncer de CrowdSec (se ve como ***): ',
    '\n2) Superadmin account  (required: the person responsible for Arx on this server)':
        '\n2) Cuenta de superadmin  (obligatoria: la persona responsable de Arx en este servidor)',
    '   Each person who governs Arx has an account with their own security key, an authenticator code (Google or Microsoft Authenticator) and 12 recovery words. This is the first one.':
        '   Cada persona que gobierna Arx tiene una cuenta con su propia clave de seguridad, un código de autenticador (Google o Microsoft Authenticator) y 12 palabras de recuperación. Esta es la primera.',
    '   Your name as it should appear':
        '   Tu nombre tal como debe aparecer',
    '   ✓ Superadmin {name} created. Their authenticator key and recovery words are in {path} (0600): hand it over and delete it.':
        '   ✓ Superadmin {name} creado. Su clave del autenticador y sus palabras de recuperación están en {path} (0600): entrégalo y bórralo.',
    'There are Arx accounts already: change settings with  arx config  (it asks an account for its key and code). An answers file is for a first install.':
        'Ya hay cuentas de Arx: cambia la configuración con  arx config  (pide una cuenta, su clave y su código). Un fichero de respuestas es para una primera instalación.',
    'The answers need the superadmin account ("admin_name" and "admin_key", which can be "env:NAME")':
        'Las respuestas necesitan la cuenta del superadmin («admin_name» y «admin_key», que puede ser «env:NOMBRE»)',
    '\n2) Arx accounts: superadmin {o} (manage them with  arx account)':
        '\n2) Cuentas de Arx: superadmin {o} (se gestionan con  arx account)',
    'Recovery words: {w}':
        'Palabras de recuperación: {w}',
    'No superadmin: setup cancelled, nothing was saved.':
        'Sin superadmin: configuración cancelada, no se guardó nada.',
    '   Account name (3-32: lowercase letters, digits, . - _)':
        '   Nombre de la cuenta (3-32: minúsculas, dígitos, . - _)',
    'Authenticator key: {k}':
        'Clave del autenticador: {k}',
    'Arx · enrollment of the superadmin {name}. Add the key to your authenticator, keep the 12 words on paper off the server, then DELETE this file.':
        'Arx · alta del superadmin {name}. Añade la clave a tu autenticador, guarda las 12 palabras en papel fuera del servidor y después BORRA este fichero.',
    '{c} now acts as the account {name}':
        '{c} actúa ahora como la cuenta {name}',
    '{c} now acts as the account {name}: its codes and its permissions.':
        '{c} actúa ahora como la cuenta {name}: con sus códigos y sus permisos.',
    'unknown channel {c} (telegram or console)':
        'canal desconocido {c} (telegram o console)',
    'no account':
        'no hay cuenta',
    'no active account {name}':
        'no hay ninguna cuenta activa {name}',
    'which account Telegram or the web console act as (a dedicated subadmin; with none, the channel only reads and hardens)':
        'como qué cuenta actúan Telegram o la consola web (un subadmin dedicado; sin ninguno, el canal solo lee y endurece)',
    'the account; without it, shows the current one':
        'la cuenta; sin ella, muestra la actual',
    'No Arx accounts yet: create the superadmin first (sudo arx account init <name>).':
        'Aún no hay cuentas de Arx: crea primero el superadmin (sudo arx account init <nombre>).',
    '{c} acts as {a}':
        '{c} actúa como {a}',
    "6-digit codes: each key belongs to an account and uses that account's codes (arx remote add … --account <account>).":
        'Códigos de 6 dígitos: cada llave pertenece a una cuenta y usa los códigos de esa cuenta (arx remote add … --account <cuenta>).',
    'Not allowed: {why}.':
        'No permitido: {why}.',
    'Nothing was done: {why}.':
        'No se hizo nada: {why}.',
    'The console acts as the account {a}: its codes and its permissions (change it with  arx account channel console <account>).':
        'La consola actúa como la cuenta {a}: con sus códigos y sus permisos (cámbialo con  arx account channel console <cuenta>).',
    '⚠ No Arx accounts yet: the shared authorization word still works. Create the superadmin (its own key, authenticator and recovery words):  sudo arx account init <name>':
        '⚠ Aún no hay cuentas de Arx: sigue valiendo la palabra de autorización compartida. Crea el superadmin (con su propia clave, su autenticador y sus palabras de recuperación):  sudo arx account init <nombre>',
    'This needs root:  sudo arx pause <time>':
        'Esto necesita root:  sudo arx pause <tiempo>',
    '⚠ Say how long, between 5 minutes and 4 hours: 30m, 90m, 2h, 4h':
        '⚠ Di cuánto tiempo, entre 5 minutos y 4 horas: 30m, 90m, 2h, 4h',
    'This needs root:  sudo arx resume':
        'Esto necesita root:  sudo arx resume',
    'a maintenance pause, 5 min to 4 h: Arx keeps watching and still contains the unequivocal, does not act on what is only new, and resumes on its own':
        'una pausa de mantenimiento, de 5 min a 4 h: Arx sigue mirando y conteniendo lo inequívoco, no actúa sobre lo que solo es nuevo y se reanuda solo',
    '30m, 90m, 2h… (without it: is Arx paused?)':
        '30m, 90m, 2h… (sin él: ¿está Arx en pausa?)',
    'what you are doing (it goes in the alert and the sealed log)':
        'qué vas a hacer (va en el aviso y en el registro sellado)',
    'end the maintenance pause now':
        'terminar ya la pausa de mantenimiento',
    'Arx is not paused. Pause it for maintenance:  sudo arx pause 2h --reason "…"  (5 min to 4 h; it resumes on its own)':
        'Arx no está en pausa. Para un mantenimiento:  sudo arx pause 2h --reason "…"  (de 5 min a 4 h; se reanuda solo)',
    'Usage: /pause <30m-4h> <code>, between 5 minutes and 4 hours.':
        'Uso: /pausa <30m-4h> <código>, entre 5 minutos y 4 horas.',
    'from Telegram':
        'desde Telegram',
    'maintenance pause until {t} UTC by {by}: {why}':
        'pausa de mantenimiento hasta las {t} UTC, de {by}: {why}',
    '⏸ Maintenance pause until {t} UTC ({by}: {why}) · only the unequivocal is contained · arx resume':
        '⏸ Pausa de mantenimiento hasta las {t} UTC ({by}: {why}) · solo se contiene lo inequívoco · arx resume',
    'maintenance pause over: Arx acts again as before':
        'terminó la pausa de mantenimiento: Arx vuelve a actuar como antes',
    '▶ Arx: the maintenance pause is over; it acts again as before.':
        '▶ Arx: terminó la pausa de mantenimiento; vuelve a actuar como antes.',
    "⏸ Arx: {d}. It keeps watching and still contains the unequivocal; it does not act on what is only new. If it wasn't you, end it now: /resume here or  arx resume  on the server":
        '⏸ Arx: {d}. Sigue mirando y conteniendo lo inequívoco; no actúa sobre lo que solo es nuevo. Si no fuiste tú, termínala ya: /reanudar aquí o  arx resume  en el servidor',
    '⏸ Paused until {t} UTC (it resumes on its own). Arx keeps watching and recording, and still contains a confirmed intrusion, ransomware or a reverse shell; it does not act on what is only new. End it earlier with  arx resume':
        '⏸ En pausa hasta las {t} UTC (se reanuda sola). Arx sigue mirando y registrándolo todo, y sigue conteniendo una intrusión confirmada, un ransomware o una shell inversa; no actúa sobre lo que solo es nuevo. Termínala antes con  arx resume',
    'maintenance pause ended early by {by}':
        '{by} terminó antes la pausa de mantenimiento',
    '▶ Arx: {by} ended the maintenance pause; it acts again as before.':
        '▶ Arx: {by} terminó la pausa de mantenimiento; vuelve a actuar como antes.',
    '▶ Pause over: Arx acts again as before.':
        '▶ Pausa terminada: Arx vuelve a actuar como antes.',
    'a pause lasts between 5 minutes and 4 hours':
        'una pausa dura entre 5 minutos y 4 horas',
    'Arx is not paused.':
        'Arx no está en pausa.',
    'This needs root:  sudo arx authorize-upgrade …':
        'Esto necesita root:  sudo arx authorize-upgrade …',
    'Say what to allow:  --to <older version>  or  --remove':
        'Di qué permitir:  --to <versión anterior>  o  --remove',
    'Without Arx accounts no permit is needed (create the superadmin:  sudo arx account init <name>).':
        'Sin cuentas de Arx no hace falta permiso (crea el superadmin:  sudo arx account init <nombre>).',
    'allow going back to an older Arx or removing it, for 15 min (an account with «configure»; upgrading needs nothing)':
        'permitir volver a un Arx anterior o quitarlo, durante 15 min (una cuenta con «configure»; actualizar no pide nada)',
    'the exact older version to go back to':
        'la versión anterior exacta a la que volver',
    'allow removing Arx':
        'permitir quitar Arx',
    'for the package scripts: exit 0 if it is allowed':
        'para los scripts del paquete: sale con 0 si está permitido',
    '{by} allowed removing Arx for 15 min':
        '{by} permitió quitar Arx durante 15 min',
    '{by} allowed going back to Arx {to} for 15 min':
        '{by} permitió volver a Arx {to} durante 15 min',
    'someone tried to remove Arx without a permit':
        'alguien intentó quitar Arx sin permiso',
    'someone tried to take Arx back to {to} without a permit':
        'alguien intentó volver a Arx {to} sin permiso',
    'arx: {d}. An account with «configure» allows it for 15 min:  sudo arx authorize-upgrade {how}':
        'arx: {d}. Una cuenta con «configure» lo permite durante 15 min:  sudo arx authorize-upgrade {how}',
    'unknown permit {w}':
        'permiso desconocido {w}',
    'say the exact version:  --to 0.1.0rc13':
        'di la versión exacta:  --to 0.1.0rc13',
    '{to} is not older than this Arx ({v}): upgrading needs no permit':
        '{to} no es anterior a este Arx ({v}): actualizar no necesita permiso',
    "If it wasn't you, someone has that account's key and code.":
        'Si no fuiste tú, alguien tiene la clave y el código de esa cuenta.',
    ' The self-protection window is open too.':
        ' La ventana de la autoprotección también está abierta.',
    ' ⚠ The gate did not open the self-protection window ({why}): open it too with  sudo arx protect unlock':
        ' ⚠ El gate no abrió la ventana de la autoprotección ({why}): ábrela también con  sudo arx protect unlock',
    ' Now:  sudo apt remove arx  (or dnf remove arx)':
        ' Ahora:  sudo apt remove arx  (o dnf remove arx)',
    ' Now install that version with your package manager.':
        ' Ahora instala esa versión con tu gestor de paquetes.',
    'Arx is being removed with the permit of {by}':
        'Arx se está quitando con el permiso de {by}',
    'Arx is going back to {to} with the permit of {by}':
        'Arx vuelve a {to} con el permiso de {by}',
    '   The chat acts as the account {a}: the codes are the ones of its authenticator, and it can do only what that account may (change it with  arx account channel telegram <account>).':
        '   El chat actúa como la cuenta {a}: los códigos son los de su autenticador y solo puede hacer lo que esa cuenta puede (cámbialo con  arx account channel telegram <cuenta>).',
    '  accounts       {n} · superadmin {o}  (arx account)':
        '  cuentas        {n} · superadmin {o}  (arx account)',
    'This server still uses the authorization word: put it in the answers ("word") to create the superadmin.':
        'Este servidor todavía usa la palabra de autorización: ponla en las respuestas ("word") para crear el superadmin.',
    '⚠ Self-protection did not take the accounts yet ({why}): the first  arx protect unlock  will ask for the previous authorization word once.':
        '⚠ La autoprotección aún no tomó las cuentas ({why}): el primer  arx protect unlock  pedirá una vez la palabra de autorización anterior.',
    'Self-protection started before the Arx accounts existed: it still holds the authorization word. Type that previous word once and it takes the accounts.':
        'La autoprotección arrancó antes de que existieran las cuentas de Arx: todavía guarda la palabra de autorización. Escribe esa palabra anterior una vez y toma las cuentas.',
    '✓ Self-protection now works with the Arx accounts.':
        '✓ La autoprotección ya funciona con las cuentas de Arx.',
    'Previous authorization word: ':
        'Palabra de autorización anterior: ',
    "Arx's self-protection now works with the Arx accounts ({names}); the authorization word no longer opens it":
        'La autoprotección de Arx ya funciona con las cuentas de Arx ({names}); la palabra de autorización ya no la abre',
    "Arx's self-protection took the account changes made by {by} (accounts: {names})":
        'La autoprotección de Arx tomó los cambios de cuentas que hizo {by} (cuentas: {names})',
    '🚨 This server is governed by Arx accounts and their file is missing or damaged: nothing can be authorized. Put /etc/arx/accounts.json back from a backup, or  sudo arx account init <name>':
        '🚨 Este servidor se gobierna con cuentas de Arx y su fichero falta o está dañado: no se puede autorizar nada. Devuelve /etc/arx/accounts.json desde una copia, o  sudo arx account init <nombre>',
    '⛔ This server is governed by Arx accounts and their file is missing or damaged (/etc/arx/accounts.json): nothing can be authorized. Put it back from a backup, or create the superadmin again with  sudo arx account init <name>  (every channel is told).':
        '⛔ Este servidor se gobierna con cuentas de Arx y su fichero falta o está dañado (/etc/arx/accounts.json): no se puede autorizar nada. Devuélvelo desde una copia, o vuelve a crear el superadmin con  sudo arx account init <nombre>  (se avisa por todos los canales).',
    'the Arx accounts file is missing or damaged; refused: {action}':
        'falta o está dañado el fichero de cuentas de Arx; denegado: {action}',
    'the Arx accounts file was lost or emptied and {name} was created as the new superadmin (by {by})':
        'se perdió o se vació el fichero de cuentas de Arx y se creó a {name} como nuevo superadmin (por {by})',
    "🚨 Arx: the accounts file was lost or emptied and {name} was created as the new superadmin. If it wasn't you, someone with root is taking over Arx on this server.":
        '🚨 Arx: se perdió o se vació el fichero de cuentas y se creó a {name} como nuevo superadmin. Si no fuiste tú, alguien con root se está quedando con Arx en este servidor.',
    '⚠ The Arx accounts file is missing or empty. Creating a new superadmin is recorded as critical and every channel is told.':
        '⚠ Falta o está vacío el fichero de cuentas de Arx. Crear un superadmin nuevo queda registrado como crítico y se avisa por todos los canales.',
    'could not read the Arx package being installed ({name}): open the window first  arx protect unlock':
        'no se pudo leer el paquete de Arx que se instala ({name}): abre antes la ventana  arx protect unlock',
    'arx: the permit could not be checked ({name}): refused':
        'arx: no se pudo comprobar el permiso ({name}): denegado',
    'package: a version Arx cannot read ({to}): refused':
        'paquete: una versión que Arx no puede leer ({to}): denegado',
    'arx: the package version cannot be read ({to}): refused':
        'arx: no se puede leer la versión del paquete ({to}): denegado',
    'the device was removed or disabled meanwhile':
        'el equipo se quitó o se desactivó mientras tanto',
    'its account no longer exists, is not active or lost the permission meanwhile':
        'su cuenta ya no existe, no está activa o perdió el permiso mientras tanto',
    'not run: {why}':
        'no se ejecutó: {why}',
    'Usage: /mute <hours> <6-digit code> (silencing alerts needs the code). /mute 0 turns them back on.':
        'Uso: /callar <horas> <código de 6 dígitos> (silenciar las alertas pide el código). /callar 0 las vuelve a activar.',
    '👤 Arx: the account {name} completed its enrollment. If {name} did not do it just now, remove the account and invite again.':
        '👤 Arx: la cuenta {name} completó su alta. Si {name} no la hizo hace un momento, borra la cuenta e invita de nuevo.',
    'someone tried to stop Arx without an Arx account (SIGTERM from systemd: systemctl stop or kill): Arx keeps guarding':
        'alguien intentó parar Arx sin una cuenta de Arx (SIGTERM de systemd: systemctl stop o kill): Arx sigue de guardia',
    'stopping the guard is what an intruder does first; to stop it on purpose: arx protect unlock (with an account)':
        'parar al guardián es lo primero que hace un intruso; para pararlo a propósito: arx protect unlock (con una cuenta)',
    "Arx's self-protection opened by the account {a} until {t} UTC":
        'La autoprotección de Arx la abrió la cuenta {a} hasta las {t} UTC',
    '{fp} accepted by {by}: it no longer counts in the attack story of {user}':
        '{fp} aceptado por {by}: deja de contar en la historia de ataque de {user}',
    # 0.1.1.1 · B104, B105 y B106 (servidor de pruebas, 2026-12-13)
    "  AI provider    ✗ {v}":
        "  proveedor IA   ✗ {v}",
    "  AI             ✗ no provider answers: no hunts, verdicts or pending decisions (rules go on)  ⚠ arx doctor":
        "  IA             ✗ ningún proveedor contesta: sin cazas, veredictos ni pendientes (las reglas siguen)  ⚠ arx doctor",
    "{prov}: {what} since {since} UTC{code} · last good answer: {good}":
        "{prov}: {what} desde el {since} UTC{code} · última respuesta buena: {good}",
    "check the network from this host and the provider status page; then:  arx ai key test {prov}":
        "revisa la red desde este servidor y la página de estado del proveedor; después:  arx ai key test {prov}",
    " (HTTP {code}: {msg})":
        " (HTTP {code}: {msg})",
    "top up the {prov} account (its console), then:  arx ai key test {prov}":
        "recarga la cuenta de {prov} (en su consola); después:  arx ai key test {prov}",
    "the {prov} key is not accepted:  arx ai key set {prov}":
        "la clave de {prov} no se acepta:  arx ai key set {prov}",
    "wait, or lower ai.pending_after_h and the hunt cadence; then:  arx ai key test {prov}":
        "espera, o baja ai.pending_after_h y la cadencia de la caza; después:  arx ai key test {prov}",
    " ({msg})":
        " ({msg})",
    "account suspended or out of balance":
        "cuenta suspendida o sin saldo",
    "the key was rejected":
        "la clave fue rechazada",
    "rate limited by the provider":
        "límite de peticiones del proveedor",
    "the provider is failing":
        "el proveedor falla",
    "could not be reached":
        "no se pudo llegar a él",
    "unexpected answer":
        "respuesta inesperada",
    "  provider       ✗ {v}":
        "  proveedor      ✗ {v}",
    "                 fix: {v}":
        "                 arreglo: {v}",
    "  AI             ✗ no provider answers: hunts, verdicts and pending decisions are paused; the deterministic defense goes on":
        "  IA             ✗ ningún proveedor contesta: cazas, veredictos y pendientes en pausa; la defensa determinista sigue",
    "slow brute force from {ip}: {fails} rejected credentials in {conns} connections over {hours} h ({reasons}; most tried user: {user})":
        "fuerza bruta lenta desde {ip}: {fails} credenciales rechazadas en {conns} conexiones a lo largo de {hours} h ({reasons}; usuario más probado: {user})",
    "{n} rejected credentials in 24 h":
        "{n} credenciales rechazadas en 24 h",
    "{n} connections that ended without logging in":
        "{n} conexiones que acabaron sin entrar",
    "{n} account names that do not exist here":
        "{n} nombres de cuenta que no existen aquí",
    "an attacker that spreads its attempts over the day: far too many rejected credentials, connections without a login or invented account names in 24 hours for anyone who is not guessing · if this address is yours: arx unblock {ip}":
        "un atacante que reparte sus intentos a lo largo del día: demasiadas credenciales rechazadas, conexiones sin entrar o nombres de cuenta inventados en 24 horas para alguien que no esté adivinando · si esta dirección es tuya: arx unblock {ip}",
    " · someone logged in from this address in the last 24 h":
        " · alguien entró desde esta dirección en las últimas 24 h",
    "{missing} block(s) were missing from the kernel while Arx's table was still there: {restored} put back":
        "faltaban bloqueos en el kernel con la tabla de Arx en pie: {restored} de {missing} repuestos",
    "not a reboot: someone with root deleted elements of Arx's sets, or nftables dropped them":
        "no fue un reinicio: alguien con root borró elementos de los sets de Arx, o nftables los descartó",
    "someone this server knows logs in from that IP: a slow stream of failures there is usually a stale password in a script, or their machine compromised; alert only, check that machine":
        "alguien que este servidor conoce entra desde esa IP: un goteo de fallos ahí suele ser una contraseña vieja en un script, o su equipo tomado; solo aviso, revisa esa máquina",
    "⚠ The AI operator has had no working provider since {since} UTC: {why}. Hunts, verdicts and pending decisions are paused; the deterministic defense goes on. Fix: {fix}":
        "⚠ El operador IA no tiene ningún proveedor que conteste desde el {since} UTC: {why}. Cazas, veredictos y pendientes quedan en pausa; la defensa determinista sigue. Arreglo: {fix}",
    "✓ The AI operator has a working provider again (it had none since {since} UTC).":
        "✓ El operador IA vuelve a tener un proveedor que contesta (no tenía ninguno desde el {since} UTC).",
    "the AI operator has no working provider: {why}":
        "el operador IA no tiene ningún proveedor que conteste: {why}",
    "the AI operator has a working provider again (it had none since {since} UTC)":
        "el operador IA vuelve a tener un proveedor que contesta (no tenía ninguno desde el {since} UTC)",
    "no provider is answering: the AI does not hunt, judge or resolve; the rules go on":
        "ningún proveedor contesta: la IA no caza, no juzga ni resuelve; las reglas siguen",
    "rejects every request (model name or parameters)":
        "rechaza todas las peticiones (nombre del modelo o parámetros)",
    "check the model name (a retired model, a parameter it no longer takes):  arx ai key set {prov} --model <model>":
        "revisa el nombre del modelo (un modelo retirado, un parámetro que ya no admite):  arx ai key set {prov} --model <modelo>",
    # 0.1.2 · cuentas
    '{channel} is closed for {name} until {date} UTC ({n} failed attempts in {d} days). Reopen it on the server:  sudo arx account reopen {name} {channel}':
        '{channel} está cerrado para {name} hasta el {date} UTC ({n} intentos fallidos en {d} días). Reábrelo en el servidor:  sudo arx account reopen {name} {channel}',
    'account {name}: {n} failed attempts through {channel} in {d} days; that channel is closed for it until someone reopens it on the server':
        'cuenta {name}: {n} intentos fallidos por {channel} en {d} días; ese canal queda cerrado para ella hasta que alguien lo reabra en el servidor',
    'account {name}: {n} failed attempts in a row through {channel}; next try in {t}':
        'cuenta {name}: {n} intentos fallidos seguidos por {channel}; el siguiente, dentro de {t}',
    'account {name}: a failed attempt through {channel}, and the attempts without a wait were already used through its other ways in; next try in {t}':
        'cuenta {name}: un intento fallido por {channel}, y los intentos sin espera ya se habían gastado por sus otras vías; el siguiente, dentro de {t}',
    'every channel':
        'todos los canales',
    'account {name}: {channel} reopened after failed attempts':
        'cuenta {name}: {channel} reabierto tras los intentos fallidos',
    '{channel} is open again for {name}':
        '{channel} vuelve a estar abierto para {name}',
    'the handover no longer stands: {o} is not the superadmin any more, or {t} is not an active admin':
        'la entrega ya no vale: {o} ya no es el superadmin, o {t} no es un admin activo',
    'wrong security key or code':
        'clave de seguridad o código incorrecto',
    'account {name}: failed authentication through {channel}':
        'cuenta {name}: autenticación fallida por {channel}',
    # canales de las cuentas y uso del permiso (0.1.2)
    "Arx's gate does not see this request come from {channel}, so it did not check the code. If Arx has just started, "
    "try again in a few seconds; for arx remote, check on the server that the device is enrolled, active and of this "
    "account:  sudo arx remote status":
        "El gate de Arx no ve que esta petición venga de {channel}, así que no comprobó el código. Si Arx acaba de "
        "arrancar, repítelo en unos segundos; con arx remote, mira en el servidor que el equipo esté dado de alta, activo "
        "y sea de esta cuenta:  sudo arx remote status",
    "{comm} (pid {pid}) asked Arx's gate to check credentials of {a} as if they came from {said}, and the gate does not "
    "see them come from there: it counts them apart":
        "{comm} (pid {pid}) pidió al gate de Arx que comprobara credenciales de {a} como si vinieran de {said}, y el gate "
        "no ve que vengan de ahí: las cuenta aparte",
    "Telegram and the console only speak through Arx's guardian, and arx remote through the command of an enrolled "
    "device: look at that process":
        "Telegram y la consola solo hablan por el guardián de Arx, y arx remote por la orden de un equipo dado de alta: "
        "mira ese proceso",
    "account {a}: too many failed attempts in 30 days through channels Arx's gate does not recognise; it checks no more "
    "of them. Its other channels go on as before":
        "cuenta {a}: demasiados intentos fallidos en 30 días por canales que el gate de Arx no reconoce; no comprueba más. "
        "Sus otros canales siguen como estaban",
    "Arx itself": "el propio Arx",
    "{tool} (pid {pid})": "{tool} (pid {pid})",
    "the permit of {a} to {what} is being used: {who} asked for it":
        "se está usando el permiso de {a} para {what}: lo pidió {who}",
    "{comm} (pid {pid}) asked for the permit of {a} to {what}; it is not a package manager, so the permit does not count "
    "as used":
        "{comm} (pid {pid}) preguntó por el permiso de {a} para {what}; no es un gestor de paquetes, así que el permiso no "
        "cuenta como usado",
    "the kernel stopped {n} more attempt(s) against Arx than its record holds between two reads: they were denied, but "
    "who made them and what they tried was not noted":
        "el núcleo paró {n} intento(s) contra Arx más de los que caben en su registro entre dos lecturas: se negaron, pero "
        "no quedó anotado quién los hizo ni qué intentó",
    "the kernel's record of attempts against Arx was full when it was read: some may have been denied without being noted":
        "el registro del núcleo de intentos contra Arx estaba lleno al leerlo: puede que se negara alguno sin quedar anotado",
    "thousands of processes trying to touch Arx at once is not normal use: look at what was running on the server then":
        "miles de procesos intentando tocar a Arx a la vez no es un uso normal: mira qué corría entonces en el servidor",
    "It is called {tool}, like a backup or antivirus tool, but its executable is not the one of a signed package, or it "
    "could not be checked: if it is yours, exclude {path} from it":
        "Se llama {tool}, como una herramienta de copia o un antivirus, pero su ejecutable no es el de un paquete firmado, o "
        "no se pudo comprobar: si es tuya, excluye {path} de ella",
    'reopen a channel closed for an account after too many failed attempts':
        'reabrir un canal cerrado para una cuenta por demasiados intentos fallidos',
    'telegram, console or remote; without it, every channel':
        'telegram, console o remote; sin él, todos los canales',
    'you can only reopen your own account or the accounts below yours':
        'solo puedes reabrir tu propia cuenta o las que están por debajo de la tuya',
    'account {name}: key {id} enrolled ({type}, {fp})':
        'cuenta {name}: llave {id} dada de alta ({type}, {fp})',
    '🔑 Arx: the account {name} enrolled a key ({type}, {fp}). From now on its critical actions need a signature from it. If it was not {name}, act now.':
        '🔑 Arx: la cuenta {name} dio de alta una llave ({type}, {fp}). Desde ahora sus acciones críticas piden una firma de esa llave. Si no fue {name}, actúa ya.',
    'account {name}: key {id} removed ({n} left)':
        'cuenta {name}: llave {id} quitada (quedan {n})',
    'key {id} removed':
        'llave {id} quitada',
    'account {name}: security key stored again with the current scrypt cost':
        'cuenta {name}: la clave de seguridad se guardó otra vez con el coste de scrypt de ahora',
    'Sign this challenge with your Arx key, on the computer that holds it (never copy the key here):':
        'Firma este desafío con tu llave de Arx, en el equipo donde la tienes (nunca copies la llave aquí):',
    'Paste the signature (from -----BEGIN SSH SIGNATURE----- to -----END SSH SIGNATURE-----):':
        'Pega la firma (desde -----BEGIN SSH SIGNATURE----- hasta -----END SSH SIGNATURE-----):',
    'only a FIDO2 hardware key can require its PIN':
        'solo una llave de hardware FIDO2 puede exigir su PIN',
    '🔑 Arx: a key of the account {name} was removed ({n} left).':
        '🔑 Arx: se quitó una llave de la cuenta {name} (quedan {n}).',
    'that is not a valid public key ({why})':
        'eso no es una llave pública válida ({why})',
    'an account holds up to {n} keys: remove one first':
        'una cuenta tiene como mucho {n} llaves: quita una antes',
    'the account {name} has no key {id}':
        'la cuenta {name} no tiene la llave {id}',
    'not an accepted public key: ssh-ed25519, ecdsa-sha2-nistp256 or a FIDO2 key (sk-ssh-ed25519, sk-ecdsa-sha2-nistp256)':
        'no es una llave pública aceptada: ssh-ed25519, ecdsa-sha2-nistp256 o una llave FIDO2 (sk-ssh-ed25519, sk-ecdsa-sha2-nistp256)',
    'that key is already enrolled (account {name})':
        'esa llave ya está dada de alta (cuenta {name})',
    'Its critical actions are back to the authenticator code, which does not resist root on the server.':
        'Sus acciones críticas vuelven al código del autenticador, que no resiste a root en el servidor.',
    'Its {n} enrolled key(s) were removed: enroll again with  sudo arx account key add':
        'Se quitaron sus {n} llave(s): dalas de alta otra vez con  sudo arx account key add',
    'Prove you hold that key: sign this with it on your computer.':
        'Demuestra que tienes esa llave: firma esto con ella en tu equipo.',
    'key {id} enrolled ({type}). From now on, what is critical for {name} (opening self-protection, the configuration, the accounts, removing or downgrading Arx) asks for your security key and a signature from one of your keys instead of the 6-digit code. Enroll a second key as a spare.':
        'llave {id} dada de alta ({type}). Desde ahora, lo crítico para {name} (abrir la autoprotección, la configuración, las cuentas, quitar o bajar Arx) pide tu clave de seguridad y una firma de una de tus llaves en vez del código de 6 dígitos. Da de alta una segunda llave de repuesto.',
    "your account's keys (an SSH or FIDO2 key): the factor whose secret is not on the server":
        'las llaves de tu cuenta (una llave SSH o FIDO2): el factor cuyo secreto no está en el servidor',
    'remove: the id of the key':
        'remove: el id de la llave',
    'the public key line (ssh-ed25519 AAAA… or sk-ssh-ed25519@openssh.com AAAA…)':
        'la línea de la llave pública (ssh-ed25519 AAAA… o sk-ssh-ed25519@openssh.com AAAA…)',
    'a name for it (laptop, yubikey…)':
        'un nombre para ella (portátil, yubikey…)',
    'a FIDO2 key made with -O verify-required: every signature must carry its PIN':
        'una llave FIDO2 creada con -O verify-required: cada firma tiene que llevar su PIN',
    'Paste the PUBLIC key (the line of your .pub file: ssh-ed25519 AAAA… or sk-ssh-ed25519@openssh.com AAAA…). To make one:  ssh-keygen -t ed25519-sk -O verify-required  (a FIDO2 key)  ·  ssh-keygen -t ed25519  (a key file, with a passphrase)':
        'Pega la llave PÚBLICA (la línea de tu fichero .pub: ssh-ed25519 AAAA… o sk-ssh-ed25519@openssh.com AAAA…). Para crear una:  ssh-keygen -t ed25519-sk -O verify-required  (una llave FIDO2)  ·  ssh-keygen -t ed25519  (una llave en fichero, con contraseña)',
    'Public key: ':
        'Llave pública: ',
    'that signature is not from that key for this challenge ({why}): nothing was enrolled':
        'esa firma no es de esa llave para este desafío ({why}): no se dio de alta nada',
    'say which key:  arx account key remove <id>  (arx account key lists them)':
        'di qué llave:  arx account key remove <id>  (arx account key las lista)',
    'No account has a key yet. For what is critical, a key is stronger than the 6-digit code. Add one:  sudo arx account key add':
        'Ninguna cuenta tiene llave todavía. Para lo crítico, una llave es más fuerte que el código de 6 dígitos. Añade una:  sudo arx account key add',
    'PIN required':
        'pide PIN',
    "⚠ Without a key: {names}. For what is critical their second factor is the 6-digit code; a key is stronger. Each of them:  sudo arx account key add  (an SSH key or, better, a FIDO2 hardware key)":
        '⚠ Sin llave: {names}. Para lo crítico su segundo factor es el código de 6 dígitos; una llave es más fuerte. Cada una:  sudo arx account key add  (una llave SSH o, mejor, una llave de hardware FIDO2)',
    "Arx's gate did not answer: nothing was authorized (is arx-gate running?  systemctl status arx-gate)":
        'El gate de Arx no contestó: no se autorizó nada (¿corre arx-gate?  systemctl status arx-gate)',
    'unknown or disabled account, or it has no permission for this':
        'cuenta desconocida o desactivada, o sin permiso para esto',
    '⚠ Self-protection still holds the accounts from before and does not take this one: nothing can be authorized with it yet. If those accounts are really gone, restart the gate (every channel is told):  sudo systemctl restart arx-gate':
        '⚠ La autoprotección sigue con las cuentas de antes y no toma esta: todavía no se puede autorizar nada con ella. Si esas cuentas se perdieron de verdad, reinicia el gate (se avisa por todos los canales):  sudo systemctl restart arx-gate',
    'Changed by hand, without an Arx account:':
        'Cambiado a mano, sin una cuenta de Arx:',
    '✓ Adopted: self-protection now holds what is on disk.':
        '✓ Adoptado: la autoprotección ya tiene lo que hay en disco.',
    "make yours what was changed by hand in Arx's files (an account with configure)":
        'hacer tuyo lo que se cambió a mano en los ficheros de Arx (una cuenta con configure)',
    'Nothing to adopt: the gate is not checking the Arx accounts here.':
        'Nada que adoptar: aquí el gate no está comprobando las cuentas de Arx.',
    '  accounts: {v}':
        '  cuentas: {v}',
    '  configuration: {v}':
        '  configuración: {v}',
    '  mode: {v}':
        '  modo: {v}',
    '  a maintenance pause by {v}':
        '  una pausa de mantenimiento de {v}',
    '✓ Nothing was changed by hand: what is on disk is what self-protection holds.':
        '✓ Nada se cambió a mano: lo que hay en disco es lo que tiene la autoprotección.',
    'Nothing was adopted. Put the files back, or run this again.':
        'No se adoptó nada. Devuelve los ficheros a como estaban, o vuelve a ejecutar esto.',
    "{by} made theirs what was changed by hand in Arx's files ({what})":
        '{by} hizo suyo lo que se cambió a mano en los ficheros de Arx ({what})',
    '⚠ Not adopted (your account cannot make that change): {v}':
        '⚠ No se adoptó (tu cuenta no puede hacer ese cambio): {v}',
    'the Arx accounts (accounts.json, secrets.json)':
        'las cuentas de Arx (accounts.json, secrets.json)',
    "Arx's configuration (config.json)":
        'la configuración de Arx (config.json)',
    "Arx's mode (mode.json)":
        'el modo de Arx (mode.json)',
    'the maintenance pause (pause.json)':
        'la pausa de mantenimiento (pause.json)',
    "Arx's files change only through Arx. If it was you, make it yours:  sudo arx protect adopt  · if it was not:  sudo "
    "arx protect revert":
        "los ficheros de Arx solo cambian a través de Arx. Si fuiste tú, hazlo tuyo:  sudo arx protect adopt  · si no "
        "fuiste tú:  sudo arx protect revert",
    "{file} is not written the way Arx writes it (a repeated key, an overlong number or damage): self-protection did not "
    "take it and keeps what it holds":
        "{file} no está escrito como lo escribe Arx (una clave repetida, un número demasiado largo o un daño): la "
        "autoprotección no lo ha tomado y se queda con lo que tiene",
    "the accounts file is missing or cannot be read (/etc/arx/accounts.json): rebuild it from what self-protection "
    "holds:  sudo arx protect revert":
        "el fichero de cuentas no está o no se puede leer (/etc/arx/accounts.json): vuelve a crearlo desde lo que tiene "
        "la autoprotección:  sudo arx protect revert",
    "{name} is damaged or not written the way Arx reads it: Arx left it where it is and authorizes nothing with it until "
    "it is right. To rebuild it from what self-protection holds:  sudo arx protect revert  ·  or, if the copy is "
    "right:  sudo cp {bak} {path}":
        "{name} está dañado o no está escrito como lo lee Arx: Arx lo ha dejado donde está y no autoriza nada con él "
        "hasta que esté bien. Para rehacerlo desde lo que tiene la autoprotección:  sudo arx protect revert  ·  o, si "
        "la copia está bien:  sudo cp {bak} {path}",
    "{file} is missing although this server is governed by Arx accounts: self-protection takes no new accounts until it "
    "is back as it was":
        "{file} no está aunque este servidor se gobierna con cuentas de Arx: la autoprotección no toma cuentas nuevas "
        "hasta que vuelva como estaba",
    "Put it back as it was (the copy Arx keeps next to it, or a backup of yours): self-protection takes it back on its "
    "own when it is exactly what it last vouched for":
        "Vuelve a ponerlo como estaba (la copia que Arx guarda a su lado, o una copia tuya): la autoprotección lo "
        "vuelve a tomar sola cuando es justo lo último que avaló",
    "{file} was changed while Arx's gate was not running ({what}): self-protection keeps what it last vouched for":
        "{file} cambió mientras el gate de Arx no estaba en marcha ({what}): la autoprotección se queda con lo último "
        "que avaló",
    "{file} is again exactly what self-protection last vouched for":
        "{file} vuelve a ser justo lo último que avaló la autoprotección",
    "Arx's gate did not take the change to mode {target}: nothing changed. Try again":
        "el gate de Arx no tomó el cambio al modo {target}: no cambió nada. Prueba otra vez",
    "it was in UTF-16": "estaba en UTF-16",
    "it had a repeated key": "tenía una clave repetida",
    "it had an overlong number": "tenía un número demasiado largo",
    "it is not JSON": "no es JSON",
    "it is larger than what Arx reads": "es más grande de lo que lee Arx",
    "arx: {path} was rewritten the way Arx reads it now ({why}); the original is kept as {aside}":
        "arx: {path} se ha reescrito como lo lee Arx ahora ({why}); el original queda como {aside}",
    " (or rebuild it from what self-protection holds:  sudo arx protect revert)":
        " (o vuelve a crearlo desde lo que tiene la autoprotección:  sudo arx protect revert)",
    "arx: {path} cannot be read the way Arx reads it now ({why}) and was left as it is: fix it by hand{extra}":
        "arx: {path} no se puede leer como lo lee Arx ahora ({why}) y se ha dejado como está: arréglalo a mano{extra}",
    "its gate was restarted and its state no longer carries the TPM seal: someone with root may have rewritten it while "
    "the gate was stopped":
        "su gate se reinició y su estado ya no lleva el sello del TPM: alguien con root puede haberlo reescrito con el "
        "gate parado",
    "its gate was restarted and found a sealed record different from the one it had: it may have been changed while "
    "the gate was stopped":
        "su gate se reinició y encontró un estado sellado distinto del que tenía: puede haberse cambiado con el gate "
        "parado",
    "{file} was changed while Arx's gate was not running and then put back as it last vouched for, with no Arx account "
    "behind it: what read it in the meantime saw the change":
        "{file} se cambió con el gate de Arx parado y después se devolvió a lo último que avaló, sin una cuenta de Arx "
        "detrás: lo que lo leyó mientras tanto vio el cambio",
    "the gate state and the accounts summary are both missing: self-protection takes none of the accounts on disk, it "
    "has nothing to compare them with":
        "faltan el estado del gate y el resumen de las cuentas: la autoprotección no toma ninguna de las cuentas del "
        "disco, no tiene con qué compararlas",
    "the permit to go back to another version or to remove Arx was used, but the installed Arx is the same one: "
    "self-protection compares with what it sealed, as always":
        "se usó el permiso de volver a otra versión o de quitar Arx, pero el Arx instalado es el mismo: la "
        "autoprotección compara con lo que selló, como siempre",
    "Arx's gate is restarting: waiting for it to take this change…":
        "el gate de Arx se está reiniciando: esperando a que tome este cambio…",
    "▸ gate: leaving without a handoff for the next gate (permit to remove used: {used}; package of Arx running: "
    "{pkg})":
        "▸ gate: se va sin traspaso para el gate siguiente (permiso de quitar usado: {used}; paquete de Arx en marcha: "
        "{pkg})",
    "▸ gate: Arx removed with a permit: the pinned set stays, vacant, for the next gate of this boot":
        "▸ gate: Arx quitado con permiso: el conjunto fijado se queda, vacante, para el gate siguiente de este arranque",
    "the TPM has not answered for {m} minutes: the gate's state is still unchecked; self-protection takes from the "
    "disk only what does not loosen it and the remote channels wait. Processes with the TPM open: {who}":
        "el TPM lleva {m} minutos sin contestar: el estado del gate sigue sin comprobar; la autoprotección solo toma del "
        "disco lo que no la afloja y los canales remotos esperan. Procesos con el TPM abierto: {who}",
    "a TPM busy for this long is not a self-test: check the TPM device and those processes; an account at the "
    "server's terminal can still act":
        "un TPM ocupado tanto tiempo no es una autoprueba: revisa el dispositivo del TPM y esos procesos; una cuenta en "
        "la terminal del servidor puede seguir actuando",
    "this server's TPM already had a counter before this installation: an earlier installation of Arx, even if its "
    "counter was removed, or another program that uses TPM counters; it cannot be checked how it went: "
    "self-protection takes from the disk only what does not loosen it":
        "el TPM de este servidor ya tenía un contador antes de esta instalación: una instalación anterior de Arx, "
        "aunque se quitara su contador, u otro programa que usa contadores del TPM; no se puede comprobar cómo fue: la "
        "autoprotección solo toma del disco lo que no la afloja",
    "if another program uses this TPM, or you removed Arx yourself and installed it again, this is expected: make the "
    "configuration yours with  sudo arx protect adopt":
        "si otro programa usa este TPM, o quitaste tú Arx y lo volviste a instalar, es lo esperado: haz tuya la "
        "configuración con  sudo arx protect adopt",
    "there was an earlier installation of Arx on this server and it cannot be checked whether it was removed with a "
    "permit: self-protection takes from the disk only what does not loosen it":
        "había una instalación anterior de Arx en este servidor y no se puede comprobar si se quitó con permiso: la "
        "autoprotección solo toma del disco lo que no la afloja",
    "if you removed it yourself and rebooted before installing it again, this is expected: make the configuration "
    "yours with  sudo arx protect adopt":
        "si la quitaste tú y reiniciaste antes de volver a instalar, es lo esperado: haz tuya la configuración con  "
        "sudo arx protect adopt",
    "Arx's gate sealed its state on this server":
        "el gate de Arx selló su estado en este servidor",
    "its gate was restarted without the sealed state it had: someone with root may have deleted it while the gate was "
    "stopped":
        "su gate se reinició sin el estado sellado que tenía: alguien con root puede haberlo borrado con el gate parado",
    "the gate's state disappeared while the gate was not running: self-protection takes from the disk only what does "
    "not loosen it, and the remote channels wait":
        "el estado del gate desapareció con el gate parado: la autoprotección solo toma del disco lo que no la afloja, "
        "y los canales remotos esperan",
    "nobody deletes it in normal use. If it was you, make what is on disk yours:  sudo arx protect adopt  · if it was "
    "not, someone with root acted while the gate was stopped":
        "en el uso normal nadie lo borra. Si fuiste tú, haz tuyo lo que hay en el disco:  sudo arx protect adopt  · si no, "
        "alguien con root actuó con el gate parado",
    "another Arx process is changing {file} right now: nothing was written. Try again in a moment":
        "otro proceso de Arx está cambiando {file} ahora mismo: no se escribió nada. Prueba otra vez en un momento",
    "{file}: self-protection has nothing it vouches for since it started (it could not read it then). Once it is as it "
    "should be, make it yours:  sudo arx protect adopt":
        "{file}: la autoprotección no tiene nada avalado de él desde que arrancó (entonces no lo pudo leer). Cuando "
        "esté como debe, hazlo tuyo:  sudo arx protect adopt",
    "config.json changed again right after it was written and {key} is no longer there: nothing was changed. Run it "
    "again":
        "config.json volvió a cambiar justo después de escribirlo y {key} ya no está: no se cambió nada. Vuelve a "
        "ejecutarlo",
    "{file} is much larger than anything Arx writes there ({size}): self-protection did not read it and keeps what it "
    "holds":
        "{file} es mucho más grande que nada que Arx escriba ahí ({size}): la autoprotección no lo ha leído y se queda "
        "con lo que tiene",
    "{file} was rewritten while an Arx command was changing it ({what}), and no Arx process explains it: "
    "self-protection decided with what the command had read":
        "{file} se reescribió mientras una orden de Arx lo cambiaba ({what}), y ningún proceso de Arx lo explica: la "
        "autoprotección decidió con lo que la orden había leído",
    'Make these changes yours? [y/N] ':
        '¿Hacer tuyos estos cambios? [s/N] ',
    "Arx's gate has not taken what the guard has to write for {m} min ({files}): Arx keeps it unwritten and asks "
    "again later":
        'el gate de Arx lleva {m} min sin tomar lo que el guardián tiene que escribir ({files}): Arx no lo escribe y lo '
        'vuelve a pedir más tarde',
    "the gate does not recognize the guard or does not answer it; until it does, the package seal and the trusted time "
    "are not updated: look at arx status and the gate's journal":
        'el gate no reconoce al guardián o no le contesta; hasta entonces ni el sello de los paquetes ni la hora de '
        'confianza se ponen al día: mira arx status y el diario del gate',
    "{file} changed and it was not Arx's guardian, the only one that writes it: self-protection does not take it":
        '{file} cambió y no fue el guardián de Arx, el único que lo escribe: la autoprotección no lo toma',
    '{file} changed without an Arx account behind the change ({what}): self-protection does not take it':
        '{file} cambió sin una cuenta de Arx detrás del cambio ({what}): la autoprotección no lo toma',
    '{file}: the account {by} made a change, and with it came others that account cannot make ({what}): self-protection does not take those':
        '{file}: la cuenta {by} hizo un cambio, y con él venían otros que esa cuenta no puede hacer ({what}): la autoprotección no los toma',
    "Arx's gate refused the credentials of {a} through {c} (from {comm})":
        'El gate de Arx rechazó las credenciales de {a} por {c} (desde {comm})',
    'a typo, or someone trying an Arx account':
        'un error al teclear, o alguien probando una cuenta de Arx',
    'account {a}: too many failed attempts through {c} in 30 days; that channel is closed for it':
        'cuenta {a}: demasiados intentos fallidos por {c} en 30 días; ese canal queda cerrado para ella',
    'someone is guessing its codes. Reopen it on the server:  sudo arx account reopen {a} {c}':
        'alguien está adivinando sus códigos. Reábrelo en el servidor:  sudo arx account reopen {a} {c}',
    "Arx's gate checked {a} for «{p}» through {c} ({f}): {what}":
        'El gate de Arx comprobó a {a} para «{p}» por {c} ({f}): {what}',
    "Arx's gate holds a 15-minute permit from {a} to {what}":
        'El gate de Arx guarda un permiso de 15 minutos de {a} para {what}',
    'remove Arx':
        'quitar Arx',
    'go back to Arx {to}':
        'volver a Arx {to}',
    '«observe» was written into mode.json without an Arx account: Arx ignores it and keeps the mode it started with':
        'se escribió «observar» en mode.json sin una cuenta de Arx: Arx no hace caso y sigue con el modo con el que arrancó',
    '🚨 Arx: someone wrote the mode «observe» by hand, without an Arx account. Arx ignores it.':
        '🚨 Arx: alguien escribió a mano el modo «observar», sin una cuenta de Arx. Arx no hace caso.',
    'the gate did not take the permit ({why}): nothing was allowed':
        'el gate no tomó el permiso ({why}): no se permitió nada',
    'a maintenance pause was written into pause.json without an Arx account ({by}, until {t} UTC): Arx ignores it and keeps acting':
        'se escribió una pausa de mantenimiento en pause.json sin una cuenta de Arx ({by}, hasta las {t} UTC): Arx no hace caso y sigue actuando',
    '🚨 Arx: someone wrote a maintenance pause by hand, without an Arx account. Arx ignores it and keeps acting. A pause is started with  sudo arx pause  (an account with «maintain»).':
        '🚨 Arx: alguien escribió a mano una pausa de mantenimiento, sin una cuenta de Arx. Arx no hace caso y sigue actuando. Una pausa se empieza con  sudo arx pause  (una cuenta con «maintain»).',
    'Commands:\n/status · /findings · /pending · /report\n/mute <hours> <code>: silence non-critical alerts\n/resume: end a maintenance pause\nWith your 6-digit code:\n/authorize <id> <code>\n/unlock <account> <code>\n/accept <id> <code>\n/mode observe|protect <code>\n/pause <30m-4h> <code>: maintenance pause\nWhat loosens (unlock, accept, observe, pause, mute) is a request: it is done when you confirm it from somewhere else (on the server: sudo arx confirm <id>).\n/confirm <id> <code>: confirm here what was asked from the console\nAny other text goes to the model, if there is one. It cannot act.':
        'Comandos:\n/estado · /hallazgos · /pendientes · /informe\n/callar <horas> <código> — silencia las alertas no críticas\n/reanudar — termina la pausa de mantenimiento\nCon tu código de 6 dígitos:\n/autorizar <id> <código>\n/desbloquear <cuenta> <código>\n/aceptar <id> <código>\n/modo observar|proteger <código>\n/pausa <30m-4h> <código> — pausa de mantenimiento\nLo que afloja (desbloquear, aceptar, observar, pausar, silenciar) es una petición: se hace cuando la confirmas desde otro sitio (en el servidor: sudo arx confirm <id>).\n/confirm <id> <código>: confirmar aquí lo que se pidió desde la consola\nCualquier otro texto se lo pregunto al modelo, si lo hay. Él no puede actuar.',
    'a channel acts as a dedicated subadmin account with just the permissions it needs, never as the superadmin or an admin (their codes are not typed into a chat). Create one:  sudo arx account invite {c}-ops --role subadmin --perms read,operate,decide':
        'un canal actúa como una cuenta de subadmin dedicada, con los permisos justos, nunca como el superadmin ni un admin (sus códigos no se teclean en un chat). Crea una:  sudo arx account invite {c}-ops --role subadmin --perms read,operate,decide',
    'This needs root:  sudo arx confirm …':
        'Esto necesita root:  sudo arx confirm …',
    'confirm (with an account) what was asked from Telegram or the console and loosens; without an id, what is waiting':
        'confirmar (con una cuenta) lo que se pidió desde Telegram o la consola y afloja; sin id, lo que está esperando',
    'the id of the request':
        'el id de la petición',
    'discard it instead (asks for nothing)':
        'descartarla (no pide nada)',
    'Usage: /confirm <id> <6-digit code>':
        'Uso: /confirm <id> <código de 6 dígitos>',
    'a maintenance pause of {m} min':
        'una pausa de mantenimiento de {m} min',
    'accept the finding {id} as normal':
        'aceptar el hallazgo {id} como normal',
    'switch Arx to observe mode':
        'pasar Arx al modo observar',
    'silence non-critical alerts for {hours} h':
        'silenciar las alertas no críticas durante {hours} h',
    'confirm what was asked through another channel ({ref})':
        'confirmar lo que se pidió por otro canal ({ref})',
    '⏳ Asked, not done yet: {what}.\nConfirm it from somewhere else within 10 min (id {id}): on the server  sudo arx confirm {id}  · with arx remote · or from your other channel.':
        '⏳ Pedido, aún no hecho: {what}.\nConfírmalo desde otro sitio en 10 min (id {id}): en el servidor  sudo arx confirm {id}  · con arx remote · o desde tu otro canal.',
    'asked through {via} (account {a}): {what}. Waiting for a confirmation from somewhere else (id {id})':
        'pedido por {via} (cuenta {a}): {what}. Espera una confirmación desde otro sitio (id {id})',
    '🔐 Arx: asked through {via}: {what}.\nIt is NOT done yet. Confirm it from somewhere else within 10 min: on the server  sudo arx confirm {id}  · or the button below, from the other channel.\nIf you did not ask for it, someone has that channel and one of its codes.':
        '🔐 Arx: pedido por {via}: {what}.\nAún NO está hecho. Confírmalo desde otro sitio en 10 min: en el servidor  sudo arx confirm {id}  · o con el botón de abajo, desde el otro canal.\nSi no lo pediste tú, alguien tiene ese canal y uno de sus códigos.',
    '{by} confirmed through {via} what was asked through {asked}: {what} → {res}':
        '{by} confirmó por {via} lo que se pidió por {asked}: {what} → {res}',
    '{by} discarded the request {id}: {what}':
        '{by} descartó la petición {id}: {what}',
    'discarded: {what}':
        'descartada: {what}',
    'Asked through {via} ({a}): {what}':
        'Pedido por {via} ({a}): {what}',
    'Confirm one:  sudo arx confirm <id>   ·   discard it:  sudo arx confirm <id> --discard':
        'Confirmar una:  sudo arx confirm <id>   ·   descartarla:  sudo arx confirm <id> --discard',
    'No request waiting with id {id} (it expires after 10 min).':
        'No hay ninguna petición esperando con el id {id} (caduca a los 10 min).',
    'A request is confirmed from ANOTHER place than where it was asked ({via}): on the server  sudo arx confirm {id}  · with arx remote · or from your other channel.':
        'Una petición se confirma desde un sitio DISTINTO del que la pidió ({via}): en el servidor  sudo arx confirm {id}  · con arx remote · o desde tu otro canal.',
    'Nothing is waiting for a confirmation.':
        'Nada espera una confirmación.',
    '  {id}  through {via} ({a}), {m} min left: {what}':
        '  {id}  por {via} ({a}), quedan {m} min: {what}',
    '🖥 Arx console: 100 failed logins with the key and code in 30 days. That way in is closed until you set a new key (arx console password); a passkey still works. Someone is trying to get into the console.':
        '🖥 Consola de Arx: 100 entradas fallidas con la clave y el código en 30 días. Esa forma de entrar queda cerrada hasta que pongas una clave nueva (arx console password); con una passkey se sigue entrando. Alguien está intentando entrar en la consola.',
    'Add this to your authenticator app (shown once). The code alone does not open the screen: it goes with the console key.':
        'Añade esto a tu app de autenticación (se enseña una vez). El código solo no abre la pantalla: va con la clave de la consola.',
    '  then choose how you get in:  arx console passkey  (a passkey: recommended)  ·  arx console password  (a key, used together with this code)':
        '  después elige cómo entras:  arx console passkey  (una passkey: lo recomendado)  ·  arx console password  (una clave, que se usa junto con este código)',
    'Open the console screen in your browser BY NAME (http://localhost:8446 through the SSH tunnel, or its https name; browsers refuse passkeys on an IP address), choose «Add a passkey» and type this code. It works once, for 15 minutes:':
        'Abre la pantalla de la consola en tu navegador POR SU NOMBRE (http://localhost:8446 por el túnel SSH, o su nombre con https; los navegadores no admiten passkeys en una dirección IP), elige «Añadir una passkey» y escribe este código. Vale una vez, durante 15 minutos:',
    'The passkey must ask for your PIN, fingerprint or face (user verification): that is its second factor.':
        'La passkey tiene que pedirte tu PIN, tu huella o tu cara (verificación de usuario): ese es su segundo factor.',
    'a one-time code to add a passkey to the screen from your browser':
        'un código de un solo uso para añadir una passkey a la pantalla desde tu navegador',
    'the passkeys enrolled':
        'las passkeys dadas de alta',
    'remove the passkey number N':
        'quitar la passkey número N',
    'set the console key: with the 6-digit code, the other way into the screen':
        'poner la clave de la consola: con el código de 6 dígitos, la otra forma de entrar en la pantalla',
    'New console key (12-128 characters; a phrase is fine): ':
        'Clave nueva de la consola (12-128 caracteres; vale una frase): ',
    '✓ Console key set (every session was closed). You get in with it AND the 6-digit code of the console.':
        '✓ Clave de la consola puesta (se cerraron todas las sesiones). Se entra con ella Y con el código de 6 dígitos de la consola.',
    'No passkey yet:  arx console passkey':
        'Aún no hay ninguna passkey:  arx console passkey',
    '✓ passkey removed.':
        '✓ passkey quitada.',
    'No passkey with that number:  arx console passkey --list':
        'No hay ninguna passkey con ese número:  arx console passkey --list',
    'added {a} · {label}':
        'añadida el {a} · {label}',
    'the console key needs 12 to 128 characters and cannot be one character repeated':
        'la clave de la consola necesita de 12 a 128 caracteres y no puede ser un mismo carácter repetido',
    "Arx's gate was restarted and came back with different Arx accounts than it held (it takes them from /etc/arx when it starts)":
        'El gate de Arx se reinició y volvió con otras cuentas de Arx que las que tenía (las toma de /etc/arx al arrancar)',
    "the gate takes accounts only through Arx. If you restarted it after recreating the accounts, this is that.":
        "el gate solo toma cuentas a través de Arx. Si lo reiniciaste tú tras recrear las cuentas, es eso.",
    '  accounts       checked by the gate against what it holds ({n}): what is written by hand in /etc/arx authorizes nothing':
        '  cuentas        las comprueba el gate contra lo que él tiene ({n}): lo que se escriba a mano en /etc/arx no autoriza nada',
    '  accounts       checked on this side, against the files (the gate is not running or holds none)':
        '  cuentas        se comprueban aquí, contra los ficheros (el gate no corre o no tiene ninguna)',
    'the use of this code could not be recorded (is the disk full?): nothing was done':
        'el uso de este código no se pudo apuntar (¿el disco está lleno?): no se hizo nada',
    'the Arx accounts file could not be written ({e}): codes and failures are kept in memory and what depends on them is refused':
        'el fichero de cuentas de Arx no se pudo escribir ({e}): los códigos y los fallos se guardan en memoria y se rechaza lo que depende de ellos',
    'The use of this code could not be recorded (is the disk full?). Nothing was done.':
        'No se pudo apuntar el uso de este código (¿el disco está lleno?). No se hizo nada.',
    'not done ({name})':
        'no se hizo ({name})',
    "what loosens, asked from Telegram or the console: confirmed from somewhere else (confirm) or done with the channel's code alone (code)":
        'lo que afloja, pedido desde Telegram o la consola: se confirma desde otro sitio (confirm) o basta el código del canal (code)',
    'that code was already used: wait for the next one (every 30 s) and try again':
        'ese código ya se usó: espera al siguiente (cada 30 s) y vuelve a probar',
    'that signature is for another challenge or another action, or it came too late: run the command again and sign the new challenge':
        'esa firma es de otro desafío o de otra acción, o llegó tarde: vuelve a ejecutar la orden y firma el desafío nuevo',
    "Arx's gate is not answering: the account checks and self-protection are down until it is back":
        'El gate de Arx no contesta: la comprobación de las cuentas y la autoprotección están caídas hasta que vuelva',
    "Arx's gate now checks the Arx accounts itself; it took these from /etc/arx: {names}":
        'El gate de Arx comprueba ahora él mismo las cuentas de Arx; tomó estas de /etc/arx: {names}',
    'anything written by hand before this version came in with them. If one of them is not yours, remove it:  sudo arx account remove <name>':
        'lo que se escribiera a mano antes de esta versión entró con ellas. Si alguna no es tuya, bórrala:  sudo arx account remove <nombre>',
    'its gate was restarted and came back with different Arx accounts: someone with root may have given themselves an account':
        'su gate se reinició y volvió con otras cuentas de Arx: puede que alguien con root se haya dado una cuenta',
    "the change to {names} is in the accounts file, but Arx's gate did not take it ({why}): there it is still as it was":
        'el cambio de {names} está en el fichero de cuentas, pero el gate de Arx no lo tomó ({why}): para él sigue como estaba',
    'it did not answer':
        'no contestó',
    'it refused it':
        'lo rechazó',
    'Try again:  sudo arx protect adopt  (or the same command)':
        'Vuelve a intentarlo:  sudo arx protect adopt  (o la misma orden)',
    '▸ Arx gate: only the account checks and self-protection (the rest is off or unavailable here)':
        '▸ Gate de Arx: solo la comprobación de las cuentas y la autoprotección (lo demás está apagado o no está disponible aquí)',
    '{c} is not linked to an Arx account of its own, so it only reads and hardens. To decide from it, on the server: 1) sudo arx account invite {c}-ops --role subadmin --perms read,operate,decide  (add maintain for /pause and /mute); 2) sudo arx account enroll {c}-ops  (its own entry in an authenticator and its 12 words); 3) sudo arx account channel {c} {c}-ops':
        '{c} no está ligado a una cuenta de Arx propia, así que solo lee y endurece. Para decidir desde ahí, en el servidor: 1) sudo arx account invite {c}-ops --role subadmin --perms read,operate,decide  (añade maintain para /pause y /mute); 2) sudo arx account enroll {c}-ops  (su propia entrada en un autenticador y sus 12 palabras); 3) sudo arx account channel {c} {c}-ops',
    "The request could not be noted (Arx's gate is not answering, or the disk is full): nothing was done.":
        'No se pudo apuntar la petición (el gate de Arx no contesta, o el disco está lleno): no se hizo nada.',
    'undo {ref}':
        'deshacer {ref}',
    'That button changed after it was asked: nothing was done.':
        'Ese botón cambió después de pedirlo: no se hizo nada.',
    "⚠ Your SSH agent holds this account's software key: Arx does not ask it to sign (an agent forwarded to a server can be used by anyone with root there, without you noticing). Sign on your own computer and paste it.":
        '⚠ Tu agente SSH tiene la llave de software de esta cuenta: Arx no le pide la firma (un agente reenviado a un servidor lo puede usar cualquiera con root allí, sin que te enteres). Firma en tu propio equipo y pégala.',
    '(With a FIDO2 key, your SSH agent can sign for you here: connect with your agent and keep it through sudo:  sudo --preserve-env=SSH_AUTH_SOCK arx …)':
        '(Con una llave FIDO2, tu agente SSH puede firmar por ti aquí: conéctate con tu agente y consérvalo a través de sudo:  sudo --preserve-env=SSH_AUTH_SOCK arx …)',
    'Asking your SSH agent to sign: touch your security key when it blinks…':
        'Pidiendo la firma a tu agente SSH: toca tu llave de seguridad cuando parpadee…',
    'too many failed attempts for {name}: wait {t} and try again (each way in has its own count: arx remote from a known device is not waiting)':
        'demasiados intentos fallidos para {name}: espera {t} y vuelve a probar (cada vía de entrada lleva su propia cuenta: arx remote desde un equipo conocido no está esperando)',
    '⚠ accounts.require_key is on and {names} have no key: they cannot do anything critical until they enroll one (sudo arx account key add)':
        '⚠ accounts.require_key está activado y {names} no tienen llave: no pueden hacer nada crítico hasta que den de alta una (sudo arx account key add)',
    '⚠ accounts.require_key is on and {names} have a single key: if it is lost, only their 12 recovery words get them back. Enroll a spare:  sudo arx account key add':
        '⚠ accounts.require_key está activado y {names} tienen una sola llave: si la pierden, solo sus 12 palabras de recuperación les devuelven el acceso. Da de alta una de repuesto:  sudo arx account key add',
    'nobody (reads and hardens only)':
        'nadie (solo lee y endurece)',
    'Changes to the accounts: your account again, for managing accounts.':
        'Cambios en las cuentas: tu cuenta otra vez, para gestionar cuentas.',
    'arx remote ({name}, {origin}): failed authentication for «{cmd}»':
        'arx remote ({name}, {origin}): autenticación fallida para «{cmd}»',
    '⚠ arx remote: failed authentication from {name} ({origin}) for «{cmd}».':
        '⚠ arx remote: autenticación fallida desde {name} ({origin}) para «{cmd}».',
    "   The chat acts as its own subadmin account ({a}): its codes, and only what it may. What loosens (unlock, accept, observe, pause, mute) is a request you confirm from somewhere else (sudo arx confirm <id>); to make the chat's code enough:  sudo arx config set channels.loosen code":
        '   El chat actúa como su propia cuenta de subadmin ({a}): sus códigos, y solo lo que ella puede. Lo que afloja (desbloquear, aceptar, observar, pausar, silenciar) es una petición que confirmas desde otro sitio (sudo arx confirm <id>); para que baste el código del chat:  sudo arx config set channels.loosen code',
    'nobody yet: arx account channel telegram <account>':
        'ninguna todavía: arx account channel telegram <cuenta>',
    'what is critical needs the signature of a key for every account (an account without a key then does nothing critical; on for a new install)':
        'lo crítico pide la firma de una llave a todas las cuentas (una cuenta sin llave no hace entonces nada crítico; activado en una instalación nueva)',
    "ℹ Arx, from this version: what loosens asked from Telegram or the web console (unlock, accept, observe, pause, mute, undo, lift, and authorize unless it only blocks) is no longer done with the channel's code alone. It becomes a request you confirm from somewhere else within 10 min: on the server  sudo arx confirm <id>  · with arx remote · or from your other channel. Whoever steals the chat and sees a code can ask, not act. Each channel acts as its own subadmin account (sudo arx account channel). To go back to «the channel's code is enough» (a step down):  sudo arx config set channels.loosen code":
        'ℹ Arx, desde esta versión: lo que afloja pedido desde Telegram o la consola web (desbloquear, aceptar, observar, pausar, silenciar, deshacer, levantar, y autorizar salvo que solo bloquee) ya no se hace solo con el código del canal. Pasa a ser una petición que confirmas desde otro sitio en 10 min: en el servidor  sudo arx confirm <id>  · con arx remote · o desde tu otro canal. Quien robe el chat y vea un código puede pedir, no actuar. Cada canal actúa como su propia cuenta de subadmin (sudo arx account channel). Para volver a «basta el código del canal» (un paso atrás):  sudo arx config set channels.loosen code',
    "systemd says Arx's main process is {pid} ({what}), not the guardian ({me})":
        'systemd dice que el proceso principal de Arx es {pid} ({what}), no el guardián ({me})',
    'someone told systemd another main process (MAINPID=) to pass for Arx before its gate. The gate does not take it; find and stop that process':
        'alguien le dio a systemd otro proceso principal (MAINPID=) para pasar por Arx ante su gate. El gate no lo toma; busca ese proceso y páralo',
    "Arx's guardian was moved out of its cgroup (it is in {cg}, not {want})":
        'sacaron al guardián de Arx de su cgroup (está en {cg}, no en {want})',
    "Arx's processes belong in its own unit. Arx still guards; put it back with a restart:  sudo arx protect "
    "unlock, then  sudo systemctl restart arx":
        "los procesos de Arx van en su propia unidad. Arx sigue vigilando; vuelve a su sitio con un reinicio:  "
        "sudo arx protect unlock, y luego  sudo systemctl restart arx",
    "Arx's gate was restarted while the guardian kept running (the Arx accounts are the same)":
        'el gate de Arx se reinició mientras el guardián seguía en marcha (las cuentas de Arx son las mismas)',
    'a gate that hung and systemd restarted, or someone with root restarting it: while it is down nothing protects Arx in the kernel. If nobody did it, look at:  journalctl -u arx-gate':
        'un gate que se colgó y systemd reinició, o alguien con root reiniciándolo: mientras está caído nada protege a Arx en el núcleo. Si no fue nadie, mira:  journalctl -u arx-gate',
    'systemd names {pid} ({what}) as the main process of {unit}, and it is not Arx: the gate does not take it':
        'systemd da {pid} ({what}) como proceso principal de {unit}, y no es Arx: el gate no lo toma',
    "only Arx tells systemd its main process. Find and stop that process":
        "solo Arx le dice a systemd cuál es su proceso principal. Busca ese proceso y páralo",
    'a process of Arx ({unit}, pid {pid}) was moved out of its cgroup, to {cg}':
        'sacaron un proceso de Arx ({unit}, pid {pid}) de su cgroup, a {cg}',
    "Arx's processes belong in its own unit. Arx still protects it; a restart puts it back":
        "los procesos de Arx van en su propia unidad. Arx lo sigue protegiendo; un reinicio lo devuelve a su sitio",
    "Arx's gate is not answering, and it is the one that checks the accounts: nothing was authorized. Fix:  {cmd}":
        'El gate de Arx no contesta, y es él quien comprueba las cuentas: no se autorizó nada. Arreglo:  {cmd}',
    'someone may have stopped it, or it stopped answering. Fix:  {cmd}  (meanwhile, what loosens is refused)':
        'puede que alguien lo parara, o que dejara de contestar. Arreglo:  {cmd}  (mientras, lo que afloja se niega)',
    "arx: {d}. Arx's gate is not answering, and it is the one that holds the permits: fix it ({cmd}) and ask for the permit again":
        'arx: {d}. El gate de Arx no contesta, y es él quien guarda los permisos: arréglalo ({cmd}) y vuelve a pedir el permiso',
    "Arx's gate is not answering: the maintenance pause it has not seen is ignored until it is back ({cmd})":
        'El gate de Arx no contesta: la pausa de mantenimiento que no ha visto se ignora hasta que vuelva ({cmd})',
    "Arx's gate killed {n} process(es) that were not Arx inside the cgroup of {unit} (pids {pids})":
        'el gate de Arx mató {n} proceso(s) que no eran de Arx dentro del cgroup de {unit} (pids {pids})',
    "only Arx runs in Arx's cgroups: anything else there uses up the tasks and CPU it keeps for containing an attack":
        'en los cgroups de Arx solo corre Arx: cualquier otra cosa ahí gasta las tareas y la CPU que guarda para contener un ataque',
    'accounts.require_key is on: what is critical needs a key, and {name} has none. Enroll the first one (it accepts your 6-digit code for that):  sudo arx account key add':
        'accounts.require_key está activo: lo crítico pide una llave, y {name} no tiene ninguna. Da de alta la primera (para eso vale tu código de 6 dígitos):  sudo arx account key add',
    "What is critical asks for the signature of a key (accounts.require_key, on for a new install). Once the authenticator is set up, enroll {name}'s first key with the 6-digit code:  sudo arx account key add":
        'Lo crítico pide la firma de una llave (accounts.require_key, activado en una instalación nueva). Con el autenticador listo, da de alta la primera llave de {name} con el código de 6 dígitos:  sudo arx account key add',
    'accounts.require_key cannot be turned on while {names} have no key: each of them first:  sudo arx account key add':
        'accounts.require_key no se puede activar mientras {names} no tengan llave: antes, cada una:  sudo arx account key add',
    "⚠ The gate opened the window, but Arx's guardian does not trust this gate since it was restarted with other Arx accounts: Arx will not stop. If that restart was yours, vouch for the gate with an account with the «accounts» permission that existed before the restart (its same key or security key):  sudo arx protect trust. If none is left (for example, all the accounts were recreated), restart the server":
        '⚠ El gate abrió la ventana, pero el guardián de Arx no se fía de este gate desde que se reinició con otras cuentas de Arx: Arx no se parará. Si ese reinicio fue tuyo, responde del gate con una cuenta con el permiso «accounts» que existiera antes del reinicio (con su misma clave o su llave de seguridad):  sudo arx protect trust. Si no queda ninguna (por ejemplo, se recrearon todas las cuentas), reinicia el servidor',
    '✓ Done: within a sweep (30 s) the guardian trusts the gate again, and every channel is told.':
        '✓ Hecho: en un barrido (30 s) el guardián vuelve a fiarse del gate, y se avisa por todos los canales.',
    'vouch for the gate after a restart with other accounts, so that Arx accepts its windows again (an account with the accounts permission)':
        'responder del gate tras un reinicio con otras cuentas, para que Arx vuelva a aceptar sus ventanas (una cuenta con el permiso accounts)',
    "Arx's guardian trusts the gate: nothing to do.":
        'El guardián de Arx se fía del gate: nada que hacer.',
    'The gate did not take it ({why}): nothing changed.':
        'El gate no lo tomó ({why}): no cambió nada.',
    "Arx's guardian trusts the gate again: {a} vouched for it after its restart with other accounts":
        'el guardián de Arx vuelve a fiarse del gate: {a} respondió de él tras su reinicio con otras cuentas',
    'its windows can stop Arx again. If {a} did not do it, the accounts in the gate are not yours':
        'sus ventanas vuelven a poder parar a Arx. Si no fue {a}, las cuentas del gate no son las tuyas',
    'its gate was restarted and came back with its record of used codes set back (or without the mark that the server is governed by Arx accounts): someone with root edited it while the gate was stopped':
        'su gate se reinició y volvió con el registro de códigos usados hacia atrás (o sin la marca de que el servidor se gobierna con cuentas de Arx): alguien con root lo editó con el gate parado',
    'its gate was restarted and now trusts a different configuration, mode or pause than before: they may have been written while it was stopped':
        'su gate se reinició y ahora da por buena otra configuración, otro modo u otra pausa que antes: puede que se escribieran con él parado',
    'arx-gate keeps running until the package is removed: it holds the permit to remove Arx. Now:  sudo apt remove arx  (or dnf remove arx)':
        'arx-gate sigue en marcha hasta que se quite el paquete: guarda el permiso de quitar Arx. Ahora:  sudo apt remove arx  (o dnf remove arx)',
    # 0.1.2 · cuentas (verificación final)
    'more than one process passes for the main process of {unit} ({what}): none of them is taken as Arx':
        'más de un proceso pasa por el proceso principal de {unit} ({what}): ninguno se da por Arx',
    "only systemd starts Arx's program, once. Arx protects all of them and gives none the guardian's rights until "
    "only one is left; find the one that is not Arx's and stop it":
        "solo systemd lanza el programa de Arx, una vez. Arx los protege a todos y no le da a ninguno los derechos "
        "del guardián hasta que quede uno; busca el que no es de Arx y páralo",
    '{n} process(es) that are not Arx run inside the cgroup of {unit} and were left alone because systemd runs them for the unit ({what})':
        '{n} proceso(s) que no son de Arx corren dentro del cgroup de {unit} y se dejaron porque systemd los corre para la unidad ({what})',
    "Arx's unit runs only Arx. Look at:  systemctl cat {unit}":
        "la unidad de Arx solo ejecuta Arx. Mira:  systemctl cat {unit}",
    '{unit} carries what Arx did not put there: {what}':
        '{unit} lleva lo que Arx no puso: {what}',
    "a drop-in or an Exec*= line in Arx's own unit changes how systemd runs Arx, and Arx did not put it there. If it was not you, remove it and run  sudo systemctl daemon-reload":
        'un drop-in o una línea Exec*= en la propia unidad de Arx cambia cómo la ejecuta systemd, y no lo puso Arx. Si no fuiste tú, quítalo y ejecuta  sudo systemctl daemon-reload',
    "{a} vouched for Arx's gate after its restart with other accounts, and Arx's guardian did not know that account from before the restart: refused":
        '{a} respondió del gate de Arx tras su reinicio con otras cuentas, y el guardián de Arx no conocía esa cuenta de antes del reinicio: rechazado',
    "only an account the guardian saw in the gate before the restart, with the same key or security key, can vouch "
    "for it. If none is left, restart the server":
        "solo puede responder una cuenta que el guardián vio en el gate antes del reinicio, con la misma clave o "
        "llave de seguridad. Si no queda ninguna, reinicia el servidor",
    "The gate did not take it: Arx's guardian did not know that account from before the restart (or not with that key). Only an account with «accounts» from before the restart, with its same key or security key, can vouch for the gate. If none is left, restart the server:  sudo reboot":
        'El gate no lo tomó: el guardián de Arx no conocía esa cuenta de antes del reinicio (o no con esa clave). Solo puede responder del gate una cuenta con «accounts» de antes del reinicio, con su misma clave o llave de seguridad. Si no queda ninguna, reinicia el servidor:  sudo reboot',
    "what Arx's guardian knows of its gate (gate-seen.json), sealed":
        'lo que el guardián de Arx sabe de su gate (gate-seen.json), sellado',
    "gate-seen.json, what Arx's guardian knows of its gate, is not what it sealed in its log: someone edited or removed it":
        'gate-seen.json, lo que el guardián de Arx sabe de su gate, no es lo que selló en su registro: alguien lo editó o lo borró',
    "the guardian follows what it sealed in its log, not this file":
        "el guardián se rige por lo que selló en su registro, no por este fichero",
    "read the secrets of the Arx accounts' codes":
        'leer los secretos de los códigos de las cuentas de Arx',
    "  code secrets   guarded in the kernel for the previous gate; this one waits for the guardian to hand them over (meanwhile no account code can be checked)":
        '  secretos TOTP   guardados en el núcleo para el gate anterior; este espera a que el guardián se los pase (mientras, no se puede comprobar ningún código de cuenta)',
    "  code secrets   only the gate opens them; the kernel keeps refusing them to everyone else, also with the gate stopped (pinned in bpffs)":
        '  secretos TOTP   solo los abre el gate; el núcleo se los sigue negando a todos los demás, también con el gate parado (fijado en bpffs)',
    "  code secrets   only the gate opens them while it runs (mount bpffs at /sys/fs/bpf to keep them guarded when it stops)":
        '  secretos TOTP   solo los abre el gate mientras corre (monta bpffs en /sys/fs/bpf para que sigan guardados cuando se pare)',
    "  on disk        encrypted with a key sealed by the TPM":
        '  en el disco     cifrados con una llave sellada por el TPM',
    "  on disk        not encrypted (no TPM2 here)":
        '  en el disco     sin cifrar (aquí no hay TPM2)',
    "  gate memory    locked (never written to swap)":
        '  memoria del gate bloqueada (nunca va al swap)',
    "  gate memory    not locked":
        '  memoria del gate sin bloquear',
    "  code secrets   in the gate's file (self-protection is off:  arx protect on)":
        '  secretos TOTP   en el fichero del gate (la autoprotección está apagada:  arx protect on)',
    "  code secrets   in the gate's file (the kernel guard needs the bpf LSM:  arx doctor)":
        '  secretos TOTP   en el fichero del gate (la guarda del núcleo necesita el LSM bpf:  arx doctor)',
    # 0.1.2 · cobertura-kernel
    "the kernel refuses becoming root or taking a group with an abused capability, from sessions that do not administer and from services (bpf-lsm); reading the memory of sshd or sudo, writing a mounted disk and using another person's SSH agent are recorded":
        "el núcleo niega hacerse root o tomar un grupo con una capacidad abusada, a las sesiones de quien no administra y a los servicios (bpf-lsm); leer la memoria de sshd o sudo, escribir un disco montado y usar el agente de SSH de otra persona se apuntan",
    "with kernel.guard enforce, also refuse reading the memory of sshd or sudo, writing a mounted disk and using another person's SSH agent to sessions that do not administer":
        "con kernel.guard en enforce, negar también leer la memoria de sshd o sudo, escribir un disco montado y usar el agente de SSH de otra persona a las sesiones de quien no administra",
    "a session of {user}, who does not administer":
        "una sesión de {user}, que no administra",
    "a cron job":
        "una tarea de cron",
    "the service {unit}":
        "el servicio {unit}",
    "{who} stopped or disabled {n} services in a minute ({units}), from {req}":
        "{who} paró o desactivó {n} servicios en un minuto ({units}), desde {req}",
    "before destroying or encrypting, malware stops the services that hold files open (databases, backups, the defenses); an update or an administrator does this from a package or a session of their own":
        "antes de borrar o cifrar, el malware para los servicios que tienen ficheros abiertos (bases de datos, copias de seguridad, las defensas); una actualización o un administrador lo hacen desde un paquete o desde su propia sesión",
    " · modified {m} but created {b} (copied keeping its date, or set by hand)":
        " · modificado el {m} pero creado el {b} (copiado conservando su fecha, o puesta a mano)",
    " · its dates were forged: modified {m} but created {b}, and touch set them by hand":
        " · sus fechas son falsas: modificado el {m} pero creado el {b}, y touch se las puso a mano",
    "BPF program {id} exists (the kernel opens it by its id) but its own list skips it":
        "el programa BPF {id} existe (el núcleo lo abre por su id) pero su propia lista se lo salta",
    "the kernel lists every loaded program; one that answers by its id and is missing from the list means the bpf() system call itself is hooked to hide it (ebpfkit)":
        "el núcleo lista todos los programas cargados; uno que contesta por su id y falta en la lista significa que la propia llamada bpf() está enganchada para esconderlo (ebpfkit)",
    "sshd, sudo and the key agents hold passwords and private keys in memory: reading them is how credentials are stolen without touching a file":
        "sshd, sudo y los agentes de claves guardan contraseñas y llaves privadas en memoria: leerla es como se roban credenciales sin tocar un fichero",
    "its dates look forged":
        "sus fechas parecen falsificadas",
    "{exe} (pid {pid}) read the memory of {victim} (pid {vpid}) with {call}":
        "{exe} (pid {pid}) leyó la memoria de {victim} (pid {vpid}) con {call}",
    "{who} set the dates of {files} by hand (touch {opt})":
        "{who} puso a mano las fechas de {files} (touch {opt})",
    "giving a planted file the date of its neighbours hides it from ls -lt and from a search by date: an administrator does it now and then, a service or a cron job almost never":
        "dar a un fichero plantado la fecha de sus vecinos lo esconde de ls -lt y de una búsqueda por fecha: un administrador lo hace alguna vez; un servicio o una tarea de cron, casi nunca",
    "something is mounted over {mp} ({fs} from {root}): every tool that reads /proc now shows another process in place of pid {pid}":
        "hay algo montado sobre {mp} ({fs} desde {root}): toda herramienta que lee /proc ve ahora otro proceso en lugar del pid {pid}",
    "mounting over a process's /proc entry hides it from ps, top and every scanner (KV Botnet): nothing legitimate does that":
        "montar sobre la entrada de /proc de un proceso lo esconde de ps, top y de cualquier escáner (KV Botnet): nada legítimo hace eso",
    "/proc at {mp} now hides the processes of other accounts (hidepid={v})":
        "/proc en {mp} esconde ahora los procesos de las demás cuentas (hidepid={v})",
    "hidepid hides each account's processes from the others; turned on by someone who is not you, it hides what an intruder runs from every account but root":
        "hidepid esconde los procesos de cada cuenta a las demás; si lo encendió alguien que no eres tú, esconde lo que corre un intruso a todas las cuentas salvo root",
    "{exe} (pid {pid}, uid {uid}) uses io_uring and is not from a package":
        "{exe} (pid {pid}, uid {uid}) usa io_uring y no es de un paquete",
    "io_uring reads, writes and connects without the system calls most security tools watch (Curing, 2025): fine for a database you installed, odd for a program dropped on the server":
        "io_uring lee, escribe y conecta sin las llamadas al sistema que miran casi todas las herramientas de seguridad (Curing, 2025): normal en una base de datos que instalaste, raro en un programa soltado en el servidor",
    "{path} no longer matches what its package ({pkg}) installed":
        "{path} ya no es lo que instaló su paquete ({pkg})",
    "a trojanized sshd, sudo, ps or libc (Ebury, the xz backdoor) steals passwords or hides the intruder; reinstall the package from your distribution and treat the server as compromised":
        "un sshd, sudo, ps o libc troyanizado (Ebury, la puerta trasera de xz) roba contraseñas o esconde al intruso; reinstala el paquete desde tu distribución y trata el servidor como comprometido",
    " · from an administrator's session":
        " · desde la sesión de un administrador",
    "{comm} (pid {pid}, uid {uid}{session})":
        "{comm} (pid {pid}, uid {uid}{session})",
    "the kernel refused it":
        "el núcleo lo negó",
    "the kernel let it through (recorded)":
        "el núcleo lo dejó pasar (queda apuntado)",
    ", session of {u}":
        ", sesión de {u}",
    "this kernel has no {h} hook":
        "este núcleo no tiene el gancho {h}",
    "no kernel-cover program could load: {why}":
        "ningún programa de la cobertura del núcleo pudo cargar: {why}",
    "{who} asked to become root with setuid() without being root in any of its ids: {verdict}":
        "{who} pidió hacerse root con setuid() sin ser root en ninguno de sus ids: {verdict}",
    "only a process with CAP_SETUID can do that: a capability given to the wrong program (an interpreter with cap_setuid) or stolen; nothing legitimate on a server needs it":
        "eso solo lo puede un proceso con CAP_SETUID: una capacidad dada al programa equivocado (un intérprete con cap_setuid) o robada; nada legítimo en un servidor lo necesita",
    "it tried to become root with an abused capability":
        "intentó hacerse root con una capacidad abusada",
    "{who} opened the memory of {victim} (pid {vpid}) to read or change it (ptrace, /proc/<pid>/mem or process_vm_readv): {verdict}":
        "{who} abrió la memoria de {victim} (pid {vpid}) para leerla o cambiarla (ptrace, /proc/<pid>/mem o process_vm_readv): {verdict}",
    "{who} opened a mounted disk ({major}:{minor}) for writing: {verdict}":
        "{who} abrió para escribir un disco montado ({major}:{minor}): {verdict}",
    "writing straight to a disk that is mounted (dd, shred, cat > /dev/sda) destroys the filesystem under the running system: it is what wipers do":
        "escribir directamente en un disco montado (dd, shred, cat > /dev/sda) destruye el sistema de ficheros bajo el sistema en marcha: es lo que hacen los borradores",
    "{who} connected to the SSH agent of {owner}: {verdict}":
        "{who} se conectó al agente de SSH de {owner}: {verdict}",
    "an agent's socket signs with its owner's keys: whoever reaches it logs into every server that trusts those keys (SSH hijacking)":
        "el socket de un agente firma con las llaves de su dueño: quien llega a él entra en todos los servidores que confían en esas llaves (secuestro de SSH)",
    "the kernel refused {who} loading a BPF program ({type}, {n} instructions) from a session of {user}, who does not administer":
        "el núcleo negó a {who} cargar un programa BPF ({type}, {n} instrucciones) desde una sesión de {user}, que no administra",
    "an eBPF program runs inside the kernel: from a session of an account that does not administer it is a rootkit being installed with a root that was not given":
        "un programa eBPF corre dentro del núcleo: desde la sesión de una cuenta que no administra es un rootkit instalándose con un root que nadie le dio",
    "{who} loaded a BPF program ({type}, {n} instructions) from a session of {user}, who does not administer (the module guard only watches here)":
        "{who} cargó un programa BPF ({type}, {n} instrucciones) desde una sesión de {user}, que no administra (el guardián de módulos aquí solo observa)",
    "{who}, the session manager of {user}, asked the kernel about a class of BPF program it had not been seen asking about ({type}); it was refused and nothing was loaded":
        "{who}, el gestor de la sesión de {user}, preguntó al núcleo por una clase de programa BPF por la que no se le había visto preguntar ({type}); se le negó y no se cargó nada",
    "systemd asks which classes exist when a session starts, with a program that does nothing. A new version of systemd may ask about more (this one: {version})":
        "systemd pregunta qué clases hay al empezar una sesión, con un programa que no hace nada. Una versión nueva de systemd puede preguntar por más (esta: {version})",
    "{who} loaded a BPF program inside the window you opened with your word":
        "{who} cargó un programa BPF dentro de la ventana que abriste con tu palabra",
    "{who} ran sudo with --chroot (-R) without being an administrator: that is the CVE-2025-32463 exploit, which runs the user's own library as root before sudo checks anything (pid {pid})":
        "{who} lanzó sudo con --chroot (-R) sin administrar: es el exploit de CVE-2025-32463, que ejecuta como root una biblioteca del propio usuario antes de que sudo compruebe nada (pid {pid})",
    "sudo -R loads the name-service library of a directory the user controls, as root; only an administrator with a runchroot rule uses -R. Update sudo (1.9.17p1 or later)":
        "sudo -R carga, como root, la biblioteca de nombres de un directorio que controla el usuario; solo un administrador con una regla runchroot usa -R. Actualiza sudo (1.9.17p1 o posterior)",
    "{exe} (pid {pid}) runs as root inside a session of {who}, who does not administer, and the kernel never reported it becoming root: its credentials were changed in memory":
        "{exe} (pid {pid}) corre como root dentro de una sesión de {who}, que no administra, y el núcleo nunca avisó de que se hiciera root: sus credenciales se cambiaron en memoria",
    "every legitimate way to root (sudo, su, pkexec, a set-uid program) goes through a change the kernel reports; credentials written straight into memory (DirtyCred and its kind) do not":
        "toda vía legítima a root (sudo, su, pkexec, un programa set-uid) pasa por un cambio del que avisa el núcleo; unas credenciales escritas directamente en memoria (DirtyCred y similares), no",
    " · stopped in {ms} ms":
        " · parado en {ms} ms",
    " · stopped":
        " · parado",
    "it became root (or took a privileged group) with no reason":
        "se hizo root (o tomó un grupo privilegiado) sin razón",
    " · {s} s after creating a user namespace (how most recent kernel exploits start)":
        " · {s} s después de crear un espacio de nombres de usuario (así empiezan casi todos los exploits de núcleo recientes)",
    "{exe} (pid {pid}) of account {who} took group {group} without a set-gid program that gives it":
        "{exe} (pid {pid}) de la cuenta {who} tomó el grupo {group} sin un programa set-gid que lo dé",
    "shadow reads every password hash, disk reads and writes the raw disk, docker is root: getting one without newgrp, sg or a set-gid program of a package is an exploit":
        "shadow lee todos los hashes de contraseñas, disk lee y escribe el disco en crudo, docker es root: conseguir uno sin newgrp, sg o un programa set-gid de un paquete es un exploit",
    "{exe} (pid {pid}) went from account {who} to root with no reason the system gives: not sudo, su or another set-uid program of a package, and its parent was not root":
        "{exe} (pid {pid}) pasó de la cuenta {who} a root sin ninguna razón del sistema: ni sudo, ni su, ni otro programa set-uid de un paquete, y su padre no era root",
    "becoming root without passing through anything that grants it is what a local exploit does (a kernel bug, an abused capability); Arx stops it the instant the kernel reports the change":
        "hacerse root sin pasar por nada que lo conceda es lo que hace un exploit local (un fallo del núcleo, una capacidad abusada); Arx lo para en el instante en que el núcleo avisa del cambio",
    "a set-uid root program planted or changed is a backdoor that hands out root":
        "un programa set-uid de root plantado o cambiado es una puerta trasera que reparte root",
    "{path} gave root to an account and it is not the program its package installed":
        "{path} dio root a una cuenta y no es el programa que instaló su paquete",
    "{path} gave root to an account and it is a set-uid program that no package installed and Arx did not learn":
        "{path} dio root a una cuenta y es un programa set-uid que no instaló ningún paquete ni aprendió Arx",
    "no SSH agent forwarding into this server":
        "nada de reenviar el agente de SSH a este servidor",
    "nobody forwarded an SSH agent here in days; a forwarded agent can be used by anyone who reaches root on this server to log into your other servers":
        "en días nadie reenvió aquí su agente de SSH; un agente reenviado lo puede usar quien llegue a root en este servidor para entrar en tus otros servidores",
    "deleting other accounts' data, or across several data folders, without creating anything is what a wiper does; a backup tool pruning its repository: arx accept":
        "borrar datos de otras cuentas, o en varias carpetas de datos, sin crear nada es lo que hace un borrador; si es una herramienta de copias podando su repositorio: arx accept",
    "{exe} (pid {pid}) overwrote system files with random data or zeros, or emptied them: {paths}":
        "{exe} (pid {pid}) machacó ficheros del sistema con datos al azar o ceros, o los vació: {paths}",
    "a configuration file or a program turned into random bytes, zeros or nothing is a wiper preparing the server not to boot again; no update writes that":
        "un fichero de configuración o un programa convertidos en bytes al azar, en ceros o en nada son un borrador preparando el servidor para que no vuelva a arrancar; ninguna actualización escribe eso",
    "{exe} (pid {pid}) deleted {n} files in {d} directories in {s} s while writing little or nothing ({dirs})":
        "{exe} (pid {pid}) borró {n} ficheros en {d} directorios en {s} s escribiendo poco o nada ({dirs})",
    "freeze the process that became root, what it launched and its scope, and cut its network (it does not expire: you decide)":
        "congelar el proceso que se hizo root, lo que lanzó y su scope, y cortar su red (no caduca: decides tú)",
    "becoming root with no reason the system gives is an exploit; freezing keeps it intact":
        "hacerse root sin ninguna razón del sistema es un exploit; congelarlo lo conserva intacto",
    "freeze the process that took the group, what it launched and its scope, and cut its network (it does not expire: you decide)":
        "congelar el proceso que tomó el grupo, lo que lanzó y su scope, y cortar su red (no caduca: decides tú)",
    "taking shadow, disk or docker without newgrp or a set-gid program is an exploit":
        "tomar shadow, disk o docker sin newgrp ni un programa set-gid es un exploit",
    "suspend the process that opened the memory (ended instead, if it left its victim stopped)":
        "suspender el proceso que abrió la memoria (terminarlo, si dejó parada a su víctima)",
    "suspending stops the reading at once; a stopped sshd would lock everyone out":
        "suspenderlo corta la lectura al momento; un sshd parado dejaría fuera a todo el mundo",
    "suspend the process that used another person's SSH agent":
        "suspender el proceso que usó el agente de SSH de otra persona",
    "suspending stops it from signing with keys that are not its own":
        "suspenderlo le impide firmar con llaves que no son suyas",
    "freeze the process that opened a mounted disk for writing and cut its network":
        "congelar el proceso que abrió para escribir un disco montado y cortar su red",
    "every second it runs is more of the filesystem gone":
        "cada segundo que corre es más sistema de ficheros perdido",
    "freeze the process that is destroying files, what it launched and its scope":
        "congelar el proceso que está destruyendo ficheros, lo que lanzó y su scope",
    "stopping services can be maintenance: the alert says from where; what follows decides":
        "parar servicios puede ser mantenimiento: el aviso dice desde dónde; lo que venga después decide",
    "a forged date proves nothing alone; it adds to the story":
        "una fecha falsificada no prueba nada por sí sola; suma a la historia",
    "unmount it after keeping the evidence (umount <mount point>); a mount that hides processes means someone with root is hiding something":
        "desmóntalo después de guardar la evidencia (umount <punto de montaje>); un montaje que esconde procesos significa que alguien con root está escondiendo algo",
    "reinstall the package from your distribution and treat the server as compromised: Arx does not replace system binaries on its own":
        "reinstala el paquete desde tu distribución y trata el servidor como comprometido: Arx no reemplaza binarios del sistema por su cuenta",
    "log and alert (the kernel already refused it if it came from a session without administration)":
        "registrar y avisar (el núcleo ya lo negó si venía de una sesión sin administración)",
    "what the program does (its helpers) is checked at once":
        "lo que hace el programa (sus helpers) se mira al momento",
    "a database or a program of yours may use io_uring: if it is yours, arx accept":
        "una base de datos o un programa tuyo pueden usar io_uring: si es tuyo, arx accept",
    "an administrator's session or something that needs your word: alert only":
        "una sesión de administración o algo que necesita tu palabra: solo aviso",
    "no process to contain: alert only":
        "ningún proceso que contener: solo aviso",
    "off in the configuration (kernel.guard)":
        "apagada en la configuración (kernel.guard)",
    "▸ gate: kernel cover (bpf-lsm): {hooks}":
        "▸ gate: cobertura del núcleo (bpf-lsm): {hooks}",
    "⚠ gate: the kernel cover could not load ({e})":
        "⚠ gate: la cobertura del núcleo no se pudo cargar ({e})",
    "Arx's configuration says the kernel cover «{m}», without an Arx account: it stays as it was":
        "la configuración de Arx dice la cobertura del núcleo «{m}», sin una cuenta de Arx: se queda como estaba",
    "that setting changes only with your word; on purpose: open the window first (arx protect modules unlock)":
        "ese ajuste solo cambia con tu palabra; si es a propósito: abre antes la ventana (arx protect modules "
        "unlock)",
    "  kernel cover   {v}":
        "  cobertura del núcleo {v}",
    "{m}: {hooks}":
        "{m}: {hooks}",
    "{who} asked for group {gid} with setgid() without being root: {verdict}":
        "{who} pidió el grupo {gid} con setgid() sin ser root: {verdict}",
    "{who} changed its supplementary groups with setgroups() without being root: {verdict}":
        "{who} cambió sus grupos suplementarios con setgroups() sin ser root: {verdict}",
    "without root only CAP_SETGID allows that: a capability given to the wrong program or stolen, and groups such as disk, docker or shadow are as good as root":
        "sin ser root eso solo lo permite CAP_SETGID: una capacidad dada al programa equivocado o robada, y grupos como disk, docker o shadow valen lo que root",
    "it tried to take a group with an abused capability":
        "intentó tomar un grupo con una capacidad abusada",
    "{exe} (pid {pid}) was born from a process of account {who} that had just become root with no reason: it carries the same escalation":
        "{exe} (pid {pid}) nació de un proceso de la cuenta {who} que acababa de hacerse root sin razón: lleva la misma escalada",
    "an exploit forks right after becoming root so that its root child survives the stop; the child is part of the same escalation":
        "un exploit hace fork justo después de hacerse root para que su hijo root sobreviva a la parada; el hijo es parte de la misma escalada",
    "{exe} (pid {pid}) changed its login session (loginuid) from {old} to {new}, and it is not a login program":
        "{exe} (pid {pid}) cambió su sesión de inicio (loginuid) de {old} a {new}, y no es un programa de inicio de sesión",
    "the login session is how Arx tells an administrator from someone who is not; a service that sets its own is trying to pass for someone else":
        "la sesión de inicio es como Arx distingue a quien administra de quien no; un servicio que se pone la suya intenta hacerse pasar por otro",
    "loaded without the login session (only records): {e}":
        "cargado sin la sesión de inicio (solo apunta): {e}",
    "{who} loaded a BPF program ({type}, {n} instructions) from a session Arx could not classify yet":
        "{who} cargó un programa BPF ({type}, {n} instrucciones) desde una sesión que Arx aún no pudo comprobar",
    "⚠ gate: the kernel cover runs without the login session on this kernel ({hooks}): it only records, it refuses nothing":
        "⚠ gate: la cobertura del núcleo corre sin la sesión de inicio en este núcleo ({hooks}): solo apunta, no niega nada",
    "{who} changed the partitions of a mounted disk ({major}:{minor}) with BLKPG: {verdict}":
        "{who} cambió las particiones de un disco montado ({major}:{minor}) con BLKPG: {verdict}",
    "{who} opened the pass-through device ({major}:{minor}) of a mounted disk for writing: {verdict}":
        "{who} abrió para escribir el dispositivo de paso directo ({major}:{minor}) de un disco montado: {verdict}",
    "a packaged service reading another process's memory: alert only":
        "un servicio de paquete leyendo la memoria de otro proceso: solo aviso",
    "{h} (records only: no login session on this kernel)":
        "{h} (solo apunta: este núcleo no da la sesión de inicio)",
    "{h} (refuses)":
        "{h} (niega)",
    "{h} (records)":
        "{h} (apunta)",
    "enforce configured, observe in effect":
        "«enforce» en la configuración, «observe» en la práctica",
    "loaded without the exemption for learned file capabilities (this kernel's verifier refused it): {e}":
        "cargado sin la excepción de las capacidades de fichero aprendidas (el verificador de este núcleo la rechazó): {e}",
    "{exe} (pid {pid}) overwrote {n} system files in {s} s and it is not a program of any package: {paths}":
        "{exe} (pid {pid}) sobrescribió {n} ficheros del sistema en {s} s y no es un programa de ningún paquete: {paths}",
    "io_uring off":
        "io_uring apagado",
    "io_uring only for root":
        "io_uring solo para root",
    "io_uring lets a program read, write and connect without the system calls security tools watch; nothing here used it":
        "io_uring permite a un programa leer, escribir y conectar sin las llamadas al sistema que miran las herramientas de seguridad; aquí no lo usó nada",
    "io_uring lets a program read, write and connect without the system calls security tools watch; here only root used it":
        "io_uring permite a un programa leer, escribir y conectar sin las llamadas al sistema que miran las herramientas de seguridad; aquí solo lo usó root",
    "no user namespaces for normal accounts":
        "sin espacios de nombres de usuario para las cuentas normales",
    "user namespaces for normal accounts only through AppArmor":
        "espacios de nombres de usuario para las cuentas normales solo a través de AppArmor",
    "no user namespaces at all":
        "ningún espacio de nombres de usuario",
    "most local kernel exploits of 2023-2025 start by creating a user namespace; no normal account here used one":
        "casi todos los exploits locales de núcleo de 2023-2025 empiezan creando un espacio de nombres de usuario; aquí ninguna cuenta normal usó uno",
    "most local kernel exploits of 2023-2025 start by creating a user namespace; nothing here used one (not even a service with PrivateUsers=)":
        "casi todos los exploits locales de núcleo de 2023-2025 empiezan creando un espacio de nombres de usuario; aquí no usó uno nada (ni un servicio con PrivateUsers=)",
    # 0.1.2 · contención-identidad
    "addresses named in the files it left, not cut (the kernel never saw it connect to them; for your review): {list}":
        "direcciones que nombran los ficheros que dejó, sin cortar (el kernel nunca la vio conectarse a ellas; para que las revises): {list}",
    "a destination Arx itself needs ({what}: {host})":
        "un destino que el propio Arx necesita ({what}: {host})",
    "an address of this host": "una dirección de este servidor",
    "a default gateway of this host": "una pasarela por defecto de este servidor",
    "a DNS resolver of this host": "un resolutor DNS de este servidor",
    "alert webhook": "webhook de avisos",
    "AI provider": "proveedor de IA",
    "external witness": "testigo externo",
    "Arx network": "red de Arx",
    "license": "licencia",
    "event export": "exportación de eventos",
    "package mirror": "espejo de paquetes",
    "untouchable IP: {why}": "IP intocable: {why}",
    "an address of this host, of the operator or one Arx itself needs is in it":
        "contiene una dirección de este servidor, del operador o una que el propio Arx necesita",
    "not an IP address": "no es una dirección IP",
    "the channel to {ip}:{port} is not cut: {why}": "el canal hacia {ip}:{port} no se corta: {why}",
    "IP {ip}: new connections from it dropped in nftables for {n} min (a scan is made of SYNs anyone can forge: replies to this server's own traffic and connections already open are never cut)":
        "IP {ip}: sus conexiones nuevas se descartan en nftables durante {n} min (un escaneo son SYN que cualquiera puede falsificar: las respuestas al tráfico de este servidor y las conexiones ya abiertas nunca se cortan)",
    "the peer is untouchable: {why}": "el otro extremo es intocable: {why}",
    "another account or a system service also has a connection to it now: cutting it would cut it for them too":
        "otra cuenta o un servicio del sistema también tiene ahora una conexión con él: cortarlo se lo cortaría también",
    "another account or a system service talked to it recently: cutting it would cut it for them too":
        "otra cuenta o un servicio del sistema habló con él hace poco: cortarlo se lo cortaría también",
    "the scan set could not be prepared in nftables: {ip} is not blocked (a scan is only SYNs, and anyone can forge them with another's address)":
        "el set de escaneos no se pudo preparar en nftables: {ip} no se bloquea (un escaneo son solo SYN, y cualquiera los falsifica con la dirección de otro)",
    "someone this server knows logged in from that IP: a vaccine never blocks it":
        "alguien que este servidor conoce entró desde esa IP: una vacuna nunca la bloquea",
    "an address this host trusts (its own networks, sessions or learned logins): a vaccine never blocks it":
        "una dirección de confianza para este servidor (sus redes, sesiones o accesos aprendidos): una vacuna nunca la bloquea",
    # 0.1.2 · contención-identidad (revisión)
    "log and alert: it stays protected": "registrar y avisar: sigue protegido",
    "a protected daemon whose binary differs from its package: you decide":
        "un demonio protegido cuyo binario no es el de su paquete: decides tú",
    "{name} runs a binary that differs from its package ({path}): it stays protected so you are never locked out; check it":
        "{name} corre un binario distinto del de su paquete ({path}): sigue protegido para no dejarte nunca fuera; revísalo",
    "a patched build or a trojan: only a person can tell (debsums / rpm -V)":
        "una compilación con parches o un troyano: solo una persona puede saberlo (debsums / rpm -V)",
    "an address this host trusts (its own networks, sessions or learned logins), and a scan can be forged: alert only":
        "una dirección de confianza para este servidor (sus redes, sesiones o accesos aprendidos), y un escaneo se puede falsificar: solo se avisa",
    "that address completed connections with this server before these SYN packets, and a scan can be forged: alert only":
        "esa dirección completó conexiones con este servidor antes de estos SYN, y un escaneo se puede falsificar: solo se avisa",
    "lifted: it is a destination Arx itself needs (or this host's own address)":
        "levantado: es un destino que el propio Arx necesita (o una dirección de este servidor)",
    "Arx could not renew this block in the firewall {n} times in a row: if it is not fixed before {until} UTC, the kernel will drop it":
        "Arx no pudo renovar este bloqueo en el cortafuegos {n} veces seguidas: si no se arregla antes del {until} UTC, el kernel lo quitará",
    "no block that would outlive Arx": "ningún bloqueo que sobreviva a Arx",
    "{n} ufw block(s) with no time limit: they stay even if Arx stops ({ips})":
        "{n} bloqueo(s) de ufw sin plazo: se quedan aunque Arx se pare ({ips})",
    "decide on them:  sudo arx blocks  (or install nftables: there they expire 7 days after Arx stops)":
        "decide sobre ellos:  sudo arx blocks  (o instala nftables: allí caducan 7 días después de que Arx se pare)",
    # 0.1.2 · contención-identidad (verificación)
    "something unusual in a protected root daemon: you decide": "algo raro en un demonio de root protegido: decides tú",
    "{name} runs code that is not backed by a file (a JIT, an executable stack): it stays protected; if you do not expect it, look at it":
        "{name} ejecuta código que no viene de ningún fichero (un JIT, una pila ejecutable): sigue protegido; si no lo esperas, míralo",
    "{name} loads a library from a directory its group can write: it stays protected; check that agent":
        "{name} carga una biblioteca de un directorio que su grupo puede escribir: sigue protegido; revisa ese agente",
    "{name} is being traced by root (strace, gdb): it stays protected":
        "{name} está siendo depurado por root (strace, gdb): sigue protegido",
    "a root process that only root can change: accepted, so you are never locked out":
        "un proceso de root que solo root puede cambiar: se acepta, para no dejarte nunca fuera",
    "destinations it already used before the first signal, or that no process of the attacker holds, not cut (for your review): {list}":
        "destinos que ya usaba antes de la primera señal, o que no tiene ningún proceso del atacante, sin cortar (para que los revises): {list}",
    "block lifted: {ip} is also {why}": "bloqueo levantado: {ip} es también {why}",
    "kept, decide yourself: the blocked address {ip} is also {why} (a shared address: anycast, a CDN)":
        "se mantiene, decide tú: la dirección bloqueada {ip} es también {why} (una dirección compartida: anycast, un CDN)",
    "load balancer or proxy networks: a scan from them is only reported (comma-separated CIDRs)":
        "redes de balanceadores o proxies: un escaneo que llega de ellas solo se avisa (CIDR separados por comas)",
    "a load balancer or proxy network you configured (load_balancers), and a scan can be forged: alert only":
        "una red de balanceadores o proxies que configuraste (load_balancers), y un escaneo se puede falsificar: solo se avisa",
    # 0.1.2 · ia
    'local_url must not carry credentials':
        'local_url no puede llevar credenciales',
    'local_url over plain http only to this server (127.0.0.1); for another machine use https or set ai.local_insecure_http':
        'local_url por http en claro solo a este servidor (127.0.0.1); para otra máquina usa https o pon ai.local_insecure_http',
    "the provider's answer is larger than {n} MiB: discarded":
        'la respuesta del proveedor pasa de {n} MiB: descartada',
    '  daily cap      {u} of {cu} USD · {t} of {ct} tokens · {c} of {cc} queries · the last {r}% only for critical incidents':
        '  tope diario    {u} de {cu} USD · {t} de {ct} tokens · {c} de {cc} consultas · el último {r} % solo para incidentes críticos',
    '  today by role: {v}':
        '  hoy por papel: {v}',
    'program {prog} · {ses}':
        'programa {prog} · {ses}',
    'account {user} · via {via} · from {origin} · audit session {ses} · program {prog}':
        'cuenta {user} · por {via} · desde {origin} · sesión de auditoría {ses} · programa {prog}',
    'Who made the change (checked by Arx)':
        'Quién hizo el cambio (comprobado por Arx)',
    'a change to a file that grants access, privilege or persistence is only yours to accept':
        'un cambio en un fichero que da acceso, privilegios o persistencia solo lo puedes aceptar tú',
    '{n} tokens':
        '{n} tokens',
    '{n} queries':
        '{n} consultas',
    'more than {n} large quantifiers (polynomial backtracking)':
        'más de {n} cuantificadores grandes (retroceso polinómico)',
    'too much backtracking (cost {cost} > {max})':
        'demasiado retroceso (coste {cost} > {max})',
    'invalid expiry date':
        'fecha de caducidad no válida',
    'its rules ran out of their time budget on this host':
        'sus reglas agotaron su tiempo en este host',
    'decoy channel package with {n} vaccines: only the first {m} are read':
        'paquete del canal de señuelos con {n} vacunas: solo se leen las {m} primeras',
    'decoy channel: {n} address(es) left out, the channel already has {m} live on this host':
        'canal de señuelos: {n} dirección(es) fuera, el canal ya tiene {m} vivas en este host',
    '  AI operator    {mode} · soft budget {soft} · hard cap {hard} USD/day':
        '  operador IA    {mode} · tope blando {soft} · tope duro {hard} USD/día',
    'hard daily cap of the AI operator in USD (models with a known price); the last part is kept for critical incidents':
        'tope duro diario del operador IA en USD (modelos con precio conocido); la última parte se guarda para lo crítico',
    'the same hard cap in tokens a day (every model, also those without a price)':
        'el mismo tope duro en tokens al día (todos los modelos, también los que no tienen precio)',
    'the same hard cap in queries to the model a day':
        'el mismo tope duro en consultas al modelo al día',
    'share of each daily cap that only critical incidents can use':
        'parte de cada tope diario que solo pueden usar los incidentes críticos',
    'at most this many queries of the AI operator an hour':
        'como mucho estas consultas del operador IA por hora',
    'high and critical incidents of one batch that go to the AI operator; the rest are alerted without it':
        'incidentes altos y críticos de un lote que van al operador IA; el resto se avisan sin él',
    'allow the local model on another machine over plain http (whoever is in between reads and writes what the model sees and says)':
        'permitir el modelo local en otra máquina por http en claro (quien esté en medio lee y escribe lo que el modelo ve y dice)',
    'Unusual spend of the AI operator today: {t} tokens, against {m} on a normal day. If nothing explains it, someone may be provoking alerts to spend your key. Defense goes on as usual; the daily cap stops it at {usd} USD or {tok} tokens; details:  arx ai spend':
        'Gasto inusual del operador IA hoy: {t} tokens, frente a {m} en un día normal. Si nada lo explica, alguien puede estar provocando alertas para gastar tu clave. La defensa sigue igual; el tope diario lo para en {usd} USD o {tok} tokens; detalle:  arx ai spend',
    'daily cap: {u}/{cu} USD · {t}/{ct} tokens · {c}/{cc} queries':
        'tope diario: {u}/{cu} USD · {t}/{ct} tokens · {c}/{cc} consultas',
    'the local model is reached over plain http on the network (ai.local_insecure_http): whoever is in between reads the dossier and can write the verdicts':
        'al modelo local se llega por http en claro por la red (ai.local_insecure_http): quien esté en medio lee el expediente y puede escribir los veredictos',
    'serve the local model over https, or run it on this server (127.0.0.1)':
        'sirve el modelo local por https, o ponlo en este servidor (127.0.0.1)',
    '                 no price known for your models: the cap in force is the tokens one (ai.daily_tokens); set ai.prices to cap it in USD':
        '                 no se conoce el precio de tus modelos: el tope que manda es el de tokens (ai.daily_tokens); pon ai.prices para limitarlo en USD',
    'triage':
        'clasificar',
    'decision':
        'decidir',
    'critical':
        'crítico',
    'second opinion':
        'segunda opinión',
    'review':
        'revisión',
    'network jury':
        'jurado de la red',
    'only you can accept it: that file grants access, privilege or persistence ({group})':
        'solo lo puedes aceptar tú: ese fichero da acceso, privilegios o persistencia ({group})',
    'the AI cannot do anything here but leave it for you':
        'aquí la IA no puede hacer otra cosa que dejártelo',
    'Not sent to the model: {why}':
        'No se consultó al modelo: {why}',
    "the AI operator's daily cap is reached ({used} of {cap}), the reserve for critical incidents too: nothing more goes to the model today (to raise it: arx config set {key} …)":
        'el operador IA llegó a su tope diario ({used} de {cap}), y también a la reserva de lo crítico: hoy ya no va nada más al modelo (para subirlo: arx config set {key} …)',
    "the AI operator's daily cap is reached ({used} of {cap}); only critical incidents still go to the model, from the reserve (to raise it: arx config set {key} …)":
        'el operador IA llegó a su tope diario ({used} de {cap}); solo lo crítico sigue yendo al modelo, con la reserva (para subirlo: arx config set {key} …)',
    'The AI cannot answer now: {why}':
        'La IA no puede contestar ahora: {why}',
    '   Daily HARD cap for the AI operator, in USD (it also stops at {tok} tokens; the last {r}% only for critical incidents; at the cap nothing more goes to the model that day and the defense goes on)':
        '   Tope DURO diario del operador IA, en USD (también se para en {tok} tokens; el último {r} % solo para incidentes críticos; en el tope, ese día no va nada más al modelo y la defensa sigue)',
    '   Daily HARD cap for the AI operator, in tokens (no price is known for your models, so the cap in force is this one; the last {r}% only for critical incidents; at the cap nothing more goes to the model that day and the defense goes on)':
        '   Tope DURO diario del operador IA, en tokens (no se conoce el precio de tus modelos, así que manda este; el último {r} % solo para incidentes críticos; en el tope, ese día no va nada más al modelo y la defensa sigue)',
    'the cap of {n} per batch':
        'el tope de {n} por lote',
    'the hourly cap':
        'el tope por hora',
    'the daily cap':
        'el tope diario',
    "{n} serious incident(s) of this batch went without the AI operator ({why}); Arx's usual response applies to them":
        '{n} incidente(s) grave(s) de este lote quedaron sin el operador IA ({why}); se les aplica la respuesta de siempre de Arx',
    'Defense goes on as usual; details:  arx ai spend':
        'La defensa sigue igual; detalle:  arx ai spend',
    'no price known for your models: the cap in force is the tokens one (ai.daily_tokens)':
        'no se conoce el precio de tus modelos: el tope que manda es el de tokens (ai.daily_tokens)',
    'if nothing explains the spend, look at  arx ai spend ; to raise the cap:  arx config set {key} …':
        'si nada explica el gasto, mira  arx ai spend ; para subir el tope:  arx config set {key} …',
    'its rules could not be checked on this host':
        'sus reglas no se pudieron comprobar en este host',
    'revocation list rejected: malformed or larger than allowed':
        'lista de revocaciones rechazada: mal formada o mayor de lo permitido',
    'decoy channel package issued in the future: rejected':
        'paquete del canal de señuelos emitido en el futuro: rechazado',
    'the provider took longer than {s} s to answer: discarded':
        'el proveedor tardó más de {s} s en contestar: descartado',
    "the provider's answer is not JSON":
        'la respuesta del proveedor no es JSON',
    'its local_url is not used (plain http to another machine)':
        'su local_url no se usa (http en claro a otra máquina)',
    'serve the local model over https or on this server; or, knowing the risk:  arx config set ai.local_insecure_http true':
        'sirve el modelo local por https o en este servidor; o, sabiendo el riesgo:  arx config set ai.local_insecure_http true',
    'set local_url to https, or to http://127.0.0.1:<port> on this server; or, knowing the risk (whoever is in between reads and writes what the model sees and says):  arx config set ai.local_insecure_http true':
        'pon local_url en https, o en http://127.0.0.1:<puerto> de este servidor; o, sabiendo el riesgo (quien esté en medio lee y escribe lo que el modelo ve y dice):  arx config set ai.local_insecure_http true',
    "not sent to the model: {n} incidents of this kind from this account were judged in the last hour (the last one: {ref}); it is up to you, and Arx's usual response applies":
        'no se consultó al modelo: en la última hora ya se juzgaron {n} incidentes de este tipo de esta cuenta (el último: {ref}); te toca a ti, y Arx aplica su respuesta de siempre',
    'look at it:  arx explain {id}':
        'míralo:  arx explain {id}',
    'verdict reused from the same behavior judged before ({ref})':
        'veredicto reutilizado del mismo comportamiento, ya juzgado ({ref})',
    "the AI operator's share for minor incidents is used up today ({used} of {limit}, {pct}% of the daily cap); serious and critical incidents still go to the model (to raise it: arx config set {key} …)":
        'el operador IA gastó hoy su parte para lo leve ({used} de {limit}, el {pct} % del tope diario); lo grave y lo crítico siguen yendo al modelo (para subirlo: arx config set {key} …)',
    'the vaccine rules ran out of their time budget on this file':
        'las reglas de las vacunas agotaron su presupuesto de tiempo con este fichero: sin veredicto',
    'the vaccine rules could not be checked on this file':
        'las reglas de las vacunas no se pudieron comprobar con este fichero: sin veredicto',
    'I left it for you: {why}':
        'Lo dejé para ti: {why}',
    # 0.1.2 · contención-acciones
    "its root is unknown (the process already ended outside the host's view): no copy":
        'su raíz es desconocida (el proceso ya terminó y no veía lo mismo que el host): sin copia',
    'released, but its service or session ({origin}) no longer exists: ended instead of resuming it outside any unit':
        'soltado, pero su servicio o su sesión ({origin}) ya no existe: terminado en vez de reanudarlo fuera de toda unidad',
    '{n} held process(es) with no block left (the state was lost or emptied): ended when uninstalling, as stopping the holding area would have done':
        '{n} proceso(s) retenido(s) sin bloqueo (el estado se perdió o se vació): terminado(s) al desinstalar, como habría hecho parar la zona de retención',
    'the holding area did not stop within {s} s: everything in it was ended with SIGKILL':
        'la zona de retención no se paró en {s} s: todo lo que había dentro se terminó con SIGKILL',
    '{n} ended: their service or session no longer exists':
        '{n} terminado(s): su servicio o su sesión ya no existe',
    '{path} could not be kept in the vault: that name was removed, and the file (it has other names) was left with no permissions and owned by root (arx restore {q} puts it back)':
        '{path} no cabía en el vault: ese nombre se quitó, y el fichero (tiene otros nombres) quedó sin permisos y de root (arx restore {q} lo devuelve)',
    'it did not fit in the vault ({why}): that name was removed, and the file (it has other names) was left with no permissions and owned by root; arx restore {q} puts it back':
        'no cabía en el vault ({why}): ese nombre se quitó, y el fichero (tiene otros nombres) quedó sin permisos y de root; arx restore {q} lo devuelve',
    '      did not fit in the vault: that name was removed, and the file (it has other names) was left with no permissions and owned by root (restore puts it back)':
        '      no cabía en el vault: ese nombre se quitó, y el fichero (tiene otros nombres) quedó sin permisos y de root (restore lo devuelve)',
    '      did not fit in the vault: renamed in place to {v}, with no permissions and owned by root (restore puts it back)':
        '      no cabía en el vault: apartado en su sitio como {v}, sin permisos y de root (restore lo devuelve)',
    '{path} could not be kept in the vault: left where it is with no permissions and owned by root, so its account can neither run nor read it (arx restore {q} gives them back)':
        '{path} no cabía en el vault: se quedó en su sitio sin permisos y de root, así que su cuenta ya no lo puede ejecutar ni leer (arx restore {q} se los devuelve)',
    '{path} could not be kept in the vault: renamed in place to a name its reader ignores, with no permissions and owned by root (arx restore {q} puts it back)':
        '{path} no cabía en el vault: apartado en su sitio con un nombre que su lector ignora, sin permisos y de root (arx restore {q} lo devuelve)',
    'it did not fit in the vault ({why}): left where it is with no permissions and owned by root, so its account can neither run nor read it; arx restore {q} gives them back':
        'no cabía en el vault ({why}): se quedó en su sitio sin permisos y de root, así que su cuenta ya no lo puede ejecutar ni leer; arx restore {q} se los devuelve',
    'it did not fit in the vault ({why}): renamed in place to {name}, a name its reader ignores, with no permissions and owned by root; arx restore {q} puts it back':
        'no cabía en el vault ({why}): apartado en su sitio como {name}, un nombre que su lector ignora, sin permisos y de root; arx restore {q} lo devuelve',
    ' · CHECK IT: its reader still has it loaded ({effect})':
        ' · REVÍSALO: su lector todavía lo tiene cargado ({effect})',
    '{dest}: its other names are gone, so it cannot be given back':
        '{dest}: sus otros nombres ya no están, así que no se puede devolver',
    'it did not fit in the vault ({why}) and it is owned by root with other names (hard links): not touched, review it':
        'no cabía en el vault ({why}) y es de root con otros nombres (enlaces duros): no se toca, revísalo',
    '\nPut one back with:  arx restore <id>   ·   free its space:  arx restore <id> --forget':
        '\nDevuelve uno con:  arx restore <id>   ·   libera su sitio:  arx restore <id> --forget',
    'remove that entry and its copy from the vault (frees space; it can no longer be put back)':
        'quitar esa entrada y su copia del vault (libera sitio; ya no se podrá devolver)',
    'link to {v}':
        'enlace a {v}',
    '  {v}\n      from {v2}  ·  {v3} UTC  ·  {what}':
        '  {v}\n      de {v2}  ·  {v3} UTC  ·  {what}',
    'sha256 {v}…':
        'sha256 {v}…',
    'no full hash (too large)':
        'sin hash completo (demasiado grande)',
    '      did not fit in the vault: left where it is with no permissions and owned by root (restore gives them back)':
        '      no cabía en el vault: se quedó en su sitio sin permisos y de root (restore se los devuelve)',
    "{n} file(s) it left did not fit in the vault and were neutralized (no permissions and owned by root; renamed or with that name removed where needed; their hash is kept and arx restore gives them back): {paths}":
        '{n} fichero(s) que dejó no cabían en el vault y se neutralizaron (sin permisos y de root; apartados o sin ese nombre donde hacía falta; su hash queda guardado y arx restore se los devuelve): {paths}',
    "{n} file(s) it left could NOT be removed nor neutralized (they changed, or are root's with other names): {paths}":
        '{n} fichero(s) que dejó NO se pudieron quitar ni neutralizar (cambiaron, o son de root con otros nombres): {paths}',
    '{path} moved to quarantine (arx restore {q} puts it back)':
        '{path} en cuarentena (arx restore {q} lo devuelve)',
    '{q} forgotten: it is no longer in the vault':
        '{q} olvidado: ya no está en el vault',
    'copy kept in quarantine: {q}; the file could not be removed from {path}':
        'copia guardada en cuarentena: {q}; el fichero no se pudo quitar de {path}',
    'the copy limit of this containment was reached':
        'se llegó al cupo de copias de esta contención',
    '{dest} is no longer the file Arx neutralized: nothing to give back':
        '{dest} ya no es el fichero que Arx neutralizó: no hay nada que devolver',
    'rotated out of the vault to make room for something that had to be removed':
        'sacado del vault para hacer sitio a algo que había que retirar',
    '{n} evidence-only copies rotated out of the vault':
        '{n} copias de solo evidencia sacadas del vault',
    'a copy was kept, but the file could not be removed from its place (it changed, or the path is not safe)':
        'se guardó una copia, pero el fichero no se pudo quitar de su sitio (cambió, o la ruta no es segura)',
    ' (no confinement possible: the processes seen were suspended one by one, by pid and birth)':
        ' (sin confinamiento posible: los procesos vistos se suspendieron uno a uno, por pid y nacimiento)',
    'the vault uses {used} of its {quota} MiB':
        'el vault usa {used} de sus {quota} MiB',
    'see what is in it:  sudo arx restore  ·  free evidence you no longer need:  sudo arx restore --forget <id>  ·  or raise it:  sudo arx config set vault.quota_mb <MB>':
        'mira qué hay:  sudo arx restore  ·  libera evidencia que ya no necesites:  sudo arx restore --forget <id>  ·  o súbela:  sudo arx config set vault.quota_mb <MB>',
    'paths opened with openat2':
        'rutas abiertas con openat2',
    'paths opened by walking them (no openat2: {why})':
        'rutas abiertas recorriéndolas (sin openat2: {why})',
    'larger than the per-file limit of the vault ({n} MiB)':
        'mayor que el tope por fichero del vault ({n} MiB)',
    'the vault is at its quota ({n} MiB)':
        'el vault está en su cuota ({n} MiB)',
    'only its hash and metadata were kept ({why}); the file was not moved':
        'solo se guardaron su hash y sus metadatos ({why}); el fichero no se movió',
    '{dest}: only its hash was kept ({why}); the file was never moved, so nothing goes back':
        '{dest}: solo se guardó su hash ({why}); el fichero nunca se movió, así que no hay nada que devolver',
    ' · frozen in its cgroup: a kill -CONT does not resume it':
        ' · congelado en su cgroup: un kill -CONT no lo reanuda',
    '{base} is a shared program (a shell, an interpreter, a system service): nothing is contained by its name, only a concrete process':
        '{base} es un programa compartido (una shell, un intérprete, un servicio del sistema): no se contiene nada por su nombre, solo un proceso concreto',
    '{exe} lives in a system directory: its processes are not all suspended at once (other services may use it); review it':
        '{exe} está en un directorio del sistema: no se suspenden todos sus procesos a la vez (pueden usarlo otros servicios); revísalo',
    '{base} is a shared or system program: nothing is ended by its name, only the concrete processes Arx held':
        '{base} es un programa compartido o del sistema: no se termina nada por su nombre, solo los procesos concretos que Arx retuvo',
    'could not turn SYN cookies on ({e}): do it with  sysctl -w net.ipv4.tcp_syncookies=1  (and net.ipv4.tcp_syncookies = 1 in /etc/sysctl.d/ to keep it)':
        'no se pudo encender las SYN cookies ({e}): hazlo con  sysctl -w net.ipv4.tcp_syncookies=1  (y net.ipv4.tcp_syncookies = 1 en /etc/sysctl.d/ para que dure)',
    'files left by {user}':
        'ficheros que dejó {user}',
    '      only its hash and metadata: too large or the vault was full; the file was not moved':
        '      solo su hash y sus metadatos: demasiado grande o el vault estaba lleno; el fichero no se movió',
    "space Arx's vault may use for evidence, in MB (the backups of watched files do not count)":
        'espacio que puede usar el vault de Arx para evidencias, en MB (las copias de los ficheros vigilados no cuentan)',
    'largest file (by the space it really takes) Arx copies to the vault, in MB; above it, only its hash, and what had to be removed is neutralized in place':
        'fichero más grande (por lo que ocupa de verdad) que Arx copia al vault, en MB; por encima, solo su hash, y lo que había que retirar se neutraliza en su sitio',
    # 0.1.2 · cobertura-red
    '{who} connects to {ip}:{port} every {p} s or so ({n} times, {t} of 3 tests)':
        '{who} conecta con {ip}:{port} cada {p} s más o menos ({n} veces, {t} de 3 pruebas)',
    'a call home with a fixed rhythm and size is what an implant does; this destination was never looked up by DNS here (a bare IP)':
        'llamar a casa con un ritmo y un tamaño fijos es lo que hace un implante; este destino nunca se resolvió por DNS aquí (una IP a pelo)',
    'a call home with a fixed rhythm and size is what an implant does; this destination has a bad reputation':
        'llamar a casa con un ritmo y un tamaño fijos es lo que hace un implante; este destino tiene mala reputación',
    "a call home with a fixed rhythm and size is what an implant does; legitimate agents do it too, so it only counts in that account's story. If it is yours: arx accept":
        'llamar a casa con un ritmo y un tamaño fijos es lo que hace un implante; los agentes legítimos también lo hacen, así que solo cuenta en la historia de esa cuenta. Si es tuyo: arx accept',
    'Python startup file lost entries: {items}':
        'un fichero de arranque de Python perdió entradas: {items}',
    'log rotation lost entries: {items}':
        'la rotación de registros perdió entradas: {items}',
    'login environment lost entries: {items}':
        'el entorno de inicio de sesión perdió entradas: {items}',
    'polkit rules lost entries: {items}':
        'las reglas de polkit perdieron entradas: {items}',
    'boot configuration lost entries: {items}':
        'la configuración del arranque perdió entradas: {items}',
    'mounts changed: {items}':
        'cambiaron los montajes: {items}',
    'git configuration changed: {items}':
        'cambió la configuración de git: {items}',
    'Python runs this at every start of any Python program: {items}':
        'Python ejecuta esto cada vez que arranca cualquier programa en Python: {items}',
    'Python startup file changed (.pth or sitecustomize): {items}':
        'cambió un fichero de arranque de Python (.pth o sitecustomize): {items}',
    'a log rotation script runs a new command as root: {items}':
        'un script de la rotación de registros ejecuta una orden nueva como root: {items}',
    'log rotation changed: {items}':
        'cambió la rotación de registros: {items}',
    'every login now gets this environment (a library or code injected into every program): {items}':
        'cada inicio de sesión recibe ahora este entorno (una librería o código inyectado en todos los programas): {items}',
    'login environment changed: {items}':
        'cambió el entorno de inicio de sesión: {items}',
    'a polkit rule grants privileges without a password: {items}':
        'una regla de polkit concede privilegios sin contraseña: {items}',
    'polkit rules changed (who may do what as root): {items}':
        'cambiaron las reglas de polkit (quién puede hacer qué como root): {items}',
    'the kernel boots with an option that bypasses or switches off a defense: {items}':
        'el núcleo arranca con una opción que se salta o apaga una defensa: {items}',
    'how the system boots changed: {items}':
        'cambió cómo arranca el sistema: {items}',
    'mounts changed so that a temporary place runs programs again, or a bind mount covers a system path: {items}':
        'cambiaron los montajes: un sitio temporal vuelve a ejecutar programas, o un montaje bind tapa una ruta del sistema: {items}',
    'git will run a command chosen in this file (hooks, fsmonitor, ssh, aliases with !): {items}':
        'git ejecutará una orden elegida en este fichero (hooks, fsmonitor, ssh, alias con !): {items}',
    'runs at every SSH login':
        'se ejecuta en cada inicio de sesión SSH',
    'runs as root at every network event':
        'se ejecuta como root con cada evento de red',
    'container {cid} ({image}) can reach the host: {why}':
        'el contenedor {cid} ({image}) puede llegar al host: {why}',
    "privileged, sharing the host's processes, with the runtime's socket or the host's disk inside: one command takes an intruder from the container to the host. If it was deployed like this on purpose: arx accept":
        'privilegiado, compartiendo los procesos del host, con el socket del runtime o el disco del host dentro: una orden lleva a un intruso del contenedor al host. Si se desplegó así a propósito: arx accept',
    "a process of container {cid} ({image}) is outside it, in the host's {what}: {exe} (pid {pid})":
        'un proceso del contenedor {cid} ({image}) está fuera de él, en el {what} del host: {exe} (pid {pid})',
    "{exe} (pid {pid}) runs locked in a chroot of the host ({root}), in cgroup {cgroup}. The kernel marked it for that root, and it started before Arx was watching, so its birth cannot show that it did not come from a container":
        "{exe} (pid {pid}) corre encerrado en un chroot del host ({root}), en el cgroup {cgroup}. El núcleo lo marcó por esa raíz, y arrancó antes de que Arx escuchara, así que su nacimiento no puede mostrar que no venga de un contenedor",
    "a service that locks itself in a chroot (dhcpcd, named, postfix) looks like this when it started before Arx was watching. If this one is yours: arx accept (it accepts only this program, in this chroot and this cgroup)":
        "un servicio que se encierra en un chroot (dhcpcd, named, postfix) se ve así cuando arrancó antes de que Arx escuchara. Si este es tuyo:  arx accept (acepta solo este programa, en este chroot y en este cgroup)",
    "a process the kernel saw run inside a container or a chroot (cgroup {cgroup}) is outside it, in the host's {what}: {exe} (pid {pid})":
        'un proceso que el núcleo vio ejecutar dentro de un contenedor o de un chroot (cgroup {cgroup}) está fuera de él, en el {what} del host: {exe} (pid {pid})',
    "from there it sees and changes the host's files as the host: a container escape (nsenter, a mounted host disk, a runtime socket). With --enforce the container is frozen whole":
        'desde ahí ve y cambia los ficheros del host como el host: una huida del contenedor (nsenter, el disco del host montado, un socket del runtime). Con --enforce el contenedor se congela entero',
    'inside container {cid} ({image}) someone ran {exe}: {argv}':
        'dentro del contenedor {cid} ({image}) alguien ejecutó {exe}: {argv}',
    'namespace tools, mount, chroot or a container runtime client inside a container are the steps of an escape to the host; an application does not need them. If this image does it by design: arx accept':
        'las herramientas de espacios de nombres, mount, chroot o un cliente del runtime dentro de un contenedor son los pasos de una huida al host; una aplicación no los necesita. Si esta imagen lo hace por diseño: arx accept',
    "{exe} in container {cid} ({image}) is talking to the host's {sock}":
        '{exe} del contenedor {cid} ({image}) está hablando con el {sock} del host',
    "whoever talks to the container runtime's socket can start a privileged container with the host's disk inside: it is root on the host. Some tools do it by design (Portainer, Traefik): if this one is yours, arx accept":
        'quien habla con el socket del runtime de contenedores puede arrancar un contenedor privilegiado con el disco del host dentro: es root en el host. Algunas herramientas lo hacen por diseño (Portainer, Traefik): si es tuya, arx accept',
    'mount namespace':
        'espacio de montaje',
    'root directory':
        'directorio raíz',
    'account {user} asked for {n} different names under {domain} in {m} min: {why}':
        'la cuenta {user} preguntó por {n} nombres distintos bajo {domain} en {m} min: {why}',
    'data hidden in DNS names goes out through any firewall that lets DNS out: that is a DNS tunnel (or a domain generator). Examples: {sample}. If it is yours: arx accept':
        'los datos escondidos en nombres DNS salen por cualquier cortafuegos que deje salir el DNS: eso es un túnel DNS (o un generador de dominios). Ejemplos: {sample}. Si es tuyo: arx accept',
    '{exe} (pid {pid}) talks to the public DNS resolver {ip} over port {port}':
        '{exe} (pid {pid}) habla con el resolutor DNS público {ip} por el puerto {port}',
    'a program from no package that hides its DNS inside HTTPS or TLS is how implants dodge DNS watching; a browser or the system resolver come from a package. If it is yours: arx accept':
        'un programa de ningún paquete que esconde su DNS dentro de HTTPS o TLS es como un implante esquiva la vigilancia del DNS; un navegador o el resolutor del sistema vienen de un paquete. Si es tuyo: arx accept',
    'long, random-looking names (encoded data)':
        'nombres largos y de aspecto aleatorio (datos codificados)',
    'TXT/NULL queries (the return channel of a tunnel)':
        'consultas TXT/NULL (el canal de vuelta de un túnel)',
    'most answers are NXDOMAIN':
        'la mayoría de las respuestas son NXDOMAIN',
    '  cloud metadata, DNS tunnels, beacons, web writes: {mode}':
        '  metadatos de la nube, túneles DNS, latidos, escrituras web: {mode}',
    'this instance answers metadata requests without a session token (IMDSv1): any web bug that makes the server fetch a URL (SSRF) can read its credentials':
        'esta instancia contesta a peticiones de metadatos sin token de sesión (IMDSv1): cualquier fallo web que haga al servidor pedir una URL (SSRF) puede leer sus credenciales',
    'require IMDSv2 and keep the answer on this host:  aws ec2 modify-instance-metadata-options --instance-id <id> --http-tokens required --http-put-response-hop-limit {hop}  (hop limit 2 only if containers on a bridge network need it). If it is already planned: arx accept':
        'exige IMDSv2 y que la respuesta no salga de este host:  aws ec2 modify-instance-metadata-options --instance-id <id> --http-tokens required --http-put-response-hop-limit {hop}  (límite de saltos 2 solo si lo necesitan contenedores en una red bridge). Si ya está previsto: arx accept',
    "the machine's cloud credentials":
        'las credenciales de nube de la máquina',
    "the instance's user-data or keys":
        'el user-data o las llaves de la instancia',
    'a metadata session token (the step before the credentials)':
        'un token de sesión de metadatos (el paso previo a las credenciales)',
    'instance data':
        'datos de la instancia',
    '{who} asked the cloud metadata service ({dst}) for {what}: {method} {path}':
        '{who} pidió al servicio de metadatos de la nube ({dst}) {what}: {method} {path}',
    "the metadata service hands the machine's credentials to anyone on the host who asks: it is the first thing an intruder or a web exploit (SSRF) reads. This one never used it while Arx learned. If it is yours: arx accept":
        'el servicio de metadatos entrega las credenciales de la máquina a cualquiera del host que las pida: es lo primero que lee un intruso o un exploit web (SSRF). Esto no lo usó nunca mientras Arx aprendía. Si es tuyo: arx accept',
    'done: {unit} will run confined by Landlock from its next restart (systemctl restart {unit} when it suits you, then check it with systemctl status {unit}). If it fails to start, Arx puts it back and tells you. Undo with:  arx proposals revert {pid}':
        'hecho: {unit} correrá confinado por Landlock desde su próximo reinicio (systemctl restart {unit} cuando te venga bien, y compruébalo con systemctl status {unit}). Si no arranca, Arx lo deja como estaba y te avisa. Deshazlo con:  arx proposals revert {pid}',
    'undone: Landlock for {unit} (from its next restart)':
        'deshecho: Landlock para {unit} (desde su próximo reinicio)',
    'not applied: this kernel has no Landlock (Linux 5.13 or later, with landlock in the LSM list)':
        'no aplicado: este núcleo no tiene Landlock (Linux 5.13 o posterior, con landlock en la lista de LSM)',
    'not applied: {why}':
        'no aplicado: {why}',
    'listen only on {b} and connect only to ports {c}':
        'escuchar solo en {b} y conectar solo a los puertos {c}',
    'network limits need Linux 6.7 or later (this kernel has Landlock ABI {abi})':
        'los límites de red necesitan Linux 6.7 o posterior (este núcleo tiene la ABI {abi} de Landlock)',
    'Landlock for {unit}':
        'Landlock para {unit}',
    'confine {unit} with Landlock to what it does: run only {n} known programs, write only in its own directories, {net}':
        'confinar {unit} con Landlock a lo que hace: ejecutar solo {n} programas conocidos, escribir solo en sus directorios, {net}',
    '{unit} failed to start confined by Landlock: Arx removed the confinement and started it again ({state})':
        '{unit} no arrancó confinado por Landlock: Arx quitó el confinamiento y lo volvió a arrancar ({state})',
    "something it needs was not in what Arx learned (a program, a directory, a port): look at journalctl -u {unit} for 'Permission denied' and propose it again later":
        "algo que necesita no estaba en lo que Arx aprendió (un programa, un directorio, un puerto): busca 'Permission denied' en journalctl -u {unit} y vuelve a proponerlo más adelante",
    'running':
        'en marcha',
    'still failing':
        'sigue fallando',
    'on ({parts})':
        'activo ({parts})',
    'beacons':
        'latidos',
    'web writes':
        'escrituras web',
    'account {user} opened SSH to {n} internal machines in {m} min: {hosts}':
        'la cuenta {user} abrió SSH a {n} máquinas internas en {m} min: {hosts}',
    "jumping from machine to machine inside the network is how an intruder spreads; an administrator does it too, so it counts in that account's story and contains nothing by itself":
        'saltar de máquina en máquina dentro de la red es como se extiende un intruso; un administrador también lo hace, así que cuenta en la historia de esa cuenta y no contiene nada por sí solo',
    'service account {user} opened SSH connections to {hosts}':
        'la cuenta de servicio {user} abrió conexiones SSH a {hosts}',
    'a service account (a web server, a database) does not log into other machines: whoever does it is running as that service. If it is a deployment or a backup of yours: arx accept':
        'una cuenta de servicio (un servidor web, una base de datos) no entra en otras máquinas: quien lo hace corre como ese servicio. Si es un despliegue o una copia de seguridad tuya: arx accept',
    "asking for the machine's cloud credentials is one step: with a web shell or a reverse shell in the same story, it is an intrusion and the account is contained":
        'pedir las credenciales de nube de la máquina es un paso: con un webshell o una reverse shell en la misma historia, es una intrusión y la cuenta se contiene',
    'a setting of the cloud instance: only its owner can change it':
        'un ajuste de la instancia en la nube: solo su dueño puede cambiarlo',
    'a regular call home is a weak signal on its own (agents do it too): never contained alone':
        'llamar a casa con regularidad es una señal débil por sí sola (los agentes también lo hacen): nunca se contiene solo',
    "a DNS tunnel cannot be cut without cutting DNS: the account's story decides":
        'un túnel DNS no se puede cortar sin cortar el DNS: decide la historia de la cuenta',
    'hidden DNS is a weak signal on its own':
        'el DNS escondido es una señal débil por sí sola',
    'an SSH jump is one step: with an unknown login or a dropped program, the account is contained':
        'un salto por SSH es un paso: con un acceso desconocido o un programa soltado, la cuenta se contiene',
    "how a container was deployed is the owner's decision: Arx says what it allows":
        'cómo se despliega un contenedor lo decide su dueño: Arx dice lo que permite',
    'one escape tool is a step: the escape itself freezes the container':
        'una herramienta de huida es un paso: la huida en sí congela el contenedor',
    'keep a copy as evidence and freeze the whole container (like docker pause); in Kubernetes, cut its network and suspend the process (auto-expires)':
        'guardar una copia como evidencia y congelar el contenedor entero (como docker pause); en Kubernetes, cortar su red y suspender el proceso (caduca solo)',
    'a process already outside its container acts on the host: freezing is reversible':
        'un proceso que ya está fuera de su contenedor actúa sobre el host: congelar es reversible',
    'some tools talk to the runtime by design: if it is not one of yours, stop that container':
        'algunas herramientas hablan con el runtime por diseño: si no es una tuya, para ese contenedor',
    'move the script to quarantine and block the address that calls it (temporary, auto-expires)':
        'mover el script a la cuarentena y bloquear la dirección que lo llama (temporal, caduca sola)',
    'a web shell in use is unequivocal; both actions are reversible (arx restore, arx unblock)':
        'un webshell en uso es inequívoco; las dos acciones son reversibles (arx restore, arx unblock)',
    'move the script to quarantine, if you confirm (that page of the site stops working until it is restored or replaced)':
        'mover el script a la cuarentena, si lo confirmas (esa página del sitio deja de funcionar hasta que se restaure o se sustituya)',
    'code injected into an existing page: taking it out also takes the page down, so it is your call':
        'código inyectado en una página que ya existía: quitarla también tumba esa página, así que lo decides tú',
    'a scan of the site is noise until something answers it':
        'un escaneo del sitio es ruido hasta que algo le contesta',
    "attack attempts are recorded for that address's story":
        'los intentos de ataque quedan para la historia de esa dirección',
    'the confinement was removed so the service runs: propose it again later':
        'se quitó el confinamiento para que el servicio funcione: vuelve a proponerlo más adelante',
    'log and alert (a script of the site rewritten by the web server)':
        'registrar y avisar (un script del sitio reescrito por el servidor web)',
    'a plugin updated from the panel looks the same; no webshell signature':
        'un plugin actualizado desde el panel se ve igual; sin firma de webshell',
    'a reverse, SOCKS or device tunnel over SSH with no remote command: only the tunnel is left':
        'un túnel inverso, SOCKS o de dispositivo por SSH sin orden remota: lo único que queda es el túnel',
    'an SSH session that forwards a port or opens a SOCKS proxy':
        'una sesión SSH que reenvía un puerto o abre un proxy SOCKS',
    'a background SSH tunnel, or SSH going out through an HTTP proxy':
        'un túnel SSH en segundo plano, o SSH saliendo por un proxy HTTP',
    '{ip} called {url} ({status}): a script the web server itself wrote {m} min ago':
        '{ip} llamó a {url} ({status}): un script que escribió el propio servidor web hace {m} min',
    'the web server rewrote {n} scripts of {root} (an update from the panel?)':
        'el servidor web reescribió {n} scripts de {root} (¿una actualización desde el panel?)',
    'a CMS that updates itself does this; none of them carries a webshell signature':
        'un CMS que se actualiza solo hace esto; ninguno lleva firma de webshell',
    'the web server rewrote an existing script: {path}':
        'el servidor web reescribió un script que ya existía: {path}',
    'code injected into a page of the site runs with every visit and leaves no new file; a plugin updated from the panel looks the same. If it was an update: arx accept':
        'el código inyectado en una página del sitio corre con cada visita y no deja ningún fichero nuevo; un plugin actualizado desde el panel se ve igual. Si fue una actualización: arx accept',
    'a page that the web server wrote and someone then calls is a webshell being used: code chosen by the caller runs inside the server':
        'una página que escribió el servidor web y que alguien llama después es un webshell en uso: dentro del servidor corre el código que elige quien llama',
    "{ip} got {n} 'not found' answers in a minute from the web server":
        '{ip} recibió {n} respuestas «no encontrado» del servidor web en un minuto',
    'looking for files that do not exist, by the hundred, is a scanner mapping the site':
        'buscar ficheros que no existen, a cientos, es un escáner cartografiando el sitio',
    '{ip} sent attack requests to the web server ({kinds}): {example}':
        '{ip} envió peticiones de ataque al servidor web ({kinds}): {example}',
    "Log4Shell probes, directory traversal, SQL injection or a scanner's own name: logged for this address's story; the web server's answer decides whether it worked":
        'sondeos de Log4Shell, recorrido de directorios, inyección SQL o el nombre de un escáner: queda para la historia de esta dirección; la respuesta del servidor web dice si funcionó',
    'the web server injected webshell code into an existing script: {path}':
        'el servidor web inyectó código de webshell en un script que ya existía: {path}',
    "the caller's address is internal or this server's own (a reverse proxy?): it is not blocked":
        'la dirección de quien llama es interna o de este servidor (¿un proxy inverso?): no se bloquea',
    'an existing page of the site: moving it to quarantine would take that page down, so that is your call (arx authorize)':
        'una página del sitio que ya existía: moverla a la cuarentena tumbaría esa página, así que lo decides tú (arx authorize)',
    'lateral movement':
        'movimiento lateral',
    'a script the web server wrote and someone then calls: a web shell in use, or a plugin just installed from the panel (no webshell signature, not in an upload directory): look at it':
        'un script que escribió el servidor web y que alguien llama después: un webshell en uso, o un plugin recién instalado desde el panel (sin firma de webshell, fuera de las subidas): míralo',
    'log and alert (a recent script of the site, without webshell signature, was called)':
        'registrar y avisar (se llamó a un script reciente del sitio, sin firma de webshell)',
    'a plugin installed from the panel and then used looks the same: you decide':
        'un plugin instalado desde el panel y después usado se ve igual: lo decides tú',
    'it listens on the network (port {ports}): an exploit inside it could no longer {stops}.':
        'escucha en la red (puerto {ports}): un exploit dentro de él ya no podría {stops}.',
    'drop and run a binary, write outside its data or open a reverse shell':
        'soltar y ejecutar un binario, escribir fuera de sus datos ni abrir una reverse shell',
    'drop and run a binary or write outside its data':
        'soltar y ejecutar un binario ni escribir fuera de sus datos',
    'no program can run code from an anonymous memory file (vm.memfd_noexec = 2)':
        'ningún programa puede ejecutar código desde un fichero anónimo en memoria (vm.memfd_noexec = 2)',
    'running code from anonymous memory files is not something a server needs, and this closes it for the whole host. No container runtime is installed here (they need it). If something of yours stops starting, undo it':
        'ejecutar código desde ficheros anónimos en memoria no lo necesita un servidor, y esto lo cierra para todo el host. Aquí no hay ningún runtime de contenedores instalado (lo necesitan). Si algo tuyo deja de arrancar, deshazlo',
    'It uses a shell (PHP mail() does): the confinement allows one.':
        'Usa una shell (mail() de PHP la usa): el confinamiento la permite.',
    "It is an interpreter: Arx's kernel shield refuses to run code it loads into memory (memfd) on this server.":
        'Es un intérprete: el escudo del núcleo de Arx niega ejecutar el código que cargue en memoria (memfd) en este '
        'servidor.',
    "It is an interpreter: Arx's kernel shield records code it loads into memory (memfd), in observe mode on this "
    "server; the memfd proposal covers it too.":
        'Es un intérprete: el escudo del núcleo de Arx apunta el código que cargue en memoria (memfd), en modo '
        'observación en este servidor; la propuesta de memfd también lo cubre.',
    "It is an interpreter: code it loads into memory (memfd) is covered by the memfd proposal and by Arx's kernel shield "
    "once it is loaded (arx doctor).":
        'Es un intérprete: el código que cargue en memoria (memfd) lo cubren la propuesta de memfd y el escudo del núcleo '
        'de Arx cuando esté cargado (arx doctor).',
    "It is an interpreter: code it loads into memory (memfd) is covered by the memfd proposal.":
        'Es un intérprete: el código que cargue en memoria (memfd) lo cubre la propuesta de memfd.',
    '{unit} runs a program that was replaced on disk: its Landlock rules still point to the old one, so a hot upgrade (USR2) would be denied':
        '{unit} ejecuta un programa que se sustituyó en el disco: sus reglas de Landlock siguen apuntando al viejo, así que una actualización en caliente (USR2) se negaría',
    'restart it so the confinement follows the new program:  systemctl restart {unit}':
        'reinícialo para que el confinamiento siga al programa nuevo:  systemctl restart {unit}',
    '{unit}, confined by Landlock, is failing ({state}, {result}), with nothing showing that Landlock caused it: the confinement stays':
        '{unit}, confinado por Landlock, está fallando ({state}, {result}) sin nada que muestre que lo causó Landlock: el confinamiento se queda',
    'killed by a signal, failing after running fine, or failing without a Landlock denial in its journal: that can also be an intruder trying to get the confinement removed. If it is Landlock:  arx proposals revert landlock:{unit}':
        'muerto por una señal, fallando tras funcionar bien, o fallando sin una negación de Landlock en su diario: también puede ser un intruso intentando que se le quite el confinamiento. Si es Landlock:  arx proposals revert landlock:{unit}',
    'link-local address (the cloud metadata service lives there): never blocked':
        'dirección de enlace local (ahí vive el servicio de metadatos de la nube): nunca se bloquea',
    'a script the web server wrote and someone then calls: a web shell in use, or a plugin just installed from the panel (it carries no webshell signature): look at it':
        'un script que escribió el servidor web y que alguien llama después: un webshell en uso, o un plugin recién instalado desde el panel (no lleva firma de webshell): míralo',
    'the caller is not blocked ({why}): only a 2xx answer, an address the kernel saw talking to the web, and a log the web server cannot write are trusted for that':
        'no se bloquea a quien llama ({why}): para eso solo valen una respuesta 2xx, una dirección que el núcleo vio hablar con la web y un registro que el servidor web no puede escribir',
    'a program that is not a browser or a packaged resolver and hides its DNS inside HTTPS or TLS is how implants dodge DNS watching. If it is yours: arx accept':
        'un programa que no es un navegador ni un resolutor de un paquete y esconde su DNS dentro de HTTPS o TLS es como los implantes esquivan la vigilancia del DNS. Si es tuyo: arx accept',
    'container {cid} ({image}) set a cgroup release_agent the host kernel runs as root: {value} ({path})':
        'el contenedor {cid} ({image}) puso un release_agent de cgroup que el núcleo del host ejecuta como root: {value} ({path})',
    'the kernel runs that program on the host, as root, when the cgroup empties: a container escape. With --enforce the container is frozen whole':
        'el núcleo ejecuta ese programa en el host, como root, cuando el cgroup se vacía: un escape del contenedor. Con --enforce el contenedor se congela entero',
    "host's cgroups (it moved itself out of the container)":
        'los cgroups del host (se sacó a sí mismo del contenedor)',
    'kernel helper (release_agent)':
        'ayudante del núcleo (release_agent)',
    "from there it sees and changes the host's files as the host. It runs what came in its image and nothing was dropped in the container: some storage and network drivers do it by design, so it is not frozen. If this image does it on purpose: arx accept":
        'desde ahí ve y cambia los ficheros del host como el host. Ejecuta lo que traía su imagen y no se soltó nada en el contenedor: algunos drivers de almacenamiento y de red lo hacen por diseño, así que no se congela. Si esta imagen lo hace a propósito: arx accept',
    'log and alert: it runs what came in its image and nothing was dropped, so the container is not frozen':
        'registrar y avisar: ejecuta lo que traía su imagen y no se soltó nada, así que el contenedor no se congela',
    'storage and network drivers enter the host by design; with something dropped, it is frozen':
        'los drivers de almacenamiento y de red entran en el host por diseño; con algo soltado, se congela',
    'the bpf LSM is not active (now: {l}); add it at boot, keeping the list: lsm={want}':
        'el LSM bpf no está activo (ahora: {l}); añádelo al arrancar, conservando la lista: lsm={want}',
    'git now also reads another file (it is watched too): {items}':
        'git ahora lee también otro fichero (también se vigila): {items}',
    'the network configuration now reads other files: {items}':
        'la configuración de red ahora lee otros ficheros: {items}',
    'network interfaces changed: {items}':
        'cambiaron las interfaces de red: {items}',
    'it is exactly what pip installed in that environment (its RECORD lists it), but the account that owns the environment could have written both':
        'es exactamente lo que pip instaló en ese entorno (lo lista su RECORD), pero la cuenta dueña del entorno pudo escribir las dos cosas',
    'a call home with a fixed rhythm that rotates among several bare IPs nobody looked up by DNS: what an implant with several redirectors does':
        'una llamada a casa con un ritmo fijo que rota entre varias IP sin DNS que nadie resolvió: lo que hace un implante con varios redirectores',
    "an SSH tunnel is often a legitimate one (autossh to a bastion, a SOCKS proxy): it is said and learned, not stopped; with another signal in that account's story, the account is contained. If it is yours: arx accept":
        'un túnel SSH suele ser legítimo (autossh a un bastión, un proxy SOCKS): se dice y se aprende, no se para; con otra señal en la historia de esa cuenta, la cuenta se contiene. Si es tuyo: arx accept',
    'an SSH connection with no remote command: it only forwards what its configuration says':
        'una conexión SSH sin orden remota: solo reenvía lo que dice su configuración',
    "done: {unit} will run confined by Landlock from its next restart (systemctl restart {unit} when it suits you, then check it with systemctl status {unit}). If it fails to start, Arx tells you (and removes it by itself only with the kernel's Landlock audit, Linux 6.15+). Undo with:  arx proposals revert {pid}":
        'hecho: {unit} correrá confinado por Landlock desde su próximo reinicio (systemctl restart {unit} cuando te venga bien, y compruébalo con systemctl status {unit}). Si no arranca, Arx te avisa (y lo quita por su cuenta solo con la auditoría de Landlock del núcleo, Linux 6.15+). Deshacer:  arx proposals revert {pid}',
    'undone: {pid} (from its next restart)':
        'deshecho: {pid} (desde su próximo reinicio)',
    'done: {unit} may not create memfd from its next restart (systemctl restart {unit}). If that first start fails, Arx removes it and tells you. Undo with:  arx proposals revert {pid}':
        'hecho: {unit} no podrá crear memfd desde su próximo reinicio (systemctl restart {unit}). Si ese primer arranque falla, Arx lo quita y te avisa. Deshacer:  arx proposals revert {pid}',
    '{unit} may not create anonymous memory files (SystemCallFilter=~memfd_create)':
        '{unit} no podrá crear ficheros anónimos en memoria (SystemCallFilter=~memfd_create)',
    '{unit} did not start with the memfd filter: Arx removed the filter and started it again (its Landlock confinement stays)':
        '{unit} no arrancó con el filtro de memfd: Arx quitó el filtro y lo volvió a arrancar (su confinamiento Landlock se queda)',
    'the service needs memfd_create; the filter is not proposed again for it':
        'el servicio necesita memfd_create; el filtro no se le vuelve a proponer',
    "Arx removes the confinement by itself only with the kernel's Landlock audit for that very process (Linux "
    "6.15+), never because of what the service prints. If it is Landlock:  arx proposals revert landlock:{unit}":
        "Arx quita el confinamiento por su cuenta solo con la auditoría de Landlock del núcleo para ese mismo "
        "proceso (Linux 6.15+), nunca por lo que imprime el servicio. Si es Landlock:  arx proposals revert "
        "landlock:{unit}",
    "this kernel cannot prove that Landlock caused it (its Landlock audit needs Linux 6.15+), and what the service "
    "prints is not proof, so Arx never removes it by itself here. Look at journalctl -u {unit}; if it is Landlock: "
    " arx proposals revert landlock:{unit}":
        "este núcleo no puede probar que lo causó Landlock (su auditoría de Landlock necesita Linux 6.15+), y lo "
        "que imprime el servicio no es una prueba, así que aquí Arx nunca lo quita por su cuenta. Mira journalctl "
        "-u {unit}; si es Landlock:  arx proposals revert landlock:{unit}",
    'that address brings a large share of the traffic: if it is a proxy of yours, add it to web.trusted_proxies':
        'esa dirección trae una parte grande del tráfico: si es un proxy tuyo, añádelo a web.trusted_proxies',
    'the caller is not blocked ({why}): only a 2xx answer from an address that really connected to the web (conntrack), never a CDN or a configured proxy, is trusted for that':
        'quien lo llama no se bloquea ({why}): para eso solo vale una respuesta 2xx a una dirección que se conectó de verdad a la web (conntrack), nunca una CDN ni un proxy configurado',
    'the 7-day learning window of the new 0.1.2 coverage closed; it learned: {items}':
        'se cerró la ventana de aprendizaje de 7 días de la cobertura nueva de 0.1.2; aprendió: {items}',
    'what this host already did when it was upgraded is taken as normal; review it once with  arx status (each one can be removed from the baseline). From now on, what is new alerts':
        'lo que este host ya hacía al actualizarlo se toma como normal; revísalo una vez con  arx status (cada cosa se puede quitar de la base). Desde ahora, lo nuevo avisa',
    'its content matches what its package or pip recorded, but it was not written inside a package transaction (or it is not a file pip itself writes): whoever wrote it could have changed the record too':
        'su contenido coincide con lo que registró su paquete o pip, pero no se escribió dentro de una transacción del paquete (o no es un fichero que escriba el propio pip): quien lo escribió pudo cambiar también el registro',
    'end now the 7-day learning window of the 0.1.2 coverage (needs an Arx account)':
        'cerrar ya la ventana de aprendizaje de 7 días de la cobertura de 0.1.2 (necesita una cuenta de Arx)',
    'This needs an Arx account (create the first one with:  arx account init <name>).':
        'Esto necesita una cuenta de Arx (crea la primera con:  arx account init <nombre>).',
    '✓ The learning window of the 0.1.2 coverage is closed: what it learned is listed in the next sweep, and from now on what is new alerts.':
        '✓ La ventana de aprendizaje de la cobertura de 0.1.2 está cerrada: lo que aprendió se lista en el próximo barrido, y desde ahora lo nuevo avisa.',
    'learning window of the 0.1.2 coverage closed':
        'ventana de aprendizaje de la cobertura de 0.1.2 cerrada',
    'No baseline yet: nothing to close.':
        'Aún no hay base: nada que cerrar.',
    'someone this server knows logged in from that IP, and the line comes from a log the web account can write: alert only':
        'alguien que este servidor conoce entró desde esa IP, y la línea viene de un registro que la cuenta web puede escribir: solo aviso',
    'the caller is not blocked: someone this server knows logs in from that address, and the line comes from a log the web account can write':
        'quien lo llama no se bloquea: alguien que este servidor conoce entra desde esa dirección, y la línea viene de un registro que la cuenta web puede escribir',
    '{n} different random-looking names':
        '{n} nombres distintos de aspecto aleatorio',
    'done: {unit} may not create memfd from its next restart (systemctl restart {unit}). If that first start fails and the kernel shows the filter stopped it, Arx removes it; otherwise it tells you. Undo with:  arx proposals revert {pid}':
        'hecho: {unit} no podrá crear memfd desde su próximo reinicio (systemctl restart {unit}). Si ese primer arranque falla y el núcleo muestra que lo paró el filtro, Arx lo quita; si no, te avisa. Deshacer:  arx proposals revert {pid}',
    "running code from anonymous memory files is not something this service needs; this kernel cannot close it for the whole host (it needs Linux 6.3 and no container runtime), so Arx proposes it per service. If its first start after applying fails because of it (the kernel's audit says so), Arx removes it once":
        'ejecutar código desde ficheros anónimos en memoria no lo necesita este servicio; este núcleo no puede cerrarlo para todo el host (necesita Linux 6.3 y ningún runtime de contenedores), así que Arx lo propone por servicio. Si su primer arranque tras aplicarlo falla por su culpa (lo dice la auditoría del núcleo), Arx lo quita una vez',
    '{unit} is failing with the memfd filter, with nothing showing that the filter caused it: the filter stays':
        '{unit} está fallando con el filtro de memfd, sin nada que muestre que lo causa el filtro: el filtro se queda',
    'a kill -9 or a failure an intruder provokes would otherwise remove it. If the service needs memfd_create:  arx proposals revert memfd-filter:{unit}':
        'si no, un kill -9 o un fallo que provoque un intruso lo quitarían. Si el servicio necesita memfd_create:  arx proposals revert memfd-filter:{unit}',
    # 0.1.2 · robustez
    "Arx's {name} lock is still held after {s} s{who}":
        "el cerrojo {name} de Arx sigue tomado tras {s} s{who}",
    "pid {pid}": "pid {pid}",
    "pid {pid} ({comm})": "pid {pid} ({comm})",
    "pid {pid} ({comm}, stopped)": "pid {pid} ({comm}, parado)",
    'a continuation mark in the middle of a file':
        'una marca de continuación a mitad de un fichero',
    'this file continues another chain ({id})':
        'este fichero continúa otra cadena ({id})',
    'the set-aside file {name} is not the one this file continues (edited, replaced or out of order)':
        'el fichero apartado {name} no es el que continúa este (editado, sustituido o fuera de orden)',
    'no room to note where the incident log ends':
        'no hay sitio para anotar dónde acaba el registro de incidentes',
    '{n} incident(s) could not be kept while the disk was full: Arx kept the newest {m} in memory and wrote them late':
        '{n} incidente(s) no se pudieron guardar mientras el disco estaba lleno: Arx guardó en memoria los {m} más recientes y los escribió después',
    'the incident log was set aside as {name}; the oldest set-aside file(s) were removed: {removed}':
        'el registro de incidentes se apartó como {name}; se borraron los apartados más viejos: {removed}',
    'journalctl ended':
        'journalctl terminó',
    'its reading thread stopped':
        'su hilo lector se paró',
    'stuck: the journal has lines the follower never delivered':
        'atascado: el journal tiene líneas que el seguidor nunca entregó',
    '⚠ Arx: the sweep failed {n} times in a row ({error}). Arx is still running but is not seeing this server; see  journalctl -u arx -n 50  and  arx doctor':
        '⚠ Arx: el barrido falló {n} veces seguidas ({error}). Arx sigue en marcha pero no está viendo este servidor; mira  journalctl -u arx -n 50  y  arx doctor',
    'Arx: the sweep works again after {n} failed sweep(s).':
        'Arx: el barrido vuelve a funcionar tras {n} barrido(s) fallido(s).',
    '{name} failed {n} times in a row ({error}): what it watches is not seen until it works again':
        '{name} falló {n} veces seguidas ({error}): lo que vigila no se ve hasta que vuelva a funcionar',
    "a detector that keeps failing is reported, never left silent":
        "un detector que sigue fallando se avisa, nunca se queda en silencio",
    "the guard's sweep failed {n} times in a row ({error}): Arx is not seeing this server":
        'el barrido del guardián falló {n} veces seguidas ({error}): Arx no está viendo este servidor',
    "the guard's sweep works again after {n} failed sweep(s)":
        'el barrido del guardián vuelve a funcionar tras {n} barrido(s) fallido(s)',
    'stuck: no activity for {s} s':
        'atascado: sin actividad desde hace {s} s',
    'its thread stopped':
        'su hilo se paró',
    'little room left where Arx keeps its state ({path}): {free} MB free':
        'queda poco sitio donde Arx guarda su estado ({path}): {free} MB libres',
    "with the disk full Arx can no longer note what it does or sees: free space there":
        "con el disco lleno Arx ya no puede anotar lo que hace ni lo que ve: libera espacio ahí",
    'Arx could not write its state ({code} on {file}): it keeps watching and acting, keeps the newest incidents in memory and writes them when there is room again':
        'Arx no pudo escribir su estado ({code} en {file}): sigue vigilando y actuando, guarda en memoria los incidentes más recientes y los escribe cuando vuelva a haber sitio',
    'Arx can write its state again':
        'Arx vuelve a poder escribir su estado',
    'a state file Arx relies on was not what Arx wrote':
        'un fichero de estado del que Arx depende no era lo que Arx escribió',
    '{name} works again after failing {n} time(s) in a row':
        '{name} vuelve a funcionar tras fallar {n} vez/veces seguidas',
    'the {name} sensor stopped ({error}) and was restarted':
        'el sensor {name} se paró ({error}) y se volvió a arrancar',
    'the {name} sensor stopped ({error}) and could not be restarted':
        'el sensor {name} se paró ({error}) y no se pudo volver a arrancar',
    'the {name} sensor failed twice within an hour ({error}): until it holds, what it sees live is only seen at each sweep, or not at all':
        'el sensor {name} falló dos veces en una hora ({error}): hasta que aguante, lo que ve al instante solo se ve en cada barrido, o nada',
    "a sensor that dies or hangs is reported, never left silent":
        "un sensor que muere o se cuelga se avisa, nunca se queda en silencio",
    '{name} was damaged (a power cut or a full disk?): Arx went back to its previous copy; the damaged file is kept as {aside}':
        '{name} estaba dañado (¿un corte de luz o el disco lleno?): Arx volvió a su copia anterior; el dañado se guarda como {aside}',
    '{name} was damaged and there was no copy to go back to: Arx starts that part empty; the damaged file is kept as {aside}':
        '{name} estaba dañado y no había copia a la que volver: Arx empieza esa parte vacía; el dañado se guarda como {aside}',
    'the {name} sensor has been working for an hour again':
        'el sensor {name} lleva otra vez una hora funcionando',
    'process (exec) watch':
        'vigía de procesos (exec)',
    'DNS watch':
        'vigía de DNS',
    'new listeners watch':
        'vigía de puertos nuevos',
    'new outbound connections watch':
        'vigía de conexiones salientes nuevas',
    'SSH log follower (journal)':
        'seguidor del registro de SSH (journal)',
    '  guard health   {v}':
        '  salud          {v}',
    'the guard has not reported its health yet':
        'el guardián aún no ha informado de su salud',
    'free space where Arx keeps its state (/var/lib/arx): it keeps what it could not write in memory and writes it when there is room':
        'libera espacio donde Arx guarda su estado (/var/lib/arx): lo que no pudo escribir lo guarda en memoria y lo escribe cuando haya sitio',
    'see what failed:  journalctl -u arx -n 100  ·  if it persists:  {cmd}':
        'mira qué falló:  journalctl -u arx -n 100  ·  si sigue:  {cmd}',
    'usually passing; if it repeats:  journalctl -u arx -n 100':
        'suele ser pasajero; si se repite:  journalctl -u arx -n 100',
    '{n} live sensor(s) watched':
        '{n} sensor(es) en vivo vigilados',
    'the sweep failed {n} times in a row ({error})':
        'el barrido falló {n} veces seguidas ({error})',
    'Arx could not write its state since {at}':
        'Arx no puede escribir su estado desde {at}',
    '{n} incident(s) waiting in memory to be written':
        '{n} incidente(s) esperando en memoria a escribirse',
    '{gb} GB free for its state':
        '{gb} GB libres para su estado',
    'the last sweep failed ({error})':
        'el último barrido falló ({error})',
    'sensor {name} down ({error})':
        'sensor {name} caído ({error})',
    '{name} failing ({error})':
        '{name} falla ({error})',
    "little disk space left for Arx's state ({free} MB)":
        'queda poco disco para el estado de Arx ({free} MB)',
    'sensor {name} restarted {n} time(s)':
        'sensor {name} relanzado {n} vez/veces',
    '{name} failed last time ({error})':
        '{name} falló la última vez ({error})',
    'with --answers: read the superadmin\'s key ("admin_key") from standard input':
        'con --answers: lee de la entrada estándar la clave del superadmin («admin_key»)',
    'unsigned license cache → Core (it is validated again online)':
        'caché de licencia sin firma → Core (se valida otra vez en línea)',
    '  files {n}: {first} … {last}':
        '  ficheros {n}: {first} … {last}',
    '  starts in the middle of the chain: it continues {name} (no longer on this server)':
        '  empieza a mitad de la cadena: continúa {name} (ya no está en este servidor)',
    'set-aside incident log files kept (the log rotates itself, sealed)':
        'ficheros apartados del registro de incidentes que se guardan (el registro rota solo, sellado)',
    '{n} incident(s) could not be kept while the disk was full: Arx kept the most serious {m} in memory and wrote them late':
        '{n} incidente(s) no se pudieron guardar mientras el disco estaba lleno: Arx guardó en memoria los {m} más graves y los escribió después',
    'license state not readable':
        'estado de la licencia ilegible',
    'export {name}: {n} incident line(s) were removed by the log retention before they could be sent':
        'exportación {name}: la retención del registro borró {n} línea(s) de incidentes antes de que se pudieran enviar',
    'the incident log retention removed {removed} although it was less than {d} days old: someone may be filling the log to push evidence out':
        'la retención del registro de incidentes borró {removed} aunque tenía menos de {d} días: alguien puede estar llenando el registro para empujar fuera las pruebas',
    'the incident log retention removed the oldest set-aside file(s): {removed}':
        'la retención del registro de incidentes borró el/los apartado(s) más viejo(s): {removed}',
    'the anchor is older than the oldest log file kept: the seals are checked with the local key only':
        'el ancla es anterior al fichero más viejo que se guarda: los sellos se comprueban solo con la llave local',
    "the oldest log file kept continues {name}, which Arx's retention never removed: something else deleted it":
        'el fichero más viejo que se guarda continúa {name}, que la retención de Arx nunca borró: lo borró otro',
    "a set-aside incident log file disappeared without Arx's retention: {name}":
        'un fichero apartado del registro de incidentes desapareció sin la retención de Arx: {name}',
    'a set-aside incident log file was replaced or changed: {name}':
        'un fichero apartado del registro de incidentes se sustituyó o cambió: {name}',
    'the incident log retention had to remove {files} although it was less than {d} days old: something is filling the log fast':
        'la retención del registro de incidentes tuvo que borrar {files} aunque tenía menos de {d} días: algo está llenando el registro deprisa',
    "what already reached the witness or an export is kept outside this server":
        "lo que ya llegó al testigo o a una exportación se guarda fuera de este servidor",
    '{name} was damaged: Arx did NOT go back to its previous copy on its own (it could bring back a removed account or a revoked key) and authorizes nothing until it is fixed. If the copy is right:  sudo cp {bak} {path}  ·  if not:  sudo arx account init <name>  ·  the damaged file is kept as {aside}':
        '{name} estaba dañado: Arx NO volvió solo a su copia anterior (podría devolver una cuenta borrada o una clave revocada) y no autoriza nada hasta que se arregle. Si la copia está bien:  sudo cp {bak} {path}  ·  si no:  sudo arx account init <nombre>  ·  el dañado se guarda como {aside}',
    '{name} was found damaged and set aside as {aside}':
        '{name} estaba dañado y se apartó como {aside}',
    'its subscription was refused':
        'su suscripción fue rechazada',
    'the anchor could not be applied: it is older than the oldest log file kept and the key steps in between are not on this server; only the witness can vouch for this history':
        'el ancla no se pudo aplicar: es anterior al fichero más viejo que se guarda y los pasos de llave de entre medias no están en este servidor; solo el testigo puede responder de esta historia',
    'lines {a}-{b} of the chain are not on this server (retention, or someone): only the witness that received them can prove what they said':
        'las líneas {a}-{b} de la cadena no están en este servidor (la retención, o alguien): solo el testigo que las recibió puede probar lo que decían',
    'the history it says its retention removed (lines {a}-{b}) is NOT what the witness received: it was changed before being removed. The witness keeps the original.':
        'la historia que dice que borró su retención (líneas {a}-{b}) NO es la que recibió el testigo: se cambió antes de borrarla. El testigo guarda la original.',
    'the last line it says its retention removed (line {b}) is NOT the one the witness received. The witness keeps the original.':
        'la última línea que dice que borró su retención (la {b}) NO es la que recibió el testigo. El testigo guarda la original.',
    'its log retention removed {n} line(s) less than 30 days old (lines {a}-{b}): something may be filling its log to push evidence out. The witness keeps them.':
        'su retención del registro borró {n} línea(s) de menos de 30 días (líneas {a}-{b}): algo puede estar llenando su registro para sacar las pruebas. El testigo las guarda.',
    'line {seq} of the incident log ({kb} KiB) does not fit in a heartbeat and was not sent to the witness {url}; it stays in the local log and the witness notes the gap':
        'la línea {seq} del registro de incidentes ({kb} KiB) no cabe en un latido y no se envió al testigo {url}; sigue en el registro local y el testigo anota el hueco',
    '{name} in {dir} looks like a set-aside incident log but Arx did not write it: it is not verified as part of the log and the retention never removes it':
        '{name} en {dir} parece un apartado del registro de incidentes pero no lo escribió Arx: no se verifica como parte del registro y la retención nunca lo borra',
    'if you copied it there, move it elsewhere; if you did not, look at who did':
        'si lo copiaste tú, muévelo a otro sitio; si no, mira quién lo dejó ahí',
    'a set-aside incident log file was changed before the retention removed it: the chain breaks at line {seq} ({files}); the witness copy keeps the original':
        'un apartado del registro de incidentes se cambió antes de que lo borrara la retención: la cadena se rompe en la línea {seq} ({files}); la copia del testigo guarda el original',
    "could not write the record of the account lock to disk (disk full?): '{user}' was NOT locked, so it can never stay locked without Arx knowing how to open it":
        "no se pudo escribir en disco el registro del bloqueo de la cuenta (¿disco lleno?): '{user}' NO se bloqueó, para que nunca quede cerrada sin que Arx sepa cómo abrirla",
    'There is no copy to go back to.':
        'No hay copia a la que volver.',
    'The copy is from {date}; Arx has no record of the accounts to compare it with: check it before restoring it.':
        'La copia es del {date}; Arx no tiene un registro de las cuentas con el que compararla: revísala antes de restaurarla.',
    'it brings back accounts removed after it: {names}':
        'trae de vuelta cuentas borradas después: {names}',
    'it has an older key for: {names} (changed or revoked after the copy)':
        'tiene una clave anterior para: {names} (cambiada o revocada después de la copia)',
    'other role, status or permissions for: {names}':
        'otro rol, estado o permisos para: {names}',
    'it lacks accounts created after it: {names}':
        'le faltan cuentas creadas después: {names}',
    'The copy is from {date} and matches the accounts as Arx last wrote them ({known}).':
        'La copia es del {date} y coincide con las cuentas tal como Arx las escribió por última vez ({known}).',
    'The copy is from {date}; compared with the accounts as Arx last wrote them ({known}): {diff}.':
        'La copia es del {date}; comparada con las cuentas tal como Arx las escribió por última vez ({known}): {diff}.',
    'DNS watch is not listening (NFLOG group {g}: {error})':
        'el vigía de DNS no escucha (grupo NFLOG {g}: {error})',
    'new connections watch is not listening (NFLOG group {g}: {error})':
        'el vigía de conexiones nuevas no escucha (grupo NFLOG {g}: {error})',
    'another program may hold that NFLOG group (ulogd?):  sudo ss -A netlink  ·  Arx retries on its own; if it persists:  {cmd}':
        'puede que otro programa tenga ese grupo NFLOG (¿ulogd?):  sudo ss -A netlink  ·  Arx lo reintenta solo; si sigue:  {cmd}',
    '{name} works again after failing {n} time(s)':
        '{name} vuelve a funcionar tras fallar {n} vez/veces',
    '{name} failed {n} of its last {m} runs ({error}): Arx keeps retrying it, and what it watches is back in view as '
    'soon as it works again':
        '{name} falló {n} de sus últimas {m} vueltas ({error}): Arx lo sigue reintentando, y lo que vigila vuelve a verse '
        'en cuanto funcione',
    "Arx's audit rules could not be loaded ({error}): Arx retries every {m} min, and once they load it also sees "
    "writes to identity files, canaries, denied reads and who wrote what":
        'no se pudieron cargar las reglas de audit de Arx ({error}): Arx lo reintenta cada {m} min, y en cuanto carguen '
        'también ve las escrituras en ficheros de identidad, los cebos, las lecturas negadas y quién escribió qué',
    "the file holds changes Arx's gate does not recognize ({what}): nothing was written. If they are yours:  sudo arx "
    "protect adopt  · if not:  sudo arx protect revert":
        'el fichero tiene cambios que el gate de Arx no reconoce ({what}): no se escribió nada. Si son tuyos:  sudo arx '
        'protect adopt  · si no:  sudo arx protect revert',
    "Arx's gate did not answer, and these files only change with it: nothing was written. Try again in a moment (is "
    "arx-gate running?)":
        'el gate de Arx no contestó, y estos ficheros solo cambian con él: no se escribió nada. Prueba otra vez en un '
        'momento (¿está en marcha arx-gate?)',
    "this command no longer knows what it read from the file: nothing was written. Try again":
        'esta orden ya no sabe qué leyó del fichero: no se escribió nada. Prueba otra vez',
    "Arx's gate is busy with another command: nothing was written. Try again in a moment":
        'el gate de Arx está atendiendo otra orden: no se escribió nada. Prueba otra vez en un momento',
    "what Arx's gate has to check is larger than it accepts at once: nothing was written":
        'lo que el gate de Arx tiene que comprobar es más grande de lo que acepta de una vez: no se escribió nada',
    "Arx's gate did not accept the request as it came: nothing was written. Try again":
        'el gate de Arx no aceptó la petición tal como llegó: no se escribió nada. Prueba otra vez',
    "Arx's gate no longer recognizes this command's pass (it expired): nothing was written. Run it again":
        'el gate de Arx ya no reconoce el pase de esta orden (caducó): no se escribió nada. Vuelve a ejecutarla',
    "account {name} removed, but its remote devices were not ({ids}):  sudo arx remote remove <id>":
        'cuenta {name} borrada, pero sus equipos de arx remote no ({ids}):  sudo arx remote remove <id>',
    "put back what Arx's gate holds in the files that were changed by hand (an account with configure)":
        'volver a lo que tiene el gate de Arx en los ficheros cambiados a mano (una cuenta con configure)',
    "Nothing to put back: the gate is not checking the Arx accounts here.":
        'Nada que reponer: aquí el gate no comprueba las cuentas de Arx.',
    "Put back as self-protection holds it:":
        'Se repone como lo tiene la autoprotección:',
    "Put these back? [y/N] ":
        '¿Reponerlo? [s/N] ',
    "Nothing was put back.":
        'No se repuso nada.',
    "What self-protection holds, or what is on disk, changed while you answered: nothing was put back. Run it again to "
    "see it as it is now.":
        'Lo que tiene la autoprotección, o lo que hay en disco, cambió mientras contestabas: no se repuso nada. Vuelve a '
        'ejecutarlo para verlo como está ahora.',
    "Put back, but the pass expired before Arx's gate could confirm it: run  sudo arx protect revert  again to check it":
        'Repuesto, pero el pase caducó antes de que el gate de Arx pudiera confirmarlo: vuelve a ejecutar  sudo arx '
        'protect revert  para comprobarlo',
    "Put back, but what is on disk is not yet what self-protection holds: {what}":
        'Repuesto, pero lo que hay en disco aún no es lo que tiene la autoprotección: {what}',
    "✓ Put back: what is on disk is again what self-protection holds.":
        '✓ Repuesto: lo que hay en disco vuelve a ser lo que tiene la autoprotección.',
    "authenticator secrets not taken by the gate: {v}":
        'secretos del autenticador que el gate no tomó: {v}',
    "{file}: as self-protection holds it":
        '{file}: como lo tiene la autoprotección',
    "accounts: {v}":
        'cuentas: {v}',
    "auditctl hanging or failing leaves auditd without Arx's rules while everything else looks fine":
        'un auditctl colgado o que falla deja auditd sin las reglas de Arx mientras todo lo demás parece en orden',
    'a copy of {path} in /run/arx/overlay was not left there by Arx (only its memory-only state files go there): discarded without reading it':
        'una copia de {path} en /run/arx/overlay no la dejó Arx (ahí solo van sus ficheros de estado que esperan en memoria): descartada sin leerla',
    'only root can write there: someone with root tried to slip a file past Arx':
        'ahí solo escribe root: alguien con root intentó colar un fichero a Arx',
    'lines missing: {a}-{b} of its incident log never reached the witness (the server says they are gone: skipped or removed before they were sent); the witness checks the chain again from line {c}':
        'faltan líneas: las {a}-{b} de su registro de incidentes no llegaron nunca al testigo (el servidor dice que ya no están: saltadas o borradas antes de salir); el testigo vuelve a comprobar la cadena desde la línea {c}',
    "the account '{user}' is locked the way Arx locks accounts but Arx has no record of it (locked with the disk full and restarted before the record reached the disk?). If you want it open:  sudo usermod -U {user} && sudo chage -E -1 {user}":
        "la cuenta '{user}' está cerrada como las cierra Arx pero Arx no tiene registro de ello (¿cerrada con el disco lleno y reiniciado antes de que el registro llegara al disco?). Si la quieres abierta:  sudo usermod -U {user} && sudo chage -E -1 {user}",
    "a lock without its record cannot be undone with arx unlock; it can also be someone else's lock":
        'un bloqueo sin su registro no se deshace con arx unlock; también puede ser el bloqueo de otra persona',
    # 0.1.2 · cadena
    "removed {fpr}":
        "quitada {fpr}",
    "imported {path}":
        "importado {path}",
    "could not import {path}":
        "no se pudo importar {path}",
    "emptied the dnf cache of Arx's repository":
        "vaciada la caché de dnf del repositorio de Arx",
    "Arx's repository keys in the rpm database were brought up to date: {what}":
        "las llaves del repositorio de Arx en la base de rpm se pusieron al día: {what}",
    "{path} is not the keyring this Arx brings: when the previous key retires, apt will stop seeing Arx's updates":
        "{path} no es el llavero que trae este Arx: cuando se retire la llave anterior, apt dejará de ver las versiones de Arx",
    "sudo cp {src} {dst}":
        "sudo cp {src} {dst}",
    "{path} is not the key this Arx brings":
        "{path} no es la llave que trae este Arx",
    "the rpm database has an outdated Arx key ({n}): the service renews it":
        "la base de rpm tiene una llave de Arx desfasada ({n}): la renueva el servicio",
    "{cmd}  (or wait: it checks every 6 h)":
        "{cmd}  (o espera: lo mira cada 6 h)",
    "no Arx repository configured here":
        "aquí no hay un repositorio de Arx configurado",
    "Arx's repository keys match this version ({where})":
        "las llaves del repositorio de Arx son las de esta versión ({where})",
    "{path} takes Arx's key from the network: whoever controls that site could slip in another one":
        "{path} toma la llave de Arx de la red: quien controle ese sitio podría colar otra",
    "run install.sh again: it switches it to the local key file (manual, 3.2): sudo ARX_FROM=repo sh install.sh":
        "vuelve a ejecutar install.sh: lo pasa al fichero local de la llave (manual, 3.2): sudo ARX_FROM=repo sh install.sh",
    # 0.1.2 · lim-confianza
    "its signature claims key {k} but does not verify: the installed header was forged or changed":
        "su firma dice ser de la llave {k} pero no cuadra: la cabecera instalada se fabricó o se cambió",
    "a key that was already among the package manager's trusted keys when Arx was installed and is not the "
    "distribution's: {fpr} ({files})":
        'una llave que ya estaba entre las de confianza del gestor de paquetes al instalar Arx y no es de la '
        'distribución: {fpr} ({files})',
    "a new key brought by the package {pkg}, from a repository that is not the distribution's: {fpr} ({files})":
        'una llave nueva que trae el paquete {pkg}, de un repositorio que no es de la distribución: {fpr} ({files})',
    "Arx does not use it to verify anything until someone with an account accepts it (usually the rotation of that "
    "repository's key)":
        'Arx no la usa para verificar nada hasta que la acepte alguien con cuenta (suele ser la renovación de la llave '
        'de ese repositorio)',
    "a key in the keyring of an installed package that still could not be checked after a full pass: {fpr} ({files})":
        'una llave del llavero de un paquete instalado que sigue sin poder comprobarse tras una pasada completa: {fpr} '
        '({files})',
    "the distribution changed since the first seal: from {old} to {new} (official keys present and os-release); Arx "
    "keeps the official keys of {old} and pins nothing from the list of {new}":
        "la distribución cambió desde el primer sello: de {old} a {new} (llaves oficiales presentes y os-release); Arx "
        "sigue con las llaves oficiales de {old} y no fija nada de la lista de {new}",
    "a server does not change distribution; os-release and the keyrings are edited by root. If you did change it, "
    "accept it with an account:  sudo arx accept":
        "un servidor no cambia de distribución; os-release y los llaveros los edita root. Si la cambiaste tú, acéptalo "
        "con una cuenta:  sudo arx accept",
    "the keyrings hold official keys of several distributions: {all}; Arx uses those of {use}":
        "los llaveros tienen llaves oficiales de varias distribuciones: {all}; Arx usa las de {use}",
    "a server has those of its own distribution; the others stay to be reviewed (a source added by hand, or keys left "
    "there to pass for another distribution)":
        "un servidor tiene las de su propia distribución; las demás quedan por mirar (una fuente añadida a mano, o "
        "llaves puestas ahí para pasar por otra distribución)",
    "package key    {fpr} waits for its package to be verified ({files}); until then Arx does not use it":
        "llave de paquete {fpr} espera a que su paquete se verifique ({files}); hasta entonces Arx no la usa",
    "its package has not been verified against a signed index yet; Arx does not use it to verify anything until then, "
    "or until someone with an account accepts it":
        'su paquete aún no se ha verificado contra un índice firmado; Arx no la usa para verificar nada hasta entonces, '
        'o hasta que la acepte alguien con cuenta',
    "the distribution (ID={id} in os-release) is not one Arx knows: the official keys of {use} are used ({how})":
        'la distribución (ID={id} en os-release) no es una de las que Arx conoce: se usan las llaves oficiales de '
        '{use} ({how})',
    'by the keys present': 'por las llaves presentes',
    "by its package manager; the keys of a derivative stay to be reviewed":
        'por su gestor de paquetes; las llaves de una derivada quedan por mirar',
    "Arx does not decide by that file alone (root edits it): it goes by the official keys present and the package "
    "manager":
        'Arx no lo decide solo por ese fichero (lo edita root): se guía por las llaves oficiales presentes y por el '
        'gestor de paquetes',
    'official key {fpr} pinned ({label})': 'llave oficial {fpr} fijada ({label})',
    "Arx does not use it to verify anything until someone with an account accepts it (a third-party repository you "
    "added, or a key planted before installing Arx)":
        'Arx no la usa para verificar nada hasta que la acepte alguien con cuenta (un repositorio de terceros que '
        'añadiste, o una llave plantada antes de instalar Arx)',
    "a new key in apt's trusted keyrings that no verified package brought: {fpr} ({files})":
        "una llave nueva en los llaveros de confianza de apt que no trajo ningún paquete verificado: {fpr} ({files})",
    "whoever adds a key there can sign packages apt will install; Arx does not use it to verify anything until you accept it":
        "quien añade ahí una llave puede firmar paquetes que apt instalará; Arx no la usa para verificar nada hasta que la aceptes",
    "apt accepts what nobody signed: {what} in {where}":
        "apt acepta lo que nadie firmó: {what} en {where}",
    "packages from there install without a signature check":
        "lo que venga de ahí se instala sin comprobar ninguna firma",
    "key {fpr} added by the verified package {pkg}":
        "llave {fpr} añadida por el paquete verificado {pkg}",
    "package {pkg} came from the distribution's signed repository and is now {ver}, a version no signed repository offers":
        "el paquete {pkg} venía del repositorio firmado de la distribución y ahora es {ver}, una versión que no ofrece ningún repositorio firmado",
    "a signed package swapped for an unsigned one is how a backdoored build gets in; if you built it yourself: arx accept":
        "cambiar un paquete firmado por uno sin firma es como entra una compilación con puerta trasera; si lo compilaste tú: arx accept",
    "package {pkg} {ver}: what is installed is not what the distribution signed for that version (a forged package or an edited checksum list)":
        "paquete {pkg} {ver}: lo instalado no es lo que la distribución firmó para esa versión (un paquete fabricado o una lista de sumas editada)",
    "its checksums differ from those of the .deb whose hash the signed index lists (T1554: a replaced program that hides behind its package)":
        "sus sumas no son las del .deb cuyo hash da el índice firmado (T1554: un programa sustituido que se esconde tras su paquete)",
    "package manifests sealed: {n} packages, {s} verified against the distribution's signature":
        "manifiestos de paquetes sellados: {n} paquetes, {s} verificados contra la firma de la distribución",
    "package {pkg}: its checksum list or its configuration file hashes changed without the package changing version":
        "paquete {pkg}: su lista de sumas o los resúmenes de sus ficheros de configuración cambiaron sin que el paquete cambiara de versión",
    "dpkg rewrites them only when it unpacks the package again; by hand, it is how a replaced program hides (T1554)":
        "dpkg solo los reescribe al volver a desempaquetar el paquete; a mano, es como se esconde un programa sustituido (T1554)",
    "verified against the distribution's signature":
        "verificado contra la firma de la distribución",
    "what is installed is not what the distribution signed for that version":
        "lo instalado no es lo que la distribución firmó para esa versión",
    "Public seal of the incident log (since line {seq}):":
        "Sello público del registro de incidentes (desde la línea {seq}):",
    "It is safe to share: it lets anyone check the log, it does not let anyone write it. With it:  arx log verify --public ID:KEY":
        "Se puede compartir: deja a cualquiera comprobar el registro, no escribirlo. Con ella:  arx log verify --public ID:LLAVE",
    "\n▸ Arx: public seal of the incident log":
        "\n▸ Arx: sello público del registro de incidentes",
    "  ✓ certified from line {a} to line {b}; {n} newer line(s) wait for the hour to close":
        "  ✓ certificado de la línea {a} a la {b}; {n} línea(s) más nueva(s) esperan a que cierre la hora",
    "check the public seal from the start of the chain, with its published public key":
        "comprobar el sello público desde el principio de la cadena, con su llave pública publicada",
    "the public key the chain started with (safe to share) and where it is anchored":
        "la llave pública con la que empezó la cadena (se puede compartir) y dónde está anclada",
    "The incident log has no public seal yet (it starts with the next incident, or within the hour).":
        "El registro de incidentes aún no tiene sello público (empieza con el próximo incidente, o antes de una hora).",
    "  ✓ anchored off this server by the Arx network relay (received {t})":
        "  ✓ anclada fuera de este servidor por el relevo de la red de Arx (recibida {t})",
    "The public anchor is ID:KEY (as printed by arx log anchor --public).":
        "El ancla pública es ID:LLAVE (como la muestra arx log anchor --public).",
    "  ✗ this log is another chain ({id}): it started over after that key was published":
        "  ✗ este registro es otra cadena ({id}): empezó de nuevo después de publicarse esa llave",
    "  ✗ line {seq}: {why}":
        "  ✗ línea {seq}: {why}",
    "  ⚠ the seal key was lost {n} time(s): from each of those points only Arx's word backs it":
        "  ⚠ la llave del sello se perdió {n} vez/veces: desde cada uno de esos puntos solo lo respalda la palabra de Arx",
    "  ⓘ the public anchor is off (log.public_anchor): keep this line off the server yourself":
        "  ⓘ el ancla pública está apagada (log.public_anchor): guarda tú esta línea fuera del servidor",
    "  ⓘ not anchored off this server yet: Arx keeps trying":
        "  ⓘ aún no está anclada fuera de este servidor: Arx lo sigue intentando",
    "the public seal of the incident log closed an epoch: up to line {seq}":
        "el sello público del registro de incidentes cerró una época: hasta la línea {seq}",
    "the incident log now has a public seal: whoever holds its public key can check it without any secret":
        "el registro de incidentes ya tiene sello público: quien tenga su llave pública lo comprueba sin ningún secreto",
    "the key of the incident log's public seal disappeared: from here on a new seal starts (someone may be covering their tracks)":
        "desapareció la llave del sello público del registro de incidentes: desde aquí empieza un sello nuevo (alguien puede estar borrando su rastro)",
    "its incident log before this pairing does not match the public seal it started with: that history was rewritten":
        "su registro de incidentes de antes de este emparejamiento no casa con el sello público con el que empezó: esa historia se reescribió",
    "the public key of its incident log is not the one the Arx network relay received when the log started: the log was replaced before this pairing":
        "la llave pública de su registro de incidentes no es la que recibió el relevo de la red de Arx cuando empezó: el registro se sustituyó antes de este emparejamiento",
    "{s} package(s) verified against the distribution's signature · {t} sealed, still to verify · {l} not from a signed repository · {k} pinned repository key(s)":
        "{s} paquete(s) verificado(s) contra la firma de la distribución · {t} sellado(s), por verificar · {l} que no viene(n) de un repositorio firmado · {k} llave(s) de repositorio fijada(s)",
    "the public key of the incident log is not anchored off this server yet ({e})":
        "la llave pública del registro de incidentes aún no está anclada fuera de este servidor ({e})",
    "note it yourself meanwhile:  arx log anchor --public":
        "mientras tanto, apúntala tú:  arx log anchor --public",
    "package manifests not sealed yet (the guard does it in the background)":
        "los manifiestos de paquetes aún no están sellados (lo hace el guardián en segundo plano)",
    "look at it:  sudo arx status  (if it is yours:  sudo arx accept)":
        "míralo:  sudo arx status  (si es tuyo:  sudo arx accept)",
    "the incident log's public seal starts with the next incident":
        "el sello público del registro de incidentes empieza con el próximo incidente",
    "the Arx network relay already has another public key for this log's chain: someone registered it first":
        "el relevo de la red de Arx ya tiene otra llave pública para la cadena de este registro: alguien la registró antes",
    "compare  arx log anchor --public  with what you noted; ask for help if they differ":
        "compara  arx log anchor --public  con lo que apuntaste; pide ayuda si no coinciden",
    "the public key of the incident log is anchored off this server":
        "la llave pública del registro de incidentes está anclada fuera de este servidor",
    "the public anchor is off: only a witness or what you note protects the log written before it":
        "el ancla pública está apagada: solo un testigo o lo que apuntes protege el registro escrito antes de él",
    "sudo arx config set log.public_anchor true  (or note  arx log anchor --public  off the server)":
        "sudo arx config set log.public_anchor true  (o apunta  arx log anchor --public  fuera del servidor)",
    "no answer yet":
        "aún sin respuesta",
    "anchor the public key of the incident log's seal off this server, at the Arx network relay (only hashes leave; whoever takes this server later cannot rewrite what was certified)":
        "anclar la llave pública del sello del registro de incidentes fuera de este servidor, en el relevo de la red de Arx (solo salen resúmenes; quien tome este servidor después no puede reescribir lo certificado)",
    "the master's revocation list expired on {date}: delegated channels wait for a fresh one":
        "la lista de revocaciones de la maestra venció el {date}: los canales delegados esperan a una vigente",
    "MiB of compacted incident log files kept (the serious incidents of old files); 0 removes old files whole, as before 0.1.2":
        "MiB de ficheros compactados del registro de incidentes que se guardan (los incidentes graves de los ficheros viejos); 0 borra los ficheros viejos enteros, como antes de 0.1.2",
    "the incident log retention compacted {name}: it kept the serious incidents and removed {n} minor line(s)":
        "la retención del registro de incidentes compactó {name}: guardó los incidentes graves y quitó {n} línea(s) leve(s)",
    "the compacted log file {name} was changed after the compaction":
        "el fichero compactado del registro {name} se cambió después de la compactación",
    "Arx's repository key has no signing subkey valid at the trusted time: updates of Arx through dnf will fail until a package with a new key arrives":
        "la llave del repositorio de Arx no tiene ninguna subclave de firma vigente a la hora de confianza: las actualizaciones de Arx por dnf fallarán hasta que llegue un paquete con una llave nueva",
    "the system clock is {h} h behind a signed time Arx already saw ({src})":
        "el reloj del sistema va {h} h por detrás de una hora firmada que Arx ya vio ({src})",
    "Arx judges expiry with the signed time, not this clock":
        "Arx juzga la caducidad con la hora firmada, no con este reloj",
    "an Arx package {to} that the maintainer did not sign is being installed ({why})":
        "se está instalando un paquete de Arx {to} que el mantenedor no firmó ({why})",
    "someone tried to install an Arx {to} that the maintainer did not sign, without a permit":
        "alguien intentó instalar un Arx {to} que el mantenedor no firmó, sin permiso",
    "the list of remote devices was changed without an Arx account (or the gate is not answering): only reading until an account adopts it  sudo arx protect adopt":
        "la lista de equipos remotos se cambió sin una cuenta de Arx (o el gate no contesta): solo lectura hasta que una cuenta la adopte  sudo arx protect adopt",
    # 0.1.2 · lim-confianza · revisión
    "the package manifest seal is not the one in the chained log (rewritten or deleted): Arx judges nothing with it and verifies every package again against the signature":
        "el sello de los manifiestos de paquete no es el del registro encadenado (reescrito o borrado): Arx no juzga nada con él y vuelve a verificar cada paquete contra la firma",
    "only root can rewrite Arx's state, and only Arx writes it":
        "solo root puede reescribir el estado de Arx, y solo lo escribe Arx",
    "{n} packages have waited more than {h} h to be verified against the distribution's signature: {pkgs}":
        "{n} paquetes llevan más de {h} h esperando a verificarse contra la firma de la distribución: {pkgs}",
    "until then their checksum lists prove nothing; Arx needs their .deb (apt's cache, its spool or the mirror)":
        "hasta entonces sus listas de sumas no prueban nada; Arx necesita su .deb (la caché de apt, su depósito o el espejo)",
    "package {pkg} changed to {ver} and Arx could not get the .deb dpkg used (not in its spool, not in apt's cache, not downloadable) to check it against the distribution's signature":
        "el paquete {pkg} pasó a {ver} y Arx no pudo conseguir el .deb que usó dpkg (ni en su depósito, ni en la caché de apt, ni descargable) para comprobarlo contra la firma de la distribución",
    "a version written into dpkg's status by hand with a rewritten checksum list looks like this; until it is verified, its checksums prove nothing":
        "así se ve una versión escrita a mano en el estado de dpkg con la lista de sumas reescrita; hasta que se verifique, sus sumas no prueban nada",
    "trusted time raised by a signed timestamp ({src})":
        "hora de confianza subida por una hora firmada ({src})",
    "  ✓ certified from line {a} to line {b}; {n} newer line(s) wait for their certificate (seconds if serious, minutes otherwise)":
        "  ✓ certificado de la línea {a} a la {b}; {n} línea(s) más nueva(s) esperan su certificado (segundos si es grave, minutos si no)",
    "  ✗ the seal key was lost {n} time(s): from each of those points only Arx's word backs it":
        "  ✗ la llave del sello se perdió {n} vez/veces: desde cada uno de esos puntos solo lo respalda la palabra de Arx",
    "a set-aside incident log file was changed after it was written: the chain breaks at line {seq} ({files}); it is kept whole as evidence, not compacted":
        "un fichero apartado del registro de incidentes se cambió después de escribirse: la cadena se rompe en la línea {seq} ({files}); se guarda entero como prueba, sin compactar",
    "the public seal started over here: what follows is not proven by the key it started with":
        "el sello público empezó de nuevo aquí: lo que sigue no lo prueba la llave con la que empezó",
    "a public seal certificate that does not close the line before it":
        "un certificado del sello público que no cierra la línea anterior",
    "a line the compaction had to keep is missing or was changed: it does not match what the public seal certified then":
        "falta o se cambió una línea que la compactación tenía que conservar: no casa con lo que certificó entonces el sello público",
    "a public seal certificate whose signature does not verify":
        "un certificado del sello público cuya firma no verifica",
    "its incident log before this pairing does not match the public seal it started with: that history was rewritten ({why})":
        "su registro de incidentes de antes de este emparejamiento no casa con el sello público con el que empezó: esa historia se reescribió ({why})",
    "its incident log says it compacted lines {a}-{b}, but what it kept is not what the rule keeps from the copy here: something serious was removed":
        "su registro de incidentes dice que compactó las líneas {a}-{b}, pero lo que conservó no es lo que la regla conserva de la copia de aquí: se quitó algo grave",
    "this server's network key registered {n} other incident log(s) before this one: its log was replaced (deleted and started over) before this pairing":
        "la llave de red de este servidor registró {n} registro(s) de incidentes más antes de este: su registro se sustituyó (borrado y empezado de nuevo) antes de este emparejamiento",
    "paired again with ANOTHER incident log chain than the one this witness already watched: the log was replaced":
        "emparejado de nuevo con OTRA cadena del registro de incidentes distinta de la que ya vigilaba este testigo: el registro se sustituyó",
    "checking the incident log history before this pairing: {n} of {t} certificates":
        "comprobando la historia del registro de incidentes de antes de este emparejamiento: {n} de {t} certificados",
    "the incident log history before this pairing checks out: {n} certificates":
        "la historia del registro de incidentes de antes de este emparejamiento cuadra: {n} certificados",
    "signed with key {k} ({repos}); signature not checked yet (the key is not pinned)":
        "firmado con la llave {k} ({repos}); firma aún sin comprobar (la llave no está fijada)",
    "the Arx maintainer keys were changed or removed without a rotation signed by a pinned key ({why}): Arx keeps requiring the pinned ones":
        "las llaves del mantenedor de Arx se cambiaron o se borraron sin una rotación firmada por una llave fijada ({why}): Arx sigue exigiendo las fijadas",
    "without them, a forged Arx package would install over this one as if the maintainer had signed it":
        "sin ellas, un paquete de Arx fabricado se instalaría encima de este como si lo hubiera firmado el mantenedor",
    "the Arx maintainer keys were pinned ({n}): from now on only a rotation signed by one of them changes them":
        "las llaves del mantenedor de Arx quedaron fijadas ({n}): desde ahora solo las cambia una rotación firmada por una de ellas",
    "the Arx maintainer keys stay pinned ({n})":
        "las llaves del mantenedor de Arx siguen fijadas ({n})",
    "the Arx maintainer keys were rotated with a signature from a pinned key":
        "las llaves del mantenedor de Arx se rotaron con la firma de una llave fijada",
    "root allowed installing Arx {to}, which the maintainer did not sign, for 15 min":
        "root permitió instalar Arx {to}, que el mantenedor no firmó, durante 15 min",
    "arx: {d}. If you really want it, as root (15 min):  sudo arx authorize-upgrade --to {to}":
        "arx: {d}. Si de verdad lo quieres, como root (15 min):  sudo arx authorize-upgrade --to {to}",
    "an Arx {to} that the maintainer did not sign is being installed with the permit root gave":
        "se está instalando un Arx {to} que el mantenedor no firmó, con el permiso que dio root",
    "the arx remote devices (remote.json)":
        "los equipos de arx remote (remote.json)",
    "the package manifest seal (pkgseal.json)":
        "el sello de los manifiestos de paquete (pkgseal.json)",
    "the pinned repository keys (pkgseal-keys.gpg)":
        "las llaves fijadas de los repositorios (pkgseal-keys.gpg)",
    "the trusted time (trusttime.json)":
        "la hora de confianza (trusttime.json)",
    "the pinned maintainer keys (maintainers.pinned)":
        "las llaves fijadas del mantenedor (maintainers.pinned)",
    "the gate state (gate-auth.json)":
        "el estado del gate (gate-auth.json)",
    "the key that seals the gate state in the TPM no longer opens (another measured boot: a firmware or Secure Boot change, a different kernel, or the TPM was cleared): the gate starts a new one and accepts no code from before":
        "la llave que sella el estado del gate en el TPM ya no abre (otro arranque medido: un cambio de firmware o de Secure Boot, otro núcleo, o se borró el TPM): el gate empieza una nueva y no acepta ningún código de antes",
    "after a firmware update this is expected; otherwise someone may have booted this server differently to reset Arx":
        "tras una actualización de firmware es lo esperable; si no, alguien pudo arrancar este servidor de otra forma para reiniciar Arx",
    "verified against the checksum Launchpad (Canonical) publishes over TLS":
        "verificado contra la suma que publica Launchpad (Canonical) por TLS",
    "{n} verified only against Launchpad over TLS (Ubuntu versions from before Arx that no signed index keeps)":
        "{n} verificado(s) solo contra Launchpad por TLS (versiones de Ubuntu de antes de Arx que ningún índice firmado conserva)",
    "check package versions that no signed index keeps any more against the distribution's archives (snapshot.debian.org, Launchpad, snapshot.ubuntu.com); those services learn which versions this server runs":
        "comprobar las versiones de paquete que ya no guarda ningún índice firmado contra los archivos de la distribución (snapshot.debian.org, Launchpad, snapshot.ubuntu.com); esos servicios ven qué versiones tiene este servidor",
    "versions no signed index keeps any more stay sealed on first use; to check them against the distribution's archives (it tells those services which versions you run):  sudo arx config set pkgseal.snapshot true":
        "las versiones que ya no guarda ningún índice firmado siguen selladas al primer uso; para comprobarlas contra los archivos de la distribución (esos servicios ven qué versiones tienes):  sudo arx config set pkgseal.snapshot true",
    "✓ Re-seal prepared for 14 days: update the firmware or Secure Boot and reboot; Arx renews the key.":
        "✓ Re-sellado preparado para 14 días: actualiza el firmware o Secure Boot y reinicia; Arx renueva la llave.",
    "{by} prepared a re-seal of the gate state: for 14 days, a TPM key that no longer opens after a firmware or Secure Boot change is expected":
        "{by} preparó un re-sellado del estado del gate: durante 14 días, una llave del TPM que deje de abrir tras un cambio de firmware o de Secure Boot es lo esperado",
    "before a firmware or Secure Boot change: the gate state's TPM key will be renewed on the next boot without a critical alert (an account with configure)":
        "antes de cambiar el firmware o Secure Boot: la llave del TPM del estado del gate se renueva en el siguiente arranque sin aviso crítico (una cuenta con configure)",
    "gate state sealed to the TPM and to the measured boot (Secure Boot, PCR 7), with a monotonic counter":
        "estado del gate sellado al TPM y al arranque medido (Secure Boot, PCR 7), con un contador monotónico",
    "no TPM2 here: the gate state is not sealed to this machine (a restored copy of it is not detected); with or without it, no code from before the gate started is accepted":
        "aquí no hay TPM2: el estado del gate no está sellado a esta máquina (una copia restaurada no se detecta); con o sin él, no vale ningún código de antes de arrancar el gate",
    "TPM2 without a usable monotonic counter ({why}): a restored copy of the gate state is not detected":
        "TPM2 sin un contador monotónico utilizable ({why}): una copia restaurada del estado del gate no se detecta",
    "gate state sealed to the TPM, but with no boot binding: Secure Boot is off, so PCR 7 does not tell a trusted boot from another":
        "estado del gate sellado al TPM, pero sin atadura de arranque: Secure Boot está apagado y el PCR 7 no distingue un arranque de confianza de otro",
    "turn Secure Boot on in the firmware (before:  sudo arx protect reseal)":
        "activa Secure Boot en el firmware (antes:  sudo arx protect reseal)",
    "use the TPM that seals Arx's state":
        "usar el TPM que sella el estado de Arx",
    "{comm} (pid {pid}, uid {uid}) opened the TPM that seals Arx's state ({n} time(s)); it is neither Arx nor a known "
    "TPM user":
        "{comm} (pid {pid}, uid {uid}) abrió el TPM que sella el estado de Arx ({n} vez/veces); no es Arx ni un usuario "
        "conocido del TPM",
    "only Arx and the known TPM users of this server use it. If it is yours, nothing to do; protect.tpm_strict makes the "
    "kernel deny it":
        "solo lo usan Arx y los usuarios conocidos del TPM de este servidor. Si es tuyo, no hay nada que hacer; con "
        "protect.tpm_strict el núcleo lo niega",
    "when the gate started, these processes already had the TPM open: {who}":
        "al arrancar el gate, estos procesos ya tenían el TPM abierto: {who}",
    "it already had the TPM open when the gate started; if it is a TPM service of yours, nothing to do":
        "ya tenía el TPM abierto al arrancar el gate; si es un servicio tuyo del TPM, no hay nada que hacer",
    "ℹ TPM: Arx leaves it to these users of this server too: {names}":
        "ℹ TPM: Arx también se lo deja a estos usuarios de este servidor: {names}",
    "ℹ TPM: these also use it; Arx will warn when they open it (protect.tpm_strict would deny them): {names}":
        "ℹ TPM: estos también lo usan; Arx avisará cuando lo abran (protect.tpm_strict los negaría): {names}",
    "only Arx and the known TPM users of this server use it":
        "solo lo usan Arx y los usuarios conocidos del TPM de este servidor",
    "read the key that unlocks what Arx seals in the TPM":
        "leer la llave que abre lo que Arx sella en el TPM",
    "the TPM did not answer when the gate started: its saved state is checked as soon as it does; meanwhile the "
    "remote channels wait and self-protection takes from the disk only what does not loosen it":
        "el TPM no contestó al arrancar el gate: su estado guardado se comprueba en cuanto conteste; mientras, los "
        "canales remotos esperan y la autoprotección toma del disco solo lo que no la afloja",
    "a TPM busy or in self-test answers a little later; if it does not come back, check the TPM device and which "
    "processes have it open":
        "un TPM ocupado o en autoprueba contesta un poco después; si no vuelve, revisa el dispositivo del TPM y qué "
        "procesos lo tienen abierto",
    "TPM storage key {fpr} (trusted on first use)":
        "llave de almacenamiento del TPM {fpr} (confiada al primer uso)",
    "other TPM users here: {names}":
        "otros usuarios del TPM aquí: {names}",
    "protect.tpm_strict DENIES them: {names}":
        "protect.tpm_strict los NIEGA: {names}",
    "Arx warns when they open it (with protect.tpm_strict it would deny them): {names}":
        "Arx avisa cuando lo abren (con protect.tpm_strict los negaría): {names}",
    "the kernel denies the TPM to whatever is neither Arx nor a known TPM user (systemd, crypttab, tpm2-abrmd…); off, "
    "it is only warned (arx doctor lists the other TPM users here)":
        "el núcleo niega el TPM a lo que no es Arx ni un usuario conocido del TPM (systemd, crypttab, tpm2-abrmd…); "
        "apagado, solo se avisa (arx doctor lista los otros usuarios del TPM de aquí)",
    "this witness runs an Arx older than 0.1.2: it cannot follow this server's log key and would report every new "
    "line as forged. Update Arx on the witness first (witnesses before servers); it follows the log from its next beat "
    "on":
        "este testigo tiene un Arx anterior a 0.1.2: no puede seguir la llave del registro de este servidor y daría "
        "por falsificada cada línea nueva. Actualiza antes Arx en el testigo (primero los testigos, después los "
        "servidores); desde su latido siguiente sigue el registro",
    # 0.1.2 · lim-kernel
    "root and namespaces (the kernel tracked it from inside the container)":
        "raíz y espacios de nombres (el núcleo lo siguió desde dentro del contenedor)",
    "root filesystem (it mounted the host's disk from inside the container)":
        "sistema de ficheros raíz (montó el disco del host desde dentro del contenedor)",
    "loaded without the content check of runtimes (this kernel cannot hash a file from BPF): runc is recognised by its program":
        "cargado sin la comprobación del contenido de los runtimes (este núcleo no puede resumir un fichero desde BPF): a runc se le reconoce por su programa",
    "loaded without the login session on this kernel":
        "cargado sin la sesión de inicio en este núcleo",
    "its maps could not be created":
        "no se pudieron crear sus mapas",
    "needs the lineage tracepoints":
        "necesita los tracepoints del linaje",
    "needs root and BTF":
        "necesita root y BTF",
    "▸ gate: process lineage in the kernel: {parts}":
        "▸ gate: linaje de procesos en el núcleo: {parts}",
    "⚠ gate: the process lineage could not load ({e})":
        "⚠ gate: el linaje de procesos no se pudo cargar ({e})",
    "an operation that kernel lockdown would refuse ({reason})":
        "una operación que el lockdown del núcleo negaría ({reason})",
    "the swap file (inode {ino})":
        "el fichero de swap (inodo {ino})",
    "the swap device {major}:{minor}":
        "el dispositivo de swap {major}:{minor}",
    "this kernel's BTF lacks what the lineage needs":
        "al BTF de este núcleo le falta lo que necesita el linaje",
    "{who} tried to run a program that only exists in memory ({name}, no file on disk): {verdict}":
        "{who} intentó ejecutar un programa que solo existe en memoria ({name}, sin fichero en disco): {verdict}",
    "{who} tried to load a program that only exists in memory ({name}) through the loader, without execve (ld.so /proc/self/fd/N): {verdict}":
        "{who} intentó cargar con el cargador un programa que solo existe en memoria ({name}), sin execve (ld.so /proc/self/fd/N): {verdict}",
    "{who} opened its own memory for writing (/proc/self/mem): rewriting its own code to run something without a file (DDexec): {verdict}":
        "{who} abrió su propia memoria para escribir (/proc/self/mem): reescribir su propio código para ejecutar algo sin fichero (DDexec): {verdict}",
    "running code without a file on disk is how intruders dodge every check that reads files; on a server nothing legitimate does it (container runtimes run a sealed copy of themselves, which is let through)":
        "ejecutar código sin fichero en disco es como un intruso esquiva todo lo que mira ficheros; en un servidor nada legítimo lo hace (los runtimes de contenedores ejecutan una copia sellada de sí mismos, y esa pasa)",
    "{who}, a set-uid root program running for uid {uid}, tried to load code from a file that someone other than root can write ({name}, owner uid {owner}): {verdict}":
        "{who}, un programa set-uid de root que corre para el uid {uid}, intentó cargar código de un fichero que puede escribir alguien que no es root ({name}, dueño uid {owner}): {verdict}",
    "a set-uid program only loads root's libraries; loading one a user controls is how PwnKit, Looney Tunables and sudo --chroot (CVE-2025-32463) become root, and the kernel stopped it before that code ran":
        "un programa set-uid solo carga bibliotecas de root; cargar una que controla un usuario es como PwnKit, Looney Tunables y sudo --chroot (CVE-2025-32463) se hacen root, y el núcleo lo paró antes de que ese código corriera",
    "{who} holds a root credential it never obtained (it was uid {legit}: no setuid, no set-uid program, no root parent gave it root): {verdict}":
        "{who} tiene una credencial de root que nunca obtuvo (era el uid {legit}: ningún setuid, ningún programa set-uid ni ningún padre root se la dio): {verdict}",
    "a credential that changes in memory without any of the kernel's paths is a kernel exploit (DirtyCred, a commit_creds(prepare_kernel_cred(0)) or a direct write into the credential)":
        "una credencial que cambia en memoria sin pasar por ningún camino del núcleo es un exploit del núcleo (DirtyCred, un commit_creds(prepare_kernel_cred(0)) o una escritura directa en la credencial)",
    "{who} asked for {what}: {verdict}":
        "{who} pidió {what}: {verdict}",
    "with root, these are the ways around every file permission: they read the keys, passwords and sessions of every process, or let code into the kernel":
        "con root, estas son las vías que saltan todos los permisos de ficheros: leen las llaves, contraseñas y sesiones de todos los procesos, o meten código en el núcleo",
    "{who} opened {where} for reading: {verdict}":
        "{who} abrió {where} para leer: {verdict}",
    "the swap holds pages of every process's memory (keys, passwords, sessions)":
        "en el swap hay páginas de la memoria de cualquier proceso (llaves, contraseñas, sesiones)",
    "the lineage could not load: {why}":
        "el linaje no se pudo cargar: {why}",
    "it tried to run a program from memory":
        "intentó ejecutar un programa desde memoria",
    "it tried to become root by injecting code into a set-uid program":
        "intentó hacerse root metiendo código en un programa set-uid",
    "it became root through a kernel exploit":
        "se hizo root con un exploit del núcleo",
    "the kernel's memory through /proc/kcore":
        "la memoria del núcleo por /proc/kcore",
    "physical memory through /dev/mem or /dev/port":
        "la memoria física por /dev/mem o /dev/port",
    "kernel memory from a BPF program (bpf_probe_read_kernel)":
        "memoria del núcleo desde un programa BPF (bpf_probe_read_kernel)",
    "the memory of other processes from a BPF program (bpf_probe_write_user)":
        "la memoria de otros procesos desde un programa BPF (bpf_probe_write_user)",
    "{exe} (pid {pid}) deleted {n} files in {d} directories over the last hour, slowly, while writing little or nothing ({dirs})":
        "{exe} (pid {pid}) borró {n} ficheros en {d} directorios en la última hora, despacio, sin escribir casi nada ({dirs})",
    "the kernel stopped it before it ran anything with it":
        "el núcleo lo paró antes de que ejecutara nada con ello",
    "without the task_fix_setgroups hook on this kernel: watched at commit_creds, it stops the process before it uses the group instead of refusing it":
        "sin el gancho task_fix_setgroups en este núcleo: se mira en commit_creds y, en vez de negarlo, para el proceso antes de que use el grupo",
    "not armed: its trackers did not load ({missing})":
        "sin armar: no cargaron sus rastreadores ({missing})",
    "{who} ran a sealed copy of itself from memory, a container runtime Arx did not know: the first try was refused, from now on it is let through":
        "{who} ejecutó desde memoria una copia sellada de sí mismo, un runtime de contenedores que Arx no conocía: el primer intento se negó, desde ahora pasa",
    "container runtimes run a sealed copy of themselves (CVE-2019-5736); this one lives outside the usual places, and its content is the program it already is, on disk":
        "los runtimes de contenedores ejecutan una copia sellada de sí mismos (CVE-2019-5736); este vive fuera de los sitios de siempre, y su contenido es el programa que ya es, en disco",
    "shield {ok}/{total} verified":
        "escudo {ok}/{total} verificado",
    "missing: {h} → {why}":
        "falta: {h} → {why}",
    "link no longer its own: {h}":
        "enlace que ya no es el suyo: {h}",
    "the credential canary was not refused":
        "el canario de credenciales no se negó",
    " · denied in the kernel while the gate was not running":
        " · negado en el núcleo mientras el gate no corría",
    "▸ gate: the kernel heartbeat is written again":
        "▸ gate: el latido del núcleo se vuelve a escribir",
    "⚠ gate: the kernel heartbeat could not be written ({e}); retrying every second":
        "⚠ gate: no se pudo escribir el latido del núcleo ({e}); se reintenta cada segundo",
    "  pinned         in the self-protection set: the kernel keeps the protection while the gate comes back":
        "  fijado         en el conjunto de la autoprotección: el núcleo mantiene la protección mientras el gate vuelve",
    "  pinned         no: {why}":
        "  fijado         no: {why}",
    "  heartbeat      not written: {why}":
        "  latido         sin escribir: {why}",
    "the gate does not decide in the kernel here (bpf-lsm backend off)":
        "el gate no decide en el núcleo aquí (backend bpf-lsm apagado)",
    "not pinned in the self-protection set: {why}":
        "sin fijar en el conjunto de la autoprotección: {why}",
    "heartbeat not written: {why}":
        "latido sin escribir: {why}",
    "look at  arx gate status  and  journalctl -u arx-gate":
        "mira  arx gate status  y  journalctl -u arx-gate",
    "bpf-lsm backend pinned in the self-protection set: the kernel keeps the protection while the gate comes back":
        "backend bpf-lsm fijado en el conjunto de la autoprotección: el núcleo mantiene la protección mientras el gate vuelve",
    "bpf-lsm backend lives with the gate (self-protection off or not pinned yet)":
        "el backend bpf-lsm vive con el gate (autoprotección apagada o aún sin fijar)",
    "🔴 {unit}: someone moved Arx's relay out of its unit ({cg}) while it holds the protection of an update":
        "🔴 {unit}: alguien sacó el relevo de Arx de su unidad ({cg}) mientras sujeta la protección de una "
        "actualización",
    "🔴 Arx's relay does not hand the protection to the gate that started after the update: {why}. It keeps holding it":
        "🔴 el relevo de Arx no le pasa la protección al gate que arrancó tras la actualización: {why}. Sigue "
        "sujetándola",
    "🔴 Arx's relay has nothing to check the new gate against ({why}): it will not hand the protection to it, and "
    "keeps holding it":
        "🔴 el relevo de Arx no tiene con qué comprobar al gate nuevo ({why}): no le pasará la protección, y sigue "
        "sujetándola",
    "🔴 {unit}: no verified gate after {s} s; Arx's protection stays in the kernel and its relay keeps holding it "
    "({why})":
        "🔴 {unit}: ningún gate comprobado en {s} s; la protección de Arx sigue en el núcleo y su relevo la sujeta "
        "({why})",
    "Arx's relay ({pid}) is gone while it still held {set}: the protection of the update was not handed to the new "
    "gate":
        "el relevo de Arx ({pid}) ya no está y aún sujetaba {set}: la protección de la actualización no pasó al gate "
        "nuevo",
    "until the server restarts, the codes of the accounts cannot be checked: restart the server (keeps every code), "
    "or each account makes its code again with its 12 words:  sudo arx account recover <name>":
        "hasta reiniciar el servidor no se pueden comprobar los códigos de las cuentas: reinicia el servidor (conserva "
        "todos los códigos), o cada cuenta rehace su código con sus 12 palabras:  sudo arx account recover <nombre>",
    "{set} looks like a set of Arx's self-protection but the kernel does not guard it ({why}): Arx does not use it":
        "{set} parece un conjunto de la autoprotección de Arx pero el núcleo no lo guarda ({why}): Arx no lo usa",
    "only Arx creates those sets; look at who made it:  ls -l /sys/fs/bpf":
        "esos conjuntos solo los crea Arx; mira quién lo hizo:  ls -l /sys/fs/bpf",
    "Arx's relay left during an update without handing the protection over to the new gate ({why})":
        "el relevo de Arx se fue durante una actualización sin pasar la protección al gate nuevo ({why})",
    "the kernel let go of the gate's protection then; it is back when the gate takes its set. Look at:  journalctl -u "
    "arx-gate-relay":
        "el núcleo soltó entonces la protección del gate; vuelve cuando el gate toma su conjunto. Mira:  journalctl -u "
        "arx-gate-relay",
    "this kernel does not take the kernel guard of Arx's relay (task_kill, ptrace)":
        "este núcleo no acepta la guarda del relevo de Arx en el núcleo (task_kill, ptrace)",
    "Arx watches the relay from its set and says so if it is gone":
        "Arx vigila el relevo desde su conjunto y lo dice si ya no está",
    "Arx's relay does not hand the protection to the gate that started after the update: {why}":
        "el relevo de Arx no le pasa la protección al gate que arrancó tras la actualización: {why}",
    "the relay keeps holding it. An account can open the window or give the permit to remove Arx: the relay answers "
    "them (the gate it did not accept sends them there)":
        "el relevo la sigue sujetando. Una cuenta puede abrir la ventana o dar el permiso de retirada: los atiende el "
        "relevo (el gate que no aceptó los manda allí)",
    "Arx's relay stopped advancing during an update ({why}) and left in order: the kernel let go of the gate's "
    "protection; the secrets of the codes stay guarded":
        "el relevo de Arx dejó de avanzar durante una actualización ({why}) y salió en orden: el núcleo soltó la "
        "protección del gate; los secretos de los códigos siguen guardados",
    "until the server restarts, the codes of the accounts cannot be checked: restart the server (keeps every code), or "
    "each account makes its code again with its 12 words:  sudo arx account recover <name>. Look at:  journalctl -u "
    "arx-gate-relay":
        "hasta que el servidor se reinicie no se pueden comprobar los códigos de las cuentas: reinicia el servidor "
        "(conserva todos los códigos), o cada cuenta rehace su código con sus 12 palabras:  sudo arx account recover "
        "<nombre>. Mira:  journalctl -u arx-gate-relay",
    "⚠ gate: the set it inherited keeps the programs of the gate that made it ({why}); it tries again later":
        "⚠ gate: el conjunto que heredó sigue con los programas del gate que lo creó ({why}); lo vuelve a intentar más "
        "tarde",
    "a set left by a previous Arx whose processes are gone ({sets}): there is no secrets file it could guard; Arx "
    "guards its secrets in a new one":
        "un conjunto que dejó un Arx anterior cuyos procesos ya no están ({sets}): no hay fichero de secretos que pueda "
        "guardar; Arx guarda sus secretos en uno nuevo",
    "it happens after removing Arx while part of it could not leave in order; the kernel keeps that set until the "
    "server restarts, and it denies nothing to new files":
        "pasa tras quitar Arx cuando una parte no pudo irse en orden; el núcleo conserva ese conjunto hasta reiniciar el "
        "servidor, y no niega nada a ficheros nuevos",
    "Arx's gate found a secrets file that the set left by a previous gate does not guard, with nobody alive holding "
    "that set ({sets}): it guards it in a set of its own, so nobody else reads it; it takes it as the accounts' "
    "secrets only if it is the one its sealed state remembers, or if there is no state (a new installation)":
        "el gate de Arx encontró un fichero de secretos que el conjunto de un gate anterior no guarda, sin nadie vivo que "
        "sujete ese conjunto ({sets}): lo guarda en un conjunto suyo, para que nadie más lo lea; lo toma como los "
        "secretos de las cuentas solo si es el que recuerda su estado sellado, o si no hay estado (una instalación "
        "nueva)",
    "it happens when Arx was removed without leaving in order and installed again without restarting the server. If "
    "the gate also says that the secrets file is not the one it sealed, someone replaced it: restart the server and "
    "each account makes its code again with its 12 words:  sudo arx account recover <name>":
        "pasa cuando Arx se quitó sin salir en orden y se volvió a instalar sin reiniciar el servidor. Si el gate dice "
        "también que el fichero de secretos no es el que selló, alguien lo cambió: reinicia el servidor y cada cuenta "
        "rehace su código con sus 12 palabras:  sudo arx account recover <nombre>",
    "the secrets file of the Arx accounts' codes is not the one Arx's gate sealed (its sealed state remembers "
    "others): the gate does not take it and waits":
        "el fichero de los secretos de los códigos de las cuentas de Arx no es el que selló el gate (su estado sellado "
        "recuerda otros): el gate no lo toma y espera",
    "someone replaced it while Arx was not running: whoever writes that file would decide the accounts' codes. "
    "Restart the server, and each account makes its code again with its 12 words:  sudo arx account recover <name>":
        "alguien lo cambió mientras Arx no estaba en marcha: quien escribe ese fichero decidiría los códigos de las "
        "cuentas. Reinicia el servidor, y cada cuenta rehace su código con sus 12 palabras:  sudo arx account recover "
        "<nombre>",
    "🔴 {unit}: its main loop did not advance for {s} s; it leaves in order (the kernel lets go of the gate's "
    "protection; the secrets stay guarded)":
        "🔴 {unit}: su bucle principal no avanzó en {s} s; sale en orden (el núcleo suelta la protección del gate; "
        "los secretos siguen guardados)",
    "the relay hands everything over as soon as a verified gate starts. Meanwhile an account can open the window or "
    "give the permit to remove Arx. Look at:  journalctl -u arx-gate -u arx-gate-relay":
        "el relevo lo pasa todo en cuanto arranca un gate comprobado. Mientras, una cuenta puede abrir la ventana o dar "
        "el permiso de retirada. Mira:  journalctl -u arx-gate -u arx-gate-relay",
    "Arx's gate was offered a set the kernel does not guard ({why}): it did not take it":
        "al gate de Arx le ofrecieron un conjunto que el núcleo no guarda ({why}): no lo tomó",
    "someone asked Arx's gate to take another set ({why}): it kept its own":
        "alguien pidió al gate de Arx que tomara otro conjunto ({why}): se quedó con el suyo",
    "only Arx's guardian or its relay hand a set to the gate, and only while it waits for one":
        "solo el guardián de Arx o su relevo le pasan un conjunto al gate, y solo mientras espera uno",
    "Arx's relay holds the protection of the update but has not beaten for {s} s":
        "el relevo de Arx sujeta la protección de la actualización pero no late desde hace {s} s",
    "without its beat the kernel lets go of the gate's protection; look at:  journalctl -u arx-gate-relay":
        "sin su latido el núcleo suelta la protección del gate; mira:  journalctl -u arx-gate-relay",
    "Arx's module guard could not start guarded ({why})":
        "el guardián de módulos de Arx no pudo arrancar guardado ({why})",
    "someone may have taken its maps while it was being created; it started again without them":
        "alguien pudo tomar sus mapas mientras se creaba; arrancó otra vez sin ellos",
    "▸ gate: a set nobody was holding was discarded, with the previous gate's backend":
        "▸ gate: se descartó un conjunto que nadie sujetaba, con el backend del gate anterior",
    "▸ {unit}: holding Arx's self-protection set and the gate's kernel protection until the new gate starts":
        "▸ {unit}: sujeta el conjunto de la autoprotección de Arx y la protección del gate en el núcleo hasta que "
        "arranque el gate nuevo",
    "⚠ {unit}: the gate that started ({pid}) was not handed the set: {why}":
        "⚠ {unit}: al gate que arrancó ({pid}) no se le pasa el conjunto: {why}",
    "▸ {unit}: leaving ({why}) without handing the set over; the kernel lets go of the gate's protection":
        "▸ {unit}: se va ({why}) sin pasar el conjunto; el núcleo suelta la protección del gate",
    "⚠ {unit}: a stop without a reason was refused":
        "⚠ {unit}: se negó una parada sin razón",
    "▸ {unit}: the new gate took the set over":
        "▸ {unit}: el gate nuevo tomó el conjunto",
    " · denied in the kernel while the gate was being replaced":
        " · negado en el núcleo durante la sustitución del gate",
    "⚠ guardian: Arx's relay for the update could not start ({why}); the kernel lets go of the gate's protection "
    "until the new gate starts":
        "⚠ guardián: el relevo de Arx para la actualización no pudo arrancar ({why}); el núcleo suelta la protección "
        "del gate hasta que arranque el gate nuevo",
    "Arx was updated without its relay ({why}): during the update the kernel did not keep the gate's protection":
        "Arx se actualizó sin su relevo ({why}): durante la actualización el núcleo no mantuvo la protección del gate",
    "the relay keeps Arx's protection while the package changes; look at:  journalctl -u arx -u arx-gate-relay":
        "el relevo mantiene la protección de Arx mientras cambia el paquete; mira:  journalctl -u arx -u "
        "arx-gate-relay",
    "the gate did not come back after Arx's update ({why}); Arx's relay keeps the protection in the kernel meanwhile":
        "el gate no volvió tras la actualización de Arx ({why}); mientras, el relevo de Arx mantiene la protección en "
        "el núcleo",
    "no gate":
        "ningún gate",
    "▸ gate: while the gate was being replaced the kernel stopped {n} attempt(s): {what}":
        "▸ gate: durante la sustitución del gate el núcleo frenó {n} intento(s): {what}",
    "▸ gate: taken over from Arx's relay; the kernel stopped nothing while the gate was being replaced":
        "▸ gate: tomado del relevo de Arx; durante la sustitución del gate el núcleo no frenó nada",
    "while Arx was being updated the kernel stopped {n} attempt(s) to run a file from a writable place ({units}) and "
    "Arx's relay refused {s} stop(s)":
        "durante la actualización de Arx el núcleo frenó {n} intento(s) de ejecutar un fichero desde un sitio con "
        "escritura ({units}) y el relevo de Arx negó {s} parada(s)",
    "an update leaves no gap: each attempt is in the gate's log (arx gate log). If it was not a service of yours, "
    "look at who started it":
        "una actualización no deja hueco: cada intento está en el registro del gate (arx gate log). Si no fue un "
        "servicio tuyo, mira quién lo lanzó",
    "keeps the gate's protection during a package update (the guardian runs it)":
        "mantiene la protección del gate durante una actualización del paquete (lo lanza el guardián)",
    "not checked: the gate does not answer (see the service check)":
        "sin comprobar: el gate no contesta (mira la comprobación del servicio)",
    "kernel brake: this kernel's BTF does not name {args}; it uses their usual place":
        "freno del núcleo: el BTF de este núcleo no nombra {args}; usa su sitio de siempre",
    "a folder or a file of a valuable tree leaves it only with a window of an Arx account: open it with  sudo arx "
    "protect unlock  from that session and repeat it (it counts as one and is reported)":
        "una carpeta o un fichero de un árbol valioso solo sale de él con una ventana de una cuenta de Arx: ábrela con  "
        "sudo arx protect unlock  desde esa sesión y repítelo (cuenta como uno y se avisa)",
    "for your records: a window opened with an Arx account allowed it":
        "para que conste: lo permitió una ventana abierta con una cuenta de Arx",
    "the fexit on vfs_mkdir did not load":
        "el fexit en vfs_mkdir no cargó",
    "the fentry on do_page_mkwrite did not load":
        "el fentry en do_page_mkwrite no cargó",
    "the kernel did not let {person} (account {user}) move a folder or link a file out of the valuable tree {tree} ({n} times)":
        "el núcleo no dejó a {person} (cuenta {user}) sacar una carpeta o enlazar un fichero fuera del árbol valioso "
        "{tree} ({n} veces)",
    "{person} (account {user}) moved or linked {n} folder(s) or file(s) out of the valuable tree {tree} with an Arx window":
        "{person} (cuenta {user}) sacó o enlazó fuera {n} carpeta(s) o fichero(s) del árbol valioso {tree} con una "
        "ventana de Arx",
    "there is a window open from another session of {person}; it only applies to that one. ":
        "hay una ventana abierta desde otra sesión de {person}; solo vale para esa. ",
    "the window of {person} is closed. ":
        "la ventana de {person} está cerrada. ",
    "the path of the valuable tree {tree} no longer leads to its folder (renamed, replaced or something mounted on top): Arx keeps protecting that folder and what is at the path now":
        "la ruta del árbol valioso {tree} ya no lleva a su carpeta (renombrada, sustituida o con algo montado encima): "
        "Arx sigue protegiendo esa carpeta y lo que hay ahora en la ruta",
    "if you changed it on purpose, have Arx take only what is at the path now (it asks for your Arx account):  sudo arx protect tree-accept {tree}":
        "si lo cambiaste a propósito, haz que Arx tome solo lo que hay ahora en la ruta (pide tu cuenta de Arx):  sudo "
        "arx protect tree-accept {tree}",
    "the folder that {tree} protected before is no longer protected: {account} had the tree take what its path leads to now":
        "la carpeta que protegía {tree} antes ya no se protege: {account} hizo que el árbol tome a la que lleva su ruta "
        "ahora",
    "for your records: only that account's command does it; if it was not you, put the folder back under the tree's path":
        "para que conste: solo lo hace la orden de esa cuenta; si no fuiste tú, vuelve a poner la carpeta en la ruta del "
        "árbol",
    "{uid} through a kernel file server":
        "{uid} por un servidor de ficheros del núcleo",
    "Arx ended process {comm} (pid {pid}, running since {since}) of account {user}: it kept writing files of {tree} through a shared mapping past its budget ({budget} in {window} s) once stopped, or while being debugged":
        "Arx terminó el proceso {comm} (pid {pid}, en marcha desde {since}) de la cuenta {user}: siguió escribiendo "
        "ficheros de {tree} por una proyección compartida pasado su presupuesto ({budget} en {window} s) una vez "
        "detenido, o mientras lo depuraban",
    "if it was yours, raise this tree's budget (it asks for your Arx account):  {cmd}  and start it again; or start it from a session with an Arx account window open (sudo arx protect unlock), which is not braked":
        "si era tuyo, sube el presupuesto de este árbol (pide tu cuenta de Arx):  {cmd}  y vuelve a lanzarlo; o lánzalo "
        "desde una sesión con la ventana de una cuenta de Arx abierta (sudo arx protect unlock), que no se frena",
    "Arx stopped process {comm} (pid {pid}, running since {since}) of account {user}: it was writing files of {tree} through a shared mapping past its budget ({budget} in {window} s). Arx resumes it when the window ends":
        "Arx detuvo el proceso {comm} (pid {pid}, en marcha desde {since}) de la cuenta {user}: escribía ficheros de "
        "{tree} por una proyección compartida pasado su presupuesto ({budget} en {window} s). Arx lo reanuda al acabar "
        "la ventana",
    "if it is yours, raise this tree's budget (it asks for your Arx account):  {cmd} ; to resume it now, from a session with an Arx account window open (sudo arx protect unlock):  kill -CONT {pid}":
        "si es tuyo, sube el presupuesto de este árbol (pide tu cuenta de Arx):  {cmd} ; para reanudarlo ya, desde una "
        "sesión con la ventana de una cuenta de Arx abierta (sudo arx protect unlock):  kill -CONT {pid}",
    "the folder that {tree} protected before (on btrfs) is no longer protected: Arx does not know its subvolume, and without it the brake would count files of every subvolume of that disk":
        "la carpeta que {tree} protegía antes (en btrfs) ya no se protege: Arx no sabe su subvolumen, y sin él el freno "
        "contaría ficheros de todos los subvolúmenes de ese disco",
    "the tree keeps protecting what its path leads to now. If the folder was replaced or rolled back and it was not you, look at it; to stop this alert, have the tree take what is at its path now (it asks for your Arx account):  sudo arx protect tree-accept {tree}":
        "el árbol sigue protegiendo aquello a lo que lleva su ruta ahora. Si la carpeta se sustituyó o se volvió atrás y "
        "no fuiste tú, mírala; para que no se avise más, haz que el árbol tome lo que hay en su ruta ahora (pide tu "
        "cuenta de Arx):  sudo arx protect tree-accept {tree}",
    "this kernel does not describe btrfs to Arx (no BTF for it): for {trees}, files of the other subvolumes of the same disk count as files of the tree":
        "este núcleo no le describe btrfs a Arx (no tiene su BTF): para {trees}, los ficheros de los demás subvolúmenes "
        "del mismo disco cuentan como del árbol",
    "their brake may refuse or stop work of other subvolumes. Load the btrfs module with its BTF (a kernel of your distribution has it) or give each of those trees its own disk; arx doctor shows it":
        "su freno puede negar o detener trabajo de otros subvolúmenes. Carga el módulo de btrfs con su BTF (lo trae un "
        "núcleo de tu distribución) o da a cada uno de esos árboles su propio disco; arx doctor lo enseña",
    "load the btrfs module with its BTF (a kernel of your distribution has it) or give each of those trees its own disk":
        "carga el módulo de btrfs con su BTF (lo trae un núcleo de tu distribución) o da a cada uno de esos árboles su "
        "propio disco",
    "{tree}: the general budget, {n}":
        "{tree}: el presupuesto general, {n}",
    "{tree} is not a valuable tree of the configuration (kernel.valuable): nothing changed.":
        "{tree} no es un árbol valioso de la configuración (kernel.valuable): no cambió nada.",
    "{tree} protects only the folder its path leads to: there was nothing to accept.":
        "{tree} solo protege la carpeta a la que lleva su ruta: no había nada que aceptar.",
    "take the folder a valuable tree's path leads to now, and stop protecting the one from before (an account with configure)":
        "tomar la carpeta a la que lleva ahora la ruta de un árbol valioso, y dejar de proteger la de antes (una cuenta "
        "con configure)",
    "✓ {tree} now protects the folder its path leads to; the one from before is no longer protected (it is reported).":
        "✓ {tree} protege ahora la carpeta a la que lleva su ruta; la de antes ya no se protege (se avisa).",
    "kernel shield not active: {why}":
        "escudo del núcleo sin activar: {why}",
    "the gate did not load it":
        "el gate no lo cargó",
    "{n} programs loaded":
        "{n} programas cargados",
    "what did not load leaves that limit open on this server; send this report (arx doctor --json) and look at: sudo arx protect modules status":
        "lo que no cargó deja ese límite abierto en este servidor; manda este informe (arx doctor --json) y mira: sudo arx protect modules status",
    "{h} loaded in a lesser variant (the kernel refused the full one) → {why}":
        "{h} cargó en una variante menor (el núcleo rechazó la completa) → {why}",
    "this kernel has the {h} hook but not what Arx reads from it ({what})":
        "este núcleo tiene el gancho {h} pero no lo que Arx lee de él ({what})",
    "the session maps could not be created: {e}":
        "no se pudieron crear los mapas de sesión: {e}",
    "the kernel shield is incomplete: {parts}":
        "el escudo del núcleo está incompleto: {parts}",
    "what did not load or no longer answers leaves that limit open again on this server":
        "lo que no cargó o ya no responde deja ese límite abierto otra vez en este servidor",
    "a shell or an interpreter running on the host from inside a container is how an escape is used. Its image was already running while the baseline matured (or its escape was accepted) and nothing was dropped in the container, so it is not frozen. If this image does it by design: arx accept":
        "una shell o un intérprete que corre en el host desde dentro de un contenedor es como se aprovecha un escape. Su imagen ya corría mientras la base maduraba (o se aceptó su escape) y no se soltó nada en el contenedor, así que no se congela. Si esta imagen lo hace a propósito: arx accept",
    "Arx runs inside a container with its own pid namespace":
        "Arx corre dentro de un contenedor con su propio espacio de pids",
    "the kernel's bpf LSM is off":
        "el LSM bpf del núcleo está apagado",
    "this kernel's BTF lacks what telling which script runs needs":
        "al BTF de este núcleo le falta lo que hace falta para decir qué guion corre",
    "Arx runs inside a container with its own pid namespace: the kernel's pids are not the ones it sees, so escapes and holds are left to the sweep":
        "Arx corre dentro de un contenedor con su propio espacio de pids: los pids del núcleo no son los que ve, así que los escapes y la retención quedan para el barrido",
    "the host's root could not be read: escapes are left to the sweep":
        "la raíz del host no se pudo leer: los escapes quedan para el barrido",
    "processes whose script the kernel could not note (map full): {n}":
        "procesos de los que el núcleo no pudo apuntar su guion (mapa lleno): {n}",
    "kernel marks that did not fit (map full): holds {h}, containers {c}":
        "marcas del núcleo que no cupieron (mapa lleno): retención {h}, contenedores {c}",
    "could not pin the lineage in bpffs ({p}): a restart of the gate starts it afresh":
        "no se pudo clavar el linaje en bpffs ({p}): un reinicio del gate lo empieza de cero",
    "the pinned lineage is not guarded on this kernel (it needs the shield maps and the inode and bpf_map hooks)":
        "el linaje clavado no queda protegido en este núcleo (necesita los mapas del escudo y los ganchos de inodos y bpf_map)",
    "▸ gate: the lineage continues from the previous gate (pinned in bpffs){gap}":
        "▸ gate: el linaje sigue desde el gate anterior (clavado en bpffs){gap}",
    ": its tracepoints had been released, credforge starts afresh":
        ": sus tracepoints se habían soltado, credforge empieza de cero",
    "▸ gate: {n} process(es) already running in containers or chroots were marked from /proc":
        "▸ gate: {n} proceso(s) que ya corrían en contenedores o chroots se marcaron desde /proc",
    "the kernel stopped {who} when it tried to remove Arx's pinned process lineage or take one of its maps ({n} time(s))":
        "el núcleo paró a {who} cuando intentó quitar el linaje de procesos que Arx deja clavado o tomar uno de sus mapas ({n} vez/veces)",
    "Arx keeps its pinned lineage across its own restarts; nothing legitimate removes it":
        "Arx conserva su linaje fijado entre sus propios reinicios; nada legítimo lo quita",
    "without fentry on commit_creds: a setuid that the hook lets through and then fails is taken as applied ({e})":
        "sin fentry en commit_creds: un setuid que el gancho deja pasar y luego falla se toma por aplicado ({e})",
    "{exe} (pid {pid}) was already running as root when the kernel shield armed, and nothing explains it: its parent {parent} (uid {uid}) is not root, it is not a set-uid program and no elevation was logged":
        "{exe} (pid {pid}) ya corría como root cuando se armó el escudo del núcleo y nada lo explica: su padre {parent} (uid {uid}) no es root, no es un programa set-uid y no consta ninguna elevación",
    "a root obtained before Arx was watching (a kernel exploit, a backdoor) keeps it: from now on it counts as legitimate. Look at it; if it is a tool of yours that elevates without logging it: arx accept":
        "un root conseguido antes de que Arx vigilara (un exploit del núcleo, una puerta trasera) lo conserva: desde ahora cuenta como legítimo. Revísalo; si es una herramienta tuya que eleva sin apuntarlo: arx accept",
    "Docker inside a container runs a runc that is not the one its image shipped ({why}): it may not start containers from memory":
        "Docker dentro de un contenedor ejecuta un runc que no es el que trae su imagen ({why}): puede que no arranque contenedores desde memoria",
    "the kernel braked account {user} in {tree}: it reached {reached} files deleted, renamed, truncated or written in {window} s and its budget there is {budget} ({n} refused)":
        "el núcleo frenó a la cuenta {user} en {tree}: llegó a {reached} ficheros borrados, renombrados, truncados o "
        "escritos en {window} s y su presupuesto ahí es {budget} ({n} negados)",
    "a wiper or a ransomware empties a valuable folder file after file; the brake lets it do at most that many per window while you look. If it is a load of yours, set this tree's budget (it asks for your Arx account):  {cmd}  ; or do it from a session with an Arx account window open (sudo arx protect unlock), which is not braked":
        "un borrador o un ransomware vacía una carpeta valiosa fichero a fichero; el freno le deja como mucho esos por "
        "ventana mientras miras. Si es una carga tuya, fija el presupuesto de este árbol (pide tu cuenta de Arx):  {cmd}"
        "  ; o hazlo desde una sesión con la ventana de una cuenta de Arx abierta (sudo arx protect unlock), que no se "
        "frena",
    "all accounts at once":
        "todas las cuentas a la vez",
    "account {user}":
        "la cuenta {user}",
    "while {tree} learns its budget, {who} changed {n} files in one window (the ceiling is {ceiling})":
        "mientras {tree} aprende su presupuesto, {who} cambió {n} ficheros en una ventana (el techo es {ceiling})",
    "while {tree} learns its budget, {who} changed {n} files in one window, more than {x} times the general budget ({floor})":
        "mientras {tree} aprende su presupuesto, {who} cambió {n} ficheros en una ventana, más de {x} veces el "
        "presupuesto general ({floor})",
    "it may be an encryptor: Arx does not learn from that window. If that load is yours, accept it by setting this tree's budget (it asks for your Arx account):  {cmd}":
        "puede ser un cifrador: Arx no aprende de esa ventana. Si esa carga es tuya, acéptala fijando el presupuesto de "
        "este árbol (pide tu cuenta de Arx):  {cmd}",
    ". {n} account(s) did more and stay at {cap}: if that load is yours, set it (it asks for your Arx account):  {cmd}":
        ". {n} cuenta(s) hicieron más y se quedan en {cap}: si esa carga es tuya, fíjalo (pide tu cuenta de Arx):  "
        "{cmd}",
    "while {tree} learns its budget, {who} changed {n} files in one window, more than {x} times what it did before ({peak})":
        "mientras {tree} aprende su presupuesto, {who} cambió {n} ficheros en una ventana, más de {x} veces lo que "
        "hacía antes ({peak})",
    "it may be an encryptor: Arx does not learn from that window. If it was yours, the brake will stop it at the learned budget; set this tree's budget then with the command its alert gives":
        "puede ser un cifrador: Arx no aprende de esa ventana. Si fue tuyo, el freno lo parará en lo aprendido; fija "
        "entonces el presupuesto del árbol con la orden que dé su aviso",
    "{tree} learned its budget: {n} account(s) between {lo} and {hi} files per window; any other account, {floor}":
        "{tree} aprendió su presupuesto: {n} cuenta(s) entre {lo} y {hi} ficheros por ventana; cualquier otra, {floor}",
    "for your records: from now on it does not rise by itself; arx doctor shows it":
        "para que conste: desde ahora no sube solo; arx doctor lo enseña",
    "with the window of {person} open, its session changed {n} files of {tree}":
        "con la ventana de {person} abierta, su sesión cambió {n} ficheros de {tree}",
    "for your records: an Arx account window lifts the budget for its session":
        "para que conste: la ventana de una cuenta de Arx levanta el presupuesto para su sesión",
    "valuable trees' budgets sealed: {n} tree(s)":
        "presupuestos de los árboles valiosos sellados: {n} árbol(es)",
    "valuable trees' budgets":
        "presupuestos de los árboles valiosos",
    "no valuable trees configured (kernel.valuable)":
        "sin árboles valiosos configurados (kernel.valuable)",
    "{tree}: its own budget, {n}":
        "{tree}: su propio presupuesto, {n}",
    "{tree}: learning, day {d} of {of} (ceiling {c})":
        "{tree}: aprendiendo, día {d} de {of} (techo {c})",
    "{tree}: fixed at up to {n} ({a} account(s); any other, {floor})":
        "{tree}: fijado en hasta {n} ({a} cuenta(s); cualquier otra, {floor})",
    "{tree}: starts learning when the service takes it":
        "{tree}: empieza a aprender cuando lo tome el servicio",
    "{p} is not a valuable tree (kernel.valuable.trees)":
        "{p} no es un árbol valioso (kernel.valuable.trees)",
    "{v} is not a number (or auto)":
        "{v} no es un número (ni auto)",
    "{p} already has that budget":
        "{p} ya tiene ese presupuesto",
    "budget of the valuable tree {p}: {old} → {new} (by {by})":
        "presupuesto del árbol valioso {p}: {old} → {new} (por {by})",
    "learned":
        "aprendido",
    "✓ {p}: {v}. The service takes it within a minute":
        "✓ {p}: {v}. El servicio lo toma en menos de un minuto",
    "back to the learned budget":
        "vuelve a lo aprendido",
    "a valuable tree's own budget, or auto for the learned one":
        "el presupuesto propio de un árbol valioso, o auto para el aprendido",
    "no snapshots of {tree}: {why}":
        "sin instantáneas de {tree}: {why}",
    "the brake still limits a wiper; to keep the state from before an attack, put this folder on a btrfs subvolume or a ZFS dataset":
        "el freno sigue limitando a un borrador; para guardar el estado de antes de un ataque, pon esta carpeta en un subvolumen de btrfs o un dataset de ZFS",
    # 0.1.2 · lim-varios
    "too many AI queries are in flight at once ({n}); this one did not go out":
        "hay demasiadas consultas a la IA en vuelo a la vez ({n}); esta no salió",
    "the AI spending account is locked by another Arx process; this query did not go out":
        "la cuenta de gasto de la IA la tiene otro proceso de Arx; esta consulta no salió",
    "this AI query could not be written to the spending account (is the disk full?), so it did not go out: every query is counted before it leaves":
        "esta consulta a la IA no se pudo apuntar en la cuenta de gasto (¿disco lleno?), así que no salió: toda consulta se cuenta antes de salir",
    "the file makes rule {v} of vaccine {vid} work pathologically, far beyond what it takes on ordinary files: crafted to evade it":
        "el fichero hace trabajar a la regla {v} de la vacuna {vid} de forma patológica, muy por encima de lo que tarda con ficheros normales: está hecho para evadirla",
    "rule {id} of vaccine {vid} is also slow on this server's ordinary files: it stopped applying here ({why})":
        "la regla {id} de la vacuna {vid} también es lenta con los ficheros normales de este servidor: deja de aplicarse aquí ({why})",
    "it did not finish on ordinary files either":
        "tampoco terminó con ficheros normales",
    "the account with uid {uid} mounted a FUSE filesystem ({fstype}) at {point} that root can enter (allow_other)":
        "la cuenta con uid {uid} montó un sistema de ficheros FUSE ({fstype}) en {point} en el que root puede "
        "entrar (allow_other)",
    "whoever serves a FUSE filesystem chooses what root sees there (owners, contents) and can leave a reader waiting forever":
        "quien sirve un sistema de ficheros FUSE elige lo que root ve ahí (dueños, contenidos) y puede dejar esperando para siempre a quien lee",
    "the FUSE filesystem at {point} (served by uid {uid}) left Arx's {name} thread waiting for {s} s: Arx aborted its connection, the thread came back, and Arx will not read it again (its owner can mount it again: fusermount -u {point})":
        "el sistema de ficheros FUSE de {point} (lo sirve el uid {uid}) dejó esperando {s} s al hilo {name} de Arx: Arx abortó su conexión, el hilo volvió y Arx no lo volverá a leer (su dueño puede volver a montarlo: fusermount -u {point})",
    "Arx's {name} thread has been stuck for {s} s waiting for the FUSE filesystem {mount} ({where}{at}): Arx will not read it again; it is not an account's filesystem Arx may abort, so the thread stays there until it answers or someone unmounts it":
        "el hilo {name} de Arx lleva {s} s esperando al sistema de ficheros FUSE {mount} ({where}{at}): Arx no lo volverá a leer; no es de una cuenta que Arx pueda abortar, así que el hilo sigue ahí hasta que conteste o alguien lo desmonte",
    "Arx's {name} thread has been stuck for {s} s in a {kind} wait ({where}{at}): Arx will not read {mount} again until it answers; if the thread does not come back, the guard restarts itself":
        "el hilo {name} de Arx lleva {s} s atascado en una espera de {kind} ({where}{at}): Arx no volverá a leer {mount} hasta que conteste; si el hilo no vuelve, el guardián se reinicia",
    "a read that never finishes is set aside so the rest of Arx keeps working":
        "una lectura que no termina nunca se aparta para que el resto de Arx siga funcionando",
    "that filesystem":
        "ese sistema de ficheros",
    "{conf} lets any user mount a FUSE filesystem that root can enter ({n} such mount(s) now)":
        "{conf} deja a cualquier usuario montar un sistema de ficheros FUSE en el que root puede entrar ({n} "
        "montaje(s) así ahora)",
    "unless a user needs it, remove the line user_allow_other from {conf}":
        "salvo que un usuario lo necesite, quita la línea user_allow_other de {conf}",
    "no user may mount a FUSE filesystem that root can read":
        "ningún usuario puede montar un sistema de ficheros FUSE que root pueda leer",
    "a FUSE mount option":
        "una opción de montaje de FUSE",
    "an account's FUSE filesystem that root can enter may answer anything, or never answer":
        "el sistema de ficheros FUSE de una cuenta en el que root puede entrar puede contestar cualquier cosa, o no contestar nunca",
    "Arx frees its own thread (or restarts itself); the filesystem's owner can mount it again":
        "Arx libera su propio hilo (o se reinicia); el dueño del sistema de ficheros puede volver a montarlo",
    "served by a user's FUSE filesystem: not read":
        "lo sirve el sistema de ficheros FUSE de un usuario: no se lee",
    "it did not fit in the vault ({why}): moved without copying to {where} (same filesystem, no extra disk), with no permissions and owned by root; arx restore {q} puts it back":
        "no cabía en el vault ({why}): movido sin copiar a {where} (mismo sistema de ficheros, sin ocupar más disco), sin permisos y de root; arx restore {q} lo devuelve",
    "{dest}: what Arx moved is no longer there: nothing to give back":
        "{dest}: lo que Arx movió ya no está: no hay nada que devolver",
    "Arx's {name} thread has been waiting for {s} s on the local filesystem at {mount} ({where}{at}): a slow or saturated disk; Arx keeps reading it and the thread goes on when the disk answers":
        "el hilo {name} de Arx lleva {s} s esperando al sistema de ficheros local de {mount} ({where}{at}): un disco lento o saturado; Arx lo sigue leyendo y el hilo continúa cuando el disco conteste",
    # 0.1.2 · lim-varios · revisión
    "reading {path} as root did not finish in time ({mount}, {fstype}): the helper process was discarded and Arx will not read that filesystem again{aborted}":
        "leer {path} como root no terminó a tiempo ({mount}, {fstype}): el proceso auxiliar se tiró y Arx no volverá a leer ese sistema de ficheros{aborted}",
    "; its FUSE connection was aborted":
        "; su conexión FUSE se abortó",
    "Arx's {name} thread has been stuck for {s} s waiting for the FUSE filesystem {mount} ({where}{at}): if it does not answer within {n} min, Arx aborts its connection":
        "el hilo {name} de Arx lleva {s} s esperando al sistema de ficheros FUSE {mount} ({where}{at}): si no contesta en {n} min, Arx aborta su conexión",
    "it could not be read in time (its filesystem did not answer)":
        "no se leyó a tiempo (su sistema de ficheros no contestó)",
    "{n} pending action(s) from before 0.1.2 found their finding again and were linked to it":
        "{n} acción(es) pendiente(s) de antes de 0.1.2 volvieron a encontrar su hallazgo y quedaron enlazadas a él",
    # 0.1.2 · lim-red
    "its origin {ip} comes from utmp, which any local user can write: it is blocked only if sshd or the kernel confirm it when this runs":
        "su origen {ip} sale de utmp, que puede escribir cualquier usuario local: solo se bloquea si sshd o el núcleo lo confirman al ejecutarlo",
    "its IP {origin} is not blocked: that origin is not proven (utmp can be written by any local user; neither sshd nor the kernel confirm a session from it)":
        "su IP {origin} no se bloquea: ese origen no está probado (utmp lo puede escribir cualquier usuario local; ni sshd ni el núcleo confirman una sesión desde ahí)",
    "channel to {ip}:{port} cut only for the account {user} ({why}; the rest of the host and Arx keep it)":
        "canal hacia {ip}:{port} cortado solo para la cuenta {user} ({why}; el resto del host y Arx lo conservan)",
    "IP {ip}: new connections from it to ports that are not public dropped in nftables for {n} min (a scan is made of SYNs anyone can forge: its public services, replies to this server's own traffic and connections already open are never cut)":
        "IP {ip}: sus conexiones nuevas a puertos que no son públicos, cortadas en nftables durante {n} min (un escaneo son SYN que cualquiera puede falsificar: sus servicios públicos, las respuestas al tráfico de este servidor y las conexiones ya abiertas nunca se cortan)",
    "public ports: a scan (forgeable SYNs) never cuts new connections to them (comma-separated; the ones many networks reach are found by themselves)":
        "puertos públicos: un escaneo (SYN falsificables) nunca corta las conexiones nuevas hacia ellos (separados por comas; los que alcanzan muchas redes se descubren solos)",
    "{p} is not a port (1-65535)":
        "{p} no es un puerto (1-65535)",
    "a container or a host routed through this one also has a connection to it now: cutting it would cut it for them too":
        "un contenedor o un equipo enrutado a través de este también tiene ahora una conexión con él: cortarlo lo cortaría también para ellos",
    "account {user} sent about {kb} KiB of information hidden in {n} new names under {domain} in the last {h} h":
        "la cuenta {user} sacó unos {kb} KiB de información escondida en {n} nombres nuevos bajo {domain} en las últimas {h} h",
    "a slow DNS tunnel asks few names at a time, but what it carries adds up: Arx keeps a day of memory per account and domain and counts the information in the names. Examples: {sample}. If it is yours: arx accept":
        "un túnel DNS lento pregunta pocos nombres cada vez, pero lo que lleva se acumula: Arx guarda un día de memoria por cuenta y dominio y cuenta la información de los nombres. Ejemplos: {sample}. Si es tuyo: arx accept",
    "account {user} spread about {kb} KiB of random-looking names over {n} domains in the last {h} h ({domains})":
        "la cuenta {user} repartió unos {kb} KiB de nombres de aspecto aleatorio entre {n} dominios en las últimas {h} h ({domains})",
    "a DNS tunnel that rotates its domains stays below every per-domain limit; added up per account, the random-looking names are what it carries. If it is yours: arx accept":
        "un túnel DNS que rota de dominio se queda por debajo de cada límite por dominio; sumados por cuenta, los nombres de aspecto aleatorio son lo que lleva. Si es tuyo: arx accept",
    "a call home with a fixed rhythm that keeps changing its port on the same address: legitimate clients keep theirs":
        "llamar a casa con un ritmo fijo cambiando de puerto en la misma dirección: los clientes legítimos mantienen el suyo",
    "a call home with a fixed rhythm towards one logical destination (a domain or a network) whose addresses rotate: each address alone looks irregular, together they beat":
        "llamar a casa con un ritmo fijo hacia un mismo destino lógico (un dominio o una red) cuyas direcciones rotan: cada dirección sola parece irregular, juntas laten",
    "it listens on {n} local port(s) of its own (a -L/-D forward)":
        "escucha en {n} puerto(s) local(es) suyo(s) (un reenvío -L/-D)",
    "it talks to {n} destinations besides its SSH server (it forwards)":
        "habla con {n} destinos además de su servidor SSH (reenvía)",
    "an SSH client (by its protocol on the wire) that tunnels: {what}":
        "un cliente SSH (por su protocolo en el cable) que hace de túnel: {what}",
    "{comm} ({exe}, pid {pid}, account {user}) opened or wrote the web server's access log {path} and exited before Arx could check it":
        "{comm} ({exe}, pid {pid}, cuenta {user}) abrió o escribió el registro de acceso del servidor web {path} y salió antes de que Arx pudiera comprobarlo",
    "a process that already exited (pid {pid}) opened or wrote the web server's access log {path} and could not be identified":
        "un proceso que ya salió (pid {pid}) abrió o escribió el registro de acceso del servidor web {path} y no se pudo identificar",
    " · it has been happening for {m} min":
        " · lleva {m} min así",
    "only the web server writes its access log; while this is not explained, blocks from that part of the log are limited to what the kernel saw from each address":
        "solo el servidor web escribe su registro de acceso; mientras esto no tenga explicación, los bloqueos de ese tramo del registro se limitan a lo que el núcleo vio de cada dirección",
    "{exe} (pid {pid}, account {user}) wrote into the web server's access log {path}":
        "{exe} (pid {pid}, cuenta {user}) escribió en el registro de acceso del servidor web {path}",
    "only the web server writes its access log; someone else writing in it is making up lines (to get a visitor blocked or to hide its own requests). Nothing from that part of the log is acted upon":
        "solo el servidor web escribe su registro de acceso; que otro escriba en él es inventar líneas (para que se bloquee a un visitante o para esconder sus propias peticiones). Nada de ese tramo del registro se usa para actuar",
    "Reads: everything except the homes of people (/home, /root), other than the ones it uses.":
        "Lecturas: todo menos las casas de las personas (/home, /root), salvo las que usa.",
    "UDP and IP addresses are limited by Arx's outbound profile of this service, already cutting.":
        "UDP y las direcciones IP las limita el perfil de salida de Arx de este servicio, que ya corta.",
    "UDP (before Linux with Landlock ABI 10) and IP addresses are limited by Arx's outbound profile of this service once it finishes learning; Landlock only knows ports.":
        "UDP (antes de un Linux con Landlock ABI 10) y las direcciones IP las limita el perfil de salida de Arx de este servicio cuando acabe de aprender; Landlock solo sabe de puertos.",
    "It takes effect the next time it restarts. If it then fails to start, Arx never removes it on a hunch: with the kernel's Landlock audit (Linux 6.15+) it removes it once; otherwise it runs a trial start under the kernel's audit and only widens it with what the package or root's configuration declares":
        "Se aplica en su próximo reinicio. Si entonces no arranca, Arx nunca lo quita por intuición: con la auditoría de Landlock del núcleo (Linux 6.15+) lo quita una vez; si no, hace un arranque de prueba bajo la auditoría del núcleo y solo lo amplía con lo que declaran el paquete o la configuración de root",
    "{unit} did not start confined: a trial start under the kernel's audit showed Landlock denied {what}, which its package or root's configuration declares. Arx widened the confinement with exactly that (it stays confined) and started it again ({state})":
        "{unit} no arrancaba confinado: un arranque de prueba bajo la auditoría del núcleo mostró que Landlock negaba {what}, que declaran su paquete o la configuración de root. Arx amplió el confinamiento con eso exactamente (sigue confinado) y lo arrancó otra vez ({state})",
    "an update needed something new; nothing was removed from the confinement":
        "una actualización necesitaba algo nuevo; no se quitó nada del confinamiento",
    "{unit} does not start confined. A trial start under the kernel's audit shows Landlock denied: {what}; neither its package nor root's configuration declares it, so the confinement stays":
        "{unit} no arranca confinado. Un arranque de prueba bajo la auditoría del núcleo muestra que Landlock negó: {what}; ni su paquete ni la configuración de root lo declaran, así que el confinamiento se queda",
    "an intruder with the service's account can make it fail and ask for anything, but not make a package or root's configuration declare it. If it is legitimate:  arx proposals revert landlock:{unit}":
        "un intruso con la cuenta del servicio puede hacer que falle y pedir cualquier cosa, pero no que un paquete o la configuración de root lo declaren. Si es legítimo:  arx proposals revert landlock:{unit}",
    "process and mount namespaces; it was born in the container (its parent's fork, as the kernel reported it), whatever it did afterwards":
        "espacios de procesos y de montaje; nació en el contenedor (el fork de su padre, como lo avisó el núcleo), haga lo que haya hecho después",
    "{exe} (pid {pid}, uid {uid}) marks its connection to {ip}:{port} with Arx's own mark":
        "{exe} (pid {pid}, uid {uid}) marca su conexión con {ip}:{port} con la marca propia de Arx",
    "only Arx's guardian marks its sockets, so that its channels survive its own blocks; anyone else doing it is trying to slip past them":
        "solo el guardián de Arx marca sus sockets, para que sus canales sobrevivan a sus propios bloqueos; que otro lo haga es intentar saltárselos",
    "the kernel dropped {n} packet(s) with Arx's own mark from a socket Arx did not open, inside Arx's service":
        "el núcleo descartó {n} paquete(s) con la marca propia de Arx de un socket que Arx no abrió, dentro del servicio de Arx",
    "waiting until the gate is verified as Arx's own process":
        "esperando a que el gate esté comprobado como proceso propio de Arx",
    "a process outside Arx sets Arx's own socket mark: it gains nothing, but it tried":
        "un proceso fuera de Arx pone la marca de sockets de Arx: no gana nada, pero lo intentó",
    "account {user} keeps more long outbound connections than Arx follows per account ({max}): new ones only take the place of silent ones":
        "la cuenta {user} mantiene más conexiones largas de salida de las que Arx sigue por cuenta ({max}): las nuevas solo ocupan el sitio de las que callan",
    "thousands of live connections can be cover for one that calls home: look at what keeps them open":
        "miles de conexiones vivas pueden tapar una que llama a casa: mira qué las mantiene abiertas",
    "an address nobody looked up by DNS": "una dirección que nadie resolvió por DNS",
    "a connection that stays open": "una conexión que sigue abierta",
    "a destination new for this account": "un destino nuevo para esta cuenta",
    "an address with a bad reputation": "una dirección de mala reputación",
    "a program (or script) that no package installed": "un programa (o script) que no instaló ningún paquete",
    "{exe} (account {user}) received data from {ip}:{port} and, within {s} s, started {shells} ({n} times): {why}":
        "{exe} (cuenta {user}) recibió datos de {ip}:{port} y, en menos de {s} s, arrancó {shells} ({n} veces): {why}",
    "a command that arrives and a shell right after is how an implant works, whatever its rhythm. A remote management agent does the same: if it is yours, arx accept":
        "una orden que llega y una shell al momento es como trabaja un implante, tenga el ritmo que tenga. Un agente de gestión remota hace lo mismo: si es tuyo, arx accept",
    "a command that arrives and a shell right after: a remote management agent does it too, so the account's story decides":
        "una orden que llega y una shell al momento: un agente de gestión remota también lo hace, así que decide la historia de la cuenta",
    "the web server runs code inside its own process ({what}): that code can write lines in its access log as the server does":
        "el servidor web ejecuta código dentro de su propio proceso ({what}): ese código puede escribir líneas en su registro de acceso como el servidor",
    "blocks that come from that log are limited (60 min, never a known login origin, never more requests than the kernel saw from the address). With PHP-FPM (Apache: proxy_fcgi) the code runs in its own process and Arx knows who writes each line. If it stays like this: arx accept":
        "los bloqueos que salen de ese registro van limitados (60 min, nunca un origen de inicio de sesión conocido, nunca más peticiones de las que el núcleo vio de esa dirección). Con PHP-FPM (Apache: proxy_fcgi) el código corre en su propio proceso y Arx sabe quién escribe cada línea. Si se queda así: arx accept",
    # 0.1.2 · estado
    "Arx could not write down what it was about to do (disk full, and /run too): it does not act without a record, "
    "because nothing would undo it":
        "Arx no pudo anotar lo que iba a hacer (disco lleno, y /run también): no actúa sin registro, porque nada lo "
        "desharía",
    " · with nowhere to write it down (disk and /run full): {n} min in the kernel, it expires on its own":
        " · sin dónde anotarlo (disco y /run llenos): {n} min en el kernel, caduca solo",
    "channel to {ip}:{port} cut":
        "canal hacia {ip}:{port} cortado",
    "Arx stopped between doing this and writing it down: it is in the kernel, so it is registered now (arx blocks / "
    "arx undo)":
        "Arx se detuvo entre hacerlo y anotarlo: está en el kernel, así que queda registrado ahora (arx blocks / "
        "arx undo)",
    "Arx stopped between doing this and writing it down and it cannot be checked: kept so that you can undo it (arx "
    "blocks / arx undo)":
        "Arx se detuvo entre hacerlo y anotarlo y no se puede comprobar: se conserva para que puedas deshacerlo (arx "
        "blocks / arx undo)",
    "Arx stopped before doing this: it is not in the system, so its note is removed":
        "Arx se detuvo antes de hacerlo: no está en el sistema, así que se retira su nota",
    "the system clock jumped by {s} s (NTP or a restored virtual machine): Arx moved its time limits by the same "
    "amount, so no block ends early or lasts longer than decided":
        "el reloj del sistema saltó {s} s (NTP o una máquina virtual restaurada): Arx movió sus plazos lo mismo, así "
        "que ningún bloqueo acaba antes ni dura más de lo decidido",
    "the limit was no longer in the kernel":
        "el límite ya no estaba en el kernel",
    "the ufw rule was no longer there":
        "la regla de ufw ya no estaba",
    "something Arx had left in the system without a record was removed ({what}: {who}); if it was needed, Arx will see "
    "the attack again":
        "se quitó algo que Arx había dejado en el sistema sin registro ({what}: {who}); si hacía falta, Arx volverá a "
        "ver el ataque",
    # verificación de 0c8abc4 (pista cuentas): identidad de antes del lanzamiento y systemd sin contestar
    "the only process that passes for the main process of {unit} ({what}) was born before systemd started the unit: it is not taken as Arx":
        "el único proceso que pasa por el principal de {unit} ({what}) nació antes de que systemd arrancara la unidad: no se toma por Arx",
    "only systemd starts Arx's program, from its own unit. Find that process and stop it; look at:  systemctl cat "
    "{unit}":
        "solo systemd lanza el programa de Arx, desde su propia unidad. Busca ese proceso y páralo; mira:  "
        "systemctl cat {unit}",
    "Arx's gate cannot ask systemd about {units}: until it can, it takes no new process as Arx and does not sweep their cgroups":
        "el gate de Arx no puede preguntar a systemd por {units}: hasta que pueda, no toma ningún proceso nuevo por Arx ni barre sus cgroups",
    "systemd not answering on its private socket (/run/systemd/private) for seconds is a systemd in trouble, or someone in the way. Check:  systemctl status":
        "que systemd no conteste en su socket privado (/run/systemd/private) durante segundos es un systemd con problemas, o alguien en medio. Revisa:  systemctl status",
    "the kernel did not let {tool} ({path}, pid {pid}) read {file}, which only Arx's gate reads ({n} time(s))":
        "el núcleo no dejó a {tool} ({path}, pid {pid}) leer {file}, que solo lee el gate de Arx ({n} vez/veces)",
    "{tool} (package {pkg}) walks /var/lib to back it up or scan it, and backups never carry those files (after "
    "restoring on another server, the accounts enrol their codes again). To exclude them:  {line}":
        "{tool} (paquete {pkg}) recorre /var/lib para copiarlo o analizarlo, y las copias nunca llevan esos ficheros (al "
        "restaurar en otro servidor, las cuentas vuelven a dar de alta sus códigos). Para excluirlos:  {line}",
    "{tool} is a program of the package {pkg}. If it walks /var/lib, exclude from it:  {line}":
        "{tool} es un programa del paquete {pkg}. Si recorre /var/lib, exclúyele:  {line}",
    "Or accept it (arx accept): the kernel keeps refusing it and Arx stops telling you while the program and its package "
    "do not change. Until then, a reminder a week. If {tool} is not yours, treat it as an attempt":
        "O acéptalo (arx accept): el núcleo se lo sigue negando y Arx deja de avisar mientras el programa y su paquete no "
        "cambien. Hasta entonces, un recordatorio por semana. Si {tool} no es tuyo, trátalo como un intento",
    "It was {path}, which is not as a signed package installed it. If it is yours, exclude from it:  {line}  · Or accept "
    "it (arx accept): it is told again only if it changes":
        "Fue {path}, que no está como lo instaló un paquete firmado. Si es tuyo, exclúyele:  {line}  · O acéptalo (arx "
        "accept): solo se vuelve a avisar si cambia",
    "only Arx reads the key of what it seals in the TPM":
        "solo Arx lee la llave de lo que sella en el TPM",
    "{path} ({n} time(s), last {at})": "{path} ({n} vez/veces, la última el {at})",
    "refused without an alert, to the programs you accepted: {who}":
        "negado sin aviso, a los programas que aceptaste: {who}",
    "Until it is excluded, a reminder a week: a key of Arx is not accepted for any program. If {tool} is not yours, treat "
    "it as an attempt":
        "Hasta que lo excluyas, un recordatorio por semana: una llave de Arx no se acepta para ningún programa. Si {tool} no "
        "es tuyo, trátalo como un intento",
    "It was {path}, which is not as a signed package installed it. If it is yours, exclude from it:  {line}":
        "Fue {path}, que no está como lo instaló un paquete firmado. Si es tuyo, exclúyele:  {line}",
    "It runs with code of others: {what}": "Corre con código de otros: {what}",
    "The modules it can load from around it ({n}) count as part of it: a change in any of them is told again. If it does "
    "not use them, put it in a directory of its own":
        "Los módulos que puede cargar de su alrededor ({n}) cuentan como parte de él: si cambia alguno, se vuelve a decir. "
        "Si no los usa, ponlo en un directorio para él solo",
    "this kernel does not tell which script each process runs (arx doctor says why), and a command line says whatever its "
    "process wants: it cannot be accepted. If it is yours, exclude from it:  {line}":
        "este núcleo no dice qué guion corre cada proceso (arx doctor dice por qué), y una línea de órdenes dice lo que "
        "quiera su proceso: no se puede aceptar. Si es tuyo, excluye de él:  {line}",
    "only its command line says that it is {path}, and a process writes there whatever it wants. If it is yours, exclude "
    "from it:  {line}":
        "que es {path} solo lo dice su línea de órdenes, y ahí cada proceso escribe lo que quiere. Si es tuyo, excluye de "
        "él:  {line}",
    "  · It was already running when Arx began to note which script each process runs. If it is run by its path, restart it "
    "and accept the next warning":
        "  · Ya estaba en marcha cuando Arx empezó a apuntar qué guion corre cada proceso. Si se lanza por su ruta, reinícialo "
        "y acepta el aviso siguiente",
    "  · To be able to accept it, run it by its path (its first line `#!` and the interpreter, and chmod +x), or from a "
    "script that is run that way: the kernel then says which one it is":
        "  · Para poder aceptarlo, lánzalo por su ruta (su primera línea con `#!` y el intérprete, y chmod +x), o desde un "
        "guion que se lance así: entonces el núcleo dice cuál es",
    "what it runs is not the file this server has at {path}":
        "lo que corre no es el fichero que este servidor tiene en {path}",
    "{n} of the files next to it are bytecode of a Python version Arx does not know: it cannot tell whether Python made them "
    "from their source, so they count as they are, and it is told again when Python writes them again":
        "{n} de los ficheros que tiene al lado son bytecode de una versión de Python que Arx no conoce: no puede decir si los "
        "hizo Python de su fuente, así que cuentan como están, y se vuelve a decir cuando Python los escriba otra vez",
    "Python packages installed with pip in {dir}, after the baseline: {names}":
        "paquetes de Python instalados con pip en {dir} después de sellar la línea base: {names}",
    "Python programs of this server load from there, also the ones of root. What is installed matches what pip wrote down; "
    "whether it is what you asked for, only you know. If it was you, accept it (arx accept)":
        "de ahí cargan los programas de Python de este servidor, también los de root. Lo instalado casa con lo que pip apuntó; "
        "si es lo que pediste, solo lo sabes tú. Si fuiste tú, acéptalo (arx accept)",
    "no package installed it, nor pip as it is now, and every Python program that imports it runs it, also the ones of root. "
    "If it is yours, accept it (arx accept): it is told again only if it changes":
        "no lo instaló un paquete, ni pip tal como está ahora, y lo ejecuta cada programa de Python que lo importe, también los "
        "de root. Si es tuyo, acéptalo (arx accept): solo se vuelve a decir si cambia",
    "Of a package, and not as it installed it: {names}": "De un paquete, y no como lo instaló: {names}",
    "It has the same name as {path}, which is of a package": "Se llama igual que {path}, que es de un paquete",
    "new or changed Python code in {dir}: {names}": "código de Python nuevo o cambiado en {dir}: {names}",
    "saved Python bytecode that is not what its source compiles to: {names}":
        "bytecode de Python guardado que no es lo que sale de compilar su fuente: {names}",
    "Python loads it instead of the source if its date matches. Delete it and Python writes it again; if it comes back, look "
    "for who writes it":
        "Python lo carga en lugar de la fuente si su fecha casa. Bórralo y Python lo escribe otra vez; si vuelve a salir, busca "
        "quién lo escribe",
    "new saved Python bytecode that Arx cannot compare with its source: {names}":
        "nuevo bytecode de Python guardado que Arx no puede comparar con su fuente: {names}",
    "its source did not change, and it is of another version of Python than the one Arx runs on, or too big. Python loads it "
    "instead of the source if its date matches. Delete it and Python writes it again; if it was you, accept it (arx accept)":
        "su fuente no cambió, y es de otra versión de Python que la que usa Arx, o demasiado grande. Python lo carga en lugar "
        "de la fuente si su fecha casa. Bórralo y Python lo escribe otra vez; si fuiste tú, acéptalo (arx accept)",
    "{n} of its compiled files (.pyc) are of another version of Python, and Arx cannot compare them with their source":
        "{n} de sus ficheros compilados (.pyc) son de otra versión de Python, y Arx no puede compararlos con su fuente",
    "Python packages in {dir} that say pip installed them, and Arx did not see it run: {names}":
        "paquetes de Python en {dir} que dicen que los instaló pip, y Arx no lo vio correr: {names}",
    "Arx does not see here with which arguments each Python starts ({why}): only an installer run by its own name (pip, uv) counts as seen":
        "Arx no ve aquí con qué argumentos arranca cada Python ({why}): solo cuenta como visto un instalador ejecutado por su nombre (pip, uv)",
    "not loaded yet":
        "aún sin cargar",
    "they match the list next to them (RECORD), but whoever puts files there can write that list too. Python programs of this "
    "server load from there, also the ones of root. If it was you, accept it (arx accept)":
        "casan con la lista que tienen al lado (RECORD), pero quien ponga ficheros ahí también puede escribir esa lista. De "
        "ahí cargan los programas de Python de este servidor, también los de root. Si fuiste tú, acéptalo (arx accept)",
    "the Pythons that are running load from more directories than Arx compares ({n})":
        "los Python que están corriendo cargan de más directorios de los que Arx compara ({n})",
    "what changes in the rest is not told": "lo que cambie en los demás no se dice",
    "{dir} has more Python files than Arx compares ({n})": "{dir} tiene más ficheros de Python de los que Arx compara ({n})",
    "what changes in it is not told": "lo que cambie en él no se dice",
    "Python code that no package installed was already there, and Arx takes it as normal: {names}":
        "ya había código de Python que no instaló ningún paquete, y Arx lo da por normal: {names}",
    "from now on, Arx tells what changes in the directories Python loads from. Look at them once: if one is not yours, find "
    "out who put it there":
        "desde ahora, Arx dice lo que cambie en los directorios de donde carga Python. Míralos una vez: si alguno no es tuyo, "
        "averigua quién lo puso",
    "What Arx knew about them was gone, and it starts again": "Lo que Arx sabía de ellos ya no estaba, y empieza otra vez",
    "It says it was {path}, and what it can load from around it is not as it was at that moment, or there was no time to "
    "look: Arx cannot say it is the same program":
        "Dice que fue {path}, y lo que puede cargar de su alrededor no está como en ese momento, o no dio tiempo a mirarlo: "
        "Arx no puede decir que sea el mismo programa",
    "It says it was {path}, and around it there are more modules than Arx compares: put it in a directory of its own and "
    "you will be able to accept it":
        "Dice que fue {path}, y a su alrededor hay más módulos de los que Arx compara: ponlo en un directorio para él solo y "
        "podrás aceptarlo",
    "{tool} reads whatever it is told, and nothing says whose copy this is. If it is yours, exclude the files from it:  "
    "{line}  · Run from a script of yours, the script is what Arx recognises (and what you can accept)":
        "{tool} lee lo que se le diga, y nada dice de quién es esta copia. Si es tuya, excluye los ficheros:  {line}  · "
        "Lanzado desde un guion tuyo, lo que Arx reconoce (y lo que puedes aceptar) es el guion",
    "The device {name} ({id}) of arx remote came in for the first time from the network {net} (address {ip}, {at} UTC). If "
    "you do not recognise it, remove it on the server:  sudo arx remote remove {id}":
        "El equipo {name} ({id}) de arx remote entró por primera vez desde la red {net} (dirección {ip}, {at} UTC). Si no lo "
        "reconoces, retíralo en el servidor:  sudo arx remote remove {id}",
    "⚠ gate: the kernel does not tell who opens the files only the gate reads ({e})":
        "⚠ gate: el núcleo no dice quién abre los ficheros que solo lee el gate ({e})",
    "this kernel's BTF lacks what telling who opens a file needs":
        "al BTF de este núcleo le falta lo necesario para decir quién abre un fichero",
    "this kernel's BTF lacks the fields that tell who did it":
        "al BTF de este núcleo le faltan los campos que dicen quién lo hizo",
    "only Arx's gate reads the secrets of the accounts' codes":
        "solo el gate de Arx lee los secretos de los códigos de las cuentas",
    # verificación de 0c8abc4, punto 2: el conjunto fijado de los secretos
    "Arx's gate is down and the secrets of the accounts' codes ({path}) are on disk: {state}":
        "el gate de Arx está parado y los secretos de los códigos de las cuentas ({path}) están en el disco: {state}",
    "the kernel still refuses them to everyone (pinned)":
        "el núcleo se los sigue negando a todos (fijado)",
    "the view cannot be checked without crossing mounts":
        "la vista no se puede comprobar sin cruzar montajes",
    "what Arx's gate sees under /sys/fs/cgroup is not the cgroup tree it opened ({what}): it keeps protecting what it "
    "protected before":
        "lo que el gate de Arx ve en /sys/fs/cgroup no es el árbol de cgroups que abrió ({what}): sigue protegiendo lo "
        "que protegía",
    "something mounted over the cgroup tree, or the directory of a running Arx unit is not there. Look at:  findmnt -R "
    "/sys/fs/cgroup":
        "algo montado encima del árbol de cgroups, o falta el directorio de una unidad de Arx en marcha. Mira:  "
        "findmnt -R /sys/fs/cgroup",
    "nothing guards them in the kernel now":
        "el núcleo no los guarda ahora",
    "only the gate holds those secrets. If nobody stopped it on purpose, start it and look at:  journalctl -u "
    "arx-gate":
        "solo el gate guarda esos secretos. Si nadie lo paró a propósito, arráncalo y mira:  journalctl -u arx-gate",
    "Arx's gate cannot read the secrets of the accounts' codes: the kernel keeps them for the gate that was running before, and the guardian could not hand them over ({why})":
        "el gate de Arx no puede leer los secretos de los códigos de las cuentas: el núcleo los guarda para el gate que corría antes, y el guardián no pudo pasárselos ({why})",
    "while this lasts nobody can use an Arx account's code. It happens when the gate came back while the guardian was not there to vouch for it (stopped, failed or killed), or when the gate may carry foreign code. Way out: restart the server (keeps every code), or each account makes its code again with its 12 words:  sudo arx account recover <name>  (the codes of the others are then left behind)":
        "mientras dure, nadie puede usar el código de una cuenta de Arx. Pasa cuando el gate volvió sin el guardián allí para responder por él (parado, caído o muerto), o cuando el gate puede llevar código ajeno. Salida: reiniciar el servidor (conserva todos los códigos), o que cada cuenta rehaga su código con sus 12 palabras:  sudo arx account recover <nombre>  (los códigos de las demás se quedan atrás)",
    "Arx's gate cannot open the secrets of the accounts' codes: the TPM does not open the key they are encrypted with (no TPM support, the TPM not ready yet, or another machine); nothing is overwritten":
        "el gate de Arx no puede abrir los secretos de los códigos de las cuentas: el TPM no abre la llave con que van cifrados (sin soporte de TPM, el TPM aún no listo, u otra máquina); no se sobrescribe nada",
    "while this lasts nobody can use an Arx account's code. If the TPM is back, restart the gate:  sudo systemctl restart arx-gate. If it is not coming back, each account makes its code again with its 12 words:  sudo arx account recover <name>":
        "mientras dure, nadie puede usar el código de una cuenta de Arx. Si el TPM vuelve, reinicia el gate:  sudo systemctl restart arx-gate. Si no va a volver, cada cuenta rehace su código con sus 12 palabras:  sudo arx account recover <nombre>",
    "remove or unmount what keeps those secrets guarded in the kernel":
        "quitar o desmontar lo que guarda esos secretos en el núcleo",
    "write into the kernel maps that guard those secrets":
        "escribir en los mapas del núcleo que guardan esos secretos",
    "only Arx's gate and guardian touch what guards those secrets":
        "solo el gate y el guardián de Arx tocan lo que guarda esos secretos",
    "in the set that guards the secrets of the Arx accounts' codes ({set}), what was pinned as {pins} was not Arx's program: someone replaced it. The gate put Arx's back":
        "en el conjunto que guarda los secretos de los códigos de las cuentas de Arx ({set}), lo fijado como {pins} no era el programa de Arx: alguien lo sustituyó. El gate volvió a poner el de Arx",
    "⚠ gate: it could not put Arx's programs back on the set that guards the secrets ({why}); it tries again later":
        "⚠ gate: no pudo volver a poner los programas de Arx en el conjunto que guarda los secretos ({why}); lo vuelve a intentar más tarde",
    "the file with the secrets of the accounts' codes ({path}) was removed behind the gate's back: the gate wrote it again from what it holds":
        "el fichero de los secretos de los códigos de las cuentas ({path}) se borró a espaldas del gate: el gate lo volvió a escribir con lo que tiene",
    "the file with the secrets of the accounts' codes ({path}) was replaced behind the gate's back: the gate wrote it again from what it holds":
        "el fichero de los secretos de los códigos de las cuentas ({path}) se sustituyó a espaldas del gate: el gate lo volvió a escribir con lo que tiene",
    "only the gate writes that file; backups do not carry those secrets":
        "solo el gate escribe ese fichero; las copias no llevan esos secretos",
    # verificación de 0c8abc4: bajar de versión sin perder los secretos de los códigos
    "Arx's gate handed the secrets of the accounts' codes ({n}) back to /etc/arx/secrets.json for the permit of {a} to go back to Arx {to}":
        "el gate de Arx devolvió los secretos de los códigos de las cuentas ({n}) a /etc/arx/secrets.json por el permiso de {a} para volver a Arx {to}",
    "that version reads them only from there. If nobody goes back to that version, the guardian takes them out again when the permit ends":
        "esa versión solo los lee de ahí. Si nadie vuelve a esa versión, el guardián los vuelve a quitar cuando acaba el permiso",
    " The secrets of the accounts' codes ({n}) are back in /etc/arx/secrets.json for that version.":
        " Los secretos de los códigos de las cuentas ({n}) vuelven a estar en /etc/arx/secrets.json para esa versión.",
    # 0.1.2 · canarios
    'canary echo key on disk in clear although this machine has a TPM':
        'llave del eco de los canarios en claro en disco aunque esta máquina tiene TPM',
    'a copy of /var/lib/arx would carry it: seal it with the TPM by rotating with a new key:  sudo arx canaries rotate --new-key':
        'una copia de /var/lib/arx se la llevaría: séllala con el TPM rotando con llave nueva:  sudo arx canaries rotate --new-key',
    'no rotation: this reader was seen before ({when} UTC); if it is your backup, exclude canary.keys from it, or mark it:  sudo arx canaries known-reader {exe}':
        'sin rotar: este lector ya se vio antes ({when} UTC); si es tu respaldo, excluye de él canary.keys, o márcalo:  sudo arx canaries known-reader {exe}',
    '✓ reads of the canary key by {v} will not alert (exclude canary.keys from its backups anyway)':
        '✓ las lecturas de la llave de los canarios por {v} no avisarán (excluye igualmente canary.keys de sus respaldos)',
    'a program of yours (a backup) that reads the canary key: no alert (account)':
        'un programa tuyo (un respaldo) que lee la llave de los canarios: sin aviso (cuenta)',
    "Give the program's full path:  sudo arx canaries known-reader /usr/bin/restic":
        'Da la ruta completa del programa:  sudo arx canaries known-reader /usr/bin/restic',
    "Arx's canary registry was read by {who}":
        'el registro de los canarios de Arx lo leyó {who}',
    '  key            {m}':
        '  llave          {m}',
    'the echo baits were rotated with a new key on their own':
        'los cebos con eco se rotaron solos con llave nueva',
    'canary checked from a source you trust: {path} · {where}':
        'canario comprobado desde un origen de tu confianza: {path} · {where}',
    "no rotation: the key is sealed with this machine's TPM":
        'sin rotar: la llave está sellada con el TPM de esta máquina',
    'the canary key was read by {who}':
        'la llave de los canarios la leyó {who}',
    'whoever reads it knows which files are baits and can compute their tokens; a backup of /var/lib/arx copies it too (exclude canary.keys from backups). {action}':
        'quien la lee sabe qué ficheros son cebos y puede calcular sus tokens; un respaldo de /var/lib/arx también la copia (excluye canary.keys de los respaldos). {action}',
    'it came from this server itself, right after a read seen here: the local alert says who':
        'vino de este mismo servidor, justo después de una lectura vista aquí: el aviso local dice quién',
    "it came from this server itself and no read was seen here: an intruder already inside, or a tool of yours "
    "that copied the file; check who runs secret scanners or backups here":
        "vino de este mismo servidor y aquí no se vio ninguna lectura: un intruso ya dentro, o una herramienta "
        "tuya que copió el fichero; mira quién ejecuta escáneres de secretos o respaldos aquí",
    'it came from a source you marked as yours (arx canaries trust): a scanner of your backups or repositories':
        'vino de un origen que marcaste como tuyo (arx canaries trust): un escáner de tus respaldos o repositorios',
    'no rotation: it was already rotated less than a week ago':
        'sin rotar: ya se rotó hace menos de una semana',
    'the read was denied':
        'la lectura se denegó',
    'canary echo channel stale for {h} h':
        'canal de los ecos de canarios parado desde hace {h} h',
    'no fresh signed echo channel since {when} UTC: a use of a bait would not reach this server (relay or authority down, a network filter, or someone holding the channel back). Check:  sudo arx canaries echo':
        'sin un canal de ecos firmado y fresco desde el {when} UTC: el uso de un cebo no llegaría a este servidor (relevo o autoridad caídos, un filtro de red, o alguien reteniendo el canal). Míralo:  sudo arx canaries echo',
    'canary echo key missing or changed: {n} bait(s) cannot open their echo':
        'falta o cambió la llave del eco de los canarios: {n} cebo(s) no pueden abrir su eco',
    "canary.keys was deleted, replaced or no longer opens on this machine, or echoes arrive that it cannot open: "
    "plant new baits and their use is reported again. If you did not do it, someone with root touched Arx's state:  "
    "sudo arx canaries rotate --new-key":
        'canary.keys se borró, se cambió o ya no abre en esta máquina, o llegan ecos que no puede abrir: planta cebos '
        'nuevos y su uso vuelve a avisarse. Si no fuiste tú, alguien con root tocó el estado de Arx:  '
        'sudo arx canaries rotate --new-key',
    'relay flooded: {n} use(s) of {path} were not recorded':
        'relevo inundado: {n} uso(s) de {path} no se guardaron',
    "the first uses of a bait always arrive; these came after them, while someone was flooding the relay's limits. The bait is in use: treat it as an intrusion":
        'los primeros usos de un cebo llegan siempre; estos vinieron después, mientras alguien inundaba los topes del relevo. El cebo está en uso: trátalo como una intrusión',
    "someone registered this bait with another key: that needs the bait's secret, which only this server's state holds, so the state left this server. Rotate with a new key:  sudo arx canaries rotate --new-key":
        'alguien registró este cebo con otra llave: eso exige el secreto del cebo, que solo está en el estado de este servidor, así que el estado salió de aquí. Rota con llave nueva:  sudo arx canaries rotate --new-key',
    'a secret scanner checked a copy of the file from outside: an intruder validating stolen credentials (it is how most are caught). If it is a scanner of yours, mark its source:  sudo arx canaries trust <AS number or network>':
        'un escáner de secretos comprobó desde fuera una copia del fichero: un intruso validando credenciales robadas (así se caza a la mayoría). Si es un escáner tuyo, marca su origen:  sudo arx canaries trust <número de AS o red>',
    "sealed with this machine's TPM":
        'sellada con el TPM de esta máquina',
    'on disk (root only); no TPM here':
        'en disco (solo root); aquí no hay TPM',
    '✓ echoes from {v} will be medium, not critical (a scanner of yours)':
        '✓ los ecos desde {v} serán medios, no críticos (un escáner tuyo)',
    'also a new key (if the state may have been read); the old baits keep listening':
        'también llave nueva (si pudieron leer el estado); los cebos viejos siguen escuchando',
    'a source of yours (a secret scanner): its echoes are medium (account)':
        'un origen tuyo (un escáner de secretos): sus ecos son medios (cuenta)',
    'Not an AS number (AS123) or a network (203.0.113.0/24): {v}':
        'No es un número de AS (AS123) ni una red (203.0.113.0/24): {v}',
    'a DNS resolver (via Cloudflare {colo})':
        'un resolver DNS (por Cloudflare {colo})',
    'an unknown network':
        'una red desconocida',
    'read on {when} UTC':
        'leído el {when} UTC',
    'times or permissions changed on {when} UTC':
        'fechas o permisos cambiados el {when} UTC',
    'modified on {when} UTC':
        'modificado el {when} UTC',
    'deleted on {when} UTC':
        'borrado el {when} UTC',
    'used {n} time(s) from {where} between {first} and {last} UTC, with {client}{ua}':
        'usado {n} vez/veces desde {where} entre el {first} y el {last} UTC, con {client}{ua}',
    'canary used from this server: {path}':
        'canario usado desde este mismo servidor: {path}',
    '▸ canary echo  {v}':
        '▸ eco de los canarios  {v}',
    '  zone           {z}':
        '  zona           {z}',
    '  echo baits     {n} live · {p} waiting for registration · {r} rotated still listening':
        '  cebos con eco  {n} vivos · {p} esperando registro · {r} rotados que siguen escuchando',
    '  echoes (30 d)  {n}':
        '  ecos (30 d)    {n}',
    'seen here before: {events}':
        'visto aquí antes: {events}',
    "no access to it was seen here: the file may have left in a copy of the disk or a backup; check Arx's log (arx "
    "log verify)":
        "aquí no se vio ningún acceso: el fichero pudo salir en una copia del disco o en un respaldo; revisa el "
        "registro de Arx (arx log verify)",
    'canary checked by a secret scanner: {path} · {where}':
        'canario comprobado por un escáner de secretos: {path} · {where}',
    'that address has a connection open to this server right now ({links}): if it is not yours, cut it:  sudo arx block {ip}':
        'esa dirección tiene ahora mismo una conexión abierta con este servidor ({links}): si no es tuya, córtala:  sudo arx block {ip}',
    'it is a bait already rotated: it was copied before the rotation':
        'es un cebo ya rotado: se copió antes de rotarlo',
    'change the real credentials of that account and find how the file left; then:  sudo arx canaries rotate':
        'cambia las credenciales reales de esa cuenta y averigua cómo salió el fichero; después:  sudo arx canaries rotate',
    '  last check     {when} UTC · channel serial {serial}':
        '  última vuelta  {when} UTC · serial del canal {serial}',
    'canary echo taken over: {path}':
        'eco de canario tomado por otro: {path}',
    'canary name resolved: {path}':
        'nombre del canario resuelto: {path}',
    'canary used from outside: {path} · {where}':
        'canario usado desde fuera: {path} · {where}',
    'canary echo channel rejected: {why}':
        'canal de los ecos de canarios rechazado: {why}',
    'only its name was resolved (a scanner checking it, or someone about to connect)':
        'solo se resolvió su nombre (un escáner que lo comprueba, o alguien a punto de conectar)',
    'someone used credentials taken from this server, from their own machine':
        'alguien usó credenciales sacadas de este servidor, desde su propia máquina',
    'off (canaries.echo)':
        'apagado (canaries.echo)',
    'not published yet: echo baits wait for it':
        'aún sin publicar: los cebos con eco la esperan',
    'canary echo: {n} new use(s) of bait credentials':
        'eco de canarios: {n} uso(s) nuevo(s) de credenciales cebo',
    '✓ {n} echo bait(s) rotated ({k} left as they were: changed or missing)':
        '✓ {n} cebo(s) con eco rotado(s) ({k} se quedan como estaban: cambiados o desaparecidos)',
    '  {n} bait(s) with external echo wait for the echo channel; the guard plants them when it confirms their registration':
        '  {n} cebo(s) con eco externo esperan al canal de los ecos; el guardián los planta cuando confirme su registro',
    '  · external echo':
        '  · eco externo',
    'This needs root:  sudo arx canaries {a}':
        'Esto necesita root:  sudo arx canaries {a}',
    'external echo: check now and show what arrived':
        'eco externo: mirar ahora y mostrar lo que llegó',
    'replace the echo baits with new tokens (the old ones keep listening)':
        'cambiar los cebos con eco por otros con token nuevo (los viejos siguen escuchando)',
    "log and alert outside the host, with the bait's story":
        'registrar y avisar fuera del host, con la historia del cebo',
    'credentials taken from this server were used elsewhere: change the real ones of that account; blocking the address is your call (it may be yours testing the bait)':
        'se usaron en otro sitio credenciales sacadas de este servidor: cambia las reales de esa cuenta; bloquear la dirección lo decides tú (puede ser la tuya probando el cebo)',
    ' by {who}':
        ' por {who}',
    "only this server's state knows the bait's secret: the state left this server":
        'solo el estado de este servidor conoce el secreto del cebo: el estado salió de este servidor',
    'without a fresh signed channel, a use of a bait would not reach this server':
        'sin un canal firmado y fresco, el uso de un cebo no llegaría a este servidor',
    "without its key, a bait's echo cannot be opened: plant new ones with a new key":
        'sin su llave, el eco de un cebo no se puede abrir: planta otros con llave nueva',
    'the bait is in use: someone flooded the relay after its first uses':
        'el cebo está en uso: alguien inundó el relevo después de sus primeros usos',
    'log and alert; with the key on disk, rotate the echo baits with a new key':
        'registrar y avisar; con la llave en disco, rotar los cebos con eco con llave nueva',
    'whoever read it knows which files are baits':
        'quien lo leyó sabe qué ficheros son cebos',
    # verificación final (X1-X5)
    'echo bait {id} ({kind})':
        'cebo con eco {id} ({kind})',
    'could not rotate the canary echo key: no new key could be sealed':
        'no se pudo rotar la llave del eco de los canarios: no se pudo sellar una llave nueva',
    'the baits keep the key they had (if it was read, whoever read it can still compute their tokens). Check the TPM and try again:  sudo arx canaries rotate --new-key':
        'los cebos siguen con la llave que tenían (si se leyó, quien la leyó aún puede calcular sus tokens). Revisa el TPM y vuelve a probar:  sudo arx canaries rotate --new-key',
    'no new key could be sealed: the baits were rotated with the key that was read':
        'ninguna llave nueva se pudo sellar: los cebos se rotaron con la llave que se leyó',
    '  ⚠ no new key could be sealed: the baits were rotated with the key they had':
        '  ⚠ ninguna llave nueva se pudo sellar: los cebos se rotaron con la llave que tenían',
    "arx: the guard's answer could not be opened":
        'arx: la respuesta del guardián no se pudo abrir',
    'arx: the request to the guard was lost':
        'arx: la petición al guardián se perdió',
    'arx: the guard took the request but did not answer in time':
        'arx: el guardián recogió la petición pero no respondió a tiempo',
    '{bait} planted on {when}':
        '{bait} plantado el {when}',
    "{tree} is not taken as a valuable tree: it is a system directory":
        "{tree} no se toma como árbol valioso: es un directorio del sistema",
    "packages, logs and caches are deleted and renamed by their owners all the time; name the data folders instead":
        "paquetes, registros y cachés los borran y renombran sus dueños a todas horas; nombra las carpetas de datos",
    # 0.1.2 · lim-varios · ronda 3
    "what Arx had covered on a read-only filesystem is no longer covered and could not be covered again ({why}): review it":
        "lo que Arx había tapado en un sistema de ficheros de solo lectura ya no está tapado y no se pudo volver a tapar ({why}): revísalo",
    "it is no longer the same file":
        "ya no es el mismo fichero",
    "the mount failed":
        "el montaje falló",
    # 0.1.2 · el DNS desde el arranque (arx-dnsearly)
    "⚠ DNS watch: someone tried to stop it without an Arx account; it keeps listening":
        "⚠ vigía de DNS: alguien intentó pararlo sin una cuenta de Arx; sigue escuchando",
    "The DNS watch needs Linux (NFLOG).":
        "El vigía de DNS necesita Linux (NFLOG).",
    "⚠ DNS watch: the kernel barrier against new processes is not in place ({why})":
        "⚠ vigía de DNS: la barrera del núcleo contra procesos nuevos no está puesta ({why})",
    "DNS watch: {state}":
        "vigía de DNS: {state}",
    "someone tried to stop Arx's DNS watch without an Arx account ({n} time(s)): it keeps listening":
        "alguien intentó parar el vigía de DNS de Arx sin una cuenta de Arx ({n} vez/veces): sigue escuchando",
    "stopping what Arx watches is what an intruder does first; to stop it on purpose: arx protect unlock (with an account)":
        "parar lo que vigila Arx es lo primero que hace un intruso; para pararlo a propósito: arx protect unlock (con una cuenta)",
    "DNS watch: new Arx code installed; restarting while the guard watches DNS":
        "vigía de DNS: hay código nuevo de Arx instalado; se reinicia mientras el guardián mira el DNS",
    "Arx's DNS watch ({unit}) has not written anything for {age}":
        "el vigía de DNS de Arx ({unit}) no ha escrito nada en {age}",
    "it is what lets Arx judge a connection opened at boot with the DNS answers of that moment":
        "es lo que deja a Arx juzgar una conexión abierta al arrancar con las respuestas DNS de ese momento",
    "listening":
        "escuchando",
    "waiting for its rule in the inet arx table":
        "esperando su regla en la tabla inet arx",
    "this boot":
        "este arranque",
    "{n} DNS answer(s) since it started":
        "{n} respuesta(s) DNS desde que arrancó",
    "the DNS watch from boot runs as a systemd service, and this host has no systemd":
        "el vigía de DNS desde el arranque corre como servicio de systemd, y este host no tiene systemd",
    "run Arx as a systemd service:  arx service install":
        "corre Arx como servicio de systemd:  arx service install",
    "the 24/7 service is not installed":
        "el servicio 24/7 no está instalado",
    "the DNS watch from boot is not installed":
        "el vigía de DNS desde el arranque no está instalado",
    "could not ask systemd about {unit}":
        "no se pudo preguntar a systemd por {unit}",
    "{unit} is {state}":
        "{unit} está {state}",
    "sudo systemctl start arx-dnsearly  ·  if it does not stay up:  journalctl -u arx-dnsearly -n 50":
        "sudo systemctl start arx-dnsearly  ·  si no se mantiene:  journalctl -u arx-dnsearly -n 50",
    "the DNS watch has not written what it sees for {age}":
        "el vigía de DNS no ha escrito lo que ve en {age}",
    "the DNS watch is not listening yet (NFLOG group {g}: {error})":
        "el vigía de DNS aún no escucha (grupo NFLOG {g}: {error})",
    "another program may hold that NFLOG group (ulogd?):  sudo ss -A netlink":
        "puede que otro programa tenga ese grupo NFLOG (¿ulogd?):  sudo ss -A netlink",
    "the rule of the DNS watch is not in the inet arx table":
        "la regla del vigía de DNS no está en la tabla inet arx",
    "the guard puts it back within a minute; if it does not:  journalctl -u arx -n 50":
        "el guardián la vuelve a poner en menos de un minuto; si no:  journalctl -u arx -n 50",
    "since {age} after boot":
        "desde {age} después del arranque",
    "from the next boot on it starts before the network":
        "desde el próximo arranque empieza antes que la red",
    "it started when this boot already had network":
        "empezó cuando este arranque ya tenía red",
    "⚠ {label}: {where} tried to run {what}; it never runs processes":
        "⚠ {label}: {where} intentó ejecutar {what}; nunca lanza procesos",
    "it still runs the code from before the update ({age})":
        "sigue con el código de antes de la actualización ({age})",
    "it moves to the new code by itself when the guard watches DNS (at most in 15 min):  systemctl status arx":
        "pasa al código nuevo él solo cuando el guardián mira el DNS (como mucho en 15 min):  systemctl status arx",
    "the unit of Arx's DNS watch is missing ({path}): Arx installed it":
        "falta la unidad del vigía de DNS de Arx ({path}): Arx la había instalado",
    "without it the DNS watch does not start at the next boot; to put it back:  sudo arx service refresh-maintenance":
        "sin ella el vigía de DNS no arranca en el próximo arranque; para volver a ponerla:  sudo arx service "
        "refresh-maintenance",
    "a shutdown started and was cancelled: Arx is back ({units})":
        "un apagado empezó y se canceló: Arx ha vuelto ({units})",
    "a shutdown was cancelled and part of Arx is not back: {missing}":
        "un apagado se canceló y parte de Arx no ha vuelto: {missing}",
    "Arx tried to start it again for 5 min; to start it by hand:  sudo systemctl start {units}":
        "Arx intentó arrancarlo durante 5 min; para arrancarlo a mano:  sudo systemctl start {units}",
    "a shutdown that is cancelled halfway is unusual: if it was not you, look at who started it":
        "un apagado que se cancela a medias no es lo normal: si no fuiste tú, mira quién lo empezó",
    "a shutdown has been going on for more than 5 min without finishing; Arx is back on guard meanwhile":
        "un apagado lleva más de 5 min sin terminar; Arx vuelve a vigilar mientras tanto",
    "a shutdown has been going on for more than 5 min without finishing":
        "un apagado lleva más de 5 min sin terminar",
    "while a shutdown is pending, the services it stopped stay stopped: if it was not you, look at who started it and which unit has not stopped yet":
        "mientras un apagado no termina, lo que ya paró sigue parado: si no fuiste tú, mira quién lo empezó y qué unidad "
        "no se ha parado todavía",
    "what answers on systemd's private socket (/run/systemd/private) is not systemd: Arx does not take its answers":
        "lo que contesta en el socket privado de systemd (/run/systemd/private) no es systemd: Arx no da por buenas sus "
        "respuestas",
    "systemd's answers decide when Arx lets itself be stopped; nobody legitimate puts something else in its place":
        "lo que contesta systemd decide cuándo se deja parar Arx; nadie legítimo pone otra cosa en su lugar",
    "during a shutdown, Arx's gate set aside {kept} event(s), written in order when its disk came back, and {n} more summed up in this count":
        "durante un apagado, el gate de Arx apartó {kept} evento(s), escritos en orden al volver su disco, y {n} más "
        "sumados en esta cuenta",
    "that many events while a shutdown is pending is unusual: look at what was running on the server then":
        "tantos eventos mientras un apagado no termina no es lo normal: mira qué se ejecutaba entonces en el servidor",
    "Arx's gate: {paths} is not the directory of this boot (it was unmounted and has not come back); Arx writes nothing in its place and keeps what it would write in memory and in /run until it is mounted again":
        "gate de Arx: {paths} no es el directorio de este arranque (se desmontó y no ha vuelto); Arx no escribe nada en "
        "su lugar y guarda lo que escribiría en memoria y en /run hasta que vuelva a montarse",
    "after a cancelled shutdown, {paths} took more than {s} s to be mounted again; meanwhile Arx's gate wrote nothing in its place and kept what it had to write, now written in order":
        "tras un apagado cancelado, {paths} tardó más de {s} s en volver a montarse; mientras, el gate de Arx no "
        "escribió nada en su lugar y guardó lo que tenía que escribir, ya escrito en orden",
    "a shutdown cancelled after unmounting leaves the empty directory of the root disk in place of Arx's: if it was not you, look at who started and cancelled it":
        "un apagado cancelado después de desmontar deja el directorio vacío del disco raíz en lugar del de Arx: si no "
        "fuiste tú, mira quién lo empezó y lo canceló",
    "{path}, where Arx writes, was deleted while Arx was running: Arx created it again and goes on":
        "{path}, donde escribe Arx, se borró con Arx en marcha: Arx lo volvió a crear y sigue",
    "nothing legitimate deletes Arx's directories while it runs: look at who did it":
        "nada legítimo borra los directorios de Arx mientras está en marcha: mira quién lo hizo",
    "{path}, where Arx writes, was replaced by another directory while Arx was running; Arx goes on writing there":
        "{path}, donde escribe Arx, se sustituyó por otro directorio con Arx en marcha; Arx sigue escribiendo ahí",
    "nothing legitimate swaps Arx's directories while it runs (restoring a copy is done with Arx stopped): look at who did it and what is missing from the one before":
        "nada legítimo cambia los directorios de Arx mientras está en marcha (una copia se restaura con Arx parado): "
        "mira quién lo hizo y qué falta del de antes",
    "Arx's gate: {path} was deleted while it ran; it starts again":
        "gate de Arx: {path} se borró con el gate en marcha; vuelve a arrancar",
    "{path} was deleted while Arx's gate ran; the gate started again":
        "{path} se borró con el gate de Arx en marcha; el gate volvió a arrancar",
    "there is something mounted over {paths} (another filesystem, another directory of the same one, or something "
    "mounted inside it), where Arx keeps its state: it was not expected, and Arx neither takes it nor reads or writes "
    "in it; it goes on with its own directory":
        "hay algo montado sobre {paths} (otro sistema de ficheros, otro directorio del mismo, o algo montado dentro), "
        "donde Arx guarda su estado: no se esperaba, y Arx no lo toma ni lee ni escribe en él; sigue con su propio "
        "directorio",
    "nothing legitimate mounts something over Arx's directories while it runs: look at who mounted it and what is in it":
        "nada legítimo monta algo sobre los directorios de Arx mientras está en marcha: mira quién lo montó y qué hay "
        "en él",
    "{paths} is not mounted yet: the guard puts containment back in the kernel when it starts":
        "{paths} aún no está montado: el guardián repone lo contenido en el núcleo cuando arranque",
    "Arx's gate: {path} was mounted again after it started; it starts again to see it":
        "Gate de Arx: {path} se volvió a montar después de que arrancara; vuelve a arrancar para verlo",
    "DNS watch: the mount of its directory arrived after it started; starting again to see it":
        "Vigía del DNS: el montaje de su directorio llegó después de que arrancara; vuelve a arrancar para verlo",
    "DNS watch: its directory is not mounted yet; starting again to see it when it is back":
        "vigía de DNS: su directorio aún no está montado; vuelve a arrancar para verlo cuando vuelva",
    "a shutdown is in progress: Arx's gate takes codes again when it ends or is cancelled":
        "hay un apagado en curso: el gate de Arx vuelve a tomar códigos cuando termine o se cancele",
    "⚠ Self-protection is in the configuration, but Arx's gate does not answer, so nothing says it is in force: {fix}":
        "⚠ La autoprotección está en la configuración, pero el gate de Arx no contesta, así que nada dice que esté "
        "puesta: {fix}",
    "⚠ Self-protection is in the configuration on disk, but Arx's gate keeps the one an account vouched, where it is "
    "off: vouch it with an account:  sudo arx protect adopt":
        "⚠ La autoprotección está en la configuración del disco, pero el gate de Arx mantiene la que avaló una cuenta, "
        "donde está apagada: aválala con una cuenta:  sudo arx protect adopt",
    "⚠ Self-protection is in the configuration, but Arx's gate did not put it in the kernel ({why}): look at  sudo arx "
    "protect status  and  journalctl -u arx-gate":
        "⚠ La autoprotección está en la configuración, pero el gate de Arx no la puso en el núcleo ({why}): mira  sudo "
        "arx protect status  y  journalctl -u arx-gate",
    "⚠ Self-protection is on, but Arx's gate is still taking the accounts and the secrets of their codes ({state}): "
    "run  sudo arx protect status  in a moment":
        "⚠ La autoprotección está puesta, pero el gate de Arx aún está tomando las cuentas y los secretos de sus códigos "
        "({state}): ejecuta  sudo arx protect status  en un momento",
    "Arx's gate still does not have the code secret of {name} after {s} s ({why}): its codes do not work":
        "el gate de Arx sigue sin el secreto del código de {name} tras {s} s ({why}): sus códigos no valen",
    "something keeps the gate from taking the secrets of the accounts' codes: look at  sudo arx protect status  and  "
    "journalctl -u arx-gate":
        "algo impide al gate tomar los secretos de los códigos de las cuentas: mira  sudo arx protect status  y  "
        "journalctl -u arx-gate",
    "The Arx command to change it (with an account for what asks for one): {cmds}":
        "La orden de Arx para cambiarlo (con una cuenta lo que la pide): {cmds}",
    "Arx's gate does not have the code secret of {name} and something keeps it from taking it: nothing was counted "
    "against the account. Look at  sudo arx protect status  and  journalctl -u arx-gate":
        "el gate de Arx no tiene el secreto del código de {name} y algo le impide tomarlo: no se contó nada contra la "
        "cuenta. Mira  sudo arx protect status  y  journalctl -u arx-gate",
    "the code secret of {name} is not here (Arx's gate keeps it and it does not answer): {fix}  ·  if it is lost:  "
    "sudo arx account recover {name}":
        "el secreto del código de {name} no está aquí (lo guarda el gate de Arx, que no contesta): {fix}  ·  si se "
        "perdió:  sudo arx account recover {name}",
    "  waiting for Arx's gate to put it in force…":
        "  esperando a que el gate de Arx la ponga…",
    "⛔ This needs an Arx account and there is none yet: create it first:  sudo arx setup":
        "⛔ Esto pide una cuenta de Arx y aún no hay ninguna: créala antes:  sudo arx setup",
    "Arx's gate does not have the code of {name} yet (it is still taking the accounts' secrets): nothing was counted "
    "against the account; try again in a few seconds. If it lasts:  sudo arx protect status":
        "el gate de Arx aún no tiene el código de {name} (todavía está tomando los secretos de las cuentas): no se contó "
        "nada contra la cuenta; prueba otra vez en unos segundos. Si sigue:  sudo arx protect status",
    "Arx's state directory is not mounted: Arx's gate takes codes again as soon as it is mounted (for example:  sudo mount -a)":
        "el directorio de estado de Arx no está montado: el gate de Arx vuelve a tomar códigos en cuanto se monte (por "
        "ejemplo:  sudo mount -a)",
    "Arx's gate: waiting for {paths} to be mounted again before reading its state":
        "gate de Arx: espera a que {paths} vuelva a montarse antes de leer su estado",
    "{paths} is not the directory of this boot: it was unmounted and has not come back. Arx writes nothing in its place and keeps what it would write in memory and in /run until it is mounted again":
        "{paths} no es el directorio de este arranque: se desmontó y no ha vuelto. Arx no escribe nada en su lugar y "
        "guarda lo que escribiría en memoria y en /run hasta que vuelva a montarse",
    "a shutdown cancelled after unmounting leaves the empty directory of the root disk in place of Arx's; mount it again (for example:  sudo mount -a) and Arx writes everything in order":
        "un apagado cancelado después de desmontar deja el directorio vacío del disco raíz en lugar del de Arx; vuelve "
        "a montarlo (por ejemplo:  sudo mount -a) y Arx lo escribe todo en orden",
    "DNS watch: stopping ({why})":
        "vigía de DNS: se para ({why})",
    "watch the DNS answers this host receives, from boot (systemd runs it)":
        "vigilar las respuestas DNS que recibe este host, desde el arranque (lo lanza systemd)",
    # verificación de c0dbcc0
    "the account {a} made its code again with its 12 words; Arx's gate left behind the code secrets it could not open and starts a new file. Accounts that must make theirs again: {lost}":
        "la cuenta {a} rehízo su código con sus 12 palabras; el gate de Arx dejó atrás los secretos de los códigos que no podía abrir y empieza un fichero nuevo. Cuentas que deben rehacer el suyo: {lost}",
    "each of them:  sudo arx account recover <name>  (with its 12 words). If it was not {a}, someone has their words":
        "cada una:  sudo arx account recover <nombre>  (con sus 12 palabras). Si no fue {a}, alguien tiene sus palabras",
    "  code secrets   the TPM does not open their key: nothing is overwritten and no account code can be checked (restart the gate when the TPM is back, or  arx account recover <name>)":
        "  secretos TOTP   el TPM no abre su llave: no se sobrescribe nada y no se puede comprobar ningún código de cuenta (reinicia el gate cuando vuelva el TPM, o  arx account recover <nombre>)",
    " Your account's key is stored so that version can check it.":
        " La clave de tu cuenta queda guardada para que esa versión pueda comprobarla.",
    # 0.1.2 · refactors
    "HIGH":
        "ALTO",
    "MEDIUM":
        "MEDIO",
    "LOW":
        "BAJO",
    "INFO":
        "INFO",
    "{n} unexpected error(s) set aside since start, most in {where}":
        "{n} error(es) inesperado(s) apartado(s) desde el arranque, la mayoría en {where}",
    "the gate: {n} unexpected error(s) set aside, most in {where}":
        "el gate: {n} error(es) inesperado(s) apartado(s), la mayoría en {where}",
    "the DNS watch: {n} unexpected error(s) set aside, most in {where}":
        "el vigía del DNS: {n} error(es) inesperado(s) apartado(s), la mayoría en {where}",
    "systemctl did not answer in {s} s: try again":
        "systemctl no respondió en {s} s: vuelve a intentarlo",
    "  nftables did not answer: remove Arx's table by hand with  sudo nft delete table inet arx":
        "  nftables no respondió: quita a mano la tabla de Arx con  sudo nft delete table inet arx",
    "  The scripts you write from this session while it is open, where your services keep theirs, count as yours: a "
    "service that runs them is not stopped.":
        "  Los scripts que escribas desde esta sesión mientras está abierta, donde tus servicios tienen los suyos, "
        "cuentan como tuyos: un servicio que los ejecute no se para.",
    "if it is your deployment: arx accept, with your account; to deploy without stopping the service, open Arx's "
    "window first (arx protect unlock) and write it from that session":
        "si es tu despliegue: arx accept, con tu cuenta; para desplegar sin parar el servicio, abre antes la ventana de "
        "Arx (arx protect unlock) y escríbelo desde esa sesión",
    "{unit} ran {script}, written {s} s before by the account {account} with Arx's window open, from the session that "
    "opened it: allowed":
        "{unit} ejecutó {script}, escrito {s} s antes por la cuenta {account} con la ventana de Arx abierta, desde la "
        "sesión que la abrió: permitido",
    "{n} block(s) could not be checked or put back in the kernel: an error inside Arx (counted in arx doctor)":
        "{n} bloqueo(s) no se pudieron comprobar ni reponer en el kernel: un error dentro de Arx (contado en arx doctor)",
    "the others were put back; the next sweep tries these again":
        "los demás se repusieron; el siguiente barrido vuelve a intentar estos",
    "could not be checked (an error inside Arx, counted in arx doctor)":
        "no se pudo comprobar (un error dentro de Arx, contado en arx doctor)",
    "  could not run nft ({e}): remove Arx's table by hand with  sudo nft delete table inet arx":
        "  no se pudo ejecutar nft ({e}): quita a mano la tabla de Arx con  sudo nft delete table inet arx",
    "could not run systemctl: {e}":
        "no se pudo ejecutar systemctl: {e}",
    "could not create the {u} user: {cmd} did not answer in {s} s":
        "no se pudo crear el usuario {u}: {cmd} no respondió en {s} s",
    "useradd did not answer in {s} s: {a} was not created; run arx remote init again":
        "useradd no respondió en {s} s: {a} no se creó; vuelve a ejecutar arx remote init",
    "usermod did not answer in {s} s: {a} was created but sshd may refuse its key; run  sudo usermod -p '*' {a}  and "
    "then arx remote init again":
        "usermod no respondió en {s} s: {a} se creó, pero sshd puede rechazar su llave; ejecuta  sudo usermod -p '*' {a}"
        "  y después otra vez arx remote init",
    "visudo did not answer in {s} s: nothing installed":
        "visudo no respondió en {s} s: no se ha instalado nada",
    "sshd -t did not answer in {s} s: the {a} block was left out; run arx remote init again":
        "sshd -t no respondió en {s} s: el bloque de {a} se ha quitado; vuelve a ejecutar arx remote init",
    "userdel did not answer in {s} s: {a} is still there; remove it with  sudo userdel {a}":
        "userdel no respondió en {s} s: {a} sigue ahí; quítala con  sudo userdel {a}",
    # decisión 0.1.2: el lockdown del núcleo como propuesta al operador (bootlock)
    "active since this boot":
        "en marcha desde este arranque",
    "takes effect after the next reboot":
        "entra en vigor en el próximo reinicio",
    "this boot did not take it: check that the server boots with the GRUB that Arx updated":
        "este arranque no lo tomó: comprueba que el servidor arranca con el GRUB que Arx actualizó",
    "these loaded modules have no signature and would not load after a reboot: {mods}":
        "estos módulos cargados no tienen firma y no cargarían tras reiniciar: {mods}",
    "what changes: {param} is added to the kernel command line ({how}); it takes effect after a reboot":
        "qué cambia: {param} se añade a la línea de arranque del núcleo ({how}); entra en vigor al reiniciar",
    "what stops working: hibernation, kdump crash dumps, tuned's processor tuning (MSR writes), tools that use /dev/mem, I/O ports or PCI registers directly, and kernel modules without a signature":
        "qué deja de funcionar: hibernar, los volcados de kdump, los ajustes de tuned en el procesador (escrituras "
        "MSR), las herramientas que usan /dev/mem, los puertos de E/S o los registros PCI directamente, y los "
        "módulos del núcleo sin firma",
    "in use here: kdump":
        "en uso aquí: kdump",
    "installed without a signature (they would not load after the reboot): {mods}":
        "instalados sin firma (no cargarían tras reiniciar): {mods}",
    "kernel {ver} has modules without a signature ({mods}): with {param} they will not load after the next reboot":
        "el núcleo {ver} tiene módulos sin firma ({mods}): con {param} no cargarán tras el próximo reinicio",
    "the boot line approved in arx proposals only loads signed modules; if one of these is needed to boot (a ZFS root, a storage or network driver), sign it or undo the proposal (arx proposals revert {pid}) before rebooting":
        "la línea de arranque aprobada en arx proposals solo carga módulos firmados; si alguno de estos hace falta "
        "para arrancar (una raíz en ZFS, un controlador de disco o de red), fírmalo o deshaz la propuesta "
        "(arx proposals revert {pid}) antes de reiniciar",
    "signing the module or undoing the proposal before rebooting is your call":
        "firmar el módulo o deshacer la propuesta antes de reiniciar lo decides tú",
    "in use here: hibernation (resume= is set)":
        "en uso aquí: hibernar (resume= está puesto)",
    "in use here: tuned":
        "en uso aquí: tuned",
    "undo: arx proposals revert {pid}, then reboot":
        "deshacer: arx proposals revert {pid} y reiniciar",
    "kernel lockdown in integrity mode (boot parameter {param})":
        "lockdown del núcleo en modo integrity (parámetro de arranque {param})",
    "from the next boot not even root can change the running kernel: only signed modules and kernels load, and kernel memory cannot be written from user space":
        "desde el próximo arranque ni root cambia el núcleo en marcha: solo cargan módulos y núcleos firmados, y la "
        "memoria del núcleo no se escribe desde el espacio de usuario",
    "proposal {pid} is already applied":
        "la propuesta {pid} ya está aplicada",
    "not applied: this kernel has no lockdown":
        "no aplicada: este núcleo no tiene lockdown",
    "not applied: the kernel already runs in lockdown ({mode})":
        "no aplicada: el núcleo ya corre con lockdown ({mode})",
    "not applied: this is a container; the host decides how the kernel boots":
        "no aplicada: esto es un contenedor; cómo arranca el núcleo lo decide el anfitrión",
    "not applied: Arx writes the boot line only with GRUB (update-grub or grubby)":
        "no aplicada: Arx solo escribe la línea de arranque con GRUB (update-grub o grubby)",
    "not applied: the boot loader did not take {param}. It was left as it was":
        "no aplicada: el cargador de arranque no tomó {param}. Se dejó como estaba",
    "done: {param} is on the kernel command line and takes effect after the next reboot. Undo with:  arx proposals revert {pid}":
        "hecho: {param} está en la línea de arranque del núcleo y entra en vigor en el próximo reinicio. Deshazlo "
        "con:  arx proposals revert {pid}",
    "could not undo {pid}: the boot loader did not take the change. Remove {param} from the kernel command line by hand":
        "no se pudo deshacer {pid}: el cargador de arranque no tomó el cambio. Quita {param} de la línea de arranque "
        "del núcleo a mano",
    "undone: {param} is off the kernel command line; the running kernel keeps it until the next reboot":
        "deshecho: {param} ya no está en la línea de arranque; el núcleo en marcha lo mantiene hasta el próximo "
        "reinicio",
    "      ⚠ not possible today: {why}":
        "      ⚠ hoy no se puede: {why}",
    "arx proposals apply {pid} (read first what it changes in: arx proposals; it takes effect after a reboot)":
        "arx proposals apply {pid} (antes lee qué cambia en: arx proposals; entra en vigor al reiniciar)",
    # campo 0.1.2rc3 (detección): H4, H6, H9, H12, H14, H17, H18, H19, H20
    # campo 0.1.2rc3 (H4, segunda parte): la fuerza bruta contra Samba por sus conexiones, y la auditoría propuesta
    # campo 0.1.2rc3: arreglos de la revisión de detección (A3, M1, M4, M5, M6, B5)
    'the test process could not be started: {error}':
        'el proceso de prueba no se pudo lanzar: {error}',
    'the test process could not load the copy of the library: a noexec mount or a missing dependency':
        'el proceso de prueba no pudo cargar la copia de la biblioteca: un montaje noexec o una dependencia que falta',
    'the kernel did not let the test process set its system call filter':
        'el núcleo no dejó al proceso de prueba poner su filtro de llamadas',
    'the probe could not be put on the copy of the library: {error}':
        'la sonda no se pudo poner en la copia de la biblioteca: {error}',
    'the test process ended with code {code}':
        'el proceso de prueba terminó con el código {code}',
    'it could not be tested whether this kernel ({kernel}) lets a process with a system call filter return from a probe ({reason}): Arx puts none until it can':
        'queda sin probar si este núcleo ({kernel}) deja volver de una sonda a un proceso con filtro de llamadas ({reason}): Arx no pone ninguna hasta poder probarlo',
    'without BTF, a refusal counts only while its smbd is still alive with that connection':
        'sin BTF, un rechazo solo cuenta mientras su smbd sigue vivo con esa conexión',
    "Samba's refusals are not counted inside smbd: its main process ({pid}) is not trusted: {why}":
        'los rechazos de Samba no se cuentan dentro de smbd: su proceso principal ({pid}) no es de fiar: {why}',
    'it is not from any package':
        'no es de ningún paquete',
    'its package is not verified yet':
        'su paquete aún no está verificado',
    'it cannot be proven intact':
        'no se puede probar que esté intacto',
    'started with {var} in its environment':
        'arrancado con {var} en su entorno',
    'traced by process {tracer}':
        'trazado por el proceso {tracer}',
    'executable memory that is not a file ({range})':
        'memoria ejecutable que no es de un fichero ({range})',
    'code from a memory file ({path})':
        'código de un fichero en memoria ({path})',
    'its executable {path}: {state}':
        'su ejecutable {path}: {state}',
    'the library {path}: {state}':
        'la biblioteca {path}: {state}',
    'nothing counts while the main smbd is not trusted: {why}':
        'no cuenta nada mientras el smbd principal no sea de fiar: {why}',
    "PID 1 still uses the previous {name} {m} min after it was updated (systemd was not re-executed, or something left "
    "PID 1 a descriptor of the previous one); the kernel no longer lets that one open the TPM":
        "PID 1 sigue usando el {name} de antes {m} min después de actualizarse (systemd no se re-ejecutó, o algo le dejó a "
        "PID 1 un descriptor del de antes); el núcleo ya no le deja abrir el TPM a ese",
    # 0.1.2 · egreso: quién mira cada conexión de salida y cuánto anota Arx de cada cuenta
    "{who} makes regular connections to {n} destinations: {dests}":
        "{who} se conecta con regularidad a {n} destinos: {dests}",
    "each account has its own room in what Arx notes: the others keep theirs; look at what opens so many connections":
        "cada cuenta tiene su sitio en lo que Arx anota: las demás conservan el suyo; mira qué abre tantas conexiones",
    "new connections": "conexiones nuevas",
    "regular connections": "conexiones periódicas",
    "containers' connections": "conexiones de contenedores",
    "QUIC connections": "conexiones QUIC",
    "data sent by destination": "datos enviados por destino",
    "cut connections": "conexiones cortadas",
    "what services learn": "lo que se aprende de los servicios",
    "{who} opens more destinations than Arx notes for one account ({what}): {n} in the last {m} min were not noted one by "
    "one":
        "{who} abre más destinos de los que Arx anota por cuenta ({what}): {n} en los últimos {m} min no se anotaron uno a "
        "uno",
    "a flood of connections can cover one that matters; the other accounts keep their own room. A proxy, a crawler or a "
    "mail server does it by design: if it is yours, arx accept":
        "una avalancha de conexiones puede tapar una que importa; las demás cuentas conservan su sitio. Un proxy, un "
        "rastreador o un servidor de correo lo hacen por diseño: si es tuyo, arx accept",
    "the limit of what Arx notes for the whole server was reached ({what}); who opens the most: {top}":
        "se llegó al límite de lo que Arx anota de todo el servidor ({what}); quien más abre: {top}",
    "while it lasts, each account and service still has a few new destinations noted: look at who opens the most":
        "mientras dure, de cada cuenta y servicio se siguen anotando unos pocos destinos nuevos: mira quién abre más",
    "a channel open day and night can be a new integration: look at the destination":
        "un canal abierto día y noche puede ser una integración nueva: mira el destino",
    "a day with far more data than ever can be a new backup: look at where it goes":
        "un día con muchos más datos que nunca puede ser una copia nueva: mira adónde van",
    "a name that looks machine-generated": "un nombre que parece generado por una máquina",
    "a destination new for it": "un destino nuevo para él",
    "{who} has been talking to {dst}:{port} at every hour of the last {h}: {why}":
        "{who} habla con {dst}:{port} a todas horas en las últimas {h}: {why}",
    "{who} has been talking to {n} destinations at every hour of the last day: {dests}":
        "{who} habla con {n} destinos a todas horas en el último día: {dests}",
    "something that keeps a channel open day and night, without a rhythm, is how a patient implant works; a new "
    "integration, a queue or a replica does it too. If it is yours: arx accept":
        "algo que mantiene un canal abierto día y noche, sin ritmo, es como trabaja un implante paciente; también lo hace una "
        "integración nueva, una cola o una réplica. Si es tuyo: arx accept",
    "all its destinations": "todos sus destinos",
    "addresses with no name ({ip})": "direcciones sin nombre ({ip})",
    "{who} sent {gb} GB to {dst} in the last 24 h; its highest day was {top} GB":
        "{who} mandó {gb} GB a {dst} en las últimas 24 h; su día más alto era de {top} GB",
    "{who} sent {gb} GB to {dst} in the last 24 h, where it had never sent that much":
        "{who} mandó {gb} GB a {dst} en las últimas 24 h; nunca le había mandado tanto",
    "a copy of the data leaving slowly looks like this, and so does the first run of a new backup. If it is yours: arx "
    "accept (it takes a day of that size as normal)":
        "así se ve una copia de los datos que sale despacio, y también la primera vez de una copia de seguridad nueva. Si es "
        "tuya: arx accept (da por normal un día de ese tamaño)",
    "{unit} sent {gb} GB in the last 24 h, answers included; its highest day was {top} GB":
        "{unit} mandó {gb} GB en las últimas 24 h, respuestas incluidas; su día más alto era de {top} GB",
    'its {what} cannot be read ({error})':
        'no se puede leer su {what} ({error})',
    'its package does not match what its distribution signed':
        'su paquete no es el que firmó su distribución',
    'uses a file replaced on disk that Arx had not verified ({path})':
        'usa un fichero sustituido en disco que Arx no había verificado ({path})',
    'library updated on disk, restart smbd ({path})':
        'biblioteca actualizada en disco, reinicia smbd ({path})',
    'smbd ({pid}) still uses libraries that were updated on disk: {why}':
        'smbd ({pid}) sigue usando bibliotecas que se actualizaron en disco: {why}',
    "it keeps counting Samba's refusals inside smbd; restarting smbd loads the new version":
        'sigue contando los rechazos de Samba dentro de smbd; al reiniciar smbd carga la versión nueva',
    'checking the main smbd takes {ms} ms per sweep':
        'comprobar el smbd principal cuesta {ms} ms por barrido',
    "Samba's refusals are not counted inside smbd until Arx verifies the packages of what smbd ({pid}) loads: {why}":
        'los rechazos de Samba no se cuentan dentro de smbd hasta que Arx verifique los paquetes de lo que carga smbd ({pid}): {why}',
    'after an update, the new libraries are verified against their signed packages first':
        'tras una actualización, las bibliotecas nuevas se verifican antes contra sus paquetes firmados',
    "Samba's refusals are not counted inside smbd: Arx cannot read what smbd ({pid}) loads: {why}":
        'los rechazos de Samba no se cuentan dentro de smbd: Arx no puede leer lo que carga smbd ({pid}): {why}',
    'a security profile (such as AppArmor) for smbd that does not let root read its /proc':
        'un perfil de seguridad (como AppArmor) para smbd que no deja a root leer su /proc',
    'without the bpf LSM active, a change to smbd between two sweeps is not seen ({why})':
        'sin el LSM bpf activo, un cambio en smbd entre dos barridos no se ve ({why})',
    'its code in memory was rewritten ({path}, {kb} kB): restart smbd':
        'su código en memoria fue reescrito ({path}, {kb} kB): reinicia smbd',
    '{who} opened it to read or change its memory (ptrace, process_vm_writev or /proc/<pid>/mem): nothing counts until smbd restarts':
        '{who} lo abrió para leer o cambiar su memoria (ptrace, process_vm_writev o /proc/<pid>/mem): no cuenta nada hasta que se reinicie smbd',
    '{who} opened it to read or change its memory (ptrace, process_vm_writev or /proc/<pid>/mem): its refusals do not count while it lives':
        '{who} lo abrió para leer o cambiar su memoria (ptrace, process_vm_writev o /proc/<pid>/mem): sus rechazos no cuentan mientras viva',
    '{comm} ({by}, {exe})':
        '{comm} ({by}, {exe})',
    'it already exited':
        'ya salió',
    'the map of touched smbd processes was full and {n} marks were lost: nothing counts until smbd restarts':
        'el mapa de procesos smbd tocados se llenó y se perdieron {n} marcas: no cuenta nada hasta que se reinicie smbd',
    "the map of processes opened to read or change their memory is full of root processes of {path}: {n} of their marks did not fit; Samba's count does not change":
        'el mapa de procesos abiertos para leer o cambiar su memoria está lleno de procesos de root de {path}: {n} de sus marcas no cupieron; la cuenta de Samba no cambia',
    "the map of processes opened to read or change their memory is full: {n} marks did not fit, nor did their cgroups; Samba's count does not change":
        'el mapa de procesos abiertos para leer o cambiar su memoria está lleno: no cupieron {n} marcas, ni sus cgroups; la cuenta de Samba no cambia',
    'something opened the memory of many root processes (ptrace or /proc/<pid>/mem), and they are not smbd; look at what runs there':
        'algo abrió la memoria de muchos procesos de root (ptrace o /proc/<pid>/mem), y no son smbd; mira qué corre ahí',
    'the record of touched smbd processes from before Arx restarted is missing or does not match: nothing counts until smbd restarts':
        'el registro de procesos smbd tocados de antes de reiniciarse Arx falta o no casa: no cuenta nada hasta que se reinicie smbd',
    '{n} more child smbd processes were opened to read or change their memory in the last hour (besides {cap} already said): {pids}':
        'otros {n} smbd hijos se abrieron para leer o cambiar su memoria en la última hora (además de los {cap} ya avisados): {pids}',
    'so many in an hour is not someone looking at one process: restart smbd':
        'tantos en una hora no es alguien mirando un proceso: reinicia smbd',
    'a child smbd ({pid}) was opened to read or change its memory: {why}':
        'un smbd hijo ({pid}) se abrió para leer o cambiar su memoria: {why}',
    'code injected into the smbd that serves a connection could count refusals for anyone; its refusals do not count while it lives':
        'código inyectado en el smbd que atiende una conexión podría contar rechazos para cualquiera; sus rechazos no cuentan mientras viva',
    'a main smbd started with an injected library, traced, or running code that is not from its packages could make its children count refusals for anyone; restart smbd':
        'un smbd principal arrancado con una biblioteca inyectada, trazado o con código que no es de sus paquetes podría hacer que sus hijos contasen rechazos para cualquiera; reinicia smbd',
    '  YARA       {v}':
        '  YARA       {v}',
    'the yara program, without privileges or network, on the bytes Arx read':
        'el programa yara, sin privilegios ni red, sobre los bytes que leyó Arx',
    "Arx's own engine ({why})":
        'el motor propio de Arx ({why})',
    "Arx's own engine":
        'el motor propio de Arx',
    'the yara program could not run without privileges':
        'el programa yara no se pudo ejecutar sin privilegios',
    'the yara program failed':
        'el programa yara falló',
    'the yara program ran out of time':
        'al programa yara se le acabó el plazo',
    'the yara program was killed by a signal':
        'el programa yara murió por una señal',
    'the yara program died or ran out of time on this file: without its verdict, this file is not declared clean':
        'el programa yara murió o se quedó sin tiempo con este fichero: sin su veredicto, no se da por limpio',
    '{n} account and domain pairs were pushed out of the DNS tunnel window in {m} min (the window holds {cap}): someone may be asking for many domains to make room':
        '{n} pares de cuenta y dominio salieron de la ventana del detector de túneles DNS en {m} min (caben {cap}): alguien puede estar preguntando por muchos dominios para hacer sitio',
    'the pairs that say least go first, so a tunnel keeps its count; so many at once is unusual':
        'salen primero los pares que menos dicen, así que un túnel conserva su cuenta; tantos de golpe no es lo normal',
    ' · it has been writing into it for {m} min: blocks from this log stay off while it does':
        ' · lleva {m} min escribiendo en él: los bloqueos por este registro no actúan mientras siga',
    "{c} no longer acts as the account {name}":
        "{c} ya no actúa como la cuenta {name}",
    "{c} no longer acts as the account {name}.":
        "{c} ya no actúa como la cuenta {name}.",
    "{c} was not linked to any account":
        "{c} no estaba ligado a ninguna cuenta",
    "Telegram only: the Telegram user id of one person, who then gives orders from a group with this account of their own":
        "solo Telegram: el id de usuario de Telegram de una persona, que entonces da órdenes desde un grupo con esta cuenta suya",
    "undo the link":
        "deshacer la ligadura",
    "--person is a Telegram user id (only digits), and only for telegram":
        "--person es un id de usuario de Telegram (solo cifras), y solo para telegram",
    "  Telegram user {id} gives orders from a group as {a}":
        "  el usuario de Telegram {id} da órdenes desde un grupo como {a}",
    "{who}, Telegram user {id}, in {where}":
        "{who}, usuario de Telegram {id}, en {where}",
    "someone":
        "alguien",
    "a private chat":
        "un chat privado",
    "the group «{t}»":
        "el grupo «{t}»",
    "Arx setup: type this code in the terminal to link this chat: {c}":
        "arx setup: teclea este código en la terminal para ligar este chat: {c}",
    "   A message came from {who}.":
        "   Ha llegado un mensaje de {who}.",
    "   Type the code Arx has just sent to that chat":
        "   Teclea el código que Arx acaba de mandar a ese chat",
    "   It is a group: only {who} gives orders from it (more people:  sudo arx config set channels.telegram_people <ids>); the alerts go to everyone in it.":
        "   Es un grupo: desde él solo da órdenes {who} (más personas:  sudo arx config set channels.telegram_people <ids>); los avisos llegan a todos sus miembros.",
    "without Arx accounts, the Telegram user ids that may give orders when the alerts chat is a group (comma-separated); a private chat needs nothing here":
        "sin cuentas de Arx, los ids de usuario de Telegram que pueden dar órdenes cuando el chat de avisos es un grupo (separados por comas); un chat privado no necesita nada aquí",
    "{p} is not a Telegram user id (only digits)":
        "{p} no es un id de usuario de Telegram (solo cifras)",
    "too many blocks asked from this console in the last hour":
        "demasiados bloqueos pedidos desde esta consola en la última hora",
    "its network {net} is the one {who} logs in from, and too many of its addresses attack at once: most likely a machine inside that network is compromised. New SSH connections from the whole network are slowed down in the kernel, with one limit, for {d}; the exact addresses of the baseline and of the administration sessions and logins get in as always · to lift it: «Undo», or  arx unblock {net}":
        "su red {net} es desde la que entra {who}, y demasiadas de sus direcciones atacan a la vez: lo más probable es que haya una máquina comprometida dentro de esa red. Las conexiones SSH nuevas de toda la red se frenan en el núcleo, con un solo límite, durante {d}; las direcciones exactas de la base y de las sesiones y accesos de administración entran como siempre · para levantarlo: «Deshacer», o  arx unblock {net}",
    "someone who administers this server":
        "alguien que administra este servidor",
    "its network {net} was already slowed down: one more of its addresses attacked, so the brake lasts {d} more":
        "su red {net} ya estaba frenada: atacó otra de sus direcciones, así que el freno dura {d} más",
    "the Telegram group of the alerts became a supergroup: Arx now uses its new id {new}; to keep it in the configuration:  sudo arx setup":
        "el grupo de Telegram de los avisos pasó a supergrupo: Arx usa ahora su id nuevo {new}; para dejarlo en la configuración:  sudo arx setup",
    "   That code expired: it is valid for {m} minutes.":
        "   Ese código caducó: vale {m} minutos.",
    "   The code could not be sent to that chat.":
        "   No se pudo mandar el código a ese chat.",
    "   The code does not match.":
        "   El código no coincide.",
    "   That chat is not kept: type the chat_id by hand.":
        "   Ese chat no se guarda: escribe el chat_id a mano.",
    "write over a program that may use the TPM":
        "escribir encima de un programa que puede usar el TPM",
    "a TPM user is what its signed package installed, unchanged: the package manager replaces it, nobody writes over it":
        "un usuario del TPM es lo que instaló su paquete firmado, sin tocar: el gestor de paquetes lo sustituye, nadie "
        "escribe encima",
    "on its filesystem Arx cannot tell these from a reused inode, so the kernel never lets them open the TPM{strict}: "
    "{paths}":
        "en su sistema de ficheros Arx no los distingue de un inodo reutilizado, así que el núcleo nunca les deja abrir el "
        "TPM{strict}: {paths}",
    " (with protect.tpm_strict)":
        " (con protect.tpm_strict)",
    '⚠ incident log: the gate is not sealing it now; new lines wait (at most {s} s, then unsealed)':
        '⚠ registro de incidentes: el gate no lo sella ahora; las líneas nuevas esperan (como mucho {s} s, después sin sellar)',
    'the gate did not seal the incident log for {s} s: {w} line(s) waited and {u} were written unsealed (the next sealed line binds them)':
        'el gate no selló el registro de incidentes durante {s} s: {w} línea(s) esperaron y {u} se escribieron sin sellar (las ata la siguiente línea sellada)',
    'the incident log seals {n} line(s) other Arx commands wrote':
        'el registro de incidentes sella {n} línea(s) que escribieron otras órdenes de Arx',
    'not signed by the gate ({why})':
        'sin la firma del gate ({why})',
    'the witness key is 64 hex characters (as printed by arx witness pair)':
        'la llave del testigo son 64 caracteres hexadecimales (como la imprime arx witness pair)',
    'the gate did not sign the pairing ({why})':
        'el gate no firmó el emparejamiento ({why})',
    "the witness's own public key (printed by arx witness pair)":
        'la llave pública propia del testigo (la imprime arx witness pair)',
    '  ⓘ the witness saw the previous Arx of this server removed with a permit: self-protection now reports a reinstall (high), not an unchecked earlier installation':
        '  ⓘ el testigo vio quitar con permiso el Arx anterior de este servidor: la autoprotección avisa ahora de una reinstalación (alto), no de una instalación anterior sin comprobar',
    'The guardian syncs with the Arx network on its own cycle; a sync now needs an account with «configure».':
        'El guardián se sincroniza con la red de Arx en su propio ciclo; sincronizar ahora pide una cuenta con «configure».',
    'Arx was installed again on this server: the witness {w} saw the earlier Arx removed with the permit of {by}; self-protection still takes from the disk only what does not loosen it':
        'Arx se instaló de nuevo en este servidor: el testigo {w} vio quitar el Arx anterior con el permiso de {by}; la autoprotección sigue tomando del disco solo lo que no la afloja',
    'if you reinstalled it, this is expected: make the configuration yours with  sudo arx protect adopt':
        'si lo reinstalaste tú, es lo esperado: haz tuya la configuración con  sudo arx protect adopt',
    "Arx's signing key {key} is not the one its gate held: it was deleted or replaced, and the gate {how}":
        'la llave de firma de Arx {key} no es la que tenía su gate: la borraron o la cambiaron, y el gate {how}',
    'made a new one':
        'hizo una nueva',
    'found another one':
        'encontró otra',
    "the witnesses no longer recognize this server's signature (it has to be paired again): someone with root may be trying to speak for Arx":
        'los testigos ya no reconocen la firma de este servidor (hay que emparejarlo de nuevo): alguien con root puede estar intentando hablar por Arx',
    'Arx was uninstalled with the permit of {who}.':
        'Arx se desinstaló con el permiso de {who}.',
    'Arx was UNINSTALLED without a permit: its gate did not vouch for the removal. Someone with root may be removing its defense.':
        'Arx se DESINSTALÓ sin permiso: su gate no respaldó la retirada. Alguien con root puede estar quitando su defensa.',
    "  ⓘ the witness watched an earlier Arx of this server: {status}{permit}":
        "  ⓘ el testigo vigiló un Arx anterior de este servidor: {status}{permit}",
    ", removed with a permit":
        ", quitado con permiso",
    "read Arx's signing key {name}":
        "leer la llave de firma de Arx {name}",
    "read one of the keys Arx signs with":
        "leer una de las llaves con las que firma Arx",
    "a key of Arx":
        "una llave de Arx",
    "only Arx's gate opens the keys Arx signs with (heartbeats, the network, the incident log)":
        "solo el gate de Arx abre las llaves con las que firma Arx (los latidos, la red, el registro de incidentes)",
    "  ⚠ the witness says it watched an earlier Arx of this server, but the gate did not accept its signature ({why})":
        "  ⚠ el testigo dice que vigiló un Arx anterior de este servidor, pero el gate no aceptó su firma ({why})",
    "  ⓘ {n} line(s) at the end, written by other Arx commands, wait for the guardian to seal them (within a minute)":
        "  ⓘ {n} línea(s) del final, escritas por otras órdenes de Arx, esperan a que las selle el guardián (en un minuto)",
    # gatestop (2): las unidades de Arx, como Arx las declara
    "someone lowered the limits of Arx's gate or raised its OOM score ({what}): put back as its unit declares them":
        "alguien bajó los topes del gate de Arx o subió su puntuación para el OOM ({what}): repuestos como los declara "
        "su unidad",
    "starving the gate of memory or tasks makes it look hung so that systemd stops it: look at who changed its unit "
    "(systemctl set-property, a drop-in)":
        "dejar al gate sin memoria o sin tareas lo hace parecer colgado para que systemd lo pare: mira quién cambió su "
        "unidad (systemctl set-property, un drop-in)",
    "someone lowered the limits of Arx's guard or raised its OOM score ({what}): put back as its unit declares them":
        "alguien bajó los topes del guardián de Arx o subió su puntuación para el OOM ({what}): repuestos como los "
        "declara su unidad",
    "starving the guard of memory or tasks slows it down until it looks hung: look at who changed its unit "
    "(systemctl set-property, a drop-in)":
        "dejar al guardián sin memoria o sin tareas lo frena hasta que parece colgado: mira quién cambió su unidad "
        "(systemctl set-property, un drop-in)",
    "systemd started a second gate (pid {pid}) while Arx's gate keeps running: it left without taking its place":
        "systemd arrancó un segundo gate (pid {pid}) con el gate de Arx en marcha: se fue sin ocupar su sitio",
    "a stop that systemd could not finish leaves the unit failed with the gate still running; restarting it on "
    "purpose needs the window of an account (arx protect unlock)":
        "una parada que systemd no pudo terminar deja la unidad en fallo con el gate en marcha; reiniciarlo a "
        "propósito pide la ventana de una cuenta (arx protect unlock)",
    "⚠ gate: another Arx gate (pid {pid}) is running and holds its socket: this one leaves without taking its place":
        "⚠ gate: otro gate de Arx (pid {pid}) está en marcha y tiene su socket: este se va sin ocupar su sitio",
    "drop-ins that Arx did not put changed its units ({files}): {v}":
        "drop-ins que Arx no puso cambiaban sus unidades ({files}): {v}",
    "removed, and systemd read the units again":
        "quitados, y systemd volvió a leer las unidades",
    "some could not be removed":
        "alguno no se pudo quitar",
    "lowering the limits of Arx's units (systemctl set-property) or adding orders to them makes Arx look hung or stop "
    "without an account: look at who wrote them":
        "bajar los topes de las unidades de Arx (systemctl set-property) o añadirles órdenes hace que Arx parezca "
        "colgado o se pare sin una cuenta: mira quién los escribió",
    "Arx's units were disabled or masked ({units}): {v}":
        "las unidades de Arx estaban deshabilitadas o enmascaradas ({units}): {v}",
    "enabled again":
        "habilitadas otra vez",
    "some could not be enabled again":
        "alguna no se pudo volver a habilitar",
    "a disabled or masked unit does not start at the next boot: the server would come up without Arx":
        "una unidad deshabilitada o enmascarada no arranca en el próximo arranque: el servidor volvería sin Arx",
    "Arx {to} is being installed again with the permit of {by}":
        "Arx {to} se está instalando otra vez con el permiso de {by}",
    "someone tried to install Arx {to} again without a permit":
        "alguien intentó instalar otra vez Arx {to} sin permiso",
    "the exact older version to go back to, or the installed one to install it again":
        "la versión anterior exacta a la que volver, o la instalada para instalarla otra vez",
    "{by} allowed installing Arx {to} again for 15 min":
        "{by} permitió instalar otra vez Arx {to} durante 15 min",
    "someone replaced it while Arx was not running: whoever writes that file would decide the accounts' codes.":
        "alguien lo cambió con Arx parado: quien escribe ese fichero decidiría los códigos de las cuentas.",
    "rewritten by someone else":
        "reescrito por otro",
    "gone, on a machine where it was already sealed":
        "borrado, en una máquina donde ya estaba sellado",
    "missing, and this server's TPM already had a counter of an earlier Arx":
        "no está, y el TPM de este servidor ya tenía un contador de un Arx anterior",
    "{n} pass(es) given with those codes":
        "{n} pase(s) dados con esos códigos",
    "the window they opened":
        "la ventana que abrieron",
    "their permits ({what})":
        "sus permisos ({what})",
    "It took back {what}; what was already done with them is not undone: look at the log of Arx for it.":
        "Retiró {what}; lo ya hecho con ellos no se deshace: míralo en el registro de Arx.",
    "an older copy put back":
        "puesta otra vez una copia de antes",
    "its TPM key no longer opens it":
        "su llave del TPM ya no lo abre",
    "Arx's gate does not take the secrets file of the accounts' codes: its own sealed state does not check out "
    "({what}), so nothing tells that file is the one it wrote. Until then the accounts' codes do not work":
        "el gate de Arx no toma el fichero de los secretos de los códigos de las cuentas: su propio estado sellado no "
        "se comprueba ({what}), así que nada dice que ese fichero sea el que escribió. Hasta entonces los códigos de "
        "las cuentas no valen",
    "with its state and that file both put there while Arx was not running, whoever did it would decide the "
    "accounts' codes. Restarting does not change it.":
        "con su estado y ese fichero puestos los dos con Arx parado, quien lo hizo decidiría los códigos de las "
        "cuentas. Reiniciar no lo cambia.",
    "Way out: each account makes its code again with its 12 recovery words:  sudo arx account recover <name>  (the "
    "first one gives the gate a new file; the codes of the others are left behind until each does the same). An "
    "account that does not have its 12 words: once another account is back, the superadmin (or an admin above it) "
    "removes it and invites it again:  sudo arx account remove <name>  and  sudo arx account invite <name> --role "
    "admin|subadmin ; a superadmin without them: two admins that are back ask for the role with  sudo arx account "
    "claim  (72 h, the superadmin can veto it). If no account has its 12 words, there is no way in without an "
    "authenticator: that is on purpose":
        "Salida: cada cuenta rehace su código con sus 12 palabras de recuperación:  sudo arx account recover <nombre>  "
        "(la primera le da al gate un fichero nuevo; los códigos de las demás se quedan atrás hasta que cada una haga "
        "lo mismo). Una cuenta que no tiene sus 12 palabras: en cuanto otra cuenta ha vuelto, el superadmin (o un "
        "admin por encima) la quita y la invita otra vez:  sudo arx account remove <nombre>  y  sudo arx account "
        "invite <nombre> --role admin|subadmin ; un superadmin sin ellas: dos admins que ya volvieron piden el puesto "
        "con  sudo arx account claim  (72 h, el superadmin puede vetarlo). Si ninguna cuenta tiene sus 12 palabras, no "
        "hay forma de entrar sin un autenticador: es a propósito",
    "with protect.tpm_strict, these TPM users never open the TPM: their filesystem does not give the inode generation "
    "(ZFS, tmpfs, overlayfs): {paths}":
        "con protect.tpm_strict, estos usuarios del TPM nunca lo abren: su sistema de ficheros no da la generación del "
        "inodo (ZFS, tmpfs, overlayfs): {paths}",
    "turn protect.tpm_strict off for them, or keep their programs on a filesystem that gives it (ext4, xfs, btrfs)":
        "quita protect.tpm_strict para ellos, o deja sus programas en un sistema de ficheros que la dé (ext4, xfs, "
        "btrfs)",
    "the incident log key is replaced from epoch {ep} on by one only Arx's gate has held; the witnesses receive it over their pinned channel":
        "la llave del registro de incidentes se sustituye desde la época {ep} por una que solo ha tenido el gate de Arx; "
        "los testigos la reciben por su canal fijado",
    "its incident log key was replaced from epoch {ep} on (by its gate)":
        "su llave del registro de incidentes se sustituyó desde la época {ep} (su gate)",
    # gatestop (3): los topes de las unidades de Arx y de los slices de encima, arx protect limits
    "systemd tried to apply limits to {file} outside a window of an Arx account; the kernel held it ({n} time(s)): Arx "
    "keeps the ones its unit declares":
        "systemd intentó aplicar topes a {file} fuera de una ventana de una cuenta de Arx; el núcleo lo retuvo ({n} "
        "vez/veces): Arx mantiene los que declara su unidad",
    "to change the limits of Arx's units: arx protect limits (with an Arx account)":
        "para cambiar los topes de las unidades de Arx: arx protect limits (con una cuenta de Arx)",
    "someone put limits on Arx's slice ({what}): taken off":
        "alguien puso topes al slice de Arx ({what}): quitados",
    "a limit on Arx's slice (systemctl set-property arx.slice) slows Arx down as much as one on its own unit: look at "
    "who changed it":
        "un tope en el slice de Arx (systemctl set-property arx.slice) frena a Arx tanto como uno en su propia unidad: "
        "mira quién lo cambió",
    "the memory and task limits of Arx's units; to change them, an account with configure":
        "los topes de memoria y de tareas de las unidades de Arx; para cambiarlos, una cuenta con configure",
    "arx, arx-gate or arx-dnsearly":
        "arx, arx-gate o arx-dnsearly",
    "MemoryHigh, MemoryMax, MemorySwapMax or TasksMax (as in a systemd unit: 256M, infinity…)":
        "MemoryHigh, MemoryMax, MemorySwapMax o TasksMax (como en una unidad de systemd: 256M, infinity…)",
    "back to the ones its unit declares":
        "volver a los que declara su unidad",
    "▸ Arx: limits of its units (memory and tasks)":
        "▸ Arx: topes de sus unidades (memoria y tareas)",
    "accepted: {v}":
        "aceptados: {v}",
    "as its unit declares them":
        "como los declara su unidad",
    "now: {v}":
        "ahora: {v}",
    "Say each limit as PROP=VALUE (for example MemoryMax=256M).":
        "Di cada tope como PROP=VALOR (por ejemplo MemoryMax=256M).",
    "Say the limits to accept (PROP=VALUE …) or --default.":
        "Di los topes que aceptar (PROP=VALOR …) o --default.",
    "Those limits are not valid ({why}); memory at least 64M and tasks at least 32.":
        "Esos topes no valen ({why}); la memoria, al menos 64M, y las tareas, al menos 32.",
    "Changing the limits of Arx's units needs Arx accounts (arx account init <name>).":
        "Cambiar los topes de las unidades de Arx necesita cuentas de Arx (arx account init <nombre>).",
    "The gate did not take those limits ({why}): nothing changed.":
        "El gate no tomó esos topes ({why}): no cambió nada.",
    "⚠ The gate took the limits, but their drop-in could not be written ({e}).":
        "⚠ El gate tomó los topes, pero su drop-in no se pudo escribir ({e}).",
    "✓ Limits of {unit}: {v}.":
        "✓ Topes de {unit}: {v}.",
    "⚠ The limits were accepted, but systemd did not reload its units: systemctl daemon-reload":
        "⚠ Los topes quedaron aceptados, pero systemd no volvió a leer sus unidades: systemctl daemon-reload",
    "{account} changed the limits of {unit}: {limits}":
        "{account} cambió los topes de {unit}: {limits}",
    "an Arx account with configure accepted them (arx protect limits)":
        "una cuenta de Arx con configure los aceptó (arx protect limits)",
    "Arx STOPPED saying «{why}», but its gate does not vouch for that reason. If it wasn't you, someone may be blinding it.":
        "Arx se DETUVO diciendo «{why}», pero su gate no avala ese motivo. Si no fuiste tú, alguien puede estar cegándolo.",
    "Arx's key {key} disappeared while its gate was running, and the gate could not put it back ({why}): it keeps "
    "trying":
        "la llave {key} de Arx desapareció con su gate en marcha y el gate no pudo reponerla ({why}): lo sigue "
        "intentando",
    "Arx's key {key} disappeared while its gate was running; the gate put it back from memory":
        "la llave {key} de Arx desapareció con su gate en marcha; el gate la repuso desde la memoria",
    "nothing of Arx deletes it: someone with root may be trying to make Arx start over with a key they can read":
        "nada de Arx la borra: alguien con root puede estar intentando que Arx empiece de nuevo con una llave que pueda "
        "leer",
    "lines Arx wrote unsealed (while its gate was not sealing) were changed or removed before they were bound":
        "unas líneas que Arx escribió sin sellar (mientras su gate no sellaba) se cambiaron o se quitaron antes de "
        "atarlas",
    "⚠ systemd did not apply them while the window was open: they apply the next time {unit} starts.":
        "⚠ systemd no los aplicó con la ventana abierta: se aplican la próxima vez que arranque {unit}.",
    "▸ gate: stopped in {s} s ({parts})":
        "▸ gate: parado en {s} s ({parts})",
    "  gate: the stop got through {parts}; it was in {now}":
        "  gate: la parada pasó por {parts}; estaba en {now}",
    "{p} is a Telegram service account (an anonymous administrator, a channel or Telegram itself), not a person: it never gives orders to Arx":
        "{p} es una cuenta de servicio de Telegram (un administrador anónimo, un canal o el propio Telegram), no una persona: nunca da órdenes a Arx",
    " «checked quickly (out of time): {n} characters, HMAC {h}»":
        " «revisado por encima (sin tiempo): {n} caracteres, HMAC {h}»",
    " «checked quickly (out of time): {n} characters»":
        " «revisado por encima (sin tiempo): {n} caracteres»",
    "{who} cannot give orders to Arx from this group yet: only the alerts come here. Whoever administers the server sees how to allow it in  arx status":
        "{who} aún no puede dar órdenes a Arx desde este grupo: aquí solo llegan los avisos. Quien administra el servidor ve cómo autorizarlo en  arx status",
    "Telegram: the alerts go to a group and nobody can give orders from it (after the update, a group needs each person allowed). To let someone, on the server:  {cmd}":
        "Telegram: los avisos van a un grupo y desde él no puede dar órdenes nadie (desde la actualización, en un grupo hay que autorizar a cada persona). Para autorizar a alguien, en el servidor:  {cmd}",
    "Telegram: the alerts go to a group and nobody can give orders from it. To let someone:  {cmd}":
        "Telegram: los avisos van a un grupo y desde él no puede dar órdenes nadie. Para autorizar a alguien:  {cmd}",
    "Telegram: {who} (id {id}) wrote in the group without permission. To let them:  {cmd}":
        "Telegram: {who} (id {id}) escribió en el grupo sin permiso. Para autorizarlo:  {cmd}",
    "telegram: the alerts go to a group and nobody can give orders from it":
        "telegram: los avisos van a un grupo y desde él no puede dar órdenes nadie",
    "telegram: the bot API address is http://: the bot token and every alert travel unencrypted":
        "telegram: la dirección de la API del bot es http://: el token del bot y cada aviso viajan sin cifrar",
    "give notify.telegram_api an https:// address in the Arx configuration, or remove it to use api.telegram.org":
        "pon una dirección https:// en notify.telegram_api de la configuración de Arx, o quítala para usar api.telegram.org",
    # rev-integra (S1)
    "secrets.json brings code secrets for {accounts} that are not the ones Arx's gate sealed: the gate does not take "
    "them, and those accounts' codes do not work":
        "secrets.json trae secretos de códigos para {accounts} que no son los que selló el gate de Arx: el gate no los "
        "toma, y los códigos de esas cuentas no valen",
    "someone put them there while Arx was not running: whoever writes them would decide those accounts' codes.":
        "alguien los puso con Arx parado: quien los escribe decidiría los códigos de esas cuentas.",
    "Arx's gate does not take the code secrets that secrets.json brings for {accounts}: its own sealed state does not "
    "check out, so nothing tells they are the accounts' own":
        "el gate de Arx no toma los secretos de códigos que trae secrets.json para {accounts}: su propio estado sellado "
        "no se puede comprobar, así que nada dice que sean los de esas cuentas",
    "with its state and those secrets both put there while Arx was not running, whoever did it would decide the "
    "accounts' codes.":
        "con su estado y esos secretos puestos con Arx parado, quien lo hizo decidiría los códigos de las cuentas.",
    "the secrets file of the Arx accounts' codes is gone, and Arx's gate had sealed it: the codes of {accounts} do not "
    "work, and the gate does not take others for them from secrets.json":
        "el fichero de los secretos de los códigos de las cuentas de Arx ya no está, y el gate de Arx lo había sellado: "
        "los códigos de {accounts} no valen, y el gate no toma otros para ellas de secrets.json",
    "someone deleted it while Arx was not running.":
        "alguien lo borró con Arx parado.",
    "the accounts' code secrets are guarded in the kernel; the previous gate, already out of its set as it left, "
    "tried to open them {n} time(s) and the kernel refused it":
        "los secretos de los códigos de las cuentas están guardados en el núcleo; el gate anterior, ya fuera de su "
        "conjunto al irse, intentó abrirlos {n} vez/veces y el núcleo se lo negó",
    "if it repeats, look at  journalctl -u arx-gate  around the last restart":
        "si se repite, mira  journalctl -u arx-gate  en torno al último reinicio",
    # rev-integra (N4)
    "Arx's gate cannot open yet the key of the secrets of the accounts' codes: the TPM did not answer when it asked "
    "(busy or still starting); it asks again every few seconds":
        "el gate de Arx aún no puede abrir la llave de los secretos de los códigos de las cuentas: el TPM no contestó "
        "cuando la pidió (ocupado o arrancando); vuelve a pedirla cada pocos segundos",
    "while this lasts nobody can use an Arx account's code. If it goes on, look at who holds the TPM:  arx doctor":
        "mientras dure, nadie puede usar el código de una cuenta de Arx. Si sigue, mira quién tiene el TPM:  arx doctor",
    "  code secrets   their key waits for the TPM, which did not answer (busy or still starting): the gate asks again "
    "every few seconds (meanwhile no account code can be checked)":
        "  secretos TOTP   su llave espera al TPM, que no contestó (ocupado o arrancando): el gate la vuelve a pedir cada "
        "pocos segundos (mientras, no se puede comprobar el código de ninguna cuenta)",
    "  Arx's own nftables rules: {mode}":
        "  Las reglas de nftables de Arx: {mode}",
    "put back at once if someone removes them":
        "se reponen al momento si alguien las quita",
    "watch over Arx's nftables rules":
        "vigilancia de las reglas de nftables de Arx",
    "log and alert: the cut of the watched services was already put back":
        "registrar y avisar: el corte de los servicios vigilados ya está repuesto",
    "log and alert: the cut was already put in place":
        "registrar y avisar: el corte ya está puesto",
    "reloading the host firewall does it too: if it was not you, look at who did it":
        "recargar el firewall del host también lo hace: si no fuiste tú, mira quién fue",
    "the service is running as usual, now with its cut: look at why its list did not load before it started":
        "el servicio sigue funcionando, ahora con su corte: mira por qué su lista no se cargó antes de arrancar",
    "reloading the host firewall empties every table, also Arx's: nothing to do":
        "recargar el firewall del host vacía todas las tablas, también la de Arx: no hay nada que hacer",
    "{unit} reloaded the host firewall, which empties every table: {restored} of {missing} blocks put back":
        "{unit} recargó el firewall del host, y eso vacía todas las tablas: {restored} de {missing} bloqueos repuestos",
    "; and it could not be put in place now either":
        "; y ahora tampoco se pudo poner",
    "a watched service loads its own list before it starts; if that fails, what it opens in the meantime is not cut. Look at  systemctl status {unit}  for what failed":
        "un servicio vigilado carga su propia lista antes de arrancar; si eso falla, lo que abra mientras tanto no se corta. Mira en  systemctl status {unit}  qué falló",
    "{unit} opened {ip}:{port}/{proto}, outside its usual behavior, while its cut was not in place, and the connection is still open":
        "{unit} abrió {ip}:{port}/{proto}, fuera de su comportamiento habitual, mientras su corte no estaba puesto, y la conexión sigue abierta",
    "{unit} started without the cut of its outbound connections: until now it could open any":
        "{unit} arrancó sin el corte de sus conexiones de salida: hasta ahora podía abrir cualquiera",
    "touching Arx's rules needs root and leaves the watched services without their cut; if it was not you or your firewall tool, look at that session":
        "tocar las reglas de Arx requiere root y deja a los servicios vigilados sin su corte; si no fuiste tú ni la herramienta de tu firewall, mira esa sesión",
    "someone with root (it could not be seen who)":
        "alguien con root (no se pudo ver quién)",
    "{who} removed or changed Arx's nftables rules and the cut of {units} could not be put back yet":
        "{who} quitó o cambió las reglas de nftables de Arx y el corte de {units} aún no se pudo reponer",
    "{who} removed or changed Arx's nftables rules; the cut of the watched services ({units}) was back in {ms} ms":
        "{who} quitó o cambió las reglas de nftables de Arx; el corte de los servicios vigilados ({units}) volvió en {ms} ms",
    "{who} removed Arx's nftables table: the guard puts it back":
        "{who} quitó la tabla de nftables de Arx: el guardián la repone",
    "{who} was already talking to {ip}:{port} when Arx learned it, and that address is in the vaccine {vid}":
        "{who} ya hablaba con {ip}:{port} cuando Arx lo aprendió, y esa dirección está en la vacuna {vid}",
    "{who} was already talking to {ip}:{port} when Arx learned it, and that address has a bad reputation ({score}/100)":
        "{who} ya hablaba con {ip}:{port} cuando Arx lo aprendió, y esa dirección tiene mala reputación ({score}/100)",
    "what a service already did is learned as normal, not as good: look at what in it opens that connection":
        "lo que un servicio ya hacía se aprende como normal, no como bueno: mira qué abre en él esa conexión",
    "; it is no longer among what this service may do":
        "; ya no está entre lo que ese servicio puede hacer",
    "Arx finished learning and took as normal {n} things worth a look: {items}":
        "Arx terminó de aprender y dio por normales {n} cosas que merecen un vistazo: {items}",
    "addresses nobody looked up by name, or names that look generated. If they are yours, accept them; if you do not know one, look at what opens it":
        "direcciones que nadie buscó por su nombre, o nombres que parecen generados. Si son tuyas, acéptalas; si no conoces alguna, mira qué la abre",
    "a shared address can carry other people's reputation: look at what opens the connection":
        "una dirección compartida puede cargar con la reputación de otros: mira qué abre la conexión",
    "log: it is a list to go through once":
        "registrar: es una lista para repasar una vez",
    "many are normal (a peer or a server configured by its address): accept the ones that are yours":
        "muchas son normales (un equipo o un servidor configurado por su dirección): acepta las que sean tuyas",
    "Those limits are not valid for {unit} ({why}): memory at least {mem}M, tasks at least {tasks}, and never below "
    "what it uses now.":
        "Esos topes no valen para {unit} ({why}): la memoria, al menos {mem}M, las tareas, al menos {tasks}, y nunca por "
        "debajo de lo que ocupa ahora.",
    "the gate did not take the limits kept for {units}: they are below what those units need; they keep the ones "
    "their unit declares":
        "el gate no tomó los topes guardados para {units}: están por debajo de lo que necesitan esas unidades; se quedan "
        "con los que declara su unidad",
    "only arx protect limits writes them, and it never accepts them that low: look at who wrote the gate's state":
        "solo arx protect limits los escribe, y nunca los acepta tan bajos: mira quién escribió el estado del gate",
    " (done without an answer from the gate)":
        " (hecho sin respuesta del gate)",
    # ftguard: los interruptores del núcleo que usan los programas de Arx
    "/proc/sys is read-only here": "/proc/sys es de solo lectura aquí",
    "the kernel refused the write": "el núcleo no admitió la escritura",
    "this kernel no longer accepts it until the server restarts":
        "este núcleo ya no lo admite hasta reiniciar el servidor",
    "the value did not change": "el valor no cambió",
    "restart the server": "reinicia el servidor",
    "{key} is {value} and Arx could not set it to 1 ({why}): its kernel programs are not loaded":
        "{key} está en {value} y Arx no pudo ponerlo en 1 ({why}): sus programas del núcleo no se cargan",
    "{key} was {was}: Arx set it back to 1 (times: {n})": "{key} estaba en {was}: Arx lo volvió a poner en 1 (veces: {n})",
    "Arx's kernel programs need it at 1; look at who changes it (sysctl, /etc/sysctl.d)":
        "los programas de Arx en el núcleo lo necesitan en 1; mira quién lo cambia (sysctl, /etc/sysctl.d)",
    "the gate goes on with fanotify; to load them again: {cmd}":
        "el gate sigue con fanotify; para volver a cargarlos: {cmd}",
    "⚠ gate: no kernel program is loaded ({why}): the gate goes on with fanotify":
        "⚠ gate: no se carga ningún programa del núcleo ({why}): el gate sigue con fanotify",
    "  kernel switch  ✗ {what}: {todo}": "  interruptor    ✗ {what}: {todo}",
    "  kernel switch  ⚠ {what}: {todo}": "  interruptor    ⚠ {what}: {todo}",
    "Arx's sysctl program is not in place ({why}); the gate checks those keys on every round":
        "el programa de sysctl de Arx no está puesto ({why}); el gate mira esas claves en cada vuelta",
    "Arx's sysctl program needs cgroup2, and this server does not mount it; the gate checks those keys on every round":
        "el programa de sysctl de Arx necesita cgroup2 y este servidor no lo monta; el gate mira esas claves en cada "
        "vuelta",
    "start the server with systemd.unified_cgroup_hierarchy=1":
        "arranca el servidor con systemd.unified_cgroup_hierarchy=1",
    "this kernel did not take the program that decides who changes the sysctl programs; the gate checks its own on every "
    "round":
        "este núcleo no admitió el programa que decide quién cambia los de sysctl; el gate mira el suyo en cada vuelta",
    "Arx's sysctl program was no longer on the root cgroup: Arx put it back":
        "el programa de sysctl de Arx ya no estaba en el cgroup raíz: Arx lo volvió a poner",
    "only Arx's gate changes the sysctl programs of the cgroups while self-protection is on":
        "solo el gate de Arx cambia los programas de sysctl de los cgroups mientras la autoprotección está puesta",
    "it changes what others write to the kernel's settings":
        "cambia lo que otros escriben en los ajustes del núcleo",
    "it did not let Arx's program run next to it": "no dejaba que el de Arx corriera junto a él",
    "with it there, the kernel refused to set {key} to 1": "con él puesto, el núcleo no dejaba poner {key} en 1",
    "Arx removed a sysctl program that is not its own from the cgroup {cgroup}: {name} (id {id}, tag {tag}, loaded by uid "
    "{uid})":
        "Arx quitó del cgroup {cgroup} un programa de sysctl que no es suyo: {name} (id {id}, tag {tag}, lo cargó el uid "
        "{uid})",
    "load or open a sysctl program that changes what others write":
        "cargar o abrir un programa de sysctl que cambia lo que escriben otros",
    "while self-protection is on, a program like that is only for Arx's gate; those that only look can be used":
        "con la autoprotección puesta, un programa así solo lo tiene el gate de Arx; los que solo miran se pueden usar",
    "put a sysctl program on a cgroup": "poner un programa de sysctl en un cgroup",
    "Arx lets others be put once it has checked that no sysctl program of this server changes what others write; until "
    "then, only its own":
        "Arx deja poner otros cuando ha comprobado que ningún programa de sysctl de este servidor cambia lo que escriben "
        "los demás; hasta entonces, solo el suyo",
    "remove a sysctl program from a cgroup": "quitar un programa de sysctl de un cgroup",
    "only Arx's gate removes the sysctl programs of the cgroups while self-protection is on":
        "solo el gate de Arx quita los programas de sysctl de los cgroups mientras la autoprotección está puesta",
    "give kernel.sysrq functions it did not have on this server":
        "dar a kernel.sysrq funciones que no tenía en este servidor",
    "if it was you: sudo arx protect unlock, change it, and Arx keeps the new value":
        "si fuiste tú: sudo arx protect unlock, cámbialo, y Arx se queda con el valor nuevo",
    "change {key}": "cambiar {key}",
    "Arx's kernel programs need it at 1; if a file of /etc/sysctl.d sets it, take that line out":
        "los programas de Arx en el núcleo lo necesitan en 1; si lo pone un fichero de /etc/sysctl.d, quita esa línea",
    "no kernel program of Arx is used here": "aquí Arx no usa ningún programa del núcleo",
    "⚠ gate: Arx's kernel programs did not answer when checked; it keeps asking them":
        "⚠ gate: los programas de Arx en el núcleo no contestaron al comprobarlos; se les sigue preguntando",
    "its programs do not answer when the gate checks them":
        "sus programas no contestan cuando el gate los comprueba",
    "Arx's kernel programs do not answer when the gate checks them; the gate goes on with fanotify":
        "los programas de Arx en el núcleo no contestan cuando el gate los comprueba; el gate sigue con fanotify",
    "Arx checks every second that its kernel programs run; look at who changed the kernel's settings (sudo journalctl, "
    "/etc/sysctl.d)":
        "Arx comprueba cada segundo que sus programas del núcleo corren; mira quién cambió los ajustes del núcleo (sudo "
        "journalctl, /etc/sysctl.d)",
    "Arx's kernel programs did not answer when the gate started; now they do":
        "los programas de Arx en el núcleo no contestaban al arrancar el gate; ya contestan",
    "Arx's kernel programs did not answer for up to {s} s (times: {n}); now they do":
        "los programas de Arx en el núcleo no contestaron durante un máximo de {s} s (veces: {n}); ya contestan",
    "Arx keeps at 1 what its kernel programs need ({keys}), and checks every second that they run":
        "Arx mantiene en 1 lo que usan sus programas del núcleo ({keys}) y comprueba cada segundo que corren",
    "its gate says that Arx's kernel programs do not answer: they do not decide anything until they do":
        "su gate dice que los programas de Arx en el núcleo no contestan: hasta que lo hagan no deciden nada",
    "its gate says that Arx's kernel programs did not answer for a while since the last beat; now they do":
        "su gate dice que los programas de Arx en el núcleo no contestaron durante un rato desde el último latido; ya "
        "contestan",
    "Arx keeps at 1 what its kernel programs need ({keys})":
        "Arx mantiene en 1 lo que usan sus programas del núcleo ({keys})",
    "log and alert outside the host; Arx sets it back to 1 by itself":
        "registro y aviso fuera del equipo; Arx lo vuelve a poner en 1 por sí solo",
    "Arx's kernel programs need it: whoever changes it is worth knowing":
        "los programas de Arx en el núcleo lo usan: conviene saber quién lo cambia",
    # rc4 · puertas (doors): quién puede entrar y administrar
    "  ⚠ With --accept-lockout the account is locked even if nobody else can get in: then only your provider's "
    "console will.":
        "  ⚠ Con --accept-lockout la cuenta se bloquea aunque nadie más pueda entrar: entonces solo se entrará por la "
        "consola de tu proveedor.",
    "lock the account even if it could be the last one that can get in":
        "bloquear la cuenta aunque pueda ser la última que puede entrar",
    "the firewall was not looked at": "el cortafuegos no se ha mirado",
    "the account does not exist": "la cuenta no existe",
    "its shell does not let it in ({shell})": "su shell no la deja entrar ({shell})",
    "the account has expired": "la cuenta ha caducado",
    "its password expired long ago and the account is inactive":
        "su contraseña caducó hace tiempo y la cuenta está inactiva",
    "it must change its password and has none it can use":
        "tiene que cambiar su contraseña y no tiene ninguna que pueda usar",
    "it must change its password when it gets in, in a session with a terminal":
        "tiene que cambiar su contraseña al entrar, en una sesión con terminal",
    "/etc/nologin lets only root in": "/etc/nologin solo deja entrar a root",
    "its entry in /etc/shadow could not be read": "su línea de /etc/shadow no se pudo leer",
    "sshd is neither running nor enabled": "sshd no está en marcha ni habilitado",
    "sshd does not accept its own configuration: it would not start again":
        "sshd no acepta su propia configuración: no volvería a arrancar",
    "sshd listens only on this machine": "sshd solo escucha en esta máquina",
    "sshd refuses it (DenyUsers)": "sshd la rechaza (DenyUsers)",
    "sshd does not let it in (AllowUsers)": "sshd no la deja entrar (AllowUsers)",
    "sshd refuses its group (DenyGroups)": "sshd rechaza su grupo (DenyGroups)",
    "sshd does not let its groups in (AllowGroups)": "sshd no deja entrar a sus grupos (AllowGroups)",
    "sshd does not let root in that way (PermitRootLogin)": "sshd no deja entrar así a root (PermitRootLogin)",
    "its password is locked and sshd runs without PAM: it refuses the account, keys too":
        "su contraseña está bloqueada y sshd va sin PAM: rechaza la cuenta, también con llave",
    "PAM refuses the account": "PAM rechaza la cuenta",
    "PAM refuses to open its session": "PAM no le abre la sesión",
    "PAM refuses its password": "PAM rechaza su contraseña",
    "what PAM decides for it cannot be known here": "aquí no se puede saber qué decide PAM con ella",
    "sshd asks for more than it has (AuthenticationMethods)": "sshd pide más de lo que tiene (AuthenticationMethods)",
    "sshd asks for a method that cannot be checked here (AuthenticationMethods)":
        "sshd pide un método que aquí no se puede comprobar (AuthenticationMethods)",
    "sshd does not take keys": "sshd no acepta llaves",
    "it has no key that sshd would take": "no tiene ninguna llave que sshd acepte",
    "it has no password it can use": "no tiene una contraseña que pueda usar",
    "sshd does not take passwords": "sshd no acepta contraseñas",
    "sshd ignores its keys: someone else can write their file or a folder above it (StrictModes)":
        "sshd ignora sus llaves: otro puede escribir su fichero o una carpeta de encima (StrictModes)",
    "its keys file can be written by its group, and this sshd has not been measured with that":
        "su grupo puede escribir su fichero de llaves, y este sshd no se ha medido con eso",
    "its keys file could not be read in time, or it is too big to read whole":
        "su fichero de llaves no se leyó a tiempo, o es demasiado grande para leerlo entero",
    "sshd also takes keys from a command or from a certificate authority":
        "sshd también acepta llaves de una orden o de una autoridad de certificados",
    "what sshd applies to it could not be asked": "a sshd no se le pudo preguntar qué le aplica",
    "what sshd does with it depends on where it comes from, and that is not known":
        "lo que sshd hace con ella depende de desde dónde entre, y eso no se sabe",
    "sshd runs a fixed command for it (ForceCommand): it gets in, not to administer":
        "sshd le ejecuta una orden fija (ForceCommand): entra, pero no para administrar",
    "sshd shuts it in a folder (ChrootDirectory): it gets in, not to administer":
        "sshd la encierra en una carpeta (ChrootDirectory): entra, pero no para administrar",
    "its key only runs a fixed command": "su llave solo ejecuta una orden fija",
    "the line is a certificate authority, not a key": "la línea es una autoridad de certificados, no una llave",
    "its key has expired (expiry-time)": "su llave ha caducado (expiry-time)",
    "its key is tied to other addresses (from=)": "su llave está atada a otras direcciones (from=)",
    "its key is tied to addresses (from=) and where it comes from is not known":
        "su llave está atada a direcciones (from=) y no se sabe desde dónde entra",
    "sshd does not accept that type of key": "sshd no acepta ese tipo de llave",
    "its RSA key is shorter than sshd requires": "su llave RSA es más corta de lo que pide sshd",
    "its key is revoked": "su llave está revocada",
    "whether its key is revoked cannot be checked": "no se puede comprobar si su llave está revocada",
    "the key line cannot be read": "la línea de la llave no se puede leer",
    "sudo gives it nothing equivalent to root": "sudo no le da nada equivalente a root",
    "sudo could not be asked": "a sudo no se le pudo preguntar",
    "sudo asks for its password and it has none it can use":
        "sudo le pide su contraseña y no tiene ninguna que pueda usar",
    "sudo asks for another account's password (rootpw, targetpw or runaspw)":
        "sudo pide la contraseña de otra cuenta (rootpw, targetpw o runaspw)",
    "sudo needs a terminal and that way in gives none": "sudo necesita una terminal y esa vía no la da",
    "what doas lets it do cannot be known here": "aquí no se puede saber qué le deja hacer doas",
    "su asks for root's password": "su pide la contraseña de root",
    "it does not administer": "no administra",
    "Arx blocked the address it comes from": "Arx bloqueó la dirección desde la que entra",
    "this server is reached over SSH and it has not logged in on the console lately":
        "a este servidor se entra por SSH y esta cuenta no ha entrado por la consola últimamente",
    "no console login is running or enabled": "no hay ningún inicio de sesión de consola en marcha ni habilitado",
    "it was not in the accepted baseline before the incident, or it changed since":
        "no estaba en la línea base aceptada antes del incidente, o ha cambiado desde entonces",
    "Arx started watching it recently: it counts once the baseline is accepted or after a week without changes or "
    "incidents":
        "Arx empezó a vigilarlo hace poco: cuenta cuando se acepte la línea base o tras una semana sin cambios ni "
        "incidentes",
    "it could not be checked ({error})": "comprobarlo no fue posible ({error})",
    "{user}: does not count ({why})": "{user}: no cuenta ({why})",
    "{user}: can still get in ({via}) and administer": "{user}: aún puede entrar ({via}) y administrar",
    "'{user}' would be the last one who can get in and administer: locking it would leave you out of the server. "
    "Not locked":
        "«{user}» sería la última cuenta de administración que puede entrar: bloquearla te dejaría fuera del "
        "servidor. No se bloquea",
    "Nobody else can get in: only through your provider's console":
        "Nadie más puede entrar: solo por la consola de tu proveedor",
    "'{user}' is locked although it could be the last one who can get in: a person accepted it":
        "«{user}» se bloquea aunque pueda ser la última que puede entrar: lo aceptó una persona",
    "To lock it anyway (if nobody else can get in, only your provider's console will):  sudo arx authorize {pid} "
    "--accept-lockout":
        "Para bloquearla igualmente (si nadie más puede entrar, solo se entrará por la consola de tu proveedor):  "
        "sudo arx authorize {pid} --accept-lockout",
    "Arx's gate does not take process {pid} as {unit}: {why}":
        "el gate de Arx no toma el proceso {pid} como {unit}: {why}",
    "a process of Arx runs Arx's own program with the system's Python and nothing else, started by a unit whose settings do not change what it runs. If you changed the unit, keep only limits, priorities, order, restarts, isolation or a proxy; if it was not you, look at:  systemctl cat {unit}":
        "un proceso de Arx corre el programa de Arx con el Python del sistema y nada más, lanzado por una unidad cuyas opciones no cambian lo que corre. Si cambiaste tú la unidad, deja solo topes, prioridades, orden, reinicios, aislamiento o un proxy; si no fuiste tú, mira:  systemctl cat {unit}",
    "Arx's own connections do not have their exemption from its blocks: the kernel program that vouches for them is not in place ({why})":
        "las conexiones de Arx no tienen su exención de sus propios bloqueos: el programa del núcleo que responde por ellas no está puesto ({why})",
    "Arx tries again on each sweep, and meanwhile it still does not block the addresses it uses. See: arx doctor":
        "Arx lo vuelve a intentar en cada barrido, y mientras tanto sigue sin bloquear las direcciones que usa. Mira: arx doctor",
    "the system runs {path}, which starts Arx, through another program: {interpreter} (binfmt_misc rule {name})":
        "el sistema ejecuta {path}, que arranca a Arx, a través de otro programa: {interpreter} (regla {name} de binfmt_misc)",
    "such a rule applies to the whole system: that program runs in place of Arx's own at its next start":
        "una regla así vale para todo el sistema: ese programa se ejecuta en lugar del de Arx en su próximo arranque",
    "not checked: the gate has not heard from the guardian yet":
        "sin comprobar: el guardián aún no se lo ha dicho al gate",
    "Arx's own connections go ahead of its blocks":
        "las conexiones de Arx pasan por delante de sus bloqueos",
    "Arx's own connections do not go ahead of its blocks: this system does not give each service its own cgroup v2":
        "las conexiones de Arx no pasan por delante de sus bloqueos: este sistema no da a cada servicio su cgroup v2",
    "boot with systemd.unified_cgroup_hierarchy=1; meanwhile Arx does not block the addresses it uses":
        "arranca con systemd.unified_cgroup_hierarchy=1; mientras tanto, Arx no bloquea las direcciones que usa",
    "Arx's own connections do not go ahead of its blocks: {why}":
        "las conexiones de Arx no pasan por delante de sus bloqueos: {why}",
    "Arx tries again on its own, and meanwhile it does not block the addresses it uses; if it lasts, send this report (arx doctor --json)":
        "Arx lo vuelve a intentar solo, y mientras tanto no bloquea las direcciones que usa; si dura, manda este informe (arx doctor --json)",
    "accounts.require_key is off: what is critical is approved with the key and the 6-digit code. Add a security key to {names}:  sudo arx account key add  — and then:  {cmd}":
        "accounts.require_key está apagado: lo crítico se aprueba con la clave y el código de 6 cifras. Da de alta una llave de seguridad a {names}:  sudo arx account key add  — y después:  {cmd}",
    "accounts.require_key is off and every account has a key: to make what is critical always ask for it:  {cmd}":
        "accounts.require_key está apagado y todas las cuentas tienen llave: para que lo crítico la pida siempre:  {cmd}",
    "no Arx accounts yet:  sudo arx setup":
        "aún no hay cuentas de Arx:  sudo arx setup",
    "what is critical asks for a security key (accounts.require_key)":
        "lo crítico pide una llave de seguridad (accounts.require_key)",
    "Arx's gate did not take the change ({why}): nothing was changed":
        "el gate de Arx no tomó el cambio ({why}): no se cambió nada",
    "the accounts file":
        "el fichero de las cuentas",
    "the accounts mark in the configuration":
        "la marca de cuentas de la configuración",
    "the gate's mark that it governs with accounts":
        "la marca del gate de que gobierna con cuentas",
    "the gate's photo of the accounts":
        "la foto de las cuentas del gate",
    "the configuration the gate held as good":
        "la configuración que el gate tenía por buena",
    "account events in the sealed log":
        "eventos de cuentas en el registro sellado",
    "a sealed log that cannot be read":
        "un registro sellado que no se puede leer",
    "the TPM counter of an earlier Arx":
        "el contador del TPM de un Arx anterior",
    "the TPM, which does not answer now (try again in a minute)":
        "el TPM, que no contesta ahora (vuelve a probar en un minuto)",
    "sets pinned in bpffs by an earlier Arx":
        "conjuntos fijados en bpffs por un Arx anterior",
    "the sealed log says there was an earlier installation of Arx":
        "el registro sellado dice que hubo una instalación anterior de Arx",
    "this server already had Arx accounts ({traces}): no first account is created anew. Recover the superadmin with its 12 words:  sudo arx setup  (it asks for them). If you are reinstalling and nobody has them:  sudo arx setup --start-over  (critical, told on every channel; what was before has no continuity)":
        "este servidor ya tuvo cuentas de Arx ({traces}): no se crea otra primera cuenta. Recupera el superadmin con sus 12 palabras:  sudo arx setup  (las pide). Si estás reinstalando y nadie las tiene:  sudo arx setup --start-over  (crítico, avisado por todos los canales; lo de antes queda sin continuidad)",
    "Arx's gate still governs this server with its accounts: --start-over does not replace them. Recover the superadmin with its 12 words:  sudo arx setup":
        "el gate de Arx sigue gobernando este servidor con sus cuentas: --start-over no las sustituye. Recupera el superadmin con sus 12 palabras:  sudo arx setup",
    "the gate's state still holds the photo of the accounts and the gate does not answer: start it (sudo systemctl start arx-gate) and recover the superadmin with its 12 words:  sudo arx setup":
        "el estado del gate todavía guarda la foto de las cuentas y el gate no contesta: arráncalo (sudo systemctl start arx-gate) y recupera el superadmin con sus 12 palabras:  sudo arx setup",
    "the accounts file was rebuilt from the gate's photo and {name} recovered its account with its 12 words":
        "el fichero de las cuentas se rehízo desde la foto del gate y {name} recuperó su cuenta con sus 12 palabras",
    "🚨 Arx: the accounts file of this server was rebuilt from what the gate holds, and {name} recovered the superadmin with its 12 words. If it wasn't you, act now.":
        "🚨 Arx: el fichero de las cuentas de este servidor se rehízo desde lo que guarda el gate, y {name} recuperó el superadmin con sus 12 palabras. Si no fuiste tú, actúa ya.",
    "nobody on this server can check the 12 words now (no gate with the photo of the accounts): if you are reinstalling,  sudo arx setup --start-over":
        "nadie en este servidor puede comprobar ahora las 12 palabras (no hay un gate con la foto de las cuentas): si estás reinstalando,  sudo arx setup --start-over",
    "Arx's gate did not hand over its photo of the accounts ({why})":
        "el gate de Arx no dio su foto de las cuentas ({why})",
    "Arx accounts started over on this server: {name} is the new superadmin (by {by}); what was before ({traces}) has no continuity from here":
        "las cuentas de Arx empezaron de nuevo en este servidor: {name} es el superadmin nuevo (por {by}); lo de antes ({traces}) queda sin continuidad desde aquí",
    "🚨 Arx: the accounts of this server were started over and {name} is the new superadmin. What was before has no continuity. If it wasn't you, someone with root is taking over Arx on this server.":
        "🚨 Arx: las cuentas de este servidor empezaron de nuevo y {name} es el superadmin nuevo. Lo de antes queda sin continuidad. Si no fuiste tú, alguien con root se está quedando con Arx en este servidor.",
    "this server had Arx accounts and nobody has the superadmin's 12 words: start over (critical, told on every channel)":
        "este servidor tuvo cuentas de Arx y nadie tiene las 12 palabras del superadmin: empezar de nuevo (crítico, avisado por todos los canales)",
    "⚠ Starting over: what this server had before ({traces}) will have no continuity. It is recorded as critical and told on every channel.":
        "⚠ Empezar de nuevo: lo que tenía antes este servidor ({traces}) quedará sin continuidad. Se apunta como crítico y se avisa por todos los canales.",
    "free space where Arx keeps its state (df -h /var/lib/arx) and then:  sudo systemctl restart arx-gate":
        "libera espacio donde Arx guarda su estado (df -h /var/lib/arx) y después:  sudo systemctl restart arx-gate",
    "a systemd drop-in leaves /var/lib/arx read-only for arx-gate: look at  systemctl cat arx-gate , remove it, and then:  sudo systemctl daemon-reload && sudo systemctl restart arx-gate":
        "un drop-in de systemd deja /var/lib/arx de solo lectura para arx-gate: míralo con  systemctl cat arx-gate , quítalo y después:  sudo systemctl daemon-reload && sudo systemctl restart arx-gate",
    "\n⚠ This server already had Arx accounts ({traces}): no first account is created anew.":
        "\n⚠ Este servidor ya tuvo cuentas de Arx ({traces}): no se crea otra primera cuenta.",
    "   The superadmin recovers it with its 12 recovery words; Arx's gate checks them.":
        "   El superadmin la recupera con sus 12 palabras de recuperación; las comprueba el gate de Arx.",
    "   Its 12 recovery words: ":
        "   Sus 12 palabras de recuperación: ",
    "   ✓ {name} recovered. To change the settings, run  sudo arx setup  again (it asks for the account).":
        "   ✓ {name} recuperado. Para cambiar la configuración, vuelve a ejecutar  sudo arx setup  (pide la cuenta).",
    "   Nobody here can check the superadmin's 12 words now (no gate holds the photo of the accounts). If you are reinstalling and nobody has them:  sudo arx setup --start-over  (critical, told on every channel; what was before has no continuity)":
        "   Aquí nadie puede comprobar ahora las 12 palabras del superadmin (ningún gate guarda la foto de las cuentas). Si estás reinstalando y nadie las tiene:  sudo arx setup --start-over  (crítico, avisado por todos los canales; lo de antes queda sin continuidad)",
    "Arx's gate cannot write its state in /var/lib/arx ({why}): no account was created.":
        "el gate de Arx no puede escribir su estado en /var/lib/arx ({why}): no se creó ninguna cuenta.",
    "look at  journalctl -u arx-gate  and then:  sudo systemctl restart arx-gate":
        "mira  journalctl -u arx-gate  y después:  sudo systemctl restart arx-gate",
    "   Superadmin account name":
        "   Nombre de la cuenta del superadmin",
    "Each of those accounts gets back in with its 12 words: {cmds}":
        "cada una de esas cuentas vuelve a entrar con sus 12 palabras: {cmds}",
    "Each account, with:  sudo arx account recover <account>":
        "cada cuenta, con:  sudo arx account recover <cuenta>",
    "In Arx {to} only the account that signs this gets its code back.":
        "En Arx {to} solo la cuenta que firma esto recupera su código.",
    "The others with no code there ({names}) get back in with their 12 words:  sudo arx account recover <name>":
        "Las demás, sin código allí ({names}), vuelven a entrar con sus 12 palabras:  sudo arx account recover <nombre>",
    "{names} cannot get in there at all: their 12 words were saved with a cost Arx {to} cannot read. If one of them signs, only that one gets in":
        "{names} no pueden entrar allí de ningún modo: sus 12 palabras se guardaron con un coste que Arx {to} no lee. Si firma una de ellas, solo entra esa",
    'Arx uninstalled by {by}: its configuration, accounts, state and TPM counter are deleted; what is installed on this server after this is a new installation':
        'Arx desinstalado por {by}: se borran su configuración, sus cuentas, su estado y su contador del TPM; lo que se instale en este servidor después es una instalación nueva',
    "Arx's self-protection is on: open it first (sudo arx protect unlock)":
        'La autoprotección de Arx está activa: ábrela antes (sudo arx protect unlock)',
    'arx: removing Arx needs a permit:  sudo arx authorize-upgrade --remove':
        'arx: quitar Arx necesita un permiso:  sudo arx authorize-upgrade --remove',
    'the sealed log could not be closed ({e})':
        'el registro sellado no se pudo cerrar ({e})',
    "Arx's gate is still running: look at  systemctl status arx-gate":
        'el gate de Arx sigue en marcha: mira  systemctl status arx-gate',
    "the TPM did not delete Arx's counter ({e}); run  sudo arx uninstall  again":
        'el TPM no borró el contador de Arx ({e}); repite  sudo arx uninstall',
    'This needs root:  sudo arx uninstall':
        'Esto necesita root:  sudo arx uninstall',
    "✓ Arx's configuration, accounts, state and TPM counter are deleted. Now remove the package:  sudo apt purge arx  (or dnf remove arx)":
        '✓ Borrados la configuración, las cuentas, el estado y el contador del TPM de Arx. Ahora quita el paquete:  sudo apt purge arx  (o dnf remove arx)',
    '{d} could not be deleted ({e})':
        '{d} no se pudo borrar ({e})',
    'the pinned set {p} could not be removed ({e})':
        'el conjunto fijado {p} no se pudo quitar ({e})',
    '  Nothing after that was done; the TPM counter is still there, so a new installation asks for the 12 words. Fix it and run  sudo arx uninstall  again.':
        '  De ahí en adelante no se hizo nada; el contador del TPM sigue ahí, así que una instalación nueva pide las 12 palabras. Arréglalo y repite  sudo arx uninstall .',
    "Arx's counter in this server's TPM was removed while what its gate left here stayed: nobody does that in normal use (sudo arx uninstall removes the counter last, after everything else): self-protection takes from the disk only what does not loosen it":
        'el contador de Arx en el TPM de este servidor se quitó y lo que dejó aquí su gate se quedó: nadie hace eso en un uso normal (sudo arx uninstall quita el contador lo último, después de todo lo demás): la autoprotección toma del disco solo lo que no la afloja',
    'if it was not you, someone with root acted while the gate was stopped. If it was you, make the configuration yours with  sudo arx protect adopt':
        'si no fuiste tú, alguien con root actuó con el gate parado. Si fuiste tú, haz tuya la configuración con  sudo arx protect adopt',
    '; the TPM already remembered earlier counters (its new counter was born at {n}): from another Arx or from another program':
        '; el TPM ya recordaba contadores de antes (su contador nuevo nació en {n}): de otro Arx o de otro programa',
    "This server's TPM already remembered earlier counters (from another Arx or from another program): Arx starts here as a new installation. If nobody uninstalled Arx from this server, look into it.":
        'El TPM de este servidor ya recordaba contadores de antes (de otro Arx o de otro programa): Arx empieza aquí como una instalación nueva. Si nadie desinstaló Arx de este servidor, investígalo.',
    "remove Arx's configuration, accounts, state and TPM counter (with the permit of  arx authorize-upgrade --remove ), before removing the package":
        'borrar la configuración, las cuentas, el estado y el contador del TPM de Arx (con el permiso de  arx authorize-upgrade --remove ), antes de quitar el paquete',
    'All of them get in again with their codes when you come back to this version.':
        'Todas vuelven a entrar con sus códigos cuando vuelvas a esta versión.',
    "the set that guards Arx's secrets in the kernel has room for {n} files and one of Arx's signing keys did not fit: "
    "it stays out of it until the next reboot":
        "el conjunto que guarda en el núcleo los secretos de Arx tiene sitio para {n} ficheros y una de las llaves con "
        "las que firma Arx no cupo: se queda fuera hasta el próximo reinicio",
    "reboot when you can: the set made after it has room for all of them":
        "reinicia cuando puedas: el conjunto que se crea entonces tiene sitio para todas",
    "⚠ needrestart: its configuration for Arx's units could not be written ({e})":
        "⚠ needrestart: no se pudo escribir su configuración para las unidades de Arx ({e})",
    # 0.1.2 (secmem): los secretos que escribe la persona, por la entrada estándar o sin eco
    "read the one-time pairing code from standard input (without it, it is asked, not shown)":
        "lee el código de emparejamiento de un solo uso de la entrada estándar (sin esto, se pide sin mostrarlo)",
    "One-time pairing code (shown as ***): ":
        "Código de emparejamiento de un solo uso (se ve como ***): ",
    "No pairing code: run  arx witness pair  on the witness and type the code it prints.":
        "Sin código de emparejamiento: ejecuta  arx witness pair  en el testigo y escribe el código que imprime.",
    "read the enrollment token from standard input (without it, it is asked, not shown)":
        "lee el token de enrolamiento de la entrada estándar (sin esto, se pide sin mostrarlo)",
    "Enrollment token (shown as ***): ":
        "Token de enrolamiento (se ve como ***): ",
    "No enrollment token: copy it from the console and type it when asked.":
        "Sin token de enrolamiento: cópialo de la consola y escríbelo cuando te lo pida.",
    "read the key you bought (Polar) from standard input (without it, it is asked, not shown)":
        "lee la llave que compraste (Polar) de la entrada estándar (sin esto, se pide sin mostrarla)",
    "License key (shown as ***): ":
        "Llave de licencia (se ve como ***): ",
    "No license key: type the key you bought when asked.":
        "Sin llave de licencia: escribe la llave que compraste cuando te la pida.",
    "No license: Arx runs as Core (free). Activate with:  arx license activate  (it asks for the key)":
        "Sin licencia — Arx opera en Core (gratis). Actívala con:  arx license activate  (te pide la llave)",
    "  (it asks for the code; use the address at which that server reaches this one)":
        "  (te pide el código; usa la dirección con la que ese servidor llega a este)",
    "⚠ {who}: its memory could not be kept out of swap ({why}); the secrets it holds could reach the disk":
        "⚠ {who}: su memoria no se pudo dejar fuera del swap ({why}); los secretos que guarda podrían llegar al disco",
    'an uninstall of Arx that did not finish (sudo arx uninstall)':
        'una desinstalación de Arx que no terminó (sudo arx uninstall)',
    'an uninstall of Arx that {by} started and did not finish, finished now: its configuration, accounts, state and TPM counter are deleted':
        'una desinstalación de Arx que empezó {by} y no terminó, terminada ahora: se borran su configuración, sus cuentas, su estado y su contador del TPM',
    "a uprobe registered at {at} of {path} ({n} in all) is not at the start of a function (bpftrace func+N, or a library without symbols): Arx treats it as rewritten code. If it is your tracing, stop it or place it at the start of the function, then restart smbd; if nobody here traces smbd, investigate":
        "un uprobe registrado en {at} de {path} ({n} en total) no está al inicio de una función (bpftrace func+N, o una biblioteca sin símbolos): Arx lo trata como código reescrito. Si es tu trazado, páralo o ponlo al inicio de la función y reinicia smbd; si aquí nadie traza smbd, investiga",
    # ── 0.1.3 · F1: arx users y arx report ─────────────────────────────────────────────────────────────────────────────
    "a new account may be one you created: look at it (arx users explain) and decide":
        "una cuenta nueva puede ser una que acabas de crear: mírala (arx users explain) y decide",
    "who can log in or act on this server, how much harm each account could do and what looks suspicious (nothing is changed)":
        "quién puede entrar o actuar en este servidor, cuánto daño podría hacer cada cuenta y qué parece sospechoso (no cambia nada)",
    "also the accounts that cannot log in or act":
        "también las cuentas que no pueden entrar ni actuar",
    "one account in depth: what it can do, its timeline, what does not fit and a recommendation (with your AI if there is one)":
        "una cuenta a fondo: qué puede hacer, su línea de tiempo, lo que no encaja y una recomendación (con tu IA si la hay)",
    "the account name":
        "el nombre de la cuenta",
    "Arx's template, without asking the AI":
        "la plantilla de Arx, sin preguntar a la IA",
    "what Arx finds on this server: intrusions, miners, backdoors, rootkits, files no package installed, ports and accounts, and what is clean":
        "lo que Arx encuentra en este servidor: intrusiones, mineros, puertas traseras, rootkits, ficheros que no instaló ningún paquete, puertos y cuentas, y lo que está limpio",
    "text (default), md, json or pdf":
        "text (por defecto), md, json o pdf",
    "write it to a file (0600) instead of the screen":
        "escribirlo en un fichero (0600) en vez de en la pantalla",
    "Report: {sentence} (arx report)":
        "Informe: {sentence} (arx report)",
    "level|Critical":
        "Crítico",
    "level|High":
        "Alto",
    "level|Medium":
        "Medio",
    "level|Low":
        "Bajo",
    "level|No access":
        "Sin acceso",
    "It can do anything on the server, like the administrator.":
        "Puede hacer cualquier cosa en el servidor, como el administrador.",
    "It can install programs or change the system configuration.":
        "Puede instalar programas o cambiar la configuración del sistema.",
    "It can leave programs running in its name and open services.":
        "Puede dejar programas funcionando a su nombre y abrir servicios.",
    "It can log in, but cannot leave anything running or gain more permissions.":
        "Puede entrar, pero no dejar nada en marcha ni ganar más permisos.",
    "It cannot log in or act.":
        "No puede entrar ni actuar.",
    "Access: {what}":
        "Acceso: {what}",
    "{name} · {level} — \"{phrase}\", because {because}.":
        "{name} · {level} — «{phrase}», porque {because}.",
    "{name} has danger level {level} ({level_name}). {phrase} Reason: {because}.":
        "{name} tiene nivel de peligro {level} ({level_name}). {phrase} Motivo: {because}.",
    "it can start a container with the whole disk of the server inside":
        "puede arrancar un contenedor con el disco entero del servidor dentro",
    "it can start a virtual machine with the server's disk":
        "puede arrancar una máquina virtual con el disco del servidor",
    "it can read and write the disk directly, bypassing every permission":
        "puede leer y escribir el disco directamente, saltándose todos los permisos",
    "it reads the system logs, where passwords and keys sometimes appear":
        "lee los registros del sistema, donde a veces aparecen contraseñas y claves",
    "it reads the whole system journal, where passwords and keys sometimes appear":
        "lee el journal entero del sistema, donde a veces aparecen contraseñas y claves",
    "it can read the encrypted passwords of every account":
        "puede leer las contraseñas cifradas de todas las cuentas",
    "it cannot log in and runs nothing":
        "no puede entrar y no ejecuta nada",
    "{way} (and {n} other way(s))":
        "{way} (y {n} camino(s) más)",
    "▸ Arx: accounts and permissions ({n} accounts · nothing is changed)":
        "▸ Arx: cuentas y permisos ({n} cuentas · no se cambia nada)",
    "\n  An account in depth:  arx users explain <account>":
        "\n  Una cuenta a fondo:  arx users explain <cuenta>",
    "If you do not recognise this account or its logins, treat it as compromised: change its password, remove the SSH keys that are not yours and take away what gives it power (its group or its sudo rule). Then check what it left with  arx report.":
        "Si no reconoces esta cuenta o sus accesos, trátala como comprometida: cambia su contraseña, retira las llaves SSH que no sean tuyas y quítale lo que le da poder (su grupo o su regla de sudo). Después revisa lo que dejó con  arx report.",
    "▸ Arx: the account {name} in depth (nothing is changed)":
        "▸ Arx: la cuenta {name} a fondo (no se cambia nada)",
    "by your AI ({model})":
        "por tu IA ({model})",
    "from Arx's template (no AI configured or no answer)":
        "con la plantilla de Arx (no hay IA configurada o no contestó)",
    "\n  In plain words, {by}:":
        "\n  En llano, {by}:",
    "\n  What does not fit:":
        "\n  Lo que no encaja:",
    "\n  Recommendation:":
        "\n  Recomendación:",
    ", without a password":
        ", sin contraseña",
    "doas lets it run some commands as administrator":
        "doas le deja ejecutar algunas órdenes como administrador",
    " and {n} more":
        " y {n} más",
    "the baseline was sealed":
        "sellar la línea base",
    "Arx started watching the accounts":
        "que Arx empezara a vigilar las cuentas",
    ", during the maintenance pause opened by {by}":
        ", durante la pausa de mantenimiento que abrió {by}",
    ", outside any Arx account window":
        ", fuera de cualquier ventana de una cuenta de Arx",
    "expired account":
        "cuenta caducada",
    "last login {day} from {origin}":
        "último acceso {day} desde {origin}",
    "listens on {ports}":
        "escucha en {ports}",
    "arx users needs root (it reads /etc/shadow, sudo of every account and their SSH keys)":
        "arx users necesita root (lee /etc/shadow, el sudo de cada cuenta y sus llaves SSH)",
    "\n  {n} account(s) cannot log in or act: {names}":
        "\n  {n} cuenta(s) no pueden entrar ni actuar: {names}",
    "  (see them all with  arx users --all)":
        "  (verlas todas:  arx users --all)",
    "Nothing about it looks unusual.":
        "Nada en ella parece fuera de lo normal.",
    "{n} thing(s) about it do not fit.":
        "{n} cosa(s) de ella no encajan.",
    "Check that the signals are yours (a key you added, a login you made). If they are not, change its password and remove the keys you do not know.":
        "Comprueba que las señales son tuyas (una llave que añadiste, un acceso que hiciste). Si no lo son, cambia su contraseña y retira las llaves que no conozcas.",
    "There is no account {name} on this server. See them all with:  arx users":
        "No hay ninguna cuenta {name} en este servidor. Míralas todas con:  arx users",
    "\n  What gives it that level:":
        "\n  Lo que le da ese nivel:",
    "\n  Timeline:":
        "\n  Línea de tiempo:",
    "\n  Facts it relied on: {ids} (see them with  arx users explain {name} --json)":
        "\n  Hechos en los que se apoya: {ids} (verlos:  arx users explain {name} --json)",
    "doas lets it act as administrator":
        "doas le deja actuar como administrador",
    "it can run {paths}, which runs as administrator (set-uid) and was installed by no package":
        "puede ejecutar {paths}, que corre como administrador (set-uid) y no lo instaló ningún paquete",
    "its own services keep running when it is not logged in (linger)":
        "sus propios servicios siguen en marcha aunque no haya entrado (linger)",
    "it runs containers without root":
        "ejecuta contenedores sin root",
    "it runs the service {unit}":
        "ejecuta el servicio {unit}",
    "it appeared after {ref} (first seen {day}){how}":
        "apareció después de {ref} (vista por primera vez el {day}){how}",
    "it has uid 0 but it is not root":
        "tiene uid 0 pero no es root",
    "its uid {uid} is also used by {others}":
        "su uid {uid} también lo usa {others}",
    "its password is empty: anyone can log in as it":
        "su contraseña está vacía: cualquiera puede entrar como ella",
    "it can log in over SSH with just a password (no second factor)":
        "puede entrar por SSH solo con contraseña (sin segundo factor)",
    "related to a finding of the report: {detail}":
        "relacionada con un hallazgo del informe: {detail}",
    "new account {user} ({level}): {because}":
        "cuenta nueva {user} ({level}): {because}",
    "no login shell":
        "sin shell de entrada",
    "none now":
        "ninguno ahora",
    "Arx saw the account for the first time":
        "Arx vio la cuenta por primera vez",
    "its password was set or changed":
        "se puso o cambió su contraseña",
    "first login in the records, from {origin}":
        "primer acceso en los registros, desde {origin}",
    "It has a lot of power and nothing unusual. Make sure it still needs it; if not, take away its group or its sudo rule.":
        "Tiene mucho poder y nada fuera de lo normal. Asegúrate de que lo sigue necesitando; si no, quítale el grupo o la regla de sudo.",
    "Nothing to do: Arx keeps watching it.":
        "Nada que hacer: Arx la sigue vigilando.",
    "it can run anything as administrator with sudo{np}{via}":
        "puede ejecutar cualquier cosa como administrador con sudo{np}{via}",
    "it can run {path}, which has the capability {caps} and can turn into the administrator":
        "puede ejecutar {path}, que tiene la capacidad {caps} y puede convertirse en el administrador",
    "it can run {path}, which has the capability {caps}":
        "puede ejecutar {path}, que tiene la capacidad {caps}",
    "it can change {path}, which the service {unit} runs as administrator":
        "puede cambiar {path}, que el servicio {unit} ejecuta como administrador",
    "it can change {path}, which the service {unit} runs":
        "puede cambiar {path}, que ejecuta el servicio {unit}",
    "it can change the code of the website in {path}":
        "puede cambiar el código de la web en {path}",
    "it can log in with a password":
        "puede entrar con contraseña",
    "it can log in with {n} SSH key(s)":
        "puede entrar con {n} llave(s) SSH",
    "it can log in, but only to a restricted shell ({shell})":
        "puede entrar, pero solo a una shell restringida ({shell})",
    "it has its own scheduled tasks (crontab)":
        "tiene tareas programadas propias (crontab)",
    "it runs {n} program(s) now ({names})":
        "ejecuta {n} programa(s) ahora ({names})",
    "it is the administrator account (root)":
        "es la cuenta del administrador (root)",
    "it has uid 0: it is the administrator under another name":
        "tiene uid 0: es el administrador con otro nombre",
    "it is in the {group} group: {what}":
        "está en el grupo {group}: {what}",
    "its SSH keys changed {d} day(s) ago ({file})":
        "sus llaves SSH cambiaron hace {d} día(s) ({file})",
    "it logged in from {origin}, a network Arx had not seen for it ({day})":
        "entró desde {origin}, una red que Arx no le conocía ({day})",
    "it was inactive for {d} days and became active again on {day}":
        "estuvo {d} días inactiva y volvió a entrar el {day}",
    "it is now in the {group} group, which it was not in when the baseline was sealed":
        "ahora está en el grupo {group}, en el que no estaba al sellar la línea base",
    "it was created during the maintenance pause opened by {by}: check it is the one you expected (arx users explain {user})":
        "se creó durante la pausa de mantenimiento que abrió {by}: comprueba que es la que esperabas (arx users explain {user})",
    "an account with this much power that nobody announced is how an intruder stays: look at it with  arx users explain {user}":
        "una cuenta con tanto poder que nadie anunció es como se queda un intruso: mírala con  arx users explain {user}",
    "password":
        "contraseña",
    "Signals: {list}":
        "Señales: {list}",
    "{file} was last changed":
        "última modificación de {file}",
    "login from {origin}{how}":
        "acceso desde {origin}{how}",
    "with sudo it can run {cmd}{np}, which can open an administrator shell":
        "con sudo puede ejecutar {cmd}{np}, que permite abrir una shell de administrador",
    "it can log in without a password (its password is empty)":
        "puede entrar sin contraseña (la tiene vacía)",
    "it can log in only to run a fixed command (SSH key with command=)":
        "puede entrar solo para ejecutar una orden fija (llave SSH con command=)",
    "EMPTY password":
        "contraseña VACÍA",
    "{n} SSH key(s)":
        "{n} llave(s) SSH",
    "{n} SSH key(s) (SSH does not let it in)":
        "{n} llave(s) SSH (SSH no la deja entrar)",
    "with sudo it can use the package manager ({cmd}){np}, which lets it act as the administrator":
        "con sudo puede usar el gestor de paquetes ({cmd}){np}, que permite actuar como administrador",
    "SSH key {fp} was added after the baseline was sealed":
        "la llave SSH {fp} se añadió después de sellar la línea base",
    "password locked":
        "contraseña bloqueada",
    " (group {group})":
        " (grupo {group})",
    "with sudo it can manage the services ({cmd}){np}, which lets it act as the administrator":
        "con sudo puede manejar los servicios ({cmd}){np}, que permite actuar como administrador",
    "with sudo it can run as administrator: {cmd}{np}":
        "con sudo puede ejecutar como administrador: {cmd}{np}",
    "the connections of every process, shells talking to the outside, addresses the vaccines flag, the access log of the last 14 days and what the guard saw in the last 7 days":
        "las conexiones de cada proceso, shells que hablan con fuera, direcciones que señalan las vacunas, el registro de accesos de los últimos 14 días y lo que vio el guardián en los últimos 7",
    "every running program, by its name and its command line, and what the guard saw in the last 7 days":
        "cada programa en marcha, por su nombre y su línea de órdenes, y lo que vio el guardián en los últimos 7 días",
    "cron, systemd, shell start-up files, rc.local, ld.so.preload, repositories, sshd, accounts with uid 0, empty passwords, recent SSH keys and set-uid programs":
        "cron, systemd, los ficheros de inicio de la shell, rc.local, ld.so.preload, repositorios, sshd, cuentas con uid 0, contraseñas vacías, llaves SSH recientes y programas set-uid",
    "the system programs against their packages, kernel modules and taint, kernel hooks, hidden processes, BPF programs and hidden ports":
        "los programas del sistema contra sus paquetes, los módulos y las marcas del núcleo, los ganchos del núcleo, procesos escondidos, programas BPF y puertos escondidos",
    "the programs in the system folders (bin, sbin, libexec, cron, init.d, profile.d, motd) against the package database":
        "los programas de las carpetas del sistema (bin, sbin, libexec, cron, init.d, profile.d, motd) contra la base de paquetes",
    "every listening port, the program and the account behind it, and whether it was in the baseline":
        "cada puerto en escucha, el programa y la cuenta que hay detrás, y si estaba en la línea base",
    "every account: how much harm it could do and what looks suspicious":
        "cada cuenta: cuánto daño podría hacer y qué parece sospechoso",
    "If you do not recognise it, treat the server as compromised: change the passwords of the accounts involved and look at each one with  arx users explain <account>.":
        "Si no lo reconoces, trata el servidor como comprometido: cambia las contraseñas de las cuentas implicadas y mira cada una con  arx users explain <cuenta>.",
    "Someone is using this server to mine for their own profit: find how they got in (the accounts and backdoors sections) and remove the miner and whatever starts it.":
        "Alguien usa este servidor para minar en su provecho: busca cómo entró (las secciones de cuentas y de puertas traseras) y quita el minero y lo que lo arranca.",
    "Check that each item is yours. If it is not, it is how the attacker comes back: remove it and change the passwords of the accounts that can write there.":
        "Comprueba que cada elemento es tuyo. Si no lo es, es por donde vuelve el atacante: quítalo y cambia las contraseñas de las cuentas que pueden escribir ahí.",
    "A rootkit hides the attacker from the system's own tools. The safe way out is to reinstall the server and restore your data from a backup.":
        "Un rootkit esconde al atacante de las propias herramientas del sistema. La salida segura es reinstalar el servidor y recuperar tus datos de una copia.",
    "If you did not put it there, look at it with  arx scan <file>  before it runs again.":
        "Si no lo pusiste tú, analízalo con  arx scan <fichero>  antes de que vuelva a ejecutarse.",
    "If you do not know the program that opened it, stop it and find out who started it.":
        "Si no conoces el programa que lo abrió, páralo y averigua quién lo arrancó.",
    "Look at it in depth with  arx users explain <account>: if you do not recognise it, change its password and take away what gives it power.":
        "Mírala a fondo con  arx users explain <cuenta>: si no la reconoces, cambia su contraseña y quítale lo que le da poder.",
    "after the installation":
        "tras la instalación",
    "after sealing the baseline":
        "tras sellar la línea base",
    "on request":
        "a petición",
    "Intrusions and attacks in progress":
        "Intrusiones y ataques en curso",
    "Miners":
        "Mineros",
    "Backdoors and persistence":
        "Puertas traseras y persistencias",
    "Rootkits":
        "Rootkits",
    "Files no package installed":
        "Ficheros que no instaló ningún paquete",
    "Ports":
        "Puertos",
    "Accounts":
        "Cuentas",
    "There are {n} thing(s) to look at today.":
        "Hay {n} cosa(s) que mirar hoy.",
    "{total} accounts: {crit} can do anything on the server and {high} can install programs or change the configuration.":
        "{total} cuentas: {crit} pueden hacer cualquier cosa en el servidor y {high} pueden instalar programas o cambiar la configuración.",
    "file":
        "fichero",
    "process":
        "proceso",
    "origin":
        "origen",
    "date":
        "fecha",
    "owner":
        "dueño",
    "port":
        "puerto",
    "package":
        "paquete",
    "points to":
        "apunta a",
    "address":
        "dirección",
    "response:":
        "respuesta:",
    "module":
        "módulo",
    "files":
        "ficheros",
    "bytes":
        "bytes",
    "▸ Arx report · {host} · {at} · {moment}":
        "▸ Informe de Arx · {host} · {at} · {moment}",
    "  Repeat it:  arx report  ·  one account in depth:  arx users explain <account>  ·  save it:  arx report --format pdf -o report.pdf":
        "  Repetirlo:  arx report  ·  una cuenta a fondo:  arx users explain <cuenta>  ·  guardarlo:  arx report --format pdf -o informe.pdf",
    "critical {crit} · high {high} · medium {med} · low {low}":
        "críticos {crit} · altos {high} · medios {med} · bajos {low}",
    "Nothing points to an intrusion; {n} thing(s) are worth a look.":
        "Nada indica una intrusión; {n} cosa(s) merecen un vistazo.",
    "I found nothing that points to an intrusion.":
        "No he encontrado nada que indique una intrusión.",
    "{section}: {n} to look at; the most important: {title}":
        "{section}: {n} que mirar; lo más importante: {title}",
    "Accounts ({n}): {levels}":
        "Cuentas ({n}): {levels}",
    "arx report needs root (it reads every process, /etc/shadow, the kernel and every account)":
        "arx report necesita root (lee todos los procesos, /etc/shadow, el núcleo y todas las cuentas)",
    "▸ Arx is reviewing this server (it changes nothing; it takes a minute)…":
        "▸ Arx está revisando este servidor (no cambia nada; tarda un minuto)…",
    "✓ Report saved in {path} (0600)":
        "✓ Informe guardado en {path} (0600)",
    "\nThe report of what Arx finds on this server:  sudo arx report":
        "\nEl informe de lo que Arx encuentra en este servidor:  sudo arx report",
    "The report with what Arx learned:  sudo arx report":
        "El informe con lo que Arx aprendió:  sudo arx report",
    "Report after sealing: {sentence} (see it:  arx report)":
        "Informe tras sellar: {sentence} (verlo:  arx report)",
    "the package database could not be read: the files were not compared":
        "no se pudo leer la base de paquetes: los ficheros no se compararon",
    "account {name} ({level}): {signals}":
        "cuenta {name} ({level}): {signals}",
    "the check could not run":
        "la comprobación no pudo hacerse",
    "high":
        "alta",
    "medium":
        "media",
    "low":
        "baja",
    "what to do: {todo}":
        "qué hacer: {todo}",
    "In plain words, by your AI ({model}):":
        "En llano, por tu IA ({model}):",
    "In plain words:":
        "En llano:",
    "What is clean (checked, nothing found):":
        "Lo que está limpio (comprobado, sin hallazgos):",
    "Arx report":
        "Informe de Arx",
    "Nothing found. Checked: {what}.":
        "Nada encontrado. Se comprobó: {what}.",
    "In plain words":
        "En llano",
    "   ⚠ The report could not finish ({e}). Repeat it with:  arx report":
        "   ⚠ El informe no pudo terminar ({e}). Repítelo con:  arx report",
    "See what the guard saw and did:  arx explain {id}":
        "Mira lo que vio e hizo el guardián:  arx explain {id}",
    "{path} points to {target}, a place anyone can write":
        "{path} apunta a {target}, un sitio en el que cualquiera escribe",
    "a program in the system folders that anyone can replace runs whatever they put there":
        "un programa de las carpetas del sistema que cualquiera puede sustituir ejecuta lo que pongan ahí",
    "{exe} listens on {port} and no package installed it":
        "{exe} escucha en {port} y no lo instaló ningún paquete",
    "a listener nobody installed is a door someone opened by hand":
        "algo que escucha y que nadie instaló es una puerta que alguien abrió a mano",
    "{title} · {n} to look at":
        "{title} · {n} que mirar",
    "{title} · nothing found":
        "{title} · nada encontrado",
    "certainty: {c} · what to do: {todo}":
        "certeza: {c} · qué hacer: {todo}",
    "… and {n} more (all of them:  arx report --format json)":
        "… y {n} más (todos:  arx report --format json)",
    "listening now ({n}):":
        "en escucha ahora ({n}):",
    "What is clean":
        "Lo que está limpio",
    "Could not write {path} ({e})":
        "No se pudo escribir {path} ({e})",
    "{path} was installed by hand (no package)":
        "{path} se instaló a mano (sin paquete)",
    "programs installed by hand usually live here; check you know it":
        "aquí suelen estar los programas instalados a mano; comprueba que lo conoces",
    "{path} is in a system folder but no package installed it":
        "{path} está en una carpeta del sistema pero no lo instaló ningún paquete",
    "what the distribution installs comes from a package; a loose program here is either yours or someone else's":
        "lo que instala la distribución viene de un paquete; un programa suelto aquí o es tuyo o es de otro",
    "{port} listens to everyone and was not there when the baseline was sealed ({program})":
        "{port} escucha a todo el mundo y no estaba al sellar la línea base ({program})",
    "a new door to the outside: check it is a service you started":
        "una puerta nueva hacia fuera: comprueba que es un servicio que arrancaste tú",
    "evidence: {ev}":
        "evidencia: {ev}",
    " · in the baseline":
        " · en la línea base",
    " · new since the baseline":
        " · nuevo desde la línea base",
    "certainty":
        "certeza",
    "what to do":
        "qué hacer",
    "program":
        "programa",
    "baseline":
        "línea base",
    "new":
        "nuevo",
    "because":
        "porque",
    "why it matters":
        "por qué importa",
    "evidence":
        "evidencia",
    "no package":
        "sin paquete",
    "{title} · nothing serious; {n} worth knowing":
        "{title} · nada grave; {n} que conviene conocer",
    "{n} for your information ({where}): {names}":
        "{n} a título informativo ({where}): {names}",
    # 0.1.3 · F1, revisión independiente (rev-013-f1)
    "it can start a privileged pod, which sees the whole server":
        "puede arrancar un pod con privilegios, que ve el servidor entero",
    "it can read and write the kernel's memory":
        "puede leer y escribir la memoria del núcleo",
    "it can use the server's virtualization to run virtual machines with its own permissions; it does not give the administrator's":
        "puede usar la virtualización del servidor para ejecutar máquinas virtuales con sus propios permisos; no da los del administrador",
    " (a rule for every account)":
        " (una regla para todas las cuentas)",
    "polkit treats it as an administrator ({file}){who}":
        "polkit la trata como administradora ({file}){who}",
    "a polkit rule lets it do what the administrator does: run programs, manage services or install unsigned software ({file}){who}":
        "una regla de polkit le deja hacer lo que hace el administrador: ejecutar programas, manejar servicios o instalar software sin firma ({file}){who}",
    "a polkit rule lets it install software ({file}){who}":
        "una regla de polkit le deja instalar software ({file}){who}",
    "it can change {paths}, something the system runs or trusts as the administrator":
        "puede cambiar {paths}, algo que el sistema ejecuta o da por bueno como administrador",
    "it can create files in {paths}, where the system runs or trusts what it finds as the administrator":
        "puede crear ficheros en {paths}, donde el sistema ejecuta o da por bueno lo que encuentra, como administrador",
    "it can change {path}, which root runs from {file}":
        "puede cambiar {path}, que root ejecuta desde {file}",
    "any group":
        "cualquier grupo",
    "it can log in with the SSH keys a program gives ({cmd})":
        "puede entrar con las llaves SSH que da un programa ({cmd})",
    "with sudo it can act as {user}, a {level} account":
        "con sudo puede actuar como {user}, una cuenta de nivel {level}",
    "SSH keys from a program":
        "llaves SSH de un programa",
    "it can run {path}, which runs as administrator (set-uid) and lets whoever runs it act as administrator":
        "puede ejecutar {path}, que corre como administrador (set-uid) y deja actuar como administrador a quien lo ejecuta",
    "it can log in with its directory password":
        "puede entrar con su contraseña del directorio",
    "it can change {path}, of {user}, a {level} account":
        "puede cambiar {path}, de {user}, una cuenta de nivel {level}",
    "directory password":
        "contraseña del directorio",
    "with sudo it can act as the group {group}{np}":
        "con sudo puede actuar como el grupo {group}{np}",
    "the listening ports could not be read":
        "no se pudieron leer los puertos en escucha",
    "this server also takes accounts from a directory ({src}): those that log in or act here are assessed like the rest":
        "este servidor también toma cuentas de un directorio ({src}): las que entran o actúan aquí se valoran como las demás",
    "sudo did not answer for it; check it with  sudo -l -U {name}":
        "sudo no contestó por ella; compruébalo con  sudo -l -U {name}",
    "the package database did not answer for these set-uid programs; they are checked again on the next run: {paths}":
        "la base de paquetes no contestó por estos programas set-uid; se vuelven a comprobar en la pasada siguiente: "
        "{paths}",
    "{file} points to {target}, inside its folder, which is not a regular file of its own: sshd follows that link":
        "{file} apunta a {target}, dentro de su carpeta, que no es un fichero regular suyo: sshd sigue ese enlace",
    "{file} has {n} line(s) of more than {mb} MiB, far above anything normal":
        "{file} tiene {n} línea(s) de más de {mb} MiB, muy por encima de lo normal",
    "it can run {path}, which runs as administrator (set-uid) and is not the file its package installed":
        "puede ejecutar {path}, que corre como administrador (set-uid) y no es el fichero que instaló su paquete",
    "Arx has not sealed the packages of these set-uid programs yet (its first package pass comes shortly); arx report checks them now: {paths}":
        "Arx aún no ha sellado los paquetes de estos programas set-uid (su primera pasada por los paquetes llega enseguida); arx report los comprueba ahora: {paths}",
    "these set-uid programs come from a package update still being sealed; they are checked again when it is: {paths}":
        "estos programas set-uid vienen de una actualización de paquetes que aún se está sellando; se vuelven a comprobar cuando acabe: {paths}",
    "these set-uid programs belong to packages Arx sealed on first use and has not yet verified against the signed repository; arx report checks them now: {paths}":
        "estos programas set-uid son de paquetes que Arx selló en el primer uso y aún no ha verificado contra el repositorio firmado; arx report los comprueba ahora: {paths}",
    "the signed repository could not be reached to check these set-uid programs; they are checked again on the next package pass: {paths}":
        "no se pudo consultar el repositorio firmado para comprobar estos programas set-uid; se vuelven a comprobar en la próxima pasada por los paquetes: {paths}",
    "its line in {file} measures {mb} MiB, far above anything normal":
        "su línea en {file} mide {mb} MiB, muy por encima de lo normal",
    "checking these set-uid programs against the signed repository took too long now; they are checked again on the next package pass: {paths}":
        "comprobar estos programas set-uid contra el repositorio firmado tardó demasiado ahora; se vuelven a comprobar en la próxima pasada por los paquetes: {paths}",
    "the installed version of the package of these set-uid programs is no longer in its signed repository: {paths}":
        "la versión instalada del paquete de estos programas set-uid ya no está en su repositorio firmado: {paths}",
    "the package of these set-uid programs comes from a repository without a trusted signature: {paths}":
        "el paquete de estos programas set-uid viene de un repositorio sin una firma de confianza: {paths}",
    "the package of these set-uid programs is signed by a third-party repository, not by your distribution: {paths}":
        "el paquete de estos programas set-uid lo firma un repositorio de terceros, no tu distribución: {paths}",
    "these set-uid programs come from a distribution whose archive keys do not ship with Arx; they stay unchecked: {paths}":
        "estos programas set-uid vienen de una distribución cuyas llaves de archivo no trae Arx; quedan sin comprobar: {paths}",
    "{repos} signs with its own key ({fpr}), not with your distribution's: Arx does not take it as proof for set-uid programs":
        "{repos} firma con su propia llave ({fpr}), no con la de tu distribución: Arx no la toma como prueba para los programas set-uid",
    "{n} apt key(s) that are not your distribution's and sign none of your repositories: {files}":
        "{n} llave(s) de apt que no son de tu distribución ni firman ninguno de tus repositorios: {files}",
    "{n} program(s) with privileges that say they belong to a package; Arx has not been able to check them yet: {paths}":
        "{n} programa(s) con privilegios que dicen ser de un paquete; Arx aún no ha podido comprobarlos: {paths}",
    "a key planted before Arx was installed would make a forged package look signed; Arx does not use these to check set-uid programs":
        "una llave plantada antes de instalar Arx haría pasar por firmado un paquete falso; Arx no las usa para comprobar los programas set-uid",
    "Check them with  dpkg --verify <package>  (rpm -V on RHEL), for example  dpkg --verify {pkg}; Arx checks them again in its next package pass.":
        "Compruébalos con  dpkg --verify <paquete>  (rpm -V en RHEL), por ejemplo  dpkg --verify {pkg}; Arx los vuelve a comprobar en su próxima pasada por los paquetes.",
    "Check where each one comes from (the repository that asked you to add it); remove the ones you do not recognise.":
        "Mira de dónde viene cada uno (el repositorio que te pidió añadirlo); quita los que no reconozcas.",
    "its SSH keys are behind a link: {file} → {target}":
        "sus llaves SSH están detrás de un enlace: {file} → {target}",
    "it can log in with the SSH keys of {file}, a link that sshd follows (to {target})":
        "puede entrar con las llaves SSH de {file}, un enlace que sshd sigue (a {target})",
    "{file} points to {target}, outside its folder or of another owner: sshd follows that link":
        "{file} apunta a {target}, fuera de su carpeta o de otro dueño: sshd sigue ese enlace",
    "{file} measures {mb} MiB, far above a normal authorized_keys":
        "{file} mide {mb} MiB, muy por encima de un authorized_keys normal",
    "sudo did not answer for {n} account(s): {names}":
        "sudo no contestó para {n} cuenta(s): {names}",
    "what sudo gives these accounts could not be read now":
        "lo que sudo da a estas cuentas no se pudo leer ahora",
    "Check them with  sudo -l -U <account>  (if sudo uses a directory, check that it answers).":
        "Compruébalas con  sudo -l -U <cuenta>  (si sudo usa un directorio, comprueba que contesta).",
    # 0.1.3 (F1, §9-5): cada cuenta nueva y cada cambio de nivel
    "more or less power may be the change you made: look at it (arx users explain) and decide":
        "más o menos poder puede ser el cambio que hiciste tú: míralo (arx users explain) y decide",
    "account {user} went from {old} to {new}: {because}":
        "la cuenta {user} pasó de {old} a {new}: {because}",
    "it changed during the maintenance pause opened by {by}: check it was the change you expected (arx users explain {user})":
        "cambió durante la pausa de mantenimiento que abrió {by}: comprueba que es el cambio que esperabas (arx users explain {user})",
    "more power for an account that nobody announced is how an intruder settles: look at it with  arx users explain {user}":
        "más poder para una cuenta sin que nadie lo anunciara es como se instala un intruso: mírala con  arx users explain {user}",
    "the account can do less than before":
        "la cuenta puede hacer menos que antes",
    "a new account on the server: if you did not create it, look at it with  arx users explain {user}":
        "una cuenta nueva en el servidor: si no la creaste tú, mírala con  arx users explain {user}",
    "it no longer has what made it {old} ({before})":
        "ya no tiene lo que le daba el nivel {old} ({before})",
    "Accounts: {parts} (arx users)":
        "Cuentas: {parts} (arx users)",
    "new: {names}":
        "nuevas: {names}",
    "level changes: {moves}":
        "cambios de nivel: {moves}",
    # campo 0.1.2rc3 (detección): H4, H6, H9, H12, H14, H17, H18, H19, H20
    "  ⚠ {path} could not be written ({err}): it waits in memory and is written on the next turn":
        "  ⚠ no se pudo escribir {path} ({err}): espera en memoria y se escribe en la vuelta siguiente",
    "confine the service: no outbound network, it keeps running (it comes back when the update passes the trust "
    "checks; if it fails them, until you decide)":
        "confinar el servicio: sin red de salida, sigue funcionando (la recupera cuando la actualización pasa las "
        "pruebas de confianza; si no las pasa, hasta que decidas)",
    "public seal of the log":
        "sello público del registro",
    "package seal":
        "sello de los paquetes",
    "maintainer keys":
        "llaves del mantenedor",
    "log rotation":
        "rotación del registro",
    "log compaction":
        "compactación del registro",
    "vaccines":
        "vacunas",
    "    (and Arx's own records of the last 24 h: {what})":
        "    (y lo que Arx anotó de sí mismo en 24 h: {what})",
    "⚠ gate: the kernel cover could not be rebuilt with the process lineage ({e})":
        "⚠ gate: no se pudo rehacer la cobertura del núcleo con el linaje de procesos ({e})",
    "(empty)":
        "(vacío)",
    "network channel":
        "canal de la red",
    "decoy channel":
        "canal de los señuelos",
    "{vid} updated (+{n})":
        "{vid} actualizada (+{n})",
    "{channel}: {what}":
        "{channel}: {what}",
    "not verified against the signature yet (the guard does it in the background)":
        "aún sin verificar contra la firma (lo hace el guardián en segundo plano)",
    "confined without outbound network: {what}. It keeps running; its network comes back by itself when the update "
    "passes the trust checks (if it fails them, you decide)":
        "confinado sin red saliente: {what}. Sigue funcionando; recupera la red solo cuando la actualización pasa las "
        "pruebas de confianza (si no las pasa, decides tú)",
    # campo 0.1.2rc3 (H4, segunda parte): la fuerza bruta contra Samba por sus conexiones, y la auditoría propuesta
    "{n} connections to Samba (SMB) from {ip} completed and closed within minutes, with no login accepted from "
    "there: one connection per password tried":
        "{n} conexiones a Samba (SMB) desde {ip} completas y cerradas en pocos minutos, sin ningún inicio de sesión "
        "aceptado desde allí: una conexión por contraseña probada",
    "Samba already writes its logins: nothing to change":
        "Samba ya escribe sus inicios de sesión: no hay nada que cambiar",
    "not applied: {conf} has no [global] section":
        "no aplicado: {conf} no tiene sección [global]",
    "not applied: Samba does not accept it (testparm). It was left as it was":
        "no aplicado: Samba no lo acepta (testparm). Se ha dejado como estaba",
    "done: Samba writes every login attempt from now on. Undo with:  arx proposals revert {pid}":
        "hecho: desde ahora Samba escribe cada intento de inicio de sesión. Se deshace con:  arx proposals revert {pid}",
    ". Note: could not reload Samba, do it by hand":
        ". Ojo: no se pudo recargar Samba, hazlo a mano",
    # campo 0.1.2rc3: arreglos de la revisión de detección (A3, M1, M4, M5, M6, B5)
    "a process (pid {pid}), already ended, changed its login session (loginuid) from {old} to {new}":
        "un proceso (pid {pid}), ya terminado, cambió su sesión de inicio (loginuid) de {old} a {new}",
    "the login session is how Arx tells an administrator from someone who is not; which program did this is not "
    "recorded":
        "la sesión de inicio es como Arx distingue a quien administra de quien no; qué programa lo hizo no quedó "
        "registrado",
    "Arx could not write {files} since {at}":
        "Arx no pudo escribir {files} desde {at}",
    "a failing disk or a file someone made immutable stops Arx from keeping what it sees":
        "un disco que falla o un fichero que alguien hizo inmutable impide a Arx guardar lo que ve",
    'Arx sealed the rpm header of its build {ver}: its files are compared with it from now on':
        'Arx selló la cabecera rpm de su compilación {ver}: desde ahora compara sus ficheros con ella',
    'the rpm header of Arx in the package database is not the one Arx sealed when it first ran this build: someone rewrote it':
        'la cabecera rpm de Arx en la base de paquetes no es la que Arx selló la primera vez que corrió esta compilación: alguien la reescribió',
    'rewriting the header changes the digests Arx compares its own files with':
        'reescribir la cabecera cambia los resúmenes con los que Arx compara sus propios ficheros',
    'Samba: write every login attempt, with the time and source of each message, so Arx knows which accounts were tried (log level = 1 auth_audit:3)':
        'Samba: que escriba cada intento de inicio de sesión, con la hora y el origen de cada mensaje, para que Arx sepa qué cuentas se probaron (log level = 1 auth_audit:3)',
    '{ip} kept completing connections to Samba (SMB) for {m} minutes, more than {rate}, with no login accepted from there: one connection per password tried':
        '{ip} siguió completando conexiones con Samba (SMB) durante {m} minutos, más de {rate}, sin ningún inicio de sesión aceptado desde allí: una conexión por cada contraseña probada',
    'brute force against SMB: the kernel counted the connections (complete TCP handshakes, which a forged address cannot do)':
        'fuerza bruta contra SMB: el núcleo contó las conexiones (saludos TCP completos, que una dirección falsificada no puede hacer)',
    'Samba writes its messages without their header (debug timestamp = no): with it, Arx reads which accounts were tried, besides blocking a brute force by its connections':
        'Samba escribe sus mensajes sin su cabecera (debug timestamp = no): con ella, Arx lee qué cuentas se probaron, además de bloquear una fuerza bruta por sus conexiones',
    'with its configuration Samba does not write failed logins: Arx blocks a brute force by its connections; with this, it also names the accounts that were tried':
        'con su configuración, Samba no escribe los inicios de sesión fallidos: Arx bloquea una fuerza bruta por sus conexiones; con esto, también nombra las cuentas que se probaron',
    "Samba connection counter almost full ({what}): Arx counts Samba connections from the kernel's connection table until it empties":
        'contador de conexiones de Samba casi lleno ({what}): Arx cuenta las conexiones de Samba en la tabla de conexiones del núcleo hasta que se vacíe',
    'many addresses completing connections at once fill the counter; Arx keeps counting from the connection table meanwhile':
        'muchas direcciones que completan conexiones a la vez llenan el contador; mientras tanto, Arx sigue contando en la tabla de conexiones',
    'in [global] of {conf}: {lines}; undo with:  arx proposals revert {pid}':
        'en [global] de {conf}: {lines}; se deshace con:  arx proposals revert {pid}',
    "Arx {ver} comes from a package whose version its maintainer did not publish (the signed index of Arx's repository says so: a release candidate or a build of your own); Arx compares its files with what it sealed when it first ran this build":
        'Arx {ver} viene de un paquete cuya versión no publicó su mantenedor (lo dice el índice firmado del repositorio de Arx: una candidata o una compilación propia); Arx compara sus ficheros con lo que selló la primera vez que corrió esta compilación',
    "published versions carry their maintainer's signature and Arx verifies them against it":
        'las versiones publicadas llevan la firma de su mantenedor y Arx las comprueba con ella',
    'files compared with the rpm header Arx sealed when it first ran this build':
        'ficheros comparados con la cabecera rpm que Arx selló la primera vez que corrió esta compilación',
    'Arx could not write {file} ({code}) since {at}: it keeps it in memory and tries again on every turn':
        'Arx no pudo escribir {file} ({code}) desde {at}: lo guarda en memoria y lo vuelve a intentar en cada vuelta',
    ' · it keeps failing with the block in place: high':
        ' · sigue fallando con el bloqueo puesto: alto',
    ' · it keeps failing with the block in place ({m} min): high':
        ' · sigue fallando con el bloqueo puesto ({m} min): alto',
    "SAFETY BRAKE: the hourly quota of {quota} is used up ({n} of {limit}) → observing only":
        "FRENO DE SEGURIDAD: agotado el cupo por hora de {quota} ({n} de {limit}) → solo observo",
    "blocks of addresses with verified evidence":
        "bloqueos de direcciones con prueba verificada",
    "blocks for port scans (SYN packets anyone can forge)":
        "bloqueos por escaneo (paquetes SYN que cualquiera falsifica)",
    "other network actions":
        "otras acciones de red",
    "actions on processes":
        "acciones sobre procesos",
    "actions on services":
        "acciones sobre servicios",
    "other actions":
        "otras acciones",
    "automatic actions on this host":
        "acciones automáticas sobre este servidor",
    "actions on {origin}":
        "acciones sobre {origin}",
    "distributed SSH brute force: {n} addresses with {fails} rejected credentials in 24 h, each below the per-address threshold (accounts tried from many addresses: {users}{nets})":
        "fuerza bruta SSH repartida: {n} direcciones con {fails} credenciales rechazadas en 24 h, cada una por debajo del umbral por dirección (cuentas probadas desde muchas direcciones: {users}{nets})",
    "; networks with most addresses: {nets}":
        "; redes con más direcciones: {nets}",
    "part of a distributed campaign of {n} addresses":
        "parte de una campaña repartida de {n} direcciones",
    "who logs in or what gives root is never made normal by repetition":
        "quién entra o qué da root nunca se vuelve normal por repetirse",
    "it arrived with high severity":
        "llegó con gravedad alta",
    "it is part of an intrusion or an attack story":
        "forma parte de una intrusión o de una historia de ataque",
    "Arx acted on it or it waits for someone's word":
        "Arx actuó sobre ello o espera la palabra de alguien",
    "it belongs to the contained account {user}":
        "es de la cuenta contenida {user}",
    "it is in quarantine":
        "está en cuarentena",
    "it lives where malware lives (a place anyone can write, or a hidden one)":
        "vive donde vive el malware (un sitio que cualquiera escribe, u oculto)",
    "it no longer exists":
        "ya no existe",
    "seen on {days} different days since {v}, with nobody reviewing it":
        "visto en {days} días distintos desde {v}, sin que nadie lo revisara",
    " · and {days} day(s) of a distributed campaign that keeps each address below the threshold: without passwords it cannot get in, whatever its size":
        " · y {days} día(s) de una campaña repartida que deja cada dirección por debajo del umbral: sin contraseñas no puede entrar, sea del tamaño que sea",
    "log and alert; each address of the campaign with enough proof is blocked on its own":
        "registrar y avisar; cada dirección de la campaña con prueba suficiente se bloquea por su cuenta",
    "blocking a whole campaign by its pattern would also cut whoever mistypes a password once: only addresses that already failed several times like the campaign are blocked":
        "bloquear una campaña entera por su patrón cortaría también a quien se equivoca una vez de contraseña: solo se bloquean las direcciones que ya fallaron varias veces como la campaña",
    "                 ⚠ hourly quota used up: {quota} ({n} of {limit})":
        "                 ⚠ cupo por hora agotado: {quota} ({n} de {limit})",
    "one campaign spread over many addresses so that none reaches the threshold; Arx blocks each address that keeps failing like the campaign, and the networks it comes from · with SSH keys only, a campaign like this cannot work:  arx proposals":
        "una sola campaña repartida entre muchas direcciones para que ninguna llegue al umbral; Arx bloquea cada dirección que sigue fallando como la campaña, y las redes de las que viene · con SSH solo con llaves, una campaña así no puede funcionar:  arx proposals",
    "⚠ Hourly quotas used up: ":
        "⚠ Cupos por hora agotados: ",
    "what an account or a program does (scans, tunnels, connections) is never made normal by repetition":
        "lo que hace una cuenta o un programa (barridos, túneles, conexiones) nunca se vuelve normal por repetirse",
    "not applied: {pid} is not proposed as normal ({why}); if you are sure:  arx accept {pid}":
        "no aplicado: {pid} no está propuesto como normal ({why}); si estás seguro:  arx accept {pid}",
    "not seen on enough different days yet":
        "aún no se ha visto en suficientes días distintos",
    " · someone this server knows logs in from this address: blocked for a short time; if it is yours:  arx unblock {ip}":
        " · alguien que este servidor conoce entra desde esta dirección: bloqueada por poco tiempo; si es tuya:  arx unblock {ip}",
    "someone this server knows logs in from that IP with these same accounts: usually a stale password in a script or a mistyped one; alert, check that machine":
        "alguien que este servidor conoce entra desde esa IP con estas mismas cuentas: suele ser una contraseña vieja en un script o una mal escrita; aviso, revisa esa máquina",
    "block the origin, if you confirm":
        "bloquear el origen, si lo confirmas",
    "{user} logged in from a place the sealed baseline knows for it, after failing on that same account: it may be its owner mistyping, or its password guessed":
        "{user} entró desde un sitio que la base sellada conoce para esa cuenta, tras fallar en esa misma cuenta: puede ser su dueño equivocándose, o su contraseña adivinada",
    "blocks for guessed passwords":
        "bloqueos por contraseñas adivinadas",
    "brakes on connection floods":
        "frenos a inundaciones de conexiones",
    "actions on new ports":
        "acciones sobre puertos nuevos",
    "{n} more blocks released early to stay within {max}":
        "{n} bloqueos más soltados antes de tiempo para no pasar de {max}",
    "automatic blocks are at their ceiling with stronger evidence: this address is watched, not blocked yet":
        "los bloqueos automáticos están en su techo con pruebas más fuertes: esta dirección queda vigilada, aún sin bloquear",
    "already covered by the block of its network {net}":
        "ya cubierta por el bloqueo de su red {net}",
    "                 ⚠ the block sets could not be rebuilt with their element ceiling: {error}  ·  arx doctor":
        "                 ⚠ los sets de bloqueo no se pudieron rehacer con su techo de elementos: {error}  ·  arx doctor",
    "the block sets could not be rebuilt with their element ceiling ({tries} tries, last {at}): {error}":
        "los sets de bloqueo no se pudieron rehacer con su techo de elementos ({tries} intentos, el último {at}): {error}",
    "Arx retries every hour; send this line to support if it keeps failing":
        "Arx lo reintenta cada hora; si sigue fallando, envía esta línea al soporte",
    "already slowed down in the kernel":
        "ya frenada en el núcleo",
    "automatic blocks are at their ceiling with stronger evidence: new SSH connections from this address are slowed down in the kernel ({d})":
        "los bloqueos automáticos están en su techo con pruebas más fuertes: las conexiones SSH nuevas desde esta dirección se frenan en el núcleo ({d})",
    "served by a signed repository (as Arx's guardian found)":
        "lo sirve un repositorio firmado (según vio el guardián de Arx)",
    "the accounts' code secrets are not guarded in the kernel here (self-protection off or no bpf LSM)":
        "aquí los secretos de los códigos de las cuentas no se guardan en el núcleo (autoprotección apagada o sin LSM bpf)",
    "the accounts' code secrets are guarded in the kernel, also with the gate stopped (pinned set)":
        "los secretos de los códigos de las cuentas se guardan en el núcleo, también con el gate parado (conjunto fijado)",
    "the accounts' code secrets are guarded in the kernel while the gate runs":
        "los secretos de los códigos de las cuentas se guardan en el núcleo mientras el gate funciona",
    "the set that guards the accounts' code secrets keeps programs of a previous gate ({why}); the gate tries again by itself":
        "el conjunto que guarda los secretos de los códigos de las cuentas sigue con programas de un gate anterior ({why}); el gate lo vuelve a intentar solo",
    "if it lasts, look at  journalctl -u arx-gate":
        "si sigue así, mira  journalctl -u arx-gate",
    "the gate waits for the guardian to hand over the set that guards the accounts' code secrets ({state}): meanwhile no account code can be checked":
        "el gate espera a que el guardián le pase el conjunto que guarda los secretos de los códigos de las cuentas ({state}): mientras, no se puede comprobar el código de ninguna cuenta",
    "look at  arx protect status":
        "mira  arx protect status",
    "the accounts' code secrets are guarded in the kernel only while the gate runs ({state})":
        "los secretos de los códigos de las cuentas se guardan en el núcleo solo mientras el gate funciona ({state})",
    "mount bpffs at /sys/fs/bpf to keep them guarded when it stops":
        "monta bpffs en /sys/fs/bpf para que sigan guardados cuando se pare",
    "the set that guards the accounts' code secrets: {state}":
        "el conjunto que guarda los secretos de los códigos de las cuentas: {state}",
    "  kernel guard   the set that guards the code secrets keeps programs of a previous gate ({why}); the gate tries again by itself":
        "  guarda núcleo   el conjunto que guarda los secretos de los códigos sigue con programas de un gate anterior ({why}); el gate lo vuelve a intentar solo",
    "  kernel guard   {state}":
        "  guarda núcleo   {state}",
    "look at  journalctl -u arx-gate":
        "mira  journalctl -u arx-gate",
    'Samba refused passwords from {ip} for {m} minutes, more than {rate}: a password tried again and again':
        'Samba rechazó contraseñas de {ip} durante {m} minutos, más de {rate}: una contraseña tras otra',
    'Samba refused more than {burst} passwords from {ip} in a short time: a brute force against SMB':
        'Samba rechazó más de {burst} contraseñas de {ip} en poco tiempo: una fuerza bruta contra SMB',
    "the kernel counted Samba's refusals (STATUS_LOGON_FAILURE) on complete connections, also when several passwords go through the same connection":
        'el núcleo contó los rechazos de Samba (STATUS_LOGON_FAILURE) en conexiones completas, también cuando varias contraseñas van por la misma conexión',
    'done: Arx no longer counts the connections of {ip} to Samba (its failed logins still count). Undo with:  arx proposals revert {pid}':
        'hecho: Arx deja de contar las conexiones de {ip} a Samba (sus inicios de sesión fallidos siguen contando). Se deshace con:  arx proposals revert {pid}',
    'undone: Arx counts the connections of {ip} to Samba again':
        'deshecho: Arx vuelve a contar las conexiones de {ip} a Samba',
    'Samba: {ip} is a monitor of yours (it opens many connections with no failed login): Arx stops counting its connections':
        'Samba: {ip} es un monitor tuyo (abre muchas conexiones sin ningún inicio de sesión fallido): Arx deja de contar sus conexiones',
    'Arx said it opens connections to Samba very often; failed logins from it are still counted and blocked':
        'Arx avisó de que abre conexiones con Samba muy a menudo; sus inicios de sesión fallidos se siguen contando y bloqueando',
    'Samba monitor declared: {ip}':
        'monitor de Samba declarado: {ip}',
    'Samba monitor no longer declared: {ip}':
        'monitor de Samba ya no declarado: {ip}',
    'undo with:  arx proposals revert {pid}':
        'se deshace con:  arx proposals revert {pid}',
    'the kernel counted the guest sessions Samba gave instead of a refusal (map to guest): wrong passwords of existing accounts, or names that do not exist':
        'el núcleo contó las sesiones de invitado que dio Samba en lugar de un rechazo (map to guest): contraseñas malas de cuentas que existen, o nombres que no existen',
    "Samba's refusals were counted inside smbd, where they are decided, whatever way its answers travel":
        'los rechazos de Samba se contaron dentro de smbd, donde se deciden, viajen como viajen sus respuestas',
    'with map to guest = bad password a wrong password of an existing account becomes a guest session, and SMB1 is the oldest and weakest dialect: Arx turns both to what Samba does by default, so every wrong password is refused and counted':
        'con map to guest = bad password una contraseña mala de una cuenta que existe se convierte en una sesión de invitado, y SMB1 es el dialecto más viejo y débil: Arx pone los dos como los trae Samba de serie, y así cada contraseña mala se rechaza y se cuenta',
    'Samba refused at least {n} passwords from {ip} in the last hour, with pauses or without: it keeps trying':
        'Samba rechazó al menos {n} contraseñas de {ip} en la última hora, con pausas o sin ellas: sigue probando',
    'not applied: {ip} is not among the addresses Arx proposes as monitors':
        'no aplicado: {ip} no está entre las direcciones que Arx propone como monitores',
    'Samba refused more than {burst} passwords from {ip} in a short time; logins with an account are also accepted from there':
        'Samba rechazó más de {burst} contraseñas de {ip} en poco tiempo; desde allí también entran cuentas de verdad',
    "Samba's refused logins are counted on their way out to the network (counting inside smbd: {why}); with Samba's auditing, every attempt is named":
        'los inicios de sesión que rechaza Samba se cuentan a su salida a la red (contarlos dentro de smbd: {why}); con la auditoría de Samba, cada intento lleva su nombre',
    'no Samba on this server':
        'no hay Samba en este servidor',
    "Samba's refused logins are counted inside smbd ({lib}): {mode}":
        'los inicios de sesión que rechaza Samba se cuentan dentro de smbd ({lib}): {mode}',
    'Samba writes every login attempt and Arx reads it (counting inside smbd: {why})':
        'Samba escribe cada intento de inicio de sesión y Arx lo lee (contarlos dentro de smbd: {why})',
    'Samba also writes every login attempt and Arx reads it':
        'Samba también escribe cada intento de inicio de sesión y Arx lo lee',
    'not yet':
        'aún no',
    'smb.conf: {what}':
        'smb.conf: {what}',
    'log and alert: logins with an account are also accepted from that address; it is blocked if the refusals keep adding up within the hour':
        'registrar y avisar: desde esa dirección también entran cuentas de verdad; se bloquea si los rechazos siguen sumando en la hora',
    'blocking it now would leave its legitimate users out':
        'bloquearla ahora dejaría fuera a sus usuarios de verdad',
    '  samba          refusals counted inside smbd: {mode}':
        '  samba          rechazos contados dentro de smbd: {mode}',
    '  samba          refusals counted on the network only: {why}  ·  arx doctor':
        '  samba          rechazos contados solo en la red: {why}  ·  arx doctor',
    "Samba refused {n} passwords in one smbd process that can serve a client's connections from several addresses (now {ips}): it is not known which address sent them":
        'Samba rechazó {n} contraseñas en un proceso smbd que puede atender las conexiones de un cliente desde varias direcciones (ahora {ips}): no se sabe qué dirección las mandó',
    "Samba's refusals were counted inside smbd, by process: with multichannel, one process serves a client's connections from several addresses":
        'los rechazos de Samba se contaron dentro de smbd, por proceso: con multicanal, un proceso atiende las conexiones de un cliente desde varias direcciones',
    'this kernel has no uprobes':
        'este núcleo no tiene uprobes',
    'smbd is not running':
        'smbd no está en marcha',
    'smbd runs in another mount namespace (a container): Arx attaches only to the smbd of this system':
        'smbd corre en otro espacio de montajes (un contenedor): Arx solo se engancha al smbd de este sistema',
    'no Samba library loaded by smbd exports {symbol}':
        'ninguna biblioteca de Samba que carga smbd exporta {symbol}',
    'the Samba library smbd loads is not a root file in a system directory ({lib})':
        'la biblioteca de Samba que carga smbd no es un fichero de root en un directorio del sistema ({lib})',
    'smbd may run with a shadow stack and this kernel ({kernel}) cannot return from a probe in such a process: Arx puts none there':
        'smbd puede correr con pila de sombra y este núcleo ({kernel}) no sabe volver de una sonda en un proceso así: Arx no pone ninguna',
    'this kernel ({kernel}) returns from probes with a system call that a process with a system call filter may not make (tested here): Arx puts none':
        'este núcleo ({kernel}) vuelve de las sondas con una llamada al sistema que un proceso con filtro de llamadas no puede hacer (probado aquí): Arx no pone ninguna',
    'the probe could not be attached ({error})':
        'la sonda no se pudo poner ({error})',
    'each refusal by the address of its connection':
        'cada rechazo, por la dirección de su conexión',
    'by the address of its connection once it matches the sockets of smbd (Samba {version})':
        'por la dirección de su conexión en cuanto casa con los sockets de smbd (Samba {version})',
    'by the connection of each smbd process':
        'por la conexión de cada proceso smbd',
    'this kernel cannot read the address inside smbd ({error})':
        'este núcleo no deja leer la dirección dentro de smbd ({error})',
    'the address read inside smbd did not match its connections {n} times':
        'la dirección leída dentro de smbd no casó con sus conexiones {n} veces',
    'log and alert: the refusals came from a Samba process that serves several addresses, so it is not known which one sent them; nothing is blocked':
        'registrar y avisar: los rechazos vinieron de un proceso de Samba que atiende a varias direcciones, así que no se sabe cuál los mandó; no se bloquea ninguna',
    'blocking one of them could leave out someone who did nothing':
        'bloquear una de ellas podría dejar fuera a quien no hizo nada',
    "someone this server knows logs in from this address: new SSH connections from it are slowed down in the kernel ({d}); its open sessions and other services go on · if it is yours:  arx unblock {ip}":
        "alguien que este servidor conoce entra desde esta dirección: sus conexiones SSH nuevas se frenan en el núcleo ({d}); sus sesiones abiertas y sus demás servicios siguen · si es tuya:  arx unblock {ip}",
    "automatic blocks are at their ceiling with stronger evidence: new SSH connections from its network {net} are slowed down in the kernel, with one limit for the whole network ({d})":
        "los bloqueos automáticos están en su techo con pruebas más fuertes: las conexiones SSH nuevas desde su red {net} se frenan en el núcleo, con un solo límite para toda la red ({d})",
    "someone this server knows logs in from this address: new SSH connections from it are slowed down by ufw ({d}); its open sessions and other services go on · if it is yours:  arx unblock {ip}":
        "alguien que este servidor conoce entra desde esta dirección: ufw frena sus conexiones SSH nuevas ({d}); sus sesiones abiertas y sus demás servicios siguen · si es tuya:  arx unblock {ip}",
    "IP {ip} already has a rule of yours in ufw: left as it is":
        "la IP {ip} ya tiene una regla tuya en ufw: se deja como está",
    "this address already has a rule of yours in ufw for SSH: left as it is":
        "esta dirección ya tiene una regla tuya de ufw para SSH: se deja como está",
    "wait until the gate has the TPM users of now (dpkg runs it after each operation)":
        "espera a que el gate tenga los usuarios del TPM de ahora (lo ejecuta dpkg al terminar cada operación)",
    "arx: the gate did not confirm the TPM users of now in time; it keeps checking":
        "arx: el gate no confirmó a tiempo los usuarios del TPM de ahora; sigue comprobándolo",
    "{name} ({path}) no longer passes as a TPM user: it changed in place, it is not what its package installed; the "
    "kernel no longer lets it open the TPM":
        "{name} ({path}) ya no pasa como usuario del TPM: cambió en su sitio, no es lo que instaló su paquete; el núcleo "
        "ya no le deja abrir el TPM",
    "the previous {name} that PID 1 still uses after an update is no longer what passed (its content changed); the "
    "kernel no longer lets it open the TPM":
        "el {name} de antes que PID 1 sigue usando tras una actualización ya no es lo que pasó (cambió su contenido); el "
        "núcleo ya no le deja abrir el TPM",
    "PID 1 still uses the previous {name} {m} min after it was updated (systemd was not re-executed); the kernel no "
    "longer lets that one open the TPM":
        "PID 1 sigue usando el {name} de antes {m} min después de actualizarse (systemd no se re-ejecutó); el núcleo ya no "
        "le deja abrir el TPM a ese",
    "a TPM user is what its signed package installed, unchanged; if you updated systemd, «systemctl daemon-reexec» "
    "puts the new one in use":
        "un usuario del TPM es lo que instaló su paquete firmado, sin tocar; si actualizaste systemd, «systemctl "
        "daemon-reexec» pone en uso el nuevo",
    # ── 0.1.3 · F2: el registro de acciones por cuenta ─────────────────────────────────────────────────────────────
    "what an account did on this server, with how sure Arx is (strong or weak); without an account, a line per account":
        "lo que hizo una cuenta en este servidor, con la certeza de Arx (fuerte o débil); sin cuenta, una línea por cuenta",
    "only the last N days":
        "solo los últimos N días",
    "check that the log is whole: its chain, its files and its anchors in the incident log":
        "comprobar que el registro está entero: su cadena, sus ficheros y sus anclas en el registro de incidentes",
    "how many days the action log keeps (90 by default), and changing it":
        "cuántos días guarda el registro de acciones (90 por defecto), y cambiarlo",
    "keep N days (with your Arx account)":
        "guardar N días (con tu cuenta de Arx)",
    "what reached the retention: delete it, export it to a file or send it by mail (Arx asks for the address)":
        "lo que llegó al plazo: borrarlo, exportarlo a un fichero o enviarlo por correo (Arx pregunta la dirección)",
    "ADDRESS":
        "DIRECCIÓN",
    "mail: the address to send it to":
        "correo: la dirección a la que enviarlo",
    "export: the file to write (0600)":
        "exportar: el fichero que se escribe (0600)",
    "whoever hides what an account did edits its record: compare with the anchors (arx users actions --verify)":
        "quien oculta lo que hizo una cuenta edita su registro: compáralo con las anclas (arx users actions --verify)",
    "the kernel's audit record of the change names the login session":
        "el registro de auditoría del núcleo de ese cambio nombra la sesión",
    "the kernel's login identity of the process, read while it ran":
        "la identidad de inicio de sesión que el núcleo da al proceso, leída mientras corría",
    "the kernel's record says a service did it, not a login session":
        "el registro del núcleo dice que lo hizo un servicio, no una sesión",
    "tied to the exact file (device, inode and SHA-256)":
        "atado al fichero exacto (dispositivo, inodo y SHA-256)",
    "the package manager run of that session was the one running":
        "la ejecución del gestor de paquetes de esa sesión era la que corría",
    "the package manager's own audit record names the session":
        "el registro de auditoría del propio gestor de paquetes nombra la sesión",
    "the command names this exact object":
        "la orden nombra este objeto exacto",
    "inside the change window of an Arx account":
        "dentro de la ventana de cambios de una cuenta de Arx",
    "only the file owner":
        "solo el dueño del fichero",
    "only the file dates":
        "solo las fechas del fichero",
    "close in time to a command of that account":
        "cerca en el tiempo de una orden de esa cuenta",
    "only the package tool's own note":
        "solo la nota de la propia herramienta de paquetes",
    "no login session was running the package manager":
        "ninguna sesión ejecutaba el gestor de paquetes",
    "the process could not be pinned while it was read":
        "no se pudo sujetar el proceso mientras se leía",
    "before Arx was installed":
        "antes de instalar Arx",
    "no audit record of who wrote it":
        "ningún registro de auditoría dice quién lo escribió",
    "the account action log was replaced or deleted (another file at its path)":
        "el registro de acciones por cuenta fue sustituido o borrado (otro fichero en su ruta)",
    "the account action log was cut: it is shorter than Arx left it":
        "el registro de acciones por cuenta fue recortado: es más corto de como lo dejó Arx",
    "lines were added to the account action log by something other than Arx":
        "algo que no es Arx añadió líneas al registro de acciones por cuenta",
    "the end of the account action log was edited":
        "se editó el final del registro de acciones por cuenta",
    "a closed day of the account action log was changed or removed outside Arx":
        "un día cerrado del registro de acciones por cuenta se cambió o se borró fuera de Arx",
    "{user}, session {ses}":
        "{user}, sesión {ses}",
    "Arx · account action log: it keeps {d} days. What was recorded on {a} will be deleted on {b}, after you choose to delete, export or mail it. To keep it longer:  arx users retention --days N":
        "Arx · registro de acciones por cuenta: guarda {d} días. Lo registrado el {a} se borrará el {b}, cuando elijas borrarlo, exportarlo o enviarlo por correo. Para guardarlo más tiempo:  arx users retention --days N",
    "account action log anchored at line {n}":
        "registro de acciones por cuenta anclado en la línea {n}",
    "the account action log started a new chain: its state or its key was lost":
        "el registro de acciones por cuenta empezó una cadena nueva: se perdió su estado o su llave",
    "whoever wants to hide what an account did edits or removes its record":
        "quien quiere ocultar lo que hizo una cuenta edita o borra su registro",
    "installed package {package} {version}":
        "instaló el paquete {package} {version}",
    "upgraded package {package} from {before} to {version}":
        "actualizó el paquete {package} de {before} a {version}",
    "downgraded package {package} from {before} to {version}":
        "bajó el paquete {package} de {before} a {version}",
    "removed package {package} {before}":
        "desinstaló el paquete {package} {before}",
    "ran {path}, which no package installed":
        "ejecutó {path}, que no instaló ningún paquete",
    "created {path}":
        "creó {path}",
    "changed {path}":
        "cambió {path}",
    "deleted {path}":
        "borró {path}",
    "created the scheduled task {path}":
        "creó la tarea programada {path}",
    "changed the scheduled task {path}":
        "cambió la tarea programada {path}",
    "removed the scheduled task {path}":
        "quitó la tarea programada {path}",
    "created the unit {unit} ({path})":
        "creó la unidad {unit} ({path})",
    "changed the unit {unit} ({path})":
        "cambió la unidad {unit} ({path})",
    "removed the unit {unit} ({path})":
        "quitó la unidad {unit} ({path})",
    "enabled {unit}":
        "activó {unit}",
    "disabled {unit}":
        "desactivó {unit}",
    "masked {unit}":
        "enmascaró {unit}",
    "ran systemctl {verb} {unit}":
        "ejecutó systemctl {verb} {unit}",
    "added the SSH key {fingerprint} to {path}":
        "añadió la llave SSH {fingerprint} a {path}",
    "removed the SSH key {fingerprint} from {path}":
        "quitó la llave SSH {fingerprint} de {path}",
    "opened port {port}/{proto} ({exe})":
        "abrió el puerto {port}/{proto} ({exe})",
    "created the account {account} (uid {uid})":
        "creó la cuenta {account} (uid {uid})",
    "removed the account {account}":
        "borró la cuenta {account}",
    "changed the account {account}: {fields}":
        "cambió la cuenta {account}: {fields}",
    "added {account} to the group {group}":
        "metió a {account} en el grupo {group}",
    "took {account} out of the group {group}":
        "sacó a {account} del grupo {group}",
    "changed the password of {account}":
        "cambió la contraseña de {account}",
    "locked the account {account}":
        "bloqueó la cuenta {account}",
    "unlocked the account {account}":
        "desbloqueó la cuenta {account}",
    "changed the sudo rules in {path}":
        "cambió las reglas de sudo en {path}",
    "ran with sudo: {command}":
        "ejecutó con sudo: {command}",
    "switched to {account} with su":
        "pasó a {account} con su",
    "started the container {container} ({image})":
        "arrancó el contenedor {container} ({image})",
    "ran {tool} {verb}":
        "ejecutó {tool} {verb}",
    "the service {exe} (uid {uid}), no login session":
        "el servicio {exe} (uid {uid}), sin sesión",
    "{user} (no login session known)":
        "{user} (sin sesión conocida)",
    "Arx · account action log: what was recorded from {a} to {b} is {d} days old. Choose what to do with it: delete it, export it to a file or send it by mail (Arx asks for the address):  arx users expired. To keep it longer instead:  arx users retention --days N":
        "Arx · registro de acciones por cuenta: lo registrado del {a} al {b} tiene {d} días. Elige qué hacer con ello: borrarlo, exportarlo a un fichero o enviarlo por correo (Arx te pregunta la dirección):  arx users expired. Para guardarlo más tiempo:  arx users retention --days N",
    "strong":
        "fuerte",
    "weak":
        "débil",
    "▸ Arx: what {name} did ({n} action(s) · {s} strong · {w} weak · nothing is changed)":
        "▸ Arx: lo que hizo {name} ({n} acción(es) · {s} fuerte(s) · {w} débil(es) · no se cambia nada)",
    "\n  strong: the kernel's identity at that instant and the exact object; weak: shown, never undone on its own.":
        "\n  fuerte: la identidad que da el núcleo en ese instante y el objeto exacto; débil: se enseña, nunca se deshace sola.",
    "▸ Arx: the account action log keeps {d} days ({mb} MiB of at most {cap} MiB, {n} line(s)).":
        "▸ Arx: el registro de acciones por cuenta guarda {d} días ({mb} MiB de {cap} MiB como mucho, {n} línea(s)).",
    "▸ Arx: {n} day(s) of the account action log ({a} to {b}, {mb} MiB) reached its {d} days.":
        "▸ Arx: {n} día(s) del registro de acciones por cuenta (del {a} al {b}, {mb} MiB) llegaron a sus {d} días.",
    "✓ Sent to {to} and removed from the log.":
        "✓ Enviado a {to} y quitado del registro.",
    "✗ The account action log is not what Arx wrote:":
        "✗ El registro de acciones por cuenta no es lo que escribió Arx:",
    "the chain ends at line {n} but Arx wrote up to {m}":
        "la cadena acaba en la línea {n} pero Arx escribió hasta la {m}",
    "({n} more time(s), the last at {last})":
        "({n} vez/veces más, la última a las {last})",
    "(as root)":
        "(como root)",
    "change window of the Arx account {name}":
        "ventana de cambios de la cuenta de Arx {name}",
    "Arx · account action log of {host}, {a} to {b} ({i}/{n})":
        "Arx · registro de acciones por cuenta de {host}, del {a} al {b} ({i}/{n})",
    "The account action log of {host} from {a} to {b}, which reached its retention. It is attached, compressed (gzip, one JSON line per action, chained). Part {i} of {n}: join the parts in order before decompressing.":
        "El registro de acciones por cuenta de {host} del {a} al {b}, que llegó a su plazo. Va adjunto, comprimido (gzip, una línea JSON por acción, encadenadas). Parte {i} de {n}: junta las partes en orden antes de descomprimir.",
    "arx users actions needs root (the action log is Arx's, in its state directory)":
        "arx users actions necesita root (el registro de acciones es de Arx, en su directorio de estado)",
    "▸ Arx: what each account did ({n} recorded action(s) · nothing is changed)":
        "▸ Arx: lo que hizo cada cuenta ({n} acción(es) registrada(s) · no se cambia nada)",
    "\n  One account:  arx users actions <account>     Retention:  arx users retention":
        "\n  Una cuenta:  arx users actions <cuenta>     Plazo:  arx users retention",
    "  (the last {n}; all of them with --json, or fewer days with --days)":
        "  (las últimas {n}; todas con --json, o menos días con --days)",
    "  Arx has recorded nothing done by {name}.":
        "  Arx no ha registrado nada hecho por {name}.",
    "\n  Before Arx (only weak: what the system's records say; never undone on its own):":
        "\n  Antes de Arx (solo débil: lo que dicen los registros del sistema; nunca se deshace solo):",
    "  The oldest is from {a}.":
        "  Lo más antiguo es del {a}.",
    "  {n} day(s) reached the retention and wait for your choice:  arx users expired":
        "  {n} día(s) llegaron al plazo y esperan tu decisión:  arx users expired",
    "Nothing in the account action log has reached its {d} days.":
        "Nada del registro de acciones por cuenta ha llegado a sus {d} días.",
    "  What do you want to do with them?  delete · export (to a file) · mail (Arx asks for the address)":
        "  ¿Qué quieres hacer con ellos?  delete (borrar) · export (a un fichero) · mail (por correo: Arx pregunta la dirección)",
    "Choose delete, export or mail.":
        "Elige delete (borrar), export (exportar) o mail (correo).",
    "✓ Deleted. The chain keeps which days they were, with their SHA-256.":
        "✓ Borrado. La cadena guarda qué días eran, con su SHA-256.",
    "✓ Exported to {path} ({n} bytes, gzip) and removed from the log.":
        "✓ Exportado a {path} ({n} bytes, gzip) y quitado del registro.",
    "⚠ Arx has no mail server to send it through. Add one with  arx export add smtp <name> --host … --from …  and choose again; nothing was removed.":
        "⚠ Arx no tiene un servidor de correo por el que enviarlo. Añade uno con  arx export add smtp <nombre> --host … --from …  y vuelve a elegir; no se ha quitado nada.",
    "⚠ That is not a mail address: nothing was sent or removed.":
        "⚠ Eso no es una dirección de correo: no se ha enviado ni quitado nada.",
    "✓ The account action log is whole: {n} line(s) in {f} file(s), {a} anchor(s) in the incident log match.":
        "✓ El registro de acciones por cuenta está entero: {n} línea(s) en {f} fichero(s), {a} ancla(s) del registro de incidentes coinciden.",
    "line {n} is not the one anchored in the incident log on {at}":
        "la línea {n} no es la que quedó anclada en el registro de incidentes el {at}",
    "account action log: {n} day(s) removed ({how})":
        "registro de acciones por cuenta: {n} día(s) quitado(s) ({how})",
    "  Nothing recorded yet: Arx records what accounts do from the moment it guards the server.":
        "  Aún no hay nada registrado: Arx registra lo que hacen las cuentas desde que vigila el servidor.",
    "  {user}: {n} · strong {s} · weak {w} · last {last}":
        "  {user}: {n} · fuertes {s} · débiles {w} · la última {last}",
    "The retention goes from {a} to {b} days.":
        "El plazo va de {a} a {b} días.",
    "  The next day reaches it on {b}; Arx reminds you every 8 days and asks before deleting.":
        "  El próximo día llega a él el {b}; Arx te lo recuerda cada 8 días y pregunta antes de borrar.",
    "⚠ {path} already exists or is inside Arx's state: choose another file.":
        "⚠ {path} ya existe o está dentro del estado de Arx: elige otro fichero.",
    "⚠ The mail could not be sent ({err}): nothing was removed.":
        "⚠ No se pudo enviar el correo ({err}): no se ha quitado nada.",
    "{name} is missing":
        "falta {name}",
    "{name} is not what Arx closed (its SHA-256 changed)":
        "{name} no es lo que cerró Arx (cambió su SHA-256)",
    "a line without its seal in {name}":
        "una línea sin su sello en {name}",
    "line {n} comes after {m}: lines are missing or out of order":
        "la línea {n} va después de la {m}: faltan líneas o están desordenadas",
    "line {n} does not follow the one before it (edited or removed)":
        "la línea {n} no sigue a la anterior (editada o quitada)",
    "its crontab {path} was last changed":
        "su crontab {path} cambió por última vez",
    "{path} was last changed":
        "{path} cambió por última vez",
    "the oldest kept file continues {name}, which Arx's retention never removed":
        "el fichero más antiguo que queda continúa {name}, que el plazo de Arx nunca quitó",
    "  Which address should Arx send it to? ":
        "  ¿A qué dirección lo envía Arx? ",
    "  Your choice: ":
        "  Tu decisión: ",
    "  File to write ({default}): ":
        "  Fichero que se escribe ({default}): ",
    "apt says it asked to {op}: {pkgs}":
        "apt dice que pidió {op}: {pkgs}",
    "record what each account does on the server (arx users actions)":
        "registrar lo que hace cada cuenta en el servidor (arx users actions)",
    "days the account action log keeps; Arx reminds you every 8 days and asks before deleting":
        "días que guarda el registro de acciones por cuenta; Arx lo recuerda cada 8 días y pregunta antes de borrar",
    "size cap of the account action log (MiB): past it, the oldest day goes":
        "tope de tamaño del registro de acciones por cuenta (MiB): pasado, se va el día más antiguo",
    "{what} ({sure}: {why})":
        "{what} ({sure}: {why})",
    "Recorded: {n} action(s) ({s} strong, {w} weak), the last {last} · arx users actions {name}":
        "Registrado: {n} acción(es) ({s} fuerte(s), {w} débil(es)), la última {last} · arx users actions {name}",
    "{name} does not name the file before it as it is":
        "{name} no nombra el fichero anterior tal como está",
    "Arx did it, as its own response":
        "lo hizo Arx, como respuesta propia",
    "Arx · account action log: it takes {mb} MiB of its cap of {cap} MiB ({pct} %). Past the cap, the oldest day goes first ({day}), even if it has not reached its retention. To keep everything: raise the cap (arx config set actions.max_mb N) or take out what expired (arx users expired).":
        "Arx · registro de acciones por cuenta: ocupa {mb} MiB de su tope de {cap} MiB ({pct} %). Pasado el tope, se va primero el día más antiguo ({day}), aunque no haya llegado a su plazo. Para guardarlo todo: sube el tope (arx config set actions.max_mb N) o saca lo vencido (arx users expired).",
    "Arx · account action log: it reached its size cap of {cap} MiB and removed {n} day(s) ({a} to {b}); {e} of them had not reached the {d} days of retention. Which days they were stays in the chain. To avoid it: arx config set actions.max_mb N":
        "Arx · registro de acciones por cuenta: llegó a su tope de {cap} MiB y quitó {n} día(s) (del {a} al {b}); {e} de ellos no habían llegado a los {d} días del plazo. Qué días eran queda en la cadena. Para evitarlo: arx config set actions.max_mb N",
}
