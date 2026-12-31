# Manual de Arx Core

Versión 0.1.1.1 · [English version](manual.md) · `man arx` una vez instalado

Arx se usa desde la terminal. El agente no tiene interfaz web, a propósito: un agente que defiende un servidor
no debería añadirle otra página de inicio de sesión. Desde el móvil lo sigues y le respondes a través
de un bot de Telegram que es solo tuyo (sección 9). Para ver varios servidores en una pantalla hay una consola
opcional que corre en otro host y solo escucha en 127.0.0.1 (sección 11.15).

Este manual recorre todo en el orden en que te lo vas a encontrar: instalar, configurar, aprender lo
normal, vigilar, responder a las alertas y gobernar Arx desde Telegram. Termina con la solución de
problemas y una referencia a la que volver. Si solo quieres el camino más corto, lee
[2. Inicio rápido](#2-inicio-rápido).

## Índice

1. [Antes de empezar](#1-antes-de-empezar)
2. [Inicio rápido](#2-inicio-rápido)
3. [Instalación](#3-instalación)
4. [La terminal](#4-la-terminal)
5. [Primera vez: setup, recon, learn, guard](#5-primera-vez-setup-recon-learn-guard)
6. [En marcha 24/7 con systemd](#6-en-marcha-247-con-systemd)
7. [El día a día](#7-el-día-a-día)
8. [Cuando llega una alerta](#8-cuando-llega-una-alerta)
9. [Alertas y control desde el móvil: Telegram, paso a paso](#9-alertas-y-control-desde-el-móvil-telegram-paso-a-paso)
10. [Cómo responde Arx](#10-cómo-responde-arx)
11. [Herramientas](#11-herramientas)
12. [El programa de mejora](#12-el-programa-de-mejora)
13. [Licencias y ediciones](#13-licencias-y-ediciones)
14. [Actualizar y desinstalar](#14-actualizar-y-desinstalar)
15. [Ficheros y variables de entorno](#15-ficheros-y-variables-de-entorno)
16. [Solución de problemas](#16-solución-de-problemas)
17. [Referencia de comandos](#17-referencia-de-comandos)

---

## 1. Antes de empezar

### 1.1 Qué necesitas

| | |
|---|---|
| Sistema | Debian o Ubuntu (probado en Ubuntu 22.04 y 24.04 y Debian 13), o la familia RHEL: RHEL, Rocky Linux y AlmaLinux 9 y 10, Fedora y Amazon Linux 2023 (probado en Rocky 9 con SELinux en enforcing). amd64 y arm64. Otras distribuciones Linux pueden ejecutar `arx.pyz`, sin prueba de procedencia del software |
| Python | 3.10 o superior (solo la biblioteca estándar, nada de pip) |
| Privilegios | root. Arx bloquea IPs, congela procesos y restaura ficheros, y eso exige root. Sin él, los comandos trabajan sobre una copia privada en `~/.arx` y no protegen nada |
| systemd | necesario para funcionar 24/7, para confinar programas y para avisar de los fallos del propio Arx |
| nftables | recomendado (se instala con el paquete salvo que omitas los recomendados). Lo usan los bloqueos, el corte de reverse shells y los perfiles de salida de los servicios |
| auditd | se instala automáticamente con el paquete. De él vienen las alertas de ficheros de identidad, de señuelos y de lecturas denegadas, y quién hizo un cambio |
| cgroup v2 | necesario para confinar un programa sin red. Sin él, Arx lo suspende |

### 1.2 Cómo funciona Arx, en un minuto

1. **Aprende lo que es normal en tu servidor**: los programas que se ejecutan, los puertos que
   escuchan, los servicios, las cuentas que entran, los ficheros críticos (`sudoers`,
   `authorized_keys`, cron, unidades de systemd…), y después qué lanza cada servicio y adónde suele
   conectarse.
2. **Tú sellas esa línea base.** Desde entonces Arx compara el servidor con ella, de forma
   continua: con eventos del kernel (cada programa nuevo, cada cambio en un fichero vigilado, cada
   puerto nuevo a la escucha) y con un barrido ligero cada 30 segundos.
3. **Cuando algo no encaja, te lo dice**, con qué cambió, quién lo cambió y qué significa, y
   **responde** según el nivel de la acción (sección 10):
   - **Tier 0**: solo registra y avisa.
   - **Tier 1**: actúa solo y de forma reversible (bloquea una IP una hora, corta la red de un programa, congela
     una reverse shell). Lo inequívoco, desde el primer minuto; lo que solo es nuevo, con `--enforce`. Cada acción
     se deshace sola o te espera.
   - **Tier 2**: acciones que no se deshacen solas (restaurar un fichero, bloquear una cuenta, terminar un
     proceso). Arx las toma por su cuenta solo cuando las reglas confirman una intrusión (sección 10.1) o una acción
     pendiente con señales fuertes lleva 60 segundos sin respuesta; si no, te esperan a ti (tu cuenta de Arx: su clave y un código nuevo). Cada una dice cómo se
     deshace.
4. **El modelo es opcional.** Con una clave de API (OpenAI, Anthropic o Kimi), el operador IA investiga
   cada incidente nuevo, con la historia entera del ataque, mediante comprobaciones de solo lectura, y da un
   veredicto: qué es, qué hacer y por qué. Lo que es claramente daño lo decide desde el primer minuto; lo ambiguo,
   en modo sombra hasta que su precisión medida lo justifique (sección 7.9). Sin modelo, Arx defiende igual: las
   reglas contienen una intrusión por sí solas.

Lo que Arx **nunca** hace: abrir un puerto, actuar sobre tu puerto SSH o tu sesión autenticada,
actuar sobre el PID 1 o sobre sí mismo, bloquear a root o a la última cuenta que puede administrar el
servidor, ni enviar nada a ningún sitio que no hayas configurado.

### 1.3 Convenciones de este manual

- Los comandos aparecen con `sudo`. Si ya eres root, quítalo.
- `<id>` es un valor que sustituyes: el id de un hallazgo, una cuenta, una ruta. El id de un hallazgo
  es el código de 10 caracteres que acompaña a cada alerta (por ejemplo `8fdf2fc4e7`); una acción
  Tier 2 pendiente tiene uno de 6 (por ejemplo `a904ad`). Basta con los primeros caracteres del id de
  un hallazgo si no se repiten.
- Las salidas de ejemplo están en español. Arx también habla inglés (ver [4.2](#42-idioma)).

### 1.4 Protegido desde el minuto cero

Arx protege un servidor desde que se instala. Primero comprueba que no esté ya comprometido (`arx triage`, dentro del
informe de lo que encuentra: `arx report`) y después vigila y aprende a la vez:

- **Lo inequívoco se contiene desde el primer minuto**, con o sin `--enforce`: una intrusión confirmada, un
  ransomware, una reverse shell, un programa que corre desde memoria, un minero, una webshell, la fuerza bruta, un
  escaneo, una inundación y un servidor de control conocido. Nada de eso depende de lo que es normal en este servidor.
- **Lo que depende de lo normal de este servidor** (un programa, un puerto, un servicio o un destino nuevos) se
  aprende mientras madura la línea base. Cuando se sella (sola, a los 3 días por defecto), Arx lo avisa, y solo actúa
  sobre ello en modo **proteger** (`--enforce`), cuando te fíes de lo que informa.
- `"observe_only": true` en la configuración apaga todo lo automático, para pruebas.

---

## 2. Inicio rápido

El camino completo, desde cero hasta Arx vigilando 24/7. Cada paso se explica en detalle más
adelante.

```bash
# 1. Instalar (lee antes el instalador: es un instalador como root de una herramienta de seguridad)
curl -fsSLO https://github.com/mperez90/Arx/releases/latest/download/install.sh
less install.sh
sudo sh install.sh

# 2. Configurar: idioma, tu cuenta de superadmin y, si quieres, un modelo y Telegram (sección 5.1)
sudo arx setup

# 3. Termina con «¿Empezar a proteger ya?» (sí): el informe de lo que Arx encuentra (arx report, con la comprobación
#    de que el servidor no está ya comprometido) y el servicio 24/7, que contiene lo inequívoco desde ya y aprende lo
#    normal de aquí, sellando la línea base solo (a los 3 días por defecto). A mano: sudo arx report && sudo arx
#    service install

# 4. Mirar el servidor una vez, y comprobar que de verdad funciona todo
sudo arx recon
sudo arx doctor
```

Tras unos días de informes con los que estés de acuerdo, deja que actúe también sobre lo que solo es nuevo (modo
proteger):

```bash
sudo arx service install --enforce      # o, desde Telegram: /modo proteger <código>
```

En el día a día usarás sobre todo `arx status`, `arx accept`, `arx authorize` y `arx explain`, o sus
equivalentes de Telegram.

---

## 3. Instalación

### 3.1 Con el instalador (recomendado)

```bash
curl -fsSLO https://github.com/mperez90/Arx/releases/latest/download/install.sh
less install.sh          # un instalador como root de una herramienta de seguridad: léelo antes
sudo sh install.sh
```

El instalador lleva dentro la llave de firma de Arx (su huella está al principio del fichero: compárala con la de
[3.2](#32-repositorio-firmado)) y no se fía de nada de lo que descarga hasta que esa llave lo verifica. El instalador:

1. comprueba que corre como root en Debian o Ubuntu (`apt`) o en la familia RHEL (`dnf`);
2. configura el repositorio firmado de Arx ([3.2](#32-repositorio-firmado)) y deja que `apt` o `dnf` lo verifiquen
   con esa llave. Si no pueden, no instala nada y quita los ficheros del repositorio;
3. instala el paquete en un solo paso de `apt` o de `dnf`, que trae sus dependencias (`python3`, o
   `python3.11` en EL9; `auditd` o `audit`; y, como recomendación, `nftables`). Su salida solo se muestra si
   algo falla;
4. se asegura de que `auditd` está en marcha, o te dice por qué no (dentro de un contenedor el
   kernel no le deja arrancar);
5. pregunta una vez si quieres unirte al [programa de mejora](#12-el-programa-de-mejora). Por defecto,
   no; sin terminal no pregunta;
6. termina con un mensaje con los siguientes pasos.

En un servidor donde Arx ya está instalado sin el repositorio, volver a ejecutarlo actualiza Arx desde la última
versión publicada, verificada igual, y te dice cómo pasarte al repositorio (`ARX_FROM=repo`): una fuente de paquetes
nueva es algo que el propio Arx avisa. Nunca instala una versión anterior a la instalada, y si nada cambió lo dice en
lugar de «instalado». Si el repositorio de Arx ya está configurado en otro fichero (uno tuyo), para y dice cuál: nunca
añade una segunda fuente en conflicto.

Variables del instalador:

| Variable | Uso |
|---|---|
| `ARX_FROM` | `release`: el paquete de la última versión en lugar del repositorio. Solo se instala si su `SHA256SUMS.asc` verifica con la llave (`sqv` donde lo hay, como en Debian 13; si no, `gpgv`, rechazando una subclave revocada o caducada) y, el `.rpm`, también su propia firma (`rpmkeys`) |
| `ARX_REPO_URL` | una réplica del repositorio (`https://`) |
| `ARX_DEB_URL`, `ARX_RPM_URL` | descargar el paquete de otra URL, verificado igual (`SHA256SUMS` y `SHA256SUMS.asc` al lado) |
| `ARX_DEB_PATH`, `ARX_RPM_PATH` | instalar un paquete local (sin conexión o pruebas) tal cual: **sin verificar** |

### 3.2 Repositorio firmado

Arx publica repositorios firmados de APT y de dnf en `https://mperez90.github.io/Arx/`. Con ellos, `apt upgrade` y
`dnf upgrade` mantienen Arx al día y verifican cada descarga con la llave de Arx. El instalador los configura; esto es
lo mismo a mano.

La llave de firma de Arx (huella de la llave primaria; la misma que en `install.sh` y en el README, publicada fuera
del propio sitio del repositorio):

<!-- arx-key -->`BE32 13E2 D5C9 AF81 6C30  283C D944 3626 F449 916A`<!-- /arx-key -->

**Debian y Ubuntu:**

```bash
curl -fsSL https://mperez90.github.io/Arx/arx-archive-keyring.gpg -o arx-archive-keyring.gpg
gpg --show-keys arx-archive-keyring.gpg          # su huella tiene que ser la de arriba
sudo install -m 0644 arx-archive-keyring.gpg /usr/share/keyrings/arx-archive-keyring.gpg
curl -fsSL https://mperez90.github.io/Arx/arx.sources | sudo tee /etc/apt/sources.list.d/arx.sources
curl -fsSL https://mperez90.github.io/Arx/arx.pref | sudo tee /etc/apt/preferences.d/arx.pref
sudo apt update && sudo apt install arx
```

`arx.sources` ata el repositorio solo a ese llavero (`Signed-By`). `arx.pref` toma `arx` del repositorio de Arx
(prioridad 990: por encima de cualquier otra fuente que ofreciera un `arx`, y nunca hacia atrás) y da a todo lo demás
que venga de él prioridad 100, así que nunca puede sustituir un paquete de tu distribución. Para apt, su fichero
`Release` caduca (`Valid-Until`, 60 días) y se vuelve a firmar cuando le quedan menos de 30, así que nadie puede
seguir sirviéndote uno viejo. Si `apt update` dice alguna vez que ha caducado, es una alarma: avísanos, no apagues la
comprobación. En Debian 13, sin `gpg`, `sq inspect arx-archive-keyring.gpg` enseña la huella.

**RHEL, Rocky, AlmaLinux, Fedora, Amazon Linux:**

```bash
curl -fsSL https://mperez90.github.io/Arx/RPM-GPG-KEY-arx -o RPM-GPG-KEY-arx
gpg --show-keys RPM-GPG-KEY-arx                  # su huella tiene que ser la de arriba
sudo install -m 0644 RPM-GPG-KEY-arx /etc/pki/rpm-gpg/RPM-GPG-KEY-arx
sudo curl -fsSL https://mperez90.github.io/Arx/arx.repo -o /etc/yum.repos.d/arx.repo
sudo dnf install arx
```

`arx.repo` comprueba la firma de los paquetes y de los metadatos del repositorio (`gpgcheck=1`, `repo_gpgcheck=1`)
con ese fichero local (dnf nunca toma la llave de donde vienen los paquetes), y solo para el paquete `arx`
(`includepkgs=arx`), por delante de cualquier otro repositorio que ofreciera uno (`priority=10`, como el 990 de apt). dnf enseña una huella la primera vez que importa la llave: en EL9 y Amazon Linux 2023 es la de la
subclave de firma, que también está arriba. dnf no tiene una caducidad como la de apt: busca novedades cada 6 horas
(`metadata_expire`) y, si el repositorio no contesta o su firma no verifica, sigue con los demás y solo avisa
(`skip_if_unavailable=1`): no se instala nada sin verificar, pero tampoco se para nada, así que ese aviso importa.

Para ver de dónde viene Arx: `apt-cache policy arx`, o `rpm -q --qf '%{RSAHEADER:pgpsig}\n' arx` para la llave que
firmó el paquete instalado. La llave de firma tiene una subclave por año, todas publicadas desde el principio. Con
apt, el paquete `arx` renueva el llavero de arriba en una actualización que apt verificó con la llave que ya tienes.
Con dnf, rpm en EL9, EL10 y Amazon Linux nunca aprende una subclave nueva ni una revocación de una llave importada,
así que el servicio de Arx (si está instalado y en marcha: `sudo arx service install`) pone la llave de la base de rpm
de acuerdo con la que trae el paquete, y vacía la caché de llaves de dnf del repositorio de Arx, cada 6 horas; `arx
doctor` (la línea `repo_keys`) avisa si el llavero o la llave no son los de tu versión. `apt purge arx` y `dnf remove
arx` quitan estos ficheros si llevan la cabecera del instalador (la misma que los del sitio).

**Los paquetes de tu sistema, comprobados contra lo que firmó tu distribución** (desde 0.1.2). Arx ya no se fía solo
de las listas de sumas de dpkg ni de la base de rpm: comprueba cada paquete contra la cadena firmada de la
distribución (InRelease → Packages → el `.deb`; en rpm, la firma de la cabecera instalada) con las llaves de los
repositorios que fijó al instalarse, y sella el resultado. Una lista de sumas cambiada sin transacción de paquetes, o un
paquete que no es lo que la distribución firmó para su versión, es un aviso crítico; una llave nueva en los llaveros de
apt (o importada a mano en rpm) que no trajo ningún paquete verificado, y las fuentes que aceptan paquetes sin firma, se
avisan. Para verificar lo instalado antes de Arx puede bajar sus `.deb` de tu espejo (hasta 256 MiB al día).
`arx doctor` → `packages`. Si está dada de alta una llave de publicación del mantenedor, Arx solo instala sobre sí una
versión firmada con esa llave de hardware (si no, hace falta el permiso de una cuenta, como para volver atrás).

**Un `arx.repo` de antes de 0.1.2** (el del sitio, que toma la llave del sitio: `gpgkey=https://…`)
sigue fiándose de la llave que sirva el sitio, y no pasa a la llave nueva de forma fiable: en nuestras pruebas dnf se
saltó el repositorio de Arx sin decir nada en Fedora y Amazon Linux, y reescribir el fichero durante una actualización
dejó dnf sin el repositorio en EL9 y EL10. Ejecuta el instalador una vez: reconoce ese fichero, lo cambia por el
`arx.repo` de arriba (fichero local de la llave), vacía la caché de dnf del repositorio de Arx y deja el fichero de
antes si dnf no puede usar el nuevo (`arx doctor` avisa mientras siga el antiguo):

```bash
curl -fsSLO https://github.com/mperez90/Arx/releases/latest/download/install.sh && sudo ARX_FROM=repo sh install.sh
```

Si retocaste ese fichero, el instalador no lo toca y lo dice: bórralo y vuelve a ejecutar el instalador.

### 3.3 Con el paquete

Descarga `arx_all.deb`, `SHA256SUMS` y `SHA256SUMS.asc` desde [Releases](https://github.com/mperez90/Arx/releases),
comprueba la firma con la llave de Arx ([3.2](#32-repositorio-firmado)) y:

```bash
gpgv --keyring /usr/share/keyrings/arx-archive-keyring.gpg SHA256SUMS.asc SHA256SUMS   # Good signature
# Debian 13 no trae gpgv: sqv --keyring /usr/share/keyrings/arx-archive-keyring.gpg SHA256SUMS.asc SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing    # tiene que decir: arx_all.deb: OK
sudo apt install ./arx_all.deb
```

`apt` resuelve las dependencias. Con `dpkg -i`, ejecuta después `sudo apt-get install -f`.

En la familia RHEL, descarga `arx.noarch.rpm`; el paquete lleva su propia firma:

```bash
sudo rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-arx    # la llave de 3.2, con la huella comprobada
rpm -K arx.noarch.rpm                                 # tiene que decir: digests signatures OK
sudo dnf install ./arx.noarch.rpm
```

`dnf` trae `audit` y un Python 3.10 o más nuevo. En EL9 el Python del sistema es el 3.9, así que instala
`python3.11` a su lado; `/usr/bin/arx` elige el más nuevo que haya. Con SELinux, Arx corre como servicio del
sistema sin confinar y no deja denegaciones: `arx doctor` lo dice en su línea `mac`.

Lo que cambia en la familia RHEL es de dónde sale la prueba de procedencia. Arx lee la base de rpm por sí
mismo (`rpmdb.sqlite`, sin un proceso `rpm` por pregunta): qué paquete es dueño de un fichero, el resumen de
cada fichero tal como lo instaló rpm y qué llave firmó el paquete. Un paquete cuenta como firmado cuando esa
llave es una en la que confían tus repositorios (`gpgkey` en `/etc/yum.repos.d`, con `gpgcheck` activado).
Tras una actualización, la comparación con una copia recién bajada se hace con `dnf download` y los resúmenes
de su cabecera firmada, comprobada con `rpmkeys`. Un repositorio que apaga `gpgcheck`, o uno nuevo sin él, es
crítico.

### 3.4 Sin paquete (otras distribuciones)

Descarga `arx.pyz` desde [Releases](https://github.com/mperez90/Arx/releases) y ejecútalo:

```bash
sudo python3 arx.pyz --version
sudo python3 arx.pyz setup
```

Todos los comandos de este manual funcionan igual con `python3 arx.pyz` en lugar de `arx`. Sin dpkg
nada cuenta como probado, así que con `--enforce` se contiene todo programa nuevo.

### 3.5 Verificar la versión descargada

Cada versión lleva una procedencia de compilación firmada (quién la compiló, desde qué commit y con
qué flujo). Con la CLI de GitHub:

```bash
gh attestation verify arx.pyz -R mperez90/Arx
gh attestation verify arx_all.deb -R mperez90/Arx
gh attestation verify install.sh -R mperez90/Arx
```

`SHA256SUMS` va firmado con la llave de Arx (`SHA256SUMS.asc`), y el `.rpm` lleva también esa firma. Los paquetes son
reproducibles: el mismo commit construye el mismo `arx.pyz`, `.deb` y `.rpm` sin firmar byte a byte en el mismo
contenedor de construcción (fijado por digest; las fechas salen del commit). Antes de cada versión se reconstruyen
desde una copia limpia, en otra ruta, con otra umask y otra zona horaria, y se comparan. Para comprobarlo tú,
reconstrúyelo y compara los hashes.

### 3.6 Qué se instala

| Ruta | Qué |
|---|---|
| `/usr/bin/arx` | el comando |
| `/usr/lib/arx/arx.pyz` | el programa (una aplicación zip de Python) |
| `/usr/share/man/man1/arx.1.gz` | `man arx` |
| `/usr/lib/arx/keys/` | la llave de los repositorios de Arx, para actualizar la de `/usr/share/keyrings` o `/etc/pki/rpm-gpg` cuando cambia |
| `/etc/arx/` | configuración y secretos, los crea `arx setup` (solo root) |
| `/var/lib/arx/` | estado: línea base, incidentes, bóveda, cuarentena, informes (solo root) |
| `/etc/audit/rules.d/50-arx.rules` | las reglas de auditoría de Arx, que escribe `arx service install` para que se carguen al arrancar y cuando auditd se reinicia, también donde las reglas son inmutables (`-e 2`, perfiles STIG y CIS). Empieza con `-c`: una regla de Arx que deje de cargar nunca impide que carguen las tuyas. Lo quita `arx service uninstall` |

Instalar no cambia nada más hasta que ejecutas `arx setup` y sellas una línea base.

---

## 4. La terminal

### 4.1 Colores

Cuando Arx escribe en una terminal, colorea tres cosas para que leas su salida de un vistazo:

| Color | Qué | Ejemplo |
|---|---|---|
| **azul** | nombres de usuario y de cuenta | `cuenta 'deploy' bloqueada` |
| **amarillo** | comandos que puedes ejecutar | `Acepta uno con:  arx accept <id>` |
| **verde** | rutas | `abrió /etc/shadow` |

Los colores existen solo en la salida de Arx y solo en una terminal. Arx no toca la configuración de
tu shell ni tu prompt. Cuando la salida va a una tubería, a un fichero o al journal, y en los mensajes
de Telegram y los webhooks, el texto va sin color.

| Ajuste | Efecto |
|---|---|
| `NO_COLOR=1` | sin colores ([no-color.org](https://no-color.org)) |
| `ARX_COLOR=never` | sin colores |
| `ARX_COLOR=always` | colores incluso por una tubería (por ejemplo `ARX_COLOR=always arx status \| less -R`) |
| `TERM=dumb` | sin colores |

La salida para máquinas nunca lleva colores, sea cual sea el ajuste: `--json` (y `arx forensics --indicators`,
`arx metrics --public`) es JSON limpio también en una terminal o con `ARX_COLOR=always` (desde 0.1.2).

### 4.2 Idioma

Arx habla español e inglés. El idioma se elige en este orden:

1. `ARX_LANG` (`es` o `en`);
2. el idioma elegido en `arx setup` (queda guardado en la configuración, así que el servicio también
   lo usa);
3. el locale del sistema (`LC_ALL`, `LC_MESSAGES`, `LANG`);
4. inglés.

```bash
ARX_LANG=en arx status
```

Los comandos de Telegram funcionan en los dos idiomas sea cual sea el de la salida (`/estado` o
`/status`).

### 4.3 La consola de Arx: `arx shell`

`arx shell` abre una consola interactiva de Arx, útil cuando vas a ejecutar varios comandos:

```
$ sudo arx shell
Consola de Arx 0.1.0 · «help» lista los comandos · «exit» o Ctrl+D para salir
root@web01:/etc arx› status
…
root@web01:/etc arx› accept
…
root@web01:/etc arx› exit
```

- Escribe los comandos de Arx sin el `arx` delante (`status`, `accept <id>`). Escribirlo también vale.
- **Tab** completa comandos, acciones (`license a` → `activate`), opciones (`metrics --` →
  `--days`, `--json`) y rutas (tras `cd`, `scan`, o cualquier cosa que empiece por `/`, `~` o `.`).
- El historial se guarda en `~/.arx_history` (modo 0600, 1000 líneas). Las flechas arriba y abajo lo
  recorren.
- Un error, un `--help` o un fallo de un comando nunca cierran la consola. Ctrl+C detiene el comando en
  curso (por ejemplo `guard`) y vuelve al prompt.
- En el prompt, `usuario@host` va en azul, el directorio actual en verde y lo que escribes en amarillo.
  Al salir, tu terminal queda exactamente como estaba.

Comandos de la consola:

| Comando | Qué |
|---|---|
| `help` o `?` | lista los comandos de Arx con una línea de descripción |
| `cd <dir>` | cambia de directorio (útil antes de `scan` con rutas relativas) |
| `pwd` | muestra el directorio actual |
| `history` | muestra el historial |
| `clear` | limpia la pantalla |
| `exit`, `quit`, Ctrl+D | salir |

Sin terminal, la consola lee los comandos de su entrada, uno por línea, sin prompt ni colores. Las
líneas que empiezan por `#` se ignoran:

```bash
printf 'status\nmetrics --json\n' | sudo arx shell
```

### 4.4 Ayuda

```bash
arx --help              # todos los comandos
arx <comando> --help    # las opciones de un comando
man arx                 # la página de referencia
arx --version
```

---

## 5. Primera vez: setup, recon, learn, guard

`arx setup` es el único paso que tienes que ejecutar. Si contestas que sí a su última pregunta, «¿Empezar a proteger
ya?», comprueba el servidor, instala el servicio, y desde entonces el servicio vigila y aprende solo y sella la línea
base cuando está madura. El resto de esta sección explica cada parte, para cuando quieras mirarla o hacerla a mano:

```
setup  →  recon  →  learn  →  guard
```

Con el servicio de guardia, no ejecutes además `arx learn` ni `arx guard` en una terminal: `sudo arx status` enseña lo
que ve y cómo va el aprendizaje, y `sudo arx doctor`, si todo funciona.

### 5.1 `arx setup`: la configuración, pregunta a pregunta

```bash
sudo arx setup
```

Ejecútalo con `sudo`: sin root, la configuración iría a tu propio `~/.arx` y el servicio no la vería.
Cada pregunta muestra entre corchetes lo que conserva Enter (`[7]`). Los secretos (claves de API, tu
clave de seguridad, el token del bot, una clave de licencia) se escriben **sin eco**: no aparece nada en
pantalla mientras los escribes o los pegas (una clave de IA muestra un `*` por carácter); es normal.

Puedes volver a ejecutar `arx setup` cuando quieras para cambiar algo. Cuando ya existe el superadmin, lo
primero que pide es una cuenta de Arx con el permiso `configure`: su nombre, su clave de seguridad y un
código nuevo de su autenticador (sección 7.12). Sin eso no pregunta nada y no cambia nada. Para un solo
ajuste, `arx config` (sección 7.11) es más rápido.

**Primero, el idioma.**

```
Language / Idioma (en/es) [es]:
```

`es` o `en`. Todo lo que Arx escriba desde entonces, incluido el servicio y Telegram, lo usa.

**Paso 1: proveedores LLM (opcional).**

```
1) Proveedores LLM  (Enter en la clave = omitir ese proveedor)
   Clave API de openai (vacío = omitir):
   Clave API de anthropic (vacío = omitir):
   Clave API de kimi (vacío = omitir):
```

Para cada proveedor que quieras, pega su clave de API; Enter lo omite. Tras una clave, Arx pregunta qué
modelo usar, con uno por defecto (`gpt-5.4-mini`, `claude-sonnet-5-5`, `kimi-k3.1-pro`). El orden es el orden
de respaldo: si el primero no contesta, Arx pregunta al siguiente. Las claves se guardan en
`/etc/arx/secrets.json` (0600, solo root). Si los omites todos, Arx defiende exactamente igual, y
lo dice: los hallazgos no se explican en lenguaje claro, y las decisiones que usarían el
modelo te esperan a ti.

Las claves también pueden venir del entorno en vez del fichero: `ARX_OPENAI_API_KEY`,
`ARX_ANTHROPIC_API_KEY`, `ARX_KIMI_API_KEY`.

**Paso 2: la cuenta de superadmin (obligatoria).**

```
2) Cuenta de superadmin  (obligatoria: la persona responsable de Arx en este servidor)
   Nombre de la cuenta (3-32: minúsculas, dígitos, . - _) [mperez]:
   Tu nombre tal como debe aparecer [mperez]:
   Nueva clave de seguridad (12-128 caracteres; una frase va bien):
   Repítela:
```

Arx se gobierna con **cuentas** personales, nunca con una contraseña compartida (la sección 7.12 las explica
todas). Este paso crea la primera, la del **superadmin**: la persona responsable de Arx en este servidor.

1. **El nombre** (de 3 a 32 caracteres: minúsculas, dígitos, `.`, `-`, `_`, empezando por letra). Por defecto,
   tu usuario de Linux.
2. **La clave de seguridad**: de 12 a 128 caracteres, los que quieras; una frase va muy bien. Solo se guarda su
   hash scrypt.
3. **El autenticador.** Arx muestra un código QR (o una clave para escribirla a mano) para Google Authenticator,
   Microsoft Authenticator o cualquier aplicación TOTP, y pide el código que muestra la aplicación. Es un requisito
   estricto: la cuenta no funciona hasta que un código es correcto.
4. **Las 12 palabras de recuperación.** Arx las muestra una sola vez, numeradas, y después pide dos de ellas al azar
   para comprobar que las apuntaste. Guárdalas en papel, fuera del servidor. Con ellas (y root en este servidor)
   puedes volver a entrar si pierdes el teléfono o el ordenador.
5. **La primera llave.** En una instalación nueva, lo crítico (cambiar la configuración, gestionar cuentas, abrir la
   autoprotección, quitar Arx o volver a una versión anterior) pide además la firma de una **llave**: una llave física
   FIDO2 o un fichero de llave SSH con contraseña. El asistente te lo recuerda al final; dala de alta en ese momento con
   `sudo arx account key add` (sección 7.12). Mientras el superadmin no tenga una, esos cambios esperan. Para no usar
   llaves, contesta una instalación desatendida con `"require_key": false`.

El asistente no termina sin el superadmin. En un servidor que ya tiene cuentas, este paso solo dice quién es el
superadmin. En un servidor instalado antes de 0.1.0 que todavía usa la palabra de autorización, la palabra se pide una
vez y después el superadmin la sustituye.

**Paso 3: alcance.**

```
3) Alcance
   Qué defiende Arx [todo el host]:
   Fuera de límites — puertos, rutas, procesos o cuentas que NUNCA debe tocar, separados por coma (el puerto SSH ya está protegido) [(ninguno)]:
```

La primera es una descripción para ti (Enter vale). En la segunda, lista lo que Arx no debe tocar
nunca, por ejemplo `5432, /srv/legacy, backup-agent, deploy`. Tu puerto SSH está siempre protegido,
sin necesidad de ponerlo.

**Paso 4: aprendizaje y motor.**

```
4) Aprendizaje y motor
   Días mínimos de aprendizaje antes de que Arx selle la línea base por sí solo [3]:
   Tope blando diario del operador IA, en tokens (0 = sin tope; por encima solo lo alto y crítico va al modelo) [0]:
   Tope DURO diario del operador IA, en USD (también se para en 2000000 tokens; el último 20 % solo para incidentes críticos; en el tope, ese día no va nada más al modelo y la defensa sigue) [2]:
   Modo sombra para lo ambiguo: el operador IA anota lo que haría hasta que su precisión medida le permita actuar (lo que es claramente daño lo decide desde el principio) (s/n) [y]:
```

Los días mínimos son cuánto sigue aprendiendo `arx learn --auto` antes de poder sellar solo (además espera a que
la línea base madure, sección 5.3); `--days` lo cambia para una vez. Al modelo solo se le pregunta cuando aparece
algo nuevo. El tope blando deja lo bajo y lo medio fuera del modelo cuando se alcanza. El **tope duro** (2 USD al día
por defecto, y también 2 millones de tokens y 400 consultas) es un techo para cada consulta al modelo: al alcanzarlo,
ese día no sale nada más y la defensa determinista sigue igual. Su último 20 % se guarda para los incidentes
críticos. No se puede quitar, solo subir (`arx config set ai.daily_usd 5`). La pregunta va en USD solo si Arx conoce
el precio de tus modelos (Kimi, o los tuyos en `ai.prices`); si no, va en tokens, porque entonces el que manda es el de
tokens. Una clave solo para Arx con límite de gasto en tu proveedor sigue siendo buena idea. El modo sombra se explica
en la sección 7.9.

**Paso 5: licencia.**

```
5) Licencia
   Tier (core/pro/business) [core]:
```

Core es gratis y no necesita clave: pulsa Enter. Con `pro` o `business` te pide la clave de licencia y
la activa en este servidor (sección 13).

**Paso 6: alertas.** Aquí conectas Telegram y un webhook. La sección 9 lo explica paso a paso para
quien nunca ha usado Telegram.

```
6) Alertas  (Enter = omitir)
   Telegram: en la app, habla con @BotFather, envíale /newbot y sigue sus pasos. Te dará un token.
   Crea un bot solo para Arx: es tuyo, y nadie más que tú pasa por él.
   Token del bot de Telegram (vacío = mantener/omitir):
   ✓ Bot @web01_arx_bot. Envíale ahora cualquier mensaje desde tu móvil (espero 90 s)…
   ✓ Tu chat es el 123456789. Solo este chat podrá hablar con Arx.
   chat_id de Telegram al que avisar [123456789]:
   ¿Gobernar Arx desde ese chat? (consultar, y autorizar con código de un solo uso) (s/n) [n]:
   URL de webhook (Slack/Discord/n8n…):
   Avisar desde severidad (crit/high/med) [high]:
```

- **Avisar desde severidad**: `crit` envía solo las críticas; `high` (por defecto) envía las altas y
  las críticas; `med` envía también las medias (más mensajes: despliegues de Docker, actualizaciones
  de paquetes, saturación…). Los hallazgos bajos e informativos no se envían nunca: quedan en
  `arx status` y en el resumen del día.

**Paso 7: respuesta automática** (para lo que solo es nuevo; lo inequívoco siempre se contiene).

```
7) Respuesta automática  (lo inequívoco siempre se contiene; esto es para lo que solo es nuevo)
   Ante un escaneo: block (cortar la IP) o tarpit (estrangularla: útil si la IP puede ser compartida) [block]:
   Una cuenta se juzga por lo que hace después de entrar. Una intrusión que confirman las reglas se contiene
   en el acto, con o sin modelo. El operador IA también puede bloquear una cuenta cuya sesión
   se comporta como un intruso, dentro de sus niveles de autonomía. Nunca root, las cuentas de sistema ni la
   última cuenta de administración; siempre con un botón para desbloquear.
   ¿Permitirlo? (s/n) [s]:
```

- **Ante un escaneo**: `block` descarta las conexiones nuevas de la IP que escanea durante una hora; `tarpit` la
  frena en su lugar, más prudente si la dirección puede ser compartida (una oficina, un operador móvil). Un escaneo
  son solo paquetes SYN, que cualquiera puede mandar con la dirección de otro, así que nunca corta más que eso: las
  respuestas al tráfico de este servidor y las conexiones ya abiertas desde esa IP siguen pasando (la fuerza bruta,
  que necesita una conexión completa, se sigue cortando entera). Un escaneo desde una dirección de confianza para
  este servidor, desde una que ya tenía tráfico real con él antes de esos SYN (conexiones completas vistas en al menos
  dos barridos distintos, con diez minutos o más entre ellas: un balanceador, un proxy, un healthcheck; un handshake
  suelto no basta), o desde una red que pongas con
  `sudo arx config set load_balancers 198.51.100.0/26,2001:db8::/48`, solo se avisa. Las conexiones nuevas a los
  puertos públicos del host, TCP y UDP (los que alcanzan con conexiones completas muchas redes, que se descubren
  solos, también los que publica Docker y los servicios UDP que contestan a Internet; o los que pongas con
  `sudo arx config set public_ports 80,443`, que valen para los dos) nunca las corta un escaneo: un visitante real
  cuya dirección alguien falsificó sigue entrando en la web. Lo que solo tiene SYN como prueba nunca sale del servidor: ni a
  AbuseIPDB, ni a CrowdSec, ni en `arx forensics --indicators`.
- **¿Permitirlo?** solo aparece si configuraste un modelo. Ver [10.2](#102-el-operador-ia-y-las-cuentas).

**Paso 8: programa de mejora** (opcional, por defecto no). Sección 12.

```
8) Programa de mejora  (opcional · no se envía nada si no dices que sí)
   ¿Te unes? (s/n) [n]:
```

Con un modelo configurado, pregunta también si te unes a la red de Arx (sección 11.4.1), por defecto no.

**Paso 9: vulnerabilidades conocidas** (por defecto sí). Cada día Arx compara lo que hay instalado con listas públicas; no
se les envía nada de este servidor. Con un modelo configurado, ofrece una primera revisión de seguridad ahora: lee,
propone arreglos y no cambia nada.

```
9) Vulnerabilidades conocidas  (listas públicas: OSV de tu distribución, CISA KEV, EPSS; no se les envía nada de este servidor)
   ¿Comprobar cada día lo que hay instalado aquí? (s/n) [s]:
   ¿Revisión de seguridad de este servidor con tu modelo ahora? Lee las vulnerabilidades, lo expuesto y lo que se filtra, y propone arreglos; no cambia nada (s/n) [s]:
```

**Paso 10: protección desde ya** (como root, en un servidor con systemd). Si contestas que sí, Arx comprueba primero que
el servidor no esté ya comprometido (sección 5.1.1) e instala el servicio, que vigila y aprende a la vez.

```
10) Protección desde ya  (primero se comprueba que este servidor no esté ya comprometido; después Arx lo vigila y lo aprende a la vez, y sella la línea base por sí solo)
   ¿Empezar a proteger ya? (s/n) [s]:
```

Al final:

```
✓ Configuración guardada:
    /etc/arx/config.json  (0600)
    /etc/arx/secrets.json  (0600)

Arx vigila este servidor desde ya: lo inequívoco (una intrusión, un ransomware, una reverse shell, la fuerza bruta) ya se contiene, mientras aprende lo normal de aquí. Míralo:  arx status

Falta una cosa: la primera llave de ana. La configuración, las cuentas y abrir la autoprotección piden su firma, así que dala de alta ya (una llave FIDO2, o un fichero de llave con contraseña):  sudo arx account key add
```

Si contestaste que no en el paso 10, te dice cómo instalar el servicio (`sudo arx service install`). Si el servicio ya
estaba de guardia, te dice que lo que cambiaste vale al reiniciarlo, con la orden para hacerlo (con la autoprotección
encendida, antes va `sudo arx protect unlock`).

Ver la configuración actual, con los secretos tapados:

```bash
sudo arx setup --show
```

Cuando la entrada no es una terminal y se acaba, las preguntas restantes toman su valor por defecto.
Así puedes automatizarlo.

**Instalación desatendida (flotas, automatización).** Da las respuestas en un fichero JSON; lo que falte
toma el valor por defecto del asistente:

```bash
sudo arx setup --answers /root/respuestas-arx.json               # el superadmin va en el fichero ("admin_name", "admin_key")
echo "$ARX_KEY" | sudo arx setup --answers respuestas.json --key-stdin    # o la clave del superadmin por la entrada estándar
```

```json
{"lang": "es", "admin_name": "mperez", "admin_display": "Mauricio Pérez", "admin_key": "env:ARX_KEY",
 "anthropic_key": "env:ARX_ANTHROPIC_KEY",
 "baseline_days": 3, "webhook_url": "https://hooks.example/arx", "min_sev": "high",
 "telegram_token": "env:ARX_TG", "telegram_chat_id": "123456789", "telemetry": false}
```

Claves: `lang`, `admin_name`, `admin_display`, `admin_key`, `admin_enroll_file`, `openai_key`/`anthropic_key`/`kimi_key`
y sus `*_model`, `scope`, `out_of_bounds`,
`baseline_days`, `ai_soft_budget_tokens`, `ai_daily_usd` (o `ai_daily_tokens` sin precio conocido), `ai_shadow`, `tier`, `license_key`, `telegram_token`, `telegram_chat_id`,
`telegram_interactive`, `telegram_keep_key` (`n` = una clave nueva de 6 dígitos), `webhook_url`, `min_sev`, `life_alerts` (por dónde avisa el relevo si el
servidor calla, 11.10: al final se imprime la orden para fijarlo), `ip_response`,
`llm_actions`, `telemetry`, `network` (unirse a la red de Arx), `vulns` (la revisión diaria de vulnerabilidades),
`review_now` (la revisión de seguridad con tu modelo), `start_now` (el triaje y el servicio, ya), `hibernate`
(`true`: hiberna sin ventana, sección 11.16), `require_key` (`false`: lo crítico sigue con el código de 6 dígitos hasta que lo actives). El tope diario de
consultas al modelo no se pregunta: `arx config set llm_daily_budget 48`. Un valor
`env:NOMBRE` se lee de esa variable de entorno. Un fichero con un secreto escrito tal cual (no `env:`)
debe poder leerlo solo su dueño (`chmod 600`); si no, Arx lo rechaza. Aquí Telegram no espera a tu
mensaje: indica `telegram_chat_id`.

El superadmin también es obligatorio aquí. No hay nadie delante de la pantalla, así que la clave de su autenticador y
sus 12 palabras de recuperación van a un fichero que solo puede leer root (`/etc/arx/enroll-<nombre>.txt`, o la ruta de
`admin_enroll_file`): la persona añade la clave a su autenticador, apunta las palabras en papel y **borra el fichero**.
La cuenta funciona desde su primer código válido. Un fichero de respuestas es solo para una primera instalación: cuando
ya hay cuentas, Arx lo rechaza (los ajustes se cambian con `arx config`, que pide una cuenta). En un servidor que
todavía usa la palabra de autorización, las respuestas deben traerla (`"word"`) para poder crear el superadmin.

### 5.1.1 `arx triage`: ¿está ya comprometido este servidor?

```bash
sudo arx triage            # una comprobación de una vez; `arx setup` la hace dentro del informe (5.1.2)
sudo arx triage --json     # los hallazgos en JSON
```

Arx vigila y aprende desde que se instala, así que lo que un atacante ya dejó no puede aprenderse como normal. Esta
comprobación no necesita línea base. Busca lo que un ataque deja en un servidor Linux:

- **Procesos:** programas que corren desde memoria, desde un fichero borrado o desde un sitio en el que cualquiera
  escribe (`/tmp`, `/var/tmp`, `/dev/shm`); mineros y herramientas de intruso por su binario o su línea de órdenes.
- **Red:** shells con un canal hacia fuera, conexiones a direcciones que señalan las vacunas, y oyentes de programas
  de un sitio temporal o de un fichero borrado.
- **Persistencia:** entradas de cron, at, systemd, inicio de shell, `rc.local` y `motd` que bajan código y lo
  ejecutan. También unidades que ejecutan desde sitios escribibles, un `/etc/ld.so.preload` con contenido,
  repositorios sin comprobación de firma, y un `sshd` que le pide las llaves a un programa o acepta contraseñas
  vacías.
- **Cuentas:** uid 0 distinto de root, contraseñas vacías, y llaves SSH añadidas en las dos últimas semanas.
- **Historia:** los últimos 14 días de SSH, `sudo` y `su` del journal, juzgados con la misma regla que en vivo: una
  contraseña que entró justo después de una ráfaga de fallos desde el mismo sitio (adivinada), la escalada que siguió
  (`sudo` de un programa recién soltado en `/tmp`, `/var/tmp` o `/dev/shm`, `su` a root desde una cuenta de servicio), y
  las otras cuentas que entraron con contraseña desde el origen de una intrusión (la misma dirección pública o su /24).
  El guardián contiene esas cuentas la primera vez que arranca tras instalar o actualizar.
- **Binarios:** programas del sistema (`ps`, `ls`, `ss`, `sshd`, `sudo`…) que ya no coinciden con su paquete, y
  ficheros SUID/SGID que no son de ningún paquete.
- **Núcleo:** módulos fuera de árbol, sin firmar o escondidos, y un «taint» del núcleo que ningún módulo visible
  explica.
- **Rootkits:** la vista cruzada de la sección 10.5, entera, ahora (ganchos, procesos escondidos, programas BPF,
  todos los puertos).

Lo que encuentra nunca se aprende como normal. El guardián contiene lo inequívoco en su primer barrido, como siempre. Si
se sustituyó el núcleo o un programa del sistema, la salida segura es reinstalar y recuperar tus datos de una copia. El
código de salida 2 indica que hubo algo grave.

### 5.1.2 `arx report`: lo que Arx encontró en este servidor, en llano

```bash
sudo arx report                               # en la terminal
sudo arx report --format pdf -o informe.pdf   # para guardarlo o enviarlo (también md y json)
sudo arx report --no-ai                       # con la redacción de Arx, sin preguntar a tu IA
```

El informe junta lo que encuentran los detectores de Arx y lo dice en llano, para alguien que no es experto en
seguridad. No cambia nada en el servidor. Arx lo escribe solo dos veces:

- al terminar `arx setup`: la primera revisión completa, sin esperar a la línea base (incluye la comprobación de 5.1.1);
- al sellar la línea base (`arx learn --seal`, o sola al acabar el aprendizaje automático): la segunda versión, ya con
  lo aprendido.

Y siempre que lo pidas. Sus secciones:

| Sección | Qué mira |
|---|---|
| Resumen | una frase («No he encontrado nada que indique una intrusión» / «Hay 2 cosa(s) que mirar hoy») y el número de hallazgos por gravedad |
| Intrusiones y ataques en curso | las conexiones de cada proceso, shells que hablan con fuera, direcciones que señalan las vacunas, el registro de accesos de los últimos 14 días y lo que vio el guardián en los últimos 7, también los avisos de red que nadie aceptó, con la cuenta de la que es el programa («sin cuenta» si no se conoce) |
| Mineros | cada programa en marcha, por su nombre y su línea de órdenes, y lo que vio el guardián |
| Puertas traseras y persistencias | cron, systemd, los ficheros de inicio de la shell, `rc.local`, `ld.so.preload`, repositorios, `sshd`, cuentas con uid 0, contraseñas vacías, llaves SSH recientes y programas set-uid |
| Rootkits | los programas del sistema contra sus paquetes, los módulos y las marcas del núcleo, los ganchos del núcleo, procesos escondidos, programas BPF y puertos escondidos |
| Ficheros que no instaló ningún paquete | los programas de las carpetas del sistema (`bin`, `sbin`, `libexec`, cron, `init.d`, `profile.d`, motd) contra la base de paquetes, con su sha256 |
| Puertos | cada puerto en escucha, el programa y la cuenta que hay detrás, su paquete y si estaba en la línea base |
| Cuentas | el resumen de `arx users` (5.1.3): las cuentas críticas y altas, y las que tienen señales |
| Lo que está limpio | lo que se comprobó y salió limpio, para que se vea qué se miró |

Cada hallazgo lleva su evidencia (fichero, proceso, cuenta, origen, fecha), la certeza de Arx (alta, media o baja) y qué
hacer. Con un proveedor de IA configurado, la parte «En llano» la escribe tu IA a partir de esos mismos hallazgos: los
explica y los cita por su id (R1, R2…), y un punto que no cita nada de la lista se descarta. Sin IA, Arx la escribe con
su plantilla. El último informe se guarda en `/var/lib/arx/report.json`; el fichero que pidas con `-o` se escribe
legible solo por root (0600).

### 5.1.3 `arx users`: quién puede hacer qué en este servidor

```bash
sudo arx users                   # cada cuenta que puede entrar o actuar, la más peligrosa primero
sudo arx users --all             # también las que no pueden entrar ni actuar
sudo arx users explain deploy    # una cuenta a fondo
sudo arx users --json
```

Cada cuenta del servidor tiene un **nivel de peligro**: cuánto daño podría hacer si la usara un intruso. Arx toma el
nivel más alto que alcanza por cualquier camino, y dice cuál es:

| Nivel | Nombre | Qué significa | Qué lo da, por ejemplo |
|---|---|---|---|
| 4 | Crítico | Puede hacer cualquier cosa en el servidor, como el administrador. | uid 0; sudo de todo, del gestor de paquetes o de systemctl (los dos permiten actuar como administrador), de un programa que abre una shell de administrador o como un grupo con poder; doas; polkit como administradora, de todo, de systemd o de instalar software sin firma; los grupos docker, lxd, incus-admin, libvirt, disk, kmem o microk8s; poder cambiar, por sus permisos o por un ACL, sudoers, las unidades de systemd, el cron del sistema y lo que ejecuta, PAM, `/etc/passwd` o los programas que ejecuta root; un programa set-uid que no instaló ningún paquete, o que deja actuar a quien lo ejecuta y no es el fichero exacto que su paquete instala como set-uid (comprobado con la huella del paquete que Arx selló o verificó contra la firma del archivo de tu distribución, cuyas llaves trae Arx dentro; uno aún sin comprobar sale como nota); una capacidad que convierte un programa en el administrador; cambiar el código de un servicio que corre como administrador, o una carpeta por encima de él; cambiar la carpeta o las llaves SSH de otra cuenta crítica |
| 3 | Alto | Puede instalar programas o cambiar la configuración del sistema. | sudo de una orden acotada que no llega a administrador (reiniciar un servicio, por ejemplo); reglas de polkit para instalar software; los grupos adm, systemd-journal o shadow; capacidades peligrosas en programas que puede ejecutar; cambiar el código de la web o de un servicio que no corre como administrador |
| 2 | Medio | Puede dejar programas funcionando a su nombre y abrir servicios. | entrar con contraseña o con llave SSH (también las que da un programa, con `AuthorizedKeysCommand`), su propio crontab, sus servicios con linger, contenedores sin root, el grupo kvm (la virtualización del servidor, con sus propios permisos) |
| 1 | Bajo | Puede entrar, pero no dejar nada en marcha ni ganar más permisos. | una shell restringida, una llave SSH que solo ejecuta una orden fija, una cuenta de servicio que solo corre su servicio |
| 0 | Sin acceso | No puede entrar ni actuar. | bloqueada, sin shell de entrada, sin llaves ni contraseña |

Cada cuenta es una ficha corta:

```
deploy · Crítico — «Puede hacer cualquier cosa en el servidor, como el administrador», porque está en el grupo docker: puede arrancar un contenedor con el disco entero del servidor dentro.
    Acceso: contraseña bloqueada · 1 llave(s) SSH · último acceso 2026-12-18 desde 203.0.113.5
    Señales: sus llaves SSH cambiaron hace 3 día(s) (/home/deploy/.ssh/authorized_keys)
```

Las **señales** van aparte del nivel: una cuenta de nivel bajo puede ser sospechosa y una crítica puede ser normal. Arx
enseña:

- una cuenta que apareció después de sellar la línea base (o después de que Arx empezara a vigilar las cuentas), y si
  fue durante la pausa de mantenimiento de una cuenta de Arx;
- uid 0 que no es root, o un uid que comparten dos cuentas;
- llaves SSH cambiadas hace poco, o una llave añadida después de sellar la línea base;
- un acceso desde una red que Arx no le conocía a esa cuenta;
- una cuenta inactiva durante meses que de pronto vuelve a entrar;
- una contraseña vacía, o una cuenta de nivel 3-4 que puede entrar por SSH solo con contraseña (sin segundo factor);
- un grupo con poder en el que no estaba al sellar la línea base;
- un sudo que no contestó por ella (el informe lista esas cuentas para que las compruebes con `sudo -l -U`);
- su relación con un hallazgo del informe (un minero que corre como ella, un fichero suyo en una carpeta del sistema).

Lo que lee Arx: `passwd` y las cuentas del directorio (LDAP, sssd), las que lista y las que entran o actúan
aquí; `shadow` (solo si la contraseña está puesta, bloqueada, vacía o caducada); el `sudo -l` de cada cuenta que pueden
nombrar las reglas de sudoers (listas, alias, grupos, includes y drop-ins enlazados, como los lee sudo; una regla para
todas las cuentas se pregunta una vez); `doas.conf`; las reglas de polkit; los grupos; `authorized_keys` (huellas y
opciones, como fichero regular suyo o de root; un enlace se sigue, como hace sshd, hasta un fichero de la cuenta dentro
de su carpeta, y un enlace a cualquier otro sitio cuenta como entrada con llave y sale entre las señales) y
`AuthorizedKeysCommand`; la configuración efectiva de `sshd`; los accesos del journal y de `wtmp`; las
capacidades de los ficheros y los programas set-uid; las rutas sensibles en las que puede escribir cada cuenta, por sus
permisos o por un ACL; lo que root ejecuta desde servicios, temporizadores, sockets y cron; los crontab, linger, los
contenedores sin root, y los procesos y puertos que tiene cada cuenta ahora. `passwd`, `shadow`, `group` y sudoers se
leen enteros. Los hashes de las contraseñas, las llaves privadas y las
contraseñas escritas en una regla de sudo nunca se enseñan, ni se guardan, ni van a la IA.

`arx users explain <cuenta>` es el análisis a fondo: qué le da su nivel, su línea de tiempo (cuándo la vio Arx, su
contraseña y sus llaves, sus accesos), lo que no encaja con la línea base y una recomendación. Con un proveedor de IA
configurado lo escribe tu IA a partir de un expediente de hechos que Arx comprobó, cada uno con su procedencia; sin IA,
Arx lo escribe con su plantilla.

Mientras vigila, Arx te avisa de **cada cuenta nueva y de cada cambio de nivel**. Una cuenta nueva, una vez, con la
gravedad de su nivel: crítica (4), alta (3), media (2) o informativa (0-1). Un cambio de nivel de una cuenta que ya
existía, hacia arriba o hacia abajo, con el nivel de antes, el nuevo y lo que lo cambió. Arx recalcula los niveles con
todo lo del servidor que da poder, no solo los ficheros de las cuentas: un script que root ejecuta y se vuelve
escribible, un set-uid nuevo, un servicio. Lo hace cuando cambia algo de lo que vigila y, además, cada hora. Lo de nivel
2 a 4 llega a tus canales; lo de nivel 0-1 y un nivel que baja quedan en el resumen diario. Dentro de una pausa de
mantenimiento la regla es la misma: el aviso dice quién abrió la pausa y la gravedad no baja.

### 5.1.4 `arx users actions`: lo que hizo cada cuenta

```bash
sudo arx users actions                 # una línea por cuenta: cuántas acciones, cuántas fuertes y débiles
sudo arx users actions deploy          # lo que hizo deploy, con la certeza de Arx sobre cada cosa
sudo arx users actions deploy --days 7
sudo arx users actions --verify        # el registro está entero: su cadena, sus ficheros y sus anclas
sudo arx users retention               # cuánto tiempo guarda lo que registra (90 días por defecto)
sudo arx users retention --days 180    # guardarlo más tiempo (pide tu cuenta)
sudo arx users expired                 # lo que llegó al plazo: borrarlo, exportarlo o enviarlo por correo
```

Mientras vigila, Arx registra lo que hace cada cuenta que cambia el servidor:

- paquetes instalados, actualizados, bajados de versión o desinstalados, con la versión de antes y la de después;
- programas que no instaló ningún paquete y que una sesión ejecuta donde pueden cambiar el servidor (una descarga en
  `/tmp`, un script que corre como administrador), con su SHA-256;
- cambios en los ficheros sensibles que vigila Arx: sudoers, cron y at, unidades y temporizadores de systemd,
  `authorized_keys`, `/etc/passwd`, `ld.so.preload`, PAM, sshd y el resto de la configuración que vigila Arx;
- tareas programadas, servicios y temporizadores creados, cambiados, activados, desactivados, enmascarados o quitados,
  y servicios arrancados o parados con systemctl;
- llaves SSH añadidas o quitadas (por su huella);
- puertos abiertos;
- cuentas creadas, borradas o cambiadas, pertenencia a grupos, contraseñas cambiadas, cuentas bloqueadas o
  desbloqueadas;
- órdenes ejecutadas con sudo y cambios de cuenta con su;
- contenedores arrancados, y la orden de `docker`, `podman` o `nerdctl` que los arrancó.

Solo lo que tiene efecto en el sistema: nunca cada orden tecleada. La misma acción repetida por la misma sesión sobre lo
mismo en diez minutos es una sola línea con un contador.

Cada línea dice **quién**: la identidad que da el núcleo al iniciar sesión, que sigue a `sudo` y a `su` (lo que instala
`sudo apt install` queda a nombre de quien hizo sudo), la cuenta efectiva, el proceso y cuándo empezó, y la cuenta de Arx
cuya ventana de cambios estaba abierta en esa sesión; o el servicio, cuando no venía de un inicio de sesión. Dice
**qué**, el **objeto** exacto (ruta, dispositivo, inodo, SHA-256 antes y después; el paquete y sus versiones),
**cuándo** (el reloj de pared y el reloj desde el arranque) y **cómo deshacerlo**, con el estado anterior guardado (los
ficheros pequeños se guardan por su SHA-256 en el directorio de estado de Arx, que solo puede leer root).

Y dice con **qué certeza** lo sabe Arx, y por qué:

| Certeza | En qué se apoya |
|---|---|
| fuerte | la identidad que el núcleo anotó en ese instante (su registro de auditoría, o el proceso leído mientras corría) y el objeto exacto (su inodo y su SHA-256, o la ejecución del gestor de paquetes que tenía el cerrojo) |
| débil | el dueño del fichero, sus fechas, o estar cerca en el tiempo de una orden de esa cuenta; también lo que no tiene sesión de inicio (un servicio, un trabajo programado, una unidad lanzada con `systemd-run`, un contenedor), una sesión cuya identidad de inicio cambió root, y un `systemctl` del que no se sabe cómo acabó |

Una línea débil se enseña con su motivo y nunca se deshace sola. Lo que pasó antes de instalar Arx aparece aparte, como
**Antes de Arx**, con lo que dicen los propios registros del sistema (los paquetes que apt dice que pidió la cuenta, las
fechas de su crontab y de sus llaves): siempre débil.

```
▸ Arx: lo que hizo deploy (4 acción(es) · 4 fuerte(s) · 0 débil(es) · no se cambia nada)
  2026-12-20 10:01 · ejecutó con sudo: apt install htop · fuerte: el registro de auditoría del núcleo de ese cambio nombra la sesión
      deploy, sesión 7
  2026-12-20 10:01 · instaló el paquete htop 3.3.0-1 · fuerte: la identidad de inicio de sesión que el núcleo da al proceso, leída mientras corría; la ejecución del gestor de paquetes de esa sesión era la que corría
      deploy, sesión 7 (como root)
```

El registro (`/var/lib/arx/actions.jsonl`) va encadenado como el de incidentes (11.10): cada línea lleva el hash de la
anterior y un sello con una llave que avanza, así que quitar, reordenar o editar una línea rompe la cadena. Cada día es
un fichero aparte, y la primera línea de cada fichero nombra el anterior con su tamaño y su SHA-256. Cada cuarto de hora
con líneas nuevas, la cabeza de la cadena (solo su número de línea y su hash) va al registro de incidentes, que guarda tu
testigo. Cada cadena nueva también va allí, así que un registro borrado entero es una cadena que el testigo no tenía; y
un día que falta solo cuenta como quitado si lo dicen la cadena y el registro de incidentes. `arx users actions
--verify` lo comprueba todo. Nada del registro sale del servidor salvo que lo exportes.

Todo lo hecho como root (también con sudo) y lo que da acceso o se queda (cuentas, paquetes, llaves, tareas, servicios
y unidades, puertos, contenedores, ficheros sensibles) se escribe siempre, cada línea. Solo un tipo de línea tiene cupo
diario: los programas que una cuenta sin privilegios ejecuta desde donde cualquiera puede dejar uno (200 al día);
pasado, Arx cuenta el resto en una línea por hora, con sus rutas y SHA-256 distintos, y te avisa una vez al día, así que
ninguna cuenta puede echar fuera las líneas de otra ni esconder algo de valor bajo una inundación. Una ráfaga de ellos en
una carpeta es una sola línea que dice cuántas fueron y sus rutas. Lo que una fuente no pudo
guardar, y dónde estuvo parado el guardián o apagado el registro, es una línea sellada en la cadena, con cuántas fueron
y la cuenta cuando se sabe.

**Plazo.** 90 días por defecto (`actions.retention_days`, de 7 a 3650), con un tope de tamaño que protege el disco
(`actions.max_mb`, 256 MiB): al 80 % Arx te avisa, para que lo subas o saques lo vencido. Pasado, se van primero los
programas que cuentas sin privilegios ejecutaron desde donde cualquiera puede dejar uno, los de quien pasó de su cupo
antes que los de nadie, y luego los días que llegaron a su plazo; el resto se queda hasta su plazo, y Arx te avisa si el registro pasa del
tope solo con eso. Cada paso queda en la cadena y en el registro de incidentes. El tope no se puede poner por debajo de
lo que ocupa el registro: lo que se va se elige con `arx users expired`. Cada 8 días Arx te recuerda por tus canales que lo más antiguo se borrará, para que puedas
guardarlo más tiempo con `arx users retention --days N`. Cuando un día llega al plazo, Arx no borra nada por su cuenta:
te avisa, y `arx users expired` te pregunta qué hacer con él:

- **borrarlo** (`delete`);
- **exportarlo** a un fichero (`export`: gzip, una línea JSON por acción, nunca encima de un fichero que ya exista), y
  sale del registro;
- **enviarlo por correo** (`mail`): Arx te pregunta la dirección y lo envía, comprimido y en partes de 10 MiB como
  mucho, por el servidor de correo que configuraste para Arx (`arx export add smtp …`, 11.12); una vez enviado, sale
  del registro. Con un servidor de correo configurado sin cifrado, Arx te lo dice y te pregunta antes de enviarlo.

Lo exportado está en el disco antes de que los días salgan del registro. Un fichero vigilado que lleva una contraseña o
un token se guarda solo por su hash, nunca como copia.

Cada decisión pide tu cuenta y queda en la cadena y en el registro de incidentes: qué días, sus líneas, su SHA-256, cómo
y quién.

### 5.1.5 `arx users contain`: contener una cuenta

```bash
sudo arx users contain deploy                    # el plan: qué haría, elemento a elemento; no cambia nada
sudo arx users contain deploy --apply            # hace lo marcado con [x] (tu cuenta de Arx, su clave y su código)
sudo arx users contain deploy --apply --items lock,keys,freeze   # solo esto
sudo arx users contain deploy --undo             # vuelve a poner todo lo que siga en vigor
```

Contener para una cuenta al momento y guarda la evidencia, y todo lo que hace se puede deshacer. El plan enseña cada
elemento con lo que toca:

- se cierra la ventana de cambios de una cuenta de Arx abierta desde una de sus sesiones (solo esa);
- sus sesiones y sus servicios de usuario se congelan tal como están (también lo que corre en ellas como root con sudo),
  para poder analizarlos; lo que lanzó fuera de ellas se para;
- lo que puso en marcha como root fuera de sus sesiones, según el registro de acciones: las unidades que lanzó con
  `systemd-run` o que creó o activó se congelan, sus temporizadores se paran y las tareas de cron que creó van a la
  bóveda (lo que el registro solo le da por cercanía, y una unidad de un paquete, solo si lo nombras; un crontab
  compartido que cambió se dice);
- su contraseña se bloquea y la cuenta caduca (no entra ni con contraseña ni con llave SSH);
- sus llaves SSH van a la bóveda, nunca se borran (por un enlace, solo si lleva a un fichero de la cuenta en su
  home; cualquier otro enlace se dice);
- sale de cada grupo con poder (sudo, wheel, docker…), y un fichero de sudoers.d cuyas reglas son todas suyas va a la
  bóveda (`visudo -c` tiene que seguir pasando); un fichero con reglas que también nombran a otros se dice, no se edita;
- se olvidan sus credenciales de sudo en caché;
- se bloquean las direcciones desde las que entró hace poco (reversible, con caducidad), nunca la de tu sesión ni una
  red de confianza; una dirección que también usaron otras cuentas (una oficina, una VPN), solo si la nombras;
- se pausan sus contenedores, conservando la imagen: Docker, Podman (con o sin root) y containerd con nerdctl, cada
  uno por lo que prueba que es de la cuenta (su propia slice de usuario, la identidad de inicio de sus procesos o el
  registro de acciones);
- sus servicios de usuario dejan de arrancar solos al iniciar;
- terminar sus procesos va aparte y nunca se hace por defecto: primero el análisis.

Lo que podría dejarte fuera nunca entra en el plan por defecto, y el plan lo dice con palabras claras: la última cuenta
que puede administrar el servidor y aún entrar (según sshd de verdad: a quién deja entrar, root, contraseñas y llaves;
se vuelve a comprobar al aplicarlo), tu propia cuenta o la sesión desde la que lo pides. Aun así puedes elegirlo por su
nombre, con `--accept-lockout`. Root y las cuentas con las que corren servicios no se contienen (el plan dice qué
servicio mirar en su lugar), ni las cuentas de sistema que no pueden iniciar sesión. En el modo de prueba de Arx
(`observe_only`) no se aplica nada.

El plan dice también qué deja sudo ejecutar a la cuenta (como lo dice `sudo -l`, la nombre como la nombre: un alias, su
uid, un grupo, un include) y las reglas que Arx no edita; al aplicarlo se vuelve a preguntar a sudo, y el informe nunca
da por quitado lo que sudo aún permite.

Cada elemento entra por separado en `arx undo`, y `--undo` vuelve a poner todo lo que siga en vigor: un fichero de
sudoers solo si sudo sigue funcionando con él, y lo que no se pudo deshacer queda para otro `--undo`. Contener otra vez
suma a lo ya contenido; lo que ya estaba parado o pausado sigue así. Cada paso queda en
el registro de incidentes con quién lo ordenó. Desde Telegram, `/contener deploy` enseña qué tipo de elementos tiene el plan (nunca direcciones, llaves ni rutas) y
`/contener deploy <código>` aplica lo marcado por defecto, con el código de la cuenta de Arx asociada al chat; los
detalles, elegir elementos y lo que podría dejarte fuera, solo en el servidor. Un aviso sobre una cuenta que puede
hacerse con el servidor (sube de nivel, una cuenta nueva con poder, una ventana de trabajo que se abre) lleva el botón
**Contener la cuenta**, que pide el mismo código. La consola web también contiene con ese código; si Arx no sabe qué
cuentas del servidor son tuyas, marca ahí que esta no lo es (en Telegram, `ajena` al final). La respuesta dice si se hizo
o por qué no. `/acciones deploy` dice lo que hizo en los últimos 7 días, por tipo.

Las cuentas del servidor que son tuyas nunca se contienen por defecto desde el chat. Arx las aprende de la sesión desde
la que creas o das de alta tu cuenta de Arx (`arx account init` y `enroll`) y de cada una desde la que autorizas algo;
desde otra sesión, `sudo arx account bind`. `arx doctor` avisa cuando una cuenta que actúa por Telegram no tiene
ninguna.

### 5.1.6 `arx users revert`: deshacer lo que hizo una cuenta

```bash
sudo arx users revert deploy                     # la lista: cada cosa que hizo y cómo se desharía
sudo arx users revert deploy --apply             # lo marcado con [x] (tu cuenta de Arx, su clave y su código)
sudo arx users revert deploy --apply --items a12,a40   # solo esto (también algo débil, por su id)
sudo arx users revert deploy --undo              # vuelve a poner lo revertido
```

Primero contener, después mirar y al final revertir. La lista sale del registro de acciones (5.1.4): un elemento por
cada cosa que tocó, con lo que hizo, cómo lo desharía Arx y con qué certeza lo sabe. Solo se marca lo atribuido con
certeza y que sigue como lo dejó la cuenta. Todo lo demás se enseña con su motivo y solo se hace si lo nombras:

- una línea débil (Arx dice por qué cree que fue esa cuenta);
- algo que otro cambió después (Arx dice quién, y lo vuelve a comprobar justo antes de hacerlo);
- un fichero que instaló un paquete, o lo que escribió el propio Arx;
- un cambio de paquete que se llevaría otros paquetes (Arx lo simula antes con el gestor y los dice); uno que otros
  paquetes necesitan, o una versión que ya no está en los repositorios, no se puede hacer y lo dice;
- lo que dejaría sin nadie que administre el servidor y pueda entrar.

Lo que hace: un programa o fichero dejado va a la bóveda; un fichero sensible vuelve a como estaba (de la copia que
guardó el registro; con sudoers, `visudo -c` tiene que pasar); una línea de llave SSH sale (se guarda); una unidad se
desactiva, se para y su fichero va a la bóveda; un paquete se quita, se vuelve a instalar o vuelve a su versión con el
gestor de paquetes; una pertenencia a un grupo o una cuenta vuelven a como estaban, y una cuenta que creó se bloquea; lo
que escucha en un puerto que abrió se para (antes se guarda su programa); un contenedor que arrancó se para,
conservando la imagen. Antes de tocar nada, Arx guarda una copia de cómo está ahora. Cada paso entra en `arx undo`, y
`--undo` lo vuelve a poner todo. Con `revert.double_approval`, quitar un paquete o volver a crear una cuenta necesita
una segunda cuenta de Arx, y la primera tiene que seguir teniendo `decide` en el momento de hacerlo.

### 5.2 `arx recon`: el mapa del servidor

```bash
sudo arx recon
```

Una mirada profunda y de solo lectura al host: hardware, sistema operativo, paquetes, servicios y
puertos a la escucha, usuarios, sudo, binarios SUID, cron, contenedores, red y alcance. Muestra la
superficie de ataque y un plan de defensa a medida del host, y guarda el inventario en JSON en
`/var/lib/arx/`.

| Opción | Efecto |
|---|---|
| `--json <ruta>` | guardar el inventario en otro sitio |
| `--no-save` | solo mostrar, no escribir nada |

### 5.3 `arx learn`: aprender lo normal

**El servicio aprende solo.** Una vez instalado (por `arx setup` o `arx service install`), el guardián toma una
muestra cada hora, vigila a la vez y sella la línea base cuando está madura; no hay nada que ejecutar. Lo que haga un
atacante mientras tanto nunca se aprende: programas de `/tmp`, `/var/tmp`, `/dev/shm` o de memoria, accesos de una
cuenta con una historia de intrusión o desde una dirección que Arx bloquea, y lo que está en cuarentena o señaló
`arx triage`.

Sin el servicio, hay dos maneras. **Solo:**

```bash
sudo arx learn --auto             # una muestra cada hora; sella solo cuando la línea base está madura
sudo arx learn --auto --days 5    # y no antes de que pasen 5 días (por defecto: el mínimo de arx setup, 3)
sudo arx learn --status           # cuánto lleva
sudo arx learn --cancel           # pararlo sin sellar
sudo arx learn --close-upgrade-window   # tras actualizar a 0.1.2: cerrar ya la ventana de 7 días (una cuenta de Arx)
```

La línea base está **madura** cuando sus muestras abarcan al menos 24 horas, cubren todas las partes
del día (cuatro franjas de 6 horas, UTC) y las tres últimas no añadieron nada nuevo. Entonces, y no
antes de los días mínimos, Arx la sella y te lo dice. Desde entonces el guardián avisa también de lo que es nuevo
en este servidor. Con la línea base sellada, `arx learn --auto` no empieza nada: para añadir lo que el servidor hace
ahora, `arx learn` y después `arx learn --seal`.

**A mano:**

```bash
sudo arx learn                                 # una instantánea
sudo arx learn --samples 12 --interval 300     # 12 instantáneas, cada 5 minutos
sudo arx learn --status                        # lo aprendido hasta ahora
sudo arx learn --seal                          # cerrar la línea base
```

Cada instantánea registra:

- **conjuntos**: ejecutables por su ruta real, puertos a la escucha, servicios, usuarios con sesión;
- **medidas**: carga, memoria, disco, conexiones (mínimo, máximo, media).

Repítela a distintas horas durante unos días, para que la línea base vea copias de seguridad, tareas
de cron y horas punta.

**Los accesos de antes de empezar a aprender no se aprenden.** Los inicios de sesión SSH del journal
cuentan como normales solo desde que empezó el aprendizaje: lo anterior (tu propia puesta en marcha, o
alguien que ya estaba dentro antes de instalar Arx) no se sella como normal por sí solo.
`arx learn --status` lista esos accesos anteriores. Si son tuyos (un Ansible semanal, una copia que
entra por SSH), incluye los últimos 30 días con `sudo arx learn --include-history`.

**Lo que ya corría como root (0.1.3).** Al instalar Arx, y una vez al actualizar desde una versión anterior, se mira
cada programa que corre como root y qué lo lanzó. Lo que es la copia exacta de su paquete, o de un snap firmado, no te pide
nada. El resto va en una sola lista corta, con qué es, desde cuándo corre y qué servicio lo lanza: un programa que ningún
paquete trajo (el agente de tu proveedor, un panel, un binario tuyo), uno que no es el fichero que instaló su paquete, uno
cuyo fichero se borró, uno que solo está en memoria. Si los conoces, acéptalos de una vez con el número que da el aviso
(`sudo arx accept <id>`); `sudo arx learn --status` enseña la lista entera. Mientras nadie los acepte no se sellan como
normales, y `arx learn --seal` lo dice. Es una pasada, no una comprobación en cada barrido. Lo que solo está en memoria no
se puede aceptar: su nombre lo elige quien lo crea. Si el propio núcleo lleva un registro de lo que arranca
(`boot:ima-measure`, sección 11.5), lo que arrancó mientras lo llevaba también se contrasta con él.

**Integridad de arranque.** La primera instantánea toma la huella de los ficheros críticos
(`authorized_keys`, `sudoers`, `passwd`, cron, unidades de systemd, `ld.so.preload`, los binarios
SUID). Si cambian mientras Arx aprende, te lo dice, para no aprender a un intruso como normal.

**Lo que arranca el servidor** (desde 0.1.3). Arx abre cada initrd, cada núcleo y cada imagen de GRUB, también los de la
partición EFI, y compara cada fichero de dentro con el del paquete del que salió. Lo que generan initramfs-tools, dracut
y GRUB se reconoce por su forma o se rehace y se compara. Lo que añaden tus ganchos (dropbear, cryptsetup, LVM,
multipath, un guion tuyo) se aprende al sellar. Vuelve a mirar tras cada cambio de núcleo o de initrd, en segundo plano
y con un tope de memoria, y su resultado viaja a tu testigo (11.9) con el latido.

**Sellar** (`--seal`, o `--auto` cuando la línea base está madura) termina el aprendizaje. Además:

- copia los ficheros críticos a la bóveda de Arx, para poder restaurarlos después;
- carga la tabla `inet arx` de nftables con un rastreador pasivo de escaneos y los conjuntos de bloqueo
  vacíos;
- registra los binarios SUID presentes.

Tras el sellado, Arx sigue aprendiendo una cosa por su cuenta: **qué hace cada servicio**. Para cada
servicio de red (un servidor web, una base de datos…) observa durante un tiempo qué programas lanza y
adónde se conecta. Después lo vigila: un programa o un destino nuevos se avisan y, en modo proteger, se
contienen. `arx status` muestra cuántos servicios se están aprendiendo y cuántos están vigilados.

Puedes volver a aprender y sellar cuando quieras; `arx accept` añade cambios sueltos sin reaprender.

### 5.4 `arx guard`: de guardia, en primer plano

```bash
sudo arx guard               # contiene lo inequívoco y avisa de lo nuevo, hasta Ctrl+C
sudo arx guard --enforce     # modo proteger: actúa también sobre lo nuevo
```

| Opción | Efecto |
|---|---|
| `--enforce` | aplicar también a lo que solo es nuevo las acciones Tier 1, automáticas y reversibles. Sin ella, Arx contiene lo inequívoco y avisa del resto (`"observe_only": true` en la configuración: nada automático) |
| `--interval <s>` | segundos entre barridos (30 por defecto) |
| `--once` | un barrido y salir (para cron o pruebas) |
| `--verbose` | mostrar todos los hallazgos en cada barrido, no solo los nuevos |
| `--chat` | hablar con el modelo configurado desde la consola (`exit` para salir). No puede actuar |

Al arrancar muestra su nivel, los sensores activos, el modo y los canales de alerta, por ejemplo:

```
  vigilancia de procesos: en el kernel, en tiempo real
  captura de identidad de exec: completa
  ficheros sensibles: completa
  oyentes TCP nuevos: cada 2 s, desde el núcleo
  registro de SSH: seguido en vivo (journal)
```

Después, cada hallazgo nuevo aparece con lo que hizo Arx, por ejemplo:

```
— barrido 2026-12-05T10:15:03+00:00 —
  [high] nuevo en listen_ports: tcp 4444 all
         → Tier 1: puerto 4444/tcp bloqueado en nftables (timeout nativo 60 min + reversión de Arx) · si es legítimo:  arx accept 8fdf2fc4e7
```

`arx guard` en una terminal sirve para probar Arx. Para dejarlo funcionando, usa systemd (sección 6).

---

## 6. En marcha 24/7 con systemd

```bash
sudo arx service install              # contiene lo inequívoco; avisa de lo nuevo
sudo arx service install --enforce    # modo proteger: actúa también sobre lo nuevo
sudo arx service status
sudo arx service uninstall
```

`install` escribe y arranca:

| Unidad | Qué |
|---|---|
| `arx.service` | el guardián (`arx guard`), endurecido, reiniciado si falla |
| `arx-firewall.service` | repone la contención de Arx en el kernel al principio del arranque |
| `arx-dnsearly.service` | escucha las respuestas DNS que recibe este host desde el arranque, antes de que haya red, para el guardián |
| `arx-early-custody.service` | con algo en custodia, lo vuelve a cerrar en el arranque antes de que empiecen los servicios del servidor; sin nada en custodia no se ejecuta |
| `arx-down.service` | informa del estado real de reinicio de Arx cuando falla; si el aviso tiene que esperar al gate o a la red, se reintenta durante 30 minutos como mucho, y después lo envía el guardián cuando vuelve; acaba en cuanto paras Arx |
| `arx-revive.timer` | cada 15 minutos, vuelve a arrancar Arx si quedó caído tras un fallo |
| `arx-maintenance.slice` | aquí corren las comprobaciones con apt y dpkg, fuera de la memoria del guardián |

`arx.service` tiene un techo (medio núcleo de CPU, 512 MB de memoria), para que nunca se adueñe del
servidor, y un suelo: más prioridad de CPU y disco que un servicio corriente, una reserva de 64 MB de
memoria, y es casi el último proceso que mataría el kernel o systemd-oomd. Saturar el servidor no lo
apaga (sección 10.4).

**Instalar antes de sellar la línea base.** El guardián arranca enseguida: contiene lo inequívoco desde el primer
minuto y aprende a la vez, y sella la línea base solo cuando está madura (sección 5.3).

**Cambiar entre observar y proteger.** En los dos se contiene lo inequívoco; proteger (`--enforce`) actúa también
sobre lo que solo es nuevo. Vuelve a instalar con o sin `--enforce`, o usa
`/modo observar <código>` o `/modo proteger <código>` desde Telegram. El modo elegido desde Telegram
sigue en vigor, también tras reinicios, hasta que lo cambies desde Telegram o vuelvas a instalar el
servicio en el servidor: lo que pides en el servidor lo sustituye, y Arx lo dice.

Sin systemd o sin root, `install` no finge: escribe la unidad en el directorio de estado y muestra los
comandos exactos para instalarla.

Comandos útiles:

```bash
systemctl status arx
journalctl -u arx -f                  # la salida del guardián en directo
journalctl -u arx --since today
```

Si alguien para Arx, o edita su unidad o sus ficheros, te avisa por tus canales (crítico). Un
`systemctl restart`, por ejemplo tras una actualización de Python con needrestart, queda como aviso
medio y no se envía. Una parada por un apagado del sistema queda como aviso bajo; si el apagado no
ocurre (se canceló) y el sistema sigue en marcha en el mismo arranque, te avisa en crítico: cuando
Arx vuelve, o a los 10 minutos si sigue parado.

Arx escribe sus unidades enteras: la nueva queda en el disco, en su sitio, o la de antes sigue como estaba y la
orden lo dice y acaba con error. Si una unidad aparece vacía o a medias (un disco que se llenó, un corte de luz),
Arx la vuelve a escribir y te lo dice: el guardián mientras corre, `arx-firewall` al arrancar el servidor y el
temporizador que hace volver al guardián.

El resto de acciones de `service` (`restore`, `mend`, `dns-watch`, `stopped`, `down`, `shutdown-check`,
`refresh-maintenance`) las ejecutan systemd y el paquete. No hace falta ejecutarlas a mano, salvo
`refresh-maintenance` cuando una actualización diga que las unidades no están al día (las escribe, así que pide una
cuenta con `configure`).

---

## 7. El día a día

### 7.1 `arx status`

```bash
sudo arx status
sudo arx status --json     # lo mismo, para scripts
```

```
▸ Arx — estado
  configurado    sí
  proveedores    anthropic
  cuentas        2 · superadmin mperez  (arx account)
  baseline       sellada (14 muestras)
  licencia       core  (sin licencia (Core))
  servicio       active
  canarios       5 activos, 0 disparados
  bloqueos T1    1 activos
  modo           proteger (--enforce)
  procesos       netlink · identidad de exec: completa
  …
```

| Línea | Qué significa |
|---|---|
| `configurado`, `proveedores`, `cuentas` | si se ejecutó setup, qué proveedores de modelo, cuántas cuentas de Arx hay y quién es el superadmin (`palabra auth` en un servidor que todavía usa la palabra) |
| `baseline` | `aprendiendo` o `sellada`, y el número de instantáneas |
| madurez | mientras aprende: cuánto de madura está la línea base y qué le falta |
| licencia | nivel efectivo y por qué |
| servicio | estado de `arx.service` en systemd |
| `canarios` | señuelos plantados y disparados |
| `bloqueos T1` | bloqueos automáticos en vigor. `⚠ FRENO DE SEGURIDAD activo` significa que Arx ha dejado de actuar solo por ahora (ver [10.3](#103-salvaguardas)) |
| modo | `observar (lo inequívoco se sigue conteniendo)`, `proteger (--enforce)`, `solo observar` (nada automático, por `"observe_only": true`) o `aún no ha corrido` |
| procesos, captura | el vigilante de procesos del kernel y la captura de procesos breves. `descartados` u `overflow` por encima de 0 significan que se perdieron eventos |
| raíces web | solo cuando recorrer una raíz web entera lleva más de una hora: cuánto. Los scripts nuevos se ven al escribirse; esto es la comprobación de detrás, que sigue donde se quedó |
| ficheros sensibles | la vigilancia con fanotify de shadow, claves y credenciales: `completa`, `parcial`, `degradada` o `no disponible` |
| salud | la salud del propio guardián: los sensores en vivo que vigila, detectores o barridos que fallan y el sitio que queda para su estado (ver [11.8](#118-arx-doctor-de-verdad-está-protegiendo-arx-este-servidor)) |
| alertas | canales configurados |
| mejora | si este servidor está en el programa de mejora |
| observación | servicios cuyo comportamiento se está aprendiendo, y servicios ya vigilados |
| propuestas | cambios que sugiere Arx (`arx proposals`) |
| hallazgos | hallazgos conocidos; `arx accept` lista los que puedes aceptar |
| Tier 2 pendientes | acciones que esperan tu decisión (`arx authorize`) |
| cuentas bloqueadas | cuentas que bloqueó Arx (`arx unlock`) |
| incidentes recientes | los cinco últimos |

### 7.2 `arx accept`: «esto es normal»

```bash
sudo arx accept                # los hallazgos que puedes aceptar, con sus ids
sudo arx accept <id>           # aceptar uno
```

Aceptar añade el cambio a la línea base, deja de avisar de él y levanta al momento lo que lo contenía
(un programa confinado recupera la red, un puerto bloqueado se reabre). Es lo que ejecutas tras
instalar o cambiar algo a propósito.

Para un programa que lanzó un servicio:

| Opción | Acepta |
|---|---|
| (ninguna) | ese programa exacto para ese servicio |
| `--dir` | todo su directorio para ese servicio |
| `--children` | ese programa y lo que él lance |

Un paquete actualizado que «no es de fiar» se acepta solo para esa versión exacta.

Instalar un servicio con apt no necesita `arx accept` para su enlace de habilitación: cuando un paquete
habilita su propia unidad al instalarse (`apt install nginx` crea `multi-user.target.wants/nginx.service`),
Arx toma el enlace como parte de la actualización del paquete. Habilitar después una unidad a mano sigue
avisándose.

### 7.3 `arx authorize`: acciones Tier 2

```bash
sudo arx authorize             # acciones pendientes, con lo que hará cada una
sudo arx authorize <id>        # pide tu cuenta (clave y código) y actúa
```

Las acciones Tier 2 son las que no se deshacen solas: restaurar un fichero crítico desde la bóveda,
poner en cuarentena un fichero plantado, bloquear una cuenta y cerrar sus sesiones, terminar un
proceso que ha vuelto, quitar un bit SUID. Arx las propone; solo tú, con tu cuenta, las ejecutas. Una
clave o un código equivocados no cambian nada. Desde Telegram, `/autorizar <id> <código>` hace lo mismo
con el código de un solo uso de tu cuenta.

Para root, las cuentas de sistema sin shell de entrada y la última cuenta que puede administrar el host, `arx
authorize` no bloquea la cuenta. Bloquea el origen de ese acceso (el bloqueo caduca solo) y cierra esa sesión. La
cuenta sigue abierta. El modelo nunca dispara esto. Una cuenta de sistema con shell y contraseña (`backup` con
`/bin/bash`, por ejemplo) es una puerta como cualquier otra: bloquearla cierra su contraseña, y la cuenta también solo
si tiene llaves SSH, así que su servicio y sus tareas programadas siguen.

**Tu propia clave desde un sitio nuevo no es un intruso.** Cuando una cuenta entra desde un origen que
Arx no ha visto **con una clave SSH (o un certificado de una CA) que su `authorized_keys` sellado ya
autoriza**, Arx solo lo registra (bajo, sin Tier 2, sin modelo, sin alerta; sale en el resumen del día)
con la huella de la clave, nunca la clave. Una clave añadida tras sellar, una contraseña,
keyboard-interactive o una línea de registro que Arx no puede leer entera siguen siendo altas. Arx lee
las líneas de acceso solo de lo que escribieron los binarios de sshd (`_EXE` de journald), así que un
programa renombrado como `sshd` no puede falsificar un acceso.

### 7.4 `arx undo`: deshacer cualquier cosa que Arx hizo por su cuenta

```bash
sudo arx undo                  # todo lo que Arx hizo por su cuenta y sigue en vigor
sudo arx undo <id|ip|cuenta>   # deshacer una (pide tu cuenta)
```

Un solo sitio para toda acción automática: bloqueos temporales, confinamientos, cuentas que Arx bloqueó
y ficheros en cuarentena. También enumera, y deshace, los módulos que aprobaste no cargar a demanda (`modblock:…`,
sección 11.5). Deshacer es aflojar, así que siempre pide tu cuenta. No le
enseña nada a la línea base (eso es `arx accept`): deja anotada tu decisión, y si lo mismo vuelve, Arx
lo vigila y te avisa recordándote que lo deshiciste. Un incidente con varias acciones (una reverse
shell: su canal bloqueado y su proceso suspendido; un contenedor: su red cortada y su proceso parado)
sale una sola vez y se deshace entero. Los comandos específicos de abajo siguen funcionando.

La contención de una cuenta, un servicio o un contenedor ([10.3](#103-salvaguardas)) sale con todo lo que reúne, cada
cosa con su propio id. `sudo arx undo <su id>` la suelta entera; `sudo arx undo <id de una cosa>` suelta solo esa.
Soltarla entera no es un veredicto sobre cada cosa: durante un día Arx solo vigila esas mismas cosas (con señales claras
de ataque, solo en esos mismos procesos), y lo nuevo que haga la misma cuenta se contiene otra vez.

#### `arx blocks`: lo que una intrusión dejó bloqueado sin plazo

```bash
sudo arx blocks                          # lo bloqueado sin plazo, y lo que espera tu decisión
sudo arx blocks keep <ref>               # mantenerlo bloqueado sin plazo (sin más recordatorios)
sudo arx blocks permanent <ref>          # permanente: vuelve aunque se pierda el registro de bloqueos
sudo arx blocks lift <ref>               # levantarlo (pide tu cuenta)
```

Cuando se confirma una intrusión, el canal con su servidor de control, su dirección de origen y el canal de una reverse
shell se bloquean **sin plazo**: cortado una semana, el mismo servidor volvería al terminarla, muchas veces con algo
peor. Solo se corta aquello con lo que el kernel vio conectarse a la cuenta, y solo un servidor de control probado va
sin plazo (el canal de una reverse shell, el pool de un minero, una dirección de control conocida o una dirección de
una vacuna); lo demás con lo que solo habló desde que empezó el ataque se corta un día, también si lo nombran sus
propios ficheros (esos ficheros también los escribe el atacante). Sin esa prueba, Arx no corta lo que la cuenta ya
usaba antes de la primera señal del ataque (su relé de correo, su pasarela de pago, su almacenamiento) ni, en una cuenta
de servicio, un destino que no tiene ningún proceso del atacante: van a la lista para que los revises. Las direcciones
que solo aparecen escritas en los ficheros que dejó van al informe para que las revises, y nunca se corta un destino
que también usa otra cuenta o un servicio del sistema.

Si la dirección de un bloqueo resulta ser después uno de los destinos del propio Arx (sale en al menos dos
resoluciones: una dirección compartida de una CDN, por ejemplo), el bloqueo de un servidor de control, el del origen
de una intrusión o un bloqueo permanente nunca se levantan ni se suspenden solos: Arx te avisa (media, una vez al día)
con el destino y la dirección compartida, y decides tú. Los demás bloqueos de esa dirección se levantan, con aviso. En el cortafuegos cada uno lleva un plazo de 7 días que Arx renueva cada día mientras
siga en vigor, también si lo mantienes o lo haces permanente: si Arx deja de funcionar, salen del cortafuegos como
mucho 7 días después. Si una renovación falla una y otra vez, Arx te avisa. Con ufw en lugar de nftables no hay ese
plazo: un bloqueo sin plazo se queda en ufw aunque Arx se pare, y `arx doctor` los lista (comprobación `blocks`). Siguen hasta que decidas: mantenerlos, hacerlos permanentes o levantarlos. `<ref>` es el id, la IP, `IP:puerto`,
o `intrusion:<cuenta>` para todo lo que dejó una intrusión. El aviso lleva los tres botones (Telegram, webhook,
consola); mantener y hacer permanente endurecen, así que no piden código; levantar afloja y pide tu cuenta. Mientras algo espere, `arx status` lo dice y Arx te lo recuerda una vez por semana. Un reinicio o un vaciado
del cortafuegos no le devuelve el canal: Arx lo repone. El origen de una fuerza bruta es distinto: su bloqueo sigue
caducando (una dirección cambia de manos), y crece si vuelve.

### 7.5 `arx block` y `arx unblock`: bloquear una dirección ya, o levantar un bloqueo antes de tiempo

```bash
sudo arx block <ip>            # bloquear una dirección ya (60 minutos; sin pedir cuenta: endurece)
sudo arx unblock               # bloqueos temporales en vigor y cuándo caducan
sudo arx unblock <ip|id>       # levantar uno ya (pide tu cuenta)
sudo arx unblock <red>         # levantar el freno de una red entera (como 2001:db8:1:2::/64)
```

`arx block` es la misma acción que el botón **Bloquear el origen** de un aviso, con las mismas salvaguardas: nunca bloquea
las direcciones de este servidor, aquella desde la que estás conectado ni una que marcaste fuera de límites.

Los bloqueos Tier 1 (una IP, un puerto, el origen de una inundación frenado) se levantan solos a los 60 minutos, o a los
30 si es una inundación. Un origen que vuelve se bloquea otra vez solo, cada vez más tiempo: 1 hora, 6 horas, 24 horas y
después 7 días (la cuenta es por dirección y se olvida a los 30 días sin volver; los fallos que siguen llegando mientras
la dirección está bloqueada son el mismo ataque, no una vuelta, y no suben la escalera). Cuando tres direcciones de la
misma red (/24 en IPv4, /64 en IPv6) quedan bloqueadas en 24 horas, se bloquea la red entera: 24 horas la primera vez, 7
días después. Una red nunca se bloquea entera si es privada, contiene una dirección de este servidor o de tu sesión,
está fuera de límites, o desde ella entró alguien que este servidor conoce. Úsalo con un falso positivo que no quieras
esperar. Para que no vuelva, `arx accept <id>`.

Consejo para quien administra desde una red con más equipos (una oficina, una casa con varios dispositivos): reutiliza
tu conexión SSH con `ControlMaster` y `ControlPersist`. Las sesiones siguientes viajan por la conexión ya abierta y
autenticada, y lo que hagan otros equipos de tu red no la corta. En `~/.ssh/config` del equipo desde el que entras:

```
Host mi-servidor
    ControlMaster auto
    ControlPath ~/.ssh/cm-%r@%h:%p
    ControlPersist 4h
```

### 7.6 `arx unlock`: cuentas bloqueadas

```bash
sudo arx unlock                # las cuentas que bloqueó Arx, desde cuándo y por qué
sudo arx unlock <cuenta>       # desbloquear (pide tu cuenta)
```

Una cuenta bloqueada tiene cerrado el acceso por contraseña y por clave SSH. Nunca se desbloquea sola.
Desbloquearla restaura su estado anterior. Las sesiones cerradas no se pueden reabrir. Si el acceso era
legítimo, ejecuta después `arx accept` para que no se vuelva a avisar.

### 7.7 `arx restore`: la cuarentena

```bash
sudo arx restore               # ficheros en cuarentena, origen, fecha y hash
sudo arx restore <id>          # devolver uno a su sitio (pide tu cuenta)
sudo arx restore <id> --forget # quitarlo del vault para liberar sitio (ya no se podrá devolver)
```

Los ficheros en cuarentena se guardan como evidencia (0600, solo root) en `/var/lib/arx/vault/`.

Algunas entradas son **solo copias de evidencia**: un programa que corría desde memoria, uno que corrió
dentro de un contenedor, un minero. Arx lo copió sin quitar nada, así que no hay nada que devolver y
`restore` se niega. En un contenedor, la ruta es la de dentro del contenedor, no la de tu host.

La evidencia nunca llena el disco. Cuenta lo que un fichero ocupa de verdad (uno de 65 MB que es un gran hueco ocupa
unos KB y se mueve como siempre), y aun así se calcula su SHA-256 entero para los informes y las vacunas. La
persistencia pequeña (un cron, una unidad, un sudoers de hasta 1 MB) se copia siempre, **aunque pase de la cuota**, para
que nada que ejecutaría root se quede en su sitio. Está acotado: en cada contención, la crontab de la cuenta y como
mucho 500 tareas de `at`, más lo plantado o cambiado entre los ficheros que Arx vigila (cron, unidades, `sudoers.d`,
`profile.d`). Mientras la cuota siga superada, las copias de solo evidencia que vengan después (un minero, un programa
que corre desde memoria) guardan solo su hash. Lo demás le deja libre a la persistencia una octava parte de la cuota, y
el barrido tras una intrusión copia hasta la mitad de la cuota. Un fichero que ocupa más de 64 MB, o uno que ya no cabe,
no se copia: desde 0.1.2, si había que retirarlo, se **mueve sin copiar** (los mismos bloques, ni un byte más de disco):
al vault cuando está en el mismo montaje; con un reflink (Btrfs, XFS con reflink, bcachefs) cuando es el mismo sistema
de ficheros por otro montaje; o a una carpeta `.arx-quarantine` solo de root en la raíz de su montaje (si esa raíz es de
root y nadie más la escribe, o tiene el bit pegajoso como `/tmp`). Lo movido queda de root y sin permisos, no cuenta en
la cuota y nunca se rota; `arx restore` lo devuelve con un rename. Solo lo que no se puede mover sin copiar (un sistema
de ficheros de solo lectura, un fichero montado por bind él solo, una raíz de montaje que escribe otro) guarda **solo su
hash y sus metadatos** y, si había que retirarlo:

- un dropper o una webshell se **neutraliza en su sitio**: sin ningún permiso y de root, su cuenta ya no lo puede
  ejecutar ni leer; un enlace duro de la misma cuenta recibe lo mismo y ese nombre se quita;
- lo que lee root (un cron, una unidad, un script de profile, un sudoers) además se **aparta en su mismo directorio**
  con un nombre oculto acabado en `~` que cron, systemd, sudo y la shell ignoran, y Arx comprueba que surtió efecto (una
  unidad tiene que quedar en `LoadState=not-found` tras recargar; si no, un aviso crítico lo dice).

`arx restore <id>` le devuelve su nombre, sus permisos, su dueño y sus capacidades de fichero; borrarlo lo decides tú
cuando lo hayas mirado. Para hacer sitio a lo que hay que retirar, Arx rota antes las copias de solo evidencia más
antiguas (su hash se queda), nunca las del incidente que está conteniendo y siempre dejando las dos más recientes de cada
incidente, con un aviso alto. La copia conserva los huecos de un fichero disperso, y un mismo contenido se guarda una
vez. Los dos topes son claves de `arx config` (`vault.max_file_mb`, `vault.quota_mb`); `arx doctor` avisa desde el 80 %
de la cuota, con la base sellada o sin ella. Las copias de los ficheros que Arx vigila no cuentan para la cuota, pero un
fichero vigilado por encima del tope por fichero no se respalda.

Un **enlace** plantado como persistencia (una unidad habilitada en `*.wants/`, un `systemctl link`) se pone en
cuarentena él mismo: su destino nunca se abre, y `restore` devuelve el enlace. Arx lee estos ficheros como root sin
abrir nunca algo que no sea un fichero normal (una tubería, un dispositivo o un fichero de `/proc` o `/sys`) y sin
seguir un enlace que otro haya puesto en el camino; donde el núcleo tiene `openat2` (Linux 5.6+), las rutas que va a
mover, borrar o restaurar las resuelve en una sola llamada que rechaza cualquier enlace (`arx doctor` dice de qué modo
las abre).

### 7.8 `arx explain`: toda la historia de un incidente

```bash
sudo arx explain               # incidentes recientes
sudo arx explain <id>          # evidencia, modelo, acciones, relacionados, historial
sudo arx explain <id> --json   # para máquinas
```

`arx explain` muestra qué cambió (el diff, con los secretos tapados), quién lo cambió (el autor según
auditd), el análisis y el veredicto del modelo si los hubo, los comandos exactos que puedes ejecutar,
otros incidentes del mismo fichero o de ±5 minutos, y el historial de ese hallazgo. Solo lee.

---

### 7.9 `arx ai`: el operador IA

```bash
sudo arx ai                          # niveles, modo sombra, modelos, gasto y precisión
sudo arx ai level high=3 med=2       # autonomía por gravedad (subirla pide tu cuenta)
sudo arx ai shadow off               # que actúe dentro de sus niveles (pide tu cuenta); `on` para volver
sudo arx ai history                  # lo que juzgó, lo que propuso, lo que decidió
sudo arx ai label <id> tp|fp|unsure  # tu etiqueta: con ellas se mide la precisión
sudo arx ai decisions                # lo que revertiste o soltaste y Arx recuerda (--forget para que vuelva a actuar)
sudo arx ai spend                    # consultas, tokens y coste de los últimos 7 días
sudo arx ai learned                  # lo que confirmaste como normal (add <fp> pide tu cuenta; --forget)
sudo arx ai key set kimi             # tu clave de API (se pide sin eco) de openai, anthropic o kimi (Moonshot)
sudo arx ai key set openai --model gpt-5.4 --stdin < clave.txt   # desde un script; se prueba al guardarla
sudo arx ai key test                 # una pregunta corta a cada proveedor · key remove <proveedor> para olvidarla
```

La clave se guarda donde solo root puede leerla y nunca se muestra, ni siquiera en un error. El primer proveedor que
añades sigue yendo primero; los demás son el respaldo, en el orden en que los añadiste. Usa una clave solo para Arx,
con un límite de gasto mensual en el proveedor. Sin ninguna clave Arx defiende exactamente igual: el modelo suma
criterio por encima, nunca es lo que para un ataque.

Un modelo tuyo (Ollama, LM Studio, llama.cpp: el proveedor `local`, con su dirección en `local_url`) se usa por http en
claro solo en este mismo servidor (loopback, o una de las direcciones del propio servidor, como el puente de Docker).
En otra máquina necesita https; por http en claro allí, solo con `ai.local_insecure_http: true`, porque quien esté en
medio lee lo que ve el modelo y puede escribir sus veredictos. Desde 0.1.2, si no, Arx no lo usa, y lo dice (`arx
doctor` y el aviso de «sin proveedor que conteste», con el arreglo). Las respuestas tienen un tope de 8 MiB y de tiempo
total, y nunca se sigue una redirección.

Con un modelo configurado, el operador investiga cada incidente nuevo con comprobaciones de solo lectura (árbol de
procesos, conexiones, fichero y paquete, sesiones, accesos, historial) y da un veredicto. La **certeza la calcula el
código** con lo que prueba la detección y los hechos de fiar que cita el modelo; la confianza del propio modelo pesa
un 10 %, y lo que un atacante puede escribir (nombres, rutas, líneas de registro) nunca la sube. Un hecho solo cuenta
si trata del propio proceso, programa, fichero, cuenta o dirección del incidente, y si su valor apunta en la dirección
del veredicto: señales de daño, sin paquete o con el paquete alterado, un análisis estático sospechoso de ese mismo
fichero, sus propias conexiones salientes a una dirección de vacuna o de mala reputación o fuera del perfil de salida
aprendido de su servicio (solo en un proceso que no atiende peticiones: un webhook o un SSRF podrían abrirlas), una
historia de ataque que confirmaron las reglas, la regla con que lo vio el sensor y, en un cambio de un fichero vigilado,
quién lo hizo según auditd (o que auditd no registraba entonces). Saber quién es algo (su pid, su uid o su
dirección) no prueba nada, ni tener conexiones o una cuenta que nunca entra. El incidente trata de su líder: lo que hizo otro de sus
miembros no cuenta contra él. Cada clase de prueba cuenta una vez, y la que va en contra del veredicto baja la certeza
aunque el modelo no la cite; un análisis estático que no encontró nada, o un paquete intacto detrás de una reverse
shell, un minero o un ptrace (también usan programas empaquetados) o en un fichero de configuración, nunca la bajan.
Aflojar cualquier cosa exige evidencia de fiar. Ante un acceso nuevo de gravedad alta, el operador puede como mucho
bloquear el origen por su cuenta; bloquear la cuenta queda para un acceso crítico, o para la historia de ataque, que la
contiene ella misma cuando las reglas la confirman.

Cuando el operador no actúa por su cuenta, el aviso dice por qué, qué propone y cómo autorizarlo (`arx authorize ai…`,
y un botón que pide tu código).

Niveles, por gravedad: **0** explica · **1** consulta (propone y tú autorizas) · **2** reversible (contener,
bloquear el origen, soltar lo que contuvo) · **3** operador (además cuarentena, restaurar y bloquear una cuenta en
alto y crítico). Terminar un proceso, solo en crítico con certeza ≥ 85. Por defecto: crítico y alto 3, medio 1,
bajo 0.

**Modo sombra, solo para lo ambiguo.** Lo que es claramente daño (las señales que retienen un proceso, o una historia
de cuenta que pasó su umbral, sección 10.1) el operador lo decide desde el primer minuto, dentro de sus niveles. Lo
ambiguo y propio de tu servidor lo decide en modo sombra: anota lo que habría hecho mientras Arx actúa como siempre,
y `arx ai` enseña su historial y su precisión. La sombra se levanta sola cuando la precisión que mides al etiquetar
lo justifica: 95 % o más en al menos 30 casos etiquetados (`arx ai label`; los botones Deshacer, Es normal y Bien
hecho también etiquetan), o 14 días sin un solo desacuerdo, al menos 5 decisiones y al menos 10 casos que
confirmaste (el silencio no prueba nada). Arx te avisa, con un botón **Volver a la sombra**. Fuera de la sombra se
sigue midiendo: dos desacuerdos, o menos del 90 % con al menos 5 casos etiquetados, y vuelve sola, te avisa y empieza
a medir de cero. Si lo devuelves (el botón o `arx ai shadow on`), ya no sale solo; `sudo arx config set
ai.shadow_auto false` lo deja ahí desde el principio. Si deshaces algo, Arx recuerda ese comportamiento
y no vuelve a actuar sobre él por su cuenta.

**El modelo adecuado para cada decisión.** Clasificar lo leve usa un modelo rápido y económico; lo alto, el más
capaz; lo crítico también, razonando todo lo que haga falta. Con Kimi, `arx setup` pone `kimi-k3.1-pro-highspeed`
para lo primero y `kimi-k3.1-pro` para lo demás. Están en `/etc/arx/config.json` ([cómo editarlo](#711-arx-config-toda-la-configuración-desde-la-consola)):

```json
"ai": {"models": {"triage": {"kimi": "kimi-k3.1-pro-highspeed"}, "decision": {"kimi": "kimi-k3.1-pro"},
                  "critical": {"kimi": "kimi-k3.1-pro"}},
       "reasoning": {"triage": "low", "decision": "high", "critical": "max", "review": "high"}}
```

**Aprendido como normal.** Cuando confirmas que algo es normal (el botón «Es normal», o
`arx ai learned add <fp>` con tu cuenta), Arx aprende exactamente ese comportamiento: el mismo contenido del
ejecutable (hash), la misma imagen, llave, origen o destino, durante 90 días. Desde entonces solo se registra: sin
acción y sin aviso. Algo más grave que cuando lo confirmaste es un caso nuevo. Lo que un atacante puede elegir (un
nombre, una ruta, una unidad) nunca basta para aprender una excepción, nada que corra desde un sitio que otros pueden
escribir se aprende, y lo que es malicioso por naturaleza (una reverse shell, una ejecución sin fichero, un registro
manipulado…) no se aprende nunca. `arx ai learned` las lista; `--forget` quita una.

Gasto: los tokens se cuentan como los cobra cada proveedor, y `arx ai spend` los pasa a dólares, por día y por modelo.
Los precios de Kimi vienen medidos contra el saldo de una cuenta real (USD por millón de tokens, entrada/salida:
`kimi-k3.1-pro` 2/10 y 0,20 la entrada de caché, `kimi-k3.1-pro-highspeed` 4/20, `kimi-k3` 3/15, medidos el
2026-12-09; `arx ai spend` enseña la fecha); los tuyos en `ai.prices` mandan siempre (`{"kimi-*": [2, 10, 0.2]}`:
entrada, salida y, si quieres, entrada de caché). Para otros modelos, ponlos en `ai.prices` para ver dinero. Un tope
blando diario en `ai.soft_budget_usd` o `ai.soft_budget_tokens`: por encima, lo bajo y lo medio no va al modelo.

**Tope duro.** Cada consulta a un proveedor, venga de donde venga (incidentes, cazas, pendientes, el chat,
revisiones), cuenta contra un único tope duro diario: `ai.daily_usd` (2 por defecto, para los modelos con precio
conocido), `ai.daily_tokens` (2 millones) y `ai.daily_calls` (400). El último `ai.critical_reserve` (20 %) de cada uno
queda para los incidentes críticos. Al alcanzarlo, la consulta no sale y la defensa sigue; Arx lo dice una vez al día
(aviso e incidente `ai_budget_exhausted`), dice qué medida se agotó y qué ajuste la sube, y lo vuelve a decir cuando
se gasta también la reserva de lo crítico; `arx ai spend`, `arx ai` y `arx doctor` enseñan lo gastado hoy frente al
tope. Sin precio conocido de tus modelos, el tope que manda es el de tokens, y lo dicen. Lo que clasifica lo bajo y lo
medio puede usar como mucho el 30 % del día; un pendiente, por antiguo y crítico que sea, nunca usa la reserva; la
segunda opinión de un incidente crítico, sí. Además, como mucho `ai.serious_per_batch` (3) incidentes altos o críticos
de un lote van al operador (los más graves primero; los veredictos que puede reutilizar no cuentan; el resto se avisan
sin él, con la respuesta de siempre de Arx, y el aviso dice qué tope saltó), como mucho `ai.steps_per_hour` (60)
consultas del operador por hora (el 30 % para lo bajo y lo medio) y tres juicios por tipo de incidente crítico y
cuenta por hora (los siguientes te llegan a ti citando el incidente anterior, sin modelo; la defensa determinista actúa
como siempre). Lo que provoca un solo actor (una cuenta, un servicio, un contenedor, una dirección) gasta como mucho un
cuarto de cada tope, también de la reserva, y un tercio de las acciones automáticas del operador. Las direcciones cuentan
por red (/24 en IPv4, /48 en IPv6), y todo lo que viene de la red junto gasta como mucho la mitad: el resto es para lo
que pasa dentro del servidor. Lo que se pregunta y lo que se avisa van por gravedad y por turnos, para que el ruido de uno no ocupe el sitio de los demás. Un veredicto solo se reutiliza para el mismo comportamiento, y el aviso lo dice. Con un tope alcanzado
se sigue reutilizando un veredicto ya dado. Cuando se gasta el 30 % de lo bajo y lo medio, una entrada de gravedad baja
lo dice: lo grave y lo crítico siguen yendo al modelo. Quien provoca alertas para gastar tu clave se topa con estos límites; el aviso de
gasto inusual lo dice. Usa también una clave solo para Arx con límite de gasto en tu proveedor. Opcional: `ai.models.triage`
y `ai.models.decision` (un modelo barato para clasificar y uno fuerte para decidir) y `ai.anonymize` (las cuentas, el
nombre del servidor, las IP internas y las direcciones desde las que entran las personas salen como fichas; estas últimas
tampoco van en los avisos de los canales ni en la consola web). Con `ai.deliberation: true`, lo alto y lo crítico pasa
también por un segundo modelo (de otro proveedor si configuraste otro; `ai.models.second` elige su modelo), con el
mismo expediente: si no coinciden en el veredicto o en la acción, solo sigue lo que se puede deshacer y lo demás se te
pregunta.

**Lo que te espera, decidido por la IA.** Un aviso que nadie atiende deja de proteger: se vuelve ruido. Con un
modelo configurado, lo que lleva más de `ai.pending_after_h` horas (6 por defecto) esperando a una persona pasa a la
IA: las acciones de nivel 2 sin autorizar, los bloqueos sin plazo y las cuentas que Arx bloqueó. Investiga cada uno con
las mismas comprobaciones de solo lectura y elige una opción. Las opciones y lo que cambia cada una las calcula el
código; el modelo solo elige. Las reglas las impone el código, diga lo que diga el modelo:

- **Neutral** (no cambia nada en el servidor): mantener un bloqueo sin plazo, mantener una cuenta bloqueada, cerrar el
  pendiente de un escaneo que ya terminó o dejarlo para ti.
- **Legítimo** (aceptar un cambio como normal): solo para un cambio en un fichero vigilado cuyo autor verificó el
  código. auditd dice qué sesión lo escribió, esa sesión la abrió sshd (o la consola), la cuenta no está en ninguna
  intrusión y el origen ya está en tu línea base. Aun así pide un veredicto benigno, confianza del modelo ≥ 80 y tres
  hechos de fiar citados (uno sobre el autor). Un acceso nuevo o un programa nuevo nunca los acepta la IA. **Tampoco un
  fichero que da acceso, privilegios o persistencia**: la IA solo puede aceptar cambios en `/etc/hosts`; cualquier otro
  grupo vigilado (sudoers, PAM, la configuración de SSH y cualquier `authorized_keys`, passwd/shadow/group, cron,
  unidades de systemd, `ld.so.preload`, los ficheros de arranque de la shell de cualquier cuenta, fuentes, llaves y
  plugins de paquetes, reglas de auditoría…) solo lo aceptas tú. El informe lo dice, y quién hizo el cambio tal como lo
  verificó el código (cuenta, origen, sesión de auditoría); cuando la IA no podría hacer otra cosa que dejártelo, ni
  se consulta al modelo.
- **Endurecer** (ejecutar un bloqueo pendiente, hacer permanente un bloqueo): pide amenaza o sospecha, certeza ≥ 70 y
  que no sea nada protegido.
- **Amputar** (ejecutar un pendiente que puede afectar al servidor: restaurar un fichero, cuarentena, bloquear una
  cuenta): solo ante un ataque grave en curso. Eso es amenaza con certeza ≥ 85, nivel 3, gravedad alta o crítica, daño
  evidente según el código y visto en la última hora.
- **Nunca**: desbloquear una cuenta, levantar un bloqueo o avisar a la red de Arx. Eso es tuyo, con tu cuenta.

Lo que no pasa sus reglas se deja para ti, con la recomendación del modelo y el porqué. Cada decisión llega por
Telegram en cinco partes: qué estaba pendiente (sin tecnicismos), qué se analizó, qué opciones había, qué se decidió y
qué cambia. Lleva botones para deshacerla o elegir otra opción (lo que afloja pide tu código), válidos durante una
semana. Si deshaces una decisión, ese pendiente es tuyo desde entonces. En la terminal:

```bash
sudo arx ai pending                  # lo que espera ahora y lo que decidió la IA
sudo arx ai pending show [<id>]      # el informe en cinco partes (sin id: todos los del último día)
sudo arx ai pending undo <id>        # deshacerla (tu cuenta si deshacer afloja algo)
sudo arx ai pending choose <id> <n>  # otra opción, por número o nombre (desbloquear y levantar piden tu cuenta)
sudo arx ai pending run              # analizar ya, sin esperar a la próxima pasada (cada 30 min)
```

Con `"ai": {"pending": "shadow"}` decide y lo cuenta todo sin tocar nada (también si Arx corre sin `--enforce`);
`"off"` lo apaga. Como mucho 4 análisis por pasada y 20 decisiones al día, dentro de los topes de gasto de la IA.

### 7.10 `arx recover`: lo que cifró un ransomware, de vuelta

```bash
sudo arx recover              # las versiones guardadas de cada raíz de datos
sudo arx recover <id>         # devolver lo que cifró ese ransomware (cuenta)
sudo arx recover --drop /srv all   # quitar las versiones de esa carpeta, o una por su nombre (cuenta)
```

Arx congela un cifrador en segundos, pero lo que ya había reescrito (decenas de ficheros) se perdía si no había
copia. Cada hora Arx guarda una versión de cada raíz de datos (las que vigila contra el ransomware: `/home`, `/srv`,
`/var/www`, las carpetas de Samba, las exportaciones NFS, las raíces web y `ransomware.roots`), la más barata que
permita su sistema de ficheros:

- **btrfs**: una instantánea de solo lectura del subvolumen, en `<subvolumen>/.arx-snapshots/` (solo root); cuesta
  metadatos.
- **ZFS**: `zfs snapshot <dataset>@arx-…`. Mientras Arx las tiene abiertas no se ven por dentro en `.zfs/snapshot`; para
  mirar una: `sudo mount -t zfs -o ro <dataset>@arx-… /mnt`.
- **LVM thin**: una instantánea fina (`lvcreate -s`), montada en solo lectura solo mientras se recupera; si el pool
  pasa del 80 %, no se hace y se avisa.
- **Copias protegidas** en todo lo demás (ext4 o XFS en una partición normal, lo habitual en un VPS): un espejo
  incremental en `/var/lib/arx/recovery/` (solo root, 0600), con enlaces duros para lo que no cambió y reflinks donde
  el sistema los permite. Con un presupuesto para todas las carpetas de datos: como mucho `recovery.copies_max_gb` (20
  por defecto) y nunca más del 10 % de ese disco. La mitad se reparte por igual y la otra es de la carpeta que la
  necesite. Los repositorios de otros programas de copias (borg, restic, kopia, rsnapshot) van al final y usan como
  mucho la mitad del sitio. Los ficheros de más de 512 MB se quedan fuera. Lo que no cabe se avisa, con lo que haría
  falta.

Guarda 24 versiones horarias y una al día durante 7 días, en un hilo con la prioridad de CPU y de disco más baja.

Las versiones solo las quita Arx: las copias y las instantáneas de btrfs las guarda el núcleo mientras el gate está en
marcha; las de ZFS y las de LVM las tienen abiertas el guardián y el gate, y el sistema responde que están en uso a quien
intente quitarlas (las de ZFS llevan además un `hold`, «arx»). Para quitarlas antes de tiempo, o si `zfs destroy -r`,
`zfs rollback -r`, `zpool export` o `vgchange -an` dicen que algo está ocupado o en uso: `sudo arx recover --drop
<carpeta> all`, con tu segundo factor. Lo demás de ese pool o de ese grupo se administra igual que siempre. Si una deja de estar o cambia sin que la quitara Arx, llega un aviso alto y se hace otra en el acto. Las
instantáneas de otros programas (snapper, timeshift, btrbk, sanoid) no se tocan.

Tras un aviso de ransomware, **«♻ Recuperar los ficheros»** (o `sudo arx recover <id>`) toma la lista de los ficheros
que tocó ESE cifrador (Arx la guarda mientras escribe) y devuelve cada uno desde la última versión de antes del
ataque: un fichero que renombró (`informe.docx` → `informe.docx.locked`) vuelve con su nombre, su dueño, su modo, su
fecha, su ACL, sus etiquetas (SELinux) y sus atributos extendidos, y con los huecos de un fichero disperso. Lo que no se
pueda poner se dice. Lo cifrado no se borra: se mueve, en el mismo disco, a `<montaje>/.arx-recovery/<id>/` (solo root). Solo
funciona con el cifrador parado (congelado o muerto) y pide tu cuenta: sobrescribe ficheros. Vale igual tras un aviso
`data_destruction` que lleve la lista. Los ficheros que salen de una versión horaria se dicen con su hora, porque lo
escrito después no está en ella; los que no tienen versión, también se dicen. Si no se sabe qué proceso es, espera a que
la lista lleve 10 segundos sin crecer.

Guarda también copias fuera del servidor.

### 7.11 `arx config`: toda la configuración desde la consola

No hace falta editar `/etc/arx/config.json` a mano: lo que quizá quieras cambiar tiene su comando.

```bash
sudo arx config                        # lo que cambiaste respecto a los valores por defecto
sudo arx config keys                   # todas las claves: su tipo, su valor por defecto y qué hacen
sudo arx config get ai.pending         # el valor en vigor (el tuyo o el de por defecto)
sudo arx config set ai.pending shadow  # cambiarlo (tu cuenta, salvo que el valor nuevo solo endurezca)
sudo arx config unset ai.pending       # volver al valor por defecto
sudo arx config show --all --json      # todo, para scripts
```

- **Cómo se escribe un valor.** `true` o `false` (también `on`/`off`, `yes`/`no`), un número, una de las palabras de
  la lista o una lista separada por comas: redes en CIDR (`10.0.0.0/8, 192.168.1.7`) y carpetas como rutas absolutas.
  Arx comprueba el tipo y los límites antes de guardar; un valor que no vale no cambia nada y dice por qué.
- **Tu cuenta.** Un ajuste puede debilitar la protección, así que cambiarlo pide una cuenta con `configure`. Los
  valores que solo endurecen no la piden (por ejemplo `observe_only false` o `flood.enabled true`).
- **El registro.** Cada cambio queda en el registro sellado de incidentes con el valor anterior, el nuevo y quién lo hizo.
- **Cuándo se aplica.** El servicio lee la mayoría de ajustes al arrancar: `sudo systemctl restart arx` (con la
  autoprotección encendida, antes `sudo arx protect unlock`).
- **Lo que tiene su propio comando.** Conserva sus propias comprobaciones: las claves de los modelos (`arx ai key`), las
  cuentas (`arx account`) y las alertas (`arx setup`), los niveles de la IA (`arx ai level`), el modo sombra (`arx ai shadow`), la
  autoprotección (`arx protect`), unirse a la red de Arx (`arx network join|leave`), el programa de mejora
  (`arx telemetry`), la consola, los testigos y las exportaciones. `arx config keys` los lista con su comando.
- **Lo que no tiene clave.** Unos pocos ajustes (dentro de `notify`, los umbrales de `flood`, los modelos de cada decisión, los
  canales de vacunas) solo están en `/etc/arx/config.json`. Con la autoprotección encendida, nadie edita ese fichero sin una
  cuenta: abre la ventana, edítalo, haz tuyo el cambio y reinicia el servicio:

  ```bash
  sudo arx protect unlock          # tu cuenta; 5 minutos, o --minutes N
  sudoedit /etc/arx/config.json
  sudo arx protect adopt           # enseña lo que cambió y lo hace tuyo
  sudo systemctl restart arx
  ```
- **Los secretos** (tokens, claves) nunca pasan por `arx config`.

Las claves:

| Clave | Valores | Por defecto | Qué hace |
|---|---|---|---|
| `actions.enabled` | true / false | true | registrar lo que hace cada cuenta en el servidor (5.1.4) |
| `actions.max_mb` | 16–65536 | 256 | tope de tamaño del registro de acciones por cuenta, en MiB: Arx avisa al 80 %; pasado, se van primero las líneas de poco valor y luego lo que llegó a su plazo; nunca por debajo de lo que ocupa |
| `actions.retention_days` | 7–3650 | 90 | días que guarda el registro de acciones por cuenta; Arx lo recuerda cada 8 días y pregunta antes de borrar (5.1.4) |
| `accounts.require_key` | true / false | false (true en una instalación nueva) | lo crítico pide a todas las cuentas la firma de una llave; una cuenta sin llave no hace nada crítico hasta que da de alta una (7.12) |
| `ai.anonymize` | true / false | false | los nombres de cuenta, el del servidor, las IP internas y las direcciones y redes desde las que entran las personas, por cualquier servicio, van al modelo como marcadores; esas direcciones tampoco salen en los canales ni en la consola web |
| `ai.critical_reserve` | 0–0.9 | 0.2 | parte de cada tope diario que solo pueden usar los incidentes críticos |
| `ai.daily_calls` | 10–1000000 | 400 | el mismo tope duro en consultas al modelo al día |
| `ai.daily_tokens` | 10000–1000000000000 | 2000000 | el mismo tope duro en tokens al día (todos los modelos, también los que no tienen precio) |
| `ai.daily_usd` | 0.01–100000 | 2 | tope duro diario del operador IA en USD (modelos con precio conocido); la última parte se guarda para lo crítico |
| `ai.deliberation` | true / false | false | lo alto y crítico va también a un segundo modelo; si no coinciden, se te pregunta |
| `ai.local_insecure_http` | true / false | false | permitir el modelo local en otra máquina por http en claro (quien esté en medio lee y escribe lo que el modelo ve y dice) |
| `ai.max_actions_per_hour` | 0–100 | 10 | como mucho, cuántas acciones automáticas del operador IA por hora |
| `ai.pending` | auto / shadow / off | auto | la IA decide lo que lleva horas esperándote (auto), solo informa (shadow) o nada (off) |
| `ai.pending_after_h` | 1–168 | 6 | horas que algo te espera antes de que la IA lo mire |
| `ai.serious_per_batch` | 1–100 | 3 | incidentes altos y críticos de un lote que van al operador IA; el resto se avisan sin él |
| `ai.shadow_auto` | true / false | true | el operador IA puede salir de la sombra por su cuenta cuando su precisión medida lo justifica |
| `ai.soft_budget_tokens` | 0–10000000000 | — | el mismo tope blando, en tokens al día |
| `ai.soft_budget_usd` | 0–100000 | — | tope blando diario en USD: por encima, lo bajo y medio no va al modelo |
| `ai.steps_per_hour` | 1–10000 | 60 | como mucho estas consultas del operador IA por hora |
| `autonomy.decide_after_s` | 0–3600 | 60 | segundos que Arx te espera antes de decidir solo sobre un proceso retenido |
| `autonomy.mode` | autonomous / assisted | autonomous | una intrusión confirmada: se contiene en el acto (autonomous) o después de preguntarte (assisted) |
| `accounts.unusual_visit` | book / ask / hold | book | una cuenta que entra como siempre y hace lo que nunca hizo, como root o siendo de las que administran: guardarlo en su historia (book), preguntarlo además por los canales (ask), o también congelar sus sesiones si nadie responde en 5 minutos (hold, con `--enforce`) |
| `channels.loosen` | confirm / code | confirm | lo que afloja, pedido desde Telegram o la consola: se confirma desde otro sitio (confirm) o basta el código del canal (code) |
| `crowdsec.lapi` | texto | http://127.0.0.1:8080 | dirección de la API de CrowdSec cuyas decisiones aplica Arx |
| `crowdsec.off` | true / false | false | dejar de aplicar las decisiones de CrowdSec (la clave sigue guardada) |
| `crowdsec.poll_s` | 5–3600 | 10.0 | segundos entre dos lecturas de las decisiones de CrowdSec |
| `flood.allow` | CIDR, CIDR… | — | redes que la protección contra avalanchas nunca limita (CIDR separados por comas) |
| `flood.burst` | 10–200000 | 200 | umbral de la protección contra avalanchas: burst |
| `flood.concurrent` | 20–100000 | 300 | umbral de la protección contra avalanchas: concurrent |
| `flood.enabled` | true / false | true | protección contra avalanchas de conexiones |
| `flood.http_rps` | 2–100000 | 20 | umbral de la protección contra avalanchas: http_rps |
| `flood.new_per_s` | 10–100000 | 100 | umbral de la protección contra avalanchas: new_per_s |
| `flood.throttle_per_s` | 1–1000 | 5 | umbral de la protección contra avalanchas: throttle_per_s |
| `kernel.guard` | enforce / observe / off | enforce | el núcleo niega hacerse root o tomar un grupo con una capacidad abusada a las sesiones de quien no administra y a los servicios (10.6) |
| `kernel.strict` | true / false | false | con `kernel.guard` en enforce, negar también leer la memoria de sshd o sudo, escribir un disco montado y usar el agente de SSH de otra persona a las sesiones de quien no administra |
| `kernel.autoload` | enforce / observe | enforce | negar, a los servicios y a las sesiones de quien no administra, las familias de socket y los módulos del núcleo cargados a petición que nada usó aquí en los primeros 14 días |
| `llm_daily_budget` | 0–10000 | 48 | como mucho, cuántas consultas de incidentes al modelo al día |
| `llm_lock_min_confidence` | 0–100 | 70 | confianza que necesita el modelo para que Arx bloquee una cuenta por su juicio |
| `llm_min_interval_s` | 0–3600 | 300 | lo nuevo dentro de estos segundos va al modelo en una sola consulta |
| `load_balancers` | CIDR, CIDR… | — | redes de balanceadores o proxies: un escaneo que llega de ellas solo se avisa |
| `log.public_anchor` | true / false | true | anclar la llave pública del sello del registro de incidentes en el relevo de la red de Arx y que siga a este servidor desde fuera (solo salen resúmenes; 11.10) |
| `log_keep_compact_mb` | 0–65536 | 256 | MiB de ficheros compactados del registro de incidentes que se guardan (sus incidentes graves); 0 borra enteros los ficheros viejos |
| `log_keep_days` | 0–3650 | 0 | días que se guarda un fichero apartado del registro de incidentes; 0 no borra ninguno por su edad |
| `log_keep_files` | 1–240 | 12 | ficheros apartados del registro de incidentes que se guardan enteros |
| `network.attest` | auto / off | auto | enviar la prueba firmada por la nube de esta instancia, o por su TPM (nodo verificado) cuando la haya |
| `network.max_reviews_day` | 0–100 | 10 | como mucho, cuántas revisiones al día para la red de Arx (como jurado) |
| `network.share_samples` | off / elf / all | elf | qué muestras en cuarentena comparte un informe, cifradas, con sus jurados |
| `observe_only` | true / false | false | modo de prueba: nada automático, ni siquiera lo inequívoco |
| `pkgseal.snapshot` | true / false | false | comprobar las versiones de paquete que ya no guarda ningún índice firmado contra los archivos de la distribución (snapshot.debian.org, Launchpad, snapshot.ubuntu.com), que ven entonces qué versiones tiene este servidor |
| `ports.bind_trace` | on / off | on | ver en el núcleo qué programa abre cada puerto en escucha |
| `protect.tpm_strict` | true / false | false | el núcleo niega el TPM a lo que no es Arx ni un usuario conocido del TPM; apagado, se avisa (11.16) |
| `protect.slice_writer` | auto / kubelet / none | auto (none sin paquete kubelet) | quién escribe `memory.max` y `pids.max` de `system.slice` fuera de systemd (kubelet con el driver cgroupfs), para una unidad de Arx instalada antes de `arx.slice` que aún corre en `system.slice` hasta que vuelve a arrancar: esos dos se avisan entonces en vez de reponerse y guardarse en el núcleo, con un aviso alto cuando aparece; `auto` solo reconoce el kubelet de su paquete, sin cambiar y verificado contra su repositorio firmado (con apt, cuando alguien con cuenta acepta la llave de pkgs.k8s.io; con dnf, cuando alguien con cuenta acepta la llave que dnf importó de pkgs.k8s.io), que dice usar cgroupfs |
| `public_ports` | puerto, puerto… | — | puertos públicos: un escaneo nunca corta las conexiones nuevas hacia ellos (los que alcanzan muchas redes se descubren solos) |
| `ransomware.canaries` | true / false | true | ficheros cebo que un cifrador encuentra primero |
| `ransomware.canary_max_dirs` | 10–5000 | 500 | como mucho, cuántos directorios reciben un cebo |
| `canaries.echo` | true / false | true | canarios con eco externo (11.1.1) |
| `canaries.own_zone` | nombre de dominio | — | cebos con eco con un nombre de tu dominio, que oye tu testigo (`arx canaries own-zone`, 11.1.1) |
| `canaries.trust` | lista de `AS…` / redes | [] | orígenes tuyos cuyos ecos de canarios son medios (`arx canaries trust`) |
| `canaries.known_readers` | lista de rutas de programas | [] | programas tuyos (un respaldo) cuyas lecturas de la llave de los canarios no avisan (`arx canaries known-reader`) |
| `ransomware.kernel_brake` | auto / off | auto | el freno del núcleo que le niega toda escritura a un cifrador |
| `ransomware.burst` | auto / off | auto | quien reescribe o borra muchos ficheros seguidos espera a que Arx los mire |
| `ransomware.roots` | /ruta, /ruta… | — | carpetas de datos adicionales que vigilar contra ransomware (separadas por comas) |
| `recovery.copies` | true / false | true | copias protegidas donde el sistema de ficheros no tiene instantáneas |
| `recovery.copies_max_gb` | 0–100000 | 20 | espacio para esas copias, en GB (nunca más del 10 % del disco) |
| `recovery.enabled` | true / false | true | versiones cada hora de las carpetas de datos, para recuperar lo que cifre un ransomware |
| `remote.breakglass_delay_min` | 5–240 | 15 | minutos que espera un cambio sensible pedido desde fuera, para que puedas cancelarlo |
| `remote.local_nets` | CIDR, CIDR… | — | redes que cuentan como dentro de la red del servidor para arx remote (además de las suyas) |
| `revert.double_approval` | true / false | false | quitar un paquete o volver a crear una cuenta, al revertir lo que hizo una cuenta, necesita una segunda cuenta de Arx (5.1.6) |
| `vault.max_file_mb` | 1–1024 | 64 | fichero más grande (por lo que ocupa de verdad) que Arx copia al vault, en MB; por encima, no se copia: lo que había que retirar se mueve sin copiar (mismo sistema de ficheros) o, si no se puede, se neutraliza en su sitio |
| `vault.quota_mb` | 64–1048576 | 2048 | espacio que puede usar el vault de Arx para evidencias, en MB (las copias de los ficheros vigilados no cuentan) |

### 7.12 `arx account`: quién gobierna Arx en este servidor

Arx no usa una contraseña compartida. Cada persona que gobierna Arx tiene su propia **cuenta**. Cada acción del
registro sellado dice qué cuenta la hizo. En todo este manual, «pide tu cuenta» quiere decir: el nombre de una cuenta
con el permiso necesario, su clave de seguridad y un código nuevo de su aplicación de autenticación.

**Lo que tiene cada cuenta**

- **Un nombre.** De 3 a 32 caracteres: minúsculas, dígitos y `.` `-` `_`, empezando por letra. Son las mismas reglas
  que los usuarios de Linux. Evitan las letras que se parecen a otras y son seguras en registros, terminales y
  Telegram. Hay nombres reservados, como `root`, `arx` o `admin`. Aparte hay un nombre visible de hasta 64 caracteres
  («Mauricio Pérez»).
- **Una clave de seguridad.** De 12 a 128 caracteres, los que quieras, espacios incluidos, así que una frase va muy
  bien. Se rechazan las de una lista corta de claves comunes, las hechas de un solo carácter repetido y las que contienen el
  nombre de la cuenta. Arx guarda solo un hash scrypt,
  nunca la clave.
- **Un código de autenticador (TOTP). Es un requisito estricto.** Sirve Google Authenticator, Microsoft Authenticator
  o cualquier aplicación que siga el RFC 6238.
  - Al crear la cuenta, Arx muestra un código QR (si está instalado `qrencode`) o la clave en grupos de cuatro para
    escribirla a mano. La cuenta solo queda activa después de escribir un código válido.
  - Cada código vale una vez. Los códigos (y las claves) incorrectos cuentan **por canal**: la terminal, Telegram, la
    consola y cada equipo de `arx remote` llevan su propia cuenta, así que los fallos en uno no bloquean a los demás.
    Tres intentos libres y después una espera que se dobla cada vez (30 s, 1, 2, 4 min… hasta 15). Los tres son de la
    cuenta: los comparten la terminal y sus equipos de `arx remote` (Telegram y la consola tienen los suyos). Gastados en
    un sitio, el primer fallo en otro ya espera 30 s; una espera solo empieza con un fallo de ese mismo canal. Un canal
    remoto que llega a 100 fallos en 30 días se cierra para esa cuenta hasta `sudo arx account reopen <nombre> <canal>`;
    la terminal no se cierra nunca. Las esperas y los 30 días se cuentan por el tiempo que el servidor lleva encendido, no
    por su reloj. Arx avisa cuando empieza una espera y cuando se cierra un canal. El canal lo decide el gate por el proceso que pregunta: Telegram y la consola, el guardián; `arx remote`, la orden de un equipo dado de
    alta para esa cuenta, dentro de su sesión en el sshd del sistema. Lo que dice venir de otro sitio cuenta aparte, con
    el mismo tope, y no cierra ningún canal tuyo.
- **Llaves (recomendado).** Para lo crítico, una **llave** es más fuerte que el código: una llave SSH o, mejor aún, una
  llave de hardware FIDO2, cuyo secreto nunca llega al servidor. `sudo arx account key add` pide la mitad pública (la
  línea de tu fichero `.pub`) y una firma que demuestra que la tienes. Desde entonces, lo crítico para esa cuenta (abrir
  la autoprotección, la configuración, gestionar cuentas, quitar o bajar Arx) pide la clave de seguridad y una **firma
  sobre un desafío de un solo uso** en vez del código: Arx escribe la orden
  (`printf %s '…' | ssh-keygen -Y sign -n arx -f …`) para ejecutarla en tu propio equipo, y pegas la firma. Si tu agente
  SSH tiene una llave de hardware FIDO2 de esa cuenta, firma él solo cuando la tocas (a través de `sudo`, conserva el
  agente: `sudo --preserve-env=SSH_AUTH_SOCK arx …`). Con una llave de software siempre pegas la firma: Arx solo pide a
  un agente que firme con una llave de hardware. `--pin`, con una llave creada con `-O verify-required`, hace que cada
  firma lleve su PIN. Da de alta una segunda llave de repuesto; `arx account key` las lista. Recuperar una cuenta con
  sus palabras le quita las llaves.
- **Una llave para todos (activada en una instalación nueva).** En un servidor instalado con esta versión,
  `accounts.require_key` está activado desde la primera cuenta: lo crítico pide a todas las cuentas la firma de una
  llave, y una sin llave no puede hacer nada crítico hasta que dé de alta una. La primera llave de cada cuenta entra con
  su código de 6 dígitos (`sudo arx account key add`), y el asistente lo dice. Un servidor que ya tenía Arx conserva lo
  que tenía al actualizar; ahí, `sudo arx config set accounts.require_key true` lo activa. Endurece, así que activarlo
  no pide nada, pero se niega mientras alguna cuenta que puede hacer algo crítico no tenga llave. Mientras está activo,
  `arx status` avisa de cada cuenta sin llave, o con una sola llave y nada más que sus palabras para volver a entrar.
  Una cuenta sin llave (por ejemplo, una creada después) puede dar de alta su primera llave con su código de 6 dígitos;
  con esa llave puede con lo demás, también desactivar `require_key` (una cuenta con configure). Una instalación
  desatendida puede empezar con él desactivado: `"require_key": false` en las respuestas.
- **12 palabras de recuperación.** Salen de la lista BIP-39, como en una billetera de bitcoin, en español o en inglés,
  e incluyen una suma de comprobación que detecta la mayoría de los errores al copiarlas.
  - Se muestran **una sola vez**. Escríbelas en papel y guárdalas fuera del servidor.
  - Si pierdes el teléfono o el ordenador, `sudo arx account recover <nombre>` en el servidor, con esas palabras, te
    da una clave nueva, una entrada nueva en el autenticador y palabras **nuevas** (las anteriores dejan de valer). Se
    avisa por todos los canales y a las demás cuentas.
  - Las palabras solas no sirven. Nunca funcionan por Telegram, la consola ni `arx remote`: hace falta además root en
    el servidor.

**Roles**

| Rol | Cuántas | Puede |
|---|---|---|
| superadmin | exactamente una, la persona responsable de Arx en este servidor | todo, incluido gestionar cualquier cuenta por debajo (aunque la haya creado otra persona), dar y quitar permisos, y entregar el puesto |
| admin | las que hagan falta | todo lo operativo y la configuración; invitar y borrar subadmins; nunca toca admins ni al superadmin |
| subadmin | las que hagan falta | solo los grupos de permisos que le den; nunca gestiona cuentas |

Los grupos de permisos:

- `read` — estado, informes, historia y lo que decidió la IA;
- `operate` — endurecer, como mantener un bloqueo o volver a la sombra;
- `decide` — aflojar: desbloquear, levantar, aceptar, autorizar, deshacer, restaurar;
- `maintain` — ventanas de mantenimiento: `arx pause` (sección 7.13), `protect unlock`, `gate observe`, `witness pause`;
- `configure` — `arx config`, los niveles y las claves de la IA, las alertas, la red de Arx, las exportaciones, los
  testigos, el gate y la autoprotección.

**Las acciones críticas piden la clave de la cuenta y un código nuevo del autenticador:**

- los cambios de cuentas;
- cambiar o borrar la clave de la IA (se escribe como `***` y nunca se vuelve a mostrar a nadie);
- pausar (`arx pause`), parar o quitar el servicio, volver a una versión anterior o desinstalar
  (`arx authorize-upgrade`, más abajo);
- `arx config` (salvo un valor que solo endurece) y volver a pasar `arx setup`;
- todo lo que debilita la defensa: alertas, autoprotección, gate, testigos, exportaciones, la red de Arx, la consola
  central, las reglas YARA, la telemetría, la licencia;
- todo lo que afloja: desbloquear, levantar, deshacer, restaurar, autorizar, `arx accept`, quitar una vacuna y
  `arx learn` sobre una base ya sellada (volver a aprender absorbe lo que haya cambiado, así que cuenta como
  aceptarlo).

**Dónde se pide la clave y dónde solo el código.** En la terminal y por `arx remote`, una acción crítica pide la clave de la
cuenta y un código nuevo (o, en una cuenta con llave, la clave de seguridad y una firma). En Telegram y en la consola
web la clave nunca viaja: lo que afloja solo se **pide** ahí, y se hace cuando alguien lo confirma desde otro sitio
(más abajo). Lo que solo endurece no pide nada en la terminal; por `arx remote` y Telegram pide el código de la cuenta.

**Quién comprueba.** Donde corre el proceso de protección de Arx (`arx-gate`), es él quien comprueba cada clave, código y
firma, contra las cuentas que tiene en memoria. Lo que se escriba a mano en `/etc/arx` no autoriza nada ni le quita
nada a nadie: una cuenta añadida ahí no abre nada, y una borrada ahí sigue valiendo. Cada cambio hecho con una cuenta
(`arx account …`) se lo pasa la propia orden, y él toma solo lo que esa cuenta puede cambiar. Un cambio en las cuentas,
la configuración, el modo o la pausa de mantenimiento sin una cuenta detrás es un aviso **crítico**, y Arx no hace caso
de una pausa ni de un modo «observar» que no puso nadie con cuenta. Si editaste tú un fichero a mano,
`sudo arx protect adopt` enseña qué cambió y, con tu cuenta, lo hace tuyo (un cambio en las cuentas pide, además, una
cuenta con el permiso `accounts`).

**Dónde están los secretos de los códigos.** La clave que usa la app de autenticación de cada cuenta la guarda el gate,
en `/var/lib/arx/gate-totp.json` (0600), que solo escribe él. Con la autoprotección puesta y los programas de Arx en
el núcleo (sección 10.5), este niega abrir ese fichero a cualquier otro proceso y Arx avisa de quién lo intentó. Esa guarda está fijada en
bpffs (`/sys/fs/bpf/arx-sec-…`) y sigue aunque el gate se pare. Un gate que vuelve recibe los secretos del guardián,
que antes lo comprueba. Las dos unidades corren con `python3 -I -S` y sin `LD_PRELOAD` ni `PYTHON*` en su entorno.
La memoria del gate está bloqueada (nunca va al swap), y donde el servidor tiene TPM2 el fichero va cifrado con una
llave que sella el TPM. `arx protect` dice el estado de todo esto.

Si el gate vuelve sin el guardián allí para responder por él (parado con tu ventana, caído o muerto), espera y Arx lo
avisa. Para salir sin reiniciar (desde 0.1.3): `sudo arx protect recover-set` pide en el terminal una cuenta y sus 12
palabras de recuperación, y el gate recupera su conjunto. Todos los códigos siguen valiendo, las palabras no se gastan y
el responsable de seguridad recibe el aviso de que se usó. Para eso, el gate deja en su conjunto un valor al azar que
sirve una vez, y lo guarda en el disco (`/var/lib/arx/set-exit.json`) cifrado para las palabras de cada cuenta; las
palabras no se guardan nunca. Con palabras equivocadas toca esperar, igual que en `arx account recover`. Justo después de
irse la guarda, los ficheros pueden seguir cerrados dos minutos: la orden los espera sola.

Una cuenta de antes de 0.1.3 puede hacerlo desde la próxima vez que renueve sus palabras (`sudo arx account recover
<nombre>`); `arx doctor` dice cuáles aún no pueden. Cuando ninguna puede (el conjunto es de una versión anterior),
reiniciar el servidor conserva todos los códigos, o cada cuenta rehace el suyo con sus 12 palabras, y entonces el gate
empieza un fichero nuevo. `sudo arx protect status` y `arx doctor` dicen qué salida tiene este servidor. Si el TPM no
abre la llave del fichero, el gate tampoco sobrescribe nada y espera: reinícialo cuando el TPM vuelva, o recupera las cuentas
igual. Al quitar Arx con permiso o apagar la autoprotección con tu cuenta, la guarda se va.

Una clave nueva (un alta, una recuperación con las 12 palabras) se escribe en `/etc/arx/secrets.json` solo hasta que la
toma el gate, y entonces Arx la quita de ahí. Para lo crítico, una llave (`arx account key add`) es más fuerte que el
código. Para volver a una versión anterior a 0.1.2 (`arx authorize-upgrade --to …`), el permiso de tu cuenta deja en
`/etc/arx/secrets.json`, justo antes de la bajada, el secreto de esa cuenta, y guarda su clave de forma que esa versión
la compruebe: con ella entras en esa versión, y desde ella das de alta de nuevo a las demás cuentas. Si `/etc` va en un
repositorio (etckeeper), excluye `arx/secrets.json`.

El gate guarda también las **claves y los tokens de los destinos** (los de los proveedores de IA, el del bot de Telegram,
los de las exportaciones y los de las listas de amenazas), en ese mismo fichero. Con la autoprotección puesta, sus programas
en el núcleo y una cuenta de Arx, toma los que puso una cuenta, y Arx los quita de `/etc/arx/secrets.json` cuando el gate ya los
tiene en el disco; tú no haces nada. El gate se los da al guardián de Arx y a una orden que los use (`arx guard --chat`, `arx ai
key test`, `arx notify test`, `arx export test`…) después de pedirte tu cuenta de Arx. Los pones o cambias con las órdenes de
siempre (`arx ai key set`, `arx setup`, `arx export add`); uno escrito a mano en el fichero no se usa hasta que lo aceptes
(`sudo arx protect adopt`), y Arx sigue con el que tenía. Si el gate se para, el guardián sigue con lo que tiene en
memoria; si el guardián arranca sin él, los avisos esperan y salen en cuanto el gate vuelve; el aviso de que el guardián cayó hace lo mismo. Con un permiso para volver a
una versión anterior o para quitar Arx, o al apagar la autoprotección, vuelven a `/etc/arx/secrets.json`. Las claves dadas
en variables de entorno funcionan como antes. `arx protect status` y `arx doctor` dicen quién los guarda.

Una herramienta de copias o un antivirus que recorre `/var/lib`
(restic, borg, rsnapshot, clamscan, AIDE…) tropieza con ese fichero. El núcleo se lo niega siempre; el aviso depende de
qué programa es, y un programa de Python, Perl o shell es su guion y el paquete que lo instaló, no el intérprete:

- **De un paquete firmado y sin cambios**: un aviso alto la primera vez, con la línea exacta para excluir los ficheros de
  Arx de esa herramienta (`--exclude …` en restic o borg, `exclude` en `rsnapshot.conf`…). Mientras no lo excluyas ni lo
  aceptes, un recordatorio por semana.
- **De ningún paquete, o cambiado** (un guion tuyo, un agente en Java por su `.jar`…): crítico una vez, y otra solo si el
  programa cambia.
- **Una orden que copia o lee lo que se le diga** (`cat`, `cp`, `rsync`, `tar`, `rclone`…): cuenta el guion que la lanza,
  con esa orden. Suelta, sin un guion detrás, es crítica cada día y no se puede aceptar: ponla en un guion de root.
- **Aceptado** (`sudo arx accept <id>`): el núcleo lo sigue negando y Arx deja de avisar mientras el programa, su paquete y
  lo que carga no cambien. `arx doctor` cuenta los intentos. Se aceptan los intentos sobre los secretos de los códigos; las
  llaves propias de Arx (`tpm-auth.key`, que abre lo que sella en el TPM, y las que usa para firmar: `witness.key`,
  `node.key`, `node.x25519`, `logchain.key` y `logchain.sign`), nunca: exclúyelas.

Las copias no llevan esos secretos, y al restaurar en otro servidor las cuentas vuelven a dar de alta su código.

Lo que el gate devuelve por una credencial buena es un pase de un solo uso que solo vive en su memoria: vale 120
segundos, para ese proceso y para esa acción (con una llave, la acción que se firmó). El gate no se va mientras las
cuentas gobiernan este servidor, aunque sus otras tareas estén apagadas. Si deja de contestar después de haber mandado,
toda orden que afloja se niega («El gate de Arx no contesta…») en vez de volver a los ficheros, una pausa o un modo
«observar» nuevos no se aplican hasta que vuelve, y Arx avisa. Si se reinicia y vuelve con otras cuentas que las que
tenía, es un aviso **crítico**, y los testigos también lo ven (sección 11.9); desde entonces Arx no se para por las
ventanas de ese gate (`arx protect unlock` lo dice) hasta que una cuenta con el permiso `accounts` **que existiera
antes del reinicio** responda del gate: `sudo arx protect trust` (su clave, y su firma si tiene llave; se avisa por
todos los canales). Tiene que demostrar una credencial que el guardián vio antes del reinicio (la misma clave guardada o
la misma llave de seguridad): una cuenta escrita después no puede responder. Reiniciar el guardián, el gate o los dos
(también con una actualización del paquete) no lo borra: el gate lo recuerda en memoria y el guardián lo sella en su
registro encadenado, así que un `gate-seen.json` editado a mano es un aviso crítico y no cambia nada (falsificar
también el registro lo ven los testigos). Si no queda ninguna (se recrearon todas las cuentas), reinicia el servidor. Un reinicio
del gate con el guardián en marcha, aunque sea con las mismas cuentas, es un aviso alto. En el primer arranque tras actualizar a esta
versión, Arx enumera las cuentas que el gate tomó de `/etc/arx`: si alguna no es tuya, quítala.

**Memoria.** Cada clave se comprueba con scrypt a 128 MiB por intento (el mínimo de OWASP), en el gate, al que systemd
aparta del OOM killer (`OOMScoreAdjust=-1000`). Da a un servidor con cuentas al menos **1 GB de RAM**: en un VPS de
512 MB cada comprobación empuja al OOM killer hacia otros procesos, `sshd` incluido. Una unidad del gate que hayas
personalizado a mano conserva sus `MemoryMax` y `TasksMax`; el gate comprueba a la vez tantas claves como le
deja su `MemoryMax` (una con 256M, dos con los 512M de serie) y atiende a tantos clientes como le deja su `TasksMax`.

**Comandos**

```bash
sudo arx account                                   # las cuentas, sus roles y permisos
sudo arx account init <nombre>                     # el superadmin (arx setup lo hace en una instalación nueva)
sudo arx account invite ana --role admin           # un código de alta, válido 48 h y una vez, para dárselo a Ana
sudo arx account invite luis --role subadmin --perms read,maintain
sudo arx account enroll ana                        # Ana, en el servidor: código, su propia clave, autenticador, palabras
sudo arx account perms luis read,maintain,decide   # cambiar los permisos de un subadmin
sudo arx account remove luis                       # borrar una cuenta por debajo de la tuya
sudo arx account passwd                            # cambiar tu clave
sudo arx account recover <nombre>                  # con las 12 palabras y root en el servidor
sudo arx account channel telegram tg-ops           # el chat de Telegram actúa como tg-ops (un subadmin dedicado)
sudo arx account channel console                   # como qué cuenta actúa la consola web
sudo arx account reopen ana telegram               # reabrir un canal cerrado para Ana por demasiados intentos fallidos
sudo arx account key add --label portatil          # dar de alta una llave (SSH o FIDO2): lo crítico pasa a pedir su firma
sudo arx account key                               # las llaves de cada cuenta (solo su mitad pública)
sudo arx account key remove <id>                   # quitar una de tus llaves
```

Quien invita nunca elige la clave de la otra persona: la elige ella con `enroll`. Quien invita sí ve el código de alta,
así que entrégalo en privado. Se avisa por todos los canales cuando una cuenta completa su alta; si no fue esa persona,
borra la cuenta e invita de nuevo.

**Telegram y la consola web actúan como una cuenta propia.** Un canal sin cuenta ligada solo lee y endurece. Para
decidir desde él, dale un **subadmin dedicado** con los permisos justos y lígalo:

```bash
sudo arx account invite telegram-ops --role subadmin --perms read,operate,decide
sudo arx account channel telegram telegram-ops         # con configure
```

El superadmin y los admins no se pueden ligar a un canal: sus códigos no se teclean nunca en un chat. Los códigos de 6
dígitos que pide el chat son los de esa cuenta, y el chat solo puede hacer lo que esa cuenta puede: `/desbloquear` desde
una cuenta sin `decide` contesta «la cuenta … no tiene el permiso «decide»» y no se gasta ningún código. Si se borra la
cuenta, el canal vuelve a solo leer y endurecer.

**Lo que afloja desde un canal es una petición.** `/desbloquear`, `/aceptar`, `/modo observar`, `/pausa`, `/callar`,
`/autorizar` (salvo que lo único que haga la acción pendiente sea bloquear una IP o un puerto nuevo, o quitar
SUID/SGID/capacidades a un fichero nuevo), los botones que deshacen, aceptan, levantan o autorizan, y Deshacer,
Autorizar, Levantar y Silenciar en la consola no se hacen en el acto: Arx apunta la petición, avisa por todos los canales
y la hace cuando alguien con ese permiso **la confirma desde otro sitio** en 10 minutos: en el servidor con
`sudo arx confirm <id>` (o `sudo arx confirm` para ver lo que espera), por `arx remote`, o desde el otro canal (el botón
del aviso, `/confirm <id> <código>` en Telegram, Confirmar en la consola, cada uno con el código de la cuenta ligada a
ese canal). El canal que la pidió no puede confirmarla. Lo que se enseña y se hace al confirmar es la acción que apuntó
este servidor, nunca un texto que mande una consola. Quien se haga con el chat y vea un código puede pedir, pero
necesita otra forma de entrar para que pase. Lo que endurece sigue siendo un toque. Para volver a «basta el código del
canal»: `sudo arx config set channels.loosen code` (una cuenta con configure; es un paso atrás, y solo cuenta cuando el
gate ha visto que lo puso una cuenta).

**Lo que la IA puede hacer por ti: exactamente lo que tú puedes, nunca más.** Cuando escribes a la IA por el chat, sabe
qué cuenta pregunta, con qué rol y qué permisos. El chat nunca actúa: cuando hay que hacer algo, te dice el comando, y
ese comando pide tu propia clave y tu código como cualquier otro. Nunca te propone un rodeo a un permiso (otra cuenta,
editar los ficheros de Arx, parar Arx). Esto es también lo que deja sin efecto una «inyección de instrucciones»: lo que
un atacante siembra en un nombre de fichero o en una línea de registro llega a la IA solo como datos, etiquetados como
tales, e incluso una IA convencida no tiene forma de actuar. Las instrucciones de la IA nombran además a los
**huéspedes**: las personas que trabajan en este servidor cada día. Sus datos nunca se borran (solo una cuarentena
reversible), un servicio que usan nunca se corta sin una intrusión confirmada, y nunca se bloquea una cuenta con una
sesión legítima verificada.

**Volver a una versión anterior, o quitar Arx.** Actualizar a una versión nueva no pide nada. Volver atrás, o
desinstalar, es la forma de librarse de Arx sin pararlo a mano, así que necesita un permiso:

```bash
sudo arx authorize-upgrade --to 0.1.0rc13     # permite volver exactamente a esa versión, durante 15 minutos
sudo arx authorize-upgrade --remove           # permite quitar Arx, durante 15 minutos
```

Pide una cuenta con `configure`, su clave y un código nuevo. El permiso sirve para eso y nada más (esa versión exacta,
o la desinstalación) durante 15 minutos, y se avisa por todos los canales, con la cuenta que lo dio. Con la
autoprotección encendida, `--remove` abre además su ventana con la misma cuenta. Después usa tu gestor de paquetes
como siempre (`apt`, `dnf`).

Sin permiso:

- los scripts del paquete (`.deb` y `.rpm`, desde 0.1.0) se niegan a volver atrás o a desinstalar, dicen por qué, y el
  intento queda en el registro sellado con un aviso;
- en Debian y Ubuntu, un gancho de dpkg para un paquete que instala un Arx anterior antes de desempaquetar nada, aunque
  sea un paquete viejo que no sabe nada de permisos. Mira dentro de cada fichero que se le da a dpkg, se llame como se
  llame;
- en los sistemas de la familia RHEL, con la autoprotección encendida, el guardián se niega a pararse por un paquete
  anterior y se avisa por todos los canales.

Instala los paquetes de Arx desde un sitio que solo root pueda escribir. El permiso hace que el camino normal necesite
una cuenta, y que todo lo demás deje rastro y aviso.

**Sucesión, para cuando cambian las personas**

- **Entregar el puesto.** `arx account transfer ana` (el superadmin, con clave y código) ofrece el puesto. Ana lo acepta
  con `arx account accept` y su propia clave y código. Sin las dos partes no cambia nada. El superadmin anterior queda
  como admin.
- **Emergencia.** Si el superadmin ya no está y nadie tiene sus palabras, dos admins ejecutan `arx account claim`.
  A las 72 horas (72 horas que pasaron de verdad con el servidor encendido: un salto del reloj no las acorta), con
  avisos por todos los canales, el puesto pasa al primero, salvo que el superadmin lo vete con `arx account veto`.
- Si solo existe una cuenta, `arx account` y el resumen diario lo recuerdan: si esa persona pierde su teléfono y sus
  palabras, nadie podrá gobernar Arx aquí. Invita a un admin.

**Dejar la palabra de autorización.** En un servidor instalado antes de 0.1.0, la palabra sigue valiendo hasta que
exista el superadmin. `sudo arx account init <nombre>` pide la palabra una vez y después la quita de la configuración:
nunca vuelve a valer. Si más adelante se pierde o se daña el fichero de cuentas (`/etc/arx/accounts.json`), Arx no
vuelve a la palabra: no se puede autorizar nada (tampoco volver a una versión anterior ni quitar Arx) hasta que
devuelvas el fichero desde una copia, o vuelvas a crear el
superadmin con `arx account init`, de lo que se avisa como crítico por todos los canales. Arx guarda la versión
anterior a su lado (`accounts.json.bak`, desde la primera escritura) pero nunca la restaura solo, porque puede traer de
vuelta una cuenta que borraste o una clave que revocaste: el aviso crítico dice la fecha de la copia y qué cambiaría
respecto a las cuentas tal como Arx las escribió por última vez (cuentas que traería o que le faltan, claves
anteriores, otros roles), para que decidas con eso delante. Si la autoprotección ya
estaba encendida, crear el superadmin le entrega la palabra una vez para que tome las cuentas; si eso no pudo hacerse,
el primer `arx protect unlock` pide la palabra anterior una vez.

**Cuentas y autoprotección.** Las cuentas gobiernan todo lo que se hace con Arx: la terminal, Telegram, la consola,
`arx remote` y la autoprotección. Con la autoprotección encendida, root no puede parar Arx sin una cuenta, porque el
proceso de protección comprueba cada cuenta con lo que vio al arrancar.

#### Operadores de sistemas y ventanas de trabajo

Quien hace el trabajo diario de un servidor (cuentas, impresoras, escáneres, programas de gestión, instaladores) tiene
el rol **operator**: lee y abre su propia ventana de trabajo; nada más, diga lo que diga su registro. Lo crea un admin
con `sudo arx account invite ana --role operator`, y la persona lo completa con `sudo arx account enroll ana`.

```bash
sudo arx window open --reason "impresora de recepción" --for 2h --units cups.service   # su cuenta y su código
sudo arx window list                       # las ventanas abiertas ahora
sudo arx window close                      # solo endurece
sudo arx window review ab12cd34            # lo que propone y lo que se avisó al momento, numerado
sudo arx window accept ab12cd34 1,3        # por número (decide)
sudo arx window accept ab12cd34 --all 3f…  # todo lo propuesto de la lista exacta que viste (su testigo)
sudo arx window confirm ab12cd34           # es esa persona (decide)
```

La ventana es de la sesión que la abrió: su identidad de login y su sesión de auditoría, del núcleo. Otra sesión de la
misma cuenta, una tarea programada u otro servicio no están dentro. Un motivo, de 5 minutos a 8 horas, y un alcance
opcional de unidades, rutas y paquetes; Arx, sus cuentas y las puertas del servidor (sudoers, PAM, sshd, llaves,
passwd) nunca entran en un alcance. Se cierra al vencer, a mano, al abrir otra, al contener la cuenta y cuando Arx o el
servidor se reinician (para seguir, se abre otra). Se cierre como se cierre, su resumen se envía, y lo que la sesión hace
después se avisa como siempre.

Arx sigue vigilando como siempre, y nada de lo hecho en una ventana se acepta solo:

| Clase | Qué | Qué hace Arx |
|---|---|---|
| A · ataque | todo lo que Arx llama ataque, y todo tipo que no esté en esta tabla | lo de siempre, contener incluido |
| B · peligroso | un servicio que escucha fuera, persistencia nueva, un programa sin paquete que corre como root, set-uid o capacidades, sudoers, PAM, sshd o llaves, una cuenta de nivel Alto o Crítico, el cortafuegos, MAC o sysctl debilitados, un módulo del núcleo nuevo | se avisa al momento a quien lleva la seguridad; el trabajo sigue; queda abierto |
| C · trabajo | lo demás que hizo la sesión (dentro de su alcance, si lo tiene); una unidad que arranca, solo si la trajo un paquete | sin aviso suelto: un resumen al cerrar la ventana, como propuesta |
| D · no es suyo | lo que hizo otra sesión, lo que no se puede atribuir y lo que queda fuera de su alcance | lo de siempre |

A quien lleva la seguridad se le avisa al abrir una ventana (quién, para qué, hasta cuándo, el tamaño de su alcance),
con dos botones en Telegram: **Contener la cuenta** (con el código de quien lo pulsa) y **Cerrar la ventana** (la propia,
o la de otra persona con `decide`). Un
origen nunca visto para esa persona, una hora de la semana sin nada suyo en 30 días o un sitio del que no vino ninguna
de sus ventanas suben ese aviso; mientras nadie confirme que es esa persona (`arx window confirm`), lo que propone la
ventana también se avisa uno a uno. Al cerrar, el resumen dice cómo se cerró, lo que hizo su sesión por tipo (nunca
rutas, llaves ni direcciones), lo que propone, lo que se avisó al momento y qué avisos altos de ese rato fueron de esa
sesión y cuáles no. Lo que no se acepta sigue abierto. En Telegram, **Ver la lista** enseña hasta 30 cada vez y dice
cuántos hay; el botón para aceptar va debajo de cada parte y toma solo lo que esa parte propone.

### 7.13 `arx pause`: una pausa de mantenimiento con final

Para trabajar en el servidor (actualizar paquetes, cambiar configuraciones, reiniciar servicios) sin que Arx congele
lo que haces:

```bash
sudo arx pause 2h --reason "actualizar nginx"   # de 5 minutos a 4 horas
sudo arx pause                                  # ¿está Arx en pausa, hasta cuándo y quién la puso?
sudo arx resume                                 # terminarla ya
sudo arx confirm                                # lo que se pidió desde Telegram o la consola y te espera
sudo arx confirm <id>                           # confirmarlo con tu cuenta (o  --discard)
```

Durante la pausa, Arx:

- **sigue mirando** y lo apunta todo en el registro sellado, y sigue enviando su latido a sus testigos;
- **sigue conteniendo lo inequívoco**: una intrusión confirmada, un ransomware, una shell inversa, la fuerza bruta;
- **no actúa sobre lo que solo es nuevo o ambiguo** (se comporta como en modo observar), y el operador IA no decide
  pendientes;
- avisa por todos los canales cuando empieza y cuando termina.

Siempre tiene final: como mucho 4 horas, y después Arx vuelve solo al modo que tenía; nadie tiene que acordarse.
Empezar una pausa pide una cuenta con `maintain` (clave y código); terminarla antes solo endurece, así que no pide
nada. Desde Telegram: `/pausa 2h <código>` y `/reanudar`. `arx status` y el resumen diario muestran la pausa mientras
dura.

Una pausa no es lo mismo que parar Arx. Para pararlo de verdad (por ejemplo, para reiniciar en mantenimiento) están
`arx protect unlock` y la parada del servicio (sección 11.16).

### 7.14 Desplegar tus propios scripts con `--enforce`

Cuando un servicio ejecuta un script escrito hace unos minutos que ningún paquete instaló (tu aplicación en `/opt`, un
script en `/usr/local` o en `/srv`), Arx suspende ese proceso, lo deja sin red y te avisa. Tus despliegues van con tu
cuenta:

```bash
sudo arx protect unlock --minutes 15     # la ventana, con tu cuenta (maintain: clave y código)
sudo cp miapp.py /opt/miapp/miapp.py     # la versión nueva, desde esta misma sesión
sudo systemctl restart miapp             # se ejecuta, y Arx no lo para
sudo arx protect lock                    # cierra la ventana al terminar (o deja que caduque)
```

- Lo que escribes **desde la sesión que abrió la ventana, mientras está abierta**, en las carpetas donde tus servicios
  tienen sus scripts, cuenta como tuyo: la carpeta de cada programa y script que una unidad tuya nombra en sus líneas
  `Exec…`, su `WorkingDirectory`, y `/usr/local/bin` y `/usr/local/sbin`. El servicio que lo ejecuta sigue en marcha, y
  el registro de incidentes apunta quién lo escribió y cuándo (`script_authorized`).
- Quién escribió cada fichero lo dice el núcleo, en el momento de abrirlo: con la ventana abierta, el gate de Arx
  retiene un instante cada apertura en esas carpetas y lee el inicio de sesión y la sesión del proceso que abre el
  fichero para escribir. Cuando ese proceso lo cierra, el gate guarda el fichero y su contenido. Quién abrió la ventana,
  y desde qué sesión, también lo guarda el gate. Las dos cosas tienen que coincidir.
- Tu sesión escribe el fichero entero: una copia (`cp`, `install`), una redirección (`>`) o un temporal renombrado
  encima (`rsync`, `sed -i`), que cuenta igual porque el fichero renombrado es el que escribió tu sesión. Añadir al
  final de un fichero o hacerle `touch` no lo hace tuyo.
- Cuando el servicio ejecuta el script, Arx comprueba que es el mismo fichero, con el mismo contenido, y que nadie más
  ha escrito en él desde entonces. Un fichero escrito desde otra sesión, con la ventana ya cerrada, o cambiado después
  por otro se para como siempre.
- Si Arx paró tu despliegue, el aviso lo dice en una línea: `sudo arx accept <id>` con tu cuenta le devuelve el
  servicio, y desde entonces ese servicio puede ejecutar scripts así.

### 7.15 `arx custody`: ficheros con los que se trabaja y que no se sacan (desde 0.1.3)

Una carpeta **en custodia** solo se abre dentro de una sala de Arx, también para root. Cada persona trabaja en ella con
su propio usuario, en una terminal normal; para sacar un fichero tienen que firmar otras dos personas.

```bash
sudo arx custody add /srv/nominas                       # poner una carpeta (o un fichero) en custodia
sudo arx custody work                                   # abrir una sala para trabajar en ella
sudo arx custody release /srv/nominas/mayo.csv --reason "para el auditor"
sudo arx custody approve <id>                           # firma otra persona (o: deny <id>)
sudo arx custody status                                 # qué hay en custodia, salas, peticiones y quién puede firmar
sudo arx custody log                                    # qué se ha hecho con ello
```

**Ponerla en custodia.** Hace falta una cuenta con `configure` y su segundo factor. `--roles` y `--accounts` dicen quién
puede trabajar en ella (por defecto, los roles que tienen dos personas por encima para firmar). Arx comprueba antes que:

- la autoprotección está encendida y el núcleo tiene lo que la custodia necesita; si falta algo, dice qué;
- hay al menos dos personas que pueden firmar lo que pidan los roles que trabajan ahí; si no, dice cómo nombrarlas;
- ningún proceso tiene la carpeta abierta y ningún fichero suyo tiene otro nombre (un enlace duro) fuera. Los enumera.

Desde ese momento el núcleo se niega a abrir esos ficheros fuera de una sala, con «Operación no permitida». Los nombres y
los tamaños se pueden seguir listando. Tras un reinicio, el gate los cierra antes de decir que está listo. Tenlos en un
disco cifrado: `arx doctor` lo comprueba.

**Quién firma.** Dos cuentas distintas por encima de quien pide, cada una con su segundo factor y desde su propia sesión:

| Quién pide | Quién puede firmar |
|---|---|
| operador, subadmin | admins, el superadmin y custodios |
| admin | el superadmin y custodios |
| superadmin | custodios |

Un **custodio** es una cuenta con una marca que solo le deja firmar lo que sale de la custodia. La pone el
superadmin y nadie más:

```bash
sudo arx account custodian ana on
```

Una cuenta firma cuando lleva 72 horas sin cambios en su rol, su marca ni sus factores, incluida una recuperación. Cada
uno de esos cambios se avisa por los canales. Nombra a los custodios antes de necesitarlos.

**La sala.** `arx custody work` abre una terminal con tu usuario. En ella la carpeta se lee y se escribe como siempre, el
resto del sistema es de solo lectura, no hay red, y `/tmp` está vacío y desaparece al cerrar la sala (`exit`). Si se corta
tu sesión SSH, la sala se cierra. Arx cuenta cuánto enseñan tus terminales: 1 MiB por hora y 4 MiB al día por persona. Al
80 % te avisa; al 100 % la terminal espera hasta la hora siguiente y lo que estabas haciendo continúa.
`arx custody budget --hour N --day N` lo cambia, en MiB; subirlo pide dos firmas. El registro guarda qué programas
corrieron, qué ficheros se abrieron y cuántos bytes se enseñaron, nunca el texto de la pantalla.

**Sacar un fichero.** `release` fija el contenido de ese momento (su sha256) y se lo enseña a quien firma, con el nombre,
el tamaño, quién lo pide y el motivo. Con dos firmas en 30 minutos queda una copia en memoria que solo puede leer tu
usuario, durante 15 minutos; la orden dice dónde. Hasta 256 MiB cada vez, y como mucho la mitad de la memoria libre en `/run`. La petición, cada firma y la entrega van al
registro y a tus canales. La firma se da en la terminal del servidor; el chat solo avisa.

**Los servicios que la necesitan.** Una aplicación o tu copia de seguridad leen una carpeta en custodia cuando se declaran,
con dos firmas:

```bash
sudo arx custody reader add backup.service /srv/nominas
sudo arx custody reader remove backup.service /srv/nominas
```

Leen desde que arrancan: Arx añade a cada uno un fichero de systemd (`90-arx-custody.conf`) y lo quita cuando deja de
estar declarado. Solo pueden leer, y solo mientras su unidad sea la que se firmó: si cambia su definición, dejan de leer hasta que se firme
otra vez.

**Terminarla, y lo que afloja.** `arx custody remove RUTA` pide dos firmas; después los ficheros se abren como antes.
Mientras haya algo en custodia, `arx protect off`, `arx gate off`, quitar Arx, instalar una versión anterior y abrir una
ventana de cambios (`arx protect unlock`, `arx protect modules unlock`, `arx protect limits`) también piden dos: la orden dice el número de la petición, dos personas la firman con `arx custody approve` y quien la pidió
repite la orden en 15 minutos. Actualizar a una versión nueva no pide nada más. Sin nada en custodia, ninguna de esas
órdenes cambia.

**Sistemas de ficheros.** ext4, XFS, F2FS, tmpfs y btrfs. En btrfs, la carpeta también queda cerrada en sus instantáneas, y
los subvolúmenes que tiene dentro van con ella. Un subvolumen que contiene una carpeta en custodia se puede renombrar donde
está; para moverlo, borrarlo o restaurar el sistema desde una instantánea, saca antes la carpeta. Las órdenes que leen las
tablas de todo el disco (`btrfs subvolume list`, `btrfs scrub`, `btrfs send`) se usan desde un servicio que sea lector de
todas las carpetas en custodia de ese disco; para Snapper, ese servicio es `snapperd.service`. Los detalles están en
[custody.md](custody.md#on-btrfs).

El disco donde están los ficheros, la swap y la memoria del núcleo solo los leen en crudo los programas que ya lo hacían en
este servidor cuando entró la primera carpeta. Uno nuevo se acepta dentro de una ventana de cambios.

La custodia no caduca. Si el gate se para, los ficheros siguen cerrados y no se abre ninguna sala hasta que vuelva. Si el
superadmin pierde sus factores, `arx account recover` funciona como siempre, y la cuenta vuelve a firmar a las 72
horas.

Arx cumple la misma regla: no copia, no analiza ni manda al modelo lo que está en custodia. Haz tu propia copia con un
servicio declarado.

## 8. Cuando llega una alerta

Cada alerta lleva el id de un hallazgo. La guía completa está en [docs/runbook.md](runbook.md). En
resumen:

1. **Primero, guarda la evidencia:** `sudo arx forensics`.
2. **Mira la historia completa:** `sudo arx explain <id>`.
3. **Decide:**

| La alerta dice | Arx ya | Tú decides |
|---|---|---|
| Un programa, puerto o servicio nuevo que no puede probar su procedencia | Lo confinó o bloqueó el puerto; sigue funcionando | Es tuyo: `sudo arx accept <id>`. No es tuyo: páralo y elimínalo |
| Un puerto que publica un contenedor de Docker (medio) | Nada: un despliegue no se bloquea | Despliegue esperado: nada que hacer, o `arx accept <id>` |
| Arrancó una imagen de contenedor nueva (info) | Aprendió lo que esa imagen ejecuta en sus primeros 15 minutos | Nada que hacer |
| Un contenedor «ejecutó un programa que no venía en su imagen» (alto) | Guardó una copia y suspendió ese proceso; el contenedor sigue | Trata el contenedor como comprometido: reconstrúyelo desde su imagen. Si tu imagen lo hace a propósito: `sudo arx accept <id>` |
| Lo mismo, crítico (desde `/tmp`, o un minero conocido) | Congeló el contenedor entero, como `docker pause` (en Kubernetes: suspendió el proceso y cortó la red del contenedor) | Reconstrúyelo desde su imagen; `sudo arx undo <id>` lo descongela si antes lo necesitas en marcha |
| Lo mismo, lanzado desde fuera con `docker exec` o `kubectl exec` (info) | Lo registró: es un administrador | Nada que hacer, si fuiste tú |
| Un oyente que «escuchó y cerró antes del barrido» | Informó de quién lo abrió (por el registro del bind en el núcleo, aunque viviera un milisegundo); con `--enforce` bloquea el puerto si no era un servicio de un paquete | Así se esconde una bind shell: averigua qué lo abrió |
| Una actualización «no es de fiar» (crítico), o un paquete «se acaba de actualizar» (medio) | Mantuvo el servicio en marcha sin red de salida mientras comprueba la actualización | Legítima: espera a la comprobación, o `sudo arx accept <id>`. Si no, vuelve a la versión anterior |
| Un servicio «intentó llegar a … fuera de su comportamiento habitual» | Cortó esa conexión | Destino nuevo legítimo: `sudo arx accept <id>` |
| Un servicio «lanzó …, que nunca lanzó mientras Arx lo observaba» | Aisló ese proceso sin red | Esperado: `sudo arx accept <id>` |
| sshd «antes de autenticar a nadie, ejecutó …» | Congeló y aisló ese proceso | Trátalo como un compromiso. Solo si configuraste ese comando: `sudo arx accept <id>` |
| Un servidor web o una base de datos «lanzó una shell» | Congeló ese proceso | Busca una webshell, y después `sudo arx accept <id>` |
| «Ransomware parado antes de tocar un byte: … intentó abrir un fichero cebo para escribir» (crítico) | El núcleo esperó a Arx: negó la apertura, paró el proceso al momento y después lo congeló con lo que lanzó, también sin `--enforce`. Tus ficheros no se tocaron | No es tuyo: trata el servidor como comprometido y busca por dónde entró (`arx explain <id>`). Si fuiste tú escribiendo en un fichero oculto `.!…`: `sudo arx undo <id>` |
| «Cifrado masivo de datos» (crítico): un proceso destruyó documentos (un fichero cuyo nombre promete un formato, `.pdf`, `.docx`, `.jpg`…, que ya no empieza como ese formato y parece cifrado: dos en 10 segundos, o uno después de abrir un cebo), o reescribió decenas de ficheros en varias carpetas de datos y lo que escribió parece cifrado (carpetas de datos: /home, /srv, /var/www, /data, /mnt, /media, las compartidas de Samba, las exportaciones NFS y las raíces web; añade las tuyas en `ransomware.roots`) | Lo congeló al momento, también sin `--enforce` (y lo que lanzó; su scope, congelado y sin red): lo que no alcanzó sigue intacto. Excepción: si el proceso que cerró los ficheros no es su dueño ni tiene ninguno abierto (un demonio que recibió descriptores que le pasó otro proceso, y el núcleo lo da por quien escribió), Arx no lo congela solo y pide tu autorización; journald, D-Bus, sshd y los demás demonios críticos nunca se congelan | No es tuyo: trata el servidor como comprometido y recupera de tu copia lo cifrado. Tu copia de seguridad cifrando su repositorio (restic, borg): `sudo arx undo <id>` la deja seguir, y el botón «Es normal» (o `arx accept <id>`) le enseña a Arx esa herramienta |
| «… envió N MB en los últimos 10 min; a esta hora nunca envió más de …» (alto) | Un servicio que atiende la red: limitó su salida a 1 MB/s durante una hora (sigue funcionando, despacio). Los demás (una copia, un temporizador): solo el aviso | Un volcado de tu base de datos o de ficheros saliendo: averigua qué envió y adónde. Una transferencia grande legítima: `sudo arx undo <id>` y «Es normal» |
| «… entró en HTTP/FTP/SMB/PG desde un sitio nuevo» (medio): una cuenta conocida, desde una red que nunca usó para ese servicio | Lo registró y avisó (las redes se aprenden mientras madura la base) | Un viaje o una oficina nueva: «Es normal» o `arx accept <id>`. Si no, cambia esa contraseña |
| «… entró justo después de N intentos fallidos desde allí» (crítico): una contraseña adivinada | Bloqueó esa IP (temporal) y avisó | Cambia esa contraseña ya y revisa qué hizo la cuenta; PostgreSQL necesita `log_connections = on` para vigilarse |
| «N fallos de autenticación desde IP» (alto): una ráfaga, 6 o más en 10 minutos | Bloqueó esa IP (1 h la primera vez; más cada vez que vuelve: 6 h, 24 h, 7 días), también sin `--enforce` | Nada, salvo que sea tuya: `sudo arx unblock <ip>` |
| «Fuerza bruta lenta desde IP: N credenciales rechazadas en M conexiones a lo largo de H h» (alto): un atacante que reparte sus intentos: 20 credenciales rechazadas, 8 conexiones que acabaron sin entrar o 4 nombres de cuenta que no existen aquí, en 24 horas (desde 0.1.1.1); también sin `--enforce` | Bloqueó esa IP 6 h la primera vez (una hora acabaría antes de su siguiente intento), después 24 h y 7 días. Desde una dirección por la que alguien que este servidor conoce entra (la base sellada, o un acceso con llave): solo aviso, sin bloqueo. Las llaves que una conexión probó antes de entrar nunca cuentan | Un script tuyo con una contraseña vieja, o el equipo tomado de un compañero: arréglalo allí (`sudo arx unblock <ip>` levanta el bloqueo ya). Un atacante: nada que hacer |
| Acceso desde un origen desconocido | Lo anotó y empezó la historia de esa cuenta; cerró la cuenta si lo que hizo después confirmó una intrusión, o con tu decisión o la del operador (nunca root ni la última cuenta de administración) | `sudo arx unlock <cuenta>` solo cuando sepas que era legítimo. Para root o la última cuenta de administración: `sudo arx authorize <id>` bloquea ese origen y cierra esa sesión |
| Una tarea de cron plantada, un bit SUID, una segunda cuenta root, un fichero crítico cambiado (un bit SUID o SGID se ve en el momento en que se pone, aunque el fichero se borre enseguida) | Avisó y pidió tu decisión | `sudo arx authorize <id>`, o `sudo arx accept <id>` si fuiste tú |
| Un intento denegado de abrir un fichero sensible | Avisó (desde auditd), con usuario, programa y proceso | Averigua por qué lo intentó ese servicio |
| Se leyó, cambió o borró un señuelo | Alerta alta, con el programa si auditd lo vio | Trátalo como un intruso |
| Se usó un canario fuera de este servidor (eco externo) | Alerta crítica con su historia (desde este servidor: alta, o baja justo tras una lectura local; por DNS: alta; desde un origen de tu confianza: media) | Cambia las credenciales reales de esa cuenta, averigua cómo salió el fichero, `sudo arx canaries rotate` |
| «Arx está perdiendo eventos» (alto) | Nombró a quién inundaba el servidor; con `--enforce`, frenó ese origen al 20 % de un núcleo durante 30 minutos | Una inundación puede esconder un programa: mira qué estaba haciendo ese origen |
| «Servidor saturado» (medio) | Nombró a quién usa la CPU, el disco o la memoria | Suele ser un trabajo pesado; comprueba que es esperado |
| Se repusieron las reglas de auditoría de Arx (medio o alto) | Las repuso | Un reinicio de auditd las borra (medio); que alguien las vacíe es alto |
| «Se apagó la auditoría del núcleo (auditctl -e 0)» (alto) | La volvió a encender | Si no fuiste tú, alguien con root intenta dejar ciego al servidor |
| «La cadena del cortafuegos … se vació / pasó de política drop a accept / reglas de drop quitadas» (alto o medio), con el programa que lo hizo | Avisó: volver a poner las reglas lo decides tú | Si no fuiste tú: repón tus reglas (`iptables-restore`, `nft -f`, `ufw enable`, `firewall-cmd --reload`) y busca qué abrió el intruso |
| «`kernel.randomize_va_space` (u otra protección del núcleo) cambió a …» (alto; crítico si `core_pattern` o `modprobe` ejecutan ahora un programa de ningún paquete) | Avisó, con el `sysctl -w` que lo deja como estaba. Una protección que se endurece después del aprendizaje pasa a ser lo normal | Déjalo como estaba con esa orden; si fuiste tú, `sudo arx accept <id>` |
| «/var/log/… se borró / se vació (sin rotación)» (alto) | Avisó | Alguien está borrando huellas: guarda la evidencia (`arx forensics`) antes que nada |
| «Se borró el diario del sistema …» o «se borraron de golpe N de M ficheros archivados del diario …» (alto) | Avisó. La rotación de journald y su poda de los más viejos, no | Lo mismo: primero guarda la evidencia |
| «journald ya no guarda los registros en disco (Storage=none)» (alto) | Avisó: un reinicio borraría el diario | Vuelve a poner `Storage=` (o quita el drop-in que lo cambió); si fuiste tú, `sudo arx accept <id>` |
| «… pasó de la cuenta X a root sin ninguna razón del sistema» (crítico) (desde 0.1.2) | Congeló ese proceso en el instante en que el núcleo avisó del cambio (menos de un milisegundo), lo que lanzó y su scope, también sin `--enforce`; la historia de la cuenta lo cuenta como de X (no pasa a ser «de root»), así que con una señal más X queda contenida | Un exploit local: trata el servidor como comprometido (`arx explain <id>`). `sudo arx undo <id>` lo suelta |
| «… pidió hacerse root con setuid()…» o «… tomó el grupo shadow/disk/docker…» (crítico) (desde 0.1.2) | El núcleo lo negó (a un servicio o a una sesión que no administra) y Arx paró el proceso. Un programa cuya capacidad de fichero se aprendió en la base (el `selinux_child` de SSSD) pasa y solo se apunta | Un programa con una capacidad que no debería tener (`getcap -r /`): quítasela con `setcap -r` |
| «… lanzó sudo con --chroot (-R) sin administrar» (crítico) (desde 0.1.2) | Congeló ese sudo y lo que lanzó | El exploit de CVE-2025-32463: actualiza sudo a 1.9.17p1 o posterior |
| «… no es el programa que se comprobó: el contenido que ejecuta el núcleo cambió…» (crítico), y «la cuenta … ejecutó …, y su contenido no es el comprobado» (crítico) (desde 0.1.2) | Para el proceso de la cuenta que lo ejecutó y lo congela con lo que lanzó (root y quien administra reciben el aviso y no se les para), y saca el fichero de la memoria: el aviso dice si el núcleo ya lee otra vez el del disco. En modo `prevent`, mientras no case, el gate se lo niega a todas las cuentas, root incluida | Actualiza el núcleo y reinicia, y compara el programa con su paquete (`dpkg -V`, `rpm -V`; reinstálalo si no casa). Si el aviso dice qué procesos lo mantienen en memoria, termínalos y vuelve a correr. `sudo arx undo <id>` suelta el proceso. Quien lo ejecutó puede no ser quien lo cambió |
| «… dio root a una cuenta y es un programa set-uid que no instaló ningún paquete …» (alto) (desde 0.1.2) | Avisó, sin parar nada: un set-uid de root fuera de las carpetas del sistema (Oracle `oradism`, SAP `saposcol`, PBS `pbs_iff`) que solo root puede cambiar pasa y se comprueba contra su paquete | Si es tuyo: `sudo arx accept <id>`. Si no lo instalaste, alguien con root plantó una puerta trasera |
| «… abrió la memoria de sshd/sudo/ssh-agent…» o «… se enganchó a …» (crítico desde un servicio cuyo programa no es de ningún paquete o corre desde un sitio temporal; alto desde un servicio de paquete o una sesión que no administra; informativo desde la sesión de un administrador; medio desde una cuenta aún sin comprobar) (desde 0.1.2) | Crítico: suspendió al lector (o lo terminó, si dejó parada a su víctima: sshd sigue atendiendo). Alto (un EDR, KernelCare, CRIU): solo aviso. El núcleo solo lo niega con `kernel.strict: true` | Alguien robando contraseñas o llaves de la memoria: busca cómo consiguió root. Una herramienta tuya: `sudo arx accept <id>` |
| «… se conectó al agente de SSH de …» (alto; crítico desde un servicio cuyo programa no es de ningún paquete o corre desde un sitio temporal; informativo desde la sesión de un administrador) (desde 0.1.2) | Se apunta; se para si fue un servicio cuyo programa no es de ningún paquete o corre desde /tmp o /dev/shm. Con `kernel.strict: true` el núcleo lo niega a una sesión que no administra | Alguien usó un agente reenviado para llegar a tus otros servidores: revisa dónde se confía en esas llaves |
| «… intentó ejecutar un programa que solo existe en memoria…», «… con el cargador… sin execve…» o «… abrió su propia memoria para escribir…» (crítico desde un servicio o una sesión que no administra; informativo desde la sesión de un administrador) (desde 0.1.2) | Lo niega el núcleo y el proceso queda parado; el fichero de memoria que aún tenía se guarda como evidencia | Un programa que nunca tocó el disco: busca cómo entró el intruso |
| «… un programa set-uid de root que corre para el uid … intentó cargar código…» o «… tiene una credencial de root que nunca obtuvo…» (crítico) (desde 0.1.2) | Lo niega el núcleo; el proceso queda parado (nunca sshd, systemd ni journald) y congelado con lo que lanzó | Una escalada de privilegios en marcha (PwnKit, Looney Tunables, `sudo --chroot`, DirtyCred): parchea y da la cuenta por comprometida |
| «… pidió la memoria del núcleo por /proc/kcore», «… memoria del núcleo desde un programa BPF…» o «… abrió … de swap para leer» (crítico desde una sesión que no administra; alto o crítico desde un servicio; informativo desde la sesión de un administrador, medio si se negó por falta de ventana) (desde 0.1.2) | Se niega como en la sección 10.7, y se para si se negó (la sesión de un administrador, nunca) | Alguien con root leyendo los secretos de todos los procesos: busca cómo consiguió root. Una herramienta tuya: `sudo arx accept <id>`; en tu sesión, con la autoprotección puesta: `sudo arx protect modules unlock --minutes 10` y repítelo |
| «… abrió para escribir un disco montado», «… cambió las particiones de un disco montado con BLKPG» o «… abrió para escribir el dispositivo de paso directo de un disco montado» (alto; crítico desde un servicio cuyo programa no es de ningún paquete o corre desde un sitio temporal; bajo para las herramientas de discos y las transacciones de paquetes) (desde 0.1.2) | Se apunta; se para si fue un servicio cuyo programa no es de ningún paquete o corre desde un sitio temporal. Con `kernel.strict: true` el núcleo lo niega antes del primer byte a una sesión que no administra | Un borrador: guarda la evidencia y reconstruye. grub-install desde una actualización o un administrador ampliando un disco: nada parado |
| «… borró N ficheros en M directorios en 20 s escribiendo poco o nada» o «… machacó ficheros del sistema con datos al azar o ceros, o los vació» (crítico; alto desde root o un servicio; medio desde una cuenta aún sin comprobar; informativo desde la sesión de un administrador) (desde 0.1.2) | Crítico: lo congeló, con lo que lanzó y su scope, también sin `--enforce`. Eso es una sesión que no administra, o root o un servicio cuando algo más lo respalda: un cebo tocado, un programa desde /tmp, /dev/shm o que cualquiera puede cambiar, o ficheros del sistema destruidos a la vez (un programa de ningún paquete solo cuenta en la sesión de una cuenta normal: restic o rclone lanzados por root, no). Root o un servicio solos (rsnapshot, `doveadm expunge`, la purga de Puppet): solo aviso. Se cuenta por proceso y también por sesión, persona y cuenta (`xargs -n39 rm` no se escapa). Borrar tu propio proyecto con `rm -rf` no cuenta, ni las carpetas compartidas (Samba, NFS, escribibles por el grupo), ni los objetos de git bajo /etc (etckeeper), las llaves de LUKS o las credenciales de systemd | Un borrador: recupera de la copia. Una herramienta de copias podando su repositorio: `sudo arx accept <id>` (acepta ese programa en esa carpeta, nunca `rm` o `find` en general) |
| «… paró o desactivó N servicios en un minuto» (alto) (desde 0.1.2) | Avisó, con el script que lo hizo (un patrón como `'*.service'` cuenta lo que alcanza; `isolate rescue.target` o `emergency` cuentan como pararlo todo; pasar por `service`, `xargs` o `bash -c` no lo excusa) | Si no fuiste tú: así se prepara el malware para borrar o cifrar |
| «… puso a mano las fechas de … (touch -r/-d)» (medio), o «sus fechas son falsas» añadido a otra alerta (un nivel más, como mucho alto) cuando se vio touch sobre ese mismo fichero (desde 0.1.2) | Avisó. Un fichero nuevo que solo está modificado antes de crearse (copiado con `tar`, `rsync -a`, `cp -p`) lleva una línea de texto, nada más | Un fichero plantado escondiéndose entre sus vecinos: mira qué más hizo esa cuenta |
| «hay algo montado sobre /proc/N» (crítico) o «/proc esconde ahora los procesos de las demás cuentas» (alto) (desde 0.1.2) | Avisó | Guarda la evidencia y desmóntalo (`umount`): alguien con root está escondiendo un proceso |
| «un programa BPF … desde una sesión de X, que no administra» (crítico si se negó) (desde 0.1.2) | El núcleo lo negó; lo que llama el programa se mira al momento | Un rootkit eBPF instalándose: trata el servidor como comprometido |
| «… ejecuciones de programas que dan root o parte de sus poderes siguieron antes de que Arx pudiera compararlos…» (medio) (desde 0.1.2) | Los comparó igual mientras corrían; el aviso dice cuántas y de qué cuentas | Mira qué está usando el disco o el procesador. Si se repite, lo dice `arx doctor` |
| «Arx negó … ejecuciones de programas que dan root o parte de sus poderes: la cuenta pidió más…» (medio) (desde 0.1.2) | Negó esas ejecuciones; los procesos de la cuenta siguen corriendo | Mira qué ejecuta esa cuenta: nada normal lanza `sudo` o `su` tan deprisa |
| «… ya no es lo que instaló su paquete» (crítico) (desde 0.1.2) | Avisó (comprueba cada hora ~50 programas y bibliotecas críticos contra su paquete) | Reinstala ese paquete desde tu distribución y trata el servidor como comprometido |
| «el núcleo impidió a … cargar un núcleo para kexec desde … sin una ventana abierta» (crítico), o «… cargar un núcleo de volcado (kdump) …» (alto) (desde 0.1.2) | El núcleo lo negó. Con kdump, el aviso dice si sigue habiendo uno de volcado cargado | Si no fuiste tú: alguien con root intentó cambiar el núcleo, trata el servidor como comprometido. Si fuiste tú, o una actualización que reinició kdump: `sudo arx protect modules unlock --minutes 10` desde esa misma sesión y repítelo; si el aviso dice que cambió la configuración o el initramfs de kdump y es tuyo, añade `--kdump` |
| «…, que arranca este servidor, cambió sin una actualización de paquetes y sin que nadie lo rehiciera: …» (crítico si hay código que no es de nadie o un fichero distinto del que trajo su paquete, alto si es otro código, medio si son datos; un nivel menos si Arx no estaba en marcha en ese momento), «… tiene ficheros que no son los de sus paquetes: …» (alto) o «… se rehízo … y trae algo nuevo: …» (alto si un fichero no es el que trajo su paquete, medio en lo demás) (desde 0.1.3) | Solo avisa, y antes de que reinicies. Arx abrió esa imagen (el initrd, el núcleo, GRUB o un fichero de la partición EFI) y comparó lo que lleva dentro con tus paquetes; el aviso dice los ficheros y la orden que la rehace desde tus paquetes | Si es tuyo (un gancho que escribiste, un módulo que compilaste, una herramienta que se añade al initrd): `arx accept <id>`. Si no: no reinicies; ejecuta la orden que da el aviso, mira quién cambió el fichero con `arx explain <id>` y trata el servidor como comprometido. Una actualización del núcleo, o `update-initramfs`, `dracut` o `update-grub` con tus propios ganchos, no da ningún aviso |
| «el núcleo frenó a … cuando intentó leer el swap» (medio), o «… leer la memoria del núcleo…», «… preparar otro núcleo con kexec», «… cargar un módulo del núcleo sin una firma que este núcleo acepte» (alto) (desde 0.1.2) | El núcleo lo negó, también si fue mientras se reiniciaba el gate de Arx | Si no fuiste tú: alguien con root iba a por la memoria o el núcleo; busca cómo consiguió root. Un programa de copias: deja fuera el fichero de swap, o `sudo arx accept <id>`. Un controlador compilado aquí: `sudo arx protect modules unlock --minutes 10` y cárgalo; Arx lo deja para este servidor |
| «el núcleo frenó a … cuando intentó cargar un programa de BPF que puede leer la memoria del núcleo», o «… poner una sonda (kprobe o uprobe)…» (medio en una sesión, alto en un servicio o un contenedor) (desde 0.1.2) | El núcleo lo negó: nadie lo cargaba aquí al activar la autoprotección (sección 11.16) | Un agente de observación o de seguridad que acabas de poner: `sudo arx accept <id>`, o `sudo arx protect modules unlock --minutes 10` y arráncalo. En tu sesión (bpftrace, bcc): la misma ventana. Si no sabes qué es: alguien con root quería leer la memoria del núcleo |
| «un programa BPF decide o cambia lo que contesta el núcleo: …» (alto si contesta una comprobación de seguridad o una llamada al sistema, medio en otra función) (desde 0.1.3) | Solo se avisa. Lo que carga systemd, un paquete del sistema o un contenedor que aceptaste se reconoce, y lo que ya está mientras Arx aprende se apunta como normal | Un sensor de seguridad tuyo (Tetragon, KubeArmor, un agente): `sudo arx accept <id>`. Si no, `bpftool prog show id N` lo enseña, y mira quién arrancó el programa que lo cargó |
| «algo nuevo mira funciones del núcleo o de Arx: …» (medio en una función de seguridad, una llamada al sistema o un fichero desde el que se ejecuta Arx; bajo en lo demás; un grado menos desde la sesión de una persona) (desde 0.1.3) | Solo avisa, una vez por dueño. Reconoce lo que carga un paquete del sistema, y lo que ya está mientras Arx aprende se apunta como normal | perf, bpftrace, SystemTap y los agentes de monitorización lo hacen a diario: si es tuyo, `sudo arx accept <id>`. Si no, `bpftool link show` y `/sys/kernel/tracing/kprobe_events` enseñan quién la puso |
| «… abrió un disco entero en crudo» (medio) o «el núcleo frenó a … cuando intentó abrir un disco entero en crudo» (medio en una sesión, alto en un servicio o un contenedor) (desde 0.1.2) | En la primera semana de autoprotección, avisó; después, el núcleo lo niega (sección 11.16) | Un agente de copias por bloques: `sudo arx accept <id>`. Tú, con `dd` o `debugfs`: `sudo arx protect modules unlock --minutes 10` y repítelo. Si no sabes qué es: alguien con root quería leer o cambiar ficheros sin abrirlos |
| «… tiene … abierto desde antes; abrirlo ahora espera a una ventana» (medio; alto en la sesión de quien no administra; crítico si es la memoria de un proceso de Arx) (desde 0.1.2) | Avisó, una vez por cada programa y fichero; `sudo arx protect status` los enseña | Si es tuyo, no hay que hacer nada. Si no, termina ese programa o reinicia su servicio: al volver a abrirlo, pide la ventana. Si lo abrió systemd para una unidad, el aviso dice cuál |
| «kernel.ftrace_enabled estaba en 0: Arx lo volvió a poner en 1» (alto), o «… está en 0 y Arx no pudo ponerlo en 1» (crítico); también con net.core.bpf_jit_enable (desde 0.1.2) | Lo puso en 1. Si no pudo, el gate sigue con fanotify y el aviso trae la orden | El aviso dice qué lo pone así al arrancar, un fichero de sysctl o la línea del núcleo: quítalo de ahí. Si no es ninguno, mira quién lo cambió (`sudo journalctl`) |
| «el núcleo frenó a … cuando intentó cambiar kernel.ftrace_enabled» (crítico), «… abrir … para escribir» o «… darle a kernel.sysrq funciones que no tenía en este servidor» (alto) (desde 0.1.2) | El núcleo lo negó | Un programa tuyo que ajusta el núcleo (tuned, un script de arranque): quítale ese ajuste. Para kernel.sysrq, `sudo arx protect unlock`, cámbialo, y Arx guarda el valor nuevo |
| «el núcleo frenó a … cuando intentó seguir con perf a un proceso de Arx» (crítico), «… cambiar los límites (o la prioridad) de un proceso de Arx», «… escribir en /proc/sysrq-trigger» (alto) (desde 0.1.2) | El núcleo lo negó | Si fuiste tú: antes, `sudo arx protect unlock`; los topes de Arx, con `sudo arx protect limits`. Si no, alguien con root va a por Arx: busca cómo lo consiguió |
| «el gate de Arx acabó por la señal …, fuera de una parada pedida a systemd» (crítico) (desde 0.1.2) | systemd lo arrancó otra vez; el aviso dice quién la mandó, si se sabe, y lo que el núcleo impidió contra Arx justo antes | Mira quién tenía root entonces y `journalctl -u arx-gate` |
| «… descargó el núcleo de volcado (kdump) desde …» o «se descargó el núcleo de volcado (kdump)» (alto; info con una ventana abierta) (desde 0.1.2) | Avisó, con quién lo descargó | Si no fuiste tú: alguien con root quitó lo que guarda el volcado de un fallo. Si fuiste tú, vuelve a cargarlo con la ventana abierta |
| «la ventana se cerró con un núcleo para kexec aún cargado» (medio si Arx lo descargó o pediste dejarlo; alto si no pudo) (desde 0.1.2) | Lo descargó, salvo que pidieras dejarlo | Para reiniciar con él, `sudo systemctl kexec` antes de que se cierre la ventana, o ábrela con `--keep-kexec` |
| «… hizo que el núcleo cargara X, que nunca se había cargado en este servidor» (alto si el núcleo en marcha tiene un fallo conocido en ese módulo; medio si es un protocolo poco usado; bajo lo que usan los contenedores y los túneles) (desde 0.1.2) | Avisó, con quién lo pidió, el programa y por qué vía (y a través de qué servicio, si lo pidió uno por una cuenta) | Alto: actualiza el núcleo y reinicia, y mientras tanto `sudo arx proposals`. Si es tuyo: `sudo arx accept <id>` |
| «… pidió el módulo X, que decidiste no cargar a demanda» (alto; bajo si fue root) (desde 0.1.2) | El módulo no se cargó | Si lo necesita algo tuyo: `sudo arx undo modblock:<nombre>`. Si no, mira esa cuenta |
| «… usa io_uring y no es de un paquete» (medio) (desde 0.1.2) | Avisó | Si es tuyo (una base de datos, un agente): `sudo arx accept <id>` |
| «… pidió al servicio de metadatos de la nube (169.254.169.254) las credenciales de nube de la máquina» (alto; solo datos de la instancia, o un administrador: medio) | Lo apuntó como un paso de robo de credenciales en la historia de esa cuenta; con un webshell o una reverse shell en la misma historia, la cuenta se contiene. Desde una unidad de servicio o cualquier otro principal de una cuenta de sistema (un SDK, un cron de WP-CLI) es un paso débil que necesita otro grave; desde una sesión nunca se aprende en silencio. Lo que lo usó mientras la base maduraba (agentes del proveedor, servicios, imágenes) es lo normal, aprendido por quién y qué: leer el id de la instancia no autoriza a pedir credenciales | Si no es tuyo: rota las credenciales de ese rol y busca cómo entró. Si es tuyo: `sudo arx accept <id>` |
| «Esta instancia contesta a peticiones de metadatos sin token de sesión (IMDSv1)» (medio) | Nada: es un ajuste de la instancia en la nube. Solo se dice si contesta AWS (`Server: EC2ws`): Hetzner, DigitalOcean, OpenStack o Linode contestan sin token por diseño | Exige IMDSv2 con la orden `aws ec2 modify-instance-metadata-options` del aviso |
| «… conecta con IP:puerto cada N s más o menos» (medio; alto si nadie resolvió esa IP por DNS, tiene mala reputación o las llamadas rotan entre varias IP a pelo) | Nada por sí solo: llamar a casa con regularidad es un paso de mando y control en la historia de esa cuenta. Un latido a una IP a pelo nunca se aprende en silencio, ni aprendiendo. Si el servidor participa en la red de Arx, un latido a una IP a pelo puede volverse un informe que corroboren otros hosts (nunca de un contenedor ni hacia una CDN). | Un agente tuyo: `sudo arx accept <id>` (acepta esa cuenta, ese destino, por su dominio si lo tiene, y ese puerto; no cualquier destino por ese puerto). Si no, busca el proceso (`arx explain <id>`) |
| «service X … conecta con … cada N s» o «service X se conecta con regularidad a N destinos» (medio; alto si nadie resolvió esa IP por DNS desde que arrancó el servicio, o si tiene mala reputación) (desde 0.1.2) | Nada por sí solo. Un servicio se mira así mientras su perfil de comportamiento aún no lo vigila (está en observación, vale por puertos o solo se observa); cuando el perfil lo vigila, un destino nuevo es cosa suya. Un aviso por servicio, con sus destinos; un proxy o un monitor que habla con muchos se dice una vez | Tuyo: `sudo arx accept <id>` (todos los destinos del aviso) |
| «… habla con … a todas horas en las últimas 24 h» (medio) (desde 0.1.2) | Solo avisa: no actúa ni cuenta en la historia de la cuenta. No hace falta un ritmo: se dice cuando además el destino es raro para quien habla con él (una dirección que nadie resolvió, un nombre que parece generado, mala reputación, o uno que estrenó cuando Arx ya había aprendido) | Una integración nueva, una cola o una réplica: `sudo arx accept <id>`. Si no, busca el proceso |
| «… vuelve a … cada N h más o menos, N veces en N días» (medio) (desde 0.1.3) | Solo avisa. Mira los diez últimos días, también a través de los reinicios: quien vuelve a un destino raro cada varias horas o una vez al día. Un trabajo a su hora no se dice solo porque su destino sea nuevo | La comprobación de actualizaciones de un programa tuyo: `sudo arx accept <id>`. Si no, busca el proceso |
| «Arx terminó de aprender y dio por normales N cosas que merecen un vistazo: …» (medio) (desde 0.1.2) | Solo la lista, una vez: siguen valiendo como normales | Las que sean tuyas (un equipo o un servidor configurado por su dirección): `sudo arx accept <id>`. Si no conoces alguna, mira qué la abre |
| «… ya hablaba con IP:puerto cuando Arx lo aprendió, y esa dirección está en la vacuna …» (alto) o «… tiene mala reputación» (medio) (desde 0.1.2) | Con una vacuna, la quita de lo que ese servicio puede hacer. Con mala reputación, solo avisa: una dirección compartida puede cargar con la de otros | Mira qué abre esa conexión en el servicio. Si es tuya: `sudo arx accept <id>` |
| «… quitó o cambió las reglas de nftables de Arx; el corte de los servicios vigilados (…) volvió en N ms» (alto; informativo si fue el servicio del firewall del host, tal como lo instaló su paquete) (desde 0.1.2) | Repone sus reglas en el momento, y dice lo que esos servicios tengan abierto fuera de lo suyo | Recargaste el firewall: nada que hacer. Si no fuiste tú, mira la sesión que nombra el aviso |
| «… arrancó sin el corte de sus conexiones de salida» (alto) (desde 0.1.2) | Pone el corte y dice lo que el servicio tenga abierto fuera de lo suyo | Mira en `systemctl status` por qué no se cargó su lista antes de arrancar |
| «… mandó N GB a … en las últimas 24 h; su día más alto era de …» (medio) (desde 0.1.2) | Solo avisa, cuando el envío deja de crecer (6 h como mucho), con su tamaño entero. Se compara por quién manda y adónde, en las últimas 24 horas, con su día más alto mientras Arx aprendía o con el tamaño que aceptaste; en la sesión de quien administra se dice a partir de 10 GB | La primera vez de una copia de seguridad nueva: `sudo arx accept <id>` da por normal un día de ese tamaño. Si no, mira qué está mandando esa cuenta o servicio |
| Lo mismo, de un contenedor con su propia red o de un túnel (desde 0.1.3) | Solo avisa. Cada contenedor cuenta por su imagen o su pod, según el cable por el que entra al host. Su primera semana se aprende | Como el anterior |
| «un túnel nuevo: … → …» o «el túnel … habla con una máquina nueva: …» (medio) (desde 0.1.3) | Solo avisa: WireGuard, IPsec, GRE, IPIP, VXLAN o un `tun`, en el host o en un contenedor. Dice con quién habla y qué programa lo lleva o qué servicio lo creó | Una VPN o un enlace tuyos: `sudo arx accept <id>`. Si no, mira quién lo creó y adónde va |
| «… ejecuta … (…), que da acceso a este servidor desde fuera sin abrir un puerto» (desde 0.1.3) | Solo avisa: Cloudflare Tunnel, el túnel de VS Code, tmate, ngrok, AnyDesk, RustDesk, TeamViewer, Tailscale, frp, chisel y otros, reconocidos por lo que es el programa, por a quién llama y por lo que hace, se llame como se llame su fichero. Instalado desde su paquete por quien administra: informativo, una vez, y desde entonces es lo normal. Medio si el programa no es de ningún paquete; alto desde la cuenta de un servicio, desde una carpeta temporal, con otro nombre o dentro de un contenedor hecho para otra cosa | Uno tuyo: `sudo arx accept <id>`. Si no, para el programa, y mira quién lo puso y qué hizo |
| «… tiene un socket que escribe sus propios paquetes (…), abierto por …» (medio) (desde 0.1.3) | Solo avisa, de un servicio, un contenedor o un trabajo programado que no lo tenía, y de un programa que una sesión dejó corriendo. Los servicios que llevan la red del servidor se reconocen por su paquete | Un monitor de red tuyo: `sudo arx accept <id>`. Si no, mira qué lo abrió |
| «hay un socket abierto que escribe sus propios paquetes (…) y ningún proceso lo enseña como suyo» (medio) (desde 0.1.3) | Solo avisa. Lo buscó varias veces antes de decirlo | Mira qué se instaló o arrancó hace poco y los procesos de root que no reconozcas |
| «sshd dejó entrar a … desde … con una llave que nada en este servidor autoriza» (crítico) (desde 0.1.3) | Solo avisa, en la siguiente pasada de la guardia. La llave se busca donde la busca ese sshd: los ficheros de la cuenta, `AuthorizedKeysCommand` y las autoridades de confianza (sección 10.8) | Cierra esa sesión, comprueba el paquete de sshd (`sudo arx doctor`, `dpkg -V openssh-server` o `rpm -V openssh-server`) y reinstálalo desde el repositorio |
| «se abrió una sesión de … dentro de sshd y sshd no anotó ningún acceso» (crítico) (desde 0.1.3) | Solo avisa. El núcleo vio empezar la sesión, y el registro del sistema, comprobado en ese momento con una línea del propio Arx, no tiene ningún acceso para ella | Mira quién está conectado (`who`, `ss -tnp`), cierra esa sesión y comprueba el paquete de sshd |
| «sshd aceptó para … una contraseña que no corresponde a la guardada» (crítico) (desde 0.1.3) | Solo avisa, con el nombre de los módulos PAM que no instaló ningún paquete. La biblioteca de contraseñas no dio en toda esa conexión el resultado que guarda `/etc/shadow`, y nada más en PAM puede aceptarla | Cierra esa sesión, compara `/etc/pam.d` y los módulos PAM con sus paquetes, y después cambia la contraseña de la cuenta |
| «… y … usan la misma dirección de red en …» o «… usa N direcciones de red» (medio) (desde 0.1.3) | Solo avisa, de contenedores en la misma red. Lo que manda una dirección repetida cuenta para la red entera | Una copia hecha a mano, o un contenedor con otros dentro: dale su dirección, o `sudo arx accept <id>`. Si no, mira cuál arrancó el último |
| «… abre más destinos de los que Arx anota por cuenta» (medio), o «se llegó al límite de lo que Arx anota de todo el servidor» (alto) (desde 0.1.2) | Avisa. Cada cuenta tiene su sitio en lo que anota el núcleo, y hay una reserva para quien abre poco, así que las demás conservan el suyo. De cada cuenta se aprende hasta cuánto abre, y se avisa cuando pasa del doble | Un proxy, un rastreador o un servidor de correo: `sudo arx accept <id>`. Si no, mira qué abre tantas conexiones |
| «La cuenta … preguntó por N nombres distintos bajo dominio en 5 min» (alto: nombres codificados o TXT/NULL; medio: casi todo NXDOMAIN) | Lo apuntó en la historia de esa cuenta. También se vigilan el resolutor local y el correo, solo por nombres codificados (un correo a x@<datos>.evil.com hace que el servidor de correo resuelva ese dominio); un túnel codificado o por TXT nunca se aprende en silencio | Busca qué corre con esa cuenta; una herramienta legítima: `sudo arx accept <id>` |
| «… habla con el resolutor DNS público … por el puerto 443/853» (medio, una vez al día) | Avisó: algo que no es un navegador ni un resolutor de un paquete esconde su DNS (curl o python3 también cuentan; un intérprete se acepta junto con su script) | Si es tuyo: `sudo arx accept <id>` |
| «La cuenta de servicio … abrió conexiones SSH a …» (alto), o «la cuenta … abrió SSH a N máquinas internas en 10 min» (medio) | Lo apuntó en la historia de esa cuenta | Un despliegue o una copia tuya: `sudo arx accept <id>`. Si no, trata esa cuenta como comprometida |
| «Herramienta de intruso: /usr/bin/ssh … un túnel inverso, SOCKS o de dispositivo por SSH» (alto; `ssh -N` solo: medio) | Solo avisó: `autossh -NR` o `ssh -ND` de una cuenta o una unidad tuya suelen ser legítimos, así que se aprende por cuenta, unidad y destino; con otra señal en la historia de esa cuenta, la cuenta se contiene. Un `ssh -R` desde una cuenta de persona nunca se aprende en silencio. Cuentan los reenvíos del `~/.ssh/config` de la cuenta para ese host (`SessionType none` es `-N`), y también una copia de ssh con otro nombre, el `dbclient` de Dropbear, ssh lanzado a través del cargador ELF y una copia retocada que se sigue llamando `ssh` con `-N` y un reenvío. Una copia retocada que además cambia de nombre se reconoce por los primeros bytes que manda | Si es tuyo: `sudo arx accept <id>` |
| sing-box, xray, v2ray, trojan, mihomo… | Como cualquier herramienta de intruso: la suspendió (un administrador: solo aviso) | Si es tuya: `sudo arx undo <id>` y `arx accept <id>` |
| «El contenedor … puede llegar al host: privileged, pidns:host, socket:docker.sock, mount:host-run…» (medio, una vez) | Nada: cómo se despliega es decisión tuya. Un programa soltado dentro de un contenedor así es crítico (no si corre desde un volumen, como el workspace de un runner de CI, ni en un contenedor que aceptaste) | Desplegado así a propósito: `sudo arx accept <id>`. Acepta el repositorio de la imagen sin tag ni digest, así que sobrevive a `helm upgrade`, Watchtower o `compose pull`; lo que hace una imagen nueva en sus primeros 15 minutos se aprende |
| «Dentro del contenedor … alguien ejecutó nsenter/mount/docker…» (alto) | Avisó | Un intento de huida, salvo que la imagen lo haga por diseño (`arx accept <id>`) |
| «Un proceso del contenedor … está fuera de él, en el espacio de montaje / la raíz / los cgroups del host» (crítico con drift: algo soltado en ese contenedor, un `release_agent` de cgroup o un proceso que se sacó a sí mismo del cgroup del contenedor; alto sin él) | Crítico: con `--enforce`, guardó una copia y congeló el contenedor entero (Kubernetes: sin red y el proceso suspendido). Alto: solo avisó, porque los drivers de almacenamiento y de red (Longhorn, OpenEBS, Cilium, NVIDIA) entran en el host con lo que traía su imagen | Crítico: trata el host como comprometido. Alto y un driver tuyo: `sudo arx accept <id>` (por repositorio de imagen) |
| «… del contenedor … está hablando con el docker.sock del host» (alto) | Avisó | Si no es Portainer, Traefik o una herramienta tuya: para ese contenedor |
| «El servidor web escribió un script nuevo …» con firma de webshell (crítico) | Lo movió a la cuarentena, también sin `--enforce`. Con una cuenta por sitio (un pool de PHP-FPM cada uno, cPanel, Plesk), cuenta que lo escribiera el proceso web; lo que subes por SFTP o FTP con esa misma cuenta, no | `sudo arx restore <id>` solo si era tuyo |
| «Apareció … un script nuevo con la firma de un webshell», o «un script que ya estaba en … lleva ahora la firma de un webshell» (alto) | Avisó, sin mover nada: es de la cuenta de un sitio, y no lo escribió ni el servidor web ni alguien que entró (una tarea programada, un despliegue), o no se vio quién lo escribió. Entrar es SSH, SFTP, FTP, la consola o un escritorio; `su`, cron o un temporizador, no | Si no es tuyo: quítalo, cambia las contraseñas del sitio y mira qué tiene programado esa cuenta (crontab, `at`, temporizadores) |
| «Apareció un script nuevo … y no se vio quién lo escribió» (bajo; alto en un directorio de subidas) | Avisó, sin mover nada: solo se dice cuando se perdió algún aviso de lo que se escribía ahí | Un despliegue tuyo: `sudo arx accept <id>`. Si no, quítalo |
| «El servidor web inyectó código de webshell en un script que ya existía» (crítico) | Avisó; la cuarentena espera por ti (tumbaría esa página) | `sudo arx authorize <id>`, y repón la página desde tu despliegue |
| «El servidor web reescribió un script que ya existía» (medio), o «reescribió N scripts (¿una actualización desde el panel?)» (leve) | Avisó | Una actualización: `sudo arx accept <id>`. Si no, compara la página con tu despliegue |
| «… llamó a …php: un script que escribió el propio servidor web hace N min» (crítico si ese script lleva firma de webshell; si no, alto, también en un directorio de subidas: un plugin recién instalado desde el panel se ve igual. Un `.user.ini` o `.htaccess` solo tiene firma si `auto_prepend_file` apunta a las subidas, a un temporal o fuera de la raíz web, o si un manejador convierte `.jpg`, `.png`, `.txt`… en PHP o CGI; Wordfence, NinjaFirewall, cPanel MultiPHP y los enlaces permanentes de WordPress no) | Crítico: movió el script a la cuarentena y bloqueó a quien lo llamaba (temporal) si la respuesta fue 2xx y el núcleo vio a esa dirección conectarse de verdad a los puertos web (conntrack: una conexión establecida; dos si el registro lo puede escribir la cuenta web, como nginx en Debian, Ubuntu o RHEL tras logrotate; un SYN falsificado no basta). Nunca una dirección propia, interna, de metadatos de la nube o de una CDN, ni un proxy de confianza del servidor web (`set_real_ip_from`, `RemoteIPTrustedProxy`) o listado en `web.trusted_proxies` de la configuración. Una dirección que trae buena parte del tráfico solo se menciona. Las mismas reglas deciden si se bloquea una fuerza bruta HTTP | Crítico: trata el sitio como comprometido y busca cómo llegó ese script. Alto: revisa ese script; un plugin tuyo: `sudo arx accept <id>` |
| «… recibió N respuestas "no encontrado" en un minuto» (medio) o «envió peticiones de ataque (log4shell, sqli, traversal…)» (leve) | Lo apuntó para esa dirección | Nada, salvo que algo contestara con éxito |
| «… no arrancó confinado por Landlock: Arx quitó el confinamiento» (alto) | Dejó el servicio como estaba y lo arrancó, una vez, solo con la auditoría de Landlock del propio núcleo (Linux 6.15+) para ese mismo proceso, en sus dos primeros minutos, y si nunca funcionó bien confinado. Esa propuesta no se vuelve a ofrecer. Nunca por lo que imprime el servicio | Busca `Permission denied` en `journalctl -u <unidad>` y vuelve a proponerlo más adelante |
| «…, confinado por Landlock, está fallando (…), sin nada que muestre que lo causa Landlock: el confinamiento se queda» (alto) | Nada. Arx nunca quita un confinamiento por su cuenta sin pruebas de que lo causó Landlock: un arranque fallido, un bucle de `Restart=` de salidas rápidas o morir por una señal también pueden ser un intruso que quiere que se quite el confinamiento. Un reinicio automático legítimo tras funcionar bien no avisa | Si de verdad es Landlock: `sudo arx proposals revert landlock:<unidad>` |
| Cambió un sitio de persistencia nuevo: `~/.ssh/rc` (también de cuentas de sistema con shell, como gitea o postgres), `/etc/ssh/sshrc`, un `.pth` o `sitecustomize.py` de Python (también en virtualenv y conda), un script de `logrotate`, un gancho de NetworkManager/dhclient/dhcpcd/ppp o un `up`/`post-up` de ifupdown, `pam_env` o `environment.d` (`LD_PRELOAD` es crítico), una regla de polkit en `/etc` (`Result.YES` es crítico), la línea de arranque del kernel, las entradas BLS o grubenv (`init=`, `apparmor=0`, `systemd.debug_shell`, `security=` con otro LSM… son críticos), `/etc/fstab`, un gitconfig que ejecuta algo (`hooksPath`, `pager`, un `credential.helper` o `gpg.program` con ruta propia; lo que incluye también se vigila) | Como cualquier fichero crítico: avisó y pidió tu decisión. Lo que escribieron `apt`, `dnf` o `pip` con el contenido exacto que registró su paquete se adopta en silencio; al actualizar, lo que ya había se adopta y se lista una vez | `sudo arx authorize <id>` lo devuelve a como estaba; `sudo arx accept <id>` si fuiste tú |
| Código de Python nuevo o cambiado donde los Python de este servidor buscan sus módulos (`sys.path`: `dist-packages`, `site-packages`, la biblioteca estándar y los entornos virtuales de los servicios en marcha) | Lo instalado con `pip` (también `uv`, `pipx`, `poetry`, `conda`…) que casa con lo que apuntó: un aviso por toda la instalación, medio si Arx vio correr al instalador y alto si no. Un fichero suelto o cambiado, o bytecode que no sale de su fuente: alto. Lo que instala o actualiza un paquete del sistema no dice nada, ni un fichero con el mismo contenido aunque cambien su dueño o su fecha. Lo que ya había se da por normal y se lista una vez | `sudo arx accept <id>` si fuiste tú; si no, mira quién lo escribió y bórralo |
| Arx se detuvo, o cambiaron su unidad o sus ficheros | Te avisó por tus canales | Si no fuiste tú, asume que alguien tiene root: trabaja desde otra máquina |
| «… lo vio desde fuera: …» (desde 0.1.3): pararon Arx sin anunciarlo, su estado volvió atrás o contestan dos copias del servidor | Apuntó lo que el relevo o tu testigo vieron mientras este servidor no podía contarlo (11.10) | Nada si fue un corte de luz, una instantánea que restauraste o una máquina que clonaste (reinstala Arx en la copia); si no, trátalo como alguien con root |

---

## 9. Alertas y control desde el móvil: Telegram, paso a paso

Arx no tiene app ni página web. En su lugar usa **un bot de Telegram que es tuyo**: un chat privado
entre tú y tu servidor. A través de él recibes:

- **alertas**, en el momento, a partir de la severidad que elijas;
- **un resumen del día** con lo que te espera y cómo va Arx;
- **respuestas a comandos**: estado, hallazgos, lo pendiente, un informe de 7 días;
- y, si quieres, **control**: autorizar, aceptar, desbloquear o cambiar de modo, cada cosa con un
  código de 6 dígitos de una app de autenticación del móvil. Tu clave de seguridad nunca viaja
  por el chat.

Arx se conecta a Telegram desde el servidor (solo de salida). No abre ningún puerto en tu servidor y
Telegram nunca se conecta a él.

Necesitas tres cosas: la app de Telegram, un bot propio y (solo para el control) una app de
autenticación. La primera vez lleva unos 10 minutos.

### 9.1 Paso 1: instala Telegram y crea tu cuenta

Si ya usas Telegram, pasa al paso 2.

1. En el móvil, abre la **App Store** (iPhone) o **Google Play** (Android) e instala **Telegram** (de
   Telegram FZ-LLC). En un ordenador también puedes usar Telegram Desktop desde
   [telegram.org](https://telegram.org), pero para crear la cuenta hace falta un número de teléfono.
2. Abre Telegram y toca **Empezar a chatear** (Start Messaging).
3. Escribe tu número de teléfono. Telegram te envía un código por SMS (o como mensaje en otro
   dispositivo donde ya uses Telegram). Escríbelo.
4. Escribe un nombre (vale solo el nombre de pila). La foto puedes saltártela.
5. Recomendado: en **Ajustes → Privacidad y seguridad → Verificación en dos pasos**, pon una
   contraseña. Así nadie puede entrar en tu Telegram solo con un código SMS.

Eso es todo. No hace falta añadir contactos ni unirse a nada.

### 9.2 Paso 2: crea tu propio bot con @BotFather

Un **bot** es una cuenta especial de Telegram por la que habla un programa (aquí, Arx). La herramienta
oficial de Telegram para crear bots es a su vez un bot llamado **@BotFather**.

1. En Telegram, toca el icono de **buscar** (la lupa) y escribe `BotFather`. Elige el que se llama
   **BotFather** con la marca azul de verificado y el usuario **@BotFather**. Ignora cualquier otro.
2. Toca **Iniciar** (o envía `/start`). BotFather responde con una lista de comandos.
3. Envía `/newbot`.
4. BotFather pide un **nombre**: es lo que verás en tu lista de chats. Por ejemplo `Arx web01`.
5. BotFather pide un **nombre de usuario**: tiene que ser único en todo Telegram y **terminar en
   `bot`**. Por ejemplo `web01_arx_bot`. Si está cogido, prueba otro.
6. BotFather responde **«Done! Congratulations on your new bot.»** con un **token**, una línea como:

   ```
   7123456789:AAH4kZ0xExampleTokenOnlyForThisManual_x1
   ```

   Ese token es la llave de tu bot. **Trátalo como una contraseña**: no lo pegues en chats, capturas ni
   incidencias. Cópialo: lo pegarás en Arx en el paso siguiente.

Usa un bot por servidor, creado solo para Arx. No reutilices un bot que ya use otro programa: dos
programas no pueden leer los mensajes del mismo bot. Si otro los lee, alguien más tiene el token: Arx da un aviso alto
por todos los canales («otro programa está leyendo los mensajes del bot de Telegram de Arx») y `arx doctor` lo sigue
diciendo. También cuentan las lecturas sueltas: Arx suma las de los últimos 7 días, aunque se reinicie. **Renueva el token:** en Telegram, abre @BotFather, manda `/revoke`, elige el bot y pega el token nuevo en
`sudo arx setup` (paso 6). Hasta entonces, no mandes códigos por ese chat.

### 9.3 Paso 3: conecta el bot con Arx

En el servidor:

```bash
sudo arx setup
```

Recorre los pasos (Enter conserva lo que ya tienes) hasta **6) Alertas**:

1. En `Token del bot de Telegram (vacío = mantener/omitir):` pega el token. **No aparece nada mientras
   lo pegas**: es a propósito. Pulsa Enter.
2. Arx comprueba el token con Telegram y responde:

   ```
   ✓ Bot @web01_arx_bot. Envíale ahora cualquier mensaje desde tu móvil (espero 90 s)…
   ```

3. Ahora, **antes de 90 segundos**, en el móvil: busca tu bot por su usuario (`@web01_arx_bot`),
   ábrelo, toca **Iniciar** y envía cualquier mensaje, por ejemplo `hola`.
4. Arx detecta tu chat y dice:

   ```
   ✓ Tu chat es el 123456789. Solo este chat podrá hablar con Arx.
   ```

   Ese número es tu **chat id**. Pulsa Enter en la pregunta siguiente para conservarlo:

   ```
   chat_id de Telegram al que avisar [123456789]:
   ```

Si no llega ningún mensaje en 90 segundos (o el servidor no pudo llegar a Telegram), Arx dice `No llegó
ningún mensaje: escribe el chat_id a mano.` Lo más sencillo es volver a ejecutar `sudo arx setup` y
repetir el paso 3. Ese primer mensaje puede salir de un chat privado con tu bot o de un grupo: Arx enseña quién lo
escribió y manda a ese chat un código que tecleas en la terminal. En un grupo, las órdenes solo las atiende de quien
autorices (más abajo, «Un grupo»); al actualizar desde una versión anterior con el chat en un grupo, Arx avisa una vez
de que desde él aún no manda nadie y `arx status` y `arx doctor` dan la orden para autorizar a cada persona. Si el grupo
pasa a supergrupo, Telegram le cambia el id: Arx sigue en el nuevo, lo dice, y `sudo arx setup` lo deja en la
configuración. Solo sigue ese paso, de tu grupo a su supergrupo: lo que llegue de otro grupo no se lleva los avisos. Si
`notify.telegram_api` apunta a una dirección `http://` (un proxy), `arx doctor` avisa: el token del bot y cada aviso
irían sin cifrar.

Si Arx dice `⚠ No pude comprobar ese token ahora (¿es correcto? ¿hay conexión?). Se guarda
igualmente.`, el token está mal copiado o el servidor no llega a `api.telegram.org` (puerto 443 de
salida).

### 9.4 Paso 4 (opcional): gobierna Arx desde el chat

Justo después del chat id, Arx pregunta:

```
¿Gobernar Arx desde ese chat? (consultar, y autorizar con código de un solo uso) (s/n) [n]:
```

- Con **n**, el bot solo te envía las alertas y el resumen del día. No responde a comandos.
- Con **s**, el bot además responde a comandos, y los que cambian algo en el servidor piden un
  **código de un solo uso** de 6 dígitos de una app de autenticación del móvil.

Si respondes **s** la primera vez, Arx muestra una clave, una sola vez:

```
   Añade esta clave a tu app de autenticación (Google Authenticator, Aegis, 1Password…):
     JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP
     otpauth://totp/Arx:web01?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Arx&digits=6&period=30
   Es lo que te pedirá Arx para actuar desde el chat: tu palabra nunca viaja por él.
```

Añádela a una app de autenticación:

1. Instala una si no tienes: **Google Authenticator**, **Microsoft Authenticator**, **Aegis**
   (Android), **2FAS**, o la de tu gestor de contraseñas (1Password, Bitwarden…).
2. En la app, toca **+** (añadir) y elige **Introducir clave de configuración** (a veces «Introducir
   clave manualmente»).
3. Nombre de la cuenta: algo que reconozcas, como `Arx web01`. Clave: la primera línea que mostró Arx
   (`JBSW…`), sin espacios. Tipo: **basada en tiempo**. Guarda.
4. La app muestra ahora un código de 6 dígitos que cambia cada 30 segundos. Ese es el `<código>` que
   piden los comandos de abajo.

Algunas apps también pueden importar la línea `otpauth://`; si la tuya puede, úsala en vez de escribir
la clave.

**Guarda esa clave en privado.** Solo se muestra una vez. Si más adelante vuelves a ejecutar
`arx setup`, Arx pregunta:

```
   ¿Conservas la clave que ya está en tu app de autenticación? (n = una nueva, si la perdiste) (s/n) [s]:
```

Enter conserva la clave actual. Responde **n** solo si perdiste el móvil o la app: Arx crea y muestra
una clave nueva, y la anterior deja de valer.

**Con cuentas de Arx (toda instalación desde 0.1.0), el chat no tiene una clave aparte.** El chat actúa como la
cuenta de subadmin dedicada que le ligues (`sudo arx account channel telegram <cuenta>`, sección 7.12), y el
`<código>` es el que muestra el autenticador de esa cuenta. Mientras no ligues ninguna, el chat solo lee y endurece.
La clave que se describe arriba es solo para los servidores que todavía usan la palabra de autorización.

**El chat que se queda.** Cuando llega el mensaje, `arx setup` enseña quién lo escribió (su nombre, su usuario y su
id de Telegram) y en qué chat, y manda a ese chat un código de 6 dígitos que hay que teclear en la terminal. Si no
coincide, el chat no se guarda y se escribe a mano.

**Un grupo.** Las alertas pueden ir a un grupo: llegan a todos sus miembros. Las órdenes y los botones, en cambio, solo
los atiende Arx de quien esté autorizado:

- Sin cuentas de Arx: los ids de Telegram de `channels.telegram_people`. Por omisión, quien escribió el mensaje en
  `arx setup`; para añadir a alguien, `sudo arx config set channels.telegram_people <id>,<id>` (pide tu palabra).
- Con cuentas: cada persona con su propia cuenta de subadmin, ligada a su id de Telegram:
  `sudo arx account channel telegram <cuenta> --person <id>`. Sus códigos son los de su cuenta, y lo que hace queda a
  su nombre. `--remove` deshace la ligadura.

A quien escribe en el grupo sin estar autorizado, Arx le contesta (una vez al día) que lo puede autorizar quien
administra el servidor, sin dar ningún id, y no hace nada más; `arx status` enseña quién fue y la orden exacta para
autorizarlo. Los mensajes reenviados, los de un bot, los de un administrador anónimo y lo que publica un canal no son
órdenes de nadie, y Arx no deja autorizar esas cuentas. En un chat privado no cambia nada: manda ese chat.

Después vienen las preguntas del webhook y de la severidad (sección 5.1). Termina `arx setup`.

El bot responde a los comandos **mientras Arx está de guardia** (el servicio, o `arx guard` en una
terminal). Las alertas y la prueba de abajo funcionan en cuanto termina el asistente.

### 9.5 Paso 5: pruébalo

```bash
sudo arx notify test
```

Te debe llegar un mensaje de tu bot en unos segundos, y el comando muestra `ok` por cada canal. `ok`
significa que Telegram aceptó el mensaje, no que lo hayas leído. Después, si activaste el control,
envía `/estado` al bot: debe responder con cómo está Arx.

`sudo arx doctor --send-test` comprueba los canales de alerta como parte de la revisión general.

### 9.6 Cómo es una alerta

```
🛡 Arx · web01
🟠 nuevo en listen_ports: tcp 4444 all
   → Tier 1: puerto 4444/tcp bloqueado en nftables (timeout nativo 60 min + reversión de Arx) · si es legítimo:  arx accept 8fdf2fc4e7

Análisis:
Un programa empezó a escuchar en el puerto 4444, que nada usaba en este servidor mientras Arx aprendía…
```

- La primera línea dice de qué servidor viene.
- El punto de color es la severidad: 🔴 crítica, 🟠 alta, 🟡 media.
- La línea de la flecha dice **qué hizo ya Arx** (`Tier 0`: solo lo registró; `Tier 1`: actuó solo, de
  forma reversible; `Tier 2: PENDIENTE`: espera tu decisión, con el id para autorizarla) y el comando que lo deshace si era
  legítimo.
- **Análisis**, solo con modelo, explica el hallazgo en lenguaje claro. El modelo nunca actúa.

Los secretos (tokens, claves, contraseñas) se tapan en todos los mensajes y en lo que va al modelo: por su forma (un
prefijo de llave conocido, un nombre que dice contraseña o token, la opción de clave de una herramienta) y, desde
0.1.2, por su contexto: un valor que parece aleatorio tras un nombre o una opción como `SMTP_KEY=`, `--auth`,
`?sig=` o `aws_secret_access_key`, lo que se pasa por una tubería a quien lee una clave (`echo … | sudo -S`,
`--password-stdin`) y un UUID usado como token. Las direcciones, rutas, hashes, huellas de llaves e ids nunca se
tapan: son evidencia.

**Botones.** Con el control desde el chat activado (paso 4), una alerta lleva botones para lo que puedes decidir:

- **↩ Deshacer** lo que Arx hizo solo (bloqueo, confinamiento, cuenta, cuarentena) · **✓ Es normal**: a la base, o
  una excepción estrecha durante 90 días (sección 7.9). Los dos **aflojan**, así que Arx pide tu código de 6
  dígitos (tienes 2 minutos para mandarlo).
- **▶ Autorizar** la acción pendiente de nivel 2. También pide tu código, salvo cuando solo bloquea una IP o un
  puerto nuevo, o quita SUID/SGID/capacidades a un fichero nuevo: restaurar un fichero desde el vault, bloquear una
  cuenta, matar o congelar un proceso pueden deshacer un cambio tuyo (una llave que retiraste, una regla de sudo que
  endureciste) o dejarte fuera, así que quien te robe el chat no lo hace de un toque.
- Con cuentas de Arx, un botón que afloja se convierte, una vez comprobado tu código, en una **petición** que alguien
  confirma desde otro sitio (sección 7.12, «Lo que afloja desde un canal es una petición»).
- **⛔ Bloquear el origen** (con caducidad, nunca tu IP de gestión) · **👍 Bien hecho** (actuar fue lo correcto: cuenta
  para la precisión del operador IA). Estos **endurecen**: se ejecutan al momento.

Cada botón vale una vez, solo desde tu chat, y caduca a los 15 minutos; usado uno, los botones de esa alerta
desaparecen. Todo lo que hace un botón queda registrado con quién lo decidió, y es lo mismo que su comando en la
terminal (`arx undo`, `arx accept`, `arx authorize`, `arx ai learned`).

### 9.7 Los comandos, uno a uno

Envíalos a tu bot como mensajes normales. Cada uno tiene un nombre en español y otro en inglés; los dos
valen siempre. Los que llevan `<código>` piden el código de 6 dígitos de tu app de autenticación (paso
4); los demás solo leen.

**`/estado`** (`/status`): cómo está Arx, de un vistazo.

```
Arx en guardia
Modo: proteger
Bloqueos activos: 1
Esperan tu decisión: 0
```

«Arx en guardia» significa que la línea base está sellada (si no: «Arx sin línea base sellada»).
`Modo` es `observar` o `proteger`. `Bloqueos activos` cuenta los bloqueos temporales Tier 1; `⚠ FRENO`
detrás significa que el freno de seguridad está puesto (sección 10.3). Si Arx bloqueó cuentas, se
listan.

**`/hallazgos`** (`/findings`): los 12 hallazgos más recientes, cada uno con su id.

```
8fdf2fc4e7  nuevo en listen_ports: tcp 4444 all
3f9c9ab04c  nuevo en executables: /usr/sbin/evild
```

Usa esos ids con `/aceptar`, o en el servidor con `arx explain <id>`.

**`/pendientes`** (`/pending`): todo lo que espera tu decisión, con lo que haría.

```
a904ad [crit] /etc/sudoers.d/zz: sudoers_d concede algo nuevo: nobody ALL=(ALL) NOPASSWD: ALL
  → revertir el fichero crítico a copia buena conocida
Autoriza con: /autorizar <id> <código>
Cuenta bloqueada: deploy — /desbloquear deploy <código>
```

Si no hay nada: «Nada espera tu decisión.»

**`/informe`** (`/report`): los últimos 7 días en cuatro líneas: alertas altas o críticas, cuántas
marcaste como falso positivo, cuántas no revisó nadie, cuántas acciones automáticas, qué está contenido
y qué está en cuarentena. El informe completo y sellado es `arx forensics`, en el servidor.

**`/callar <horas> <código>`** (`/mute`): silencia las alertas no críticas durante esas horas (hasta 72). Las
críticas siguen llegando. Con cuentas de Arx, silenciar pide el código y el permiso `maintain` (en un servidor sin
cuentas, basta `/callar <horas>`). `/callar 0` las vuelve a activar y no pide nada.

```
/callar 8 482913
→ Alertas no críticas silenciadas 8 h. Las críticas siguen llegando.
```

Las alertas silenciadas no se envían después. Para retenerlas y recibirlas juntas, usa las horas de
silencio (sección 9.9).

**`/autorizar <id> <código>`** (`/authorize`): ejecuta una acción Tier 2 de `/pendientes`, igual que
`sudo arx authorize <id>` en el servidor, pero con el código de un solo uso de tu cuenta en vez de su clave. Con
cuentas de Arx es una petición (más abajo), salvo que lo único que haga la acción sea bloquear una IP o un puerto
nuevo, o quitar SUID/SGID/capacidades a un fichero nuevo.

```
/autorizar a904ad 492817
→ Autorizada: /etc/sudoers.d/zz: sudoers_d concede algo nuevo: …
  restaurado desde la bóveda
```

**`/aceptar <id> <código>`** (`/accept`): «esto es normal»: lo mismo que `sudo arx accept <id>`. El
cambio entra en la línea base y se levanta lo que lo contenía.

**`/desbloquear <cuenta> <código>`** (`/unlock`): desbloquea una cuenta que bloqueó Arx, como
`sudo arx unlock <cuenta>`.

**`/modo observar <código>`** o **`/modo proteger <código>`** (`/mode observe|protect`): cambia entre
observar y proteger (en los dos se contiene lo inequívoco; proteger actúa también sobre lo que solo es nuevo). Se
aplica en el siguiente barrido (antes de 30 segundos) y sigue en vigor, también
tras reinicios, hasta que lo cambies desde Telegram o vuelvas a instalar el servicio en el servidor
(`arx service install`), que lo sustituye.

**`/pausa <30m-4h> <código>`** (`/pause`): una pausa de mantenimiento (sección 7.13): Arx sigue mirando y
conteniendo lo inequívoco, no actúa sobre lo que solo es nuevo y se reanuda solo. Pide el permiso `maintain`.

```
/pausa 2h 482913
```

**`/reanudar`** (`/resume`): terminar ya la pausa. Solo endurece, así que no pide código.

**`/confirmar <id> <código>`** (`/confirm`): confirmar aquí lo que se pidió desde la consola web (sección 11.15), con
el código de la cuenta del chat y su permiso para esa acción. Lo que hace es lo que este servidor apuntó para esa
petición.

**`/ayuda`** (`/help`, también `/start`): la lista de comandos.

**Qué cuenta actúa.** Con cuentas de Arx, todo lo que hace el chat lo hace la cuenta a la que está ligado (un
subadmin dedicado; sin ninguno, el chat solo lee y endurece; sección 7.12): con sus códigos, sus permisos y su nombre
en el registro sellado
(`telegram:<cuenta>`). Leer (`/estado`, `/hallazgos`, preguntas a la IA) pide `read`; endurecer (`/modo proteger`,
los botones que mantienen o bloquean) pide `operate`; aflojar (`/autorizar`, `/aceptar`, `/desbloquear`,
`/modo observar`) pide `decide`; `/pausa` pide `maintain`. El permiso se mira antes que el código, así que una orden
denegada nunca gasta tu código.

**Con cuentas de Arx, lo que afloja es una petición.** `/desbloquear`, `/aceptar`, `/modo observar`, `/pausa`, `/callar`
y `/autorizar` (salvo una acción que solo bloquea o quita privilegios, arriba) no actúan en el acto: el bot contesta con
el id de la petición, se avisa por todos los canales y se hace cuando alguien con ese permiso la confirma desde otro
sitio en 10 minutos (`sudo arx confirm <id>` en el servidor, por `arx remote`, o Confirmar en la consola). El chat que
la pidió no puede confirmarla. La sección 7.12 explica por qué y cómo volver a «basta el código».

**Sobre los códigos:**

- Un código vale durante sus 30 segundos (y un paso antes o después, por pequeñas diferencias de
  reloj).
- **Cada código sirve una sola vez.** Si necesitas hacer dos cosas, espera al código siguiente.
- Los códigos incorrectos cuentan por cuenta y por canal: lo que cuente el chat nunca bloquea la terminal, la consola
  ni `arx remote`. Los 3 primeros seguidos no cuestan nada; a partir de ahí cada uno dobla la espera (30 s, 1, 2,
  4 min… hasta 15). Tras 100 códigos incorrectos en 30 días, el chat se cierra para esa cuenta hasta
  `sudo arx account reopen <cuenta> telegram`.
- Un código incorrecto no hace nada: «Código incorrecto o ya usado. No se ha hecho nada.» (con cuentas: «No se hizo
  nada: código incorrecto o ya usado.»). Con cuentas, un código correcto pero ya usado lo dice («ese código ya se usó:
  espera al siguiente…») y no cuenta como fallo.
- Si fallan todos los códigos, comprueba que el reloj del móvil está en automático.

Cada comando que cambia algo queda registrado en el servidor (`telegram_command` en el registro de
incidentes), con lo que se hizo.

### 9.8 Hablar con el modelo desde el chat

Cualquier mensaje que no empiece por `/` va al modelo, si configuraste uno, y su respuesta vuelve al
chat. Por ejemplo: «¿qué significa que un servicio intentó llegar a un destino nuevo?». Gasta del mismo
presupuesto diario de consultas que todo lo demás. **El modelo no puede actuar**: nada de lo que diga
cambia el servidor. Sin modelo, el bot responde con la lista de comandos.

### 9.9 El resumen del día, las horas de silencio y `/callar`

**Resumen del día.** Una vez al día (cada 24 horas desde que Arx empezó a vigilar; el primer día no
hay), Arx envía un mensaje con, en este orden: lo que espera tu decisión; lo que pasó hoy (incidentes
agrupados, lo adoptado mientras maduraba la línea base o con una actualización de paquete); la salud de
Arx (auditd, vigilancia de procesos, ficheros sensibles, veredictos válidos del modelo) y su propio
consumo; lo retenido en las horas de silencio; y el informe de 7 días. Para desactivarlo, pon
`"daily_report": false` dentro de `"notify"` en `/etc/arx/config.json` ([cómo editarlo](#711-arx-config-toda-la-configuración-desde-la-consola)).

Un escaneo o una fuerza bruta desde internet que Arx ya bloqueó solo no te pide nada: los tres primeros
de cada día avisan uno a uno y los demás se cuentan en el resumen del día. Lo crítico, lo que viene de tu
propia red o de una dirección que también usa tu gente y lo que no se pudo bloquear avisa siempre. Con
`"min_sev": "med"`, o con el resumen del día desactivado, avisa cada uno.

**Horas de silencio.** Para que no te despierte, pon dentro de `"notify"`, en el mismo fichero:

```json
"quiet_hours": "22:00-07:00"
```

(hora local del servidor; desactivado por defecto). En esas horas, las alertas que no son críticas se
retienen y se envían juntas, en un único mensaje, cuando terminan. **Las críticas se envían siempre al
momento.**

**`/callar`** es distinto: durante las horas que le digas, las alertas no críticas no se envían.

Para editar `config.json`: antes, `sudo arx protect unlock`; después, `sudo arx protect adopt` y `sudo systemctl restart
arx` (sección 7.11).

### 9.10 Seguridad del chat

- **Solo tu chat puede hablar con Arx.** Los mensajes de cualquier otro chat se ignoran sin responder,
  así que nadie puede saber siquiera que detrás del bot hay un Arx.
- **Los comandos solo se aceptan desde tu chat, y los que actúan necesitan tu código** de la app de autenticación
  (con su propio bloqueo); el chat solo puede hacer lo que pueda su cuenta. Tu clave de seguridad nunca está en el chat.
- **Guarda el token del bot como una contraseña.** Si se filtra, saca uno nuevo (sección 9.11).
- **La defensa local no depende de Telegram.** No se detiene nada si Telegram o internet se caen.

### 9.11 Cambiar o quitar Telegram; móvil perdido

- **Token nuevo** (por ejemplo, si se filtró): en BotFather envía `/revoke`, elige tu bot y copia el
  token nuevo; después `sudo arx setup` y pégalo en el paso 6.
- **Móvil perdido:** desde Telegram en otro dispositivo (o [web.telegram.org](https://web.telegram.org)),
  revoca el token como arriba y pega el nuevo en `sudo arx setup` (paso 6). Con cuentas de Arx, tu autenticador
  también estaba en ese móvil: vuelve a entrar con `sudo arx account recover <nombre>` y tus 12 palabras de
  recuperación (sección 7.12), que te dan una entrada nueva en el autenticador. En un servidor sin cuentas, responde
  **n** a «¿Conservas la clave que ya está en tu app de autenticación?» en `arx setup` y añade la clave nueva al móvil
  nuevo.
- **Solo alertas, sin control:** `sudo arx setup` y responde **n** a «¿Gobernar Arx desde ese chat?».
- **Quitar Telegram:** `sudo arx protect unlock`, quita `telegram_chat_id` de `"notify"` en `/etc/arx/config.json`, y
  después `sudo arx protect adopt` y `sudo systemctl restart arx`. El bot puedes borrarlo en BotFather con `/deletebot`.

### 9.12 Webhook (Slack, Discord, n8n…)

En el paso 6 también puedes dar una URL de webhook. Por cada alerta, Arx envía un POST HTTP con este
JSON:

```json
{"source": "arx", "host": "web01", "text": "🟠 nuevo en listen_ports: tcp 4444 all\n   → Tier 1: …"}
```

Se aplican el mismo filtro de severidad, las horas de silencio, `/callar` y el tapado de secretos. La
mayoría de herramientas de chat y automatización (los webhooks entrantes de Slack y Discord, n8n,
Zapier…) pueden recibirlo directamente o con una pequeña transformación.

---

## 10. Cómo responde Arx

### 10.1 Niveles

| Nivel | Qué pasa | Quién decide |
|---|---|---|
| **0** | Registrar la evidencia y avisar | Automático, siempre |
| **1** | Bloquear una IP, un puerto o el canal de una reverse shell; suspender un proceso sospechoso o congelar un contenedor; confinar un programa de procedencia no probada; poner en cuarentena una webshell nueva; limitar la salida de un servicio; frenar el origen de una inundación | Automático con `--enforce` lo que solo es nuevo; lo inequívoco, desde el primer minuto. Cada bloqueo se deshace solo a los 60 minutos (el freno de una inundación a los 30), salvo el canal de una reverse shell y, tras una intrusión confirmada, su servidor de control y su origen: esos no tienen plazo y te esperan (`arx blocks`); el confinamiento te espera, y también un programa suspendido con señales claras de daño (desde memoria, un minero, `ptrace`, una reverse shell, un dropper señalado de un sitio temporal u oculto): queda retenido en un cgroup propio congelado, así que un `kill -CONT` de su cuenta no lo reanuda; a los 60 minutos sigue retenido y `arx authorize` ofrece terminar esos procesos. `arx undo` deshace cualquiera ya |
| **2** | Restaurar ficheros críticos, poner en cuarentena lo plantado, bloquear una cuenta y cerrar sus sesiones, terminar un proceso que ha vuelto, quitar un bit SUID | Tú, con tu cuenta (o su código de un solo uso desde Telegram, un botón del webhook o la consola). El operador IA en el nivel 3, dentro de sus límites (sección 7.9) |

El software nuevo se juzga por pruebas, no por su ruta. Un programa de un paquete de un repositorio
firmado, intacto, arrancado por su propio servicio, solo se avisa. Uno que no puede probarlo se
**confina**: sigue funcionando, sin red de salida, hasta que decidas. Solo las señales de daño lo
**suspenden**: una ruta temporal u oculta, un positivo del análisis estático, que lo lance un servidor
web, o que venga de un acceso desconocido. Arx actúa sobre los procesos que vio, nunca sobre sí mismo, y nunca sobre
todos los procesos de un programa compartido (una shell, un intérprete, `sshd` en un directorio del sistema) por su
nombre: una copia de `bash` o de `node` dejada en `/tmp` es un programa más. Los procesos de un programa de un
directorio del sistema se quedan sin red en vez de suspenderse todos a la vez; donde eso no se puede, solo se suspende
uno que no instaló ningún paquete y con señales fuertes de daño (los procesos vistos, por pid y nacimiento); si no, te
llega un aviso y `arx authorize` termina los procesos que lista.

Un paquete **recién actualizado** se retiene sin red de salida un momento mientras Arx comprueba la
actualización (medio). Si pasa las comprobaciones, recupera la red solo (`trust_confirmed`). Si no, la
alerta es crítica y la retención sigue hasta que decidas.

**Una intrusión se contiene en el acto, sin esperarte.** Tras cada barrido, Arx atribuye cada hallazgo a una cuenta
(la que entró, la dueña del proceso, la del crontab que cambió, la cuenta de acceso detrás de una escritura o de una
sesión) y a una clase: acceso, ejecución, persistencia, escalada de privilegios, evasión, impacto. Una cuenta normal o
de servicio con dos clases en 24 horas, una de ellas grave, o con una señal inequívoca, es una intrusión:

| Inequívoco por sí solo | Grave junto a otra clase |
|---|---|
| Una reverse shell, ransomware, un minero o un programa solo en memoria (críticos) | Un programa con señales claras de daño (sitio oculto o temporal, positivo del análisis estático, lanzado por un servidor web o por un acceso desconocido) |
| Fuerza bruta, un kit de escalada, un ladrón de credenciales, un implante, un borrador de registros | Un túnel o proxy (chisel, frp, gost, ngrok, ligolo…), un escáner |
| Una línea plantada que descarga código y lo ejecuta (`curl … \| bash` en cron, una unidad, un fichero de shell o de arranque) | Persistencia fuera de los ficheros propios de la cuenta; una cuenta fuera de sudoers que intenta `sudo`; un bit setuid nuevo |

Entonces Arx guarda como evidencia cada programa implicado, bloquea la cuenta y cierra sus sesiones, bloquea sus IP de
origen, manda su persistencia a la cuarentena o la devuelve desde la bóveda, **corta su canal de mando y control** (las
direcciones externas con las que habló la cuenta y las IP que nombran sus propios scripts, bloqueadas en salida 7 días;
nunca una que también use otra cuenta, ni DNS ni NTP), manda **todo lo que dejó** en `/tmp`, `/var/tmp` y `/dev/shm` a
la cuarentena (también lo que nunca llegó a correr), con su crontab y sus trabajos `at`, y le apaga el linger. Si algo de
la cuenta vuelve a correr después (la desbloqueaste y el atacante volvió, un webshell reexplotado), se contiene otra vez.
Y deja un incidente crítico con cómo deshacerlo: `sudo arx unlock <cuenta>`, `sudo arx restore`, `sudo arx undo`. Una cuenta de servicio (`www-data`) no se
bloquea, porque pararía el servicio: se terminan sus procesos implicados. Nunca se contiene a root; para una cuenta de
administración hacen falta tres clases con ejecución, o una señal inequívoca más otra clase; como mucho 3 contenciones
por hora. Lo que aún espera tu decisión con señales fuertes de una cuenta normal o de servicio (terminar un programa
retenido, quitar su persistencia, un bit setuid que plantó) se ejecuta solo a los 60 segundos sin respuesta. Para
volver a que todo te espere:

```bash
sudo arx config set autonomy.mode assisted
```

(`autonomy.decide_after_s` cambia los 60 segundos). No necesita `--enforce`; con `"observe_only": true`, Arx solo dice lo
que habría hecho.

### 10.2 El operador IA y las cuentas

Lo que el operador IA puede hacer por su cuenta depende de su nivel por gravedad y del modo sombra, que solo se
aplica a lo ambiguo (sección 7.9).

Una cuenta se juzga por lo que hace después de entrar, nunca por el acceso solo. Lo que confirman las reglas lo
contienen ellas (sección 10.1). Lo ambiguo (un origen nuevo y algún paso raro, por debajo del umbral) va al operador
con la historia entera; si decide bloquear la cuenta, lo hace dentro de sus niveles y con las mismas salvaguardas:
nunca root, las cuentas de sistema sin shell de entrada ni la última cuenta que puede administrar el host, nunca una
cuenta con una sesión viva verificada propia y nunca lo que tú desbloqueaste antes. Cada bloqueo trae su botón para
desbloquear.

Cuando se confirma una intrusión, las otras cuentas que entraron con contraseña desde su origen se contienen con ella:
el mismo operador suele volver por una segunda cuenta. Eso es la misma dirección pública, o su /24 si esa contraseña se
adivinó tras una ráfaga de fallos (una /24 sola la comparten un operador móvil, una nube o una oficina); nunca una cuenta
de administración, a la que juzgan sus propios pasos. Una contraseña adivinada desde este mismo servidor (un programa de
aquí probando contraseñas contra su propio SSH, tres o más veces contra esa misma cuenta y sin un proxy delante de sshd)
es inequívoca: el programa que tiene esas conexiones se para, su cuenta se contiene, y la cuenta adivinada también se
bloquea. Una cuenta que abre conexiones nuevas a muchas máquinas, o a muchos puertos de una, en dos minutos, busca
adónde saltar: suma descubrimiento a su historia (alto contra puertos de SSH, SMB, RDP, WinRM o bases de datos; medio
si no, y `arx accept` para un Ansible o una cuenta de CI que lo hace a propósito).

Para root o la última cuenta de administración la única respuesta es tu decisión: `sudo arx authorize <id>`
bloquea el origen y cierra esa sesión. La cuenta sigue abierta.

**Quién cuenta como otra forma de entrar.** Antes de quitarle el acceso a una cuenta, Arx comprueba si alguien más que
administra puede entrar hoy, tal como sshd, PAM, shadow y sudo funcionan de verdad con cada cuenta (su shell, la
caducidad de la cuenta y de su contraseña, `AllowUsers` y `DenyUsers`, `PermitRootLogin`, `AuthenticationMethods`, el
StrictModes de su fichero de llaves, las opciones de cada llave, `PubkeyAcceptedAlgorithms`, las llaves revocadas, la
pila de PAM, `sudo` y `requiretty`). Solo cuenta lo seguro, y solo lo que ya estaba en la línea base aceptada antes de
que empezara el incidente: una llave, un grupo o una regla de sudo añadidos después no convierten a nadie en «otra
forma de entrar». Cuando Arx no bloquea una cuenta por esto, el aviso dice por qué, qué cuentas siguen pudiendo entrar
y por qué no cuenta cada una de las demás, y da la orden exacta para bloquearla igualmente:
`sudo arx authorize <id> --accept-lockout` (una cuenta con `decide`, clave y código; si nadie más puede entrar, solo se
entrará por la consola de tu proveedor).

### 10.3 Salvaguardas

- Arx nunca actúa sobre tu puerto SSH, el PID 1, sí mismo, las IPs del propio host (IPv4 e IPv6), sus pasarelas y
  resolutores DNS, los destinos que el propio Arx necesita (Telegram, tu proveedor de IA, tus testigos, la red de Arx,
  tus espejos de paquetes, resueltos al arrancar y cada hora), ni una sesión SSH autenticada de una cuenta de
  administración que ha visto mantenerse (la sesión de cualquier otra cuenta no protege nada).
- «Cuenta de administración» se decide por cuenta, también para las de directorio (sssd, FreeIPA, Active Directory):
  uid 0, los grupos sudo, wheel y admin, el grupo que exige `pam_wheel` para `su`, una regla de doas que le deja
  ejecutar cualquier cosa como root (manda la última regla que la nombra, así que un `deny` posterior gana), o una
  concesión de sudo o doas que equivale a root, también en cuentas de sistema. Equivale a root lo que la concesión
  permite de verdad, juzgado por lo que este equipo dice de cada programa, sin listas de terceros y sin red: lo que
  importa el binario (ejecutar otros programas, cargar bibliotecas, escribir ficheros) y lo que documenta su página de
  manual (un escape a la shell, un paginador, un editor, recetas leídas del directorio actual). `ALL` o una shell;
  cualquier programa con una salida cuando la regla deja libres sus argumentos (o un comodín en los argumentos, o en la
  ruta del programa: `/usr/bin/*`, `/bin/*sh`); con los argumentos fijados, un editor, un paginador (salvo las
  herramientas de systemd desde la 247, que bajo sudo paginan en modo seguro, si `SETENV` o `env_keep` no lo deshacen),
  un programa interactivo y una herramienta que lee su receta del directorio actual (`make` sin `-C`); un intérprete
  con el código fijado en la regla (`python3 -c …`, un programa de awk) solo dice lo que hace ese código; `sudoedit`
  solo cuenta sobre un fichero que da root; `env_keep` de `LD_PRELOAD`, `LD_LIBRARY_PATH` o `PYTHONPATH` (y `keepenv`
  o `setenv` de doas) es root; y también un programa o un script que puede reescribir alguien que no es root, por
  cualquier directorio por encima. `NOEXEC` quita lo que necesita ejecutar otro programa (el `!sh` de un paginador)
  pero no el `:w` de un editor; `SETENV` suma las vías por variables de entorno. Un solo comando acotado (reiniciar un
  servicio, una copia de seguridad con sus argumentos fijados) sigue sin hacer administradora a una cuenta.
- El sshd principal es el que arranca el PID 1, el init de un espacio de pids hijo o un supervisor conocido
  (supervisord, s6, runit, tini, dumb-init), y que ve los mismos ficheros que el PID 1 (el mismo espacio de montaje: el
  root de un contenedor con el sshd del host montado no lo es); lo que escucha una sesión SSH (`ssh -R`, X11) nunca dice
  cuál es el puerto de SSH.
- Tu puerto SSH sale de la configuración efectiva de sshd (`sshd -T`, con `sshd_config.d`), más lo que escucha de
  verdad el sshd principal y lo que systemd escucha para `ssh.socket`. Si la configuración no se puede leer, Arx dice
  que no lo sabe en lugar de suponer los valores por defecto.
- Un demonio protegido (sshd, systemd, journald, dbus, auditd…) se reconoce por su identidad, no por su nombre: el
  binario del propio sistema (o uno que corre en su propia unidad de systemd, como un sshd compilado en
  `/usr/local/sbin` u osqueryd en `/opt`), de root y fuera de un sistema de ficheros FUSE, que es el mismo fichero que
  corre ahora mismo, y el propio proceso: como root o como la cuenta de sistema del demonio, sin que lo rastree nadie salvo
  root y sin código de un sitio que escribe un usuario sin privilegios ni de ficheros solo en memoria (memfd). Lo raro
  pero legítimo en un demonio de root (memoria anónima ejecutable de un JIT, una pila ejecutable, una biblioteca en un
  directorio con escritura de grupo) lo deja protegido, con un aviso para que lo revises. Un demonio que sigue con su
  binario anterior tras actualizar el paquete («(deleted)») sigue protegido. Un demonio cuyo binario no es el de su
  paquete sigue protegido dentro de su unidad, para no dejarte nunca fuera, y Arx da un aviso alto para que lo revises.
- Depurar: `strace` o `gdb` sobre un demonio como root (para depurar un acceso, por ejemplo) lo deja protegido y Arx te
  avisa (baja). Una sesión SSH que corre con su usuario solo cuenta como hija directa del sshd de root, con solo
  código de fiar cargado.
- Nunca se toma por un demonio protegido, se llame como se llame: una copia en `/tmp`, `/dev/shm` o una carpeta personal, un binario modificado
  fuera de su unidad, un proceso con código cargado desde un sitio que escribe un usuario sin privilegios o rastreado por
  una cuenta que no es root, un programa en FUSE, ni `systemd --user`.
- Las shells e intérpretes que un usuario instala en un sitio que él escribe (conda, pyenv, nvm) no son «programas
  compartidos»: si uno forma parte de una intrusión va a la cuarentena y la contención alcanza a todos sus procesos.
- Un acceso lo prueban el kernel (la conexión de sshd desde esa dirección) o logind, nunca `who`: en muchos sistemas
  las cuentas locales pueden escribir en utmp. El origen de una intrusión es la dirección que escribió el sshd de root,
  o la de la sesión de sus propios procesos, y solo si el uid de acceso de esa sesión (`loginuid`) es el de la propia
  cuenta; nunca las demás sesiones de la misma cuenta. Un proceso que un administrador arrancó con
  `sudo -u <cuenta>` conserva el uid de acceso del administrador, así que la dirección del administrador nunca se toma
  como origen de la intrusión de esa cuenta: Arx deja el origen sin saber antes que bloquear a quien ejecutó `sudo`.
- El freno de seguridad limita las acciones automáticas por hora. Cada actor (una cuenta, un servicio, un contenedor)
  tiene su propio cupo, así que lo que gasta uno no lo pagan los demás:
  - por actor y tipo de acción: 10 sobre procesos, 20 sobre puertos, 6 sobre servicios y 6 sobre el resto, y como mucho 3
    de un tipo sobre la misma unidad o programa;
  - en total: 40 en todo el servidor, y un solo actor nunca cuenta más de 8. Pasado el total, Arx solo observa;
  - lo que viene de la red (bloquear una dirección) tiene cupos propios y nunca gasta estos;
  - lo que Arx no puede atribuir a nadie se contiene por lo que sí sabe (el proceso padre, el fichero, el tipo de
    hallazgo), y todo ello junto cuenta como un solo actor.

  Los hallazgos críticos conservan una pequeña reserva en cada nivel, y el freno se rearma solo.

  **Un actor que agota su cupo sigue contenido.** Lo siguiente que haga va a una sola contención suya, que crece con él
  y se deshace de una vez (`arx undo <id>`): sus procesos señalados, retenidos o sin red. Si las señales son inequívocas
  (un minero, una reverse shell, un programa solo en memoria…), una cuenta corriente queda además congelada entera 60
  minutos: sus sesiones, lo que tenga en cron, todo lo que corre. Un contenedor de Docker, Podman o nerdctl se congela
  entero cuando quien actúa en él es la cuenta que lo lleva. Nunca se congela entero un servicio (solo se paran sus
  procesos señalados; el servicio sigue), root, una cuenta que administra el servidor o que tiene abierta una sesión de
  administración, una cuenta del sistema, la sesión desde la que corre el propio Arx ni lo que marcaste en
  `out_of_bounds`. Si hoy ya la soltaste, las mismas señales no la congelan otra vez; una nueva, sí
  ([7.4](#74-arx-undo-deshacer-cualquier-cosa-que-arx-hizo-por-su-cuenta)). Quién es el actor lo dice el núcleo: la porción de cgroups de una cuenta, el
  contenedor, la sesión de entrada (sobrevive a `sudo` y a `su`, y es la dueña de las tareas de cron de esa cuenta), la
  cuenta del proceso o su unidad.
- Frenar una inundación tiene su propio límite por hora, para que un atacante no pueda agotar antes el
  freno de seguridad con acciones baratas.
- Una cuenta no se puede bloquear si eso dejara el servidor sin nadie que pueda administrarlo.
- Un origen de red que vuelve tras caducar su bloqueo se bloquea otra vez y más tiempo (hasta 7 días); cualquier otra
  amenaza que vuelve se escala a ti, no se vuelve a bloquear en bucle, y una con señales claras de daño se suspende otra
  vez y queda retenida. Un proceso retenido está en un cgroup congelado propio: `kill -CONT` no lo reanuda, ni matar a
  uno de sus hermanos, ni terminar su hilo principal. Esas celdas viven en `arxhold.service` (bajo `arxconfine.slice`),
  una unidad transitoria que arranca systemd con un `sleep infinity` que la mantiene. Si ese `sleep` muere, aunque sea
  con `kill -9` o a manos del OOM killer, la unidad sigue activa y no se pierde nada de lo retenido; **parar
  `arxhold.service` o `arxconfine.slice` termina todo lo retenido**. `arx undo` lo descongela y lo devuelve a su propio
  cgroup (su servicio, su sesión); si ese servicio o esa sesión ya no existe, lo termina, como habría hecho parar el
  servicio. Lo retenido no caduca, y desinstalar Arx lo suelta. Donde no hay congelador de cgroup, un proceso
  retenido que alguien reanuda se suspende de nuevo. Una cuenta que Arx bloqueó y alguien abre por fuera de `arx unlock` se bloquea otra vez.
- Perder el contacto con nuestros servidores nunca desarma Arx: la licencia falla abierta, como mucho
  a Core.

### 10.4 Inundaciones y saturación

Con el servidor agotado (miles de programas nuevos por segundo, la CPU o el disco al 100 %), Arx sigue en pie y lo
dice:

- **Si algún sensor pierde eventos, Arx da una alerta alta** («Arx está perdiendo eventos»), con qué
  sensores, cuántos, quién usaba la CPU y quién lanzaba más programas. En uso normal ningún sensor
  pierde ni uno.
- **La presión sostenida del kernel (PSI) en CPU, memoria o disco es un aviso medio** («servidor
  saturado»), con quién usa cada recurso.
- **Con `--enforce`, el origen de una inundación se frena, no se mata**: un usuario sin privilegios
  (todas sus sesiones), un contenedor o una unidad transitoria queda limitado al 20 % de un núcleo
  durante 30 minutos. Caduca solo, `arx unblock` lo levanta y un reinicio lo borra. Arx nunca frena un
  servicio del sistema, a root ni a un administrador (sudo, admin o wheel); esas inundaciones solo se
  avisan.

**Las inundaciones de red** se frenan por origen, en el núcleo, sin cortar a nadie:

- **Una dirección que abre conexiones nuevas a más de 100 por segundo, o que mantiene más de 300 a la vez**, la marca
  el propio núcleo, que la frena en ese mismo instante (una inundación es inequívoca: también sin `--enforce`; con
  `"observe_only": true` Arx solo te avisa): 5
  conexiones nuevas por segundo y no más de 300 abiertas. Lo que ya tenía abierto sigue funcionando, y quien comparte
  esa dirección (una oficina tras una IP pública) sigue entrando, despacio. Las demás direcciones ni se enteran. La
  marca se levanta 10 minutos después de que pare; `arx unblock <ip>` la levanta ya, y desde entonces Arx deja en paz
  esa dirección (`arx ai decisions --forget` lo deshace).
- **Nunca se frenan:** las redes privadas (un balanceador, tus contenedores), las direcciones del propio servidor,
  cualquier dirección con una sesión SSH autenticada y lo que pongas en `flood.allow`.
- **Las inundaciones SYN** desde orígenes falsificados las absorben las SYN cookies del núcleo, y Arx te lo
  dice. Si las SYN cookies están apagadas y la inundación deja fuera a los clientes legítimos,
  Arx las enciende (si no puede, te da la orden `sysctl`).
- **La tabla de seguimiento de conexiones llena** (el núcleo empieza a tirar conexiones nuevas) es un aviso alto con
  la orden que la amplía.
- **Las inundaciones HTTP**, desde los registros de nginx o Apache: una dirección de más de 20 peticiones por segundo
  que machaca una página o no para de fallar, y que el núcleo ve conectada (una cabecera `X-Forwarded-For` falsa no
  basta para frenar a otro), va al tarpit (unas 2 conexiones nuevas y 50 paquetes por segundo, una
  hora). Un rastreador variado y sin errores solo se avisa.

Medido en un servidor en la nube (Ubuntu 24.04, nginx, `--enforce`): una inundación de conexiones quedó en 5 por segundo desde el
segundo segundo; 450 conexiones sostenidas quedaron topadas; una inundación HTTP de 21.000 peticiones por segundo bajó
a 22 en un minuto. Un cliente legítimo desde otra dirección tuvo todas sus respuestas, a su velocidad de siempre,
durante las tres.

Umbrales en `/etc/arx/config.json`: `"flood": {"new_per_s": 100, "burst": 200, "concurrent": 300,
"throttle_per_s": 5, "http_rps": 20, "allow": ["203.0.113.0/24"]}`. `flood.enabled` y `flood.allow`
se cambian con `sudo arx config set`; los demás, como dice la sección 7.11.

---

### 10.5 Rootkits y malware con root

Un rootkit tiene que mentir igual por muchos caminos independientes a la vez. Arx hace la misma pregunta por canales
que pasan por partes distintas del núcleo y busca dónde no coinciden:

| Qué se esconde | Qué compara Arx | Cada cuánto |
|---|---|---|
| Código en el núcleo | la marca global de «taint» frente a los módulos de `/proc/modules`: un módulo que se quitó de la lista (Diamorphine) deja su marca (O fuera del árbol, E sin firmar) sin dueño visible | cada barrido |
| Ganchos | ftrace y kprobes en las funciones que listan procesos, ficheros o conexiones (`getdents`, `filldir`, `tcp4_seq_show`, `kill`…); un gancho cuyo dueño el núcleo no sabe nombrar es código de un módulo escondido | cada barrido |
| Memoria del núcleo | la memoria del propio núcleo (`/proc/kcore`): cada entrada de la tabla de llamadas al sistema debe apuntar al código del núcleo; 26 funciones con las que se listan procesos, ficheros o conexiones no deben empezar con un salto (un gancho en línea, el de los rootkits que evitan ftrace) ni llevar la llamada de ftrace si la propia lista de ftrace no las enseña (un gancho de ftrace escondido); y que kcore desaparezca después de haberse podido leer en este arranque ya es un aviso | al azar, cada 2-4 h |
| Programas BPF | las instrucciones de cada programa nuevo: helpers que solo usa un rootkit (escribir en la memoria de otro proceso, cambiar lo que devuelve una función del núcleo, mandar señales); programas que un proceso tiene abiertos y el núcleo no lista (la propia llamada `bpf()` enganchada) | los nuevos al momento; todos cada 5 min |
| Programas BPF que deciden (desde 0.1.3) | los que contestan por el núcleo (LSM) o cambian lo que devuelve una de sus funciones o una llamada al sistema: en qué función, y de quién es el programa (su servicio, su contenedor, su paquete). Los que solo miran, en la línea siguiente | cada 5 min |
| Sondas que miran (desde 0.1.3) | fentry y fexit, kprobes, uprobes en los ficheros desde los que se ejecuta Arx, freplace y ftrace: en qué función, y de quién son. Se comparan las listas de bpf(2), tracefs, debugfs y los descriptores perf de cada proceso; una sonda que ninguna explica es de un módulo o de perf | cada 5 min |
| Ficheros | cada carpeta del sistema (`/etc`, cron, systemd, `/root`, `.ssh`, `/tmp`, `/usr/bin`…) leída directamente de los bloques del disco (ext2/3/4, solo lectura) frente a lo que lista el sistema: un nombre que está en el disco y que a todo programa se le dice que no existe lo esconde algo dentro del núcleo | al azar, cada 2-4 h |
| Procesos | las listas de procesos de los grupos de control frente a `/proc`, por la librería de C y por la llamada al sistema directa: escondido en el núcleo, o por una librería cargada en todos los programas (`/etc/ld.so.preload`) | cada 5 min |
| Procesos que anunció el núcleo | cada proceso del que el núcleo avisa al empezar y al terminar (el conector de procesos que Arx ya escucha): uno que empezó, nunca terminó y que ninguna lista, señal o búsqueda admite que existe está escondido | cada 5 min |
| Puertos | un bind de prueba en cada puerto TCP y UDP frente a la lista de sockets del núcleo: un puerto ocupado que ninguna lista enseña es una puerta trasera o una conexión escondida | al azar, cada 2-4 h |

Medido con muestras reales: Diamorphine (módulo del núcleo) y bad-bpf (eBPF, `bpf_probe_write_user`) avisaron en 3
segundos, libprocesshider (`LD_PRELOAD`) en 17; `arx triage` ve cada uno por al menos dos canales. En Rocky 9 la
comprobación de la memoria del núcleo nombró las tres llamadas al sistema que sustituye Diamorphine (62 `kill`, 78
`getdents`, 217 `getdents64`), y no encontró nada en Ubuntu 24.04, Debian 13 y Rocky 9 limpios (0,4-0,9 s de CPU una
vez por arranque para encontrar los símbolos del núcleo, menos de 1 ms después). Con Diamorphine escondiendo
`/etc/diamorphine_secret_cfg` y un fichero de `/root/.ssh`, la lectura del disco encontró los dos (36 ms para 26
carpetas; nada en los tres sistemas limpios).

Contra Singularity, un rootkit para núcleos 6.x hecho para burlar unhide, chkrootkit, rkhunter y las herramientas
eBPF (se esconde de `/proc/modules` y `/sys/module`, borra la marca de taint, filtra `/proc/kcore`, `/proc/kallsyms`,
`cgroup.procs` y sock_diag, y esconde sus ganchos de la lista de ftrace), en Debian 13: cinco avisos críticos por
cuatro canales independientes, en 10 s: el proceso escondido (el núcleo avisó de él), su puerto escondido 8081 (el
bind de prueba), dos ficheros escondidos (la lectura del disco) y `/proc/kcore` tapado.

Cuando el núcleo miente, el aviso lo dice (crítico): aísla el servidor y reinstálalo desde una imagen de confianza. Los avisos de Arx salen por sus propios canales y por el testigo (sección
11.9). Para aceptar una herramienta legítima que engancha una de estas funciones: `sudo arx accept <id>`.
Desde un sistema de rescate, `arx verify-disk` enseña qué se cambió en el disco antes de reinstalar (sección 11.18).

Mejor que cazar un rootkit es que no entre. La puntuación de seguridad (`arx proposals`, `arx doctor`) comprueba los
tres ajustes del núcleo que cierran esa puerta, y dice por qué y cómo. Arx nunca los activa por su cuenta, porque
ninguno se deshace sin reiniciar; el lockdown es una propuesta que aplicas tú (sección 11.5):

- **Lockdown (`lockdown=integrity` en el arranque):** ni root puede escribir en la memoria del núcleo, cargar código
  sin firmar ni usar `bpf_probe_write_user`, con lo que los rootkits eBPF les mienten a los programas. Antes comprueba
  que tus módulos están firmados. Donde Arx sabe escribir la línea de arranque, lo hace
  `sudo arx proposals apply boot:lockdown-integrity`.
- **Ningún módulo nuevo (`kernel.modules_disabled=1`):** con todo cargado, nadie puede cargar un módulo hasta el
  próximo arranque: ningún rootkit de núcleo, y tampoco un driver nuevo. Ponlo en una unidad que corra después de
  `systemd-modules-load`.

**Dónde van los programas de Arx en el núcleo.** Lo que permite a Arx frenar en el núcleo lo que paró por ransomware, que
no se le pueda matar sin tu cuenta y lo que cuentan las secciones 10.6 y 10.7 son programas eBPF pequeños que contestan,
antes de cada operación, si sigue adelante. Donde `bpf` está en la lista `lsm=` del núcleo (Debian 13 y Rocky 9 lo traen
así) van en sus ganchos LSM; donde no está (Ubuntu 22.04 y 24.04), en la función del núcleo que llama a cada uno de esos
ganchos, en x86_64 desde Linux 5.7 y en arm64 desde 6.4. Son los mismos programas y protegen igual: no hay nada que añadir
al arranque. `arx protect status` y `arx doctor` dicen cuál de los dos usa este servidor.

### 10.6 La cobertura del núcleo: escaladas, memoria, borradores (desde 0.1.2)

Arx ya escuchaba el conector de procesos del núcleo por cada programa que arranca; ahora escucha además cada cambio de
cuenta (`setuid`, un programa set-uid, o el fallo del núcleo que usa un exploit) y sabe **por qué** cada proceso es
root: un programa set-uid de un paquete (sudo, su, pkexec, passwd…) o uno aprendido en la base, un padre que era root,
un servicio que vuelve al root que ya tenía, o que arrancó antes que Arx. Un paso a root sin ninguna de esas razones
es un exploit local: el proceso se para en menos de un milisegundo y se congela con lo que lanzó, y la historia de la
intrusión lo sigue contando como la cuenta de la que vino. Un proceso root en la sesión de quien no administra del que
el núcleo nunca avisó (credenciales escritas en memoria) se encuentra cada minuto. Un set-uid de root fuera de las
carpetas del sistema (Oracle, SAP, PBS en /opt) que solo root puede cambiar también es una razón, y se comprueba
después contra su paquete: si no lo instaló ninguno, llega un aviso alto y no se para nada.

Un programa set-uid es la razón del root que recibe **mientras el núcleo lo carga**, y de nada más. Arx lo lee en el
orden de los avisos del propio núcleo: el cambio de credenciales y, justo detrás, el final de la carga. Un programa
cargado sin sus poderes (`no_new_privs`, un proceso trazado, un montaje `nosuid`) no es razón de un root que llega
después, y tampoco lo es uno que hace otra cosa antes de que su carga termine.

**Un programa que da poderes es una razón solo mientras sea el que se comprobó.** Cada vez que alguien ejecuta un
programa set-uid o set-gid, o uno con capacidades de fichero, aprendido o no, Arx lee su contenido como lo lee el
núcleo y lo compara con el que comprobó de ese fichero: el que instaló su paquete (el manifiesto sellado o la cabecera
firmada de rpm) o el que hay en el disco. La fecha y el tamaño nunca valen como prueba. Se compara al ejecutar el
programa y otra vez cuando su proceso pasa a ser root del todo. Si es otro, el aviso es crítico, se para el proceso de
la cuenta que no administra y Arx saca el fichero de la memoria del núcleo: la ejecución siguiente vuelve a leer el del
disco.

Con el gate en modo `prevent`, lo que el núcleo tiene en memoria al ejecutar el programa se compara antes, para todas
las cuentas, root incluida. Si es otro contenido, Arx lo saca de la memoria y lo lee otra vez: si casa, corre; si no,
nadie ejecuta ese programa hasta que case (termina los procesos que lo tienen cargado o reinicia, y reinstala su paquete
si sigue sin casar). Lo hace un hilo aparte: nada más del servidor espera por ello. Una actualización no es un aviso: la
versión nueva se comprueba contra su paquete antes de contar. Cada cuenta tiene un cupo de lo que se vuelve a leer por
ella (32 MiB por segundo, 128 MiB de golpe), muy por encima de cualquier uso normal; pasado, sus ejecuciones esperan su
turno, un segundo como mucho, y después se niegan. Si el servidor está demasiado ocupado para comparar en ese segundo,
el programa corre, se compara mientras corre y `arx doctor` dice cuántas y de qué cuentas cuando se repite.

**Qué niega el núcleo y qué solo apunta.** Con los programas de Arx en el núcleo (sección 10.5) y
`kernel.guard: enforce` (lo de fábrica):

| | Sesión de quien no administra | Servicio (sin sesión de inicio) | Sesión de un administrador |
|---|---|---|---|
| Hacerse root con una capacidad abusada (`setuid`) | **Se niega** y se para | **Se niega** y se para | Se apunta (informativo) |
| Tomar un grupo sensible (0, disk, docker, shadow, sudo, wheel, adm) con `setgid`/`setgroups`, desde el espacio de nombres de usuario del host | **Se niega** y se para | Se apunta | Se apunta (informativo) |
| Cargar un programa BPF, con lo que el núcleo pide para cargarlo (modguard) | **Se niega** | Se apunta | Se apunta |
| Abrir la memoria de sshd, sudo o un agente de claves | Se apunta (alto) | Se apunta (alto si su programa es de un paquete; crítico, y se suspende al lector, si no) | Se apunta (informativo) |
| Escribir un disco montado, BLKPG, su dispositivo de paso directo | Se apunta (alto) | Se apunta; se para solo desde un sitio temporal o un programa de ningún paquete | Se apunta (informativo) |
| Conectarse al agente de SSH de otra persona | Se apunta (alto) | Se apunta; se para solo desde un sitio temporal o un programa de ningún paquete | Se apunta (informativo) |
| Crear un espacio de nombres de usuario | Se apunta por cuenta (explica una escalada que le siga) | Se apunta | Se apunta |

Los grupos dentro de un contenedor con su propio espacio de nombres de usuario (LXC, Incus, los CT de Proxmox, Podman o
Docker sin root) no se miran nunca, y pasar a un grupo corriente (mpm-itk cambiando de vhost, el `krb5_child` de SSSD)
tampoco. Una transacción de paquetes (los binarios de verdad de dpkg/rpm/apt/dnf, por su inodo) es baja la lance quien
la lance. `sudo arx config set kernel.strict true` niega además las filas de memoria, discos y agentes
a las sesiones de quien no administra. Un programa con `cap_setuid`/`cap_setgid` aprendido en la base, o instalado por
un paquete y que sigue siendo el fichero que instaló (el `selinux_child` de SSSD desde la 2.10, también si se instala
después), pasa: el gate comprueba él mismo la capacidad en el fichero, el núcleo reconoce el fichero por su inodo y,
tras cada transacción de paquetes, el inodo nuevo entra en menos de un segundo.
`arx protect modules status` dice
en cada gancho qué niega y qué solo apunta.

**Quién cuenta como administrador.** Cada cuenta se comprueba por sí misma (el uid 0, los grupos de administración,
los derechos de sudo; con la pista de identidad, también pam_wheel, doas y los grupos de LDAP); «no administra» es que
la comprobación dijo que no, y una cuenta que no se puede comprobar es desconocida. Una sesión que se hizo root con un
`su`, `doas` o `pkexec` (con un programa que lanzar) autenticado, o con la orden que se le pidió a `sudo`, es de un
administrador antes que nada: un Debian sin sudo se administra con `su -`. Una copia de su, un proceso que escaló sin
razón o un ayudante de PAM que sudo lanza antes de autorizar nunca promocionan una sesión. Una cuenta desconocida solo
lo es dentro de su propia sesión (su user-<uid>.slice); un servicio que escribe un uid de inicio de sesión sigue siendo
un servicio.

Cuando el directorio (sssd, LDAP) no contesta, entrar no espera a Arx: la respuesta se busca aparte y, hasta que llega,
la cuenta vale lo último que se supo de ella, o como administradora si su propia sesión lleva un grupo de
administración. Pasado un minuto, a una cuenta de la que nunca se ha podido saber nada se le niega solo lo que no hace
ninguna cuenta que no administra (código en memoria sin fichero, un setuid propio); conserva su entrada, sus programas
y `sudo`, y deja de aplicarse en cuanto el directorio contesta. Mientras no se conozca ningún administrador en el
equipo, por esto no se niega nada a nadie.

**Salida de emergencia.** Si el núcleo niega algo legítimo, abre la ventana con una cuenta de Arx y aflójalo:
`sudo arx protect modules unlock` y después `sudo arx config set kernel.guard observe` (lo apunta todo y no niega
nada) u `off`. Editar config.json como root no lo afloja: el gate mantiene el modo más duro y avisa del intento.
`sudo arx config set kernel.strict false` va por el mismo camino.

Cada hora se vuelven a comprobar, sin caché, contra el resumen de su paquete ~50 programas y bibliotecas que un intruso
troyaniza (sshd, sudo, su, login, bash, ps, ls, ss, cron, systemd, PAM, libc, libssl, liblzma, libkeyutils…).

`arx proposals` añade, solo tras 14 días mirando (30 para cerrar del todo los espacios de nombres de usuario) y si nada
los usó: `kernel.io_uring_disabled` (nunca con PostgreSQL 18 configurado con `io_method = io_uring`), cerrar los
espacios de nombres de usuario a las cuentas normales (nunca mientras una unidad, también de usuario, tenga
`PrivateUsers=` o `DynamicUser=`) y `AllowAgentForwarding no` en sshd.

Un borrador que va despacio también se ve: además de la ventana de 20 segundos, cada proceso, sesión y cuenta lleva una
cuenta que se queda en la mitad cada hora, y unos 200 borrados netos en tres carpetas (dos o tres ficheros por minuto,
sostenidos) se juzgan como un borrador rápido. La firma de un formato (DER, lzma, TZif, cpio, un almacén de Java…) solo
avala un fichero del sistema si la estructura que anuncia se sostiene: `TZif` delante de bytes al azar encima de
`/etc/passwd` es destrucción. Las unidades transitorias (`systemd-run`) cuentan con las de quien las pidió; si no se sabe,
por cuenta.

### 10.7 El escudo del núcleo: ejecutar desde memoria, credenciales falsificadas, memoria con root, linaje (desde 0.1.2)

Con los programas de Arx en el núcleo (sección 10.5) y `kernel.guard: enforce`, el propio núcleo niega además, en la misma llamada al sistema:

| | Sesión de quien no administra | Servicio | Sesión de administración |
|---|---|---|---|
| Ejecutar un fichero sin nombre (memfd, `O_TMPFILE`, un borrado de /dev/shm), también con `ld.so /proc/self/fd/N`, y escribir la propia `/proc/self/mem` | **Negado** y parado | **Negado** y parado | Apuntado |
| Un intérprete que lee su programa de un fichero sin nombre (`python3 /proc/self/fd/3`); las tuberías y `-c` no se tocan | **Negado** | **Negado** | Se anota |
| Un programa set-uid de root que corre para otra cuenta y carga código que puede escribir alguien que no es root (PwnKit, Looney Tunables, `sudo --chroot`) | **Negado** | **Negado** | **Negado** |
| Una credencial de root que no dio ningún camino legítimo (DirtyCred, el `commit_creds` de un exploit) | **Negado** y parado | **Negado** (a sshd, systemd y journald no se les para nunca) | **Negado** |
| `/proc/kcore` | **Negado** | **Negado** | Con la autoprotección puesta, **negado** sin una ventana abierta; si no, apuntado |
| BPF que escribe en otro proceso | **Negado** | **Negado** | Apuntado |
| `/dev/mem`, `/dev/port` | **Negado** | Apuntado (negado si el núcleo no tiene `STRICT_DEVMEM`) | Con la autoprotección puesta, **negado** sin una ventana abierta; si no, apuntado |
| Cargar BPF que lee la memoria del núcleo; leer el swap | **Negado** | **Negado** si su programa lo puede escribir alguien que no es root o vive en memoria o en un tmpfs; si no, apuntado, y negado en el host con `--enforce` y la base madura salvo lo aprendido o aceptado. Con la autoprotección puesta, el swap **negado** sin una ventana abierta salvo a las herramientas de discos del sistema y a lo que aceptaste | Con la autoprotección puesta, **negado** sin una ventana abierta (las herramientas de discos del sistema pueden leer el swap); si no, apuntado |
| Cargar un programa de BPF de traza, con la autoprotección puesta | **Negado** sin una ventana abierta | **Negado** sin una ventana abierta, salvo que este servidor ya lo cargara, que sea un agente conocido de su paquete o que lo aceptaras | **Negado** sin una ventana abierta |
| Cargar un módulo sin una firma que el núcleo acepte, con la autoprotección puesta | **Negado** sin una ventana abierta | **Negado** sin una ventana abierta, salvo que este servidor ya usara módulos así | **Negado** sin una ventana abierta |
| Cargar un núcleo para kexec, o uno de volcado que no sea el del kdump de tu distribución, con la autoprotección puesta | **Negado** sin una ventana abierta | **Negado** sin una ventana abierta | **Negado** sin una ventana abierta (`arx protect modules unlock`) |
| Hibernar | Con la autoprotección puesta, **negado** sin una ventana abierta, salvo que este servidor ya hubiera hibernado o lo permitiera una cuenta (`arx protect hibernate`); si no, apuntado | Igual | Igual |
| MSR, puertos de E/S, PCI (lo que negaría el lockdown del núcleo) | Apuntado | Apuntado | Apuntado |

Los runtimes de contenedores siguen funcionando: runc ejecuta desde memoria una copia sellada de sí mismo, y esa copia
pasa solo cuando Arx la ha verificado como runtime; un runtime en otro sitio (k3s, rke2, un snap, /opt) se encuentra
junto al motor de contenedores en marcha o en su configuración, y uno que nadie conocía se aprende la primera vez que
ejecuta su propia copia sellada. Los compiladores JIT (.NET, libffi) siguen funcionando. Falco, Tetragon, bpftrace y
systemd instalados como paquetes pueden cargar BPF que lee la memoria del núcleo, y Arx también: una excepción por
nombre solo vale para un fichero de un paquete que está como lo instaló (una copia con el mismo nombre no la hereda),
y ninguna excepción ayuda a una sesión que no administra. Cualquier otro servicio que lo haga se aprende mientras
madura la base (un programa de los directorios del sistema) o con `arx accept`; lo mismo un programa set-uid y una
biblioteca que deba cargar.

**Lo que hace cada servicio (desde 0.1.3).** Tres cosas poco comunes se aprenden por servicio y programa: que un intérprete
que no genera código por su cuenta convierta memoria en código (`execmem`), que un intérprete lea su programa de un fichero
que puede escribir alguien que no es root (`scriptw`) y que un programa cargue una biblioteca así (`libw`). Mientras madura
la base (siete días, para cada una de las tres) Arx solo toma nota; lo que hizo cada servicio se guarda por el nombre de su
unidad (las instancias de una plantilla lo comparten) y la ruta de su programa, así que vale tras reiniciar y tras actualizar
el paquete. Después, algo nuevo es un hallazgo `unit_power` y, con `kernel.guard: enforce`, se niega, solo a un servicio
que ya se terminó de observar y al que Arx ya vio arrancar entero, y nunca mientras se instala un paquete o con una ventana de
mantenimiento abierta. Lo que un servicio ya tenía cargado cuando arrancó Arx se lee de su memoria y se aprende igual.
`arx accept` lo añade a ese servicio y vale en segundos (si ya se le había negado algo, hay que volver a arrancarlo). Java, Node.js, .NET, LuaJIT, PyPy, Ruby con YJIT y PHP con
`opcache.jit` generan código como parte de su trabajo, así que su memoria no se mira. Lo que ejecutan cron y at es de cada
cuenta y nunca se niega; un guion que puede cambiar una cuenta distinta de la que lo ejecuta es un hallazgo `unit_power` bajo,
uno por guion, y `arx accept` lo deja como conocido.

Otras dos se aprenden durante catorce días, por lo que se pide y no por programa: abrir un socket de una familia poco común
(`netfam`: Bluetooth, AF_ALG, TIPC y parecidas) y hacer que el núcleo cargue un módulo que no estaba (`autoload`). Cada servicio
tiene su lista; las sesiones de las personas comparten una, así que lo que usó cualquiera de ellas sigue valiendo para todas; los
contenedores comparten otra, y en ella lo de root se apunta y no se niega. A root fuera de un contenedor no se le mira, ni
tampoco a los módulos que el núcleo pide por su cuenta. `sudo arx config set kernel.autoload observe` solo lo apunta, y pide la
misma ventana que `kernel.guard`.

Tomar otro proceso para leer o cambiar su memoria (`traceproc`: ptrace, process_vm_readv y process_vm_writev,
`/proc/<pid>/mem`, una copia de uno de sus ficheros) se aprende igual durante catorce días, por servicio y programa. Mirar un proceso
como lo hacen los monitores (su estado, sus mapas, su programa o sus ficheros abiertos) no cuenta, ni tampoco lo que hace un
servicio con sus propios procesos, con los que lanzó él o, si es un motor de contenedores instalado con su paquete, con los de sus
contenedores. El hallazgo dice qué proceso era y de qué servicio.

También los programas que cada servicio carga en el núcleo (`bpfload`), por su tipo, dónde se enganchan y si leen la memoria del
núcleo, escriben en la de los procesos o pueden cambiar lo que devuelve una función del núcleo. Uno nuevo que pueda hacérselo a una
función de seguridad o a una llamada al sistema es un hallazgo alto aunque se permita. De un contenedor cuenta la imagen, sea cual sea su nombre o su versión: una imagen nueva
en el servidor da un solo hallazgo, y una vez aceptada se aprende lo que cargue durante catorce días. Durante un día tras
actualizarse el servicio, la imagen o el núcleo, lo que cargan se vuelve a aprender. Hace falta Linux 5.11 o posterior.

**Linaje.** Dos marcas que el núcleo pasa a cada hijo antes de que corra (basta con BTF): la de un
proceso que Arx va a retener, para que lo que lance en el microsegundo antes de su celda congelada (también con doble
fork) entre en la celda; y la de un proceso que ejecutó algo dentro de un contenedor o de un chroot, que la conserva
aunque salga de su cgroup, haga doble fork o entre en todos los espacios de nombres del host (un espacio de pids propio
sobre la raíz del host, como `PrivatePIDs=` de systemd o `unshare -p`, no es un contenedor). Ejecutar con la raíz del
host llevándola es un escape probado: una shell, un intérprete o una herramienta de red ahí es siempre crítico, y el
contenedor se congela con `--enforce` si se soltó algo en él o su imagen es nueva (no corría mientras la base maduraba y
su escape nunca se aceptó); desde una imagen ya conocida es crítico sin congelar (algunos drivers de almacenamiento
entran en el host con `sh`), y esa shell se acepta aparte (`arx accept` sobre esa alerta). El `mount` de un driver de
almacenamiento es alto y se aprende con `arx accept`.

El linaje y sus rastreadores quedan clavados en bpffs (`/sys/fs/bpf/arx`): un reinicio o una actualización del gate de
Arx no deja hueco (mientras no está, el núcleo sigue apuntando la identidad legítima de cada hilo y el gate siguiente la
retoma con credforge aún armado), y lo que ya corría en un contenedor cuando los mapas se crean de nuevo se marca desde
/proc. Mientras el gate vive, solo Arx puede quitar lo clavado o tomar sus mapas (un intento es una alerta crítica).
Desinstalar Arx quita lo clavado.

Cuando credforge se arma sin esa continuidad (el primer arranque tras encender, o otra forma de sus mapas), Arx mira
de dónde salió cada proceso que ya corre como root: un padre root, un programa set-uid de
root (sudo, su) o una elevación que apuntó el journal (pkexec, doas) lo explican; un root cuyo padre no es root, desde
un programa que no es set-uid y sin rastro, es lo que deja un exploit del núcleo, y es un aviso medio
(`root_unexplained`). El gate arranca antes que ssh, cron y las sesiones, así que al encender no
hay nada que clasificar. Docker dentro de un contenedor: su propio runc se exime por su inodo solo si es el que trae su
imagen (no está en la capa escribible de su overlay); uno cambiado no se exime y `arx status` lo dice.

**Árboles valiosos (opcional).** Para carpetas cuya pérdida dolería (compartidas, volcados de bases de datos,
documentos), el núcleo puede frenar a quien las vacía: cada cuenta puede borrar, renombrar, truncar o escribir como
mucho su presupuesto de ficheros cada `window_s` segundos dentro de cada árbol (cada fichero, una vez por ventana, al
escribirlo); pasado eso recibe EPERM hasta que pase la ventana, y una alerta alta dice quién y dónde, hasta dónde llegó y
la orden exacta para fijar el presupuesto de ese árbol. Una sesión con la ventana de una cuenta de Arx abierta (`sudo arx
protect unlock`) no se frena: lo que cambia se sigue contando y, al cerrarse la ventana, un aviso bajo dice cuántos
ficheros tocó en cada árbol. Una carpeta (o un
enlace duro de un fichero) de dentro de un árbol solo sale de él desde la sesión que abrió una ventana con una cuenta de Arx (`sudo arx protect
unlock`): cuenta uno y se avisa; si no, el movimiento recibe EPERM y un aviso dice cómo hacerlo. Moverla a otro sitio del
mismo árbol cuenta uno, y una carpeta creada en los últimos 10 minutos (un archivo desempaquetado, por ejemplo) se mueve
sin más. Solo cuenta lo que destruye:
ficheros con datos que no se crearon en los últimos 10 minutos, también el que un renombre sustituye (los temporales y
los nuevos no, tampoco los hechos con `O_TMPFILE`), y un gestor de paquetes verificado no cuenta. Un directorio del
sistema (`/etc`, `/usr`, `/var/log`…) no se toma como árbol.

Escribir por una proyección compartida en memoria también cuenta, aunque se hiciera antes. Pasado el presupuesto, el
proceso que escribe se detiene (SIGSTOP), y Arx lo reanuda al acabar la ventana; hasta entonces solo lo puede reanudar
una sesión con la ventana de una cuenta de Arx abierta (desde ahí ya no se retiene), y si sigue escribiendo una vez
detenido, o lo están depurando, se termina. Una alerta alta dice qué proceso (su pid y desde cuándo corre), la orden
para subir el presupuesto de ese árbol y cómo reanudarlo. Las peticiones que intercambian o mueven bloques entre dos ficheros
(`EXT4_IOC_MOVE_EXT`, `XFS_IOC_SWAPEXT`, `XFS_IOC_EXCHANGE_RANGE`, `F2FS_IOC_MOVE_RANGE`…) cuentan en una cuenta propia
en un disco con árbol. Borrar un subvolumen de btrfs dentro de un árbol, desde una carpeta de encima o por su id en un
disco con árbol pide una ventana, y también uno de bcachefs en un disco con árbol. Por el servidor NFS del núcleo, la
cuenta que presenta cada cliente cuenta aparte, también de la cuenta local con su número. Un árbol que es un
subvolumen de btrfs es ese subvolumen, no el resto del disco. La carpeta del árbol y las de encima tampoco se renombran
sin ventana. Un árbol es la carpeta a la que llevaba su ruta (por el nombre que le diste, también por un enlace): si la
ruta deja de llevar a ella (renombrada, sustituida, un enlace cambiado, algo montado encima, un disco que no se ve
montado), Arx sigue protegiendo las dos, también tras reiniciarse, y un aviso medio lo dice. Solo `sudo arx protect
tree-accept <árbol>` (una cuenta con configure) hace que tome lo que hay ahora en la ruta, y soltar la de antes siempre
se avisa.

**El presupuesto aprende.** Un árbol que añades sin `budget` propio pasa sus primeros 7 días de vigilancia (el tiempo
que Arx está en marcha: un reinicio sigue donde iba, y cambiar la hora no lo acorta ni lo alarga) aprendiendo, mientras
Arx guarda el pico de cada cuenta por ventana. Después, cada cuenta que vio queda en el doble de su pico, nunca por
debajo de `budget` (el de toda cuenta que no vio), y ya no sube solo. Una ventana que se dispara muy por encima de lo
que esa cuenta hacía no se aprende y es un aviso medio, y una muy por encima de `budget` es un aviso alto con la orden
para aceptarla: puede ser un cifrador. Los árboles que ya tenías al actualizar se quedan con `budget`. Un árbol
que se añade dentro o encima de uno que ya aprendió (o la misma carpeta por otra ruta) parte de lo que aprendió ese. Lo
aprendido se guarda sellado y en el registro encadenado: un fichero cambiado o borrado no sube un presupuesto ni vuelve
a empezar el aprendizaje. `arx doctor` dice en qué punto está cada árbol (aprendiendo, día n de 7; fijado; el
presupuesto general). El presupuesto propio de un árbol siempre manda: `sudo arx config tree-budget /var/lib/kafka
2000` (o `auto` para volver a
lo aprendido; subirlo pide tu cuenta de Arx). Con `snapshots`, Arx hace una instantánea de solo lectura cada hora y al frenar, si el árbol es
un subvolumen de btrfs o un dataset de ZFS (guarda las 24 últimas; ext4 y XFS no tienen, y lo dice una vez).

```json
"kernel": {"valuable": {"trees": ["/srv/compartida", "/var/lib/kafka", {"path": "/var/backups", "budget": 800}],
            "budget": 200, "window_s": 60, "snapshots": true}}
```

Un agente SSH se reconoce por quién escucha en su socket (un ssh-agent, gpg-agent o sshd verificado), sea cual sea su
ruta. El `strace` de root de un administrador sobre la sesión SSH de un usuario ya no le quita la protección mientras
dura. `systemctl stop '<patrón>'` se expande en el instante en que se ejecuta, antes de que se paren las unidades.

Salida de emergencia: la misma que en la sección 10.6 (`kernel.guard observe` con la ventana de una cuenta de Arx).

### 10.8 El libro de accesos: cada acceso SSH, visto desde tres sitios (desde 0.1.3)

Un acceso SSH deja rastro en tres sitios: lo que sshd escribe en el registro del sistema, la sesión que el núcleo ve
empezar y la respuesta de la biblioteca de contraseñas. Arx pone los tres juntos en cada acceso, solo y sin nada que
configurar, y avisa cuando dos se contradicen.

| Comprobación | Qué compara | Aviso |
|---|---|---|
| Llaves | La llave que sshd dice que aceptó, con lo que autoriza llaves en este servidor: los ficheros de la cuenta, `AuthorizedKeysCommand`, las autoridades de confianza y sus principales, con las opciones del sshd que está en marcha | `access_key_unknown` |
| Sesiones | Cada sesión que el núcleo ve abrirse dentro de sshd, con los accesos del registro del sistema. Arx escribe antes una línea propia en el registro y la vuelve a leer, así sabe que el registro está anotando | `access_unlogged` |
| Contraseñas | Cada acceso con contraseña, con el resultado que dio la `libcrypt` del sistema entre el principio de esa conexión y el acceso | `access_password_unmatched` |

Los tres avisos son críticos y llegan por los canales de siempre; Arx no cierra nada por su cuenta. Las contraseñas se
comparan dentro del gate de Arx: ni la contraseña ni su resultado guardado se escriben, se imprimen ni se
envían.

Un acceso solo se juzga con datos sanos por los dos lados. Los usuarios de un directorio (sssd, winbind) se reconocen
por la línea que su módulo PAM escribe en el registro del sistema al aceptarlos. Los códigos de un solo uso y los módulos
PAM de un paquete, o que ya estaban al sellar el servidor, cuentan como lo que son: otra forma de entrar que pusiste tú.
Un acceso cuyos ficheros cambiaron entretanto se cuenta aparte, con el motivo.

`arx status` y `arx doctor` enseñan una línea por comprobación, con cuántos accesos cuadran, cuántos no y cuántos se
contaron aparte y por qué:

```
llaves con lo que autoriza sshd: 41 cuadran, 0 no
sesiones con el registro del sistema: 44 cuadran, 0 no
contraseñas con la biblioteca de contraseñas: 3 cuadran, 0 no
```

Los módulos PAM compilados en este servidor (los de `/usr/local` y los que `/etc/pam.d` nombra con su ruta) se sellan con
la base como los de los paquetes: uno nuevo o cambiado es un aviso crítico, y `arx accept` toma el tuyo como conocido.

## 11. Herramientas

### 11.1 `arx canaries`: señuelos

```bash
sudo arx canaries plant                          # en el home de cada usuario y en /root
sudo arx canaries plant --in /srv/data --in /opt/app
sudo arx canaries list
sudo arx canaries check                          # comprobarlos ahora
sudo arx canaries baits                          # los cebos contra ransomware: dónde están
sudo arx canaries baits place                    # ponerlos ya (Arx lo hace solo cada 6 horas)
sudo arx canaries baits remove                   # quitarlos todos y dejar de ponerlos (pide tu cuenta)
```

Los señuelos son ficheros que un intruso querría abrir (`.aws_credentials`, `id_rsa_backup`,
`db_dump.sql`, `.env.prod`, `wallet.dat`), creíbles e inertes, cada uno con un token único. Nadie
legítimo los abre, así que cualquier acceso es una señal fuerte. Con auditd, la alerta nombra el
programa que lo abrió; sin él, las lecturas se notan por la hora de acceso. Un señuelo borrado también
es una alerta alta.

**Los cebos contra ransomware** son otra cosa, y Arx los pone solo desde el primer minuto. En cada carpeta de datos con
ficheros (las raíces de datos: `/home`, `/srv`, `/data`, `/mnt`, `/media`, las compartidas de Samba,
las exportaciones NFS y `ransomware.roots`; nunca lo que sirve un servidor web; hasta 500 carpetas, las más llenas
primero), un documento oculto y verosímil (`.docx`, `.xlsx` o `.pdf`, válido, de decenas de KB, del dueño de la
carpeta), con un nombre elegido para que el listado de la carpeta lo devuelva **el primero**:

- En ext4, el orden en que un programa que recorre una carpeta recibe sus nombres es el de un hash de cada nombre, con
  una semilla del sistema de ficheros. Arx lee esa semilla del disco (solo lectura) y elige un nombre cuyo hash quede
  por debajo de todos los de la carpeta, y comprueba que el listado de verdad lo da el primero. En otros sistemas de
  ficheros (XFS, btrfs) el cebo es el primero por orden alfabético, para los cifradores que ordenan antes de cifrar.
- Los discos de datos montados bajo las raíces de datos (XFS, ext4, btrfs) también llevan cebos. Las carpetas de red y
  FUSE nunca: lo que cifra ahí corre en otra máquina.

El núcleo espera a Arx antes de dejar que alguien abra un cebo (`arx-gate`, una marca de permiso de fanotify en cada
cebo y en nada más: el resto del disco no paga nada):

- **Para escribir:** se niega la apertura y el proceso se para antes de tocar un byte; después el guardián lo congela
  con lo que lanzó, también sin `--enforce`. Cuando el núcleo no deja ver la intención a tiempo, Arx para el proceso,
  deja pasar la apertura y mira lo que obtuvo: si puede escribir, sigue parado sin haber escrito nada.
- **Para leer** (una copia de seguridad, `grep -r`, Samba): se permite y ese proceso queda señalado 10 minutos: un
  fichero cifrado que escriba en la carpeta del cebo, o un documento destruido en cualquier sitio, bastan para
  congelarlo. Una copia de seguridad que escribe su repositorio cifrado en otra parte no se ve afectada.

Arx nunca aprende ni avisa de sus cebos como ficheros nuevos, y repone el que alguien tocó o borró. Un cebo que
alguien enlazó en otra carpeta, al que dio más permisos, o que abre alguien que no es su dueño ni root, no para a nadie
(podría ser una trampa para otro usuario): Arx avisa y pone uno nuevo. `arx service uninstall` los quita todos. Para
apagarlos: `sudo arx canaries baits remove` (o `"ransomware": {"canaries": false}` en la configuración).

**El freno en el núcleo** (donde Arx tiene sus programas en él: sección 10.5). En el instante en que `arx-gate` para un proceso por ransomware, el propio núcleo le niega,
a él y a sus hijos directos, escribir en un fichero regular o en un disco, abrirlo para escribir, truncarlo, borrarlo,
renombrarlo o proyectarlo compartido y con escritura (EPERM). Aunque un cómplice le mande `SIGCONT` o descongele su
cgroup, no toca un fichero más; los pipes, los sockets y los terminales siguen funcionando, así que la sesión de la que
salió no se cuelga. Un lanzador que crea un proceso por fichero (que no sea una shell ni sshd) mantiene frenado todo su
cgroup mientras viva. Cuando Arx suelta el proceso (`arx undo`, un escritor que aceptaste), primero se quita el freno y
solo después se reanuda. Los programas se verifican y enganchan al arrancar el gate; el de cada `read()` y `write()`,
solo mientras haya algo frenado, así que si no, no cuesta nada. `arx status` lo dice (`freno núcleo`);
`"ransomware": {"kernel_brake": "off"}` lo apaga. Si algo frenado escribe, Arx da un aviso alto: algo lo reanudó.

Un cifrador es rápido: antes de que se note el primer fichero dañado pueden haber caído decenas. Por eso quien
reescribe, acorta, sustituye o borra varios ficheros tuyos que ya existían espera, dentro de esa misma llamada, mientras
`arx-gate` mira los anteriores: suele ser un milisegundo, una vez cada 16 ficheros, y unos 40 ms como mucho (160 ms al
acortar un fichero por su ruta). Un trabajo normal, por grande que sea, espera en total alrededor de un segundo de cada
diez como mucho. Si están enteros, sigue; si no, o si no se sabe, cada fichero se guarda antes de que cambie o se vaya.
Nadie se queda esperando: si `arx-gate` se reinicia, se retira o no contesta, la llamada sigue sola. Lo que un proceso creó él
mismo, `node_modules`, `git` y los servidores de bases de datos de un paquete no se guardan. A quien los deja ilegibles
se le para, salvo que haya copia de todos y quien los escribe sea un programa tal y como lo instaló su paquete (`gpg`,
`openssl`): entonces se avisa, una vez por trabajo, con el id para `arx recover` y de cuántos hay copia. Si algún fichero
se fue antes de poder copiarlo, el aviso y `arx status` dicen cuántos. Necesita Linux 5.12 o
posterior y los programas de Arx en el núcleo (sección 10.5); `arx status` lo dice (`guardia ráfaga`), y `"ransomware": {"burst": "off"}` lo apaga.

### 11.1.1 Canarios con eco externo (0.1.2)

Un canario con **eco externo** te avisa cuando una credencial que salió de este servidor se usa en cualquier sitio.
Lleva dentro de la credencial una dirección que solo existe para él. Cuando alguien prueba esa credencial desde su máquina, la petición
llega al relevo de la red de Arx, que sella el eco para que solo este servidor pueda abrirlo; la autoridad lo firma y
vuelve por el canal de vacunas. Arx abre entonces `canary_echo`, con la historia: *tu canario X se usó desde la red Y
(país Z) a tal hora*, lo que Arx vio en local (leído el … por la cuenta A con el programa P) o que no vio nada.
No depende de los sensores locales; basta con que el guardián siga bajando paquetes, o con
`sudo arx canaries echo` cuando vuelvas.

```bash
sudo arx canaries plant                          # planta también un cebo con eco por sitio (cuando el canal lo confirma)
sudo arx canaries echo                           # mirar ahora: zonas, cebos con eco, llave, ecos recibidos
sudo arx canaries rotate                         # tokens nuevos; los cebos viejos siguen escuchando un año
sudo arx canaries rotate --new-key               # también llave nueva (si pudieron leer el estado)
sudo arx canaries trust AS64512                  # un escáner de secretos tuyo: sus ecos son medios (pide tu cuenta)
sudo arx canaries known-reader /usr/bin/restic   # un respaldo tuyo que lee la llave de los canarios: sin aviso (pide tu cuenta)
sudo arx canaries own-zone eco.ejemplo.com       # cebos con un nombre de tu dominio, que oye tu testigo (pide tu cuenta)
```

**Qué se planta, sin romper nada tuyo.** Un cebo con eco por sitio (el home de cada usuario y `/root`), en turno:
credenciales de un almacenamiento compatible con S3 con su endpoint (`~/.aws/credentials.bak`, perfil `[backup]`), un
fichero de entorno de producción con una base de datos y una URL de búsqueda (`~/.env.production`), una configuración
de Kubernetes (`~/.kube/config.bak`), un token de npm para un registro con ámbito (`~/.npmrc.bak`) y credenciales de Git
(`~/.git-credentials.bak`). Nunca un fichero real, nunca uno que una herramienta cargue sola, nunca encima de algo que
exista, nunca en una carpeta que sirva un servidor web. El fichero es del dueño del home (modo 600), para que un intruso
que entre como ese usuario pueda leerlo, y se escribe solo cuando el relevo confirma su registro.

**Qué sale del servidor y qué vuelve.** Registrar un cebo envía un valor secreto de ese cebo y la llave pública para la
que se sellan sus ecos (una por cebo); el token del fichero se deriva de ese valor y no se puede volver atrás, así que
quien tiene el fichero no puede registrar el cebo ni reconocer su eco en el canal. Ni la identidad de tu servidor, ni su
nombre, ni su IP, ni qué cebos van juntos. Un cebo nuevo cuesta un poco de trabajo (o un ticket ciego, si el servidor
participa en la red de Arx: la autoridad lo firma sin verlo, así que nadie sabe qué servidor lo usó). La llave de la que
salen los cebos nunca deja el servidor y, donde la máquina tiene TPM, va sellada con él. Todo lo que Arx guarda de un
cebo con eco (su sitio, su inodo, su huella, lo visto de él) va cifrado con esa llave y nunca entra en el fichero de
reglas de auditoría de /etc, y los avisos nombran el cebo por su id (`cebo con eco 1a2b…`), nunca por su ruta: una copia
del disco, un respaldo o el registro de eventos no dicen qué ficheros son cebos (los cebos en sí sí están en la copia,
como cualquier fichero). `sudo arx canaries list` dice qué fichero es cada id. Un eco lleva la hora, la red (número y nombre del AS), el país y la IP de quien usó la
credencial, el tipo de cliente, su agente de usuario (100 caracteres) y el método; nada más. Se sella al llegar: ni la
base del relevo ni la autoridad lo tienen nunca en claro.

**Cebos con un nombre de tu dominio.** De serie, la dirección de un cebo es de la zona del eco de la red de Arx. Si tienes un
testigo (sección 11.9), los cebos pueden llevar un nombre de tu propio dominio y es tu testigo quien los oye: el nombre
parece el de otra máquina tuya y no sale en ninguna lista pública, el uso te llega sin pasar por el relevo, y no hay
nada que pagar ni cuenta que abrir. Tres pasos, una vez:

1. En el testigo: `sudo arx witness echo on`. Abre el puerto habitual de cada servicio: 5432 (PostgreSQL), 9200
   (Elasticsearch), 9000 (S3), 6443 (Kubernetes), 4873 (npm) y 8443 (Git). Ábrelos para todos en su cortafuegos. Si la
   máquina ya usa alguno, `--port es=9201` lo cambia y `--port git=off` deja fuera ese servicio.
2. En el DNS de tu dominio, una entrada: `*.eco.ejemplo.com` → la dirección pública del testigo. Cada cebo usa un nombre
   debajo de ella; ninguno tiene entrada propia.
3. En cada servidor: `sudo arx canaries own-zone eco.ejemplo.com`. Arx comprueba antes todo el camino (pregunta al DNS
   por un nombre que nadie ha usado, llama a cada puerto y confirma que quien contestó es tu testigo, por una palabra que
   solo saben los dos). Si falta algo, dice qué, y no cambia nada. Si todo está bien, rota los cebos.

`sudo arx canaries own-zone` sin nombre lo comprueba ahora y enseña el estado; `own-zone off` vuelve a la zona de la
red. Arx repite la comprobación cada 6 horas. Si el nombre deja de funcionar, los cebos nuevos vuelven a la zona de la
red hasta que funcione otra vez, y Arx te dice qué falló y cómo arreglarlo (`canary_echo_stale`: medio a las 6 horas,
alto a las 24). Un servicio cuyo puerto no contesta recibe su cebo de la zona de la red. Los cebos ya plantados siguen
escuchando, también después de rotar.

El testigo contesta lo que ese servicio contestaría a una credencial que no vale, y apunta la hora, la dirección, el
tipo de cliente y su agente de usuario. También avisa él, por sus propios canales, así que el uso te llega aunque el
servidor esté caído. De cada cebo solo guarda un resumen, el tipo y parte de su número público: ni su sitio ni sus
credenciales. En `canaries.trust`, usa redes (`203.0.113.0/24`) para estos cebos.

**Gravedad.**

| El eco vino… | Gravedad |
|---|---|
| de este mismo servidor (sus direcciones, o las de salida que ve el relevo, IPv4 e IPv6) | baja si Arx acababa de avisar de una lectura local de ese cebo; **alta** si no (un intruso dentro, o una herramienta tuya que copió el fichero) |
| de un origen de tu confianza (`arx canaries trust`) | media |
| de un escáner de secretos (TruffleHog, gitleaks, GitGuardian…) | **crítica**: así validan lo robado la mayoría de los intrusos |
| solo como una consulta DNS de su nombre | alta |
| de cualquier otro sitio | **crítica** |

Un uso es un aviso: los ecos de un mismo cebo, origen y red se juntan en episodios (más de 6 horas sin ecos es otro). Si
esa dirección tiene ahora mismo una conexión abierta con este servidor, la historia lo dice y propone
`sudo arx block <ip>`; Arx nunca la bloquea solo (puedes ser tú probando el cebo desde tu portátil). Si auditd vio qué
cuenta leyó el cebo desde una sesión de entrada, la historia de intrusión de esa cuenta recibe el eco como una señal
propia; es grave solo si esa sesión vino de la misma dirección que un acceso sospechoso de esa cuenta, y sola nunca
confirma una intrusión. Las lecturas de un servicio nunca se atribuyen a una cuenta.

**Arx te dice cuándo el eco necesita atención.** Sin un canal firmado y fresco durante 6 horas (media) o 24 (alta); una
llave que falta, se cambió o no abre en esta máquina (alta); el relevo inundado después de los tres primeros usos de un
cebo (alta: el cebo está en uso); un cebo registrado por otro (alta: el estado salió del servidor); una llave nueva que
no se pudo sellar al rotar (alta); y una lectura de la llave por algo que no es Arx: alta la primera vez que un programa
lo hace (y, con la llave en disco, los cebos se rotan solos con llave nueva); media una vez por episodio si vuelve el
mismo, como un respaldo nocturno (excluye de él `canary.keys`, o `sudo arx canaries known-reader <programa>`). También se
avisa de una llave en disco en una máquina con TPM.

**Arx es Arx por su proceso, no por su nombre.** Lo que la línea de órdenes
hace con los cebos y su llave (plantar, listar, comprobar, el eco, rotar) lo hace el guardián, el único proceso del que
Arx se fía; la respuesta vuelve sellada para esa orden. Sin el guardián en marcha, la orden lo hace ella y apunta su
proceso y una ventana corta, que el guardián solo acepta para lo que lee con retraso, de antes de arrancar. Fuera de eso,
`arx status` y `arx doctor` cuentan los cebos con eco sin abrir la llave.

El relevo guarda los ecos 7 días.

Configuración: `canaries.echo` (true/false, por defecto true) lo apaga; `canaries.trust` (lista de `AS…` o redes no
más anchas que un /16 o un /32 de IPv6); `canaries.known_readers` (programas, por su ruta completa: `arx canaries
known-reader`); `canaries.own_zone` (un nombre de tu dominio: `arx canaries own-zone`);
`canaries.echo_zone`, `canaries.echo_url` y `canaries.echo_pow_bits` son solo para un laboratorio.

### 11.2 `arx scan`: ¿es malicioso este fichero?

```bash
sudo arx scan /tmp/sospechoso.sh
```

Solo análisis estático: el fichero nunca se ejecuta. Arx mira su tipo, hash, tamaño, entropía, cadenas
y sus propias reglas, y responde `limpio`, `sospechoso` o `malicioso` con las reglas que coincidieron.
El código de salida 0 significa limpio. «Limpio» solo significa que ninguna regla coincidió. En
ficheros grandes lee el principio y el final, y lo dice.

**Tus reglas YARA** se suman al análisis: `sudo arx yara import reglas.yar|carpeta`, `arx yara list`,
`arx yara rm <fichero>`. Si el programa `yara` está instalado, Arx lo usa (todo YARA). Si no, su propio motor ejecuta
el subconjunto habitual: cadenas de texto con `nocase`, `wide`, `ascii` y `fullword`; cadenas hex con comodines `??` y
`?A`, saltos acotados `[n-m]` y alternativas; `/regex/` con `i` y `s`; condiciones con `and`, `or`, `not`,
`any/all/N of them`, `N of ($a, $b*)`, `#a > N`, `$a at N`, `filesize` y `uint8/16/32(be)()`. Los módulos
(`import "pe"`), los bucles `for … of` y otras construcciones se rechazan al importar, con el motivo: una regla leída a
medias que nunca casa daría una falsa tranquilidad. Una regla con `severity` baja o media en su meta la marca como
sospechoso; si no, malicioso. YARA corre solo en `arx scan`, no dentro del barrido del guardián.

### 11.3 `arx forensics`: informe sellado

```bash
sudo arx forensics                               # informe completo, guardado y sellado
sudo arx forensics --since 2026-11-20T00:00:00   # solo los incidentes desde entonces (UTC)
sudo arx forensics --verify /var/lib/arx/forensics/forensic-<id>.json
sudo arx forensics --indicators                  # solo IPs públicas, hashes y tipos de ataque
```

El informe reúne la cronología de incidentes, la contención activa, las acciones pendientes, la
evidencia en cuarentena y el contexto del host, y se guarda en `/var/lib/arx/forensics/`. Se sella con
una cadena de hashes y un HMAC con una clave local del host, así que se detectan las ediciones
posteriores. `--indicators` no contiene nada de tu host y se puede compartir. El registro mismo va sellado
(sección 11.10) y el informe ancla su cabeza.

### 11.4 `arx vaccines`

```bash
sudo arx vaccines              # aplicadas y rechazadas
sudo arx vaccines update       # comprobar ahora
sudo arx vaccines remove <id>
```

Actualizaciones firmadas con lo que aprendieron otros hosts con Arx. Cada una se valida en tu host
antes de aplicarse, y en Core una vacuna es un dato, nunca código. Tres canales, todos solo de descarga (de tu
servidor no sale nada), desde `https://telemetry.adsyslabs.com/vaccines/`:

- **Revisado** (una vez al día): firmado por la llave maestra de ASL, que vive fuera de línea. Direcciones, hashes
  de ficheros y reglas.
- **De los señuelos de ASL** (cada 15 minutos): lo que un servidor señuelo expuesto a internet acaba de confirmar (la
  dirección de un intruso, el hash de lo que dejó), para que proteja tu servidor en minutos. Lo firma una llave en la
  que la maestra delega como mucho 30 días, y tu host pone sus propios límites: solo direcciones sueltas y hashes
  (ni redes ni reglas), como mucho 5 vacunas de 50 direcciones por paquete y 500 direcciones vivas de este canal en
  tu servidor, y caducan a las 72 horas. Una dirección solo se toca si se conecta o escanea; bloquearla se puede
  deshacer.
- **De la red de Arx** (cada 30 minutos): direcciones que un jurado sorteado de otros Arx confirmó con sus propias
  pruebas (11.4.1). Lo firma la autoridad de la red con una llave en la que la maestra delega como mucho 30 días;
  tu host vuelve a contar los votos firmados antes de aplicar nada y pone sus límites: solo direcciones sueltas,
  caducan a los 7 días como mucho y nunca una dirección que tu servidor tiene por legítima. Lo que la autoridad deja
  de publicar se retira.

En todos los canales, **nunca se actúa contra una dirección que tu servidor tiene por legítima** (las suyas, sus
pasarelas, una sesión SSH abierta, un origen desde el que iniciaste sesión), también si pasó a serlo después de llegar
la vacuna. Una vacuna nunca cubre una red mayor que una /24 (IPv4) o una /48 (IPv6). Las reglas se comprueban en tu
host en un proceso aparte con límite de CPU, y se rechaza la regla cuyo retroceso podría colgar a Arx (desde 0.1.2,
con un coste acotado a 1024). Cada regla tiene su tiempo: la que hace retroceder a las expresiones regulares de Python
la responde un autómata de tiempo lineal que trae Arx (una pasada, sin retroceso), así que una regla lenta nunca tapa
a las demás y el fichero recibe su veredicto de verdad. Un fichero que derrota a los dos, frente a una regla que va
rápida con los programas de tu servidor, es «sospechoso» (está hecho para evadirla); una regla que también es lenta
con tus ficheros normales deja de aplicarse en tu servidor (aviso medio). Lo que no alcanzó el tiempo de un barrido
sigue en los siguientes. Si la maestra retira una llave delegada o una vacuna, la retirada viaja por dos caminos
independientes: dentro de cada paquete de los canales delegados, y en una lista que la maestra firma y publica en el
relevo de la red de Arx, que tu host baja antes que los canales. Llega a tu servidor en 15 a 30 minutos, no al día
siguiente. Esa lista caduca: desde que tu host ha visto una con caducidad, los canales delegados esperan a una lista
vigente antes de aplicar nada (Arx te lo dice una vez).

`"vaccines_decoy": false` en `/etc/arx/config.json` apaga el segundo; `"network": {"feed": false}`, el tercero;
`"vaccines_enabled": false`, todos. Los canales se abren con la versión que lleva la clave pública de ASL.
La sección 7.11 dice cómo editar ese fichero.

### 11.4.1 `arx network` (la red de Arx: jurado de pares)

```bash
sudo arx network                 # participación, IA, tamaño de la red y los informes de este host
sudo arx network join            # informar y juzgar como par (necesita un proveedor de IA)
sudo arx network leave           # dejarlo; sigues recibiendo lo que aprueba la red
sudo arx network sync            # una vuelta ahora: latido, informes pendientes, paneles y el canal de la red
sudo arx network reviews         # los casos que juzgó este host
sudo arx network preview <ref>   # lo que se informaría de un bloqueo (no envía nada, ni IA ni sandbox)
```

Los hosts que participan informan de los atacantes que confirman y, cuando les toca en el sorteo, juzgan lo que
informan otros Arx. Lo que aprueba un jurado llega a todos los Arx por el canal de la red (11.4). Participar es
opcional (`arx setup` lo pregunta; por defecto no) y necesita un proveedor de IA en el host: la IA revisa antes de
informar y antes de cada voto.

**Quién informa, y qué.** Tras una intrusión que confirmaron tus reglas (o un `arx blocks share`), la IA de tu host
mira la evidencia; la confianza la calcula el código (tiene que ser 80 o más) y la IA solo puede frenar el informe.
El informe va firmado con la llave de tu host y lleva la dirección, su tipo (el C2 de una intrusión confirmada, su
origen, un reincidente), las tácticas ATT&CK, una línea de tiempo de códigos de los detectores y el veredicto del
sandbox estático de las muestras. Nada más: ni nombres de máquina, ni cuentas, ni rutas, ni texto libre.
`arx network preview` enseña el informe y las muestras candidatas; cuáles viajan lo decide tu sandbox al enviar.

**El jurado.** Se sortea entre los pares elegibles (con IA, que participan y que la red ve desde hace 14 días o más
desde el mismo proveedor de red y el mismo país) con aleatoriedad pública (drand) de una ronda posterior a la llegada del informe: nadie elige a los jurados, ni quien
informa ni ASL. Ningún jurado comparte país, proveedor de red (ASN) ni rango de direcciones con quien informa, y hay
topes por proveedor, rango y país. Tamaño: 7 jurados y 5 confirmaciones mientras haya menos de 1000 elegibles; 15 y
9 (60 %) desde 1000; 25 y 15 desde 10 000. Quien no vota no confirma. Es una muestra al azar, no el 60 % de todos
los hosts en línea: escala, responde en horas y no en días, y los hosts falsos no pueden elegir al jurado (con un
10 % de falsos, la probabilidad de capturar un jurado de 15 es de unas 3 entre un millón).

**Qué hace un jurado.** Nunca contacta la dirección ni abre una URL. Mira su propia historia: intentos de inicio de
sesión desde esa dirección (una sesión TCP establecida, que no se falsifica con la dirección de otro), una intrusión
desde ella, sus propios bloqueos; y las muestras, cifradas solo para ese jurado, con su sandbox estático en un proceso
aislado (nunca se ejecutan, nunca se escriben en disco, nunca pasan por el `yara` del sistema). Los escaneos, los
SYN sueltos, UDP e ICMP no cuentan nunca: se pueden falsificar. Confirma solo con pruebas propias **y** con su IA de
acuerdo; la IA solo puede frenar. Un jurado para el que esa dirección exacta es un origen de inicio de sesión que aprendió
antes de sellar su línea base, al menos 7 días antes del caso, y nunca marcado, la veta: el caso pasa a una persona.

**Publicación.** La autoridad de la red (la lleva ASL) lo vuelve a comprobar todo (firmas, sorteo, recuento, una lista
de «nunca bloquear») y firma el canal de la red; el relevo solo acepta votos sobre paneles que la autoridad firmó con
una llave que delega la maestra, y tu host vuelve a contar los votos firmados antes de aplicar. Mientras la red sea
pequeña (menos de 200 elegibles o de 15 proveedores), una persona de ASL revisa lo que aprobó un jurado antes de
publicarlo. La red publica lo que los pares confirman con sus propias pruebas; de una dirección que solo ha visto tu
servidor, tu host te protege como siempre.

**Muestras.** `share_samples`: `"elf"` (por defecto: solo binarios ELF de la cuarentena de esa intrusión que tu
sandbox da por maliciosos), `"all"` (también scripts; un script puede llevar tus credenciales) u `"off"`. Como mucho
1 MiB y 3 por caso, cifradas para cada jurado (X25519 + ChaCha20-Poly1305): el relevo solo ve texto cifrado y lo
borra a las 72 horas.

**Coste y privacidad.** Como mucho `max_reviews_day` revisiones al día (10), cada una una llamada corta a la IA con
códigos y números; ninguna si se alcanzó el tope diario de tu IA. Las direcciones de los atacantes son datos
personales según el RGPD; se tratan por interés legítimo en la seguridad de la red (considerando 49). Para que los
jurados sean diversos, el relevo (un Worker de Cloudflare) guarda el proveedor de red de tu host, su país y un hash
con llave de su rango /16, nunca la dirección entera. Oposición y retirada: el contacto de `SECURITY.md`.

**Nodo verificado.** Lo que un host dice de sí mismo no prueba nada: quien monta una red ficticia es root en esas
máquinas y el código de Arx es público. Una firma de un tercero, sí. En Google Cloud, AWS, Azure, Oracle Cloud y Alibaba Cloud
el proveedor firma la identidad de cada instancia (Google: un token de identidad para el destinatario
`arx-network:<red>:<llave del nodo>`, válido una hora; AWS: el documento de identidad de la instancia y su firma RSA,
comprobada con el certificado de AWS de su región; Azure y Alibaba: un documento firmado que lleva un número sacado de
este nodo y este latido; Oracle: el certificado de la instancia y una firma hecha con su llave, que no sale de la
máquina). Donde nadie firma nada, vale el certificado que el fabricante grabó en el TPM del servidor: la autoridad deja
un reto que solo ese chip puede abrir. Con `network.attest` en `"auto"` (por defecto), un host que participa pide esa
prueba a su propio servidor de metadatos en cada latido y la manda **cifrada para la autoridad de la red** (el relevo
solo ve texto cifrado). La autoridad guarda solo lo que concluye: el proveedor, el país y un resumen del id de la
instancia; nunca el token, la cuenta, el proyecto, el certificado del TPM ni el nombre de la máquina. En Oracle Cloud,
cuando la autoridad necesita las raíces de tu región, el host habla además con el servicio de identidad de Oracle
(`auth.<región>.oraclecloud.com`). Un nodo está *verificado* cuando la firma es buena, el proveedor es aquel desde el
que Cloudflare lo ve conectarse y la región está en el país que ve Cloudflare (con un TPM, cuando el chip contesta a su
reto); una instancia, o un chip, verifica un solo nodo. Un nodo verificado **no tiene más peso** en el sorteo: el peso
premiaría alquilar máquinas en la nube (la forma más barata de falsificar muchos hosts) y concentraría los jurados en
unos pocos proveedores. Se muestra en cada jurado de un panel, así cada host ve cuántos de los que confirmaron estaban
verificados. Un nodo que presenta una prueba falsificada, o hecha para otro nodo, no puede informar ni juzgar. Los hosts
de otros sitios sin TPM (Hetzner, OVH, tu propio hardware) participan exactamente igual que antes. `arx network status`
dice qué manda tu host.

Un host informa desde el proveedor y el país desde los que lleva 7 días o más enviando latidos (un informe desde
otro sitio se rechaza).

```json
"network": {"participate": true, "max_reviews_day": 10, "share_samples": "elf", "feed": true, "attest": "auto"}
```

**Jurado de latidos (0.1.2).** Una llamada periódica a casa hacia una IP a pelo (un latido que pasó dos de tres
pruebas) puede volverse un informe de tipo `beacon` que solo lleva la IP, el puerto, el periodo, los latidos y las
pruebas; nunca de un contenedor ni hacia una dirección de CDN (lo comprueban también la autoridad, los jurados y el
receptor de vacunas). La autoridad solo abre el caso cuando hosts con la antigüedad de un jurado informan del mismo IP
y puerto con un periodo compatible en 72 h, desde tres sistemas autónomos distintos. Esos informantes y sus redes
nunca son jurados de ese caso. Cada jurado vuelve a comprobar los informes firmados y mira su propio host: hace falta
que al menos dos jurados vean ellos mismos el latido, y su voto lleva su propia serie, de la que cada receptor
recalcula las estadísticas (periodo, latidos, regularidad); tienen que tener sentido y casar con el periodo del caso.
La serie va comprometida de antemano: cada latido de un host a la red lleva un resumen con sal de las series que ve, y
un voto solo cuenta con una serie comprometida antes de que existiera el caso. Un jurado que aprendió o aceptó ese
destino, o que lo usa un servicio suyo, veta; también si de él llega un acceso establecido. Lo aprobado caduca a las
72 h.

### 11.5 `arx proposals`

```bash
sudo arx proposals                 # lo que sugiere Arx
sudo arx proposals apply <id>      # pide tu cuenta
sudo arx proposals revert <id>     # deshacer una aplicada
```

Dos tipos: normalizar lo que se ha visto durante días sin que nadie objete (nunca de severidad alta),
y cerrar lo que un ataque demostró que estaba abierto (hoy, ajustes de SSH). Nada se aplica solo, y
nunca se ofrece un cambio de SSH que pudiera dejarte fuera.

**Lockdown del núcleo (0.1.2).** Arx no activa el lockdown del núcleo de serie; ofrece `boot:lockdown-integrity`
cuando el núcleo tiene lockdown y está apagado, y el servidor arranca con un GRUB que Arx sabe actualizar
(`update-grub` en Debian y Ubuntu, `grubby` en la familia RHEL). La propuesta dice qué cambia, qué deja de funcionar y
cómo deshacerla:

- **Qué cambia:** se añade `lockdown=integrity` a la línea de arranque del núcleo (en Debian y Ubuntu, en un fichero
  propio de Arx, `/etc/default/grub.d/90-arx-lockdown.cfg`). Entra en vigor en el próximo reinicio; desde entonces ni
  root cambia el núcleo en marcha: solo cargan módulos y núcleos firmados. `arx proposals` dice si ya está en marcha.
- **Qué deja de funcionar:** hibernar, los volcados de kdump, los ajustes de tuned en el procesador (escrituras MSR),
  las herramientas que usan `/dev/mem`, los puertos de E/S o los registros PCI directamente, y los módulos del núcleo
  sin firma (los de DKMS que no firmaste, como ZFS o VirtualBox). La propuesta dice si aquí se usa hibernar, kdump o
  tuned y qué módulos instalados no tienen firma, y no se puede aplicar mientras haya cargado un módulo sin firma.
  Mientras está aplicada, un módulo sin firma instalado para un núcleo que puede arrancar (un DKMS recién compilado,
  por ejemplo) es un aviso alto antes de reiniciar.
- **Cómo se deshace:** `sudo arx proposals revert boot:lockdown-integrity` y reiniciar.

El cambio que hace en la línea de arranque no es un aviso de integridad, una sola vez: el cambio exacto de cada fichero
al aplicarla o deshacerla, y el `/proc/cmdline` nuevo en el arranque siguiente. Cualquier otro cambio en esas mismas
líneas, o el mismo más adelante, sí.

**Un registro de lo que arranca (0.1.3).** El núcleo puede guardar la huella de cada programa que arranca, en una lista que
solo crece (IMA). Cuando puede y no lo hace, Arx ofrece `boot:ima-measure`:

- **Qué cambia:** el propio servicio de Arx le da al núcleo la lista de lo que hay que apuntar, al aceptarla y cada vez que
  arranca el servidor. No hace falta reiniciar ni se toca nada de la configuración de arranque: ningún fichero en
  `/etc/ima`, ningún cambio en la línea de arranque, y nada que quede al desinstalar Arx. No bloquea nada: solo apunta
  programas, bibliotecas, módulos y firmware, no los ficheros que lee root.
- **Qué aporta:** Arx puede decir si lo que corre como root es lo que se lanzó, en todo lo que arranca después del servicio
  de Arx, que lo hace al principio del arranque.
- **Qué cuesta:** la primera vez que arranca un programa se lee una vez más: 0,16 ms uno de 66 KiB y 19 ms uno de 8 MiB,
  medido en Ubuntu 24.04 en una máquina virtual de dos núcleos. Desde la segunda vez no se midió diferencia. El registro
  tenía unas 530 entradas y 67 KiB tras arrancar, y solo crece con programas, bibliotecas y módulos no vistos antes.
- **Si el núcleo no la toma** (la quiere firmada, o ya tomó una en este arranque), todo sigue como estaba. `arx doctor` y
  `arx proposals` dicen por qué, y Arx lo intenta una vez más en el siguiente arranque, no antes.
- **Cómo se deshace:** `sudo arx proposals revert boot:ima-measure`. El núcleo en marcha sigue apuntando hasta el próximo
  reinicio.

No se ofrece si el servidor ya lleva ese registro o tiene una política de IMA propia.

**Módulos que se cargan a demanda (0.1.2).** Abrir un socket de una familia poco usada o pedir un algoritmo hace que el
núcleo cargue el módulo que lo atiende, lo pida quien lo pida. Cuando el núcleo EN MARCHA tiene un fallo conocido que se
alcanza por uno de esos módulos, aún sin arreglar en él, y este servidor no usa el módulo, Arx propone
`modblock:<nombre>`:

- **Cómo lo sabe:** por la versión que dice el propio núcleo en marcha, comparada con la que arregló ese fallo en TU
  distribución, con sus parches retroportados (Debian por rama del núcleo, Ubuntu por núcleo base y variante, RHEL,
  Rocky Linux y AlmaLinux por versión menor). Propone cuando conoce la versión que lo arregla en tu distribución y el
  núcleo en marcha no la lleva.
- **Qué cambia:** un fichero propio de Arx, `/etc/modprobe.d/arx-modblock.conf`, le dice a modprobe que no cargue esos
  módulos. Vale desde ese momento. La propuesta los enumera, dice qué deja de funcionar (los túneles IPsec, por
  ejemplo) y por qué no se puede aplicar si algo de aquí los usa: cargados ahora, cargados antes en este servidor, un
  programa instalado que los necesita (también las VPN de NetworkManager), un disco de BitLocker o de TrueCrypt, o el
  modo FIPS.
- **Cómo se deshace:** `sudo arx undo modblock:<nombre>`. El arreglo de verdad es la actualización del núcleo de tu
  distribución y reiniciar: cuando el núcleo en marcha ya lo lleva, `arx proposals` dice que el bloqueo no hace falta.

La puntuación de endurecimiento lo cuenta («ningún fallo conocido del núcleo al alcance de cualquier cuenta»). Y con los
programas de Arx en el núcleo (sección 10.5), si una cuenta que no es root hace que el núcleo cargue un módulo que nunca se había cargado en este servidor, el
aviso dice quién, con qué programa y por qué vía. Si lo pidió un servicio por lo que alguien hizo con él (una VPN de
NetworkManager, un disco de udisks, una máquina de libvirt), dice «vía» ese servicio y cómo ver quién fue.

**Landlock (0.1.2).** Para cada servicio que escucha en la red y que Arx ha observado lo bastante, Arx propone
`landlock:<unidad>`: el kernel confina ese servicio a lo que se le vio hacer (ejecutar solo sus programas, escribir
solo en sus directorios, escuchar y conectar solo en sus puertos aprendidos desde Linux 6.7). Un webshell o un exploit
dentro de él ya no puede ejecutar un binario soltado, escribir fuera de sus datos ni abrir una reverse shell, ni abrir
una shell salvo que el propio servicio use una (`mail()` de PHP siempre ejecuta `/bin/sh`: entonces la propuesta lo
dice). Nunca se conceden sitios demasiado amplios (`access_log /dev/stdout` no da todo `/dev`; un fichero de pid en
`/run` recibe solo ese fichero). También se limitan las lecturas: todo menos las casas de las personas (`/home`,
`/root`), salvo las que usa el servicio. Con Landlock ABI 10, también los puertos UDP; antes, UDP, y en cualquier
versión las direcciones IP, los limita el perfil de salida de Arx del servicio. Se aplica con un lanzador mínimo en un
drop-in de `ExecStart=` que no depende de Arx, tiene efecto en el próximo reinicio del servicio y, en un kernel sin
Landlock, el servicio arranca sin confinar (lo dice su diario). Si un servicio confinado no arranca, Arx nunca quita el
confinamiento por intuición: con la auditoría de Landlock del núcleo para ese mismo proceso (Linux 6.15+) lo quita una
vez; por debajo de 6.15 hace un arranque de prueba bajo la auditoría del núcleo (auditd) y, si lo que Landlock negó lo
declaran el paquete del servicio o la configuración de root (una actualización que añadió un directorio de registros),
amplía el confinamiento con eso exactamente y vuelve a arrancar el servicio; lo demás sigue negado y se te dice qué
era.

El código cargado en memoria (memfd) es cosa del escudo del núcleo: con los programas de Arx en él (sección 10.5), el núcleo niega ejecutar o mapear
como código un fichero sin nombre a todo servicio y a toda sesión que no administra, también cuando lo hace un
intérprete, con Docker o sin él (sección 10.7). Sin ellos, en Linux 6.3+ sin runtime de contenedores Arx propone
`landlock-memfd` (`vm.memfd_noexec=2`, para todo el host); en los demás propone `memfd-filter:<unidad>`: un
`SystemCallFilter=~memfd_create` en el drop-in, que se quita una vez si su primer arranque falla.

**Cobertura nueva de 0.1.2.** Se ven los latidos con un jitter de hasta el 90 %,
los que rotan de puerto, de direcciones o de nombres DNS y los que hablan por una sola conexión larga (TCP o QUIC); un
túnel DNS lento y uno que rota de dominio se suman a lo largo de un día (la información de los nombres nuevos, una
etiqueta que se repite cuenta una vez y sin el sufijo de búsqueda de resolv.conf; por cuenta, por pocos nombres que
reciba cada dominio); un proceso de un contenedor que entra en el host, sale de su cgroup y hace doble fork sigue
siendo del contenedor por nacimiento (los avisos de fork del núcleo); un cliente SSH renombrado o recompilado se
reconoce por su protocolo en el cable (su cadena o la de su servidor, aunque vengan en trozos); un registro de acceso
que escribe alguien que no es el servidor web no bloquea a nadie; un implante con un ritmo
corriente se delata cuando le llega una orden y arranca una shell al momento; y con Linux anterior a 6.15, un servicio
que su confinamiento Landlock rompe tras una actualización vuelve con un arranque de prueba bajo la auditoría del
núcleo, ampliado solo con lo que declaran su paquete o la configuración de root (nunca se quita por intuición).

**Quién mira cada conexión de salida (0.1.2).** O el perfil de comportamiento de su servicio, o los vigías de
conexiones periódicas, largas y persistentes; los vigías solo dejan fuera lo que un perfil compara de verdad en el
núcleo en ese momento. Una unidad de `systemctl --user` cuenta como su cuenta, y un servicio es el mismo en cada
arranque: las conexiones de un trabajo de temporizador se siguen de una vuelta a otra. Los servicios tienen perfil por la ruta
real de su cgroup, así que las instancias de una plantilla (`postgresql@15-main`) y lo que corre en un slice propio
(`web.slice/app.service`) se aprenden y se vigilan como los demás. Las instancias iguales de una plantilla (corren lo mismo,
con la misma cuenta y del mismo paquete) comparten lo que hacen al menos dos de ellas y lo que aceptas para una; lo que solo
hace una es suyo hasta que lo hace otra. En `/var/lib/arx/egress.json` (nunca sale del servidor) Arx
guarda quién habla con quién, desde cuándo, a qué horas y cuánto, y, en `measure`, cuándo habría hablado cada una de
las dos comprobaciones medias de arriba con otros umbrales.

**El corte de los servicios vigilados (0.1.2).** Con `--enforce`, lo que corta la salida de un servicio está en una cadena
propia de la tabla `inet arx`. Cada servicio vigilado la carga con su lista antes de arrancar, también al encender el
servidor, y si algo la quita (recargar el firewall del host vacía las tablas de todos) Arx la repone en cuanto el núcleo
avisa del cambio, con lo que esos servicios tengan abierto fuera de lo suyo.

**Lo aprendido se vuelve a mirar (0.1.2).** Cada día, y en cuanto llega una vacuna, Arx compara las direcciones aprendidas
con las vacunas y con la reputación. Al terminar de aprender da además una lista, una sola vez, con lo que merece un vistazo:
direcciones que nadie buscó por su nombre y nombres que parecen generados.

### 11.6 `arx metrics`: cuánto ruido hace

```bash
sudo arx metrics
sudo arx metrics --days 30
sudo arx metrics --json        # solo números, sin rutas, nombres ni IPs: se puede compartir
```

El objetivo es menos de 0,1 falsos positivos altos por host y día. Una alerta cuenta como falso
positivo solo cuando tú la marcas (`arx accept`, `arx unlock`). Lo que nadie revisó aparece como «sin
revisar».

**Lo que Arx hizo aquí, en público.** Para enseñar la defensa de un servidor en una página web (la página en vivo de
los señuelos hace exactamente esto):

```bash
sudo arx metrics --public                         # el resumen en JSON (arx.public/1), últimos 30 días
sudo arx metrics --public --html /srv/www/arx.html --title "Nuestro servidor web"
arx metrics --from resumen.json --html index.html # un resumen de otro servidor, comprobado entero antes
```

- **Solo números y palabras fijas:** ataques vistos por día y gravedad, cuántos orígenes atacantes se bloquearon
  (nunca cuáles), intrusiones contenidas, acciones tomadas por su cuenta y las técnicas de ATT&CK que un hallazgo
  demuestra, por su id. Del servidor no sale ninguna dirección, cuenta, ruta, nombre de host ni texto que un atacante
  pueda escribir.
- **La página:** estática, sin JavaScript, con una Content-Security-Policy estricta (`default-src 'none'`, el estilo
  permitido por su hash) y todo escapado. Enlaza a la cobertura de ATT&CK medida.
- **`--from`:** publica en un host que no sea el atacado. El resumen de un servidor expuesto puede estar en manos de
  un atacante, así que `--from` comprueba el fichero entero (esquema, tipos, rangos, ids de técnicas) y lo rechaza
  entero si algo no encaja; nunca publica «lo que se pudo leer».

### 11.7 `arx profile`: en qué gasta CPU el guardián y qué memoria crece

```bash
sudo arx profile --seconds 300   # medido dentro del servicio en marcha, sin reiniciarlo
sudo arx profile --no-wait       # dejar la petición y volver más tarde
sudo arx profile --last          # el último informe
sudo arx profile --memory --seconds 3600   # qué memoria crece en vez de la CPU (solo el guardián)
```

El guardián recoge la petición en su siguiente barrido y, durante ese tiempo, mide la CPU de cada uno
de sus hilos, de los programas que lanza (`nft`, `auditctl`, `ss`…) y cuántos lanza, y muestrea en qué
la gasta cada hilo. El informe queda en el estado de Arx, legible solo por root, y contiene solo
nombres de funciones del propio Arx. Útil cuando Arx gasta más de lo que debería en un host; adjúntalo
a un informe.

Con `--memory`, el guardián traza durante ese tiempo lo que reserva (`tracemalloc` de Python) y dice qué creció por
línea de código y por pila, los objetos de más por tipo, la memoria del proceso y de su cgroup a cada minuto y lo que
retiene el asignador de C. Trazar cuesta memoria y CPU mientras dura, y se apaga solo al acabar. `arx doctor` lo
propone cuando la memoria del guardián está cerca de su tope.

### 11.8 `arx doctor`: ¿de verdad está protegiendo Arx este servidor?

```bash
sudo arx doctor                # una línea por comprobación: ✓ bien, ⚠ aviso, ✗ fallo, y el arreglo en un comando
sudo arx doctor --json         # lo mismo para máquinas
sudo arx doctor --model        # además pide al modelo un veredicto real (gasta 1 del presupuesto diario)
sudo arx doctor --send-test    # además envía un mensaje de prueba a cada canal de alerta
sudo arx doctor --network      # además comprueba que el recolector del programa de mejora responde
```

Comprueba la versión, el servicio 24/7 y la antigüedad de su último barrido, los vigilantes de
procesos y de ficheros sensibles, auditd y sus reglas, el aislamiento de los auxiliares, la línea base,
que no se haya alterado Arx, si las conexiones de Arx pasan por delante de sus propios bloqueos (`own_sockets`), el
modelo, los canales de alerta, el programa de mejora, SELinux y AppArmor
(`mac`: el modo, los dominios puestos en permissive, cuántos perfiles están en enforce y si la política le
negó algo a Arx), el host (reloj, disco, nftables, cgroup v2, y cada programa que Arx usa y que solo está fuera de las carpetas del
sistema, como un docker de snap o un zfs compilado a mano, con lo que Arx deja de hacer por eso; un fichero del que saldría el
proxy o el idioma del sistema y que no es solo de root; y si en /usr/local solo puede escribir root) y que la llave del repositorio de Arx en este servidor
sea la de esta versión (`repo_keys`), y si los programas que dan root se comparan a tiempo o alguno sigue con otro contenido
(`privileged`). Cada problema viene con el comando que lo
arregla. Código de salida: 0 todo
bien, 1 avisos, 2 fallos, para usarlo desde cron o un monitor.

**La línea `vitals` es la salud del propio guardián** (desde 0.1.2): un hilo de sensor que murió o se colgó, un
detector que falló en tres de los últimos seis barridos (`detector_failed`, alto; se cierra tras unos cuantos barridos buenos, no al
primero), barridos enteros que fallan y el sitio que queda donde Arx guarda su estado. `arx status` dice lo mismo en
su línea `salud`. Cinco sensores en vivo tienen latido y el guardián los relanza si mueren, se cuelgan o pierden su
suscripción al núcleo: el vigía de exec, el de DNS, el de puertos nuevos, el de conexiones nuevas y el seguidor del
registro de SSH (fallar dos veces en una hora es `✗` y un aviso alto `sensor_down`). Los demás (el despertar de
auditd, los vigías de ransomware y de ficheros sensibles, el de conexiones cortadas y el despertar del gate) dicen su
estado en sus propias líneas de `arx doctor` y `arx status`, pero el guardián no los relanza.

Desde 0.1.2, Arx lee lo que eligió otro (el programa de un proceso, un guion, lo que pide el operador IA, el programa
que nombra una regla de sudo) en procesos auxiliares de un rato y con plazo, nunca en sus hilos, resolviendo cada ruta
tramo a tramo (también por un enlace simbólico o por un enlace de `/proc/<pid>/fd`). Un auxiliar que no contesta a
tiempo se tira y se dice en el acto. La resolución de nombres (DNS) de toda la red de Arx (el modelo de IA, las vacunas,
la red de Arx, la telemetría, el testigo) se hace igual, con un plazo de 10 s: un resolutor que no contesta solo hace
fallar esa llamada. Además el servicio vigila sus propios hilos: uno atascado un minuto en una espera de sistema de
ficheros da `sensor_hung` (alto) con el hilo, la espera, la ruta y el montaje, dicho en el acto al diario, a systemd y
al registro. Si lo retiene el FUSE de un usuario, Arx aborta esa conexión FUSE (el hilo vuelve; su dueño puede volver a
montarlo con `fusermount -u`); los FUSE del propio root (lxcfs, ntfs-3g) nunca se abortan: Arx avisa; y si el hilo sigue
atascado a los 15 minutos el guardián se reinicia de forma ordenada. Un disco local lento solo se avisa (medio): Arx lo
sigue leyendo. `arx doctor` tiene una línea `fuse`: avisa cuando `user_allow_other` deja a cualquier usuario montar un
FUSE en el que root puede entrar (`fuse_user_mount`, medio).

Solo lee, salvo lo que hacen a propósito `--model` y `--send-test`, y una cosa: para comprobar el
aislamiento de los auxiliares de Arx crea un scope breve de systemd en `arx-maintenance.slice` (ejecuta
`true` y se recoge al momento). Las comprobaciones corren a la vez con un límite total (4,5 s sin las
opciones de red): una que no contesta a tiempo sale como aviso, nunca como bien.

**La comprobación del modelo te dice cuándo el proveedor dejó de contestar** (desde 0.1.1.1). Cada llamada real que
hace Arx (un veredicto, la caza, un pendiente) deja lo que el proveedor contestó: `✓` o la clase del fallo (cuenta
suspendida o sin saldo, clave rechazada, límite de peticiones, proveedor caído, no se pudo llegar), desde cuándo y la
última respuesta buena. Una cuenta sin saldo o una clave rechazada es `✗` a la primera; lo transitorio (límite de peticiones, proveedor
caído, sin red), a partir de la tercera vez seguida. Cuando ningún proveedor configurado contesta, `arx doctor`, `arx
status` y `arx ai status` lo dicen; el guardián escribe un aviso `ai_provider_down` (alto) y lo manda a tus canales (lo
transitorio, solo tras 10 minutos sin respuesta), y uno `ai_provider_back` cuando una llamada vuelve a funcionar. `arx ai key test <proveedor>` es la forma más rápida de probar tras arreglarlo.

---

### 11.9 `arx witness`: que alguien de fuera lo note

**Otro host** nota en minutos que este servidor se queda callado o que su guardián se para, se congela, se queda sin
red o se edita, y lo que Arx vio antes ya está fuera. Eso es el testigo.

En el host testigo (cualquier Linux que tengas; para funcionar no necesita root):

```bash
sudo arx witness install                     # servicio arx-witness en el puerto 8445, usuario propio, sin root
sudo arx witness pair                        # un código de un solo uso (15 min) y la orden exacta para el servidor
sudo arx witness agents                      # los servidores que vigila y su último latido
sudo arx witness verify <servidor>           # comprobar su copia del registro de ese servidor, desde el ancla
sudo arx witness echo on                     # oír también los cebos con un nombre de tu dominio (sección 11.1.1)
```

En cada servidor a proteger:

```bash
sudo arx witness add https://testigo:8445 --pin <sha256> --key <llave>   # emparejar (cuenta): pide el código que imprime `pair` (o --code-stdin)
sudo arx witness status                      # testigos, último latido aceptado, cuánto registro se envió
sudo arx witness test                        # un latido ahora (cuenta)
sudo arx witness pause 30m --reason "actualizar el kernel"   # vas a parar Arx (cuenta; como mucho 24 h)
sudo arx witness pause --end
sudo arx witness deadman https://hc-ping.com/<uuid>          # opcional: una URL dead-man en cada latido sano
sudo arx witness remove <url|nombre>         # cuenta: es aflojar (el testigo lo sabe)
```

Cada minuto el servicio envía a cada testigo un **latido firmado** (Ed25519; la llave no sale del servidor): un
número que solo crece (nada se puede reenviar), el id de arranque, cuándo barrió el guardián por última vez, sus
sensores y su modo, y la cabeza del registro de incidentes sellado. **Las líneas nuevas del registro viajan con
él**, y lo alto o crítico sale en segundos, no al minuto siguiente. Cuando Arx se para, su último latido dice por
qué: un reinicio, un apagado, la pausa que declaraste, su desinstalación o una parada que nadie anunció.

Las llaves con las que firma Arx (el latido, la red de Arx y el registro de incidentes sellado) las tiene **el gate
de Arx** (`arx-gate.service`): con la autoprotección puesta, el núcleo solo le deja abrirlas a él, y el gate firma
lo que le piden el guardián, el último latido de una parada y las órdenes de arriba, cada una con el permiso de su
cuenta. Cuando quitas Arx con el permiso de retirada (`arx authorize-upgrade --remove`), el último latido lleva ese
permiso, firmado por el gate: el testigo avisa de la desinstalación con la cuenta que la permitió, y de una sin
permiso en crítico. El testigo tiene su propia llave (`--key`, la imprime `arx witness pair`): si el mismo servidor
se instala de nuevo y se empareja con él, el testigo le dice, firmado, lo que vio del Arx anterior.

El testigo avisa por sus propios canales de Arx (Telegram o webhook de ese host; siempre en su journal) cuando un
servidor **se calla** 15 minutos (parado, congelado, sin red, caído; sube a alto a las 2 horas si contestan otros
servidores tuyos de la misma red), cuando **Arx se para** sin ser un reinicio, un
apagado ni tu pausa, cuando el **guardián deja de barrer** aunque el proceso responda, cuando la **cadena del
registro se rompe, vuelve atrás o empieza de nuevo**, cuando se pierde un sensor o Arx pasa a solo observar, cuando
el host se reinicia sin aviso, cuando alguien **declara una pausa** (si no fuiste tú, alguien con root se prepara
para parar Arx), cuando un servidor dijo que se apagaba y 10 minutos después sigue contestando en sus puertos sin que
Arx haya vuelto a arrancar, y cuando llega un latido con otra firma o repetido. Un servidor que vuelve también se
avisa.

La conexión es HTTPS con el certificado del testigo **fijado** por su sha256 al emparejar: sin autoridad de
certificación, nada en medio pasa. El testigo nunca actúa sobre tus servidores; solo escucha y te avisa. Sin
testigo, una parada la cuenta el aviso del propio Arx (`ExecStopPost`). La URL dead-man (healthchecks.io, Uptime Kuma push…) es la alternativa más ligera: el servicio la
llama en cada latido sano y ese servicio te avisa cuando las llamadas dejan de llegar.

Lo que ya llegó al testigo no se puede borrar de él, y tomar el control siempre deja una señal: un latido que falta,
un guardián parado, una cadena que no sigue.

**La vista desde fuera.** Una conexión desde otra máquina ve los puertos que un rootkit escondería dentro del
servidor. Cada latido declara los puertos TCP en los que escucha el servidor (y los que reenvía a contenedores), y
cada 6 horas más o menos, a una hora al azar, el testigo llama a los 65.535 desde fuera. Un puerto que contesta sin
estar declarado se vuelve a probar tras el latido siguiente; si sigue contestando y el servidor sigue sin contarlo, el
testigo avisa (alto): una puerta trasera escondida por dentro, o un puerto reenviado a otro sitio. Si es tuyo: `arx
witness port-ok <servidor> <puerto>` en el testigo. `arx witness agents` enseña el último recuento. El servidor no
toma las llamadas de su testigo por un escaneo. Solo se escanea la dirección desde la que llega el latido, y solo si
el servidor la tiene en una interfaz. Los puertos UDP los comprueba la vista cruzada de dentro (sección 10.5).

Detrás de un NAT (el router de una casa o una oficina, la dirección pública de una nube) los puertos abiertos son del
router, así que el testigo no lo escanea salvo que digas que la dirección pública es tuya: `arx witness nat-ok
<servidor>` en el testigo (`--remove` para dejarlo). Entonces el servidor apunta a cuál de sus puertos llega cada
llamada de su testigo, y sabe qué puerto público lleva a cuál de dentro. `arx witness status` los enseña, y Arx avisa
(medio) cuando aparece uno nuevo.

**Aislar desde el proveedor.** El cortafuegos de la nube no está en la máquina del servidor: nada en el servidor puede
deshacerlo. Con el token del proveedor guardado en el testigo (nunca en el servidor vigilado), cuando un servidor
avisa por su registro sellado de un rootkit de núcleo crítico, el testigo puede ponerle un cortafuegos de nube que
solo deja entrar tu SSH y salir su latido y el DNS, quitarle los demás cortafuegos (en Hetzner las reglas de varios se
suman) y hacer un snapshot forense. Por defecto te pregunta, con la orden exacta; con `--auto` lo hace solo. De
momento, Hetzner Cloud:

```bash
sudo arx witness isolate <servidor> --token-stdin < token-hetzner      # en el testigo: el token del proveedor
sudo arx witness isolate <servidor> --hetzner <id-servidor> --keep <tu-red>/24 --witness-ip <ip-testigo> [--auto]
sudo arx witness isolate <servidor> --now    # aislarlo ya · --undo devuelve sus cortafuegos · --off lo olvida
```

Medido en un servidor de laboratorio: aislado en 13 s (el SSH desde la red conservada seguía, nada más
entraba y nada salía), deshecho en 10 s con su cortafuegos de vuelta. Cada acción del proveedor se espera antes de
la siguiente: el servidor nunca se queda sin cortafuegos.

**Su disco, comprobado desde el testigo.** `arx witness audit <servidor>` compara una copia del disco del servidor con lo
que él dice de sí mismo, sin contar con él (sección 11.18).

### 11.10 `arx log`: el registro de incidentes sellado

```bash
sudo arx log verify                          # la cadena y los sellos de incidents.jsonl
sudo arx log anchor                          # la llave de ahora: apúntala FUERA del servidor
sudo arx log verify --anchor <id:época:llave>  # con ella se comprueba cada sello desde entonces
```

Cada línea de `/var/lib/arx/incidents.jsonl` va **encadenada** (lleva el hash de la anterior) y **sellada** con un
HMAC cuya llave avanza cada hora; la anterior se sobrescribe. Quien llegue a ser root en algún momento solo tiene la
llave de esa hora: no puede reescribir nada sellado antes sin que se note, siempre que una llave anterior esté
guardada en otro sitio (el testigo recibe una al emparejar; `arx log anchor` te imprime la de ahora). Arx comprueba
además, cada minuto y en cada escritura, que el fichero sigue como lo dejó: un recorte, un fichero sustituido, un
final editado o líneas añadidas por otro quedan como incidente crítico `log_tamper`, que llega al testigo en
segundos. Las líneas de versiones anteriores a 0.1.0 quedan ancladas por su hash en la primera línea sellada. No
rotes ni edites `incidents.jsonl` con otras herramientas: Arx lo contaría como manipulación.

**Arx lo rota él mismo, sellado** (desde 0.1.2). Cuando el fichero pasa de 32 MB, o cambia el mes y pesa más de 1 MB,
se aparta como `incidents-<número>-<fecha>.jsonl` y la cadena sigue en un `incidents.jsonl` nuevo: su primera línea
es la siguiente de la misma cadena y lleva el nombre, el tamaño y el SHA-256 del fichero al que continúa.
`arx log verify` comprueba los apartados y el actual como una sola cadena, y que cada fichero ancla exactamente el
anterior; el testigo ve una línea más. Se guardan los 12 apartados más nuevos (`log_keep_files` en la configuración).
Antes de borrar uno más viejo, Arx escribe una línea sellada `log_rotated` con los ficheros, el rango de números de
línea que se va con ellos, su SHA-256 y la huella de la última; el testigo lo coteja con su copia y avisa (crítico) si
lo que el servidor dice que borró no es lo que recibió. Un fichero con el mismo patrón de nombre que no escribió Arx
(una copia tuya) no se verifica como parte del registro y nunca se borra: Arx te lo dice una vez
(`log_foreign_file`).

**Sello público y ancla externa** (desde 0.1.2). La cadena tiene además un sello público: una llave que avanza con cada
hora que tuvo incidentes firma su cierre y se borra. Con la pública con la que empezó el registro, cualquiera comprueba
todo lo certificado sin ningún secreto, también un testigo emparejado meses después (al emparejar comprueba la historia
de antes). Arx envía esa pública, y un punto de control cada 6 horas (solo resúmenes), al relevo de la red de Arx desde
el primer minuto (`log.public_anchor`, encendido por defecto; `arx doctor` → `log_anchor`):

```bash
sudo arx log anchor --public                 # ID:LLAVE: se puede compartir; guárdala también fuera
sudo arx log verify --public <ID:LLAVE>      # todo lo certificado desde la primera línea
```

**El testigo que viene de serie** (desde 0.1.3). Un servidor parado o aislado no puede avisarte él, así que el relevo de
la red de Arx lo sigue desde fuera desde el primer minuto, con la misma opción que el ancla externa
(`log.public_anchor`, encendida por defecto). Solo salen resúmenes, contadores y una llave pseudónima: ni la dirección,
ni el nombre, ni el contenido.

Al arrancar, el gate crea una **llave de vida** que solo existe en su memoria: nunca se escribe en el disco. Cada 15
minutos (más espaciado cuando el relevo sigue a muchos servidores), y al momento con algo alto o crítico, el servidor
envía un latido firmado con ella y contesta a la última pregunta que le hizo el relevo. Así se distingue un corte de red
(sigue contestando el mismo Arx) de un Arx parado y vuelto a arrancar. Lo que termina bien (un reinicio, un apagado, una
actualización, `arx protect off`) se anuncia antes, firmado: por qué, hasta cuándo y hasta dónde llegaba el registro de
incidentes. El Arx siguiente presenta ese anuncio.

| Qué se ve desde fuera | Aviso |
|---|---|
| Parada anunciada, y el Arx siguiente continúa donde estaba el anterior | ninguno, se apunta |
| No hubo red durante menos de lo que tarda en contar como silencio, y contesta el mismo Arx | ninguno, se apunta |
| Se paró sin anunciarlo y el servidor volvió a arrancar (un corte de luz) | medio |
| Pararon Arx sin anunciarlo y el servidor no se reinició | alto (medio si el núcleo se quedó sin memoria) |
| El registro de incidentes o el estado de Arx va por detrás de lo ya visto, o tiene otra llave | crítico |
| Dos copias del mismo servidor a la vez | alto |
| Silencio | medio a los 15 minutos del latido que no llegó (hasta 30 desde el último, con un latido cada 15 minutos); alto a las 2 horas de ese latido si contestan otros servidores tuyos de la misma red |
| Se apagó `log.public_anchor` o se quitó Arx | medio, una vez: ya no se le sigue |

Dile por dónde avisarte. Es un mensaje por suceso y otro cuando el servidor vuelve:

```bash
sudo arx witness alerts                                  # si hay canal, y qué puede usar el relevo
sudo arx witness alerts https://ntfy.sh/<tu-tema>        # tu URL: un webhook, ntfy o healthchecks (cuenta)
sudo arx witness alerts https://… --type webhook         # si la URL no deja claro de cuál es
sudo arx witness alerts telegram                         # un enlace de un uso al bot del servicio, si el relevo tiene uno
sudo arx witness alerts test                             # un mensaje ahora
sudo arx witness alerts off
sudo arx witness life                                    # lo que el relevo vio de este servidor, y un enlace
arx witness life <enlace>                                # lo mismo, desde cualquier otra máquina con Arx
```

Tu URL y el nombre del servidor, que va en el mensaje, se guardan cifrados en el relevo, que envía un mensaje a la URL
antes de guardarla; cuando cambia, se dice por la anterior. Un check de healthchecks recibe un ping con cada latido: está
en marcha mientras lo esté el servidor. `arx setup` la pregunta, y `arx doctor` (`life`) dice si se oye al servidor y si hay canal. Al volver, Arx lee
lo que se vio mientras tanto y lo apunta: «pararon Arx sin anunciarlo de 03:10 a 03:52». Tu propio testigo (sección 11.9)
juzga con las mismas reglas, y los dos funcionan a la vez.

**Los ficheros viejos se compactan antes de borrar nada** (desde 0.1.2). Más allá de los 12 apartados más nuevos, cada
uno conserva sus incidentes graves (alto, crítico) y lo del propio registro, y quita lo demás; una línea sellada
`log_compacted` lo dice, con el SHA-256 del original y del resultado, y `arx log verify` comprueba los dos. Solo cuando lo
compactado pasa de `log_keep_compact_mb` (256) se borra lo más viejo, como antes (0 = borrar ficheros enteros, como
antes de 0.1.2).

**Cada línea tiene su propia llave** (desde 0.1.3). Además del sello de la hora, cada línea lleva un sello (`fs`) hecho
con una llave de un solo uso: Arx pasa a la llave siguiente, en disco, antes de escribir la línea. `arx log anchor`
imprime también un ancla más larga con la que `arx log verify --anchor` comprueba cada línea por separado, y un testigo
emparejado recibe lo que necesita para hacer lo mismo. Si una escritura se corta (un corte de luz, el disco lleno), la
línea siguiente dice cuántas líneas selladas no llegaron al fichero (`log_seal_gap`, informativo) y el registro sigue. Si
una quedó a medias, ese trozo pasa a `logchain-pieces.json`, en el directorio de estado (90 días, hasta 64 KiB de cada uno
de los cuatro últimos), y la línea lleva su número de bytes y su SHA-256.
Las líneas que escribió un Arx anterior, antes de actualizar o tras volver atrás, siguen valiendo; la primera nueva las
ata (`log_seal_bound`).

**La regla de retención también va sellada** (desde 0.1.3). El registro dice qué regla sigue (`log_keep_rule`: ficheros,
MiB y días) y escribe una línea cada vez que cambia. La primera línea tras una rotación lleva el tamaño, el SHA-256, el
primer y el último número de línea, la hora y la huella del fichero apartado, y cada `log_rotated` dice por qué se borró
cada uno (número, sitio, edad o disco lleno). `arx log verify` y el testigo comprueban que la regla se cumplió. Con
`log_keep_days` (0, sin límite de edad) se borran los apartados de más días que esos. Si se rebaja la regla, lo que tiene
menos de 30 días sigue con la de antes.

**Qué prueba `arx log verify`.** En el servidor, prueba que las líneas que aún tiene están encadenadas, en orden y
selladas; con un ancla guardada fuera del servidor prueba además que nadie las reescribió. `arx log verify` dice siempre qué números de línea ya no están en el
servidor («las líneas 0-1234 de la cadena no están en este servidor») y que solo el testigo que las recibió puede
probar lo que decían. Si tu ancla es más vieja que el apartado más antiguo que se guarda y los pasos de la llave entre
medias ya no están, el ancla no se puede aplicar: `arx log verify` lo dice y sale con error; nunca lo presenta como una
línea falsificada. El testigo guarda su copia: para lo que el servidor borró, la prueba es `arx witness verify
<servidor>` en el testigo.

**Con el disco lleno** Arx sigue vigilando y actuando: lo que no puede escribir (hasta 256 incidentes) espera en
memoria y se escribe, en orden, en cuanto hay sitio; te lo dice una vez (`disk_full`, alto) y avisa antes, cuando queda
poco sitio (`disk_low`). El estado que no se puede escribir espera en memoria con una copia en `/run/arx/overlay`
(RAM, no el disco lleno): si el servicio se reinicia lo recupera, y los comandos `arx` lo ven (ahí solo van los
ficheros de estado de Arx que esperan en memoria; cualquier otra cosa que aparezca se descarta y se avisa). Llenar el
disco no desactiva la contención: una cuenta se bloquea igual, con su registro primero en `/run/arx` y en el disco en
cuanto hay sitio. Como ese bloqueo sobrevive a un reinicio y la copia de `/run` no, al arrancar Arx avisa de las
cuentas cerradas como las cierra él pero sin registro, con el comando para abrirlas. Cada acción (un elemento del
cortafuegos, una suspensión, también las instantáneas de los vigías de exec, del gate y de ransomware, un confinamiento,
una regla de ufw, un límite de CPU, la actualización de un paquete) se anota **antes** de hacerla, en un fichero pequeño
propio en `/run/arx/intents` (y también en disco si la acción sobrevive a un reinicio), y se retira cuando la acción
queda registrada. Si Arx se detiene entre medias, comprueba lo que de verdad hay (el cortafuegos, la cuenta, el proceso
parado, el confinamiento, el contenedor congelado, el límite de CPU, la regla de ufw, la versión del paquete): lo que
está queda registrado como un bloqueo normal (`intent_adopted`), lo que no está se olvida (`intent_dropped`) y solo lo
que no se puede comprobar se conserva para que puedas deshacerlo (`intent_unconfirmed`, `arx blocks` / `arx undo`). La
nota de algo aún no hecho nunca cuenta como bloqueo. Para estas notas se guarda una pequeña reserva en `/run/arx` y en
el disco de estado. Al arrancar, lo que Arx dejó en el sistema sin registro alguno (sus drop-ins de confinamiento,
un `NFTSet=` de uno de sus sets, reglas de ufw con el comentario `arx`, que ahora llevan las suyas) se quita y se avisa.
Los plazos (cuándo acaba un bloqueo, el freno, los reincidentes, lo visto, las 72 horas de una sucesión de emergencia,
lo que dura una excepción aprendida) se miden en **tiempo observado**, el reloj monotónico del kernel acumulado entre
reinicios, así que ningún salto del reloj (NTP que lo corrige de golpe, la primera sincronización tras arrancar con el
reloj meses atrás, una máquina virtual restaurada de una instantánea) acaba antes un bloqueo, lo alarga o completa una
sucesión; cuando la hora del sistema se aparta de él, Arx lo dice (`clock_jump`).

Un fichero de estado dañado (un corte de luz) ya no se lee como vacío: Arx lo aparta como `<fichero>.corrupt-<fecha>`,
vuelve a la copia anterior (`.bak`, que se guarda de la línea base, los bloqueos activos, los hallazgos y la
configuración) y te avisa (`state_corrupt`, alto). El fichero de cuentas es la excepción: su copia podría traer de
vuelta una cuenta borrada o una clave revocada, así que Arx lo aparta, no autoriza nada y te dice (crítico) la fecha de
la copia, qué cambiaría al restaurarla y cómo ponerla si es la buena.

### 11.11 `arx gate`: pararlo antes de que corra

```bash
sudo arx gate                                # modo pedido y efectivo, zonas, cuentas, últimas decisiones
sudo arx gate on                             # observar: anota lo que DENEGARÍA y no deniega nada
sudo arx gate log                            # lo último que decidió
sudo arx gate allow '/tmp/*/build-helper' --unit ci.service   # una costumbre legítima (cuenta)
sudo arx gate allow '/tmp/*/build' --user ana # una de una cuenta sin administración (cuenta)
sudo arx gate allow --learned                # todo lo observado hasta ahora (cuenta)
sudo arx gate prevent                        # denegar de verdad (cuenta; guardián con --enforce, tras 7 días observando)
sudo arx gate immutable <imagen>             # contenedores de esa imagen: solo corre lo que traía la imagen
sudo arx gate deny-hash <sha256>             # denegar siempre ese fichero en los sitios marcados
sudo arx gate observe                        # volver a observar
sudo arx gate off                            # apagarlo (cuenta)
sudo arx gate backend bpf-lsm | fanotify     # quién deniega en modo prevenir (cuenta; bpf-lsm es experimental)
```

Arx ve y contiene en milisegundos, pero para entonces el fichero ya corrió. El gate decide **antes**: un proceso
aparte (`arx-gate.service`) al que el kernel pregunta antes de cada exec en los sitios marcados (eventos de permiso de
fanotify) y que contesta permitir o denegar.

Qué deniega (solo en modo prevenir): que un **servicio, un contenedor o una cuenta sin administración ejecute un
fichero desde un sitio escribible** (los tmpfs de escritura para todos: `/dev/shm`, `/run/lock`, `/run/user/*`, `/tmp`
cuando es tmpfs; y `/tmp` y `/var/tmp` en la raíz, a cualquier profundidad), salvo que lo permitieras; en un
contenedor cuya imagen marcaste como inmutable, **lo que no traía la imagen**; y un **hash malicioso conocido** en
cualquier sitio vigilado. Una cuenta sin administración es la que no es root, no está en `sudo`, `wheel` ni `admin` y
no recibe nada de sudoers: la de un empleado, la cuenta con shell de una aplicación, la cuenta cuya contraseña adivinó
un bot. Lo calcula el guardián (grupos y sudoers, también las cuentas de LDAP o SSSD en cuanto entran) y el gate solo
lee el resultado. Un servicio lo es esté en `system.slice`, en el slice de su plantilla o en uno propio
(`Slice=web.slice`), y también cuenta para quién abre los ficheros sensibles, más abajo. Los de un slice propio tienen
su semana de aprendizaje desde 0.1.2, si el gate ya impedía: 7 días del servidor encendido, diga lo que diga su reloj,
en los que corre lo que ejecuten desde un sitio escribible. Lo que solo root pudo dejar ahí (el fichero y todos los
directorios de encima son de root y nadie más puede escribir en ellos) se aprende y sigue corriendo. Lo demás, como un
programa de `/tmp` o de un directorio donde escribe el servicio, es un hallazgo alto y espera por ti: acéptalo con
`sudo arx accept <id>`, o con la línea `arx gate allow` que `sudo arx gate` enseña junto a la fecha. Al acabar la
semana, lo que nadie aceptó se deniega. Un hash malicioso se deniega siempre. En `--unit`, un nombre es la unidad de
este servidor; la de un sistema que corre dentro (LXC, nspawn) se escribe con la ruta de su cgroup, por ejemplo
`--unit lxc.payload.web/system.slice/app.service`. **Las sesiones de administración (root, sudo,
wheel) nunca estorban.** Una denegación es un hallazgo alto («bloqueado antes de correr»), con el servicio o la cuenta
que lo intentó; en modo observar, uno bajo («el gate habría bloqueado»). Muchos programas distintos denegados al mismo
en unos minutos salen en un solo hallazgo, y el gate los sigue denegando: una cuenta, un servicio o un contenedor solo,
o varias cuentas corrientes, nunca lo devuelven a observar. En una cuenta es además un paso de su
historia (sección 10.1): justo después de entrar desde un sitio nuevo, con una llave recién puesta, confirma una
intrusión y la cuenta queda contenida.

Cuando algo general rompe varios servicios a la vez (una actualización, un ajuste de todo el servidor), el gate mira a esos
servicios durante una hora en vez de pararlos, y todo lo demás sigue igual. Hace falta que en diez minutos se les deniegue
a cuatro servicios del sistema, al menos tres de ellos tal como los dejó su paquete firmado, y vale solo para lo que
ejecuta root o una cuenta del sistema. Recibes un hallazgo alto con los servicios, la hora a la que acaba y los paquetes
que acababan de cambiar. Un servicio cuya unidad creó o cambió alguien en la última hora, y no su paquete, sigue denegado
y hace crítico el hallazgo. Al acabar la hora el gate vuelve a impedir solo y te dice qué corrió mientras tanto, para que
permitas lo que necesiten para siempre (`sudo arx gate allow <ruta> --unit <unidad>`). Un gate que se reinicia mientras
tanto impide hasta que el guardián vuelve a decir de quién es cada uno de esos servicios; tras reiniciar el servidor,
impide sin más. `sudo arx gate` enseña los servicios que ahora solo mira, y `sudo arx gate prevent` lo acaba en el acto:
el gate no vuelve por su cuenta a solo mirar esos servicios hasta que pasa una semana sin que se les deniegue nada. Un
hash malicioso conocido no corre nunca, tampoco entonces.

Por qué no puede colgar tu servidor: **nunca marca binarios del sistema** (un exec de `/usr/bin` nunca espera a Arx,
pase lo que pase con el gate); corre **sin tope de CPU** y con el peso más alto; y systemd lo vigila
(`WatchdogSec=10s`). Medido en el lab: 2.000 exec de `/bin/true` tardan lo mismo con el gate y sin él.

El mismo proceso anota además **quién abre los ficheros sensibles** (`/etc/shadow`, `/etc/sudoers`, llaves de SSH y de
la nube), reteniendo la apertura lo justo para leer su identidad, y permitiéndola siempre. Desde 0.1.0 el guardián
nunca retiene una apertura: antes, un guardián congelado dejaba esperando a `sudo`, los inicios de sesión y las
conexiones SSH. `arx-gate` se instala y arranca con el servicio (`arx service install`, y al actualizar); el bloqueo
previo de exec sigue apagado hasta `arx gate on`.

**En el núcleo (experimental): `arx gate backend bpf-lsm`.** En modo prevenir, la regla principal (un servicio, o una
cuenta sin administración, que ejecuta un fichero de un tmpfs) la decide el propio núcleo con un programa eBPF pequeño que Arx
ensambla para ese núcleo (a partir de su BTF): nada espera al proceso del gate. Va donde los demás programas de Arx en el núcleo
(sección 10.5), y `arx gate backend bpf-lsm` lo dice si este núcleo no los admite. Cubre los tmpfs
y también `/tmp` y `/var/tmp` en el disco (y las carpetas que añadiste), por su carpeta: un directorio recién creado
dentro está cubierto desde su primer instante (los contenedores y los hashes siguen con fanotify), y un servicio con permisos
propios (`--unit`) se deja a fanotify (una cuenta con los suyos, `--user`, también); con permisos sin servicio ni
cuenta, no arranca. `arx gate` dice si se cargó, cuántos cgroups protege y qué denegó; una denegación es el mismo
hallazgo alto, marcado «denegado en el núcleo».

Medido en servidores en la nube con el gate en modo prevenir (Ubuntu 24.04, Debian 13, Rocky 9): un servicio y una cuenta sin
administración que escriben un script en `/tmp` y lo ejecutan reciben «Operation not permitted» y el script no llega a
correr; la sesión de root lo ejecuta como siempre.

### 11.12 `arx export`: tu SIEM, tu chat, tu correo, tus métricas

```bash
sudo arx export add syslog siem --host 10.0.0.5 --transport tls --format cef   # un SIEM (CEF o JSON por syslog)
sudo arx export add json fichero                  # JSON Lines en /var/log/arx/events.json (Wazuh, Filebeat, Vector…)
sudo arx export add slack equipo --min-sev high   # pide la URL del webhook (no se muestra ni va a config.json)
sudo arx export add discord ops                   # o teams (un webhook de Workflows)
sudo arx export add webhook n8n --hmac            # tu propio receptor, firmado; la clave se enseña una vez
sudo arx export add smtp correo --host smtp.example.com --from arx@example.com --to ops@example.com --user arx@example.com
sudo arx export add prometheus prom               # un fichero textfile para node_exporter: ningún puerto abierto
sudo arx export list                              # cada destino: estado, eventos enviados, cuánto va por detrás, último error
sudo arx export test <nombre>                     # un evento de prueba ahora, con el resultado
sudo arx export rm <nombre>                       # dejar de enviar allí (cuenta: es aflojar)
```

Cada línea del registro sellado de incidentes sale como un evento estable, `arx.event/1`: `id` (cadena:línea), `at`,
`host`, `kind`, `sev` y `severity` (0-10), `detail`, `why`, `target` (quién y dónde: usuario, IP, puerto, ruta,
ejecutable, unidad, contenedor; nunca contenidos), `action` (nivel, qué hizo Arx, el id del pendiente), `fp` (para
`arx explain`) y `mitre` (las técnicas de ATT&CK que el hallazgo demuestra; ninguna si no demuestra ninguna). Se añaden
campos sin cambiar la versión; quitar o cambiar uno la sube.

Cómo viaja:
- **El registro es la cola.** Cada destino lleva su propio cursor en el registro: uno caído lo recibe todo cuando
  vuelve, también tras reiniciar Arx; uno lento nunca retrasa a los demás ni a la defensa. Un destino nuevo empieza por
  el final (`--backfill` manda también el historial). La entrega es «al menos una vez»: deduplica por `id` (también en
  la cabecera `X-Arx-Event`).
- **Reintentos:** 2 s, 5 s, 15 s… hasta 5 min, o lo que pida el destino (`Retry-After`). Un evento que el destino
  rechaza para siempre (un HTTP 4xx) se cuenta como rechazado (`arx export list`, `arx doctor`) y el resto sigue.
- **Gravedad y tipos:** `--min-sev` (por defecto: todo a ficheros y syslog; de media para arriba a webhooks; de alta
  para arriba a chats y correo), `--kinds` y `--exclude-kinds`.
- **Los chats** reciben un mensaje por tanda, con hasta 10 eventos y «+N más», como mucho uno cada 2 s: una ráfaga
  nunca inunda el canal. **El correo** espera hasta 5 minutos para juntar lo alto en un solo mensaje (`--digest`); lo
  crítico sale al momento.

Seguridad:
- Las URL de webhook, la contraseña SMTP y la clave de firma viven en `secrets.json` (`export_<nombre>_url`, …), nunca
  en `config.json`, y se tapan en todo lo que Arx escribe o envía.
- HTTPS y TLS verifican el certificado (las CA del sistema o `--ca`); con `--pin` además, también su sha256; con
  `--pin` solo, Arx confía exactamente en ese certificado (vale uno autofirmado) y lo comprueba antes de enviar un
  byte. Las redirecciones de un webhook no se siguen. `http://` en claro y SMTP sin cifrar, solo hacia este mismo host (un relé
  local). Syslog por TLS admite certificado de cliente (`--cert`, `--key`).
- El texto que escribe un atacante (rutas, títulos de proceso, nombres de usuario) se escapa para cada formato:
  cabeceras de CEF y syslog, `<!channel>` y enlaces de Slack, Markdown de Discord y Teams (y en Discord ninguna
  mención se resuelve nunca), cabeceras de correo.
- Los webhooks firmados llevan `X-Arx-Signature: t=<unix>,v1=<hex>`: HMAC-SHA256 de `<t>.<cuerpo>` con tu clave.
  Compruébalo en el receptor y rechaza lo que tenga más de 5 minutos:

```python
import hashlib, hmac, time
def valido(clave: bytes, cuerpo: bytes, cabecera: str) -> bool:
    partes = dict(p.split("=", 1) for p in cabecera.split(","))
    if abs(time.time() - int(partes["t"])) > 300:
        return False
    esperado = hmac.new(clave, partes["t"].encode() + b"." + cuerpo, hashlib.sha256).hexdigest()
    return hmac.compare_digest(esperado, partes["v1"])
```

Los formatos, en detalle:
- **syslog**: RFC 5424 (`--rfc 3164` para receptores viejos), facility `auth` por defecto (`--facility`),
  `APP-NAME arx`, `MSGID` = el tipo, y el mensaje es el evento en JSON (o CEF con `--format cef`). UDP (2 KiB por
  datagrama: lo que no cabe se recorta dejando un JSON válido), TCP o TLS (puerto 6514) con «octet counting»
  (`--framing lf` si tu receptor quiere un salto de línea). Datos estructurados (`[arx@PEN …]`) solo con tu propio
  número de empresa de IANA (`--pen`, se pide gratis).
- **CEF**: `CEF:0|Arx|Arx Core|<versión>|<tipo>|<detalle>|<0-10>|…` con `rt`, `dvchost`, `externalId`, `msg`, `act`,
  `src`, `suser`, `filePath`, `sproc`, `spid`, `dpt` y cadenas propias para la huella, el nivel, ATT&CK y el
  contenedor.
- **json**: un evento por línea, 0640 root:adm, rotado por tamaño (50 MiB × 5; que `logrotate` lo mueva también vale).
- **prometheus**: `arx_up`, `arx_build_info`, `arx_events_total{sev,kind}`, `arx_incident_actions_total{tier}`,
  `arx_last_event_timestamp_seconds`, `arx_pending_authorizations`, `arx_active_blocks`,
  `arx_last_sweep_timestamp_seconds`, `arx_witness_last_ok_timestamp_seconds`, `arx_ai_tokens_today{direction}`,
  `arx_ai_calls_today`, `arx_process_cpu_seconds_total`, `arx_process_resident_memory_bytes`. El fichero va al
  directorio textfile de node_exporter que encuentre (`/var/lib/prometheus/node-exporter` en Debian/Ubuntu,
  `/var/lib/node_exporter/textfile_collector` en RHEL) o a `--path`.

`arx doctor` tiene una línea `export`: cada destino al día, por detrás, fallando o con eventos rechazados. El proxy se
toma de `HTTPS_PROXY` en el entorno del servicio, o de `--proxy`.

**Wazuh.** En el agente de Wazuh de este servidor, añade el fichero JSON (antes, `sudo arx export add json fichero`):
`sudo arx export wazuh-rules --agent` imprime el bloque `<localfile>` para `/var/ossec/etc/ossec.conf`. En el manager
de Wazuh: `arx export wazuh-rules > /var/ossec/etc/rules/arx_rules.xml` y reinícialo. Las reglas (de la 100500 en
adelante) dan a cada evento un nivel por gravedad (crítico 12, alto 10, medio 7, bajo 4, info 3) y la técnica de ATT&CK
de su tipo, y se generan del mismo mapa que los eventos: nunca se desincronizan.

### 11.13 `arx intel`: reputación de las IP (AbuseIPDB) y CrowdSec

```bash
sudo arx intel abuseipdb --key        # tu clave de la API de AbuseIPDB (cuenta gratuita; no se muestra, va a secrets.json)
sudo arx intel                        # estado: consultas de hoy, caché, reportar sí o no
sudo arx intel check 203.0.113.9      # una IP, ahora
sudo arx intel abuseipdb --report on  # reportar lo que Arx bloqueó: APAGADO por defecto (avisa y pide tu cuenta)
sudo arx intel abuseipdb --report off
sudo arx intel abuseipdb --off        # ni consultas ni reportes; clave olvidada
```

**Consultar** (con tu clave): la IP pública de un ataque o de un acceso (fuerza bruta, escaneos, accesos desde un
sitio nuevo, contraseñas adivinadas, el destino de una reverse shell) se busca en AbuseIPDB. Su reputación (confianza
de abuso, número de reportes, país, Tor) va en el aviso y en el expediente del operador IA como dato de fuera, que por
sí solo nunca sube su certeza. Las consultas van en segundo plano (la defensa nunca espera; un aviso espera como mucho
1,5 s la respuesta), cada IP se guarda 24 horas y hay un presupuesto diario de 500 consultas
(`intel.abuseipdb.daily_checks`; el plan gratuito de AbuseIPDB da 1.000).

> **Reportar viene apagado y sigue apagado salvo que lo actives tú.** Encendido, por cada IP que Arx bloquea por fuerza
> bruta, escaneo de puertos o contraseña adivinada, Arx envía a AbuseIPDB la IP, la categoría del ataque, la hora y un
> comentario fijo («Blocked by Arx (arx security agent): brute force against SSH»). Nunca el nombre ni la dirección de
> tu servidor, nombres de cuenta, rutas ni nada más tuyo. Lo que reportas se vuelve público en la base de AbuseIPDB y
> otros lo usan para bloquear esa IP: un cliente tuyo que se equivocó muchas veces de contraseña podría acabar en la
> lista. Cada IP se reporta como mucho una vez al día, y solo direcciones públicas. Encenderlo enseña este aviso y pide
> tu cuenta; tu clave se rige por las condiciones de AbuseIPDB.

**CrowdSec**, en los dos sentidos:

```bash
sudo cscli bouncers add arx -o raw | sudo arx intel crowdsec --key-stdin     # en el host de CrowdSec (LAPI :8080)
sudo arx intel crowdsec --lapi https://crowdsec.example:8080 --key           # o una LAPI remota (https, verificada)
sudo arx export add crowdsec cs --machine-id arx-web01                       # y lo que detecta Arx, de vuelta a CrowdSec
sudo arx intel crowdsec --off                                                # parar: sus decisiones salen del cortafuegos
```

Como **bouncer**, Arx aplica las decisiones `ban` de CrowdSec en conjuntos propios de nftables (`cs_block4`,
`cs_block6`, con rangos y caducidad), aparte de lo que Arx bloquea por su cuenta. Son datos de fuera: nunca un rango
más ancho que /16 (IPv4) o /32 (IPv6), nunca una IP que Arx no bloquea nunca (las del host, sus pasarelas y resolutores, los destinos que Arx necesita, tu sesión SSH de gestión,
la lista fuera de límites), como mucho 7 días. Como **watcher** (destino de exportación `crowdsec`, con una máquina de
`cscli machines add`), la fuerza bruta, los escaneos, las contraseñas adivinadas y las reverse shells que detecta Arx
llegan a CrowdSec como alertas. La LAPI guarda las alertas tal cual llegan (los perfiles de CrowdSec se aplican en su
agente, antes de enviar), así que cuando Arx **bloqueó** aquí una IP pública, la alerta lleva una decisión `ban` para
el resto de tus bouncers (4 h; `--ban-duration 12h` para cambiarlo); lo que Arx solo avisó, y cualquier dirección de
tu red local, va como señal sin decisión. `--signals-only`: nunca una decisión.

### 11.14 `arx sigma`: tus reglas Sigma

```bash
sudo arx sigma import ./reglas/           # un fichero o una carpeta: cada regla se comprueba; lo que Arx no puede usar se rechaza, con el motivo
sudo arx sigma list                       # las reglas importadas, su nivel y sus técnicas de ATT&CK
sudo arx sigma test regla.yml evento.json # ¿casa? (un evento con Image, CommandLine, ParentImage, User…)
sudo arx sigma rm <id>                    # quitar una (cuenta: es vigilar menos)
```

Arx evalúa las reglas `process_creation` sobre lo que ejecutan los servicios y los contenedores (Image, CommandLine,
ParentImage, ParentCommandLine, User, ProcessId, ParentProcessId). Las sesiones interactivas no se capturan comando a
comando, y las conexiones de red las decide el kernel: `network_connection`, `file_event` y las demás categorías se
rechazan al importar. Se entienden mapas, listas, comodines `*` y `?` (sin distinguir mayúsculas), los modificadores
`contains`, `startswith`, `endswith`, `all`, `re` y `cidr`, listas de palabras clave, y condiciones con `and`, `or`,
`not`, paréntesis, `1 of x*`, `all of x*` y `them`; las agregaciones (`| count()`) se rechazan. **Una regla importada
solo avisa:** nunca hace que Arx actúe solo, y su nivel se respeta hasta alto (una regla «critical» avisa como alta).
Sus etiquetas `attack.tNNNN` viajan con el aviso y con el evento exportado.

### 11.15 `arx console`: tus servidores en una pantalla

Una consola web ligera que alojas tú: el estado de cada servidor, sus incidentes con ATT&CK, lo que espera tu
decisión y lo que Arx contuvo, en una sola pantalla. **Es un testigo con pantalla** (sección 11.9): los servidores
le mandan su latido firmado y las líneas nuevas de su registro sellado, así que también te avisa si uno se calla o
le tocan el registro. Ningún servidor escucha para ella: los datos viajan en el latido.

En el host de la consola (una máquina aparte, o la menos expuesta):

```bash
sudo arx console init                        # servicio en el puerto 8445 (latidos) + la pantalla en 127.0.0.1:8446
                                             # muestra UNA vez el código de acceso: añádelo a tu autenticador
sudo arx console pair                        # un código de un solo uso (15 min) y la orden para el servidor
sudo arx console sessions [--revoke ID | --revoke-all]
sudo arx console code --reset                # un código de acceso nuevo (cierra todas las sesiones)
sudo arx console passkey                     # un código de un solo uso para añadir una passkey desde el navegador (--list, --remove N)
sudo arx console password                    # la clave de la consola: con el código de 6 dígitos, la otra forma de entrar
```

En cada servidor: `sudo arx witness add https://consola:8445 --pin <sha256>`, escribiendo el código cuando lo pida (se reconoce sola
como consola). Luego abre la pantalla desde tu ordenador por un túnel SSH:

```bash
ssh -L 8446:127.0.0.1:8446 host-consola       # y abre http://localhost:8446 (por nombre: lo piden las passkeys)
```

La pantalla **solo escucha en 127.0.0.1**. Detrás de un proxy inverso con TLS: `arx console init --host
consola.ejemplo.com --behind-tls` (la cookie pasa a ser `Secure` y ese nombre queda permitido). El proxy, en el mismo
host, tiene que pasar tres cabeceras: el nombre real en `Host` (las passkeys van atadas a él), `X-Forwarded-Proto:
https` (una petición por ese nombre sin ella se rechaza) y `X-Forwarded-For` (los intentos fallidos cuentan por
visitante, no para todos a la vez):

```
# Caddy (pasa las tres él solo)
consola.ejemplo.com {
    reverse_proxy 127.0.0.1:8446
}

# nginx, dentro del bloque server { listen 443 ssl; server_name consola.ejemplo.com; … }
location / {
    proxy_pass http://127.0.0.1:8446;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Forwarded-For $remote_addr;
}
```

Un proxy que manda `Host: 127.0.0.1` estropea las passkeys (la pantalla de entrada lo dice); con `--behind-tls` nada
cuenta como el túnel SSH, así que ese proxy no salta los límites a nadie. Un nombre rechazado contesta 421 con una
pista.

**Entrar.** Nunca con el código de 6 dígitos solo. O una **passkey** (tu teléfono, el llavero de tu ordenador o una
llave FIDO2, con su PIN, tu huella o tu cara): en el host de la consola ejecuta `sudo arx console passkey`, abre la
pantalla por su nombre y elige «Añadir una passkey» con el código de un solo uso que imprime; o la **clave de la
consola** junto con el código de 6 dígitos de la pantalla (`sudo arx console password` la pone). La pantalla guarda solo
la mitad pública de la passkey. Los intentos fallidos cuentan por dirección (por /64 en IPv6), con una espera que se
dobla cada vez, así que los fallos de un visitante no te dejan fuera; pasado un límite global, las entradas desde fuera
se frenan un rato, nunca por el túnel SSH. La entrada con clave y código se cierra tras 100 fallos en 30 días (una
passkey sigue entrando, y una clave nueva la reabre) y Arx avisa si este host tiene canales. Cada clave se comprueba
con scrypt a 128 MiB, de una en una. Una consola de
antes de esta versión solo tiene el código: enseña cómo añadir una de las dos. Después, una cookie de dispositivo
(HttpOnly, SameSite=Strict; en disco solo su hash; 12 h sin uso, 7 días como mucho, 24 horas detrás de un proxy con
TLS). Cada cambio pide el token CSRF de la
sesión, JSON y un Origin y un Host permitidos (contra DNS rebinding). La página es estática, con una
Content-Security-Policy estricta y sin código en línea, y pinta todo lo que manda un servidor **como texto**: un
nombre de proceso o de fichero con HTML se muestra, nunca se ejecuta.

**Actuar desde la consola (apagado por defecto).** Lo decide cada **servidor**, no la consola:

```bash
sudo arx console actions on                  # en ese servidor, con tu cuenta (apagar: no pide nada)
sudo arx console status                      # sus consolas y si pueden actuar
```

Con cuentas de Arx, la consola actúa como la cuenta ligada a ella en cada servidor (`sudo arx account channel console
<cuenta>`, un subadmin dedicado; sin ninguna, solo lee y endurece). Deshacer, Autorizar, Levantar y Silenciar **no
mandan código**: en el servidor se convierten en una petición (sección 7.12) que alguien confirma desde otro sitio
(`sudo arx confirm <id>`, `arx remote`, `/confirmar` en Telegram). Lo que se confirma es lo que apuntó el servidor, no
lo que diga la consola. Al revés, **Confirmar** en la consola confirma una petición hecha desde Telegram y sí lleva un
código de 6 dígitos: el de la cuenta de la consola en ese servidor, que el servidor comprueba una vez, con el permiso
de esa cuenta para la acción. Una consola robada o comprometida puede pedir, pero no puede hacer que pase por sí sola
nada que afloje. Bloquear una IP endurece y no pide código; cada bloqueo pedido desde la consola se avisa también
por los canales de ese servidor, y una consola que pide demasiados en una hora deja de poder hacerlo hasta que pase.
Con `channels.loosen code`, Deshacer, Autorizar, Levantar y
Silenciar llevan en su lugar el código de la cuenta de la consola y actúan en el acto. En un servidor sin cuentas
llevan el código de 6 dígitos de ese servidor (`actions on` lo crea si no tiene), que el servidor comprueba con su
propio secreto, una vez. Una petición que nadie recoge en 10 minutos caduca. Un código tecleado en la consola llega
al servidor con su latido siguiente: mientras la pantalla está abierta, los servidores que vigila laten cada 10
segundos en vez de cada minuto, y el código llega antes de caducar.

**Ediciones.** Core: hasta 5 servidores por consola. Más: una licencia Arx Business en el host de la consola.
(`arx fleet`, sección 13, es otra cosa: la consola central gestionada de la edición Business.)

### 11.16 `arx protect`: nadie para Arx sin una cuenta

```bash
sudo arx protect                 # qué protege a Arx ahora
sudo arx protect on              # encenderla (endurecer: no pide nada)
sudo arx protect unlock [--minutes N]   # abrirla un rato para parar o reiniciar Arx (cuenta con maintain; 5 min, como mucho 30)
sudo arx protect lock            # cerrar la ventana ya
sudo arx protect adopt           # hacer tuyo lo que se cambió a mano en los ficheros de Arx (una cuenta con configure)
sudo arx protect trust           # responder del gate cuando volvió con otras cuentas (una cuenta con accounts de antes)
sudo arx protect recover-set     # el gate espera sus secretos y nadie los sujeta: las 12 palabras de una cuenta, sin reiniciar
sudo arx protect reseal          # antes de cambiar el firmware o Secure Boot: la llave del TPM del estado del gate se renueva sin aviso crítico
sudo arx protect tpm-sync        # (lo ejecuta dpkg al terminar cada operación) espera a que el gate tenga los usuarios del TPM de ahora
sudo arx protect limits          # los topes de memoria y de tareas de las unidades de Arx: los suyos, los aceptados y los de ahora
sudo arx protect limits arx-gate MemoryMax=768M   # otros topes para una unidad (una cuenta con configure); --default: volver
sudo arx protect off             # apagarla (cuenta)
```

Con la autoprotección encendida, los topes de las unidades de Arx (MemoryHigh, MemoryMax, MemorySwapMax, TasksMax) son
los que declaran, o los que aceptó una cuenta con `arx protect limits`: systemd solo aplica otros con la ventana de una
cuenta, y un drop-in que Arx no puso se quita. Las unidades de Arx corren en su propio slice de primer nivel,
`arx.slice`: lo que se haga con `system.slice` (un `set-property`, la reserva de kubelet, congelarlo) no les llega, y un
tope puesto al propio `arx.slice` se quita. Cada una de esas cosas es un aviso crítico. Aceptar otros topes necesita cuentas de Arx, y cada unidad
tiene un suelo por debajo del cual no se aceptan (lo que necesita para hacer su trabajo, y nunca menos de lo que ocupa
ahora).

Un intruso con root para primero al guardián. Con la autoprotección encendida, tiene tres paredes delante:

- **systemd** niega `systemctl stop arx` y `systemctl restart arx` a todos (un drop-in con `RefuseManualStop=yes`).
  Si alguien quita el drop-in sin una cuenta, el siguiente barrido lo vuelve a poner y te avisa.
- **El guardián decide su propio SIGTERM.** Solo se va con un apagado, una actualización del paquete de Arx o una
  ventana abierta con una cuenta (`arx protect unlock`), que el gate comprueba con las cuentas que tiene: una cuenta
  añadida o cambiada a sus espaldas no abre nada, nunca (sección 7.12, «Quién comprueba»). Si no, anota el intento, te
  avisa y sigue de guardia.
- **El núcleo**, donde Arx tiene sus programas en él (sección 10.5): nadie fuera de Arx puede mandarle una señal, adjuntarse a él (`ptrace`, `/proc/<pid>/mem`) ni congelarlo
  o matarlo por su cgroup (`cgroup.kill`, `cgroup.freeze`). systemd conserva lo que necesita para llevar las
  unidades de Arx, y el guardián decide su propio SIGTERM. Los programas los carga y los mantiene `arx-gate`.

Cada intento es una alerta crítica con quién lo intentó (su nombre y su cuenta, tomados por el núcleo en ese momento).

**Lo que rodea a un proceso de Arx (0.1.2).** El núcleo guarda también lo que lo cambia sin mandarle una señal: sus
límites, su prioridad y su planificación (los que declaran sus unidades), sus ficheros de `/proc/<pid>` y seguirlo con
`perf`. Solo Arx decide por fanotify si se abren sus ficheros: en un antivirus, deja fuera sus directorios. Un perfilador
de todo el servidor (`perf record -a -g`) funciona, y se avisa. Escribir en `/proc/sysrq-trigger`, que actúa sobre todos
los procesos, espera a `sudo arx protect unlock`; donde un servicio de alta disponibilidad (pacemaker, sbd, drbd,
corosync) estaba en marcha al activar la autoprotección, pasa y se avisa. Si el gate acaba por una señal fuera de una
parada, al volver lo dice en crítico, con quién la mandó si se sabe.

**Dos ajustes del núcleo que Arx mantiene (0.1.2).** Los programas de Arx en el núcleo se cargan y corren con
`kernel.ftrace_enabled` en 1 y `net.core.bpf_jit_enable` en 1 o 2. El gate los deja así antes de cargar el primero,
comprueba cada segundo que sus programas contestan, y con la autoprotección encendida el núcleo no admite otro valor de
nadie, tampoco con una ventana. Si alguno estaba en otro, el aviso dice de dónde sale: el fichero de sysctl
(`/etc/sysctl.d`, `/etc/sysctl.conf`) o la línea del núcleo que lo pone al arrancar, para que lo quites de ahí.
`arx status`, `arx protect status` y `arx doctor` dicen si alguno no está así, con la orden que lo pone.

**El TPM.** Donde hay TPM2, el gate sella su estado (contadores de códigos usados, esperas) con una llave que vive en
el TPM, atada al arranque medido (PCR 7), y un contador que solo sube: una copia de antes restaurada o un estado
reescrito es un aviso crítico, y entonces todo canal remoto espera lo máximo antes de aceptar un código (el local, no).
Arx habla con el TPM él mismo, con sesiones cifradas: el secreto no cruza el bus en claro, y lo que sella pide además
un valor que el núcleo solo deja leer al guardián y al gate (otro programa que hable con el TPM no lo abre). Un TPM
ocupado o en autoprueba no es una alarma: Arx reintenta y, mientras, lo remoto espera. El núcleo deja el TPM a
Arx y a sus usuarios legítimos conocidos (systemd al abrir credenciales cifradas, los volúmenes de `/etc/crypttab` con
`tpm2-device`, tpm2-abrmd, systemd-pcrphase, keylime); de cualquier otro que lo abra, avisa en alto. Con
`arx config set protect.tpm_strict true` (endurecer: no pide cuenta) el núcleo además se lo niega. `arx doctor` y
`arx service install` dicen qué otros usuarios del TPM hay en el servidor, y el gate avisa al arrancar de quien ya lo
tenía abierto.

Medido en un servidor en la nube (Debian 13, como root): `kill -9`, `kill -STOP` y `pkill` contra el guardián y el gate,
`systemctl stop`, `systemctl kill -s KILL` y `-s TERM`, escribir en `cgroup.kill` y `cgroup.freeze` y abrir
`/proc/<pid>/mem` fallaron, el guardián conservó su pid y cada intento llegó al registro de incidentes.

**Quién es Arx.** Para el gate, Arx es el proceso que systemd lanzó con la unidad (hijo del PID 1, nacido al arrancar la
unidad) y que corre el programa de Arx y nada más: el Python del sistema, el fichero que instaló el paquete de Arx, la
orden exacta de la unidad y código de las carpetas del sistema. Si systemd nombra otro proceso principal, ese es un
aviso crítico y el guardián de verdad sigue protegido. Si dos procesos pueden serlo, Arx protege a los dos, no le da a
ninguno los derechos del guardián y avisa en crítico hasta que quede uno. Lo que no es Arx dentro de sus cgroups lo
para el gate en dos segundos, y una orden o un drop-in añadidos a las unidades de Arx (`ExecReload=`,
`TimeoutSec=infinity`, otros ajustes de recursos) es un aviso.

Un ajuste que no cambia lo que corre la unidad (topes, prioridades, orden de arranque, reinicios, más aislamiento o un
proxy: `Environment=HTTPS_PROXY=…`, y lo mismo con `HTTP_PROXY`, `ALL_PROXY` y `NO_PROXY`) es ese aviso y nada más: el
proceso sigue siendo Arx. Con cualquier otra directiva o variable, el gate no toma ese proceso por Arx, y el aviso dice
cuál es y en qué fichero está. Un intérprete registrado en el núcleo (binfmt_misc) para un programa que arranca a Arx es un aviso
alto, con el comando que lo quita.

Donde este núcleo no admite los programas de Arx, `arx protect` lo dice y por qué; quedan las dos primeras paredes y los avisos.

**El guardián de módulos: ningún código en el núcleo sin que Arx lo sepa, y ninguno desde una sesión sin tu cuenta.**
Un rootkit de núcleo entra como módulo (Diamorphine, Reptile, Singularity) o cambiando el núcleo entero (kexec).
`kernel.modules_disabled=1` lo cierra, pero también los módulos que Docker, iptables o un disco nuevo piden solos
(`br_netfilter`, `overlay`, `nf_*`, `xt_*`). Arx lo cierra en tres capas que no se cruzan con eso:

```bash
sudo arx protect modules                       # qué hay: solo firmados, el guardián, una ventana abierta
sudo arx protect modules unlock --minutes 10   # tu sesión puede cargar módulos (firmados) un rato (pide tu cuenta)
sudo arx protect modules unlock --kdump        # además, da por buenos los ficheros de kdump como están ahora
sudo arx protect modules unlock --keep-kexec   # además, el núcleo para kexec que cargues se queda al cerrarse la ventana
sudo arx protect modules lock                  # cerrar la ventana ya
sudo arx protect modules signed on|auto|off    # «solo firmados»: ya, lo decide Arx (por defecto) o nunca (cuenta)
sudo arx protect modules guard enforce|observe|off   # la regla de la sesión (observe y off piden tu cuenta)
```

1. **Solo módulos firmados.** Todo núcleo de distribución comprueba la firma de cada módulo contra sus llaves sin
   exigirla (uno sin firma carga y deja la marca E). Arx la exige en caliente (`sig_enforce`: solo puede pasar a «sí»
   hasta el próximo arranque, y Arx la vuelve a poner en cada arranque), cuando nada de lo cargado o instalado para el
   núcleo en marcha necesita un módulo sin firma o firmado por otra llave (DKMS, NVIDIA, ZFS…); si algo lo necesita, te
   dice qué y la deja apagada. Los módulos de la distribución están firmados, los de Docker también: siguen cargando.
   Uno compilado en casa, todo rootkit, se rechaza (`Key was rejected by service`), y la línea del núcleo que lo dice
   se convierte en un aviso crítico.
2. **La regla de la sesión (en el núcleo; sección 10.5).** Dos programas del núcleo anotan cada carga de un módulo o de un núcleo para
   kexec: quién, con qué cuenta, desde dónde y qué se decidió. Desde una sesión interactiva (una shell, `sudo` dentro de
   ella) se niega salvo que abras una ventana con tu cuenta; un servicio (dockerd), las cargas que pide el propio
   núcleo y el arranque no se tocan. Editar la configuración para aflojarlo no cambia nada sin una cuenta. La ventana
   vale para la sesión que la abre, y para ninguna otra: ábrela desde la misma terminal en la que vas a cargar.

   **Un núcleo para kexec pide la ventana a todos (0.1.2).** Con la autoprotección puesta, cargarlo se niega igual a una
   sesión, a un servicio, a una unidad de systemd-run o a un contenedor, con un aviso crítico que dice quién, desde
   dónde y cómo se hace. Para reiniciar por kexec: `sudo arx protect modules unlock --minutes 10` y después
   `sudo systemctl kexec`. Un reinicio normal y `systemctl soft-reboot` no piden nada. Si al cerrarse la ventana queda
   cargado un núcleo para kexec que no estaba antes, Arx lo descarga y te lo dice; con `--keep-kexec` lo deja.

   **El kdump de tu distribución sigue funcionando.** Arx reconoce al arrancar el núcleo de volcado que carga su
   servicio: por el programa, la unidad y el núcleo de sus paquetes, y por el initramfs que generó su propia
   herramienta. Lo deja cargar y lo anota con la unidad, el programa y los ficheros. En el mismo arranque puede cargar
   otra vez ese mismo, si reinicias su servicio, y el que traiga una actualización de sus paquetes: Arx comprueba la
   firma de la distribución y, si hace falta, reinicia él el servicio. También lo reinicia si kdump arrancó antes de que
   Arx pudiera comprobar lo que carga. Para cargar uno distinto, abre la ventana y después `sudo systemctl restart
   kdump` (familia RHEL) o `kdump-tools` (Debian, Ubuntu). Si cambiaste su configuración, generaste tú el initramfs
   fuera de una ventana, o usas un kexec o un núcleo que no firma tu distribución, dalos por buenos al abrirla: `sudo
   arx protect modules unlock --kdump`. Si no lo deja cargar, el aviso dice por qué, y `sudo arx protect modules` dice
   en qué estado está.

   **Leer la memoria del núcleo desde una sesión también pide la ventana (0.1.2).** Esa memoria guarda los secretos de
   todo lo que corre. Con la autoprotección puesta, `/proc/kcore`, `/dev/mem` y los programas BPF que la leen (bpftrace,
   las herramientas de bcc, trace-cmd, `perf probe`, drgn, crash) se niegan a cualquier sesión, la de un administrador
   incluida, hasta que abras la ventana desde esa sesión: `sudo arx protect modules unlock --minutes 10`, y repite la
   orden. El aviso lo dice con la orden exacta. Los programas de red (XDP, tc, cgroup) que no leen la memoria del núcleo no piden
   nada, y los servicios que Arx conoce (Falco, Cilium, Docker, systemd) siguen como estaban. **Hibernar** deja esa memoria en el
   disco: con la autoprotección puesta también pide una ventana abierta, la abra quien la abra (`sudo arx protect
   modules unlock --minutes 10` y después `sudo systemctl hibernate`), y al despertar Arx la cierra. Un servidor que ya
   había hibernado cuando activaste la autoprotección lo sigue haciendo solo, y en un portátil `arx setup` te lo pregunta
   una vez. Para cambiarlo: `sudo arx protect hibernate allow` (o `ask`), con una cuenta con configure.

   **Lo que sigue puesto mientras el gate se reinicia (0.1.2).** Las reglas de arriba sobre `/proc/kcore`, `/dev/mem`,
   kexec e hibernar están también en los programas que Arx deja fijados en el núcleo: una actualización o un reinicio del
   gate no las quita. Ahí viven tres más. El **swap**, y el disco del que se reanuda el equipo, se leen con una ventana,
   también los servicios y quien administra: guardan partes de la memoria de todos los procesos. Las herramientas del
   sistema (udev, blkid, swapon, LVM, fsck…) no piden nada; un programa de copias debe dejar fuera el fichero de swap, o
   lo aceptas desde su aviso. Y un **módulo sin una firma que este núcleo acepte** pide una ventana lo pida quien lo pida,
   salvo que este servidor ya usara módulos así cuando activaste la autoprotección. Para añadir uno después (un
   controlador compilado aquí), abre la ventana y cárgalo: Arx lo deja para este servidor y te lo dice. `sudo arx protect
   status` enseña lo que se queda en este servidor.

   La tercera son los **programas de BPF que pueden leer la memoria del núcleo** (los de traza: kprobe, tracepoint,
   perf_event, tracing, LSM, struct_ops…). Una sesión los carga con una ventana. Un servicio, si ya lo hacía cuando
   activaste la autoprotección, si es un agente conocido tal como lo instaló su paquete (falco, tetragon, bpftrace,
   netdata, sysdig, tracee, systemd…) o si lo aceptaste. A los demás el núcleo se lo niega y Arx te avisa: para un agente
   nuevo, `sudo arx accept <id>` desde su aviso, o abre la ventana y arráncalo (`sudo arx protect modules unlock --minutes
   10`), y Arx lo deja para este servidor. En un contenedor pasan si aquí ya había contenedores que los cargaban, y el de
   una imagen nueva se avisa; si no los había, la misma ventana. Los de red (XDP, tc, cgroup) no piden nada por esto. El que
   escribe en la memoria de otros procesos se niega siempre sin una ventana.

   Las **sondas** (kprobe y uprobe: `perf probe`, bpftrace, los ficheros `uprobe_events` y `dynamic_events` de tracefs)
   siguen la misma regla que esos programas: una sesión las pone con una ventana, y un servicio o un contenedor, si aquí ya
   lo hacía, si es un agente conocido o si lo aceptaste.

   **Los discos en crudo.** Quien abre por su dispositivo el disco donde está Arx o el swap (`/dev/sda`, el volumen de debajo,
   su SCSI o su NVMe genérico) lee y cambia todos sus ficheros sin abrir ninguno. Con la autoprotección puesta eso pide una
   ventana, en una sesión y en un servicio. Las herramientas de discos del sistema (udev, fsck, resize2fs, LVM, mdadm,
   grub-install, cryptsetup, smartctl…) no piden nada. Durante su primera semana aquí Arx no niega nada: dice quién los abre, y
   deja apuntados los servicios y los contenedores que lo hacen. `sudo arx protect status` dice cuánto queda de esa semana y
   quién está apuntado. Un agente de copias que pongas después, o uno que copie con `dd`, espera a `sudo arx accept <id>`
   desde su aviso.

   **Lo que ya estaba abierto.** Un programa que tenía `/proc/kcore`, el swap o `/dev/mem` abierto desde antes lo conserva.
   Arx lo busca al ponerse estas reglas, al cerrarse una ventana y cada hora, y te dice quién es, una vez; `sudo arx protect
   status` los enseña. Y lo que systemd abre para una unidad (`ListenSpecial=` en un `.socket`, `OpenFile=` en un servicio)
   se juzga como si lo abriera la unidad: el aviso dice cuál es.

   **Qué servicios conoce Arx.** Los que arrancan desde una unidad de systemd instalada cuyo fichero y drop-ins son de un
   paquete comprobado, o están aceptados en la línea base. Lo que ya había al instalar Arx entra en ella, y un paquete de
   tu distribución o de un repositorio aceptado vale desde que se instala. Lo demás que arranque systemd (`systemd-run`,
   una unidad nueva que nadie ha aceptado) sigue la regla de una sesión para la memoria y los módulos del núcleo: se
   niega y el aviso dice qué unidad era, por qué no se conoce, desde qué sesión se lanzó si se vio, y qué hacer:

   | El aviso dice | Qué hacer si es tuyo |
   |---|---|
   | se lanzó sobre la marcha | Hazlo desde tu sesión con la ventana abierta, o instala su unidad y acéptala |
   | su fichero no es de ningún paquete, o no está como lo instaló | `sudo arx accept <id>` y `sudo systemctl restart <unidad>` |
   | cambió y systemd no lo ha vuelto a leer | `sudo systemctl daemon-reload` y `sudo systemctl restart <unidad>` |
   | Arx aún comprobaba sus ficheros | Nada: si por eso falló, Arx la vuelve a arrancar |

   Topes, orden de arranque y descripciones en un drop-in (`MemoryMax=`, `After=`) no cambian nada.

   En Linux 6.3 o posterior, `arx proposals` ofrece además `sysctl:kernel.kexec_load_limit_reboot`: ningún reinicio por
   kexec hasta el próximo arranque, donde nada lo usa.
3. **Los programas de Arx no se pueden tomar.** Un tercer programa niega a todo lo que no es Arx un descriptor de los
   programas, mapas o enlaces BPF de Arx por su id, el paso que haría falta para soltarlos o vaciar sus mapas. El núcleo
   contesta que no existen, así que `bpftool prog list` los salta y enseña todos los demás; queda apuntado como información.

Medido en Debian 13 y Rocky 9: el `modprobe` de una sesión, negado; el de un servicio y el del propio núcleo,
permitidos; la ventana y el modo de solo observar, como se dice; otro proceso pidiendo los ids de Arx, negado. Con «solo
firmados» puesto se instaló Docker y corrió contenedores con salida a internet, un puerto publicado y su propia red (12
módulos cargados al vuelo, todos permitidos); Singularity, incluso lanzado desde un servicio, lo rechazó el núcleo.
`sudo arx protect modules` dice qué está puesto.

**Quién abrió un puerto, aunque viviera un milisegundo.** El vigía de puertos pregunta al núcleo cada 2
segundos qué escucha y busca a cada dueño en `/proc`. En el núcleo (sección 10.5), un cuarto
programa apunta cada `bind()` a un puerto concreto (TCP o UDP, IPv4 o IPv6): cuándo, el proceso, su cuenta, su servicio
o sesión y su nombre. No niega nada y cuesta unos 3 µs por bind (medido en Debian 13 y Rocky 9). Un oyente que cerró
antes del barrido se avisa con ese dueño; un puerto escondido por un rootkit, con quién hizo el bind; la sonda de
puertos del propio Arx (`check_ports`, el bind a los 65.535 puertos) se reconoce como de Arx y no se avisa; con el
guardián en marcha, `arx triage` deja los puertos UDP a la pasada profunda del guardián, para que su sonda no parezca
un montón de oyentes nuevos. Para
apagarlo: `"ports": {"bind_trace": "off"}` en la configuración.

### 11.17 `arx vulns`: vulnerabilidades conocidas en lo instalado

```bash
sudo arx vulns on       # comprobar cada día (descarga listas públicas; no envía nada de este servidor)
sudo arx vulns          # el informe: explotadas, expuestas, con arreglo instalable ya
sudo arx vulns update   # comprobar ahora
sudo arx vulns off      # dejar de comprobar (cuenta)
sudo arx vulns review   # una revisión de seguridad de este servidor con tu modelo de IA (no cambia nada)
sudo arx vulns apply <id>   # aplicar una de sus propuestas (cuenta)
sudo arx vulns undo <id>    # deshacerla (cuenta)
```

Qué paquete instalado tiene una vulnerabilidad conocida, cuál de ellas se está explotando de verdad, cuál sirve algo
que escucha en la red y con qué versión se arregla. Determinista y en local: la fuente de verdad es lo que publica tu
distribución, no un modelo, y nada de este servidor sale de él (Arx descarga las listas; nunca envía un nombre de
paquete ni una versión).

- **Fuentes:** OSV.dev para Debian, Rocky Linux y AlmaLinux, y el OVAL de Ubuntu (sus USN) para Ubuntu: la versión que
  arregla cada aviso en TU versión, con sus backports; la lista de CISA de vulnerabilidades explotadas de verdad (KEV; de su espejo oficial en
  GitHub cuando CISA niega una dirección de centro de datos) y EPSS (la probabilidad de explotación en 30 días). La
  primera vez lee el fichero entero de OSV de tu versión a un índice local; después, solo lo que cambió.
- **Lo que no cuenta:** lo que tu propia distribución califica de sin importancia (Debian `unimportant`, Ubuntu
  `negligible`).
- **Arreglado frente a instalable:** OSV publica el arreglo antes de que llegue a tus espejos. `arx vulns` pregunta a
  tu gestor de paquetes y solo dice «instalable» cuando la versión que arregla está ya en tus repositorios.
- **Avisos:** explotada y expuesta es crítico; explotada, o probable y expuesta, es alto. Cuando el arreglo es
  instalable, el aviso ofrece **Actualizar** (tu cuenta): Arx actualiza ese paquete desde el repositorio de tu
  distribución, comprueba que lo que servía sigue respondiendo y vuelve a la versión anterior si no. Nunca el kernel,
  nunca un reinicio por su cuenta.

Corre una vez al día en su propio proceso, en el slice de mantenimiento de Arx (medido: Debian 13 en 10 s y 57 MB,
Ubuntu 24.04 en 23 s la primera vez y después en torno a un segundo). En otras distribuciones dice que OSV aún no las
cubre.

**Revisión de seguridad con tu modelo** (`arx vulns review`; `arx setup` la ofrece en cuanto le das una clave). El
modelo mira este servidor como lo miraría un auditor y te dice, en tu idioma, qué riesgos hay AQUÍ y qué hacer. No es
la fuente de verdad y no toca nada:

- **Lo que lee** es lo que Arx cotejó: las vulnerabilidades de arriba con su procedencia, las actualizaciones de
  seguridad que ya esperan, las comprobaciones de postura que fallan (SSH, sysctl, actualizaciones automáticas) y lo
  que se filtra desde el servidor (ficheros con pinta de secreto o un `.git` dentro de las raíces web, claves privadas
  que cualquiera puede leer). Todo dentro de `<telemetry>`, anonimizado si activaste `ai.anonymize`.
- **Lo que dice:** un resumen y hasta 8 riesgos, cada uno atado a hechos que Arx comprobó. Un riesgo sin un hecho
  comprobado detrás no se enseña.
- **Lo que puede proponer** sale de un catálogo cerrado, ya filtrado a lo que aplica aquí: actualizar un paquete con
  arreglo instalable, el endurecimiento de SSH y sysctl de `arx proposals`, las actualizaciones automáticas de
  seguridad (unattended-upgrades / dnf-automatic), una clave privada a 0600 y un drop-in de systemd prudente para un
  servicio expuesto (protecciones de núcleo, cgroups y SUID) cuando es un servidor de aplicaciones conocido o una
  unidad que escribiste tú; nunca SSH ni otros servicios de inicio de sesión, contenedores, VPN, red, hora o registros,
  cuyas sesiones o cuyo trabajo las necesitan. Una propuesta fuera del catálogo se descarta.
- **Aplicar** pide tu cuenta (`arx vulns apply <id>`): Arx la aplica, comprueba que el servicio sigue activo y
  escuchando lo que escuchaba y, si no, la deshace. `arx vulns undo <id>` deja lo que había.
- **Tiempo y coste:** usa tu modelo de `decision` (o `ai.models.review`) razonando en `high` (`ai.reasoning.review`).
  Medido con Kimi K3.1 Pro en Debian 13 con 40 hechos: unos 3 minutos y 0,08 USD (`low`: 75 s y 0,03 USD). Mientras
  piensa, Arx lo dice cada 30 s. Si nada cambió desde la última revisión, `arx vulns review` la vuelve a mostrar sin
  preguntar; `--new` pregunta igualmente.

### 11.18 `arx verify-disk`: el disco comprobado desde fuera del servidor

Para comprobar un servidor cuyo núcleo puede mentir, mira desde fuera: `arx verify-disk` lee en frío el disco de un servidor, sin
fiarse de nada suyo salvo sus bytes, desde un sistema de rescate o desde otra máquina con una imagen del disco:

```bash
sudo arx verify-disk --make-manifest /root/arx-manifest.json   # en el servidor sano; después cópialo fuera de él
sudo arx verify-disk /dev/sda                                  # desde el rescate: el disco entero o una partición
sudo arx verify-disk /dev/sda --manifest arx-manifest.json     # y compararlo con lo que dijo el servidor sano
sudo arx verify-disk disco-servidor.img --json                 # una imagen, para máquinas
```

Encuentra la raíz del sistema (GPT, MBR, una partición suelta o el volumen que haya encima) y le junta lo que monta el
`/etc/fstab` del propio servidor: `/boot`, la partición EFI, `/home`, los subvolúmenes de btrfs. Nunca escribe en el disco:

- **ext2/3/4:** se lee de los bloques del disco, sin montarlo.
- **XFS, btrfs y la partición EFI:** los lee el núcleo del sistema donde lo ejecutas, montados de solo lectura sobre un
  dispositivo de solo lectura, sin repasar el diario, en una carpeta nueva y privada que siempre se desmonta al acabar.
  El informe dice cuáles: ejecútalo desde un rescate del que te fíes. Lo que está montado o en uso no se toca.
- **LVM, RAID y discos cifrados:** actívalos antes (`vgchange -ay`, `mdadm --assemble --scan`,
  `cryptsetup open --readonly`) y pásale el disco o `/dev/mapper/…`.

Y comprueba:

- **Paquetes:** cada fichero de cada paquete contra su base (los `md5sums` de dpkg o los digests de `rpmdb.sqlite`),
  salvo los de configuración, que cambia su dueño, y los que otro paquete desvió.
- **Persistencia:** `/etc/ld.so.preload`, cron (del sistema y de cada cuenta), unidades de systemd, `authorized_keys`,
  `rc.local`, perfiles, reglas de udev, módulos del núcleo, módulos PAM y ficheros SUID/SGID que no instaló ningún
  paquete.
- **Lo que lo arranca:** cada initrd, cada núcleo y cada imagen de GRUB, también en la partición EFI, abiertos y
  comparados por dentro con los paquetes. Lo que puso el propio servidor (un gancho tuyo) sale aparte, para que veas que
  es tuyo.
- **Tu manifiesto:** la referencia es el manifiesto que guardaste fuera del servidor, no la base de paquetes. Lleva el
  sha256 de los binarios del sistema, PAM, la configuración de SSH y sudo, las cuentas, las unidades, cron y las imágenes
  que arrancan el servidor, hecho en el servidor sano y, si su raíz es ext4, leído del disco por debajo del sistema de ficheros.

Código de salida: 0 nada fuera de sitio, 1 algo que mirar, 2 no se pudo leer el disco. Medido en Ubuntu 24.04, Debian 13
y Rocky 9 limpios: de 30.000 a 65.000 ficheros de paquete comprobados en 8-17 s, nada fuera de sitio; un fichero de
paquete cambiado, un SUID ajeno, un módulo del núcleo ajeno, un crontab editado y un binario nuevo, todos encontrados.

**Con Hetzner:** en la Cloud Console, *Rescue* → activa el rescate (linux64) con tu llave SSH → *Power* → reset. Entra en
el sistema de rescate, `apt-get install -y python3` si falta, copia Arx (`arx.pyz` de la versión) y tu manifiesto, y
ejecuta `python3 arx.pyz verify-disk /dev/sda --manifest arx-manifest.json`. Al terminar, reinicia normal. Otros
proveedores tienen lo mismo (arrancar en rescate, o conectar el disco a otro servidor).

**Desde el testigo, sin que hagas nada más.** Con un testigo externo (sección 11.9), él puede hacer esto por ti y comparar el
disco con lo que el servidor en marcha dice de sí mismo:

```bash
sudo arx witness audit <servidor> --disk /dev/vg0/web1-copia       # en el testigo: una imagen, un dispositivo o un volumen suyo
sudo arx witness audit <servidor> --fetch '/root/copia.sh web1' --undo /root/quita-copia.sh [--weekly] [--auto]
sudo arx witness audit <servidor> --hetzner <id-servidor> [--weekly] [--auto]   # dice lo que cuesta; con --yes, lo acepta
sudo arx witness audit <servidor> --now      # audítalo ahora, como quedó configurado
sudo arx witness audit <servidor>            # el último resultado
sudo arx witness audit <servidor> --accept <auditoría> [--path <fichero>]   # esos cambios son tuyos: los enseña; con --yes, los acepta
sudo arx witness audit <servidor> --withdraw <fichero>                      # deja de estar aceptado (con --yes)
sudo arx witness audit <servidor> --reboot   # tras una auditoría: dice lo que va a hacer; con --yes, lo reinicia desde fuera
```

El testigo le pide al servidor, con un reto de un solo uso, la lista de sus programas y ficheros de arranque (rutas,
tamaños, fechas y hashes, nunca su contenido), consigue una copia del disco sin contar con él, la lee en frío con
`verify-disk` y vuelve a preguntar. Después compara:

- **El disco con el servidor en marcha.** Un fichero que está en el disco y el servidor dice que no existe, o cuyo
  contenido no es el que dice, es crítico. Lo que cambió mientras se sacaba la copia no se da por mentira: se lista como
  cambiado, y la auditoría no dice «limpio». Lo mismo con una actualización que el servidor aún no ha sellado en su lista:
  la auditoría queda incompleta.
- **El disco con una referencia anterior.** El servidor rehace esa lista tras cada arranque, cada cambio de paquetes y cada
  `arx accept`; su hash va al registro sellado y el testigo guarda la historia, hasta la última anterior al primer aviso.
  De cada diferencia dice desde cuándo.
- **Los paquetes y la persistencia** del disco, como arriba.

Solo dice «limpio» si se comparó todo y nada difiere; si no, lista lo que falta. Lo que sigue por comprobar mantiene la
auditoría en «cambios por comprobar» cada vez, aunque el aviso se mande una sola vez. Una auditoría que quedó incompleta porque
algo estaba cambiando se repite sola a los 20 minutos, dos veces como mucho (con `--disk`, repítela tú con una copia nueva). El
resultado te llega también por los avisos del testigo. La
orden de `--fetch` corre en el testigo como root: recibe el nombre del servidor en `ARX_AUDIT_SERVER`, escribe la ruta de
la copia en su última línea, y la de `--undo` recibe esa ruta al final. `--weekly` audita cada semana y `--auto` cuando el
servidor avisa sobre su núcleo; sin ellas, el aviso trae la orden exacta. Una auditoría a la vez por servidor.

**Si los cambios son tuyos, acéptalos en el testigo.** El resultado trae el identificador de la auditoría. `--accept` con él
enseña el servidor, la fecha y, de cada fichero, por qué se pregunta y las dos huellas, la de la referencia y la del disco; con
`--yes` los acepta (`--path`, que se puede repetir, solo algunos). Si el testigo tiene cuentas, pide la cuenta y el segundo
factor, como sus otras decisiones. Lo aceptado vale para ese servidor, ese fichero y ese contenido, permisos y dueño exactos: si
el fichero vuelve a cambiar, vuelve a «cambios por comprobar». Solo se acepta lo de una auditoría que acabó en «cambios por
comprobar», y solo los ficheros que se leyeron y compararon del todo. Quién lo aceptó y cuándo queda en el registro del testigo
y sale con el resultado. Cuando está todo aceptado, la siguiente auditoría dice «limpio» y cuántos cambios aceptados hay.
`--withdraw` retira lo aceptado, y la siguiente auditoría vuelve a preguntar por ese fichero.

Con `--hetzner`, el testigo hace un snapshot, crea con él un servidor temporal que arranca en el sistema de rescate del
proveedor y solo acepta SSH del testigo con una llave de un solo uso, lee allí el disco y borra el servidor, la llave, el
cortafuegos y el snapshot, también si algo falla o el testigo se reinicia a medias. El snapshot solo se guarda si hay algo
que revisar: uno por servidor (el nuevo sustituye al anterior, salvo que el guardado sea de una auditoría que encontró que el
servidor mentía y el nuevo no), y cada auditoría dice cuál es y lo que cuesta al mes. Antes de configurar algo que cueste dinero
(`--hetzner`, y `--weekly` o `--auto` sobre él), la orden dice lo máximo que puede costar y no cambia nada sin `--yes`. Usa el
token del proveedor de `arx witness isolate`.

Lo que solo vive en memoria no está en el disco. Tras una auditoría de los últimos tres días, `--reboot` reinicia el servidor
desde fuera; antes dice qué servidor, cómo, y la fecha y el resultado de esa auditoría, y no hace nada sin `--yes` (en el proveedor, o con la orden dada en `--reboot-with`; `--hard` si no hace caso del ordenado), y el testigo
confirma con su siguiente latido que el arranque es otro.

### 11.19 `arx remote`: administrar Arx desde otra terminal, con seguridad

Telegram es la forma fácil de actuar desde el teléfono, pero no todos pueden o quieren usarlo. `arx remote` permite al
administrador de Arx gestionar el servidor desde la terminal de otra máquina, incluso desde fuera de la red del
servidor, sin abrirle una shell. Lo que envías nunca lo ejecuta una shell: solo se compara con una lista cerrada de
comandos de Arx.

**Cómo funciona.** Va sobre SSH, el canal seguro más probado que hay; Arx no añade criptografía propia.

- `sudo arx remote init` crea una cuenta de sistema, `arx-admin`, sin contraseña y sin una shell que sirva. Su
  `authorized_keys` es de root, así que la cuenta no puede cambiar sus propias llaves.
- Cuando un equipo dado de alta entra por primera vez desde una red, Arx te lo dice una vez por tus canales, con su
  nombre, la red y la orden que lo retira (`sudo arx remote remove <id>`).
- Cada equipo dado de alta tiene ahí una línea con `restrict` (sin reenvío de puertos, agente, X11 ni rc de usuario) y
  una **orden forzada**. Pida lo que pida el equipo, SSH ejecuta `sudo -n /usr/bin/arx remote serve --device <id>`, y
  Arx lee la petición (`SSH_ORIGINAL_COMMAND`) como datos, partida en palabras.
- Una regla de `sudoers` (`/etc/sudoers.d/arx-remote`) deja a `arx-admin` ejecutar esa pasarela y nada más. Un bloque
  de `sshd` (`/etc/ssh/sshd_config.d/10-arx-remote.conf`) solo deja entrar a esa cuenta con llave, nunca con contraseña.
- **Cada equipo pertenece a una cuenta de Arx** (`--account`, por defecto la tuya) y actúa con los permisos de esa
  cuenta y sus códigos de 6 dígitos. El portátil de un subadmin solo puede hacer lo que ese subadmin puede. (En un
  servidor todavía sin cuentas, `init` crea en su lugar el código de 6 dígitos del servidor, el mismo de Telegram y de
  la consola.)

**Tres niveles, decididos por comando.**

| Nivel | Ejemplos | Desde dónde | Qué pide |
|---|---|---|---|
| Leer | `status`, `doctor`, `metrics`, `explain`, lo que decidió la IA (`ai pending`), `config show`/`get`, `log verify` | cualquier sitio | la llave del equipo |
| Operar: endurece, o devuelve algo a «esperando» | mantener un bloqueo, que la IA analice ya, volver a la sombra, `protect on`/`lock`, un aviso de prueba, cancelar un rompecristales | cualquier sitio | llave + tu código de 6 dígitos |
| Sensible: afloja o cambia la configuración | desbloquear una cuenta, levantar o compartir un bloqueo, aceptar, autorizar, deshacer, desbloquear una IP, niveles de la IA, salir de la sombra, `protect unlock`, `config set`/`unset` | un equipo **de confianza** conectado desde **dentro** de la red del servidor | llave + código + tu clave de seguridad |

**Qué significa «dentro».** Las redes privadas del servidor (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, ULA de IPv6) y
sus interfaces de VPN (100.64.0.0/10: WireGuard, Tailscale), más las redes que añadas con
`arx config set remote.local_nets 198.51.100.0/24`. La dirección pública del propio servidor nunca convierte a internet
en «dentro». Arx sabe desde dónde te conectas por `SSH_CONNECTION`, que pone el servidor SSH y el cliente no puede
cambiar.

**Cambios sensibles desde fuera: el rompecristales.** Viene apagado y funciona así:

- El equipo se da de alta con `--breakglass` y tiene que ser una llave física FIDO2: `sk-ssh-ed25519`, creada con
  `ssh-keygen -t ed25519-sk -O verify-required`. Pide el PIN de la llave y un toque.
- Desde fuera de la red, un cambio sensible pide tu código y tu clave de seguridad, y no se ejecuta en el acto. Se programa para
  `remote.breakglass_delay_min` minutos después (15 por defecto).
- Se avisa por todos los canales, con un botón **✋ Cancelarlo** (o `arx remote cancel <id>`). Quien robara la llave, su
  PIN, tu código y tu clave de seguridad todavía tiene que esperar que no te enteres.
- Solo cubre lo que se puede deshacer: desbloquear, levantar, aceptar, autorizar, deshacer, desbloquear una IP y las
  decisiones de la IA sobre pendientes. La configuración y los niveles de la IA solo se cambian desde dentro de la red.

**Nunca por este canal:** gestionar el propio `arx remote` (dar de alta equipos), `setup`, `shell`, `guard`, `service`,
las claves de los modelos ni nada que no esté en la lista.

**Registro y bloqueos.** Cada petición, permitida o rechazada, queda en el registro sellado con el equipo, desde dónde
llegó, el nivel y el resultado (`arx remote log`). Lo que opera o es sensible se avisa además por tus canales de alerta.
Los códigos y claves de seguridad incorrectos cuentan por cuenta y por equipo: tres intentos libres (los de la cuenta,
compartidos con la terminal y sus demás equipos), luego una espera que se dobla cada vez (30 s, 1, 2, 4 min… hasta 15), y
tras 100 fallos en 30 días ese equipo se cierra para esa cuenta
hasta `sudo arx account reopen <nombre> remote:<id>`. Cada autenticación fallida para algo sensible se avisa al
momento. En un servidor todavía sin cuentas, tres palabras de autorización incorrectas en una hora desactivan ese
equipo hasta que lo reactives en el servidor (`arx remote enable <id>`).

**Ponerlo en marcha, en el servidor:**

```bash
sudo arx remote init                                                        # tu cuenta
sudo arx remote add portatil --key-file portatil.pub --trusted --account ana  # el portátil de Ana; lo sensible, solo desde dentro
sudo arx remote add yubikey --key-file yubikey.pub --trusted --breakglass   # también desde fuera, con espera
sudo arx remote                                                             # el canal, sus equipos y lo programado
sudo arx remote queue | log                                                 # rompecristales · lo que se hizo
sudo arx remote remove <id>                                                 # no pide nada: solo endurece
sudo arx remote enable <id>                                                 # tras tres claves incorrectas (tu cuenta)
sudo arx remote off                                                         # quitar el canal entero
```

Un equipo sin `--trusted` puede leer y operar, nunca hacer cambios sensibles.

**Usarlo, desde tu equipo:**

```bash
ssh -t arx-admin@servidor                # una consola restringida: «help» lista lo que puedes hacer aquí
ssh arx-admin@servidor status            # un comando
ssh -t arx-admin@servidor unlock ana     # pide tu código y tu clave de seguridad
```

Si `sshd` tiene `AllowUsers` o `AllowGroups`, `init` te avisa de que añadas `arx-admin`. Si `sshd_config` no incluye
`sshd_config.d/`, las propias opciones de la llave (`restrict` y la orden forzada) siguen sujetando la cuenta.

## 12. El programa de mejora

Arx puede enviar un informe de uso anónimo cada pocos días, **solo si dices que sí**. Por defecto no
se envía nada.

```bash
sudo arx telemetry             # si te uniste y cuándo salió el último informe
sudo arx telemetry show        # exactamente lo que se enviaría, en JSON
sudo arx telemetry enable      # unirse
sudo arx telemetry disable     # salir y borrar el id de instalación
sudo arx telemetry send        # enviar uno ya (solo si te uniste)
```

Se pregunta una vez en el instalador (solo en una terminal) y en el paso 8 de `arx setup`. Un informe
contiene números y valores fijos: versión de Arx, distribución, kernel, arquitectura, modo, salud de
los vigilantes y contadores de ruido. Nunca nombres de host, IPs, rutas, usuarios, comandos, textos de
hallazgos ni secretos. El id de instalación es aleatorio y se borra al salir. `ARX_TELEMETRY=off` o
`DO_NOT_TRACK=1` lo desactivan diga lo que diga la configuración.

La lista completa de campos, y adónde van los informes: [docs/telemetry.md](telemetry.md).

---

## 13. Licencias y ediciones

Core es gratis y no necesita clave. Pro y Business se abren tras la fase de pruebas de Core.

```bash
sudo arx license status                # nivel, clave (tapada), caducidad, última comprobación
sudo arx license activate              # activar una clave Pro/Business en este servidor (la pide; o --key-stdin)
sudo arx license deactivate            # liberar la activación (antes de reinstalar el servidor)
```

La licencia se vuelve a comprobar cada 24 horas. Sin conexión, Arx mantiene su nivel un tiempo y,
como mucho, baja a Core: la defensa nunca se detiene.

**Flota (Business):**

```bash
sudo arx fleet enroll --console <URL>   # pide el token (o --token-stdin)
sudo arx fleet status
sudo arx fleet sync            # latido e incidentes ahora
```

---

## 14. Actualizar y desinstalar

### 14.1 Actualizar

```bash
sudo sh install.sh                 # descarga e instala la última versión
sudo apt install ./arx_all.deb     # o un paquete que descargaste
```

El paquete nuevo para Arx antes de sustituir sus ficheros y lo vuelve a arrancar después, en el mismo
modo, con su línea base, sus hallazgos y su contención, solo si estaba en marcha. Las unidades de
systemd de Arx se reescriben con los ajustes nuevos solo si siguen exactamente como Arx las selló; si
editaste una, Arx la deja como está y lo dice (`sudo arx service install` la reescribe). Si el arranque
falla, el paquete queda a medio configurar; arregla la causa y ejecuta `sudo dpkg --configure arx`. Si la
parada falla, la actualización se aborta y la versión anterior sigue funcionando.

**Actualizar a 0.1.2 un host ya sellado.** La cobertura de red, contenedores y web de 0.1.2 no tiene base en un host
sellado con una versión anterior. Durante 7 días desde su primer barrido tras actualizar aprende lo que el host ya hace
(una copia de seguridad que pide credenciales a los metadatos de la nube, un driver de almacenamiento que entra en el
host, Traefik o Portainer con el socket de Docker, un túnel `autossh`, las llamadas regulares de un agente de
monitorización) en vez de avisar; al cerrarse la ventana lista, una vez, todo lo que aprendió; después avisa de lo
nuevo. Lo de señal alta nunca se aprende en silencio, ni dentro de la ventana: credenciales de la nube pedidas desde
una sesión, latidos a una IP a pelo, túneles DNS codificados o por TXT y `ssh -R` desde una cuenta de persona. Lo
aprendido o aceptado de un contenedor va por el repositorio de su imagen, así que una versión nueva de la imagen no lo
vuelve a hacer nuevo; la gracia de 15 minutos de una imagen nueva vale solo para una versión nueva de un repositorio
ya conocido, nunca para uno que no se había visto. Los servicios y las unidades de `systemctl --user` tienen su propia
ventana, también de 7 días, desde el primer barrido que mira sus conexiones: aquello con lo que un servicio ya hablaba
se aprende, con nombre o sin él, y se lista una vez al cerrarse. Los perfiles que tenías se quedan como estaban; las
instancias de una plantilla y los servicios de otros slices empiezan a observarse.

**Primero los testigos, después los servidores.** Desde 0.1.2 la llave del registro sellado avanza sin la cabeza de
la cadena (ya no necesita un «paso» por cada época que quita la compactación). Un testigo anterior a 0.1.2 no conoce
esa derivación y daría por falsificada cada línea nueva, así que un servidor solo pasa a ella cuando **todos** sus
testigos anuncian que la saben (cada testigo 0.1.2 lo dice en cada respuesta); hasta entonces, sigue con la de antes.
Actualiza primero los testigos y después los servidores: un servidor actualizado antes sigue funcionando con la
derivación de antes y cambia solo cuando sus testigos estén al día. `arx witness add` avisa si emparejas un testigo
anterior a un servidor que ya usa la nueva.

### 14.2 Desinstalar

Antes de desinstalar:

```bash
sudo arx canaries list       # apunta los señuelos que plantaste y bórralos
sudo arx unlock              # desbloquea las cuentas que hayan quedado bloqueadas
sudo arx proposals           # deshaz los cambios aplicados: arx proposals revert <id>
```

Después:

```bash
sudo apt remove arx          # quita el programa, conserva /etc/arx, /var/lib/arx y el contador del TPM
sudo apt purge arx           # borra también la configuración, las cuentas, el estado (evidencia y bóveda) y el contador
```

En RHEL, Rocky, Alma, Fedora y Amazon Linux, `dnf remove arx` también los conserva. Para borrarlos allí, o
antes de quitar el paquete en cualquier sistema:

```bash
sudo arx authorize-upgrade --remove   # con cuentas: el permiso
sudo arx uninstall                    # y después el paquete:  sudo dnf remove arx  (o apt purge arx)
```

`arx uninstall` (y `apt purge arx`, que lo hace antes) va en este orden: comprueba el permiso, escribe
«Arx desinstalado por <cuenta>» al final del registro sellado y avisa al testigo y a tus canales, para los
servicios, borra `/etc/arx` y `/var/lib/arx`, quita de bpffs los conjuntos fijados de Arx y, lo último, borra
su contador en el TPM. Sin el contador y sin nada de Arx, instalarlo otra vez es una instalación nueva.
Mientras el contador siga, una instalación nueva pide las 12 palabras de una cuenta (o `--start-over`, dicho
por todos los canales).

Desinstalar devuelve la red a todo lo que Arx confinó y se lleva sus unidades, sus drop-ins (y sus
directorios) y la tabla de nftables. Sus reglas de auditd se van también del núcleo, por sus claves de Arx
(las de otros programas se quedan), y de `/etc/audit/rules.d`. Ninguna de sus unidades queda fallida, y sus
slices se paran en cuanto se vacían. auditd sigue instalado; quítalo con `sudo apt autoremove` si nada más
lo necesita. Tu bot de Telegram sigue existiendo; bórralo en
BotFather con `/deletebot` si ya no lo necesitas.

---

## 15. Ficheros y variables de entorno

### 15.1 Ficheros

| Ruta | Qué |
|---|---|
| `/etc/arx/config.json` | configuración (0600) |
| `/etc/arx/secrets.json` | claves de modelo, token del bot, claves locales (0600); la clave del autenticador de una cuenta y, con la autoprotección puesta, las claves y los tokens de los destinos, solo hasta que los tiene el gate |
| `/var/lib/arx/gate-totp.json` | las claves del autenticador de las cuentas, del gate (0600; con los programas de Arx en el núcleo, solo lo abre el gate; cifrado con una llave sellada por el TPM donde lo hay) |
| `/sys/fs/bpf/arx-sec-*` | la guarda de ese fichero en el núcleo, fijada (se va al reiniciar, al apagar la autoprotección o al quitar Arx) |
| `/var/lib/arx/baseline.json` | la línea base |
| `/var/lib/arx/incidents.jsonl` | todos los incidentes, un JSON por línea |
| `/var/lib/arx/actions.jsonl`, `actions-<fecha>.jsonl` | lo que hizo cada cuenta, un JSON por línea, encadenado; un fichero por día (5.1.4) |
| `/var/lib/arx/actions-vault/` | los ficheros pequeños como estaban antes de que una cuenta los cambiara, por su SHA-256 (0600) |
| `/var/lib/arx/findings.json` | los hallazgos conocidos y sus ids |
| `/var/lib/arx/watch.json` | estado de los vigilantes, tal como lo muestra `arx status` |
| `/var/lib/arx/mode.json` | el modo elegido desde Telegram, si lo hay |
| `/var/lib/arx/forensics/` | informes sellados |
| `/var/lib/arx/vault/` | copias de los ficheros críticos y evidencia en cuarentena |
| `/var/lib/arx/telemetry.json` | estado del programa de mejora (solo si te unes) |
| `/var/lib/arx/audit-tail.json` | por dónde va Arx leyendo el registro de auditd |
| `~/.arx_history` | historial de `arx shell` |
| `/etc/systemd/system/arx*.service`, `arx-revive.timer`, `arx-maintenance.slice` | las unidades |

Sin root, la configuración y el estado van a `~/.arx/` y `~/.arx/state/`.

Los ajustes que quizá quieras editar a mano están bajo `"notify"` en `/etc/arx/config.json`
(`quiet_hours`, `daily_report`, `min_sev`). La sección 7.11 dice cómo.

### 15.2 Variables de entorno

| Variable | Efecto |
|---|---|
| `ARX_LANG` | idioma de la salida (`es`, `en`) |
| `ARX_COLOR` | `always` o `never` (por defecto: colores solo en una terminal) |
| `NO_COLOR` | sin colores |
| `ARX_TELEMETRY` | `off` desactiva el programa de mejora |
| `DO_NOT_TRACK` | `1` desactiva el programa de mejora |
| `ARX_OPENAI_API_KEY`, `ARX_ANTHROPIC_API_KEY`, `ARX_KIMI_API_KEY` | claves de modelo sin escribirlas en disco |
| `ARX_CONFIG_DIR`, `ARX_STATE_DIR` | otros directorios de configuración y estado |
| `ARX_FROM`, `ARX_REPO_URL`, `ARX_DEB_URL`, `ARX_DEB_PATH` | solo el instalador (ver [3.1](#31-con-el-instalador-recomendado)) |

---

## 16. Solución de problemas

Empieza por `sudo arx doctor`: comprueba casi todo lo de abajo y da el arreglo en un comando.

**`arx status` dice «configurado no» pero ejecuté setup.** Lo ejecutaste sin `sudo`. Sin root, la
configuración va a `~/.arx`. Vuelve a ejecutar `sudo arx setup`.

**El servicio no arranca.** `journalctl -u arx -n 50` dice por qué. Ya no espera a la línea base: desde la 0.1.0
vigila mientras aprende. Si una instalación anterior lo dejó esperando, `sudo arx service install` lo arranca.

**No llegan alertas.** `sudo arx notify test`. Si muestra `ok` pero no llega nada, revisa el chat id en
`sudo arx setup --show`. Por debajo de la severidad elegida los hallazgos no se envían; durante las
horas de silencio y `/callar`, solo los críticos.

**El bot no responde a los comandos.** El control desde el chat tiene que estar activado
(`arx setup`, paso 6, «s»), Arx tiene que estar de guardia (`systemctl status arx`) y tienes que
escribir desde el chat que detectó Arx. Si el journal dice «Otro programa lee los mensajes de este
bot», otro programa usa el mismo token: renuévalo y dale a Arx un bot solo suyo (sección 9.2).

**Me rechaza todos los códigos.** Pon en automático el reloj del móvil, y el del servidor también
(`timedatectl`). Cada código sirve una vez: espera al siguiente. Tras 3 códigos incorrectos seguidos, Arx te hace
esperar (30 s, y el doble cada vez, hasta 15 minutos); el mensaje dice cuánto. Cada canal lleva su propia cuenta.

**Perdí el móvil o la app de autenticación.** Sección 9.11.

**«auditd está instalado pero no en marcha».** En un contenedor el kernel no le deja arrancar. En una
máquina: `systemctl status auditd`. Sin él, las alertas de ficheros de identidad, de señuelos y de
lecturas denegadas quedan apagadas, y los cambios se avisan sin su autor; todo lo demás funciona.

**`ficheros sensibles parcial` o `degradada` en `arx status`.** Algunos sistemas de ficheros no se
pudieron vigilar, o el kernel no ofrece fanotify ahí (algunos kernels de contenedores). Arx lo dice en
vez de presumir de una cobertura que no tiene.

**Mi propia aplicación en `/opt` se quedó sin red.** No puede probar su procedencia, así que
`--enforce` la confinó. Sigue funcionando. `sudo arx accept <id>` le devuelve la red.

**Algo está bloqueado y no quiero esperar 60 minutos.** `sudo arx unblock <ip|id>`, y después
`sudo arx accept <id>` para que no se vuelva a bloquear.

**`⚠ FRENO DE SEGURIDAD activo`.** 40 acciones automáticas en la última hora, de varios actores. Por ahora Arx solo
avisa. Revisa `sudo arx status` y los incidentes; se rearma solo. Una línea «cupo por hora agotado: acciones sobre
procesos de la cuenta …» es otra cosa: esa cuenta gastó su parte, y sigue contenida ([10.3](#103-salvaguardas)).

**«Arx está perdiendo eventos».** Algo está inundando el servidor de programas nuevos. La alerta dice
quién. Si es tuyo (una compilación grande, una prueba), no pasa nada; con `--enforce`, un origen sin
privilegios se frena 30 minutos (`sudo arx unblock` lo levanta).

**No veo colores.** La salida no es una terminal, o están puestos `NO_COLOR`/`ARX_COLOR=never`, o
`TERM=dumb`. Fuérzalos con `ARX_COLOR=always`.

**Solo `ufw`, sin nftables.** Entonces los bloqueos no cortan las conexiones ya abiertas, y cortar una
reverse shell necesita nftables: `sudo apt install nftables`.

**Arx dentro de un contenedor.** Ejecútalo en el host. Dentro de un contenedor que comparte el árbol de
cgroups del host, la vigilancia de comportamiento no funciona. Los contenedores LXC funcionan como una
máquina, con menos que vigilar (sin auditd, procesos comprobados en cada barrido).

**Perdí el teléfono, mi clave de seguridad o el ordenador.** En el servidor, `sudo arx account recover <nombre>` con tus
12 palabras de recuperación: una clave nueva, una entrada nueva en el autenticador y palabras nuevas (sección 7.12). Si
perdiste también las palabras, otro admin puede borrarte e invitarte de nuevo, o dos admins pueden pedir el puesto de
superadmin. En un servidor todavía sin cuentas, `sudo arx setup` pone una palabra de autorización nueva.

---

## 17. Referencia de comandos

| Comando | Opciones | Qué |
|---|---|---|
| `arx setup` | `--show` | asistente de configuración; `--show` la muestra con los secretos tapados |
| `arx recon` | `--json <ruta>`, `--no-save` | el mapa del servidor |
| `arx learn` | `--auto [--days <n>]`, `--cancel`, `--samples <n>`, `--interval <s>`, `--seal`, `--status` | aprender la línea base |
| `arx guard` | `--enforce`, `--interval <s>`, `--once`, `--verbose`, `--chat` | vigilar, detectar, responder |
| `arx service` | `install [--enforce] [--exec <ruta>]`, `uninstall`, `status`, `restore` | funcionar 24/7 con systemd |
| `arx status` | `--json` | cómo está todo |
| `arx accept` | `[<id>] [--dir \| --children]` | aceptar un cambio legítimo (una cuenta con `decide`) |
| `arx pause` | `[<30m-4h>] [--reason …]` | una pausa de mantenimiento con final (sección 7.13) |
| `arx resume` | | terminar ya la pausa de mantenimiento |
| `arx confirm` | `[<id>] [--discard]` | confirmar, con una cuenta, lo que se pidió desde Telegram o la consola y afloja |
| `arx authorize-upgrade` | `--to <versión anterior>`, `--remove`, `--check upgrade\|remove [--to V]` | permitir volver a un Arx anterior o quitarlo, durante 15 min; `--check` es para los scripts del paquete (sección 7.12) |
| `arx authorize` | `[<id>]` | aprobar una acción Tier 2 (cuenta) |
| `arx undo` | `[<id\|ip\|cuenta>]` | listar o deshacer lo que Arx hizo por su cuenta (cuenta) |
| `arx unblock` | `[<ip\|id>]` | levantar un bloqueo antes de tiempo (cuenta) |
| `arx unlock` | `[<cuenta>]` | desbloquear una cuenta (cuenta) |
| `arx restore` | `[<id>]` | devolver un fichero de la cuarentena (cuenta) |
| `arx recover` | `[<id>] [--drop CARPETA VERSIÓN]` | devolver lo que cifró un ransomware (cuenta); sin id: las versiones guardadas; `--drop` las quita |
| `arx explain` | `[<id>] [--json]` | toda la historia de un incidente |
| `arx blocks` | `[keep\|permanent\|share\|lift <ref>] [--preview]` | lo que una intrusión dejó bloqueado sin plazo: mantener, permanente, compartir con la red, levantar (cuenta) |
| `arx triage` | `[--json]` | ¿este servidor ya está comprometido? (sección 5.1.1) |
| `arx report` | `[--format text\|md\|json\|pdf] [-o <fichero>] [--no-ai]` | lo que Arx encuentra en este servidor, en llano, y lo que está limpio (sección 5.1.2) |
| `arx users` | `[--all] [--json]`, `explain <cuenta> [--no-ai] [--json]`, `actions [<cuenta>] [--days N] [--verify] [--json]`, `retention [--days N]`, `expired [delete\|export\|mail] [--to <dirección>] [-o <fichero>]`, `contain <cuenta> [--apply] [--items id,…] [--accept-lockout] [--yes] [--undo] [--json]`, `revert <cuenta> [--apply] [--items id,…] [--since AAAA-MM-DD] [--yes] [--undo] [--json]` | quién puede entrar o actuar, su nivel de peligro y sus señales (sección 5.1.3); lo que hizo cada cuenta y su plazo (sección 5.1.4); contener una cuenta (sección 5.1.5); revertir lo que hizo (sección 5.1.6) |
| `arx ai` | `status`, `level <sev>=<0-3>…`, `shadow on\|off`, `history [-n N]`, `label <id> tp\|fp\|unsure`, `decisions [--forget F]`, `spend`, `learned [add <fp>] [--forget F]`, `pending [list\|run\|show [<id>]\|undo <id>\|choose <id> <n>]`, `key set\|remove\|test <provider> [--model M] [--stdin] [--no-test]` | el operador IA y lo que decide sobre los pendientes (sección 7.9) |
| `arx account` | `list`, `init <nombre>`, `invite <nombre> --role admin\|subadmin\|operator [--perms …]`, `enroll <nombre>`, `remove <nombre>`, `perms <nombre> <permisos>`, `passwd`, `transfer <admin>`, `accept`, `claim`, `veto`, `recover <nombre>`, `reopen <nombre> [canal]`, `key [list\|add\|remove]`, `channel telegram\|console [<nombre>]`, `bind`, `custodian <nombre> on\|off` | las cuentas de Arx: superadmin, admins, subadmins y operadores de sistemas (sección 7.12) |
| `arx config` | `show [--all]`, `keys`, `get <clave>`, `set <clave> <valor>`, `unset <clave>`, `tree-budget <árbol> <n\|auto>`, `--json` | toda la configuración por consola (sección 7.11) |
| `arx remote` | `status`, `init`, `add <nombre> --key\|--key-file … [--trusted] [--breakglass]`, `remove <id>`, `enable <id>`, `cancel <id>`, `queue`, `log`, `off` | administrar Arx desde otra terminal por SSH (sección 11.19) |
| `arx verify-disk` | `[<disco>] [--manifest F] [--make-manifest F] [--view] [--json]` | el disco comprobado desde fuera del servidor (sección 11.18) |
| `arx custody` | `add <ruta> [--roles …] [--accounts …]`, `work [<ruta>]`, `release <fichero> --reason "…" [--no-wait]`, `approve <id>`, `deny <id>`, `reader add\|remove <servicio> <ruta>`, `remove <ruta>`, `budget [--hour N] [--day N]`, `status [--json]`, `log` | ficheros con los que se trabaja y que no se sacan (sección 7.15) |
| `arx canaries` | `plant [--in <dir>]…`, `list`, `check`, `echo`, `rotate [--new-key]`, `trust <AS\|CIDR>`, `known-reader <path>`, `own-zone [<zona>\|off]`, `baits [place\|remove]` | señuelos (con eco externo); cebos contra ransomware |
| `arx scan` | `<ruta>` | análisis estático, nunca ejecuta el fichero |
| `arx forensics` | `--since <iso>`, `--verify <ruta>`, `--indicators` | informe sellado |
| `arx vaccines` | `list`, `update`, `remove <id>` | vacunas firmadas |
| `arx network` | `status`, `join`, `leave`, `sync`, `reviews`, `preview <ref>` | la red de Arx (jurado de pares) |
| `arx proposals` | `list`, `apply <id>`, `revert <id>` | lo que sugiere Arx (cuenta) |
| `arx metrics` | `--days <n>`, `--json`, `--public`, `--html <fichero>`, `--from <fichero>`, `--title <texto>` | el ruido en este host; lo que Arx hizo aquí, en público (sección 11.6) |
| `arx profile` | `--seconds <n>`, `--no-wait`, `--last`, `--gate`, `--memory` | en qué gasta CPU el guardián en marcha, o qué memoria crece |
| `arx doctor` | `--json`, `--model`, `--send-test`, `--network` | qué falla y cómo arreglarlo |
| `arx notify` | `test` | probar los canales de alerta |
| `arx telemetry` | `status`, `show`, `enable`, `disable`, `send`, `ask` | programa de mejora |
| `arx license` | `activate [--key-stdin]`, `status`, `deactivate` | licencia |
| `arx fleet` | `enroll --console <URL> [--token-stdin]`, `status`, `sync` | consola de flota (Business) |
| `arx witness` | `add <URL> --pin <sha256> --key <llave> [--code-stdin] [--name N]`, `remove <url\|nombre>`, `status`, `test`, `deadman [<URL>] [--fail <URL>] [--off]`, `alerts [<URL>\|telegram\|test\|off] [--type webhook\|ntfy\|healthchecks]`, `life [<enlace>]`, `pause <30m\|2h> [--reason …] \| --end`, `install [--listen IP:PUERTO]`, `serve`, `pair [--url <URL>]`, `agents`, `verify <servidor>`, `echo [on\|off\|status] [--port <servicio>=<puerto\|off>]…`, `audit <servidor> [--disk RUTA] [--fetch ORDEN] [--undo ORDEN] [--hetzner ID] [--from CIDR] [--yes] [--weekly] [--auto] [--now] [--off] [--reboot [--hard]] [--reboot-with ORDEN] [--json]` | testigo externo (secciones 11.9 y 11.18) |
| `arx log` | `verify [--anchor <id:época:llave>] [--file <ruta>]`, `anchor` | el registro de incidentes sellado (sección 11.10) |
| `arx vulns` | `list`, `on`, `off`, `update`, `review`, `apply`, `undo` | vulnerabilidades conocidas: explotadas, expuestas, instalables; una revisión de seguridad con tu modelo (sección 11.17) |
| `arx protect` | `status`, `on`, `off`, `unlock [--minutes N]`, `lock`, `tree-accept <árbol>`, `hibernate allow\|ask` | autoprotección: nadie para Arx sin una cuenta (sección 11.16) |
| `arx window` | `open --reason "…" [--for 2h] [--units …] [--paths …] [--packages …]`, `close [<id>]`, `list`, `review <id>`, `accept <id> [1,3 | --all <witness>]`, `confirm <id>` | la ventana de trabajo de un operador de sistemas: el trabajo diario de una sesión, avisado a quien lleva la seguridad y resumido al cerrarla (sección 7.12) |
| `arx gate` | `status`, `on`, `prevent [--force]`, `observe`, `off`, `allow <patrón> [--unit U] [--sha256 H] \| --learned`, `immutable <imagen> [--remove]`, `deny-hash <sha256>`, `log [--n N]` | bloqueo previo del exec (sección 11.11) |
| `arx export` | `list`, `add <tipo> <nombre> [--min-sev S] [--kinds K] [--exclude-kinds K] [--host H] [--port P] [--transport udp\|tcp\|tls] [--format json\|cef] [--rfc 5424\|3164] [--facility F] [--pen N] [--ca F] [--cert F] [--key F] [--pin H] [--path P] [--url-stdin] [--hmac] [--from A] [--to A] [--user U] [--security starttls\|tls\|none] [--digest S] [--evidence] [--backfill] [--server-name N] [--password-stdin] [--no-test]`, `test <nombre>`, `rm <nombre>`, `wazuh-rules [--agent]` | SIEM, chats, webhooks, correo, Prometheus, Wazuh (sección 11.12) |
| `arx intel` | `status`, `abuseipdb [--key \| --key-stdin] [--report on\|off] [--off]`, `check <ip>`, `crowdsec [--lapi URL] [--key \| --key-stdin] [--ca F] [--off]` | reputación de IP; decisiones de CrowdSec; reportar solo si lo activas (sección 11.13) |
| `arx sigma` | `import <fichero\|carpeta>`, `list`, `test <regla> <evento.json>`, `rm <id>` | reglas Sigma importadas: avisan, nunca actúan (sección 11.14) |
| `arx yara` | `import <fichero\|carpeta>`, `list`, `rm <fichero>` | tus reglas YARA para `arx scan` (sección 11.2) |
| `arx console` | `init [--ui …]`, `serve [--ui …]`, `pair`, `sessions`, `code --reset`, `passkey`, `person add\|list\|remove <nombre>`, `actions on\|off`, `status` | la consola web ligera; cada persona con su propia passkey, que decide con la cuenta de Arx ligada a `console:<nombre>` en cada servidor (sección 11.15) |
| `arx shell` | | consola interactiva |

**Sin subcomando**, `status` o `list` es lo que se hace por defecto (`arx ai`, `arx gate`, `arx protect`, `arx vulns`,
`arx intel`, `arx vaccines`, `arx proposals`, `arx telemetry`).

**Internos:** `witness serve` y `console serve` (primer plano) los arrancan sus unidades de systemd; `remote serve` es
la orden forzada de `arx remote`. `service stopped`, `service down`, `service shutdown-check`, `service mend` y
`service refresh-maintenance` los ejecutan las unidades de systemd y la actualización del paquete. `gate relay` lo lanza
el guardián durante una actualización del paquete: mantiene la protección del gate en el núcleo y se la pasa al gate
nuevo. `gate tpm-lock` lo lanza arx-tpm-lock.service al principio del arranque: lee una vez la mitad del valor de
autorización que guarda el TPM y la cierra. `gate custody-close` lo lanza arx-early-custody.service: cierra lo que está en
custodia antes de que empiecen los servicios del servidor. No son para uso manual.

**Comandos de Telegram** (sección 9.7; `<código>` = código de un solo uso de 6 dígitos; con cuentas de Arx, lo que afloja es una petición que se confirma desde otro sitio):

| Comando | En inglés | Qué |
|---|---|---|
| `/estado` | `/status` | cómo está Arx |
| `/hallazgos` | `/findings` | los 12 hallazgos más recientes |
| `/pendientes` | `/pending` | lo que espera tu decisión |
| `/informe` | `/report` | los últimos 7 días |
| `/callar <horas> <código>` | `/mute` | silenciar las alertas no críticas (0–72 h; `0` = activarlas, sin código) |
| `/autorizar <id> <código>` | `/authorize` | ejecutar una acción Tier 2 |
| `/aceptar <id> <código>` | `/accept` | aceptar un hallazgo como normal |
| `/desbloquear <cuenta> <código>` | `/unlock` | desbloquear una cuenta |
| `/modo observar\|proteger <código>` | `/mode observe\|protect` | cambiar de modo |
| `/pausa <30m-4h> <código>` | `/pause` | una pausa de mantenimiento (sección 7.13) |
| `/reanudar` | `/resume` | terminar ya la pausa |
| `/confirmar <id> <código>` | `/confirm` | confirmar lo que se pidió desde la consola |
| `/acciones [<cuenta>]` | `/actions` | lo que hizo una cuenta en los últimos 7 días, por tipo (el detalle se queda en el servidor: `arx users actions`) |
| `/contener <cuenta> [<código>]` | `/contain` | lo que haría contenerla; con el código, lo hace (sección 5.1.5) |
| `/usuarios` | `/users` | las cuentas por nivel, las que pueden entrar o actuar (sección 5.1.3) |
| `/usuario <cuenta>` | `/user` | su ficha: el nivel y por qué, las señales, lo que le da ese nivel |
| `/explicar <cuenta>` | `/explain` | en llano, con una recomendación (con tu IA: `arx users explain`) |
| `/revertir <cuenta> [<huella> <código>]` | `/revert` | lo que haría revertir lo que hizo; con la huella que enseñó y el código, hace lo marcado (se vuelve a calcular entonces: si cambió, se enseña otra vez). Con revert.double_approval, una segunda persona lo aprueba con `/revertir aprobar <id> <código>` (sección 5.1.6) |
| `/operador [cerrar <id>]` | `/operator [close <id>]` | tus propias ventanas de trabajo; una ventana se abre desde su sesión en el servidor (sección 7.12) |
| `/ventana [cerrar <id>]` | `/window [close <id>]` | las ventanas de trabajo abiertas; cerrar una solo endurece: la tuya, o cualquiera con `decide` (sección 7.12) |
| `/ayuda` | `/help` | la lista |

**Códigos de salida.** 0 cuando el comando hizo lo que se le pidió; 1 cuando no pudo, o la respuesta es
negativa (una clave o un código equivocados, un fichero que no está limpio, nada enviado); 2 para un error de uso.
