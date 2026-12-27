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
  · Freno de seguridad: más de MAX_TIER1_PER_HOUR acciones automáticas sobre el propio host en
    una hora → Arx deja de actuar y solo observa (algo raro pasa, o es él quien se equivoca). Los
    hallazgos críticos tienen un cupo aparte: agotar el freno a propósito no debe dejar sin
    respuesta a un reverse shell. El bloqueo de un origen de red tiene cupos propios que no
    gastan ese techo (H3, campo de rc3): uno grande para lo que no se falsifica y otro para lo
    que solo tiene SYN. Los cupos de lo local son de cada actor (una cuenta, un servicio, un contenedor): quien
    agota el suyo sigue contenido, en una sola contención que se deshace de una vez, y no gasta el de los demás.

Nota de honestidad: la EJECUCIÓN real de acciones de sistema requiere Linux + root en el
host destino. Fuera de eso se decide y se registra el plan, nunca se finge hecho.

Organización (revisión 0.1.2, 05-B R4): el código vive en los submódulos del paquete y este módulo es la fachada.
`arx.modules.response` sigue dando cada nombre de siempre (funciones, constantes, estado en memoria), así que quien lo
usa no cambia. Lo que se ASIGNA a un nombre de la fachada (una prueba que sustituye `response._is_linux_root`) se
asigna también en el submódulo que lo tiene, que es donde lo busca el código al llamarlo: sin eso, la sustitución
quedaría en la fachada y el código seguiría usando el original. El código del paquete nunca asigna nombres de la
fachada; entre submódulos se nombran por su módulo.

  _base           constantes y primitivas comunes (no importa a sus hermanos: se puede usar al importar)
  policy          el plan por hallazgo, lo protegido, lo que nunca se bloquea, lo inequívoco
  findings_store  la memoria de hallazgos           blocking   los bloqueos, su caducidad, decisiones y el freno
  intents         las intenciones previas            netmem     reincidencia, pares y puertos públicos
  intentmap       esas intenciones en un mapa del núcleo, cuando no caben en ningún fichero (no sale en la fachada)
  nft             la tabla inet arx y ufw            vault      la copia segura de los ficheros críticos
  quarantine      la cuarentena                      accounts_lock  cuentas, sesiones y huérfanos
  identity        C2, origen y sesiones (logind)     freezer    el congelador y sus celdas
  confinement     sin red por systemd y cgroups      actuators  las acciones y su reversión
  ending          terminar un grupo entero, hasta que no queda nadie
  tier2           lo que decide una persona          tier1      la ejecución de lo automático
  actors          quién lo provoca, su cupo y su contención  decide  handle(): una huella a la vez

Todos los submódulos se cargan al importar el paquete: el vigía del DNS lo precarga al arrancar y el gate lo importa la
primera vez que para un proceso. El orden en que se cargan lo dan la importación de abajo y las importaciones entre
submódulos; `_PARTS` solo da el orden en que se copian sus nombres a la fachada y en que se recargan.
"""
import importlib
import sys
import types

from arx.modules.response import (_base, accounts_lock, actors, actuators, blocking, confinement, decide, ending,
                                  findings_store, freezer, identity, intentmap, intents, netmem, nft, policy, quarantine,
                                  tier1, tier2, vault)

_PARTS = (_base, policy, findings_store, blocking, intentmap, intents, netmem, nft, vault, quarantine, accounts_lock,
          identity, freezer, ending, confinement, actuators, tier2, tier1, actors, decide)

if "_HOLDERS" in globals():   # importlib.reload(response): los submódulos también vuelven a cargarse
    _PARTS = tuple(importlib.reload(m) for m in _PARTS)

_HOLDERS: dict = {}           # nombre → submódulos que lo tienen
for _m in _PARTS:
    for _n, _v in vars(_m).items():
        if _n.startswith("__") and _n.endswith("__") or _n == "annotations":
            continue
        _HOLDERS.setdefault(_n, []).append(_m)
        globals()[_n] = _v
del _m, _n, _v


class _Facade(types.ModuleType):
    def __setattr__(self, name, value):
        for m in _HOLDERS.get(name, ()):
            setattr(m, name, value)
        super().__setattr__(name, value)

    def __delattr__(self, name):
        for m in _HOLDERS.get(name, ()):
            if name in vars(m):
                delattr(m, name)
        super().__delattr__(name)


sys.modules[__name__].__class__ = _Facade
