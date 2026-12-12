"""Arx · ai: el operador IA (0.1.0, fase 2). Diseño: DevelopDocs/diseno-operador-ia.md.

El modelo lee datos que un atacante puede escribir: el código decide qué puede hacer, calcula la certeza con la
evidencia de fiar y exige evidencia de fiar para aflojar. Todo lo que el operador hace se puede deshacer.
"""

# rc14 (diseño de cuentas, §8): la doctrina nombra a los huéspedes. Va en las instrucciones de todo lo que decide o
# aconseja; el código ya lo impone (cuarentena reversible, nunca bloquear una cuenta con una sesión legítima
# verificada), el modelo además lo sabe.
GUESTS_RULE = (
    "The people who work on this server every day (its guests: the staff and users of the company that runs it) "
    "must not be harmed: never delete their data (quarantine is reversible), never cut a service they use unless an "
    "intrusion is confirmed, and never lock an account that has a verified legitimate session.")
