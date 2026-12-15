// Contadores O(1) (revisión 0.1.2 de la pista canarios, H4). Un tope con `COUNT(*)` lee en cada escritura todas las
// filas de su ventana: con el plan gratuito de D1 (5 M filas leídas al día para toda la cuenta), unos miles de altas o
// unos cientos de disparos bastaban para agotarlo y dejar a la red entera sin relevo. Aquí cada tope es una fila con
// clave «tipo:quién:día» que se suma y se comprueba en la misma sentencia:
//
//   INSERT INTO counters (k, n, exp) VALUES (?, 1, ?) ON CONFLICT(k) DO UPDATE SET n = n + 1 WHERE n < tope RETURNING n
//
// Si ya estaba en el tope no cambia nada y no devuelve fila. Ventanas por día UTC (antes, 24 h deslizantes): el mismo
// orden de magnitud, sin leer nada. Si la base aún no tiene la tabla (el Worker desplegado antes que la migración
// 0004), `take` devuelve `undefined` y quien llama usa su consulta de siempre: la red nunca se queda sin relevo por el
// orden de un despliegue.

export const DAY = 86400;
export const dayOf = (now) => Math.floor(now / DAY);

const NO_TABLE = /no such table:?\s*counters/i;

// El nuevo valor (≥ 1) si cabía; null si ya estaba en el tope; undefined si no hay tabla de contadores
export async function take(env, key, cap, now, ttl = 2 * DAY) {
  try {
    const row = await env.DB.prepare(
      "INSERT INTO counters (k, n, exp) VALUES (?1, 1, ?3) ON CONFLICT(k) DO UPDATE SET n = n + 1 WHERE n < ?2 " +
      "RETURNING n",
    ).bind(key, cap, now + ttl).first();
    return row ? row.n : null;
  } catch (err) {
    if (NO_TABLE.test(String(err && err.message))) return undefined;
    throw err;
  }
}

// Suma sin tope (para contar descartes o usos); devuelve el nuevo valor, o undefined sin tabla
export async function bump(env, key, now, ttl = 2 * DAY) {
  return take(env, key, Number.MAX_SAFE_INTEGER, now, ttl);
}

// Los topes de una operación, en orden: {scope, key, cap}. {ok: true} si cupo en todos; {ok: false, scope} con el
// primero lleno; null sin tabla. Lo que se sumó antes del lleno se queda sumado (cuenta un intento de más: nunca de
// menos, que es lo que importa en un tope).
export async function takeAll(env, specs, now) {
  for (const s of specs) {
    const n = await take(env, s.key, s.cap, now);
    if (n === undefined) return null;
    if (n === null) return { ok: false, scope: s.scope };
  }
  return { ok: true };
}

export function purgeStatement(env, now) {
  return env.DB.prepare("DELETE FROM counters WHERE exp < ?1").bind(now);
}
