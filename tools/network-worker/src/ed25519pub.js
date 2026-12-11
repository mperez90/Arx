// Una llave pública Ed25519 que vale como identidad de nodo: un punto de la curva, codificado de forma canónica y que
// no es de orden pequeño. Lo mismo que `ed25519.valid_public` en Python. WebCrypto no lo mira: con una llave de
// orden pequeño hay firmas que valen para varios mensajes, y dos implementaciones podrían opinar distinto.
// Descompresión de RFC 8032 §5.1.3 y duplicación de §5.1.4, con BigInt; sin constantes copiadas de fuera.

const P = (1n << 255n) - 19n;

function mod(a) {
  const r = a % P;
  return r < 0n ? r + P : r;
}

function pow(base, exp) {
  let r = 1n;
  let b = mod(base);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) r = (r * b) % P;
    b = (b * b) % P;
    e >>= 1n;
  }
  return r;
}

const D = mod(-121665n * pow(121666n, P - 2n));
const SQRT_M1 = pow(2n, (P - 1n) / 4n);

// [X, Y, Z, T] en coordenadas extendidas, o null si no es la codificación canónica de un punto de la curva
function decompress(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length !== 32) return null;
  let y = 0n;
  for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(bytes[i]);
  const sign = y >> 255n;
  y &= (1n << 255n) - 1n;
  if (y >= P) return null; // no canónica
  const y2 = (y * y) % P;
  const u = mod(y2 - 1n);
  const v = mod(D * y2 + 1n);
  const v3 = (((v * v) % P) * v) % P;
  const v7 = (((v3 * v3) % P) * v) % P;
  let x = (((u * v3) % P) * pow((u * v7) % P, (P - 5n) / 8n)) % P;
  const vx2 = (((v * x) % P) * x) % P;
  if (vx2 !== u) {
    if (vx2 !== mod(-u)) return null; // fuera de la curva
    x = (x * SQRT_M1) % P;
  }
  if (x === 0n && sign === 1n) return null; // no canónica
  if ((x & 1n) !== sign) x = P - x;
  return [x, y, 1n, (x * y) % P];
}

function double([X1, Y1, Z1]) {
  const A = (X1 * X1) % P;
  const B = (Y1 * Y1) % P;
  const C = (2n * Z1 * Z1) % P;
  const H = (A + B) % P;
  const s = (X1 + Y1) % P;
  const E = mod(H - s * s);
  const G = mod(A - B);
  const F = (C + G) % P;
  return [(E * F) % P, (G * H) % P, (F * G) % P, (E * H) % P];
}

export function validPublic(bytes) {
  const point = decompress(bytes);
  if (!point) return false;
  const [X, Y, Z] = double(double(double(point)));
  return !(X === 0n && Y === Z); // 8·A = identidad ⇔ orden pequeño
}
