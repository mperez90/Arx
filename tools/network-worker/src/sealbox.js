// 0.1.2 · canarios: `sealbox.seal_to` de Arx (src/arx/sealbox.py) en JavaScript, sin dependencias, para sellar cada eco
// de un canario para la caja X25519 de ESE canario nada más recibirlo: en D1 nunca hay un eco en claro (ni ASN, ni país,
// ni IP), y solo el host dueño lo abre.
//
// Formato (idéntico al de Python): efímera X25519 (32) ‖ ChaCha20-Poly1305(llave, nonce 0, claro, aad) ‖ etiqueta (16),
// con llave = HKDF-SHA256(secreto compartido, sal = efímera ‖ pública, info = "arx-seal-to-v1|" ‖ aad). La llave es de un
// solo uso (efímera nueva por eco): por eso el nonce cero es seguro.
//
// X25519 en BigInt (RFC 7748, escalera de Montgomery con intercambio condicional): no es de tiempo constante, pero el
// escalar es efímero y de un solo uso (nadie puede medir dos veces el mismo); ChaCha20 (RFC 8439) en palabras de 32 bits
// y Poly1305 en BigInt (un eco pesa menos de 1 KB). Coste medido en Node 24: ~1-3 ms por sello, dentro de los 10 ms del
// plan gratuito. Vectores: tests/vectors/canary.json (los genera Python) y los de los RFC en test/canary.test.mjs.

const P = (1n << 255n) - 19n;
const A24 = 121665n;
const MASK255 = (1n << 255n) - 1n;

function bytesToBigLE(b) {
  let n = 0n;
  for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i]);
  return n;
}

function bigToBytesLE(n, len) {
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}

const mod = (a) => {
  const r = a % P;
  return r < 0n ? r + P : r;
};

function powmod(b, e) {
  let r = 1n;
  b = mod(b);
  while (e > 0n) {
    if (e & 1n) r = (r * b) % P;
    b = (b * b) % P;
    e >>= 1n;
  }
  return r;
}

export function x25519(k, u) {
  if (k.length !== 32 || u.length !== 32) throw new Error("x25519 takes 32-byte inputs");
  const kb = Uint8Array.from(k);
  kb[0] &= 248;
  kb[31] &= 127;
  kb[31] |= 64;
  const scalar = bytesToBigLE(kb);
  const x1 = bytesToBigLE(u) & MASK255;
  let x2 = 1n, z2 = 0n, x3 = x1, z3 = 1n, swap = 0n;
  for (let t = 254n; t >= 0n; t--) {
    const bit = (scalar >> t) & 1n;
    swap ^= bit;
    if (swap) [x2, x3, z2, z3] = [x3, x2, z3, z2];
    swap = bit;
    const a = mod(x2 + z2), b = mod(x2 - z2);
    const aa = (a * a) % P, bb = (b * b) % P;
    const e = mod(aa - bb);
    const c = mod(x3 + z3), d = mod(x3 - z3);
    const da = (d * a) % P, cb = (c * b) % P;
    x3 = mod((da + cb) * (da + cb));
    z3 = mod(x1 * mod((da - cb) * (da - cb)));
    x2 = (aa * bb) % P;
    z2 = mod(e * mod(aa + A24 * e));
  }
  if (swap) [x2, x3, z2, z3] = [x3, x2, z3, z2];
  return bigToBytesLE((x2 * powmod(z2, P - 2n)) % P, 32);
}

export const BASE = (() => {
  const b = new Uint8Array(32);
  b[0] = 9;
  return b;
})();

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

async function hmac256(key, data) {
  const k = await crypto.subtle.importKey("raw", key.length ? key : new Uint8Array(32), { name: "HMAC", hash: "SHA-256" },
    false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, data));
}

// HKDF-SHA256 (RFC 5869), como `sealbox.hkdf`
export async function hkdf(ikm, salt, info, length = 32) {
  const prk = await hmac256(salt, ikm);
  let out = new Uint8Array(0), block = new Uint8Array(0);
  for (let i = 1; out.length < length; i++) {
    block = await hmac256(prk, concat(block, info, new Uint8Array([i])));
    out = concat(out, block);
  }
  return out.slice(0, length);
}

// ── ChaCha20 (RFC 8439) ──────────────────────────────────────────────────────
const SIGMA = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];
const rotl = (v, c) => ((v << c) | (v >>> (32 - c))) >>> 0;

function words(bytes) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return Array.from({ length: bytes.length / 4 }, (_, i) => dv.getUint32(i * 4, true));
}

export function chacha20Block(key, counter, nonce) {
  const s = [...SIGMA, ...words(key), counter >>> 0, ...words(nonce)];
  const x = s.slice();
  const qr = (a, b, c, d) => {
    x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl(x[d] ^ x[a], 16);
    x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl(x[b] ^ x[c], 12);
    x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl(x[d] ^ x[a], 8);
    x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl(x[b] ^ x[c], 7);
  };
  for (let i = 0; i < 10; i++) {
    qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
    qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
  }
  const out = new Uint8Array(64);
  const dv = new DataView(out.buffer);
  for (let i = 0; i < 16; i++) dv.setUint32(i * 4, (x[i] + s[i]) >>> 0, true);
  return out;
}

export function chacha20(key, counter, nonce, data) {
  if (key.length !== 32 || nonce.length !== 12) throw new Error("chacha20 takes a 32-byte key and a 12-byte nonce");
  const out = new Uint8Array(data.length);
  for (let i = 0; i < data.length; i += 64) {
    const ks = chacha20Block(key, counter + i / 64, nonce);
    for (let j = 0; j < 64 && i + j < data.length; j++) out[i + j] = data[i + j] ^ ks[j];
  }
  return out;
}

// ── Poly1305 (RFC 8439) ──────────────────────────────────────────────────────
const P1305 = (1n << 130n) - 5n;
const CLAMP = 0x0ffffffc0ffffffc0ffffffc0fffffffn;

export function poly1305(key, msg) {
  const r = bytesToBigLE(key.subarray(0, 16)) & CLAMP;
  const s = bytesToBigLE(key.subarray(16, 32));
  let acc = 0n;
  for (let i = 0; i < msg.length; i += 16) {
    const chunk = concat(msg.subarray(i, i + 16), new Uint8Array([1]));
    acc = ((acc + bytesToBigLE(chunk)) * r) % P1305;
  }
  return bigToBytesLE((acc + s) & ((1n << 128n) - 1n), 16);
}

const pad16 = (n) => new Uint8Array((16 - (n % 16)) % 16);

function lenBlock(a, b) {
  const out = new Uint8Array(16);
  const dv = new DataView(out.buffer);
  dv.setBigUint64(0, BigInt(a), true);
  dv.setBigUint64(8, BigInt(b), true);
  return out;
}

export function aeadEncrypt(key, nonce, plaintext, aad) {
  const otk = chacha20Block(key, 0, nonce).subarray(0, 32);
  const ct = chacha20(key, 1, nonce, plaintext);
  const mac = poly1305(otk, concat(aad, pad16(aad.length), ct, pad16(ct.length), lenBlock(aad.length, ct.length)));
  return concat(ct, mac);
}

// El sobre para la pública `pub` (32 bytes). `eph`: solo los vectores fijan la efímera; en uso, aleatoria.
// Un punto de orden pequeño (secreto compartido todo ceros) se rechaza: un sello para él lo abriría cualquiera.
export async function sealTo(pub, data, aad, eph = null) {
  if (pub.length !== 32) throw new Error("bad key");
  const secret = eph || crypto.getRandomValues(new Uint8Array(32));
  const ephPub = x25519(secret, BASE);
  const shared = x25519(secret, pub);
  if (shared.every((b) => b === 0)) throw new Error("small-order X25519 point");
  const key = await hkdf(shared, concat(ephPub, pub), concat(new TextEncoder().encode("arx-seal-to-v1|"), aad));
  return concat(ephPub, aeadEncrypt(key, new Uint8Array(12), data, aad));
}
