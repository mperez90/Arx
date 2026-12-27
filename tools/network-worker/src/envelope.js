// El sobre firmado de toda petición POST: {node, payload, sig} = `consensus.seal` de Arx más `node`.
// La firma se verifica sobre los bytes de `payload` decodificado ANTES de interpretar nada de su contenido.

import { validPublic } from "./ed25519pub.js";

export const HEX64 = /^[0-9a-f]{64}$/;
const HEX128 = /^[0-9a-f]{128}$/;
const B64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
export const CLOCK_SKEW_S = 300;

export class HttpError extends Error {
  constructor(status, body) {
    super(body.error);
    this.status = status;
    this.body = body;
  }
}

export function isObj(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

export function unhex(s) {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
  return out;
}

export function hex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

// Base64 estricto (como `b64decode(validate=True)`): sin espacios ni relleno de más. null si no lo es.
export function b64decode(s) {
  if (typeof s !== "string") return null;
  if (Uint8Array.fromBase64) {
    try {
      const out = Uint8Array.fromBase64(s, { lastChunkHandling: "strict" });
      // con espacios por medio salen menos bytes de los que dice la longitud
      return out.length === (s.length / 4) * 3 - (s.endsWith("==") ? 2 : s.endsWith("=") ? 1 : 0) ? out : null;
    } catch {
      return null;
    }
  }
  if (!B64.test(s)) return null;
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function b64encode(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

export function utf8(bytes) {
  return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
}

export async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

// El cuerpo, sin pasar de `max` bytes (con o sin Content-Length): más es 413 y no se lee el resto
export async function readBody(request, max) {
  const declared = request.headers.get("content-length");
  if (declared !== null && !(Number(declared) <= max)) throw new HttpError(413, { error: "too large" });
  if (!request.body) return new Uint8Array(0);
  const reader = request.body.getReader();
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) {
      await reader.cancel();
      throw new HttpError(413, { error: "too large" });
    }
    chunks.push(value);
  }
  const out = new Uint8Array(size);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

export async function verify(pub, sig, msg) {
  try {
    const key = await crypto.subtle.importKey("raw", pub, { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, sig, msg);
  } catch {
    return false;
  }
}

// Abre el sobre: forma, llave canónica y sin orden pequeño, firma, y luego ctx, net, quién firma y reloj.
// `signer`: el campo del payload que tiene que ser `node` («node», o «juror» en un voto). `only`: si no es null, la
// única llave admitida, comprobada ANTES de verificar la firma (un extraño no gasta CPU con un cuerpo grande).
export async function openEnvelope(body, env, ctx, now, signer = "node", only = null) {
  let outer;
  try {
    outer = JSON.parse(utf8(body));
  } catch {
    throw new HttpError(400, { error: "envelope" });
  }
  if (!isObj(outer) || !HEX64.test(outer.node) || !HEX128.test(outer.sig) || typeof outer.payload !== "string") {
    throw new HttpError(400, { error: "envelope" });
  }
  if (only !== null && outer.node !== only) throw new HttpError(403, { error: "forbidden" });
  const pub = unhex(outer.node);
  if (!validPublic(pub)) throw new HttpError(400, { error: "key" });
  const bytes = b64decode(outer.payload);
  if (!bytes) throw new HttpError(400, { error: "envelope" });
  if (!(await verify(pub, unhex(outer.sig), bytes))) throw new HttpError(401, { error: "signature" });
  let obj;
  try {
    obj = JSON.parse(utf8(bytes));
  } catch {
    throw new HttpError(400, { error: "payload" });
  }
  if (!isObj(obj)) throw new HttpError(400, { error: "payload" });
  if (obj.ctx !== ctx) throw new HttpError(400, { error: "ctx" });
  if (typeof env.NET !== "string" || obj.net !== env.NET) throw new HttpError(400, { error: "net" });
  if (obj[signer] !== outer.node) throw new HttpError(400, { error: "node" });
  if (!Number.isSafeInteger(obj.at) || Math.abs(obj.at - now) > CLOCK_SKEW_S) {
    throw new HttpError(401, { error: "clock", server_time: now });
  }
  const { node, payload, sig } = outer;
  return { node, payload, sig, bytes, obj, text: JSON.stringify({ node, payload, sig }) };
}

// 0.1.2 · lim-confianza (L3-3): abre un objeto firmado como `consensus.seal` ({payload, sig}) con una llave concreta, sin
// las reglas de un sobre de petición (ctx, net, at): lo firmado por la maestra o por la autoridad dentro de lo que se
// publica. null si la firma no es de esa llave o no se entiende. En `more`, si se da, quedan los bytes firmados.
export async function unsealWith(sealed, pubHex, more = null) {
  if (!isObj(sealed) || typeof sealed.payload !== "string" || !HEX128.test(sealed.sig || "") || !HEX64.test(pubHex || "")) {
    return null;
  }
  const pub = unhex(pubHex);
  if (!validPublic(pub)) return null;
  const bytes = b64decode(sealed.payload);
  if (!bytes || !(await verify(pub, unhex(sealed.sig), bytes))) return null;
  try {
    const obj = JSON.parse(utf8(bytes));
    if (more) more.bytes = bytes;
    return isObj(obj) ? obj : null;
  } catch {
    return null;
  }
}
