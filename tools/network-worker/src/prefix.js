// El prefijo de quien llama, seudónimo: HMAC-SHA256 con un secreto del Worker (PREFIX_KEY) del /16 en IPv4 o del /32
// en IPv6. Un hash con sal no basta: el espacio de un /16 se recorre entero. Una IPv4 mapeada en IPv6 (::ffff:a.b.c.d)
// cuenta como IPv4, para que la misma red no parezca dos.

function parseIPv4(s) {
  const parts = s.split(".");
  if (parts.length !== 4) return null;
  const out = [];
  for (const p of parts) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(p)) return null;
    const n = Number(p);
    if (n > 255) return null;
    out.push(n);
  }
  return out;
}

function parseIPv6(s) {
  if (!/^[0-9a-fA-F:.]{2,45}$/.test(s)) return null;
  let tail = [];
  let head = s;
  const lastColon = s.lastIndexOf(":");
  if (s.includes(".")) {
    const v4 = parseIPv4(s.slice(lastColon + 1));
    if (!v4) return null;
    tail = [(v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]];
    head = s.slice(0, lastColon + 1);
    if (head.endsWith(":") && !head.endsWith("::")) head = head.slice(0, -1);
  }
  const halves = head.split("::");
  if (halves.length > 2) return null;
  const groups = (h) => (h === "" ? [] : h.split(":"));
  const left = groups(halves[0]);
  const right = halves.length === 2 ? groups(halves[1]) : [];
  const words = [];
  for (const g of [...left, ...right]) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
    words.push(parseInt(g, 16));
  }
  const total = words.length + tail.length;
  if (halves.length === 2 ? total > 7 : total !== 8) return null;
  const fill = new Array(8 - total).fill(0);
  return [...left.map((g) => parseInt(g, 16)), ...(halves.length === 2 ? fill : []),
    ...right.map((g) => parseInt(g, 16)), ...tail];
}

// El texto que se resume: «4:a.b» o «6:hhhh:hhhh»; null si no es una IP
export function prefixInput(ip) {
  if (typeof ip !== "string") return null;
  const v4 = parseIPv4(ip);
  if (v4) return `4:${v4[0]}.${v4[1]}`;
  const w = parseIPv6(ip);
  if (!w) return null;
  if (w.slice(0, 5).every((x) => x === 0) && w[5] === 0xffff) return `4:${w[6] >> 8}.${w[6] & 0xff}`;
  const h = (x) => x.toString(16).padStart(4, "0");
  return `6:${h(w[0])}:${h(w[1])}`;
}

export async function prefixHash(secret, ip) {
  const input = prefixInput(ip);
  if (input === null) return null;
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false,
    ["sign"]);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(input)));
  return Array.from(mac, (b) => b.toString(16).padStart(2, "0")).join("");
}
