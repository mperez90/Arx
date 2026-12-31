// Arx console · the screen. Everything that comes from a server is painted as TEXT (textContent): a process name with
// HTML in it stays text. No inline code, no HTML strings, no eval (a test checks this file).
"use strict";

const ES = (navigator.language || "").toLowerCase().startsWith("es");
const TX = {
  login: ["Sign in to the console", "Entrar en la consola"],
  loginHint: ["With a passkey, or with the console key and the 6 digits of its authenticator entry.",
    "Con una passkey, o con la clave de la consola y los 6 dígitos de su entrada en tu autenticador."],
  password: ["Console key", "Clave de la consola"], codeShort: ["6-digit code", "Código de 6 dígitos"],
  usePasskey: ["Use a passkey", "Usar una passkey"], addPasskey: ["Add a passkey", "Añadir una passkey"],
  enrollCode: ["Enrollment code (arx console passkey, on the console host)",
    "Código de alta (arx console passkey, en el host de la consola)"],
  passkeyName: ["A name for it (phone, laptop…)", "Un nombre para ella (teléfono, portátil…)"],
  bad: ["That did not work. Nothing says which part was wrong.", "No ha valido. No se dice qué parte falló."],
  wait: ["Too many failed attempts from here: wait {s}.", "Demasiados intentos fallidos desde aquí: espera {s}."],
  closed: ["The key and code are closed after too many failures: use a passkey, or set a new key on the console host (arx console password).",
    "La clave y el código están cerrados por demasiados fallos: usa una passkey, o pon una clave nueva en el host de la consola (arx console password)."],
  setup: ["This console has no way in yet. On its host: arx console passkey (or: arx console password). The code alone no longer opens it.",
    "Esta consola aún no tiene forma de entrar. En su host: arx console passkey (o: arx console password). El código solo ya no abre."],
  noPasskeyHere: ["Browsers only allow passkeys on a name: open http://localhost:{p} instead of an IP address.",
    "Los navegadores solo admiten passkeys con un nombre: abre http://localhost:{p} en vez de una dirección IP."],
  passkeyFailed: ["The passkey was not used (cancelled, or not available here).", "No se usó la passkey (cancelada, o no disponible aquí)."],
  noWebauthn: ["This browser cannot use passkeys: use another browser, or the console key and the 6-digit code.",
    "Este navegador no admite passkeys: usa otro, o la clave de la consola y el código de 6 dígitos."],
  otherName: ["The passkeys of this console were added for {names}: open it by that name.",
    "Las passkeys de esta consola se dieron de alta para {names}: ábrela por ese nombre."],
  proxyHost: ["Your reverse proxy sends «Host: 127.0.0.1»: passkeys will not work. Make it pass the real name (nginx: proxy_set_header Host $host;).",
    "Tu proxy inverso manda «Host: 127.0.0.1»: las passkeys no funcionarán. Haz que pase el nombre real (nginx: proxy_set_header Host $host;)."],
  challenge: ["That took too long or was already used: try again.", "Tardó demasiado o ya se usó: vuelve a intentarlo."],
  store: ["The console could not record it (is its disk full?): nothing was opened.",
    "La consola no pudo apuntarlo (¿tiene el disco lleno?): no se abrió nada."],
  waiting: ["Waiting for a confirmation", "Esperan una confirmación"], confirm: ["Confirm", "Confirmar"],
  askedHere: ["asked from this console: confirm it from Telegram or on the server (sudo arx confirm {id})",
    "pedido desde esta consola: confírmalo desde Telegram o en el servidor (sudo arx confirm {id})"],
  willAsk: ["It is not done yet: the server keeps it as a request until you confirm it from Telegram or on the server.",
    "Aún no se hace: el servidor lo guarda como petición hasta que lo confirmes desde Telegram o en el servidor."],
  codeConsole: ["6-digit code of the account the console acts as on THAT server",
    "Código de 6 dígitos de la cuenta con la que la consola actúa en ESE servidor"],
  enter: ["Enter", "Entrar"], logout: ["Log out", "Salir"], fleet: ["Servers", "Servidores"],
  witness: ["Witness alerts", "Alertas del testigo"], badCode: ["Wrong or already used code.", "Código incorrecto o ya usado."],
  host: ["Server", "Servidor"], status: ["Status", "Estado"], seen: ["Last beat", "Último latido"],
  mode: ["Mode", "Modo"], protect: ["protect", "proteger"], observe: ["observe", "observar"],
  inc24: ["Incidents 24 h", "Incidentes 24 h"], pending: ["Waiting on you", "Esperan tu decisión"],
  undoable: ["Containments", "Contenciones"], hardening: ["Hardening", "Endurecimiento"],
  version: ["Version", "Versión"], none: ["Nothing.", "Nada."], ago: ["{s} ago", "hace {s}"],
  incidents: ["Incidents", "Incidentes"], results: ["Console actions", "Acciones de la consola"],
  undo: ["Undo", "Deshacer"], authorize: ["Authorize", "Autorizar"], mute: ["Mute alerts", "Silenciar avisos"],
  decisions: ["Blocked with no time limit: your decision", "Bloqueado sin plazo: tu decisión"],
  hold: ["Keep", "Mantener"], permanent: ["Make permanent", "Hacer permanente"], lift: ["Lift", "Levantar"],
  block: ["Block an IP", "Bloquear una IP"], code: ["6-digit code of THIS server (the one you use in Telegram)",
    "Código de 6 dígitos de ESTE servidor (el que usas en Telegram)"],
  send: ["Send", "Enviar"], cancel: ["Cancel", "Cancelar"],
  queued: ["Queued: the server picks it up on its next beat and decides itself.",
    "En cola: el servidor la recoge en su próximo latido y decide él mismo."],
  actionsOff: ["Actions are off on this server (arx console actions on, there).",
    "Las acciones están apagadas en este servidor (arx console actions on, allí)."],
  more: ["Older", "Anteriores"], minSev: ["Minimum severity", "Gravedad mínima"], kind: ["Kind", "Tipo"],
  why: ["Why", "Por qué"], action: ["Response", "Respuesta"], sensors: ["Sensors", "Sensores"],
  person: ["{p}", "{p}"], users: ["Accounts", "Usuarios"], windows: ["Work windows", "Ventanas"], contain: ["Contain", "Contener"],
  custody: ["In custody", "En custodia"], cFolder: ["Folder", "Carpeta"], cReader: ["Service", "Servicio"],
  cRoom: ["Room open", "Sala abierta"], cAsk: ["Waiting for signatures", "Espera firmas"], cOn: ["running", "en marcha"],
  cOff: ["stopped", "parado"], cNot: ["Not closed yet since this start", "Aún sin cerrar en este arranque"],
  cWhere: ["It is signed in the terminal of the server: arx custody approve ID",
    "Se firma en la terminal del servidor: arx custody approve ID"],
  notMine: ["It is not mine (it is not an account I use on that server)", "No es mía (no es una cuenta que yo use en ese servidor)"],
  work_close: ["Close", "Cerrar"], signals: ["Signals", "Señales"], until: ["Until", "Hasta"],
  reason: ["Reason", "Motivo"], proposed: ["Proposed", "Propuesto"], dangerous: ["Said at once", "Avisado al momento"],
  open: ["open", "abierta"], codeContain: ["Your 6-digit code (containing an account always asks for it)",
    "Tu código de 6 dígitos (contener una cuenta lo pide siempre)"],
  chain: ["Log copy", "Copia del registro"], lines: ["{n} lines", "{n} líneas"], muted: ["alerts muted", "avisos silenciados"],
  brake: ["SAFETY BRAKE", "FRENO DE SEGURIDAD"], paused: ["paused", "en pausa"], stalled: ["guard stalled", "guardián parado"],
  ip: ["IP address", "Dirección IP"], hours: ["Hours (1-24)", "Horas (1-24)"], limit: ["{n} of {max} servers (Core)", "{n} de {max} servidores (Core)"],
};
function t(key, vars) {
  const pair = TX[key] || [key, key];
  let s = ES ? pair[1] : pair[0];
  for (const [k, v] of Object.entries(vars || {})) s = s.split("{" + k + "}").join(String(v));
  return s;
}

// ── DOM sin HTML ─────────────────────────────────────────────────────────────
const SAFE_ATTRS = new Set(["class", "type", "placeholder", "inputmode", "autocomplete", "maxlength", "title",
                            "aria-label", "value", "min", "max"]);
function el(tag, attrs, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "on") { for (const [ev, fn] of Object.entries(v)) n.addEventListener(ev, fn); continue; }
    if (k === "disabled") { n.disabled = !!v; continue; }
    if (!SAFE_ATTRS.has(k)) throw new Error("attribute not allowed: " + k);
    n.setAttribute(k, String(v));
  }
  for (const kid of kids.flat()) {
    if (kid === null || kid === undefined || kid === false) continue;
    n.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return n;
}
function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); return n; }
const main = () => document.getElementById("main");

// ── API ──────────────────────────────────────────────────────────────────────
let CSRF = null;
async function api(method, path, body) {
  const opt = { method, credentials: "same-origin", cache: "no-store", headers: {} };
  if (body !== undefined) {
    opt.headers["Content-Type"] = "application/json";
    opt.body = JSON.stringify(body);
  }
  if (method !== "GET" && CSRF) opt.headers["X-Arx-CSRF"] = CSRF;
  const r = await fetch(path, opt);
  let data = {};
  try { data = await r.json(); } catch (e) { data = {}; }
  if (r.status === 401) { CSRF = null; route(); throw new Error("login"); }
  return { status: r.status, data };
}

// ── vistas ───────────────────────────────────────────────────────────────────
let PERSON = null;   // 0.1.3 (F5): who is in, by their passkey (what they do goes with their name)
function nav(logged) {
  const n = clear(document.getElementById("nav"));
  if (!logged) return;
  if (PERSON) n.append(el("span", { class: "muted" }, t("person", { p: PERSON })));
  n.append(el("button", { on: { click: () => go("#/") } }, t("fleet")),
           el("button", { on: { click: () => go("#/witness") } }, t("witness")),
           el("button", { on: { click: logout } }, t("logout")));
}

// ── entrar: una passkey, o la clave de la consola y su código (nunca solo el código) ──
function b64u(buf) {
  let s = "";
  for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
  return btoa(s).split("+").join("-").split("/").join("_").split("=").join("");
}
function unb64u(text) {
  const s = atob(String(text).split("-").join("+").split("_").join("/"));
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out.buffer;
}
const namedHost = () => !/^[0-9.]+$/.test(location.hostname) && !location.hostname.includes(":");
const canPasskey = () => !!(window.PublicKeyCredential && navigator.credentials) && namedHost();
function waitText(s) { return s < 90 ? s + " s" : Math.ceil(s / 60) + " min"; }
function loginError(r) {
  const e = r && r.data ? r.data.error : "";
  if (e === "wait") return t("wait", { s: waitText(r.data.wait_s || 1) });
  if (e === "closed" || e === "setup" || e === "store" || e === "challenge") return t(e);
  if (e === "other_name") return t("otherName", { names: (r.data.names || []).join(", ") });
  return t("bad");
}

async function passkeyLogin(err) {
  const b = await api("POST", "/api/login/begin", {}).catch(() => null);
  if (!b || b.status !== 200) { err.textContent = loginError(b); return; }
  let cred = null;
  try {
    cred = await navigator.credentials.get({ publicKey: {
      challenge: unb64u(b.data.challenge), rpId: b.data.rpId, timeout: b.data.timeout, userVerification: "required",
      allowCredentials: (b.data.allow || []).map((id) => ({ type: "public-key", id: unb64u(id) })) } });
  } catch (e) { cred = null; }
  if (!cred) { err.textContent = t("passkeyFailed"); return; }
  const r = await api("POST", "/api/login", { id: b64u(cred.rawId), clientDataJSON: b64u(cred.response.clientDataJSON),
    authenticatorData: b64u(cred.response.authenticatorData), signature: b64u(cred.response.signature) }).catch(() => null);
  if (r && r.status === 200 && r.data.csrf) { CSRF = r.data.csrf; route(); return; }
  err.textContent = loginError(r);
}

async function passkeyEnroll(code, label, err) {
  const b = await api("POST", "/api/passkey/begin", { code }).catch(() => null);
  if (!b || b.status !== 200) { err.textContent = loginError(b); return; }
  const o = b.data;
  let cred = null;
  try {
    cred = await navigator.credentials.create({ publicKey: {
      challenge: unb64u(o.challenge), rp: o.rp, timeout: o.timeout, attestation: "none",
      user: { id: unb64u(o.user.id), name: o.user.name, displayName: o.user.displayName },
      pubKeyCredParams: o.pubKeyCredParams, authenticatorSelection: o.authenticatorSelection,
      excludeCredentials: (o.exclude || []).map((id) => ({ type: "public-key", id: unb64u(id) })) } });
  } catch (e) { cred = null; }
  if (!cred) { err.textContent = t("passkeyFailed"); return; }
  const r = await api("POST", "/api/passkey/finish", { code, label, clientDataJSON: b64u(cred.response.clientDataJSON),
    attestationObject: b64u(cred.response.attestationObject) }).catch(() => null);
  if (r && r.status === 200 && r.data.csrf) { CSRF = r.data.csrf; route(); return; }
  err.textContent = loginError(r);
}

function showLogin(msg, methods) {
  nav(false);
  const m = methods || { passkey: false, password: false };
  const err = el("div", { class: "error" }, msg || "");
  const card = el("div", { class: "card login" }, el("h1", {}, t("login")));
  if (!m.passkey && !m.password) card.append(el("p", { class: "muted" }, t("setup")));
  else card.append(el("p", { class: "muted" }, t("loginHint")));
  if (m.passkey && canPasskey()) {
    card.append(el("div", { class: "row" },
      el("button", { class: "btn primary", on: { click: () => passkeyLogin(err) } }, t("usePasskey"))));
  } else if (m.passkey && namedHost()) {
    card.append(el("p", { class: "muted" }, t("noWebauthn")));
  }
  if (m.proxyHost) card.append(el("p", { class: "error" }, t("proxyHost")));
  let first = null;
  if (m.password) {
    const pw = el("input", { type: "password", autocomplete: "current-password", maxlength: 128, placeholder: t("password"),
                             "aria-label": t("password") });
    const code = el("input", { type: "text", inputmode: "numeric", autocomplete: "one-time-code", maxlength: 6,
                               placeholder: t("codeShort"), "aria-label": t("codeShort") });
    const submit = async () => {
      const c = code.value.trim();
      if (!pw.value || !/^\d{6}$/.test(c)) { err.textContent = t("bad"); return; }
      const r = await api("POST", "/api/login", { password: pw.value, code: c }).catch(() => null);
      if (r && r.status === 200 && r.data.csrf) { CSRF = r.data.csrf; route(); return; }
      err.textContent = loginError(r);
      code.value = "";
    };
    for (const i of [pw, code]) i.addEventListener("keydown", (e) => { if (e.key === "Enter") submit(); });
    card.append(pw, code, el("div", { class: "row" }, el("button", { class: "btn", on: { click: submit } }, t("enter"))));
    first = pw;
  }
  if (canPasskey()) {
    const ecode = el("input", { type: "text", autocomplete: "off", maxlength: 24, placeholder: t("enrollCode"),
                                "aria-label": t("enrollCode") });
    const label = el("input", { type: "text", autocomplete: "off", maxlength: 40, placeholder: t("passkeyName") });
    card.append(el("h3", {}, t("addPasskey")), ecode, label, el("div", { class: "row" },
      el("button", { class: "btn", on: { click: () => passkeyEnroll(ecode.value.trim(), label.value.trim(), err) } },
        t("addPasskey"))));
    first = first || ecode;
  } else if (!namedHost()) {
    card.append(el("p", { class: "muted" }, t("noPasskeyHere", { p: location.port || "8446" })));
  }
  card.append(err);
  clear(main()).append(card);
  if (first) first.focus();
}

async function logout() {
  await api("POST", "/api/logout", {}).catch(() => null);
  CSRF = null;
  route();
}

function sevPill(sev) { return el("span", { class: "pill sev-" + (sev || "info") }, sev || "info"); }
function agoText(s) {
  if (s === null || s === undefined) return "—";
  const v = s < 120 ? s + " s" : s < 7200 ? Math.round(s / 60) + " min" : Math.round(s / 3600) + " h";
  return t("ago", { s: v });
}
function stateCell(h) {
  const bad = h.status !== "ok" || h.stalled;
  const bits = [h.status];
  if (h.paused) bits.push(t("paused"));
  if (h.stalled) bits.push(t("stalled"));
  if (h.brake) bits.push(t("brake"));
  if (h.muted) bits.push(t("muted"));
  return el("span", { class: bad ? "state-bad" : "state-ok" }, bits.join(" · "));
}

async function fleet() {
  const { data } = await api("GET", "/api/fleet");
  const hosts = data.hosts || [];
  const rows = hosts.map((h) => {
    const c = h.incidents_24h || {};
    const counts = el("span", { class: "counts" }, ["crit", "high", "med", "low"].filter((s) => c[s]).map(
      (s) => el("span", { class: "pill sev-" + s }, s + " " + c[s])));
    return el("tr", { class: "click", on: { click: () => go("#/host/" + h.id) } },
      el("td", {}, el("strong", {}, h.host)), el("td", {}, stateCell(h)), el("td", {}, agoText(h.seen_s)),
      el("td", {}, h.enforce ? t("protect") : t("observe")), el("td", {}, counts.childNodes.length ? counts : "—"),
      el("td", {}, String(h.pending)), el("td", {}, String(h.undoable)),
      el("td", {}, h.hardening === null || h.hardening === undefined ? "—" : h.hardening + "/100"),
      el("td", { class: "muted" }, h.version));
  });
  const limit = data.limit && data.limit.max ? el("p", { class: "muted" }, t("limit", { n: hosts.length, max: data.limit.max })) : null;
  clear(main()).append(el("h1", {}, t("fleet")), el("div", { class: "card" }, hosts.length ? el("table", {},
    el("thead", {}, el("tr", {}, [t("host"), t("status"), t("seen"), t("mode"), t("inc24"), t("pending"), t("undoable"),
      t("hardening"), t("version")].map((x) => el("th", {}, x)))), el("tbody", {}, rows)) : el("p", { class: "muted" }, t("none"))), limit);
}

let hostTab = "incidents";
async function host(aid) {
  const { status, data: h } = await api("GET", "/api/host?id=" + encodeURIComponent(aid));
  if (status !== 200) { clear(main()).append(el("p", { class: "error" }, t("none"))); return; }
  const head = el("div", { class: "card" }, el("h1", {}, h.host), el("div", { class: "kv" },
    el("div", {}, t("status")), el("div", {}, stateCell(h)),
    el("div", {}, t("seen")), el("div", {}, agoText(h.seen_s)),
    el("div", {}, t("mode")), el("div", {}, h.enforce ? t("protect") : t("observe")),
    el("div", {}, t("version")), el("div", {}, h.version),
    el("div", {}, t("hardening")), el("div", {}, h.hardening === null ? "—" : h.hardening + "/100"),
    el("div", {}, t("sensors")), el("div", {}, Object.entries(h.sensors || {}).map(([k, v]) => k + ": " + v).join(" · ") || "—"),
    el("div", {}, t("chain")), el("div", {}, t("lines", { n: (h.chain || {}).lines || 0 }))));
  const tabs = el("div", { class: "tabs" });
  const body = el("div", {});
  const tab = (key, label, fn) => {
    const b = el("button", { class: hostTab === key ? "on" : "", on: { click: () => { hostTab = key; host(aid); } } }, label);
    tabs.append(b);
    if (hostTab === key) fn(body);
  };
  tab("incidents", t("incidents"), (b) => incidents(b, aid, null));
  tab("pending", t("pending") + " (" + (h.pending || []).length + ")", (b) => pendingView(b, h));
  tab("undoable", t("undoable") + " (" + (h.undoable || []).length + ")", (b) => undoView(b, h));
  tab("users", t("users") + " (" + (h.users || []).length + ")", (b) => usersView(b, h));
  tab("windows", t("windows") + " (" + (h.windows || []).filter((w) => !w.closed_by && w.until * 1000 > Date.now()).length + ")",
      (b) => windowsView(b, h));
  if (h.custody) tab("custody", t("custody") + " (" + h.custody.roots.length + ")", (b) => custodyView(b, h.custody));
  tab("results", t("results"), (b) => resultsView(b, h));
  const tools = el("div", { class: "row" },
    el("button", { class: "btn", disabled: !h.actions, on: { click: () => askAction(h, "mute", null) } }, t("mute")),
    el("button", { class: "btn", disabled: !h.actions, on: { click: () => askAction(h, "block", null) } }, t("block")));
  clear(main()).append(head, h.actions ? tools : el("p", { class: "muted" }, t("actionsOff")), confirmView(h), tabs, body);
}

function confirmView(h) {
  // 0.1.2: lo que afloja es una petición. Lo pedido por otro canal (Telegram) se confirma aquí con el código de la
  // cuenta de la consola en ese servidor; lo pedido desde aquí se confirma en otro sitio
  const rows = (h.confirm || []).filter((c) => c.id).map((c) => el("tr", {},
    el("td", {}, el("div", { class: "detail" }, c.what),
      el("div", { class: "muted" }, c.via === "console" ? t("askedHere", { id: c.id }) : c.via + " · " + c.id)),
    el("td", {}, c.via === "console" ? null : el("button", { class: "btn small", disabled: !h.actions,
      on: { click: () => askAction(h, "confirm", c.id) } }, t("confirm")))));
  return rows.length ? el("div", { class: "card" }, el("h3", {}, t("waiting")), el("table", {}, el("tbody", {}, rows))) : null;
}

async function incidents(box, aid, before, filters) {
  const f = filters || { sev: "low", kind: "" };
  const q = "/api/incidents?id=" + encodeURIComponent(aid) + "&sev=" + encodeURIComponent(f.sev) +
            (f.kind ? "&kind=" + encodeURIComponent(f.kind) : "") + (before ? "&before=" + before : "");
  const { data } = await api("GET", q);
  if (!before) {
    clear(box);
    const sev = el("select", { "aria-label": t("minSev") }, ["info", "low", "med", "high", "crit"].map((s) => {
      const o = el("option", { value: s }, s);
      if (s === f.sev) o.selected = true;
      return o;
    }));
    const kind = el("input", { type: "text", placeholder: t("kind"), value: f.kind });
    const apply = () => incidents(box, aid, null, { sev: sev.value, kind: kind.value.trim() });
    sev.addEventListener("change", apply);
    kind.addEventListener("keydown", (e) => { if (e.key === "Enter") apply(); });
    box.append(el("div", { class: "filters" }, t("minSev"), sev, kind));
    box.append(el("div", { class: "card" }, el("table", {}, el("tbody", { class: "incidents" }))));
  }
  const tbody = box.querySelector("tbody.incidents");
  for (const r of data.rows || []) {
    const mitre = (r.mitre || []).map((m) => m.id + " " + m.name).join(" · ");
    const act = r.action && (r.action.status || r.action.remediation);
    tbody.append(el("tr", {}, el("td", {}, sevPill(r.sev)),
      el("td", {}, el("div", {}, el("strong", {}, r.kind), " ", el("span", { class: "muted" }, r.at)),
        el("div", { class: "detail" }, r.detail),
        r.why ? el("div", { class: "muted" }, t("why") + ": " + r.why) : null,
        act ? el("div", { class: "muted" }, t("action") + ": " + act) : null,
        mitre ? el("div", { class: "mitre" }, mitre) : null)));
  }
  const old = box.querySelector("button.more");
  if (old) old.remove();
  if (data.before) {
    box.append(el("button", { class: "btn more", on: { click: () => incidents(box, aid, data.before, f) } }, t("more")));
  }
  if (!tbody.childNodes.length) tbody.append(el("tr", {}, el("td", { class: "muted" }, t("none"))));
}

function pendingView(box, h) {
  const rows = (h.pending || []).map((p) => el("tr", {}, el("td", {}, sevPill(p.sev)),
    el("td", {}, el("div", { class: "detail" }, p.detail), el("div", { class: "muted" }, p.action + " · " + p.id)),
    el("td", {}, el("button", { class: "btn small", disabled: !h.actions, on: { click: () => askAction(h, "authorize", p.id) } },
      t("authorize")))));
  box.append(el("div", { class: "card" }, rows.length ? el("table", {}, el("tbody", {}, rows)) : el("p", { class: "muted" }, t("none"))));
}

function decisionsView(box, h) {
  // lo que una intrusión dejó bloqueado sin plazo (su C2, su origen): mantener y hacer permanente endurecen; levantar
  // afloja y pide el código en el host
  const rows = (h.decisions || []).filter((d) => d.group).map((d) => el("tr", {},
    el("td", {}, el("div", { class: "detail" }, d.detail), el("div", { class: "muted" }, d.group + " · " + d.n + " · " + d.since)),
    el("td", {}, ...["hold", "permanent", "lift"].map((a) => el("button", { class: "btn small", disabled: !h.actions,
      on: { click: () => askAction(h, a, d.group) } }, t(a))))));
  if (rows.length) box.append(el("div", { class: "card" }, el("h3", {}, t("decisions")), el("table", {}, el("tbody", {}, rows))));
}

function undoView(box, h) {
  decisionsView(box, h);
  const rows = (h.undoable || []).filter((u) => u.id).map((u) => el("tr", {}, el("td", {}, u.kind),
    el("td", {}, el("div", { class: "detail" }, u.detail), el("div", { class: "muted" }, u.id + (u.until ? " · " + u.until : ""))),
    el("td", {}, el("button", { class: "btn small", disabled: !h.actions, on: { click: () => askAction(h, "undo", u.id) } },
      t("undo")))));
  box.append(el("div", { class: "card" }, rows.length ? el("table", {}, el("tbody", {}, rows)) : el("p", { class: "muted" }, t("none"))));
}

// 0.1.3 (F5): the accounts of that server and its work windows
function usersView(box, h) {
  const rows = (h.users || []).map((u) => el("tr", {},
    el("td", {}, el("span", { class: "pill lvl-" + u.level }, u.level_name)),
    el("td", {}, el("div", { class: "detail" }, u.name + " — " + u.phrase),
      el("div", { class: "muted" }, u.because),
      ...(u.signals || []).map((s) => el("div", { class: "warn" }, "⚠ " + s))),
    el("td", {}, u.level >= 1 ? el("button", { class: "btn small", disabled: !h.actions,
      on: { click: () => askAction(h, "contain", u.name) } }, t("contain")) : null)));
  box.append(el("div", { class: "card" }, rows.length ? el("table", {}, el("tbody", {}, rows)) : el("p", { class: "muted" }, t("none"))));
}

function windowsView(box, h) {
  const now = Date.now() / 1000;
  const rows = (h.windows || []).map((w) => {
    const open = !w.closed_by && w.until > now;
    return el("tr", {},
      el("td", {}, w.id), el("td", {}, w.account),
      el("td", {}, el("div", { class: "detail" }, w.reason),
        el("div", { class: "muted" }, (open ? t("open") : w.closed_by || "") + " · " + t("until") + " " +
          new Date(w.until * 1000).toISOString().slice(11, 16) + " UTC"),
        ...(w.signals || []).map((s) => el("div", { class: "warn" }, "⚠ " + s))),
      el("td", {}, t("proposed") + " " + w.proposed + " · " + t("dangerous") + " " + (w.dangerous + w.attack)),
      el("td", {}, open ? el("button", { class: "btn small", disabled: !h.actions,
        on: { click: () => askAction(h, "work_close", w.id) } }, t("work_close")) : null));
  });
  box.append(el("div", { class: "card" }, rows.length ? el("table", {}, el("tbody", {}, rows)) : el("p", { class: "muted" }, t("none"))));
}

// 0.1.3: what is in custody there. Only to look at: it is signed in the terminal of that server
function custodyView(box, c) {
  const at = (s) => new Date(s * 1000).toISOString().slice(0, 16).replace("T", " ") + " UTC";
  const row = (kind, text, more, cls) => el("tr", {}, el("td", { class: "muted" }, kind),
    el("td", {}, el("div", { class: "detail" }, text), more ? el("div", { class: cls || "muted" }, more) : null));
  const rows = [
    ...c.roots.map((r) => row(t("cFolder"), r.path, r.by + " · " + at(r.since))),
    ...c.readers.map((r) => row(t("cReader"), r.unit, r.path + " · " + t(r.on ? "cOn" : "cOff"))),
    ...c.rooms.map((r) => row(t("cRoom"), r.account + " — " + r.path, at(r.since) + " · " + r.kib + " KiB")),
    ...c.requests.map((r) => row(t("cAsk"), r.id + " · " + r.by + " — " + r.what,
      r.signs + "/2 · " + Math.ceil(r.left / 60) + " min", "warn"))];
  box.append(el("div", { class: "card" }, c.closed ? null : el("div", { class: "warn" }, "⚠ " + t("cNot")),
    el("table", {}, el("tbody", {}, rows)), el("p", { class: "muted" }, t("cWhere"))));
}

function resultsView(box, h) {
  const rows = (h.results || []).slice().reverse().map((r) => el("tr", {},
    el("td", { class: r.ok ? "ok" : "error" }, r.ok ? "✓" : "✗"), el("td", { class: "detail" }, r.msg),
    el("td", { class: "muted" }, r.at)));
  box.append(el("div", { class: "card" }, rows.length ? el("table", {}, el("tbody", {}, rows)) : el("p", { class: "muted" }, t("none"))));
}

function askAction(h, action, ref) {
  const d = clear(document.getElementById("dialog"));
  // endurecer no pide nada. Aflojar: donde el servidor lo guarda como petición (0.1.2), tampoco viaja ningún código
  // por la consola: se confirma por otro camino; donde no, el código como antes. Confirmar lo pedido por otro canal sí
  const loosens = !["block", "hold", "permanent", "confirm", "contain", "work_close"].includes(action);
  const asks = loosens && h.loosen === "confirm";
  const needsCode = action === "confirm" || action === "contain" || (loosens && !asks);
  const refInput = ref === null ? el("input", { type: "text", placeholder: action === "mute" ? t("hours") : t("ip") }) : null;
  const code = needsCode ? el("input", { type: "text", inputmode: "numeric", maxlength: 6, autocomplete: "one-time-code",
                                         placeholder: action === "confirm" ? t("codeConsole") :
                                           action === "contain" ? t("codeContain") : t("code") }) : null;
  // contener: el servidor no contiene la cuenta de quien lo pide; si no sabe cuáles son las suyas, se dice aquí
  const notMine = action === "contain" ? el("input", { type: "checkbox" }) : null;
  const err = el("div", { class: "error" });
  const close = () => d.classList.add("hidden");
  const send = async () => {
    const r = ref !== null ? ref : refInput.value.trim();
    const c = code ? code.value.trim() : "";
    if (needsCode && !/^\d{6}$/.test(c)) { err.textContent = t("badCode"); return; }
    const out = await api("POST", "/api/action", { id: h.id, action, ref: r, code: c,
      ...(notMine && notMine.checked ? { not_mine: true } : {}) }).catch(() => null);
    if (out && out.status === 200) { err.className = "ok"; err.textContent = t("queued"); setTimeout(close, 2500); }
    else err.textContent = (out && out.data.error) || "error";
  };
  d.append(el("div", { class: "card" }, el("h2", {}, t(action) + (ref ? " · " + ref : "")),
    el("p", { class: "muted" }, h.host), asks ? el("p", { class: "muted" }, t("willAsk")) : null, refInput, code,
    notMine ? el("label", { class: "muted" }, notMine, " " + t("notMine")) : null, err,
    el("div", { class: "row" }, el("button", { class: "btn", on: { click: close } }, t("cancel")),
      el("button", { class: "btn primary", on: { click: send } }, t("send")))));
  d.classList.remove("hidden");
  const focus = refInput || code;
  if (focus) focus.focus();
}

async function witnessView() {
  const { data } = await api("GET", "/api/witness");
  const rows = (data.rows || []).map((r) => el("tr", {}, el("td", {}, sevPill(r.sev)), el("td", {}, el("strong", {}, r.host)),
    el("td", { class: "detail" }, r.text), el("td", { class: "muted" }, r.at)));
  clear(main()).append(el("h1", {}, t("witness")), el("div", { class: "card" }, rows.length ?
    el("table", {}, el("tbody", {}, rows)) : el("p", { class: "muted" }, t("none"))));
}

// ── rutas ────────────────────────────────────────────────────────────────────
function go(hash) { if (location.hash === hash) route(); else location.hash = hash; }
let timer = null;
async function route() {
  if (timer) { clearInterval(timer); timer = null; }
  if (!CSRF) {
    const s = await api("GET", "/api/session").catch(() => null);
    if (!s || !s.data.logged) {
      showLogin("", s ? Object.assign({}, s.data.methods, { proxyHost: !!s.data.proxy_host }) : null);
      return;
    }
    CSRF = s.data.csrf;
    PERSON = s.data.person || null;
  }
  nav(true);
  const h = location.hash || "#/";
  const m = /^#\/host\/([0-9a-f]{32})$/.exec(h);
  try {
    if (m) { await host(m[1]); timer = setInterval(() => { if (hostTab !== "incidents") host(m[1]); }, 15000); }
    else if (h === "#/witness") await witnessView();
    else { await fleet(); timer = setInterval(fleet, 15000); }
  } catch (e) { /* 401: ya muestra el acceso */ }
}
window.addEventListener("hashchange", route);
document.addEventListener("DOMContentLoaded", route);
