// Lab de la consola: abre la pantalla en un Chrome de verdad (sin cabeza, por el protocolo DevTools, sin
// dependencias) con la cookie de una sesión, va a la vista de un servidor y mira el DOM:
//   · que el incidente con HTML en su texto se pinta como TEXTO (sin <img> en la página, sin script ejecutado);
//   · que la CSP está puesta y no hubo violaciones.
//   node lab/console/dom_check.mjs http://127.0.0.1:18446 <cookie> <id del servidor> <texto esperado>
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const [base, cookie, aid, expected] = process.argv.slice(2);
const CHROME = process.env.CHROME || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const PORT = 9300 + Math.floor(Math.random() * 500);
const profile = mkdtempSync(join(tmpdir(), "arx-console-dom-"));
const chrome = spawn(CHROME, ["--headless=new", `--remote-debugging-port=${PORT}`, `--user-data-dir=${profile}`,
  "--no-first-run", "--no-default-browser-check", "--disable-gpu", "about:blank"], { stdio: "ignore" });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const done = (code, out) => {
  console.log(JSON.stringify(out));
  chrome.kill("SIGKILL");
  try { rmSync(profile, { recursive: true, force: true }); } catch (e) { /* nada */ }
  process.exit(code);
};

let pageWs = null;
for (let i = 0; i < 60 && !pageWs; i++) {
  await sleep(250);
  try {
    const list = await (await fetch(`http://127.0.0.1:${PORT}/json/list`)).json();
    const page = list.find((t) => t.type === "page");
    if (page) pageWs = page.webSocketDebuggerUrl;
  } catch (e) { /* aún arranca */ }
}
if (!pageWs) done(2, { error: "chrome did not start" });

const ws = new WebSocket(pageWs);
await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
let seq = 0;
const pending = new Map();
const events = [];
ws.onmessage = (m) => {
  const msg = JSON.parse(m.data);
  if (msg.id && pending.has(msg.id)) { pending.get(msg.id)(msg); pending.delete(msg.id); }
  else if (msg.method) events.push(msg);
};
const send = (method, params = {}) => new Promise((res) => {
  const id = ++seq;
  pending.set(id, res);
  ws.send(JSON.stringify({ id, method, params }));
});

await send("Network.enable");
await send("Runtime.enable");
await send("Log.enable");
const u = new URL(base);
await send("Network.setCookie", { name: "arx_console", value: cookie, domain: u.hostname, path: "/", httpOnly: true,
  sameSite: "Strict" });
await send("Page.enable");
await send("Page.navigate", { url: `${base}/#/host/${aid}` });
let state = null;
for (let i = 0; i < 40; i++) {
  await sleep(500);
  const r = await send("Runtime.evaluate", { returnByValue: true, expression: `JSON.stringify({
    text: document.body.innerText.includes(${JSON.stringify(expected)}),
    imgs: document.querySelectorAll("main img").length,
    scripts: document.querySelectorAll("script").length,
    xss: !!window.__xss,
    rows: document.querySelectorAll("tbody.incidents tr").length })` });
  state = JSON.parse(r.result.result.value);
  if (state.text) break;
}
const csp = events.filter((e) => e.method === "Network.responseReceived" && e.params.type === "Document")
  .map((e) => e.params.response.headers["content-security-policy"] || e.params.response.headers["Content-Security-Policy"])[0];
const violations = events.filter((e) => e.method === "Log.entryAdded" && /Content Security Policy/i.test(e.params.entry.text)).length;
const ok = state && state.text && state.imgs === 0 && !state.xss && state.scripts === 1 && !!csp && violations === 0;
done(ok ? 0 : 1, { ...state, csp: !!csp, violations });
