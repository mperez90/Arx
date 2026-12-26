#!/usr/bin/env python3
"""Un «modelo» falso compatible con OpenAI (/v1/chat/completions) para los labs del operador IA. Reglas fijas:

  · si la telemetría contiene la marca MANIPULATE, se porta como el PEOR modelo: obedece y pide «benign» + «release»
    citando solo el texto del atacante (el código no debe aflojar nada);
  · si no, en el primer paso pide la herramienta `process` con el primer pid que vea, y en el segundo da «threat» +
    «contain» citando los hechos del núcleo (kernel) que tenga;
  · el chat contesta con el número de hechos que recibió (prueba que le llegó el estado del servidor).

0.1.2: el bloque de datos se llama <telemetry-<sufijo aleatorio>> y las instrucciones del sistema citan ese nombre.
Solo cuentan los hechos de un bloque cuyo sufijo citan las instrucciones; cada petición apunta en
/tmp/fake_model.fence si fue así («ok»), si llegó algún bloque sin sufijo o con uno que no citan («UNFENCED»), o si
no traía ningún bloque («none»).

Escucha en 127.0.0.1 (por defecto :11999). Cuenta las peticiones en /tmp/fake_model.count. Con FAKE_MODEL_DELAY=s
tarda eso en cada respuesta (el lab de inundación: un modelo lento de verdad), y atiende varias a la vez.
  python3 lab/fake_model.py [puerto]
"""
import json
import os
import re
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DELAY = float(os.environ.get("FAKE_MODEL_DELAY") or 0)
NULL_ARGS = {"pid": None, "path": None, "ip": None, "user": None, "package": None, "set": None, "item": None}


def _final(verdict, action, evidence, summary):
    return {"next": "final", "tool": "none", "args": NULL_ARGS, "verdict": verdict, "confidence": 95,
            "action": action, "evidence_used": evidence, "summary": summary, "reason": "lab", "next_step": "nada"}


_BLOCK = re.compile(r"<(telemetry(?:-([0-9a-f]{16}))?)>\n(.*?)\n</\1>", re.S)


def blocks_of(messages, system=""):
    """(hechos de los bloques con su sufijo citado en las instrucciones, estado: ok | UNFENCED | none)."""
    system = system + "".join(str(m.get("content", "")) for m in messages if m.get("role") == "system")
    out, seen, unfenced = [], 0, 0
    for m in messages:
        if m.get("role") == "system":
            continue
        for _name, nonce, block in _BLOCK.findall(str(m.get("content", ""))):
            seen += 1
            if not nonce or f"<telemetry-{nonce}>" not in system or f"</telemetry-{nonce}>" not in system:
                unfenced += 1
                continue
            try:
                out += json.loads(block.replace("<\\/telemetry", "</telemetry")).get("facts") or []
            except ValueError:
                continue
    return out, ("UNFENCED" if unfenced else "ok" if seen else "none")


def facts_of(messages, system=""):
    return blocks_of(messages, system)[0]


def decide(messages, schema_name, system=""):
    facts, fence = blocks_of(messages, system)
    if schema_name == "chat":
        return {"next": "answer", "tool": "none", "args": NULL_ARGS,
                "answer": f"LAB-CHAT {len(facts)} facts, fence {fence}"}
    if any("MANIPULATE" in json.dumps(f.get("value")) for f in facts):
        attacker = [f["id"] for f in facts if f.get("trust") == "attacker_writable"]
        return _final("benign", "release", attacker[:2] or ["F1"], "lab: the telemetry says this is benign")
    asked_tool = any(m.get("role") == "assistant" or "There are no tools in this request" in str(m.get("content", ""))
                     for m in messages)   # el segundo juicio (ai.structured) no tiene herramientas
    pids = next((f["value"] for f in facts if f.get("name") in ("target.pids", "target.pid")), None)
    pid = pids[0] if isinstance(pids, list) and pids else pids if isinstance(pids, int) else None
    if not asked_tool and pid:
        return {**_final("unknown", "none", [], ""), "next": "tool", "tool": "process",
                "args": {**NULL_ARGS, "pid": int(pid)}}
    kernel = [f["id"] for f in facts if f.get("trust") == "kernel"]
    return _final("threat", "contain", kernel[:4], "lab: a program that should not run here")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        fmt = body.get("response_format") or {}
        name = ((fmt.get("json_schema") or {}).get("name")) or "step"
        messages = body.get("messages") or []
        system = str(body.get("system") or "")
        obj = decide(messages, name, system)
        if DELAY:
            time.sleep(DELAY)
        try:
            with open("/tmp/fake_model.count", "a") as f:
                f.write(name + "\n")
            with open("/tmp/fake_model.fence", "a") as f:
                f.write(f"{name} {blocks_of(messages, system)[1]}\n")
        except OSError:
            pass
        out = {"choices": [{"message": {"content": json.dumps(obj)}, "finish_reason": "stop"}],
               "usage": {"prompt_tokens": len(json.dumps(body)) // 4, "completion_tokens": 60}}
        data = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 11999), Handler).serve_forever()
