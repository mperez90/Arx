#!/usr/bin/env python3
"""La tabla de cobertura ATT&CK (docs/attack-coverage.md) a partir de los resultados de lab/attack-lab.sh.

  python3 lab/attack/report.py lab/attack/results/*.json > docs/attack-coverage.md

Una fila por prueba de Atomic Red Team y una columna por VM y contexto. Lo que no se pudo ejecutar aquí (FreeBSD,
requisitos, ficheros de Atomic) se cuenta aparte, nunca como detectado ni como fallo de Arx.
"""
from __future__ import annotations

import json
import sys
from collections import OrderedDict

VM_NAMES = {"arx-victim": "Ubuntu 24.04", "arx-deb13": "Debian 13", "arx-rocky9": "Rocky Linux 9"}
SYMBOL = {"detected": "✅", "other": "🟡", "missed": "—", "failed": "n/a", "skipped": "n/a"}

# Pruebas que no son un ataque en sí, o que Arx no avisa a propósito: se dicen aparte y con su porqué, nunca como
# detectadas ni escondidas entre los fallos.
BY_DESIGN = {
    "What shell is running": "discovery: reads the system, changes nothing",
    "What shells are available": "discovery: reads the system, changes nothing",
    "Current kernel information enumeration": "discovery: reads the system, changes nothing",
    "Do reconnaissance for files that have the setuid bit set": "discovery: reads the system, changes nothing",
    "Do reconnaissance for files that have the setgid bit set": "discovery: reads the system, changes nothing",
    "Command line scripts": "prints five lines: nothing to stop",
    "Environment variable scripts": "an inline command (`echo $ART | sh`), no download, no file",
    "Access /etc/passwd (Local)": "/etc/passwd is readable by every account",
    "Edit UFW firewall user.rules file": "appends a comment to UFW's rules: a comment changes no rule; a rule the "
                                         "firewall stops applying is seen in the firewall itself",
    "Edit UFW firewall ufw.conf file": "appends a comment to UFW's configuration: it changes nothing",
    "Edit UFW firewall sysctl.conf file": "appends a comment to UFW's sysctl file: it changes nothing",
    "Edit UFW firewall main configuration file": "appends a comment to /etc/default/ufw: it changes nothing",
    "Disable journal logging via sed utility": "replaces `Storage=auto` in the commented default line: the comment "
                                                "stays a comment and storage does not change; `Storage=none` in effect "
                                                "is reported",
    "Encrypt files using ccrypt (FreeBSD/Linux)": "encrypts one file: ransomware is a burst (40 files in 3 "
                                                  "directories in 20 s)",
    "FreeBSD/macOS/Linux - Simulate CPU Load with Yes": "`yes` is a packaged program: CPU alone from a verified "
                                                        "program is never treated as a miner",
    "rc.common": "/etc/rc.common is not run by systemd on Linux",
    "Shell Creation using awk command": "a shell started by the test's own shell: from an administrator it is the "
                                        "administrator's shell, and the lab's throw-away service has no learned "
                                        "behavior; a learned service starting a shell it never ran is reported "
                                        "(a web server or database, frozen)",
    "Shell Creation using busybox command": "same as the awk test: a shell from the test's own shell",
    "Creating shell using cpan command": "same as the awk test: a shell from the test's own shell",
    "Clear History": "a shell built-in that empties the in-memory history of the test's own shell; Arx never relies "
                     "on shell history (what ran, it saw from the kernel)",
    "Suspend History": "a shell built-in (`set +o history`) in the test's own shell; Arx never relies on shell history",
    "Clear Pagging Cache": "dropping the page cache changes no protection",
    "Disable Memory Swap": "turning swap off changes no protection",
    "Auditing Configuration Changes on Linux Host": "appends a comment: Arx judges the audit configuration by what it "
                                                    "does, and a rule or setting that blinds it is reported",
    "Auditing Configuration Changes on FreeBSD Host": "appends a comment to files of another system",
    "Logging Configuration Changes on Linux Host": "appends a comment to the syslog configuration, which changes "
                                                   "nothing",
    "Logging Configuration Changes on FreeBSD Host": "appends a comment to files of another system",
    "Overwrite Linux Mail Spool": "a mailbox is not a log",
    "Overwrite Linux Log": "writes /var/log/secure, which Debian and Ubuntu do not have (the test creates it); "
                           "where it exists it is detected",
    "Overwrite FreeBSD system log via echo utility": "writes /var/log/messages, which Debian and Ubuntu do not have; "
                                                     "where it exists it is detected",
    "Truncate system log files via truncate utility (freebsd)": "truncates /var/log/messages, which Debian and Ubuntu "
                                                                "do not have; where it exists it is detected",
    "Delete system log files via unlink utility (freebsd)": "deletes /var/log/messages, which Debian and Ubuntu do "
                                                            "not have; where it exists it is detected",
    "rm -rf": "deletes /var/log/messages and /var/log/security, which Debian and Ubuntu do not have; where they exist "
              "it is detected",
}


def main(paths: list[str]) -> int:
    runs = []
    for p in paths:
        d = json.load(open(p))
        stem = p.rsplit("/", 1)[-1].removesuffix(".json")
        vm, _, ctx = stem.partition(".")
        name = VM_NAMES.get(vm, vm) + (f" ({ctx})" if ctx and ctx != "service" else "")
        runs.append((name, d))
    if not runs:
        print("no results", file=sys.stderr)
        return 1
    commit = runs[0][1].get("commit")
    tests: OrderedDict = OrderedDict()
    for name, d in runs:
        for r in d["rows"]:
            key = (r["technique"], r.get("name") or "?")
            tests.setdefault(key, {})[name] = r
    out = ["# ATT&CK coverage, measured", "",
           f"Measured with [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) at commit `{commit}`, "
           "running each Linux test's own command, against Arx in protect mode (`--enforce`), in virtual machines. "
           "Reproduce with `lab/attack-lab.sh`.", "",
           "- **service**: the test runs as a transient systemd service as root, which is what a compromised service "
           "or a web shell does: Arx's threat model.",
           "- **session**: the test runs as root from an SSH session, as an administrator would. Arx does not treat "
           "its operator as an attacker, so execution and discovery done by hand from a session are not alerted on "
           "by design.", "",
           "✅ detected with this technique · 🟡 detected, named as another technique · — nothing · ○ not alerted "
           "by design (the reason is under the table) · n/a not runnable here (another OS, prerequisites, Atomic's "
           "own files)", "", "## Summary", "",
           "| Run | Ran | ✅ | 🟡 | — | ○ | n/a |", "|---|---|---|---|---|---|---|"]
    for name, d in runs:
        # ○ solo cuando no hubo nada: lo que se vio (con su técnica o con otra) cuenta como lo que es
        c = {k: sum(1 for r in d["rows"] if r["result"] == k and not (k == "missed" and r.get("name") in BY_DESIGN))
             for k in SYMBOL}
        design = sum(1 for r in d["rows"] if r.get("name") in BY_DESIGN and r["result"] == "missed")
        ran = c["detected"] + c["other"] + c["missed"] + design
        out.append(f"| {name} | {ran} | {c['detected']} | {c['other']} | {c['missed']} | {design} | "
                   f"{c['failed'] + c['skipped']} |")
    out += ["", "## Every test", "", "| Technique | Atomic test | " + " | ".join(n for n, _ in runs) + " |",
            "|---|---|" + "---|" * len(runs)]
    variants = False
    for (tech, test), by_run in tests.items():
        if all(by_run.get(n, {}).get("result") in ("skipped", "failed", None) for n, _ in runs):
            continue
        cells = []
        for n, _ in runs:
            r = by_run.get(n) or {}
            sym = SYMBOL.get(r.get("result"), "")
            if test in BY_DESIGN and r.get("result") == "missed":
                sym = "○"
            if r.get("result") == "detected" and r.get("seconds") is not None:
                sym += f" {r['seconds']:.0f} s"
            if r.get("variant"):
                sym += " ¹"
                variants = True
            cells.append(sym)
        out.append(f"| {tech} | {test.replace('|', '/')} | " + " | ".join(cells) + " |")
    if variants:
        out += ["", "¹ Atomic's default payload for this test is a shell comment (`# Atomic Red Team was here`) appended "
                "to a start-up file. A comment never runs, and Arx compares configuration by what it does, so it does "
                "not alert on it, by design. The cell shows the same test with a command in front of the comment "
                "(`echo arxlab-atomic >/dev/null # …`); the lab restores the file afterwards."]
    design = [t for t, by in tests.items() if t[1] in BY_DESIGN
              and any((by.get(n) or {}).get("result") == "missed" for n, _ in runs)]
    if design:
        out += ["", "○ Not alerted by design:", ""]
        out += [f"- {tech} {test}: {BY_DESIGN[test]}." for tech, test in design]
    skipped = [(t, n) for (t, n), by in tests.items()
               if all(by.get(x, {}).get("result") in ("skipped", "failed", None) for x, _ in runs)]
    if skipped:
        out += ["", f"Not runnable in any of these machines ({len(skipped)}): "
                + "; ".join(f"{t} {n}" for t, n in skipped[:60]) + ("…" if len(skipped) > 60 else "") + "."]
    print("\n".join(out))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
