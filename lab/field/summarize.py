"""Summary of a field-lab run (lab/field-lab.sh): false alerts, positive control, CPU, memory, stability.

Every high or critical alert outside the positive-control window is a false positive: nothing else in the run
is an attack. Exit code 1 when the run cannot be trusted or Arx failed (service down or restarted, a traceback,
the control missed); false positives are reported, not failed, so the artifacts are always complete.

    python3 lab/field/summarize.py field-out
"""
import collections
import datetime as dt
import json
import os
import sys


def epoch(s):
    try:
        return dt.datetime.fromisoformat(str(s).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def lines(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        yield json.loads(line)
                    except ValueError:
                        continue
    except OSError:
        return


def main(out):
    marks = {}
    try:
        for line in open(os.path.join(out, "marks.env"), encoding="utf-8"):
            k, _, v = line.strip().partition("=")
            marks[k] = v
    except OSError:
        pass
    c0, c1 = epoch(marks.get("control_start")), epoch(marks.get("control_end"))
    env = open(os.path.join(out, "env.txt"), encoding="utf-8", errors="replace").read().strip() \
        if os.path.exists(os.path.join(out, "env.txt")) else ""

    fp, control, other = [], [], collections.Counter()
    for e in lines(os.path.join(out, "incidents.jsonl")):
        t = epoch(e.get("at"))
        sev, kind, detail = e.get("sev"), e.get("kind"), str(e.get("detail") or "")
        if sev in ("high", "crit"):
            if c0 and c1 and t is not None and c0 <= t <= c1:
                control.append(e)
            else:
                fp.append(e)
        else:
            other[(sev, kind)] += 1

    samples = list(lines(os.path.join(out, "samples.jsonl")))
    cpu = None
    hourly = []
    if len(samples) > 1:
        busy, wall = 0, 0
        for a, b in zip(samples, samples[1:]):
            if b["cpu_ns"] >= a["cpu_ns"]:  # a reset (service restart) is not counted as negative time
                busy += b["cpu_ns"] - a["cpu_ns"]
                wall += b["ts"] - a["ts"]
        cpu = 100 * busy / 1e9 / max(1, wall)
        for i in range(0, len(samples) - 1, 60):
            a, b = samples[i], samples[min(i + 60, len(samples) - 1)]
            if b["ts"] > a["ts"] and b["cpu_ns"] >= a["cpu_ns"]:
                hourly.append(round(100 * (b["cpu_ns"] - a["cpu_ns"]) / 1e9 / (b["ts"] - a["ts"]), 3))
    mem = [s["mem"] for s in samples if s.get("mem")]
    down = sum(1 for s in samples if s.get("active") != "active")
    restarts = max((s.get("restarts") or 0 for s in samples), default=0)
    journal = open(os.path.join(out, "journal.txt"), encoding="utf-8", errors="replace").read() \
        if os.path.exists(os.path.join(out, "journal.txt")) else ""
    tracebacks = journal.count("Traceback (most recent call last)")
    detected = marks.get("control_detected") == "1"

    problems = []
    if not samples:
        problems.append("no samples: the guard never ran")
    if down:
        problems.append(f"arx.service not active in {down} of {len(samples)} samples")
    if restarts:
        problems.append(f"arx.service restarted {restarts} times")
    if tracebacks:
        problems.append(f"{tracebacks} traceback(s) in the journal")
    if not detected:
        problems.append("positive control NOT detected: the false-positive count means nothing")

    summary = {
        "env": env, "false_positives": len(fp), "control_detected": detected,
        "control_after_s": marks.get("control_detected_after_s"), "control_alerts": len(control),
        "cpu_pct": None if cpu is None else round(cpu, 3), "cpu_pct_hourly": hourly,
        "mem_mb": [round(min(mem) / 2**20), round(max(mem) / 2**20)] if mem else None,
        "samples": len(samples), "restarts": restarts, "tracebacks": tracebacks, "problems": problems,
        "other_alerts": {f"{s} {k}": n for (s, k), n in other.most_common()},
    }
    md = ["# Field lab", "", "```", env, "```", ""]
    md.append(f"- **False positives (high/critical): {len(fp)}**")
    md.append(f"- Positive control: {'detected' if detected else 'NOT detected'}"
              f" after {marks.get('control_detected_after_s', '?')} s")
    md.append(f"- CPU of arx.service: {summary['cpu_pct']} % of one core (hourly: {hourly})")
    md.append(f"- Memory of arx.service (cgroup): {summary['mem_mb']} MB min/max")
    md.append(f"- Samples: {len(samples)} · restarts: {restarts} · tracebacks: {tracebacks}")
    if problems:
        md += ["", "## Problems", ""] + [f"- {p}" for p in problems]
    if fp:
        md += ["", "## False positives", ""]
        for e in fp[:60]:
            md.append(f"- `{str(e.get('at'))[:19]}` **{e.get('sev')}** {e.get('kind')}: "
                      f"{str(e.get('detail') or '')[:240]}")
    if other:
        md += ["", "## Other alerts (medium and below)", ""]
        md += [f"- {s} {k}: {n}" for (s, k), n in other.most_common(30)]
    text = "\n".join(md) + "\n"
    open(os.path.join(out, "summary.md"), "w", encoding="utf-8").write(text)
    json.dump(summary, open(os.path.join(out, "summary.json"), "w", encoding="utf-8"), indent=2)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8").write(text)
    print(text)
    for e in fp[:20]:
        print(f"::warning title=False positive ({e.get('sev')})::{e.get('kind')}: {str(e.get('detail') or '')[:200]}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "field-out"))
