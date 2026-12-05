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
        sev, kind = e.get("sev"), e.get("kind")
        if sev in ("high", "crit"):
            if c0 and c1 and t is not None and c0 <= t <= c1:
                control.append(e)
            else:
                fp.append(e)
        else:
            other[(sev, kind)] += 1

    samples = list(lines(os.path.join(out, "samples.jsonl")))
    # The flight recorder starts before Arx is installed (the host before is part of the comparison), so the guard's
    # cost and availability count from soak_start: before it, "not active" is not installed yet, not down.
    s0 = epoch(marks.get("soak_start"))
    if s0:
        samples = [s for s in samples if isinstance(s.get("ts"), int) and s["ts"] >= s0]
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
    anon = [s["anon"] for s in samples if isinstance(s.get("anon"), int)]
    rss = [s["rss"] for s in samples if isinstance(s.get("rss"), int)]
    down = sum(1 for s in samples if s.get("active") != "active")
    restarts = max((s.get("restarts") or 0 for s in samples), default=0)
    journal = open(os.path.join(out, "journal.txt"), encoding="utf-8", errors="replace").read() \
        if os.path.exists(os.path.join(out, "journal.txt")) else ""
    tracebacks = journal.count("Traceback (most recent call last)")
    detected = marks.get("control_detected") == "1"

    flight = list(lines(os.path.join(out, "flight.jsonl")))
    health = None
    if flight:
        ts = [f["ts"] for f in flight if isinstance(f.get("ts"), int)]
        execs = sorted(f["exec_ms"] for f in flight if isinstance(f.get("exec_ms"), int))
        nets = [f["net"] for f in flight if f.get("net") is not None]

        def peak(key):
            vals = [f[key] for f in flight if isinstance(f.get(key), (int, float))]
            return max(vals) if vals else None
        avail = [f["memavail_mb"] for f in flight if isinstance(f.get("memavail_mb"), int)]
        health = {
            "records": len(flight), "longest_gap_s": max((b - a for a, b in zip(ts, ts[1:])), default=None),
            "exec_ms_max": execs[-1] if execs else None,
            "exec_ms_p99": execs[min(len(execs) - 1, int(len(execs) * 0.99))] if execs else None,
            "memavail_mb_min": min(avail) if avail else None, "swap_mb_max": peak("swap_mb"),
            "psi_cpu_max": peak("psi_cpu"), "psi_mem_full_max": peak("psi_mem_full"),
            "psi_io_full_max": peak("psi_io_full"), "dstate_max": peak("dstate"),
            "net_failures": sum(1 for n in nets if not str(n).startswith("200:")), "net_checks": len(nets),
            "fan_groups_last": flight[-1].get("fan_groups"), "nft_lines_max": peak("nft_lines"),
        }
    saved = sorted(k[len("saved_"):] for k in marks if k.startswith("saved_"))

    problems = []
    if health and health["longest_gap_s"] and health["longest_gap_s"] > 120:
        problems.append(f"the host stalled: {health['longest_gap_s']} s between flight records")
    if health and health["exec_ms_max"] and health["exec_ms_max"] > 5000:
        problems.append(f"an exec took {health['exec_ms_max']} ms")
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
    detected2 = marks.get("control2_detected")  # absent in runs from before the port watcher
    if detected2 == "0":
        problems.append("short-listener control NOT detected: a 3 s bind shell went unseen")

    summary = {
        "env": env, "false_positives": len(fp), "control_detected": detected,
        "control_after_s": marks.get("control_detected_after_s"), "control2_detected": detected2, "control_alerts": len(control),
        "cpu_pct": None if cpu is None else round(cpu, 3), "cpu_pct_hourly": hourly,
        "mem_mb": [round(min(mem) / 2**20), round(max(mem) / 2**20)] if mem else None,
        "anon_mb": [round(min(anon) / 2**20), round(max(anon) / 2**20)] if anon else None,
        "rss_mb": [round(min(rss) / 2**20), round(max(rss) / 2**20)] if rss else None,
        "samples": len(samples), "restarts": restarts, "tracebacks": tracebacks, "problems": problems,
        "other_alerts": {f"{s} {k}": n for (s, k), n in other.most_common()},
        "host": health, "phases_saved": saved,
    }
    md = ["# Field lab", "", "```", env, "```", ""]
    md.append(f"- **False positives (high/critical): {len(fp)}**")
    md.append(f"- Positive control: {'detected' if detected else 'NOT detected'}"
              f" after {marks.get('control_detected_after_s', '?')} s")
    if detected2 is not None:
        md.append(f"- Short-listener control (3 s, only the port watcher sees it): "
                  f"{'detected' if detected2 == '1' else 'NOT detected'}")
    md.append(f"- CPU of arx.service: {summary['cpu_pct']} % of one core (hourly: {hourly})")
    md.append(f"- Memory of arx.service (cgroup): {summary['mem_mb']} MB min/max"
              f" · anonymous {summary['anon_mb']} MB · Python RSS {summary['rss_mb']} MB (the rest is file cache)")
    md.append(f"- Samples: {len(samples)} · restarts: {restarts} · tracebacks: {tracebacks}")
    if health:
        md.append(f"- Host (flight recorder, {health['records']} records): exec max {health['exec_ms_max']} ms"
                  f" (p99 {health['exec_ms_p99']}), longest gap {health['longest_gap_s']} s, MemAvailable min"
                  f" {health['memavail_mb_min']} MB, swap max {health['swap_mb_max']} MB, PSI max cpu"
                  f" {health['psi_cpu_max']} / mem {health['psi_mem_full_max']} / io {health['psi_io_full_max']},"
                  f" D-state max {health['dstate_max']}, network failures {health['net_failures']}/{health['net_checks']},"
                  f" fanotify groups at the end {health['fan_groups_last']}")
    md.append(f"- Phases saved: {', '.join(saved) or 'none'}")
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
