"""Summary of lab/stress-lab.sh: one row per pressure (stress/<kind>.json) → stress-summary.md."""
import json
import os
import sys

out = sys.argv[1]
rows = []


def intruder(r):
    """The intruder's CPU (% of one core) from start to under, under to late, late to after, and its quota at the end."""
    cpu = " → ".join("—" if v is None else str(v) for v in r.get("intruder_cpu_pct") or [])
    quota = (r.get("intruder_quota") or [None])[-2] if len(r.get("intruder_quota") or []) >= 2 else None
    return (cpu or "—") + (f" · quota {quota}" if quota and quota != "infinity" else "")


for kind in ("baseline", "cpu", "exec", "pids", "io", "mem", "all"):
    p = os.path.join(out, "stress", f"{kind}.json")
    if not os.path.exists(p):
        rows.append(f"| {kind} | — | — | — | — | — | — | — | not run (the runner may have died here) |")
        continue
    r = json.load(open(p))
    mid = next((s for s in r["snapshots"] if s.get("label") == "under"), {})
    lost = ", ".join(f"{k} {v}" for k, v in r["lost"].items() if v) or "none"
    ok = r["arx_alive"] and not r["restarts"] and r["sudoers_s"] >= 0 and r["listener_s"] >= 0
    ooms = f" · OOM kills {r['oom_kills']}" if r.get("oom_kills") else ""
    rows.append(f"| {kind} | {'yes' if r['arx_alive'] else '**NO**'} ({r['restarts']} restarts) | "
                f"{r['sudoers_s'] if r['sudoers_s'] >= 0 else '**missed**'} | "
                f"{r['listener_s'] if r['listener_s'] >= 0 else '**missed**'} | {r['arx_cpu_pct']} | "
                f"{mid.get('load')} | cpu {mid.get('psi', {}).get('cpu_some')} · mem {mid.get('psi', {}).get('memory_full')} · "
                f"io {mid.get('psi', {}).get('io_full')} | {intruder(r)} | {lost}{ooms}{'' if ok else ' · **FAIL**'} |")
md = ["# Saturation lab", "",
      "| pressure | Arx alive | sudoers control (s) | 3 s listener (s) | Arx CPU % | load | PSI avg60 under pressure "
      "| intruder CPU % (quota) | events lost |",
      "|---|---|---|---|---|---|---|---|---|", *rows]
md += ["", "## What Arx said and did about it", ""]
try:
    for line in open(os.path.join(out, "incidents.jsonl"), encoding="utf-8"):
        e = json.loads(line)
        if e.get("finding_kind") in ("sensor_loss", "saturation") or e.get("kind") == "block_expired":
            md.append(f"- `{str(e.get('at'))[:19]}` **{e.get('sev')}** {e.get('finding_kind') or e.get('kind')}: "
                      f"{(e.get('detail') or '')[:220]} → {(e.get('status') or e.get('reverted') or '')[:160]}")
except OSError:
    md.append("- (no incidents file)")
open(os.path.join(out, "stress-summary.md"), "w").write("\n".join(md) + "\n")
print("\n".join(md))
