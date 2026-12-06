"""Combine agent eval results of one tag over several sets: python score.py TAG set1 set2 ..."""
import json
import sys
from pathlib import Path

R = Path(__file__).parent / "results"
tag, sets = sys.argv[1], sys.argv[2:]
tv = tc = hit = fp = extra = 0
secs = []
for s in sets:
    f = next(R.glob(f"agent_*_{s}_{tag}.json"), None)
    if not f:
        print(f"{s}: missing"); continue
    d = json.loads(f.read_text(encoding="utf-8"))
    rows = d["rows"]
    v = [r for r in rows if r["vulnerable"]]; c = [r for r in rows if not r["vulnerable"]]
    h = sum(bool(r["full_hit"]) for r in v); p = sum(bool(r["found"]) for r in c)
    tv += len(v); tc += len(c); hit += h; fp += p; extra += sum(r["extra_findings"] for r in v)
    secs += [r["seconds"] for r in rows]
    miss = [r["case"] for r in v if not r["full_hit"]] + [r["case"] + "(FP)" for r in c if r["found"]]
    print(f"{s:9s} {h}/{len(v)}  FP {p}/{len(c)}  {d['summary']['avg_seconds_per_file']}s  {' '.join(miss)}")
print(f"TOTAL {tag}: {hit}/{tv} detected, FP {fp}/{tc}, extra {extra}, avg {sum(secs)/max(1,len(secs)):.1f}s/file")
