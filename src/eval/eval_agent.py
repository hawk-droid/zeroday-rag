"""Evaluate the vulnhunter agent on the labeled cases.

A vulnerable case counts as detected if any finding has an accepted CWE and a
line within +/-3 of the labeled sink (CWE-only and line-only hits are also
reported). A clean case counts as a false positive if any finding is reported.

Usage:
    uv run python src/eval/eval_agent.py [--cpu] [--model qwen3.5:4b-q4_K_M] [--cases src/eval/cases]
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from vulnhunter.agent import analyze_file
from vulnhunter.kb import Index
from vulnhunter.ollama import Ollama

ROOT = Path(__file__).resolve().parents[2]

# CWE families: a more general/specific sibling is accepted as correct.
FAMILY = {
    "CWE-121": {"CWE-120", "CWE-787", "CWE-119", "CWE-122"},
    "CWE-120": {"CWE-121", "CWE-787", "CWE-119", "CWE-122"},
    "CWE-22": {"CWE-23", "CWE-36", "CWE-73", "CWE-98"},
    "CWE-98": {"CWE-22", "CWE-829", "CWE-94"},
    "CWE-78": {"CWE-77", "CWE-88"},
    "CWE-1321": {"CWE-915"},
    "CWE-502": set(),
}


def accepted(labels: list[str]) -> set[str]:
    out = set(labels)
    for c in labels:
        out |= FAMILY.get(c, set())
    return out


def sink_lines(src: str, sink: str | list[str] | None) -> list[int]:
    """Labels may list several acceptable sink snippets (e.g. definition and call site)."""
    if not sink:
        return []
    sinks = [sink] if isinstance(sink, str) else sink
    return [i for i, line in enumerate(src.splitlines(), 1) if any(s in line for s in sinks)]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="qwen3.5:4b-q4_K_M")
    ap.add_argument("--cpu", action="store_true")
    ap.add_argument("--cases", type=Path, default=Path(__file__).parent / "cases")
    ap.add_argument("--no-verify", action="store_true")
    ap.add_argument("--tag", default="")
    ap.add_argument("--only", default="", help="comma-separated case names (debugging)")
    args = ap.parse_args()

    client = Ollama(cpu_only=args.cpu)
    index = Index(ROOT / "index", client)
    labels = json.loads((args.cases / "labels.json").read_text(encoding="utf-8"))

    rows = []
    t_all = time.time()
    only = {x.strip() for x in args.only.split(",") if x.strip()}
    for name, lab in labels.items():
        if only and name not in only:
            continue
        path = args.cases / name
        rep = analyze_file(path, client, index, args.model, verify=not args.no_verify)
        client.unload(args.model)   # Ollama runner memory grows across files otherwise
        exp_lines = sink_lines(path.read_text(encoding="utf-8"), lab["sink"])
        near = lambda l: any(abs(l - e) <= 3 for e in exp_lines)  # noqa: E731
        ok_cwes = accepted(lab["cwe"])
        found = [(f["cwe"], int(f.get("line") or 0)) for f in rep.findings]
        if lab["vulnerable"]:
            cwe_hit = any(c in ok_cwes for c, _ in found)
            line_hit = any(near(l) for _, l in found)
            full_hit = any(c in ok_cwes and near(l) for c, l in found)
            extra = sum(1 for c, l in found if not (c in ok_cwes and near(l)))
            status = "OK " if full_hit else "MISS"
        else:
            cwe_hit = line_hit = full_hit = None
            extra = len(found)
            status = "OK " if not found else "FP "
        rows.append({"case": name, "vulnerable": lab["vulnerable"], "found": found, "full_hit": full_hit,
                     "cwe_hit": cwe_hit, "line_hit": line_hit, "extra_findings": extra, "seconds": rep.seconds,
                     "rejected": len(rep.rejected),
                     "details": {"findings": [{k: f.get(k) for k in ("cwe", "line", "confidence", "verification")}
                                              for f in rep.findings],
                                 "rejected": [{"stage": r["stage"], "cwe": r["candidate"].get("cwe"),
                                               "line": r["candidate"].get("line"), "reason": r.get("reason"),
                                               "verification": r.get("verification")} for r in rep.rejected],
                                 "llm": rep.llm}})
        print(f"{status} {name:22s} found={found} expected={lab['cwe'][:2]}@{exp_lines} extra={extra} {rep.seconds}s",
              flush=True)

    vuln = [r for r in rows if r["vulnerable"]]
    clean = [r for r in rows if not r["vulnerable"]]
    summary = {
        "model": args.model, "device": "cpu" if args.cpu else "gpu", "verify": not args.no_verify,
        "detected_cwe_and_line": f"{sum(r['full_hit'] for r in vuln)}/{len(vuln)}",
        "cwe_correct": f"{sum(r['cwe_hit'] for r in vuln)}/{len(vuln)}",
        "line_correct": f"{sum(r['line_hit'] for r in vuln)}/{len(vuln)}",
        "clean_files_with_findings": f"{sum(bool(r['found']) for r in clean)}/{len(clean)}",
        "extra_findings_on_vulnerable": sum(r["extra_findings"] for r in vuln),
        "avg_seconds_per_file": round(sum(r["seconds"] for r in rows) / len(rows), 1),
        "total_seconds": round(time.time() - t_all, 1),
    }
    print(json.dumps(summary, indent=2))
    out = Path(__file__).parent / "results"
    out.mkdir(exist_ok=True)
    tag = f"_{args.tag}" if args.tag else ""
    (out / f"agent_{args.model.replace(':', '_')}_{summary['device']}{tag}.json").write_text(
        json.dumps({"summary": summary, "rows": rows}, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
