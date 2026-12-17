"""Strict scores of stored evaluation answers (the numbers in EXPERIMENTS.md).

Only the part of an answer after its first "## Findings" heading counts. A vulnerable file is found if one finding
there names an accepted CWE (the label's CWE or a close relative, see eval_openwebui.accepted) and points at the
vulnerable line (within 3 lines, or quotes at least 25 characters of it). A clean file with any finding there is a
false alarm. A vulnerable file without findings there is an empty answer.

usage: uv run --no-project python src/eval/score_strict.py RESULT.json [RESULT.json ...]
   or: uv run --no-project python src/eval/score_strict.py src/eval/results/round2/A9a
       (a folder: every openwebui_<set>_<tag>.json in it; the set's labels are read from src/eval/<set>/)
"""
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from eval_openwebui import accepted, parse, sink_lines  # noqa: E402


def strict(answer: str, lab: dict, src: str) -> dict:
    head = re.search(r"(?m)^#{1,3}\s*Findings\b", answer)
    findings = parse(answer[head.end():] if head else "")
    expected = sink_lines(src, lab["sink"])
    sinks = lab["sink"] if isinstance(lab["sink"], list) else ([lab["sink"]] if lab["sink"] else [])
    ok = accepted(lab["cwe"])

    def at_sink(f):
        if any(s.strip() and s.strip()[:25] in f["text"] for s in sinks):
            return True
        return any(abs(line - e) <= 3 for line in f["lines"] for e in expected)

    return {"n": len(findings), "hit": any(at_sink(f) and any(c in ok for c in f["cwes"]) for f in findings)}


def main(args: list[str]) -> None:
    files: list[Path] = []
    for a in args:
        p = Path(a)
        files += sorted(p.glob("openwebui_*.json")) if p.is_dir() else [p]
    if not files:
        raise SystemExit(__doc__)
    tot = {"found": 0, "vulnerable": 0, "false_alarms": 0, "clean": 0, "empty": 0, "capped": 0}
    for f in files:
        # openwebui_<set>_<tag>.json, where the tag may contain "_": take the longest <set> that has labels here
        parts = f.stem[len("openwebui_"):].split("_")
        names = ["_".join(parts[:i]) for i in range(len(parts) - 1, 0, -1)]
        cases = next((HERE / n for n in names if (HERE / n / "labels.json").exists()), None)
        if cases is None:
            print(f"{f.name}: no labelled set src/eval/<set>/ for this file, skipped")
            continue
        labels = json.loads((cases / "labels.json").read_text(encoding="utf-8"))
        rows = json.loads(f.read_text(encoding="utf-8"))["rows"]
        s = {k: 0 for k in tot}
        for r in rows:
            lab = labels[r["case"]]
            res = strict(r["answer"], lab, (cases / r["case"]).read_text(encoding="utf-8"))
            u = r.get("usage") or {}
            s["capped"] += int((u.get("completion_tokens") or u.get("eval_count") or 0) >= 2040)
            if lab["cwe"]:
                s["vulnerable"] += 1
                s["found"] += int(res["hit"])
                s["empty"] += int(res["n"] == 0)
            else:
                s["clean"] += 1
                s["false_alarms"] += int(res["n"] > 0)
        for k in tot:
            tot[k] += s[k]
        print(f"{f.name}: found {s['found']}/{s['vulnerable']}, false alarms {s['false_alarms']}/{s['clean']}, "
              f"empty {s['empty']}, answers at the length limit {s['capped']}")
    print(f"TOTAL: found {tot['found']}/{tot['vulnerable']}, false alarms {tot['false_alarms']}/{tot['clean']}, "
          f"empty {tot['empty']}, answers at the length limit {tot['capped']}")


if __name__ == "__main__":
    main(sys.argv[1:])
