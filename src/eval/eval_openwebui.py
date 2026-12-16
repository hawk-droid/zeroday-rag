"""Evaluate Path A: a VulnHunter model preset in Open WebUI (--model, default "VulnHunter 9B (RAG, GPU)"), used the way a person would use it.

Each case file is sent the way the TUTORIAL tells a person to do it (--prompt tutorial, the default): one chat message
with the line "Find the security vulnerabilities in this code:", a new line and the pasted code, nothing else. No
file name and no code fence: a file name can give the answer away (many clean test files are named *_clean*).
--prompt legacy reproduces the older measurements (file name in the message, code in a fenced block).
The answer is parsed:
  - findings = "### Finding" blocks; their CWE IDs and the quoted/numbered location
  - CWE hit      : any finding has an accepted CWE
  - location hit : that finding quotes an expected sink snippet or names a line within +-3 of it
  - clean file   : false positive if any finding is reported

Usage:
    uv run python src/eval/eval_openwebui.py --cases src/eval/exam --token-file %USERPROFILE%/open-webui-data/token.txt
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
import urllib.request
from pathlib import Path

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


def sink_lines(src: str, sink) -> list[int]:
    """Lines containing one of the labelled sink snippets."""
    if not sink:
        return []
    sinks = [sink] if isinstance(sink, str) else sink
    return [i for i, line in enumerate(src.splitlines(), 1) if any(s in line for s in sinks)]

LANG = {".c": "c", ".py": "python", ".java": "java", ".php": "php", ".js": "javascript", ".go": "go", ".ts": "typescript"}


def ask(url: str, token: str, model: str, prompt: str, timeout: int) -> dict:
    body = json.dumps({"model": model, "stream": False,
                       "messages": [{"role": "user", "content": prompt}]}).encode("utf-8")
    req = urllib.request.Request(f"{url}/api/chat/completions", data=body, method="POST",
                                 headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def parse(answer: str) -> list[dict]:
    blocks = re.split(r"(?m)^#{2,4}\s*Finding\b", answer)[1:]
    out = []
    for b in blocks:
        cwe_line = re.search(r"\*\*CWE:?\*\*:?\s*([^\n]*)", b)
        cwes = re.findall(r"CWE-(\d+)", cwe_line.group(1) if cwe_line else b)
        loc = re.search(r"\*\*Location:?\*\*:?\s*([^\n]*)", b)
        loc_text = loc.group(1) if loc else ""
        lines = [int(x) for x in re.findall(r"lines?\s+(\d+)", loc_text)]
        out.append({"cwes": [f"CWE-{c}" for c in cwes[:1]], "lines": lines, "location": loc_text, "text": b})
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://localhost:8080")
    ap.add_argument("--token-file", type=Path, required=True)
    ap.add_argument("--model", default="vulnhunter-rag")
    ap.add_argument("--cases", type=Path, required=True)
    ap.add_argument("--tag", default="")
    ap.add_argument("--only", default="")
    ap.add_argument("--timeout", type=int, default=1800)
    ap.add_argument("--prompt", choices=["tutorial", "legacy"], default="tutorial",
                    help="tutorial: exactly the TUTORIAL's message; legacy: file name + fenced code (older runs)")
    args = ap.parse_args()
    token = args.token_file.read_text(encoding="utf-8").strip()
    # as the browser does on page load: Open WebUI 0.14 answers chats only for presets in its reloaded model list
    urllib.request.urlopen(urllib.request.Request(f"{args.url}/api/models",
                                                  headers={"Authorization": f"Bearer {token}"}), timeout=120).read()
    labels = json.loads((args.cases / "labels.json").read_text(encoding="utf-8"))
    only = {x.strip() for x in args.only.split(",") if x.strip()}

    rows = []
    t_all = time.time()
    for name, lab in labels.items():
        if only and name not in only:
            continue
        path = args.cases / name
        src = path.read_text(encoding="utf-8")
        if args.prompt == "legacy":
            prompt = f"Find the security vulnerabilities in this code ({name}):\n\n```{LANG.get(path.suffix, '')}\n{src}\n```"
        else:
            prompt = f"Find the security vulnerabilities in this code:\n{src}"
        t0 = time.time()
        try:
            resp = ask(args.url, token, args.model, prompt, args.timeout)
            answer = resp["choices"][0]["message"]["content"]
            usage = resp.get("usage") or {}
            srcs = [m.get("source") for s in (resp.get("sources") or []) for m in (s.get("metadata") or [])]
        except Exception as e:  # noqa: BLE001
            answer = f"ERROR {e}"
            usage, srcs = {}, []
        secs = round(time.time() - t0, 1)
        findings = parse(answer)
        exp = sink_lines(src, lab["sink"])
        sinks = lab["sink"] if isinstance(lab["sink"], list) else ([lab["sink"]] if lab["sink"] else [])
        ok = accepted(lab["cwe"])

        def at_sink(f: dict) -> bool:
            if any(s.strip() and s.strip()[:25] in f["text"] for s in sinks):
                return True
            return any(abs(l - e) <= 3 for l in f["lines"] for e in exp)

        if lab["vulnerable"]:
            cwe_hit = any(c in ok for f in findings for c in f["cwes"])
            full_hit = any(at_sink(f) and any(c in ok for c in f["cwes"]) for f in findings)
            extra = sum(1 for f in findings if not (at_sink(f) and any(c in ok for c in f["cwes"])))
            status = "OK  " if full_hit else ("CWE " if cwe_hit else "MISS")
        else:
            cwe_hit = full_hit = None
            extra = len(findings)
            status = "OK  " if not findings else "FP  "
        found = [(f["cwes"][0] if f["cwes"] else "?", f["lines"][:1]) for f in findings]
        rows.append({"case": name, "vulnerable": lab["vulnerable"], "found": found, "cwe_hit": cwe_hit,
                     "full_hit": full_hit, "extra_findings": extra, "seconds": secs, "usage": usage, "sources": srcs, "answer": answer})
        print(f"{status} {name:24s} found={found} expected={lab['cwe'][:2]} {secs}s", flush=True)

    vuln = [r for r in rows if r["vulnerable"]]
    clean = [r for r in rows if not r["vulnerable"]]
    summary = {
        "model": args.model, "cases": args.cases.name, "prompt": args.prompt,
        "detected_cwe_and_location": f"{sum(bool(r['full_hit']) for r in vuln)}/{len(vuln)}",
        "cwe_correct": f"{sum(bool(r['cwe_hit']) for r in vuln)}/{len(vuln)}",
        "clean_files_with_findings": f"{sum(bool(r['found']) for r in clean)}/{len(clean)}",
        "extra_findings_on_vulnerable": sum(r["extra_findings"] for r in vuln),
        "avg_seconds_per_file": round(sum(r["seconds"] for r in rows) / max(1, len(rows)), 1),
        "total_seconds": round(time.time() - t_all, 1),
    }
    print(json.dumps(summary, indent=2))
    out = Path(__file__).parent / "results"
    tag = f"_{args.tag}" if args.tag else ""
    (out / f"openwebui_{args.cases.name}{tag}.json").write_text(
        json.dumps({"summary": summary, "rows": rows}, indent=2, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    main()
