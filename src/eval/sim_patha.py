"""Light-weight simulation of Path A (Open WebUI model preset) using Ollama directly.

Open WebUI is memory-hungry next to Ollama on a 16 GB laptop, so prompt work for Path A is done here:
same system prompt, same RAG template, 6 retrieved knowledge chunks, same model parameters. Retrieval
uses the agent's hybrid index (chunks differ slightly from Open WebUI's own splitter).

  --query-mode off       the pasted message is the search query (Open WebUI with query generation off)
  --query-mode security  the LLM first writes search queries with openwebui/query_template.md

Scoring is shared with eval_openwebui.py. Results: results/sim_patha_<set>_<tag>.json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "src" / "agent"))
sys.path.insert(0, str(HERE))
from vulnhunter.kb import Index  # noqa: E402
from vulnhunter.ollama import Ollama  # noqa: E402
from eval_agent import accepted, sink_lines  # noqa: E402
from eval_openwebui import LANG, parse  # noqa: E402

OWUI = ROOT / "src" / "openwebui"


def gen_queries(client: Ollama, model: str, prompt: str) -> list[str]:
    tpl = (OWUI / "query_template.md").read_text(encoding="utf-8")
    msg = tpl.replace("{{MESSAGES:END:2}}", "USER: " + prompt)
    r = client.chat(model, [{"role": "user", "content": msg}], num_ctx=8192, num_predict=200)
    text = r["message"]["content"]
    try:
        return json.loads(text[text.find("{"): text.rfind("}") + 1]).get("queries", [])[:3]
    except (ValueError, AttributeError):
        return []


def retrieve(index: Index, queries: list[str], k: int = 6) -> list[dict]:
    scored: dict[str, tuple[float, dict]] = {}
    for q in queries:
        for h in index.search(q, k=k, per_doc=2):
            cid = h.chunk["id"]
            if cid not in scored or h.score > scored[cid][0]:
                scored[cid] = (h.score, h.chunk)
    return [c for _, c in sorted(scored.values(), key=lambda x: -x[0])[:k]]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="qwen3.5:4b-q4_K_M")
    ap.add_argument("--cases", type=Path, required=True)
    ap.add_argument("--query-mode", choices=["off", "security"], default="security")
    ap.add_argument("--system", type=Path, default=OWUI / "system_prompt.md")
    ap.add_argument("--num-ctx", type=int, default=12288)
    ap.add_argument("--cpu", action="store_true")
    ap.add_argument("--tag", default="")
    ap.add_argument("--only", default="")
    args = ap.parse_args()

    client = Ollama(cpu_only=args.cpu)
    index = Index(ROOT / "index", client)
    system = args.system.read_text(encoding="utf-8").strip()
    rag_tpl = (OWUI / "rag_template.md").read_text(encoding="utf-8")
    labels = json.loads((args.cases / "labels.json").read_text(encoding="utf-8"))
    only = {x.strip() for x in args.only.split(",") if x.strip()}
    rows = []
    for name, lab in labels.items():
        if only and name not in only:
            continue
        path = args.cases / name
        src = path.read_text(encoding="utf-8")
        prompt = f"Find the security vulnerabilities in this code ({name}):\n\n```{LANG.get(path.suffix, '')}\n{src}\n```"
        t0 = time.time()
        queries = gen_queries(client, args.model, prompt) if args.query_mode == "security" else []
        chunks = retrieve(index, queries or [prompt])
        ctx = "\n".join(f'<source id="{i}" name="{c["doc"]}">{c["text"]}</source>' for i, c in enumerate(chunks, 1))
        user = rag_tpl.replace("{{CONTEXT}}", ctx) + "\n\n" + prompt
        r = client.chat(args.model, [{"role": "system", "content": system}, {"role": "user", "content": user}],
                        num_ctx=args.num_ctx, num_predict=2048, temperature=0.1)
        answer = r["message"]["content"]
        client.unload(args.model)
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
            full = any(at_sink(f) and any(c in ok for c in f["cwes"]) for f in findings)
            cwe_hit = any(c in ok for f in findings for c in f["cwes"])
            extra = sum(1 for f in findings if not (at_sink(f) and any(c in ok for c in f["cwes"])))
            status = "OK  " if full else ("CWE " if cwe_hit else "MISS")
        else:
            full = cwe_hit = None
            extra = len(findings)
            status = "OK  " if not findings else "FP  "
        found = [(f["cwes"][0] if f["cwes"] else "?", f["lines"][:1]) for f in findings]
        rows.append({"case": name, "vulnerable": lab["vulnerable"], "found": found, "full_hit": full,
                     "cwe_hit": cwe_hit, "extra_findings": extra, "seconds": secs, "queries": queries,
                     "docs": [c["doc"] for c in chunks], "prompt_tokens": r.get("prompt_eval_count"),
                     "gen_tokens": r.get("eval_count"), "answer": answer})
        print(f"{status} {name:24s} found={found} {secs}s ptok={r.get('prompt_eval_count')}", flush=True)
    vuln = [r for r in rows if r["vulnerable"]]
    clean = [r for r in rows if not r["vulnerable"]]
    summary = {"detected": f"{sum(bool(r['full_hit']) for r in vuln)}/{len(vuln)}",
               "cwe_correct": f"{sum(bool(r['cwe_hit']) for r in vuln)}/{len(vuln)}",
               "clean_fp": f"{sum(bool(r['found']) for r in clean)}/{len(clean)}",
               "extra": sum(r["extra_findings"] for r in vuln),
               "avg_s": round(sum(r["seconds"] for r in rows) / max(1, len(rows)), 1)}
    print(json.dumps(summary))
    tag = f"_{args.tag}" if args.tag else ""
    (HERE / "results" / f"sim_patha_{args.cases.name}{tag}.json").write_text(
        json.dumps({"summary": summary, "rows": rows}, indent=2, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    main()
