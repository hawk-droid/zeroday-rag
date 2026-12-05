"""F1 LLM benchmark: no-RAG baseline detection accuracy and speed on GPU / CPU.

Usage:
    uv run python src/eval/bench_llm.py --model qwen3.5:4b-q4_K_M --device gpu
    uv run python src/eval/bench_llm.py --model qwen3.5:4b-q4_K_M --device cpu

Talks only to the local Ollama API (http://127.0.0.1:11434).
"""

from __future__ import annotations

import argparse
import json
import time
import urllib.request
from pathlib import Path

OLLAMA = "http://127.0.0.1:11434"
CASES = Path(__file__).parent / "cases"
RESULTS = Path(__file__).parent / "results"

SYSTEM = (
    "You are a source code security auditor. Find the single most serious "
    "security vulnerability in the given file, if any. Only report a "
    "vulnerability if attacker-controlled input can reach a dangerous operation "
    "without adequate validation. If the code is safe, set vulnerable to false. "
    "Line numbers refer to the numbered lines shown. Answer only with JSON."
)

SCHEMA = {
    "type": "object",
    "properties": {
        "vulnerable": {"type": "boolean"},
        "cwe": {"type": "string", "description": "e.g. CWE-79, empty if not vulnerable"},
        "line": {"type": "integer", "description": "line of the dangerous sink, 0 if none"},
        "explanation": {"type": "string"},
    },
    "required": ["vulnerable", "cwe", "line", "explanation"],
}


def ollama(path: str, payload: dict, timeout: int = 1800) -> dict:
    req = urllib.request.Request(
        OLLAMA + path,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def numbered(src: str) -> str:
    return "\n".join(f"{i:3d} | {line}" for i, line in enumerate(src.splitlines(), 1))


def sink_line(src: str, sink: str | None) -> int | None:
    if not sink:
        return None
    for i, line in enumerate(src.splitlines(), 1):
        if sink in line:
            return i
    raise ValueError(f"sink {sink!r} not found")


def norm_cwe(s: str) -> str:
    s = s.strip().upper().replace("_", "-")
    if s.isdigit():
        s = "CWE-" + s
    return s.split(":")[0].split(" ")[0]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--device", choices=["gpu", "cpu"], default="gpu")
    ap.add_argument("--num-ctx", type=int, default=4096)
    ap.add_argument("--rag", action="store_true",
                    help="prepend top-k docs from the stand-in corpus (nomic-embed-text)")
    ap.add_argument("--k", type=int, default=3)
    args = ap.parse_args()

    retrieve = None
    if args.rag:
        from bench_embed import CORPUS, cos, embed

        ids = list(CORPUS)
        doc_vecs = embed("nomic-embed-text", ["search_document: " + CORPUS[i] for i in ids], {})

        def retrieve(text: str) -> str:
            qv = embed("nomic-embed-text", ["search_query: " + text], {})[0]
            ranked = sorted(range(len(ids)), key=lambda j: -cos(qv, doc_vecs[j]))[: args.k]
            return "\n".join(f"- {ids[j]}: {CORPUS[ids[j]]}" for j in ranked)

    labels = json.loads((CASES / "labels.json").read_text(encoding="utf-8"))
    # Retrieve up front so the embedding model and the LLM are not swapped per case.
    context = {n: retrieve((CASES / n).read_text(encoding="utf-8")) if retrieve else ""
               for n in labels}
    # num_predict caps runaway generation (small models sometimes loop in JSON mode).
    options = {"num_ctx": args.num_ctx, "temperature": 0, "seed": 1, "num_predict": 512}
    if args.device == "cpu":
        options["num_gpu"] = 0

    # Warm-up: load the model so load time is not counted per case.
    t0 = time.time()
    ollama("/api/generate", {"model": args.model, "prompt": "hi", "stream": False,
                             "think": False, "options": {**options, "num_predict": 1}})
    load_s = time.time() - t0

    rows = []
    for name, lab in labels.items():
        src = (CASES / name).read_text(encoding="utf-8")
        expected_line = sink_line(src, lab["sink"])
        payload = {
            "model": args.model,
            "stream": False,
            "think": False,
            "format": SCHEMA,
            "options": options,
            "messages": [
                {"role": "system", "content": SYSTEM},
                {"role": "user", "content": (
                    f"Reference knowledge (may or may not apply):\n{context[name]}\n\n"
                    if context[name] else "") + f"File: {name}\n\n{numbered(src)}"},
            ],
        }
        t0 = time.time()
        r = ollama("/api/chat", payload)
        wall = time.time() - t0
        content = r["message"]["content"]
        try:
            ans = json.loads(content)
        except json.JSONDecodeError:
            ans = {"vulnerable": None, "cwe": "", "line": 0, "explanation": content[:200]}

        if lab["vulnerable"]:
            detected = ans.get("vulnerable") is True
            cwe_ok = detected and norm_cwe(str(ans.get("cwe", ""))) in lab["cwe"]
            line_ok = detected and abs(int(ans.get("line") or 0) - expected_line) <= 2
            correct = cwe_ok
        else:
            detected = ans.get("vulnerable") is True  # false positive
            cwe_ok = line_ok = None
            correct = not detected

        rows.append({
            "case": name, "vulnerable": lab["vulnerable"], "answer": ans,
            "detected": detected, "cwe_ok": cwe_ok, "line_ok": line_ok, "correct": correct,
            "wall_s": round(wall, 1),
            "prompt_tokens": r.get("prompt_eval_count"),
            "prompt_tps": round(r["prompt_eval_count"] / (r["prompt_eval_duration"] / 1e9), 1)
            if r.get("prompt_eval_duration") else None,
            "gen_tokens": r.get("eval_count"),
            "gen_tps": round(r["eval_count"] / (r["eval_duration"] / 1e9), 1)
            if r.get("eval_duration") else None,
        })
        mark = "OK " if correct else "BAD"
        print(f"{mark} {name:20s} cwe={ans.get('cwe')!s:10s} line={ans.get('line')!s:3s} "
              f"(exp {expected_line}) {wall:6.1f}s")

    vuln = [r for r in rows if r["vulnerable"]]
    clean = [r for r in rows if not r["vulnerable"]]
    summary = {
        "model": args.model, "device": args.device, "num_ctx": args.num_ctx, "rag": args.rag,
        "load_s": round(load_s, 1),
        "detected": f"{sum(r['detected'] for r in vuln)}/{len(vuln)}",
        "cwe_correct": f"{sum(bool(r['cwe_ok']) for r in vuln)}/{len(vuln)}",
        "line_correct": f"{sum(bool(r['line_ok']) for r in vuln)}/{len(vuln)}",
        "false_positives": f"{sum(r['detected'] for r in clean)}/{len(clean)}",
        "avg_wall_s": round(sum(r["wall_s"] for r in rows) / len(rows), 1),
        "avg_prompt_tps": round(sum(r["prompt_tps"] or 0 for r in rows) / len(rows), 1),
        "avg_gen_tps": round(sum(r["gen_tps"] or 0 for r in rows) / len(rows), 1),
    }
    print(json.dumps(summary, indent=2))

    RESULTS.mkdir(exist_ok=True)
    out = RESULTS / f"llm_{args.model.replace(':', '_').replace('/', '_')}_{args.device}{'_rag' if args.rag else ''}.json"
    out.write_text(json.dumps({"summary": summary, "rows": rows}, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
