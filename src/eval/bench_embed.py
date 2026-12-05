"""F1 embedding benchmark: retrieval quality (recall@k, MRR) and speed.

A tiny stand-in corpus of short, original CWE summaries is queried with
(a) the vulnerable eval cases' source code and (b) short analyst-style queries.
The real KB (F2) will get its own, larger retrieval eval.

Usage:
    uv run python src/eval/bench_embed.py --model nomic-embed-text --device gpu
"""

from __future__ import annotations

import argparse
import json
import math
import time
import urllib.request
from pathlib import Path

OLLAMA = "http://127.0.0.1:11434"
HERE = Path(__file__).parent
CASES = HERE / "cases"

CORPUS = {
    "CWE-121": "Stack-based buffer overflow (C/C++). Copying attacker-controlled data into a fixed-size stack array without checking its length, e.g. strcpy, strcat, sprintf, gets, memcpy with an unchecked size. Overwrites adjacent fields, saved return address. Fix: bounded copy with explicit length check, snprintf, strlcpy.",
    "CWE-122": "Heap-based buffer overflow. Writing past the end of a malloc'd buffer, often due to a size computed from untrusted input or an off-by-one in a loop. Fix: validate sizes, use calloc and checked arithmetic.",
    "CWE-134": "Use of externally-controlled format string. Passing user input as the format argument of printf, fprintf, sprintf, syslog, snprintf. Attackers use %x to read memory and %n to write memory. Fix: always use a constant format such as printf(\"%s\", msg).",
    "CWE-190": "Integer overflow or wraparound. Arithmetic on attacker-influenced sizes (count * size, len + 1) wraps around, leading to an undersized allocation and a later buffer overflow. Fix: check bounds before arithmetic, use size_t and overflow-checked helpers.",
    "CWE-416": "Use after free. Memory is accessed through a dangling pointer after free(), e.g. a callback or a second reference keeps the pointer. Fix: null pointers after free, clear ownership rules, smart pointers.",
    "CWE-78": "OS command injection. Building a shell command string from user input and running it with system(), popen(), os.system, subprocess with shell=True, Runtime.exec, child_process.exec, PHP exec/shell_exec. Metacharacters like ; | && $() run extra commands. Fix: argument arrays without a shell, allow-list validation.",
    "CWE-89": "SQL injection. Concatenating request parameters into an SQL query string executed with Statement.executeQuery, cursor.execute with % or f-strings, mysqli_query. Also ORDER BY column names from input. Fix: parameterized queries / PreparedStatement, allow-list identifiers.",
    "CWE-79": "Cross-site scripting (XSS). Reflecting or storing user input in HTML without context-aware output encoding: innerHTML, document.write, echo $_GET, template |safe, res.send with user data. Fix: auto-escaping templates, encoding, CSP.",
    "CWE-22": "Path traversal. A filename or path from the request is joined to a base directory and opened, included or sent without canonicalization, so ../ sequences escape the directory: open(), send_file, fopen, include, require, File(). Fix: resolve the real path and verify it stays inside the base directory; allow-list names.",
    "CWE-98": "PHP remote/local file inclusion. include, require, include_once with a path built from $_GET/$_POST lets an attacker load arbitrary local files or remote URLs and execute code. Fix: map identifiers to a fixed allow-list of files.",
    "CWE-502": "Deserialization of untrusted data. Unpickling or deserializing attacker-controlled bytes (pickle.loads, yaml.load, Java ObjectInputStream.readObject, PHP unserialize, BinaryFormatter) can run arbitrary code via gadget chains. Fix: use data-only formats like JSON, sign and verify, safe loaders.",
    "CWE-1321": "Prototype pollution (JavaScript). Recursive merge, clone or set-by-path functions copy attacker-controlled keys such as __proto__, constructor or prototype onto objects, modifying Object.prototype for the whole application. Fix: skip dangerous keys, use Object.create(null) or Map, hasOwnProperty checks.",
    "CWE-918": "Server-side request forgery (SSRF). The server fetches a URL supplied by the user (requests.get, urllib, fetch, HttpClient), letting attackers reach internal services or cloud metadata endpoints. Fix: allow-list destinations, block internal address ranges after DNS resolution.",
    "CWE-611": "XML external entity (XXE). Parsing untrusted XML with external entities or DTDs enabled (DocumentBuilderFactory, libxml2, lxml with resolve_entities) allows file disclosure and SSRF. Fix: disable DTDs and external entities.",
    "CWE-327": "Broken or risky cryptographic algorithm. Using MD5, SHA1 for passwords, DES, ECB mode, or a static IV. Fix: AES-GCM, modern KDFs such as bcrypt, scrypt or Argon2 for passwords.",
    "CWE-798": "Hard-coded credentials. Passwords, API keys or private keys embedded in source code or config committed to the repository. Fix: secrets manager, environment configuration, rotation.",
    "CWE-862": "Missing authorization. An endpoint performs a sensitive action or returns another user's object (IDOR) without checking that the current user is allowed to. Fix: enforce authorization checks on every request server-side.",
    "CWE-367": "Time-of-check time-of-use (TOCTOU) race condition. A file or resource is checked (access, stat, exists) and later used (open) while an attacker can swap it in between, e.g. via a symlink. Fix: operate on file descriptors, O_NOFOLLOW, atomic operations.",
    "CWE-1333": "Regular expression denial of service (ReDoS). A regex with nested quantifiers like (a+)+ applied to user input causes catastrophic backtracking and CPU exhaustion. Fix: linear-time regex engines, input length limits, rewrite the pattern.",
    "CWE-94": "Code injection. User input reaches eval, exec, Function(), new Function, vm.runInContext, PHP eval or template engines rendering user-controlled templates (SSTI). Fix: never evaluate input; use safe parsers.",
}

TEXT_QUERIES = {
    "user input passed as printf format argument": "CWE-134",
    "subprocess shell=True with request parameter": "CWE-78",
    "string concatenation in executeQuery": "CWE-89",
    "pickle.loads on cookie data": "CWE-502",
    "../ in filename parameter escapes upload directory": "CWE-22",
    "__proto__ key in recursive object merge": "CWE-1321",
    "count * size multiplication before malloc wraps around": "CWE-190",
    "requests.get(url) where url comes from the user": "CWE-918",
    "access() then open() on a path in /tmp": "CWE-367",
    "innerHTML set from location.hash": "CWE-79",
    "eval of request body in Node.js": "CWE-94",
    "DocumentBuilderFactory parsing uploaded XML": "CWE-611",
}


def embed(model: str, texts: list[str], options: dict) -> list[list[float]]:
    req = urllib.request.Request(
        OLLAMA + "/api/embed",
        data=json.dumps({"model": model, "input": texts, "options": options}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=1800) as resp:
        return json.loads(resp.read().decode("utf-8"))["embeddings"]


def cos(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    return dot / (math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(y * y for y in b)))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--device", choices=["gpu", "cpu"], default="gpu")
    ap.add_argument("--query-prefix", default="", help="e.g. qwen3-embedding instruction")
    ap.add_argument("--doc-prefix", default="")
    args = ap.parse_args()

    options = {"num_ctx": 2048}
    if args.device == "cpu":
        options["num_gpu"] = 0

    labels = json.loads((CASES / "labels.json").read_text(encoding="utf-8"))
    queries: list[tuple[str, set[str], str]] = []
    for name, lab in labels.items():
        if lab["vulnerable"]:
            queries.append((name, set(lab["cwe"]), (CASES / name).read_text(encoding="utf-8")))
    for q, cwe in TEXT_QUERIES.items():
        queries.append((q, {cwe}, q))

    ids = list(CORPUS)
    embed(args.model, ["warm up"], options)
    t0 = time.time()
    doc_vecs = embed(args.model, [args.doc_prefix + CORPUS[i] for i in ids], options)
    doc_s = time.time() - t0
    t0 = time.time()
    q_vecs = embed(args.model, [args.query_prefix + q[2] for q in queries], options)
    q_s = time.time() - t0

    def score(subset):
        r1 = r3 = rr = 0.0
        for (_, gold, _), qv in subset:
            ranked = sorted(ids, key=lambda i: -cos(qv, doc_vecs[ids.index(i)]))
            rank = next(k for k, i in enumerate(ranked, 1) if i in gold)
            r1 += rank == 1
            r3 += rank <= 3
            rr += 1 / rank
        n = len(subset)
        return {"recall@1": round(r1 / n, 2), "recall@3": round(r3 / n, 2), "mrr": round(rr / n, 3)}

    pairs = list(zip(queries, q_vecs))
    code = [p for p in pairs if p[0][0] in labels]
    text = [p for p in pairs if p[0][0] not in labels]
    summary = {
        "model": args.model, "device": args.device, "dim": len(doc_vecs[0]),
        "code_queries": score(code), "text_queries": score(text), "all": score(pairs),
        "ms_per_doc": round(1000 * doc_s / len(ids), 1),
        "ms_per_query": round(1000 * q_s / len(queries), 1),
    }
    print(json.dumps(summary))
    out = HERE / "results"
    out.mkdir(exist_ok=True)
    tag = args.model.replace(":", "_").replace("/", "_") + ("_qp" if args.query_prefix else "")
    (out / f"embed_{tag}_{args.device}.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
