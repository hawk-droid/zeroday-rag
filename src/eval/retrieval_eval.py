"""Retrieval evaluation on the real KB index: recall@k and MRR (document level).

Each query lists acceptable target documents (any one counts as a hit).
Queries are of two kinds: code snippets (what the agent sends) and short
analyst questions (what a user types in Open WebUI).

Usage:
    uv run python src/eval/retrieval_eval.py [--modes hybrid dense bm25] [-k 5]
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from vulnhunter.kb import Index
from vulnhunter.ollama import Ollama

ROOT = Path(__file__).resolve().parents[2]
CASES = Path(__file__).parent / "cases"

# (query, acceptable docs). Docs are KB-relative paths without ".md"-less ambiguity.
TEXT = [
    ("user input used as the format string of printf", ["cwe/CWE-134.md"]),
    ("syslog called with a message received from the client", ["cwe/CWE-134.md"]),
    ("strcpy of a command line argument into a fixed-size stack buffer", ["cwe/CWE-121.md", "cwe/CWE-120.md"]),
    ("memcpy length taken from a packet header without checking the received size", ["cwe/CWE-125.md", "cve/CVE-2014-0160.md", "cwe/CWE-130.md"]),
    ("malloc(count * sizeof(struct)) where count comes from the network", ["cwe/CWE-190.md", "cwe/CWE-680.md", "cve/CVE-2002-0639.md"]),
    ("pointer used after it was freed on the error path", ["cwe/CWE-416.md"]),
    ("freeing the same buffer twice in cleanup code", ["cwe/CWE-415.md"]),
    ("loop condition i <= len writes one byte past the end of the array", ["cwe/CWE-193.md", "cwe/CWE-787.md"]),
    ("unescape loop skips the backslash and reads past the NUL terminator", ["cve/CVE-2021-3156.md", "cwe/CWE-193.md", "cwe/CWE-122.md"]),
    ("setuid program checks access() before open() on a file in /tmp", ["cwe/CWE-367.md", "cwe/CWE-59.md"]),
    ("argv[1] accessed when argc may be zero", ["cve/CVE-2021-4034.md", "cwe/CWE-125.md", "cwe/CWE-787.md", "cwe/CWE-129.md"]),
    ("structure reused from a pool without clearing its flags field", ["cve/CVE-2022-0847.md", "cwe/CWE-908.md", "cwe/CWE-665.md"]),
    ("subprocess with shell=True and a hostname from the query string", ["cwe/CWE-78.md", "lang/python.md"]),
    ("pickle.loads on a base64 cookie", ["cwe/CWE-502.md", "lang/python.md"]),
    ("yaml.load on an uploaded configuration file", ["cwe/CWE-502.md", "cve/CVE-2017-18342.md"]),
    ("render_template_string with user supplied name concatenated", ["cwe/CWE-1336.md", "cwe/CWE-94.md", "lang/python.md"]),
    ("tarfile extractall on an uploaded archive", ["cve/CVE-2007-4559.md", "cwe/CWE-22.md"]),
    ("requests.get on a URL provided by the user to fetch a preview", ["cwe/CWE-918.md"]),
    ("random.randint used to generate a password reset token", ["cwe/CWE-330.md", "cwe/CWE-338.md"]),
    ("Statement.executeQuery with a string built from request.getParameter", ["cwe/CWE-89.md", "lang/java.md"]),
    ("ObjectInputStream readObject on data received from a socket", ["cwe/CWE-502.md", "lang/java.md"]),
    ("DocumentBuilderFactory parsing XML uploaded by the user", ["cwe/CWE-611.md"]),
    ("logging the User-Agent header with log4j lookups ${jndi:", ["cve/CVE-2021-44228.md", "cwe/CWE-917.md"]),
    ("Spring data binding of request parameters to class.module.classLoader", ["cve/CVE-2022-22965.md", "cwe/CWE-915.md"]),
    ("error message containing the Content-Type header evaluated as OGNL", ["cve/CVE-2017-5638.md", "cwe/CWE-917.md"]),
    ("include of a file name taken from $_GET page parameter", ["cwe/CWE-98.md", "lang/php.md"]),
    ("unserialize of a cookie value in PHP", ["cwe/CWE-502.md", "lang/php.md"]),
    ("move_uploaded_file keeps the original file name and extension", ["cwe/CWE-434.md", "lang/php.md"]),
    ("strcmp password comparison bypass with an array parameter", ["lang/php.md", "cwe/CWE-1287.md", "cwe/CWE-287.md", "cwe/CWE-697.md"]),
    ("array keys used as placeholder names in a prepared query", ["cve/CVE-2014-3704.md", "cwe/CWE-89.md"]),
    ("sender email passed to mail() fifth parameter", ["cve/CVE-2016-10033.md", "cwe/CWE-88.md"]),
    ("recursive merge of JSON body copies __proto__ key", ["cwe/CWE-1321.md", "cve/CVE-2019-10744.md", "lang/javascript.md"]),
    ("child_process.exec with a template string containing req.query", ["cwe/CWE-78.md", "lang/javascript.md"]),
    ("MongoDB findOne with password from req.body allows $ne operator", ["cwe/CWE-943.md", "lang/javascript.md"]),
    ("jwt.verify without specifying allowed algorithms", ["cve/CVE-2015-9235.md", "cwe/CWE-347.md", "cwe/CWE-327.md"]),
    ("regex with nested quantifiers applied to request input blocks the event loop", ["cwe/CWE-1333.md", "lang/javascript.md"]),
    ("innerHTML assigned from location.hash", ["cwe/CWE-79.md", "lang/javascript.md"]),
    ("postMessage handler without origin check", ["cwe/CWE-346.md", "lang/javascript.md"]),
    ("exec.Command sh -c with input in Go", ["cwe/CWE-78.md", "lang/go.md"]),
    ("TLS certificate verification disabled with InsecureSkipVerify", ["cwe/CWE-295.md", "lang/go.md"]),
    ("path check done before URL decoding allows %2e%2e traversal", ["cve/CVE-2021-41773.md", "cwe/CWE-22.md"]),
    ("backend host taken from a cookie and requested with server credentials", ["cve/CVE-2021-26855.md", "cwe/CWE-918.md"]),
    ("bash function definition in environment variable executes trailing commands", ["cve/CVE-2014-6271.md"]),
    ("image library builds a shell command from a URL inside the image file", ["cve/CVE-2016-3714.md", "cwe/CWE-78.md"]),
    ("eval used to unescape strings parsed from file metadata", ["cve/CVE-2021-22204.md", "cwe/CWE-95.md", "cwe/CWE-94.md"]),
    ("query string without = passed as command line options to the interpreter", ["cve/CVE-2012-1823.md", "cwe/CWE-88.md"]),
    ("copy-on-write race with madvise and /proc/self/mem", ["cve/CVE-2016-5195.md", "cwe/CWE-362.md"]),
    ("endpoint returns another user's invoice by id without ownership check", ["cwe/CWE-639.md", "cwe/CWE-862.md"]),
    ("admin route has no authentication middleware", ["cwe/CWE-306.md", "cwe/CWE-862.md"]),
    ("API key hard-coded in the source file", ["cwe/CWE-798.md"]),
    ("MD5 used to hash user passwords", ["cwe/CWE-328.md", "cwe/CWE-916.md", "cwe/CWE-327.md"]),
    ("AES in ECB mode with a constant key", ["cwe/CWE-327.md", "cwe/CWE-321.md"]),
    ("HMAC compared with == leaking timing information", ["cwe/CWE-208.md"]),
    ("redirect to the next parameter without validation", ["cwe/CWE-601.md"]),
    ("state-changing POST request without CSRF token", ["cwe/CWE-352.md"]),
    ("signed integer length checked against max then passed to memcpy as size_t", ["cwe/CWE-195.md", "cwe/CWE-190.md", "lang/c-cpp.md"]),
    ("how should I rate the severity of a finding and report it", ["method/methodology.md"]),
    ("checklist for tracing data from source to sink", ["method/methodology.md"]),
]


def code_queries() -> list[tuple[str, list[str]]]:
    labels = json.loads((CASES / "labels.json").read_text(encoding="utf-8"))
    out = []
    for name, lab in labels.items():
        if lab["vulnerable"]:
            out.append(((CASES / name).read_text(encoding="utf-8"), [f"cwe/CWE-{c.split('-')[1]}.md" for c in lab["cwe"]]))
    return out


def evaluate(index: Index, queries, mode: str, k: int) -> dict:
    hits1 = hitsk = rr = 0.0
    misses = []
    for q, gold in queries:
        res = index.search(q, k=20, mode=mode, per_doc=1)
        docs = [h.chunk["doc"] for h in res]
        rank = next((i for i, d in enumerate(docs, 1) if d in gold), None)
        if rank:
            hits1 += rank == 1
            hitsk += rank <= k
            rr += 1 / rank
        if not rank or rank > k:
            misses.append((q[:70].replace("\n", " "), gold[0], docs[:3]))
    n = len(queries)
    return {"recall@1": round(hits1 / n, 3), f"recall@{k}": round(hitsk / n, 3), "mrr": round(rr / n, 3),
            "n": n, "misses": misses}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--modes", nargs="+", default=["hybrid", "dense", "bm25"])
    ap.add_argument("-k", type=int, default=5)
    ap.add_argument("--index", type=Path, default=ROOT / "index")
    ap.add_argument("--show-misses", action="store_true")
    args = ap.parse_args()

    index = Index(args.index, Ollama())
    sets = {"text": TEXT, "code": code_queries()}
    results = {}
    for mode in args.modes:
        for name, qs in sets.items():
            r = evaluate(index, qs, mode, args.k)
            results[f"{mode}/{name}"] = {k: v for k, v in r.items() if k != "misses"}
            print(f"{mode:6s} {name:4s} " + " ".join(f"{k}={v}" for k, v in r.items() if k != "misses"))
            if args.show_misses:
                for m in r["misses"]:
                    print("    MISS", m)
    out = Path(__file__).parent / "results" / "retrieval.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(results, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
