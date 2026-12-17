"""Command-line interface: vulnhunter {index,search,scan}."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .kb import EMBED_MODEL, Index, build_index
from .ollama import DEFAULT_HOST, Ollama


def _default(rel: str) -> Path:
    """Locate kb/ and index/ next to each other, in the dev repo or the unpacked rag.zip.

    The project root is the first directory (cwd, then the package's parents)
    that contains a kb/ folder with KB subfolders.
    """
    here = Path(__file__).resolve()
    for base in (Path.cwd(), *here.parents):
        if (base / "kb" / "method").is_dir():
            return base / rel
    return Path.cwd() / rel


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(prog="vulnhunter", description=__doc__)
    ap.add_argument("--host", default=DEFAULT_HOST, help="Ollama URL (default %(default)s)")
    ap.add_argument("--cpu", action="store_true", help="force CPU inference (num_gpu=0)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("index", help="(re)build the vector index from the KB with Ollama embeddings")
    p.add_argument("--kb", type=Path, default=None)
    p.add_argument("--out", type=Path, default=None)
    p.add_argument("--embed-model", default=EMBED_MODEL)

    p = sub.add_parser("search", help="query the knowledge base")
    p.add_argument("query")
    p.add_argument("-k", type=int, default=5)
    p.add_argument("--mode", choices=["hybrid", "dense", "bm25"], default="hybrid")
    p.add_argument("--index", type=Path, default=None)

    p = sub.add_parser("scan", help="analyze a source file or directory for vulnerabilities")
    p.add_argument("target", type=Path)
    p.add_argument("--model", default="qwen3.5:4b-q4_K_M")
    p.add_argument("--index", type=Path, default=None)
    p.add_argument("--out", type=Path, default=None, help="write report.md / report.json here")
    p.add_argument("--no-verify", action="store_true", help="skip the verification pass")
    p.add_argument("-v", "--verbose", action="store_true")

    args = ap.parse_args(argv)
    client = Ollama(args.host, cpu_only=args.cpu)

    if args.cmd == "index":
        meta = build_index(args.kb or _default("kb"), args.out or _default("index"), client, args.embed_model)
        print(json.dumps(meta, indent=2))
        return 0

    index = Index(args.index or _default("index"), client)
    if args.cmd == "search":
        for h in index.search(args.query, k=args.k, mode=args.mode):
            c = h.chunk
            print(f"{h.score:.4f}  {c['doc']}  [{c['section']}]  dense#{h.dense_rank} bm25#{h.bm25_rank}")
        return 0

    if args.cmd == "scan":
        from .agent import scan_path  # imported lazily: heavier module
        return scan_path(args, client, index)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
