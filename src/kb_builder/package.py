"""Build the deliverable rag.zip.

Layout inside the zip (top folder "rag/"):
    TUTORIAL.md, EXPERIMENTS.md, LICENSE, DATA_SOURCES.md
    kb_openwebui/    the knowledge base in 16 Markdown files, uploaded to Open WebUI Knowledge
                     (embedded there by Ollama nomic-embed-text)
    openwebui/       setup script, system prompt, RAG template, query template
    examples/        vulnerable sample programs + real Open WebUI answers
    agent/           the optional multi-step agent (vulnhunter/, Python standard library only) and its prebuilt
                     index of the same knowledge (index/, embedded with Ollama nomic-embed-text)

Usage:
    uv run python src/kb_builder/package.py            # writes ./rag.zip
"""

from __future__ import annotations

import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

MAPPING = [  # (source, destination inside rag/)
    ("TUTORIAL.md", "TUTORIAL.md"),
    ("EXPERIMENTS.md", "EXPERIMENTS.md"),
    ("LICENSE", "LICENSE"),
    ("DATA_SOURCES.md", "DATA_SOURCES.md"),
    ("kb_openwebui", "kb_openwebui"),
    ("src/openwebui/setup_openwebui.py", "openwebui/setup_openwebui.py"),
    ("src/openwebui/system_prompt.md", "openwebui/system_prompt.md"),
    ("src/openwebui/rag_template.md", "openwebui/rag_template.md"),
    ("src/openwebui/query_template.md", "openwebui/query_template.md"),
    ("examples", "examples"),
    ("src/agent/vulnhunter", "agent/vulnhunter"),
    ("index", "agent/index"),
]
SKIP_PARTS = {"__pycache__", ".pytest_cache"}
TEXT_SUFFIXES = {".md", ".py", ".txt", ".json", ".jsonl", ".c", ".js", ".java", ".php", ".cmd", ".ps1", ""}


def files_for(src: Path):
    if src.is_file():
        yield src
        return
    for p in sorted(src.rglob("*")):
        if p.is_file() and not (set(p.parts) & SKIP_PARTS) and p.suffix != ".pyc":
            yield p


def main() -> None:
    out = ROOT / "rag.zip"
    count = 0
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for src_rel, dst_rel in MAPPING:
            src = ROOT / src_rel
            if not src.exists():
                raise SystemExit(f"missing {src_rel}")
            for p in files_for(src):
                arc = "rag/" + (dst_rel if src.is_file() else f"{dst_rel}/{p.relative_to(src).as_posix()}")
                data = p.read_bytes()
                if p.suffix in TEXT_SUFFIXES and p.suffix not in {".cmd", ".ps1"}:
                    data = data.replace(b"\r\n", b"\n")      # LF everywhere except Windows scripts
                elif p.suffix in {".cmd", ".ps1"}:
                    data = data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
                z.writestr(arc, data)
                count += 1
    size = out.stat().st_size
    print(f"wrote {out} ({count} files, {size / 1e6:.1f} MB)")
    if size > 50e6:
        print("WARNING: rag.zip is larger than 50 MB (GitHub warns above 50 MB)")


if __name__ == "__main__":
    main()
