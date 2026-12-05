"""Bundle the KB into a few large Markdown files for Open WebUI Knowledge upload.

Open WebUI processes uploads file by file, so 200+ small files are slow to
upload and tedious to drag-and-drop. Every section heading in the KB already
names its CWE/CVE ID, so merged files still chunk into self-contained pieces.

Usage:
    uv run python src/kb_builder/bundle_kb.py [--kb kb] [--out kb_openwebui] [--per-file 25]
"""

from __future__ import annotations

import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def cwe_num(p: Path) -> int:
    return int(p.stem.split("-")[1])


def write(out: Path, name: str, title: str, files: list[Path]) -> None:
    parts = [f"# {title}\n"]
    for p in files:
        text = p.read_text(encoding="utf-8").strip()
        # demote each document title to H2 and its sections to H3 so the bundle keeps one H1
        lines, in_code = [], False
        for ln in text.splitlines():
            if ln.lstrip().startswith("```"):
                in_code = not in_code
            if not in_code and ln.startswith(("# ", "## ")):
                lines.append("#" + ln)   # never touch '#' comments inside code fences
            else:
                lines.append(ln)
        parts.append("\n".join(lines))
    (out / name).write_text("\n\n".join(parts) + "\n", encoding="utf-8", newline="\n")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--kb", type=Path, default=ROOT / "kb")
    ap.add_argument("--out", type=Path, default=ROOT / "kb_openwebui")
    ap.add_argument("--per-file", type=int, default=22)
    args = ap.parse_args()

    args.out.mkdir(parents=True, exist_ok=True)
    for old in args.out.glob("*.md"):
        old.unlink()

    cwes = sorted((args.kb / "cwe").glob("CWE-*.md"), key=cwe_num)
    n = 0
    for i in range(0, len(cwes), args.per_file):
        group = cwes[i:i + args.per_file]
        n += 1
        name = f"cwe-{n:02d}_CWE-{cwe_num(group[0])}-to-CWE-{cwe_num(group[-1])}.md"
        write(args.out, name, f"CWE weakness cards CWE-{cwe_num(group[0])} to CWE-{cwe_num(group[-1])}", group)
    cves = sorted((args.kb / "cve").glob("CVE-*.md"))
    write(args.out, "cve-case-studies.md", "CVE case studies: known vulnerability patterns", cves)
    for p in sorted((args.kb / "lang").glob("*.md")):
        write(args.out, f"lang-{p.name}", p.read_text(encoding="utf-8").splitlines()[0].lstrip("# "), [p])
    for p in sorted((args.kb / "method").glob("*.md")):
        write(args.out, f"method-{p.name}", "Vulnerability analysis methodology", [p])
    files = sorted(args.out.glob("*.md"))
    print(f"wrote {len(files)} bundle files ({sum(f.stat().st_size for f in files) // 1024} KB) to {args.out}")


if __name__ == "__main__":
    main()
