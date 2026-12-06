"""Generate src/ollama/Modelfile from the shared system prompt.

Usage: uv run python src/kb_builder/make_modelfile.py [--base qwen3.5:4b-q4_K_M]
"""

from __future__ import annotations

import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="qwen3.5:4b-q4_K_M")
    args = ap.parse_args()
    prompt = (ROOT / "src/openwebui/system_prompt.md").read_text(encoding="utf-8").strip()
    text = f'''# VulnHunter: base model + security-auditor system prompt + parameters.
# Create with:  ollama create vulnhunter -f Modelfile
FROM {args.base}

PARAMETER num_ctx 12288
PARAMETER temperature 0.1
PARAMETER num_predict 2048

SYSTEM """{prompt}"""
'''
    out = ROOT / "src/ollama/Modelfile"
    out.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
