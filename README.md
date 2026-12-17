# VulnHunter — offline zero-day vulnerability detection (Ollama + Open WebUI + RAG)

[![package check](https://github.com/hawk-droid/zeroday-rag/actions/workflows/ci.yml/badge.svg)](https://github.com/hawk-droid/zeroday-rag/actions/workflows/ci.yml)
[![Open WebUI + Ollama in Docker, CPU only](https://github.com/hawk-droid/zeroday-rag/actions/workflows/openwebui-docker.yml/badge.svg)](https://github.com/hawk-droid/zeroday-rag/actions/workflows/openwebui-docker.yml)

Group project, Gazi University, Department of Computer Engineering, Fall 2026.

| | |
|---|---|
| **Group** | **12** |
| **Members** | Toprak Şahin — 23118080786 — CENG367 Scripting Languages<br>Hasan Ilgaz Dönmez — 21118080805 — CENG367 Scripting Languages<br>Okan Özkardeş — 23118080782 — CENG472 Secure Coding |
| **License** | [MIT](LICENSE) (code); third-party data under its own terms, see [DATA_SOURCES.md](DATA_SOURCES.md) |

## What it does

You paste source code into a chat window, and VulnHunter tells you which security vulnerabilities it contains, on
which line, why, and how to fix them. It also finds new (zero-day) vulnerabilities that are in no database, because
it recognises the *patterns* behind known ones. Everything runs on your own computer; no internet connection and no
commercial AI service is used.

- **Ollama** runs the open AI model **Qwen 3.5 9B** (`qwen3.5:9b`).
- **Open WebUI**, running in **Docker**, is the chat window.
- **The VulnHunter knowledge base** (the RAG) gives the model expert knowledge: 176 weakness cards from MITRE CWE,
  24 case studies of famous vulnerabilities (Heartbleed, Shellshock, Log4Shell, …), guides for C/C++, Python, Java,
  PHP, JavaScript and Go, and an audit method. Ollama's `nomic-embed-text` turns it into vectors for the search.

## How to use it

1. Download **[`rag.zip`](rag.zip)** — the deliverable.
2. Unzip it and open **`rag/TUTORIAL.md`** (also [here](TUTORIAL.md)).
3. Follow its 6 steps. They take about 30 minutes the first time, mostly downloads; one command connects VulnHunter to
   Open WebUI.

Open WebUI then offers two versions of VulnHunter:

| Choose | It runs on | One answer takes |
|---|---|---|
| **VulnHunter 9B (RAG, CPU)** — the default | the processor; no graphics card needed (16 GB RAM) | about 2–10 minutes, depending on the processor |
| **VulnHunter 9B (RAG, GPU)** | an NVIDIA graphics card | under a minute |

Both use the same model, knowledge and settings. A smaller, faster 4B model can be added (TUTORIAL Appendix F), but it
gave more false alarms in our tests.

## How well it works

All test programs were written for this project, so their bugs are in no database (like a zero-day test). Clean
programs that only *look* dangerous measure false alarms. A bug counts as found only if the answer names the right
weakness type (CWE) and points at the right line. Full details: **[EXPERIMENTS.md](EXPERIMENTS.md)**.

| Test files | Vulnerabilities found | Clean files with a false alarm |
|---|---|---|
| Development sets: 116 files, used while building the system | 60–66 of 86 (three runs) | 12–13 of 30 |
| Blind sets: 36 files, kept apart while building the system | 13 of 21 | 11 of 15 |

The optional multi-step agent (TUTORIAL Appendix H) raised far fewer false alarms on the blind files (2 of 15) but also
found fewer vulnerabilities (10 of 21). Without the knowledge base the same model found fewer vulnerabilities (55 of
86 and 11 of 21); it raised more false alarms on the development files (16 of 30) and fewer on the blind files (7 of
15) (EXPERIMENTS.md, section 4).

**Why the 9B model:** it found about as many vulnerabilities as the smaller 4B model but raised false alarms in far
fewer clean development files (12–13 instead of 24 of 30; on the blind files both were high, 11 and 12 of 15). The 4B
model is only 1.5–3 times faster on a CPU, depending on the PC; it is an option in TUTORIAL Appendix F.

**What it does well:** classic bugs where attacker data reaches dangerous code: SQL and command injection, unsafe
deserialization, XXE, SSRF, path traversal, template injection, XSS, buffer overflows from trusted lengths.
**Where it struggles:** bugs spread over several functions or long files, *missing* checks (for example an ownership
check that is not there), and false alarms on correct code that looks dangerous. Always read the quoted line and the
reason before trusting a finding.

## What is in this repository

| Path | What it is |
|---|---|
| `rag.zip` | the deliverable: the tutorial, the knowledge base, the setup script, the optional agent and examples |
| `TUTORIAL.md` | the step-by-step guide (also inside `rag.zip`) |
| `EXPERIMENTS.md` | everything we measured and decided, including what did not work (also inside `rag.zip`) |
| `kb_openwebui/` | the knowledge base as uploaded to Open WebUI (16 Markdown files) |
| `kb/` | the same knowledge as 207 single-topic source files |
| `src/kb_builder/` | scripts that build the knowledge base and `rag.zip` |
| `src/openwebui/` | the setup script, system prompt, RAG template and search-query template |
| `src/eval/` | the labelled test programs (vulnerable and clean), the evaluation scripts and our answers (`results/round2/`) |
| `src/agent/`, `index/` | the optional multi-step agent (Python standard library only) and its prebuilt search index of the same knowledge |
| `examples/` | three vulnerable example programs (only to be analysed, never run) and the system's real answers |
| `.github/workflows/` | automatic checks: the package, and an end-to-end test with the official Open WebUI and Ollama Docker images on a CPU-only machine cut off from the internet |
| `tools/` | developer tools: preparing a Windows PC, and a Windows end-to-end test that runs the tutorial's own commands |

## For developers: rebuild the knowledge base and the package

```powershell
uv run python src/kb_builder/cwe_cards.py           # needs data/raw/cwec_v5.0.xml from cwe.mitre.org
uv run python src/kb_builder/cve_cases.py
uv run python src/kb_builder/bundle_kb.py           # kb/ -> kb_openwebui/
uv run python src/kb_builder/package.py             # -> rag.zip
uv run python src/eval/eval_openwebui.py --url http://localhost:3000 --token-file token.txt --model vulnhunter-rag --cases src/eval/holdout5   # measure a running Open WebUI
```

## License

MIT — see [LICENSE](LICENSE). CWE content © The MITRE Corporation, used under the CWE Terms of Use.
