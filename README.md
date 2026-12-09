# VulnHunter RAG — Offline Zero-Day Vulnerability Detection (Ollama + Open WebUI + RAG)

[![package check](https://github.com/hawk-droid/zeroday-rag/actions/workflows/ci.yml/badge.svg)](https://github.com/hawk-droid/zeroday-rag/actions/workflows/ci.yml)
[![Open WebUI + Ollama in Docker, CPU only](https://github.com/hawk-droid/zeroday-rag/actions/workflows/openwebui-docker.yml/badge.svg)](https://github.com/hawk-droid/zeroday-rag/actions/workflows/openwebui-docker.yml)

Group project, Gazi University, Department of Computer Engineering, Fall 2026.

| | |
|---|---|
| **Group** | **12** |
| **Members** | Toprak Şahin — 23118080786 — CENG367 Scripting Languages<br>Hasan Ilgaz Dönmez — 21118080805 — CENG367 Scripting Languages<br>Okan Özkardeş — 23118080782 — CENG472 Secure Coding |
| **License** | [MIT](LICENSE) (code); third-party data under its own terms, see [DATA_SOURCES.md](DATA_SOURCES.md) |

## Deliverable

**[`rag.zip`](rag.zip)** — the RAG package. Unzip it and follow **`rag/TUTORIAL.md`** ("how to implement"; also
[here](TUTORIAL.md)): which model to pull with Ollama, how to connect the RAG and the model to Open WebUI running in
Docker (one command), how the RAG is embedded with Ollama, how to test offline (CPU or GPU), and an example run on
vulnerable code with the system's real answers.

If several projects are installed in the same Open WebUI: run the setup command once more right before testing
VulnHunter (about 30 seconds, works offline). Open WebUI's retrieval settings are global, and the command re-applies
VulnHunter's settings without uploading anything again.

## What it is

A fully local system that reads source code and reports security vulnerabilities, including previously unknown
(zero-day) ones. It runs with **Ollama** and **Open WebUI (Docker)** on a normal PC with 16 GB of RAM (on the CPU,
or on an NVIDIA GPU if there is one); no commercial API and no internet connection are used at analysis time.

- **LLM, two versions:** `qwen3.5:9b` (Qwen family, 9B parameters, Q4_K_M; "VulnHunter 9B (RAG)", finds the most)
  and `qwen3.5:4b-q4_K_M` ("VulnHunter 4B (RAG)": 2–3x faster on a CPU, enough for 8 GB of RAM, finds fewer bugs),
  served by Ollama. Each runs on an NVIDIA GPU if Ollama finds one, otherwise on the CPU, and each also comes as a
  "(CPU only)" version that never uses the GPU: choosing CPU or GPU is choosing the model in the chat.
- **RAG knowledge base:** 176 CWE weakness cards generated from MITRE CWE v5.0, 24 CVE case studies that explain
  the *code pattern* behind famous vulnerabilities (Heartbleed, Shellshock, Log4Shell, Baron Samedit, Spring4Shell,
  Apache path traversal, …), source→sink guides for C/C++, Python, Java, PHP, JavaScript and Go, and an audit
  methodology — delivered as 16 Markdown files for Open WebUI Knowledge.
- **Embedding and retrieval:** Ollama `nomic-embed-text` (with search prefixes), hybrid search (vectors + BM25),
  Top-K 6, Markdown-header chunking, and a query template that turns pasted code into security search queries.
- **Model presets "VulnHunter 9B / 4B (RAG)"** (+ "CPU only" versions): base model + system prompt + knowledge +
  parameters. The model first reviews
  every suspicious spot (REAL / NOT REAL with the check that does or does not stop the attack), then reports each
  real vulnerability with CWE, line, source → sink, root cause, attack scenario, similar CVE pattern, fix and
  citations of the knowledge used.
- **Setup:** one `docker run` command (`openwebui/setup_openwebui.py`, Python standard library only) configures
  Open WebUI through its API (it checks Ollama and the models first, can be re-run safely, and `--restore` puts
  back the previous global Open WebUI settings); a manual alternative is described step by step.
- **Tested end to end** with the official Open WebUI and Ollama Docker images on a CPU-only machine, with the
  containers cut off from the internet during the test (GitHub Actions workflow `openwebui-docker`).

## Results

Measured on original test programs that re-create real vulnerability patterns in new code (zero-day setting);
details in [TUTORIAL.md, Appendix D](TUTORIAL.md#appendix-d--measured-quality-and-speed) and [`src/eval/`](src/eval).

| Test | **VulnHunter 9B (RAG)**, `qwen3.5:9b` (default) | VulnHunter 4B (RAG), `qwen3.5:4b-q4_K_M` |
|---|---|---|
| **Blind** hold-out 7 (10 vulnerable + 4 clean; real Open WebUI; frozen before the last experiments, nothing tuned on it, run once) | **6/10** found, false alarm on 2/4 clean | 5/10 found, false alarm on 4/4 clean |
| **Blind** hold-out 6 (9 vulnerable + 4 clean; written before the run, nothing tuned on it, run once) | **6/9** found, false alarm on 1/4 clean | 5/9 found, false alarm on 4/4 clean |
| Hold-outs 3–5 (24 vulnerable + 9 clean; used to choose between chat variants, see TUTORIAL Appendix D) | **20/24** found, false alarm on 7/9 clean | 14/24 found, false alarm on 6/9 clean |
| All 9 test sets of the repository (86 vulnerable + 30 clean; real Open WebUI, two runs; not blind) | **63–68/86** found, false alarm on 13–18/30 clean | 63–64/86 found, false alarm on 25–26/30 clean |
| CPU only, real Open WebUI: the 3 example programs + 2 hold-out files | 4/5 found | 4/5 found |
| Offline Docker test (official images, internet cut off, CPU only): the 3 example programs | 3/3 found | — |
| Time per answer, CPU only (6-core laptop, files of 18–54 lines) | first words ~3 min, complete 4.6–6.8 min | first words 1.3–1.7 min, complete 2.5–6 min |
| Time per answer, NVIDIA GPU with 16 GB (desktop RTX 4060 Ti) | complete 7–56 s (median 28 s), first words 5–31 s | complete 5–34 s (median 16 s) |
| Time per answer, NVIDIA GPU (laptop GTX 1660 Ti, 6 GB) | first words ~1 min, complete 1.3–3.3 min (half of the model fits on this GPU) | 30–60 s |

A detection counts only if the **Findings** part names the right CWE and points at the vulnerable line. The system
finds classic source-to-sink vulnerabilities (injection, deserialization, XXE, SSRF, path traversal, open redirect,
template injection, XSS, JWT/signature bypass, prototype pollution, length-trust overflows, integer and signedness
bugs) in focused code. Bugs spread over several functions or long files, missing checks (e.g. an ownership check),
and false alarms on correct code that looks dangerous remain the limits of a small model.

## Repository layout

| Path | Purpose |
|---|---|
| `rag.zip` | the deliverable (built by `src/kb_builder/package.py`) |
| `TUTORIAL.md` | the tutorial (also inside `rag.zip`) |
| `kb_openwebui/` | the knowledge base as uploaded to Open WebUI (16 files) |
| `kb/` | the same knowledge as 207 single-topic source files |
| `src/kb_builder/` | scripts that generate the KB (`cwe_cards.py`, `cve_cases.py`, `bundle_kb.py`) and the package |
| `src/openwebui/` | setup script, system prompt, RAG template, query template |
| `src/eval/` | labeled test programs (vulnerable + clean), model/embedding benchmarks, Open WebUI evaluation and results |
| `examples/` | vulnerable sample programs (analysis only, never run) and the system's real answers |
| `.github/workflows/` | package check; end-to-end test with the Open WebUI and Ollama Docker images on a CPU runner |
| `tools/` | developer tools: `setup_dev_machine.ps1` prepares a Windows PC for development (Git, Python, uv, Ollama, Docker Desktop, the models); `windows_docker_e2e.py` runs the tutorial's own commands on Windows with Docker Desktop, with the test part offline |

## Rebuild the knowledge base and the package (developers)

```powershell
uv run python src/kb_builder/cwe_cards.py           # needs data/raw/cwec_v5.0.xml from cwe.mitre.org
uv run python src/kb_builder/cve_cases.py
uv run python src/kb_builder/bundle_kb.py           # kb/ -> kb_openwebui/
uv run python src/kb_builder/package.py             # -> rag.zip
uv run python src/eval/eval_openwebui.py --url http://localhost:3000 --cases src/eval/holdout5 --token-file token.txt   # real Open WebUI eval
uv run python src/eval/openwebui_cleanroom.py 0.13.5 8093 --work $env:TEMP\owui examples/sensor_gateway.c   # fresh Open WebUI (uvx) + setup + timed chat
```

## License

MIT — see [LICENSE](LICENSE). CWE content © The MITRE Corporation, used under the CWE Terms of Use.
