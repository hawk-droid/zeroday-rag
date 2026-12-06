# VulnHunter — Offline Agentic Zero-Day Vulnerability Detection (Ollama + RAG)

Course project for **CENG 374E – Introduction to Computer Security**, Gazi University, Fall 2026.

| | |
|---|---|
| **Group** | _Group No: TBD_ |
| **Members** | _TBD_ |
| **License** | [MIT](LICENSE) (code); third-party data under its own terms, see [DATA_SOURCES.md](DATA_SOURCES.md) |

## Deliverable

**[`rag.zip`](rag.zip)** — the RAG package. Unzip it and follow **`rag/TUTORIAL.md`** ("how to implement"): which model to
pull with Ollama, how to connect the RAG to the model (Open WebUI Knowledge + model preset, or the `vulnhunter`
agent), how the RAG is embedded with Ollama, and example runs on vulnerable code with the system's real output.

## What it is

A fully local system that reads source code and reports security vulnerabilities, including previously unknown
(zero-day) ones. No commercial API and no internet connection are used at analysis time.

- **LLM:** `qwen3.5:4b-q4_K_M` (Qwen family, 4B, Q4) served by **Ollama**, runs on CPU.
- **RAG knowledge base (`kb/`):** 176 CWE weakness cards generated from MITRE CWE v5.0, 24 CVE case studies that
  explain the *code pattern* behind famous vulnerabilities (Heartbleed, Shellshock, Log4Shell, Baron Samedit,
  Spring4Shell, Apache path traversal, …), source→sink guides for C/C++, Python, Java, PHP, JavaScript and Go, and an
  audit methodology.
- **Embedding / index:** Ollama `nomic-embed-text`, hybrid retrieval (vectors + BM25, reciprocal-rank fusion).
- **Two ways to run:** (A) Open WebUI chat with the "VulnHunter (RAG)" model and Knowledge base; (B) the agentic
  `vulnhunter` CLI: pattern scan → LLM hypotheses → targeted retrieval → analysis → adversarial verification →
  Markdown/JSON report.

## Results

Measured on original test programs that re-create real vulnerability patterns in new code (zero-day setting);
details in `rag/TUTORIAL.md` §4 and [`src/eval/`](src/eval).

| | Agent (Path B) | Open WebUI chat (Path A) |
|---|---|---|
| Blind hold-out set (12 vulnerable + 4 clean, 6 languages) | 9/12 found, 1/4 false alarms | 7/12 found, 3/4 false alarms |
| Blind realistic set (60–330-line programs) | 0/5 found | 2/5 found |
| Development sets (used for tuning) | 39/47 found, 1/16 false alarms | 22–23/30 found |
| Time per file, GPU / CPU | ~25–55 s / 2–4 min | ~15–55 s / ~2–4 min |

The system reliably finds classic source-to-sink vulnerabilities (injection, deserialization, XXE, SSRF, path
traversal, upload, JWT bypass, length-trust overflows) in focused code; bugs spread over several functions or long
files remain hard for a 4B model.

## Repository layout

| Path | Purpose |
|---|---|
| `rag.zip` | the deliverable (built by `src/kb_builder/package.py`) |
| `TUTORIAL.md` | tutorial (also inside `rag.zip`) |
| `kb/`, `kb_openwebui/`, `index/` | knowledge base, its Open WebUI bundle, prebuilt index |
| `src/kb_builder/` | scripts that regenerate the KB (`cwe_cards.py`, `cve_cases.py`, `bundle_kb.py`), the Modelfile and the package |
| `src/agent/vulnhunter/` | the agent (standard-library Python): `scanner.py`, `kb.py` (index + hybrid search), `agent.py` (pipeline), `cli.py` |
| `src/openwebui/`, `src/ollama/` | Open WebUI setup script, system prompt, RAG template; Ollama Modelfile |
| `src/eval/` | labeled evaluation cases, model/embedding/retrieval/agent benchmarks and results |
| `examples/` | vulnerable sample programs (analysis only, never run) and system outputs |

## Rebuild everything (developers)

```powershell
uv sync                                             # dev environment (Python 3.12)
uv run python src/kb_builder/cwe_cards.py           # needs data/raw/cwec_v5.0.xml from cwe.mitre.org
uv run python src/kb_builder/cve_cases.py
uv run python src/kb_builder/bundle_kb.py
uv run vulnhunter index                             # embeds kb/ with Ollama nomic-embed-text -> index/
uv run python src/eval/retrieval_eval.py            # retrieval recall@k / MRR
uv run python src/eval/eval_agent.py --cpu          # agent detection / false positives / time
uv run python src/kb_builder/package.py             # -> rag.zip
```

## License

MIT — see [LICENSE](LICENSE). CWE content © The MITRE Corporation, used under the CWE Terms of Use.
