# Offline Agentic Zero-Day Vulnerability Detection (Ollama + RAG)

Course project for **CENG 374E – Introduction to Computer Security** (Gazi University, Fall 2026).

A fully local, offline system that analyzes source code and reports previously unknown
(zero-day) security vulnerabilities, using a small open-source LLM served by **Ollama**
and a purpose-built **RAG knowledge base** (CWE cards, language source→sink guides,
CVE case studies, analysis methodology).

- **Group:** _TBD_
- **Members:** _TBD_

## Status
Work in progress. The deliverable `rag.zip` (knowledge base, prebuilt index, agent,
Open WebUI preset and `TUTORIAL.md`) will be added at release time.

## Repository layout
| Path | Purpose |
|---|---|
| `kb/` | Markdown knowledge base |
| `src/kb_builder/` | Scripts that (re)generate the knowledge base |
| `src/index/` | Embedding + hybrid index build |
| `src/agent/` | `vulnhunter` CLI agent (talks only to local Ollama) |
| `src/eval/` | Labeled evaluation cases and metrics |
| `src/openwebui/`, `src/ollama/` | Open WebUI preset, Modelfile |
| `src/docker/` | Offline CVE/KB search service (bonus) |
| `examples/` | Vulnerable sample code (analysis only, never executed) + system outputs |

## License
Code is released under the [MIT License](LICENSE). Third-party data keeps its own
terms; see `DATA_SOURCES.md`.
