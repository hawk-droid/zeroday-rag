# F1 – Model selection results (2026-12-05)

Hardware: i7-9750H, GTX 1660 Ti 6 GB, Ollama 0.40.21. CPU mode = `options.num_gpu = 0`.
Eval: 9 original cases in `cases/` (7 vulnerable: C stack overflow, C format string,
Python command injection, Python pickle, Java SQLi, PHP file inclusion, JS prototype pollution;
2 clean). `temperature=0`, `num_ctx=4096`, `think=false`, JSON schema output, `num_predict=512`.
"RAG" = top-3 docs from a 20-doc stand-in CWE corpus retrieved with nomic-embed-text.

## LLMs

| Model (Q4_K_M) | Mode | Detected | CWE ok | Line ok (±2) | False pos. | GPU s/file | CPU s/file | CPU prompt / gen tok/s |
|---|---|---|---|---|---|---|---|---|
| qwen3:4b-instruct-2507 | no RAG | 7/7 | 2/7 | 5/7 | 1/2 (GPU) 2/2 (CPU) | 2.9 | 16.3 | 81 / 10.6 |
| qwen3.5:4b | no RAG | 7/7 | 3/7 | 5/7 | 0/2 | 3.1 | 16.1 | 60 / 9.7 |
| qwen2.5-coder:7b | no RAG | 6/7 | 3/7 | 5/7 | 1/2 | 5.3 | 19.9 | 50 / 6.7 |
| qwen3:4b-instruct-2507 | RAG | 7/7 | **7/7** | 5/7 | 1/2 | 3.1 | 23.3 | 74 / 9.9 |
| **qwen3.5:4b** | **RAG** | **7/7** | **7/7** | **6/7** | **0/2** | 3.6 | 19.7 | 58 / 9.5 |
| qwen2.5-coder:7b | RAG | 7/7 | **7/7** | 5/7 | 1/2 | 5.9 | – | – |

## Embeddings (20-doc stand-in corpus, 7 code queries + 12 text queries)

| Model | Prefixes | recall@1 | recall@3 | MRR | CPU ms/query |
|---|---|---|---|---|---|
| **nomic-embed-text** (274 MB) | `search_query:` / `search_document:` | **0.95** | **1.00** | **0.974** | **75** |
| nomic-embed-text | none | 0.79 | 1.00 | 0.895 | – |
| embeddinggemma (621 MB) | task/title prompts | 0.89 | 1.00 | 0.939 | 89 |
| qwen3-embedding:0.6b (639 MB) | instruction | 0.84 | 0.95–1.00 | 0.91 | 358 |
| bge-m3 (1.2 GB) | none | 0.79 | 0.95 | 0.868 | 185 |

## Takeaways
- Without RAG, small models usually *find* the bug but name the wrong CWE; with RAG all reach 7/7.
- qwen3.5:4b gives the best accuracy and zero false positives; ~20 s/file on CPU.
- nomic-embed-text is the most accurate and the fastest on CPU; prefixes matter (+16 pts recall@1).
- Small models can loop forever in JSON mode: always set `num_predict`.
- Caveat: tiny eval set and an easy corpus; re-validate on the real KB in F2/F4.
