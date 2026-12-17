# Round-2 answers (December 17, 2026)

Every answer of the round-2 runs on the development sets, exactly as stored by `src/eval/eval_openwebui.py` (Open WebUI
chat API, message as in TUTORIAL Step 5) or, for the agent, by its evaluation script (the agent's findings written as a
Markdown "Findings" part, so that the same scoring applies). EXPERIMENTS.md explains every configuration.

Score a folder with the strict rule of EXPERIMENTS.md, section 1:

```powershell
uv run --no-project python src/eval/score_strict.py src/eval/results/round2/S9
```

| Folder | Configuration |
|---|---|
| `S9` | Open WebUI + 9B + RAG, as delivered (seed 42) |
| `A9a`, `A9b` | the same without the seed, two runs |
| `A4` | Open WebUI + 4B + RAG |
| `N9` | Open WebUI + 9B without the knowledge base |
| `F1` | Open WebUI + 9B + RAG with the F1 prompt (not adopted) |
| `G9`, `G4` | the multi-step agent with the 9B and the 4B model |
| `cpu` | CPU-only timing runs on the desktop (Intel i5-11400F) with five public files: the three `examples/` and `src/eval/exam/inventory.go`, `src/eval/exam/CustomerDao.java`. `cA9`: VulnHunter 9B (RAG, CPU); `cA9r`: the same question about `sensor_gateway.c` once more (identical answer); `cA4`: VulnHunter 4B (RAG, CPU); `cG9`, `cG4`: the agent with `--cpu`. The chat answers also record the time to the first words and the `ollama ps` samples taken while they were written; the agent's record the time of each of its steps. The files come from two folders, so `score_strict.py` does not score this folder; EXPERIMENTS.md, sections 5 and 8, gives the results. |

The blind sets (hold-outs 7 and 8) are kept outside the repository so that they stay blind; their answers are not
published here.
