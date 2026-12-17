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
[[ROUND2_CPU_ROWS]]

The blind sets (hold-outs 7 and 8) are kept outside the repository so that they stay blind; their answers are not
published here.
