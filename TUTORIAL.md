# VulnHunter RAG — How to implement (Ollama + RAG, fully offline)

VulnHunter finds security vulnerabilities, including previously unknown (zero-day) ones, in source code. It uses
**only local components**: a small open model served by **Ollama** and the **VulnHunter RAG knowledge base**
contained in this `rag.zip`. No commercial API and no internet connection are used at analysis time.

There are two ways to use it. Both use the same knowledge base and the same Ollama models:

| | Path A — Open WebUI (chat) | Path B — `vulnhunter` agent (multi-step, agentic) |
|---|---|---|
| How | Paste code into a chat with the "VulnHunter (RAG)" model | `vulnhunter scan <file or folder>` |
| RAG | Open WebUI Knowledge (embedded by Ollama `nomic-embed-text`) | Prebuilt hybrid index in `index/` (same Ollama embedding model) |
| Steps | 1 LLM call with retrieved context | scan → hypothesize → retrieve → analyze → verify (5 steps per candidate) |
| Needs | Ollama + Open WebUI | Ollama + Python 3.10+ (standard library only) **or** Docker |

**Part 1 (online, once)** downloads the models and installs the RAG. **Part 2 (offline)** is the test: after Part 1
you can disconnect the network; nothing is downloaded anymore.

---

## 0. What is inside `rag.zip`

```text
rag/
├── TUTORIAL.md          this file
├── kb/                  knowledge base, 207 Markdown files (one topic per file)
│   ├── cwe/             176 CWE weakness cards (MITRE CWE v5.0): description, vulnerable/fixed code, mitigations, real CVEs
│   ├── cve/             24 CVE case studies: the code pattern behind famous bugs (Heartbleed, Log4Shell, ...)
│   ├── lang/            source→sink guides for C/C++, Python, Java, PHP, JavaScript/Node, Go
│   └── method/          the audit methodology (checklist, severity rating, report format)
├── kb_openwebui/        the same knowledge base merged into 16 files (fast upload to Open WebUI Knowledge)
├── index/               prebuilt vector + keyword index for the agent (Ollama nomic-embed-text, 1503 chunks)
├── agent/               vulnhunter agent (pure Python, no packages needed) + Dockerfile + vulnhunter.cmd
├── openwebui/           setup_openwebui.py (one-command setup), system_prompt.md, rag_template.md, query_template.md
├── ollama/Modelfile     optional: the model with the system prompt baked in (`ollama create vulnhunter`)
├── examples/            vulnerable sample programs and the real outputs of the system
└── DATA_SOURCES.md      data sources, licenses and attributions
```

How the RAG was built ("RAG training", no fine-tuning): documents were collected and written (MITRE CWE XML →
CWE cards, original language guides and CVE case studies) → split into self-contained chunks at `##` headings →
embedded with **Ollama `nomic-embed-text`** (with `search_document:` / `search_query:` prefixes) → stored as a
vector index plus a BM25 keyword index; retrieval fuses both (hybrid search).

---

## Part 1 — Setup (online, do once)

All commands are for **Windows PowerShell** (Windows 10/11). Open PowerShell: Start menu → type `PowerShell` → Enter.

### 1.1 Unpack

Unzip `rag.zip`, e.g. to `C:\rag`, and go there:

```powershell
Expand-Archive -Path .\rag.zip -DestinationPath C:\ -Force
cd C:\rag
```

### 1.2 Download the models with Ollama

Ollama must be installed and running (tray icon). Then:

```powershell
ollama pull qwen3.5:4b-q4_K_M      # LLM, Qwen family, 4B parameters, Q4 quantized (3.3 GB)
ollama pull nomic-embed-text       # embedding model used by the RAG (274 MB)
ollama list                        # both must be listed
```

| Role | Model | Why |
|---|---|---|
| LLM | `qwen3.5:4b-q4_K_M` (Qwen) | best accuracy in our evaluation with zero false positives on clean code; runs on CPU |
| Embedding | `nomic-embed-text` | most accurate and fastest on CPU among 4 candidates (recall@1 0.95 on our retrieval test) |

If `ollama pull qwen3.5:4b-q4_K_M` fails with "unknown model architecture", update Ollama
(https://ollama.com/download), or use the fallback `qwen3:4b-instruct-2507-q4_K_M` (Qwen) and write that name
wherever `qwen3.5:4b-q4_K_M` appears below (`--base-model` / `--model` options).

Optional — the model with the VulnHunter system prompt built in (usable from any Ollama client):

```powershell
ollama create vulnhunter -f .\ollama\Modelfile
```

### 1.3 Path A — connect the RAG to Open WebUI

Open WebUI runs in Docker and reaches the Ollama of the host at `http://host.docker.internal:11434`. Below we assume
Open WebUI is at **http://localhost:3000** (the usual `docker run -p 3000:8080 ...`); change the URL if yours differs.

**Option A1 — one command (recommended).** Uses the Open WebUI API with an admin account. It sets the embedding
engine to Ollama, configures retrieval, creates the Knowledge base "VulnHunter KB" from `kb_openwebui/` (16 files,
about 5 minutes because every chunk is embedded by Ollama) and creates the model "VulnHunter (RAG)":

```powershell
cd C:\rag
python .\openwebui\setup_openwebui.py --url http://localhost:3000 --email ADMIN_EMAIL --password ADMIN_PASSWORD
```

Expected output:

```text
[1/3] retrieval settings: Ollama nomic-embed-text, hybrid search, Top-K 6, chunk 1600/150
[1b] background tasks: title/tags/follow-ups off; retrieval query generation: security
      uploaded 16/16 files (292s)
[2/3] knowledge 'VulnHunter KB' created with 16 files
[3/3] model preset 'VulnHunter (RAG)' created (base qwen3.5:4b-q4_K_M)
Done. In Open WebUI choose the model 'VulnHunter (RAG)' and paste code to analyze.
```

No Python on the host? Run the same script with Docker (it only talks to Open WebUI):

```powershell
docker run --rm -v "C:\rag:/rag" python:3.12-slim python /rag/openwebui/setup_openwebui.py --url http://host.docker.internal:3000 --email ADMIN_EMAIL --password ADMIN_PASSWORD
```

**Option A2 — by hand in the Open WebUI interface** (same result; menu names are from Open WebUI 0.6–0.13):

1. *Admin Panel → Settings → Documents*
   - Embedding Model Engine: **Ollama**; URL: `http://host.docker.internal:11434`; Embedding Model: **`nomic-embed-text`**
     (if the version shows *Query Prefix* / *Content Prefix*, set `search_query: ` and `search_document: `)
   - **Hybrid Search: On**; Reranking Model: **leave empty** (an empty reranker needs no download — offline safe)
   - Top K: **6**; Relevance threshold: **0**
   - Text splitter: Character, **Markdown Header Text Splitter: On**, Chunk Size **1600**, Chunk Overlap **150**
   - RAG Template: paste the content of `openwebui/rag_template.md` → **Save**
2. *Admin Panel → Settings → Interface* (these are global settings of your Open WebUI)
   - **Retrieval Query Generation: On**; Query Generation Prompt: paste the content of `openwebui/query_template.md`
     (it turns the pasted code into security search queries such as "SQL injection string concatenation Java";
     the default template is written for web search and finds less relevant knowledge)
   - **Title Generation, Tags Generation, Follow-Up Generation: Off** (each would run one more LLM call after every
     answer; on a CPU that keeps Ollama busy for about a minute) → **Save**
3. *Workspace → Knowledge → +* — name `VulnHunter KB` → upload **all 16 files of `kb_openwebui/`** (drag and drop) and wait
   until all are processed.
4. *Workspace → Models → +*
   - Name `VulnHunter (RAG)`; Base model **`qwen3.5:4b-q4_K_M`**
   - System Prompt: paste the content of `openwebui/system_prompt.md`
   - Knowledge: select **VulnHunter KB**
   - Advanced Params: **Function Calling = Legacy** (named *Default* in older versions; it makes Open WebUI search
     the knowledge for every message), Temperature **0.1**, Context Length (num_ctx) **12288**, Max Tokens
     (num_predict) **2048**, Think/Reasoning **Off**, Keep Alive **0** → **Save**

### 1.4 Path B — the agent

The agent needs nothing but Python 3.10+ (standard library) and Ollama; the index in `index/` is already built.

```powershell
cd C:\rag
.\agent\vulnhunter.cmd search "user input as printf format string"
```

You should see three knowledge-base hits (e.g. `cwe/CWE-134.md`). If Python is not installed, build the Docker image
instead (online, once): `docker build -t vulnhunter -f agent/Dockerfile .`

---

## Part 2 — Test (offline)

From here on the network can be disconnected. Analysis uses only `localhost` (Ollama, Open WebUI).

### 2.1 Path A — Open WebUI

Open Open WebUI → **New Chat** → select the model **VulnHunter (RAG)** → paste the code with a short request, e.g.
"Find the security vulnerabilities in this code:" followed by the code (one file per message works best).

The answer has two parts:
1. **Candidates reviewed** — every suspicious spot the model looked at, each marked `REAL` or `NOT REAL` with the
   check that does or does not stop the attack (this self-review step removes most false alarms of a single pass);
2. **Findings** — for each vulnerable spot: CWE, severity, line, source → sink, why the existing checks fail, root
   cause, attack scenario, similar known CVE pattern, fix and confidence, with `[n]` citations of the knowledge-base
   chunks it used (click them to see the retrieved CWE card / CVE case / language guide).

Line numbers in chat answers are counted by the model and can be off by a few lines; the quoted code line is exact.
The agent (Path B) numbers the lines itself and is exact.

### 2.2 Path B — the agent

```powershell
cd C:\rag
.\agent\vulnhunter.cmd scan .\examples\sensor_gateway.c -v                    # one file, with progress
.\agent\vulnhunter.cmd scan C:\path\to\project --out .\report                # folder -> report\report.md + report.json
.\agent\vulnhunter.cmd --cpu scan .\examples                                 # force CPU (no GPU)
```

With Docker instead of Python:

```powershell
docker run --rm -v "C:\path\to\code:/code:ro" vulnhunter scan /code
```

What the agent does for every file (fixed plan; the small model is never trusted to drive tools on its own):

1. **Scan** — detects the language and runs a pattern scanner that flags dangerous sinks (e.g. `memcpy`, `system`,
   `pickle.loads`, `executeQuery`, `include $...`, `__proto__`) and attacker-controlled sources.
2. **Hypothesize** — the LLM reads the numbered code + scanner hints and proposes up to 4 candidate
   vulnerabilities with a CWE hypothesis.
3. **Retrieve** — for each candidate: the CWE card by ID + hybrid (vector + BM25) search over CWE cards, CVE patterns
   and language guides, using both the description and the exact code line.
4. **Analyze** — the LLM judges the candidate with the retrieved knowledge and writes a structured finding
   (JSON schema): CWE, line, source/sink, root cause, attack scenario, similar CVE, severity, fix, confidence.
5. **Verify** — a skeptical second pass rejects false positives (input not attacker-controlled, or properly
   validated); duplicates and vague CWEs are merged. The report is written as Markdown and JSON.

---

## 3. Example runs

The three programs in `examples/` are small original services with a vulnerability of a famous kind: a sensor
gateway whose packet parser trusts a length field (the Heartbleed pattern), a backup-restore endpoint (archive
extraction + shell command) and an invoice preview that builds an EJS template from user input. Command and real
output (CPU only, `--cpu`, final agent version; the complete reports are `examples/output/report.md` and
`report.json`):

```text
PS C:\rag> .\agent\vulnhunter.cmd --cpu scan .\examples --out .\examples\output
examples\backup_restore.py: 2 finding(s) CWE-22@25, CWE-78@27  [210.1s]
examples\invoice_render.js: 1 finding(s) CWE-79@14  [137.6s]
examples\sensor_gateway.c: 1 finding(s) CWE-787@31  [258.3s]
report written to examples\output\report.md
```

One finding from the report, exactly as written by the system:

```markdown
### Finding 1: Heartbleed-like Buffer Overflow in Sensor Gateway
- **CWE:** CWE-787 Out-of-bounds Write (related: CWE-125)
- **Severity:** High  —  **Confidence:** High
- **Location:** `parse_frame`, line 31
- **Source → Sink:** frame (via len field) → memcpy(r.payload, frame + 3, payload_len);
- **Root cause:** The code calculates `payload_len` based on the `len` field in the untrusted frame header without
  verifying that `payload_len` fits within the fixed-size `r.payload` buffer.
- **Attack scenario:** An attacker sends a UDP packet with a valid frame length but claims a payload size larger
  than MAX_READING (256 bytes). The parser copies this oversized data into the local buffer, overwriting adjacent
  memory or causing a crash.
- **Similar known pattern:** CVE-2014-0160
- **Fix:** Validate that `payload_len` does not exceed `sizeof(r.payload)` before calling memcpy.
- _Knowledge used: CWE-787, CVE-2014-0160, CWE-805, CWE-121, c-cpp, CWE-252, CVE-2016-5195_
```

The last line lists the knowledge-base documents that were retrieved for the finding: the CWE card, the
Heartbleed case study (CVE-2014-0160) and the C/C++ guide. The recognized CVE pattern comes from the RAG, not from
the model's memory. For `invoice_render.js` the agent reported CWE-79 (XSS); the more precise class is CWE-1336
(server-side template injection), which it lists in the knowledge used. Its root cause and fix are correct. In `backup_restore.py` both bugs are
found: the archive extraction (path traversal, CWE-22) and the shell command built from the request's `label`
(command injection, CWE-78).

The same file pasted into Open WebUI (Path A) produces a "Candidates reviewed" list followed by findings in the same
format, with `[n]` links to the knowledge chunks used.

---

## 4. Measured quality and speed

All test programs were written for this project (`src/eval/` in the repository). Each re-creates the *pattern* of a
real vulnerability class in new code, so the bug is in no database, which is the same situation as a zero-day test.
Clean programs (correct code that looks similar) measure false alarms. A detection counts only if the reported CWE
is right **and** the finding points at the vulnerable line. Model `qwen3.5:4b-q4_K_M`, GPU unless noted; agent v10,
chat prompt v3b, knowledge base as shipped. The shipped agent (v10b) adds two later rules that can only add findings
on vulnerable lines: a weak random generator seen by both the model and the scanner is not re-verified, and two
different kinds of bug in one function are reported separately.

| Set (how it was used) | Files | Path B agent | Path A chat (simulated¹) |
|---|---|---|---|
| **Hold-out 5** — written and frozen before the final comparison, run once | 5 vulnerable + 2 clean | **4/5** found, false alarm on 2/2 clean | 3/5 found, false alarm on 2/2 clean |
| Hold-outs 3 + 4 — never tuned on, but used to choose between agent versions³ | 19 vulnerable + 7 clean | **14/19** found, false alarm on 2/7 clean | 10/19 found, false alarm on 5/7 clean |
| Development sets (5 sets, tuned on) | 53 vulnerable + 17 clean | 38/53 found, false alarm on 2/17 clean | exam sets: 14/17 found² |

¹ Path A was measured with `src/eval/sim_patha.py`, which sends what Open WebUI sends (system prompt, RAG template,
six retrieved knowledge chunks, same parameters) straight to Ollama; the chunks come from the agent's index, so they
can differ slightly from Open WebUI's own retrieval. A real Open WebUI session (clean install from `rag.zip`,
Open WebUI 0.13.5, an earlier knowledge-base version) found 3/6 of the realistic "exam 2" programs with no false
alarm on its clean file; the final package was installed the same way and found the bug in 1 of 2 files in a spot check.
² exam (11 vulnerable) and exam 2 (6 vulnerable) sets; 3/5 clean files with a false alarm.
³ The knowledge-base section on incomplete defences (`kb/method/methodology.md`) was written after hold-out 4 by
the same authors and describes several of its patterns in general form, so hold-out 4 is not fully independent.

What this means in practice:
- Both paths reliably find classic source-to-sink bugs in focused code: SQL/OS-command injection, unsafe
  deserialization, XXE, SSRF, path traversal, open redirect, JWT/signature bypass, prototype pollution,
  Heartbleed-style length trust, weak random tokens.
- They struggle with bugs that need several functions or long files to understand (use-after-free through a helper,
  a negative array index far from the input, missing ownership checks, an integer overflow in a size check). For
  long files, analyse one file at a time and, in the chat, paste the suspicious function together with its callers.
- False alarms are the main weakness of a 4B model: correct code that *looks* dangerous (a path check after
  `filepath.Clean`, a length check before `memcpy`) is sometimes reported. Path B verifies every finding in a second
  step and raises fewer; in Path A read the "Candidates reviewed" list and the quoted check before trusting a finding.
- The RAG is what makes the small model useful: in our model-selection benchmark the 4B models without the RAG
  usually spotted the bug but named the right CWE in only 2–3 of 7 files; with the RAG they named it in 7/7. Adding
  knowledge for the patterns it missed (escaping that does not fit the context, scheme-only URL checks, weak random
  tokens in Go) raised Path A on the realistic exam sets from 10/17 to 14/17. Retrieval finds the right document in
  the top 5 for 58/58 text questions; for raw code pasted as the query the right CWE card is in the top 5 for 13/17
  files, which is why Path A first turns the code into search queries (`openwebui/query_template.md`).

Speed per source file:

| Hardware | Path B agent | Path A chat answer |
|---|---|---|
| GPU (GTX 1660 Ti, 6 GB) | 20–70 s | 40–60 s |
| CPU only (i7-9750H, 6 cores) | 2.3–4.3 min (`examples/`, measured) | 1.5–2.5 min for 50-line files, ~7.5 min for a 330-line file (measured) |

The quality numbers above were measured on the GPU. The same model on the CPU does not give word-for-word the same
answers: on hold-out 5, Path A on the CPU found 2/5 (GPU 3/5) with a false alarm on 1/2 clean files (GPU 2/2),
61–247 s per file.

---

## 5. Rebuilding the RAG (how the knowledge is embedded with Ollama)

Everything in `index/` and `kb_openwebui/` can be regenerated from `kb/` with Ollama:

```powershell
cd C:\rag
.\agent\vulnhunter.cmd index          # chunks kb/*.md, embeds every chunk with Ollama nomic-embed-text -> index/
```

The index format is simple and portable: `index/chunks.jsonl` (one chunk per line: id, document, section, text),
`index/embeddings.f32` (float32 vectors, one row per chunk) and `index/meta.json` (model, prefixes, dimensions).
To add knowledge, add or edit a Markdown file in `kb/` (one topic per file; start every `##` section with the
CWE/CVE ID so chunks stay self-contained), rebuild the index, and upload the file to the Open WebUI Knowledge.

---

## 6. Troubleshooting

| Problem | Fix |
|---|---|
| Open WebUI cannot reach Ollama / no models listed | In Open WebUI use `http://host.docker.internal:11434`. If it still fails, make Ollama listen on all interfaces: `setx OLLAMA_HOST 0.0.0.0` in PowerShell, then quit Ollama from the tray icon and start it again. |
| Docker container started with `--network=host` | then use `http://127.0.0.1:11434` instead of `host.docker.internal` |
| Agent: `cannot reach Ollama at http://127.0.0.1:11434` | start Ollama; or point to another address: `$env:OLLAMA_HOST_URL="http://HOST:11434"` |
| Agent in Docker on Linux | add `--add-host=host.docker.internal:host-gateway` to `docker run` |
| `python` opens the Microsoft Store | use `py -3` (the launcher in `vulnhunter.cmd` does this automatically) or install Python from python.org |
| Answers do not cite VulnHunter KB | the model must be "VulnHunter (RAG)" with Knowledge attached and Function Calling = Legacy/Default |
| Slow on CPU | expected: a 4B model on CPU needs about 1.5–3 minutes per chat answer (several minutes for files of 300+ lines) and 2–4.5 minutes per file for the agent; close other heavy programs |
| Ollama's memory keeps growing (`llama-server` several GB in Task Manager) | seen with Ollama 0.40 + qwen3.5 when the model stays loaded for many requests. The agent unloads the model after every file and the Open WebUI preset sets `keep_alive` 0 (the model is unloaded after each answer, reloading takes a few seconds). If you created the model by hand, set *Advanced Params → Keep Alive* to `0`, or run `ollama stop qwen3.5:4b-q4_K_M` now and then. |
| `unknown model architecture` | update Ollama or use the fallback model `qwen3:4b-instruct-2507-q4_K_M` (see 1.2) |

---

## 7. Notes

- **Offline by design:** at runtime the code only calls Ollama (`/api/embed`, `/api/chat`) and Open WebUI on the
  local machine. No telemetry, no web search, no reranker download.
- **Scope:** the example programs in `examples/` are deliberately vulnerable and only meant to be *analyzed*; never
  deploy them. Attack scenarios in reports are described at a high level, without working exploits.
- **Licenses:** code is MIT; CWE content © MITRE under the CWE Terms of Use; see `DATA_SOURCES.md`.
