# VulnHunter RAG — How to implement (Ollama + Open WebUI + RAG, fully offline)

VulnHunter finds security vulnerabilities, including previously unknown (zero-day) ones, in source code. It uses
**only local components**: a small open model (Qwen 3.5, 9B parameters) served by **Ollama**, **Open WebUI**
(running in Docker) as the chat interface, and the **VulnHunter RAG knowledge base** contained in this `rag.zip`.
No commercial API and no internet connection are needed at analysis time. It runs on a normal PC with 16 GB of RAM:
Ollama uses an NVIDIA GPU automatically if the PC has one, otherwise the CPU (slower, several minutes per answer).

How it works: you paste source code into a chat with the model **VulnHunter (RAG)**. Open WebUI turns the code into
security search queries, retrieves the most relevant knowledge-base chunks (CWE weakness cards, CVE case studies,
language source→sink guides, audit methodology) and gives them to the model together with the code. The model
reviews every suspicious spot, decides which ones are real and reports each vulnerability with CWE, line, root
cause, attack scenario, similar known CVE pattern and fix, citing the knowledge it used.

**Part 1 (online, once)** downloads the models (about 7 GB, or 10 GB with the optional smaller model) and installs
the RAG into Open WebUI (about 10 minutes of embedding on a CPU, 5 with a GPU). **Part 2 (offline)** is the test: after Part 1 the network can be disconnected; nothing is
downloaded anymore. Part 2 starts by running the setup command of Part 1 once more (30 seconds, works offline), so
that VulnHunter's retrieval settings are active even if other projects were installed in the same Open WebUI.

---

## 0. What is inside `rag.zip`

```text
rag/
├── TUTORIAL.md          this file
├── kb_openwebui/        the RAG knowledge base: 16 Markdown files, uploaded to Open WebUI Knowledge
│                        (176 MITRE CWE weakness cards, 24 CVE case studies, source→sink guides for C/C++, Python,
│                         Java, PHP, JavaScript/Node and Go, and the audit methodology)
├── openwebui/           setup_openwebui.py (one-command setup), system_prompt.md, rag_template.md, query_template.md
├── examples/            vulnerable sample programs and the real answers of the system (output/)
├── DATA_SOURCES.md      data sources, licenses and attributions
└── LICENSE              MIT
```

How the RAG was built ("RAG training", no fine-tuning): documents were collected and written (MITRE CWE XML →
CWE cards, original language guides and CVE case studies) and organised so that every `##`/`###` section is a
self-contained chunk that names its CWE/CVE ID. In Part 1 Open WebUI splits these files at the Markdown headings
(chunks of up to 1600 characters), **embeds every chunk with Ollama `nomic-embed-text`** and stores the vectors in
its own vector database. When you ask a question it uses hybrid search (vectors + BM25 keywords) over these chunks.

---

## Part 1 — Setup (online, do once)

Requirements: **Ollama** (running) and **Open WebUI in Docker** (Docker Desktop running) on a PC with **16 GB of
RAM** (the model needs about 8 GB while it answers). A GPU is not required; if there is an NVIDIA GPU, Ollama uses
it automatically. On a PC with only 8 GB of RAM use the smaller model instead (section 1.2). If Open WebUI is not
installed yet, the usual command is:

```powershell
docker run -d -p 3000:8080 --add-host=host.docker.internal:host-gateway -v open-webui:/app/backend/data --name open-webui ghcr.io/open-webui/open-webui:main
```

Below we assume Open WebUI is at **http://localhost:3000**; change the port if yours differs. All commands are for
**Windows PowerShell** (Start menu → type `PowerShell` → Enter).

### 1.1 Unpack

Go to the folder where `rag.zip` was downloaded and unzip it, e.g. to `C:\rag`:

```powershell
cd $HOME\Downloads
Expand-Archive -Path .\rag.zip -DestinationPath C:\ -Force
cd C:\rag
```

### 1.2 Download the models with Ollama

```powershell
ollama pull qwen3.5:9b             # LLM, Qwen family, 9B parameters, Q4_K_M quantized (6.6 GB)
ollama pull nomic-embed-text       # embedding model of the RAG (274 MB)
ollama pull qwen3.5:4b-q4_K_M      # optional: smaller and faster LLM (3.3 GB), see the table
ollama list                        # the models must be listed
```

| Role | Model | Why |
|---|---|---|
| LLM | `qwen3.5:9b` (Qwen) | found the most vulnerabilities in our tests: 26 of 33 hold-out bugs, against 19 of 33 for the 4B model, with fewer false alarms (section 4) |
| Embedding | `nomic-embed-text` | most accurate and fastest on CPU among 4 candidates (recall@1 0.95 on our retrieval test) |
| Optional LLM | `qwen3.5:4b-q4_K_M` (Qwen) | 2–3 times faster on a CPU and enough for a PC with 8 GB of RAM, but finds fewer vulnerabilities. If it is pulled, the setup also creates the model **VulnHunter 4B (RAG)** with the same knowledge and prompt |

**PC with 8 GB of RAM:** pull only `qwen3.5:4b-q4_K_M` and `nomic-embed-text`, and add
`--base-model qwen3.5:4b-q4_K_M` to the setup command below; **VulnHunter (RAG)** then uses the smaller model.
If `ollama pull` fails with "unknown model architecture", update Ollama (https://ollama.com/download).

### 1.3 Connect the RAG and the model to Open WebUI

**Option A — one command (recommended).** It runs the setup script in a small Python container (no Python needed on
your computer; the image `python:3.12-slim` is downloaded once). Replace `ADMIN_EMAIL` / `ADMIN_PASSWORD` with the
login of your Open WebUI **admin** account (the first account created in it):

```powershell
cd C:\rag
docker run --rm --add-host=host.docker.internal:host-gateway -v "${PWD}:/rag" python:3.12-slim python /rag/openwebui/setup_openwebui.py --url http://host.docker.internal:3000 --email ADMIN_EMAIL --password ADMIN_PASSWORD
```

(`${PWD}` is the current folder, `C:\rag`, in PowerShell; in the old `cmd` window write `%cd%` instead.
`host.docker.internal:3000` is how the container reaches your Open WebUI at `localhost:3000`. If Open WebUI runs
without a login screen (`WEBUI_AUTH=False`), use `--email admin@localhost --password admin`. With Python installed
on Windows the same script also runs directly:
`py .\openwebui\setup_openwebui.py --url http://localhost:3000 --email ADMIN_EMAIL --password ADMIN_PASSWORD`.)

What it does, only through the Open WebUI API: it checks that Open WebUI reaches Ollama and sees both models (before
changing anything), sets the embedding engine to **Ollama `nomic-embed-text`**, sets retrieval (hybrid search,
Top-K 6, Markdown-header chunking, our RAG template, a security-specific query template), creates the Knowledge
base **VulnHunter KB** from the 16 files of `kb_openwebui/` (Ollama embeds every chunk: **about 10 minutes on a
CPU**, 5 minutes with a GPU) and creates the model **VulnHunter (RAG)** (base model + system prompt + knowledge +
parameters), plus **VulnHunter 4B (RAG)** if the optional smaller model was pulled. Expected output:

```text
[0/3] Open WebUI 0.13.5 at http://host.docker.internal:3000
      Ollama at http://host.docker.internal:11434: qwen3.5:4b-q4_K_M and nomic-embed-text found
[0b] your previous Open WebUI settings were saved to openwebui/settings_before_vulnhunter.json (undo with --restore)
[1/3] retrieval settings: Ollama nomic-embed-text, hybrid search, Top-K 6, chunk 1600/150
[1b] background tasks: title/tags/follow-ups off; retrieval query generation: security
      uploading 16 files; Ollama embeds every chunk (about 5 min with a GPU, 10 min on a CPU)
      uploaded 1/16: cve-case-studies.md (36s)
      ...
      uploaded 16/16: method-methodology.md (541s)
[2/3] knowledge 'VulnHunter KB' ready with 16 files
[3/3] model preset 'VulnHunter (RAG)' created (base qwen3.5:4b-q4_K_M)
Done. In Open WebUI choose the model 'VulnHunter (RAG)' and paste code to analyze.
```

If anything stops it (network, timeout, a closed window), **run the same command again**: settings are re-applied,
files already in the knowledge base are kept and only the missing ones are uploaded. If it prints an `ERROR`, the
message says what to do; the common cases are also in section 6. The script was tested on fresh installs of Open
WebUI 0.6.43, 0.9.6 and 0.13.5, and with the Open WebUI Docker image in GitHub Actions (CPU only).

**Good to know — shared settings.** The document settings (embedding model, chunking, hybrid search, RAG template,
query template) and the background-task switches are *global* in Open WebUI, not per model. The script saves your
previous values first (`openwebui/settings_before_vulnhunter.json`); to put them back, run the same command with
`--restore` added at the end. If you set up or test **another project** in the same Open WebUI afterwards, run the
setup command again before testing VulnHunter (Part 2 starts with it): it takes about 30 seconds (nothing is
uploaded again) and makes sure the questions are embedded with the same model as the knowledge base.

**Option B — by hand in the Open WebUI interface** (same result; menu names are from Open WebUI 0.6–0.13):

1. *Admin Panel → Settings → Documents*
   - Embedding Model Engine: **Ollama**; URL: `http://host.docker.internal:11434`; Embedding Model: **`nomic-embed-text`**
     (if the version shows *Query Prefix* / *Content Prefix*, set `search_query: ` and `search_document: `)
   - **Hybrid Search: On**; Reranking Model: **leave empty** (an empty reranker needs no download — offline safe)
   - Top K: **6**; Relevance threshold: **0**
   - Text splitter: **Character** (not Token), **Markdown Header Text Splitter: On** (older versions without this
     switch: leave it), Chunk Size **1600**, Chunk Overlap **150**
   - RAG Template: paste the content of `openwebui/rag_template.md` → **Save**
2. *Admin Panel → Settings → Interface* (these are global settings of your Open WebUI)
   - **Retrieval Query Generation: On**; Query Generation Prompt: paste the content of `openwebui/query_template.md`
     (it turns the pasted code into security search queries such as "SQL injection string concatenation Java";
     the default template is written for web search and finds less relevant knowledge)
   - **Title Generation, Tags Generation, Follow-Up Generation: Off** (each would run one more LLM call after every
     answer; on a CPU that keeps Ollama busy for about a minute) → **Save**
3. *Workspace → Knowledge → +* — name `VulnHunter KB` → upload **all 16 files of `kb_openwebui/`** (drag and drop) and wait
   until all are processed.
4. *Workspace → Models → +* (for the optional smaller model, repeat this step with the name `VulnHunter 4B (RAG)`
   and the base model `qwen3.5:4b-q4_K_M`)
   - Name `VulnHunter (RAG)`; Base model **`qwen3.5:9b`**
   - System Prompt: paste the content of `openwebui/system_prompt.md`
   - Knowledge: select **VulnHunter KB**
   - Advanced Params: **Function Calling = Legacy** (named *Default* in older versions; it makes Open WebUI search
     the knowledge for every message), Temperature **0.1**, Context Length (num_ctx) **12288**, Max Tokens
     (num_predict) **2048**, Think/Reasoning **Off**, Keep Alive **0** → **Save**

---

## Part 2 — Test (offline)

From here on the network can be disconnected. Analysis uses only Ollama and Open WebUI on this computer.

**Before testing, run the setup command of section 1.3 once more** (same PowerShell command, from `C:\rag`; about
30 seconds; it works offline). It uploads nothing (it prints `16/16 files present`) and re-applies VulnHunter's
retrieval settings, which are global in Open WebUI: if other projects were installed in this Open WebUI after
VulnHunter, their embedding model and templates would otherwise be used for VulnHunter's questions too.

Open Open WebUI → **New Chat** → select the model **VulnHunter (RAG)** → paste the code into the message box with a
short request, e.g. "Find the security vulnerabilities in this code:" followed by the code.

- **One file per chat:** start a **New Chat** for every file. In the same chat the previous answers are sent again
  with every message, which makes a CPU answer slower and can push the new code out of the model's context.
- **Paste the code as text** rather than attaching the file with the paperclip: Open WebUI treats attached files as
  documents to search in (larger files are cut into chunks, so the model may not see all of the code), and VulnHunter
  was designed and tested with pasted code.

**How long it takes.** If the PC has an NVIDIA GPU, Ollama runs the model on it automatically and answers are
fast (GPU_TIMES_TBD). **On the CPU only** (measured with the GPU switched off, files of 18–54 lines, 6-core
laptop CPU Intel i7-9750H): the first words appear after **about 3 minutes** (Ollama loads the model, Open WebUI
turns the code into search queries and searches the knowledge base, the model reads code and knowledge) and the
complete answer after **4.5–7 minutes**; on a slower 4-core cloud machine (GitHub Actions) answers took 8–17
minutes. Until the first words appear Open WebUI only shows a loading indicator: please wait, do not press
*Regenerate* or send the message again (a second request waits behind the first and doubles the time). The optional
**VulnHunter 4B (RAG)** answers 2–3 times faster on a CPU, but finds fewer vulnerabilities (section 4).

The answer has two parts:
1. **Candidates reviewed** — every suspicious spot the model looked at, each marked `REAL` or `NOT REAL` with the
   check that does or does not stop the attack (this self-review step removes many false alarms);
2. **Findings** — for each real vulnerability: CWE, severity, line, source → sink, why the existing checks fail,
   root cause, attack scenario, similar known CVE pattern, fix and confidence, with `[n]` citations of the
   knowledge-base chunks it used (click them to see the retrieved CWE card / CVE case / language guide).

Line numbers are counted by the model and can be off by a few lines; the quoted code line is exact. Now and then
the model repeats a finding it already wrote (seen in about 1 of 15 answers); the first findings are the ones
that count.
For long files, paste one file at a time, or the suspicious function together with its callers.

---

## 3. Example run

The three programs in `examples/` are small original services with a vulnerability of a famous kind: a sensor
gateway whose packet parser trusts a length field (the Heartbleed pattern), a backup-restore endpoint (archive
extraction + shell command) and an invoice preview that builds an EJS template from user input. The answers below
are real and were produced **on the CPU only** (no GPU).

Fresh Open WebUI 0.13.5 set up with section 1.3, model **VulnHunter (RAG)**, each file pasted as
"Find the security vulnerabilities in this code (backup_restore.py):" followed by the code. All three answers,
unedited, are in `examples/output/openwebui_cpu_answers.md`. Results:

| File | Bug in the code | What the chat answer reported | First text / full answer |
|---|---|---|---|
| `invoice_render.js` | user greeting concatenated into the EJS template (line 13) | CWE-1336 server-side template injection at line 13 — correct | 91 s / 152 s |
| `backup_restore.py` | `tar.extractall` (line 25), `shell=True` with `label` (line 27) | CWE-22 at line 25 — correct; **missed** the command injection (it took the `du -sh ... + label` command for a constant string). An earlier run with a previous prompt found both. | 81 s / 131 s |
| `sensor_gateway.c` | `memcpy` with a length taken from the packet (line 31) | CWE-191 at `len - 4` and CWE-125 at the `memcpy` (reported as line 30): the right spot, but it calls it an over-read instead of an overflow of `r.payload` | 105 s / 245 s |

The answer for `invoice_render.js` (unedited; its inner code fence is shown as `~~~`):

```markdown
## Candidates reviewed
line 13 — User input concatenated into template string before rendering — REAL — no allow-list or sanitization
line 14 — Template engine receives attacker-controlled text — REAL — no parameterization of template source

## Findings

### Finding 1: Server-Side Template Injection (SSTI) via Input Concatenation
- **CWE:** CWE-1336
- **Severity:** Critical
- **Location:** `app.post("/invoices/:id/preview")`, line 13 — `<p>" + greeting + "</p>`
- **Source → Sink:** `req.body.greeting` (attacker-controlled) → `ejs.render(template, ...)` (sink)
- **Why existing checks fail:** The code concatenates the user-provided `greeting` directly into the template string. There is no validation to ensure `greeting` contains only safe HTML/text characters, nor is it passed as a variable to the EJS engine where it would be treated as data rather than code.
- **Root cause:** Attacker-controlled input is merged into the template source text, allowing the execution of arbitrary JavaScript within the EJS engine context.
- **Attack scenario:** An attacker sends `{"greeting": "<%= process.mainModule.require('child_process').execSync('id') %>"}`. The server constructs the template string containing this malicious code and passes it to `ejs.render`, which executes the injected JavaScript on the server.
- **Similar known pattern:** CVE-2017-5638 (Apache Struts 2 OGNL injection) / CWE-1336 SSTI patterns where input is spliced into template strings.
- **Fix:** Pass user data as variables to the template engine instead of concatenating it into the template source. Use a fixed layout with `<%= greeting %>` and pass `greeting` in the options object.

~~~javascript
// Vulnerable:
const template = LAYOUT.replace("{{GREETING}}", "<p>" + greeting + "</p>");
res.send(ejs.render(template, { id: req.params.id, total: req.body.total || 0 }));

// Fixed:
const html = ejs.render(LAYOUT, { 
  id: req.params.id, 
  total: req.body.total || 0,
  greeting: greeting // Pass as variable, EJS will output it safely
});
~~~
```

In Open WebUI each finding also has `[n]` citations: click one to see the knowledge-base chunk (CWE card, CVE case
study, language guide) it came from. The same model can give a slightly different answer to the same file on
another run or another computer; read the quoted code line and the stated check before trusting a finding.

---

## 4. Measured quality and speed

All test programs were written for this project (`src/eval/` in the repository). Each re-creates the *pattern* of a
real vulnerability class in new code, so the bug is in no database, which is the same situation as a zero-day test.
Clean programs (correct code that looks similar) measure false alarms. A detection counts only if the reported CWE
is right **and** the finding points at the vulnerable line. Model `qwen3.5:4b-q4_K_M`, the shipped prompt and
knowledge base.

| Test | Files | Result |
|---|---|---|
| **CPU only**, real Open WebUI, the 3 `examples/` (section 3) | 3 vulnerable (4 bugs) | the vulnerable spot found in all 3 files (in one with a related CWE); 3 of the 4 bugs found |
| **CPU only**, hold-out 5 ¹ ⁴ | 5 vulnerable + 2 clean | 2/5 found, false alarm on 2/2 clean |
| GPU, hold-outs 3, 4, 5 ¹ ² ⁴ | 24 vulnerable + 9 clean | **14/24** found, false alarm on 6/9 clean |
| GPU, realistic "exam" sets (tuned on) ³ | 17 vulnerable + 5 clean | 14/17 found, false alarm on 3/5 clean |

¹ Measured by sending exactly what Open WebUI sends (system prompt, RAG template, six retrieved knowledge chunks,
same parameters) to Ollama, so that many files could be run automatically. A real Open WebUI session (clean
install, an earlier version of the knowledge base and prompt) gave the same kind of results: 3/6 on the realistic
"exam 2" programs with no false alarm on its clean file.
² The test sets are small, so each number is uncertain by about ±15–20 points; the same model gives slightly
different answers on another run or another computer (CPU and GPU results are not word-for-word the same).
³ Measured with an earlier version of the prompt and parameters.
⁴ Hold-outs 3–5 were written before any tuning of the chat path and were never used to change the knowledge base,
but they were used to check the last chat variants: the one-word REAL / NOT REAL rule (14/24, shipped), an added
limit of 3 findings (14/24 with more false alarms, rejected) and Ollama's repeat penalty 1.1 (17/24 in the automatic
test, but rejected: in real Open WebUI sessions it made the model write wrong CWE numbers, e.g. "CWE-79 Path
Traversal"). No fully blind set is left for the chat path.

What this means in practice:
- It usually finds classic source-to-sink bugs in focused code: SQL/OS-command injection, unsafe deserialization,
  XXE, SSRF, path traversal, open redirect, server-side template injection, JWT/signature bypass, prototype
  pollution, Heartbleed-style length trust, weak random tokens.
- It struggles with bugs that need several functions or long files to understand (use-after-free through a helper,
  a negative array index far from the input, missing ownership checks).
- False alarms are the main weakness of a 4B model: correct code that *looks* dangerous (a path check after
  `filepath.Clean`, a length check before `memcpy`) is sometimes reported. Read the "Candidates reviewed" list and
  the quoted check before trusting a finding.
- The RAG is what makes the small model useful: in our model-selection benchmark the 4B models without the RAG
  usually spotted the bug but named the right CWE in only 2–3 of 7 files; with the RAG in 7/7. Adding knowledge
  for the patterns it missed (escaping that does not fit the context, scheme-only URL checks, weak random tokens in
  Go) raised the exam sets from 10/17 to 14/17. Raw code is a poor search query, which is why Open WebUI first turns
  the code into security search queries (`openwebui/query_template.md`).

Speed (Ollama 0.40, `qwen3.5:4b-q4_K_M`):

| Step | CPU only (i7-9750H, 6 cores) | GPU (GTX 1660 Ti) |
|---|---|---|
| Setup: embedding the knowledge base (once) | about 9.5 min | about 5 min |
| Chat answer, 20–50-line file | first words ~1.5 min, complete 2–4 min | 30–60 s |
| Chat answer, ~300-line file | up to 8 min | about 1 min |

---

## 5. How the RAG is embedded with Ollama, and how to extend it

The embedding happens in Part 1 inside Open WebUI: for every uploaded file it splits the text at the Markdown
headings into chunks (≤ 1600 characters, 150 overlap), sends each chunk to **Ollama** (`/api/embed`, model
`nomic-embed-text`, with the `search_document: ` prefix) and stores the vectors; questions are embedded the same way
with the `search_query: ` prefix. The settings are in *Admin Panel → Settings → Documents*.

To add knowledge: write a Markdown file (one topic per file; start every `##` section with the CWE/CVE ID and the
API names it is about, so each chunk is self-contained) and upload it to *Workspace → Knowledge → VulnHunter KB*;
Open WebUI embeds it with Ollama immediately. The source of the knowledge base (207 single-topic files) and the
scripts that generate it from the MITRE CWE XML are in the repository (`kb/`, `src/kb_builder/`).

---

## 6. Troubleshooting

| Problem | Fix |
|---|---|
| Open WebUI cannot reach Ollama / no models listed | In Open WebUI (*Admin Panel → Settings → Connections*) use `http://host.docker.internal:11434`. If it still fails, make Ollama listen on all interfaces: `setx OLLAMA_HOST 0.0.0.0` in PowerShell, then quit Ollama from the tray icon and start it again. |
| Setup: `does not see: qwen3.5:9b` (or `nomic-embed-text`) | run `ollama pull <that model>` on the same computer, then run the setup command again. If the list of models it sees is empty, Open WebUI cannot reach Ollama: see the row above. On a PC with 8 GB of RAM use the smaller model: `ollama pull qwen3.5:4b-q4_K_M` and add `--base-model qwen3.5:4b-q4_K_M` to the setup command. |
| Setup: `Open WebUI rejected the login` / `did not accept the login or API key` | use the email and password of the Open WebUI **admin** account, or create an API key in *Settings → Account* and pass `--token KEY` instead of `--email`/`--password`; without a login screen (`WEBUI_AUTH=False`) use `--email admin@localhost --password admin` |
| Setup: `cannot reach Open WebUI at ...` | open Open WebUI in the browser and check its port; in the Docker command keep `host.docker.internal` and change only the port (e.g. `http://host.docker.internal:8080`) |
| Setup: `Uploading ... failed` or `did not answer within ... s` | Open WebUI could not get embeddings from Ollama, or the computer was busy. Check the first row, then run the same command again; it continues where it stopped. |
| Setup: `WARNING: could not change the background task settings` | the rest of the setup is done; set the options of *Option B, step 2* by hand |
| Setup: `can't open file '/rag/openwebui/setup_openwebui.py'` (Docker cannot share the folder), or it still cannot reach Open WebUI from the helper container | run the script inside the Open WebUI container itself (it has Python): `docker cp C:\rag open-webui:/tmp/rag` then `docker exec open-webui python /tmp/rag/openwebui/setup_openwebui.py --url http://localhost:8080 --email ADMIN_EMAIL --password ADMIN_PASSWORD` (`open-webui` is the container name shown by `docker ps`) |
| Answers stop in the middle, or the same finding is written several times | the answer limit (2048 tokens) was reached, usually because the model repeated itself; the findings written before are valid. Start a New Chat to try again. |
| Answers do not use the knowledge base after another project was set up | run the setup command of section 1.3 again (about 30 s): the embedding settings are global in Open WebUI and must match the ones the knowledge base was built with |
| Open WebUI container started with `--network=host` | use `--url http://127.0.0.1:8080` with `docker run --network=host ...` for the setup, and `http://127.0.0.1:11434` as Ollama URL |
| Answers do not cite VulnHunter KB | the model must be "VulnHunter (RAG)" with Knowledge attached and Function Calling = Legacy (*Default* in older versions) |
| Slow on CPU | expected without a GPU: first words after about 3 minutes, complete answer after 4.5–7 minutes for a file of 20–50 lines on a 6-core CPU (longer files take longer); do not press Regenerate meanwhile; close other heavy programs. For faster, less complete answers pull `qwen3.5:4b-q4_K_M`, run the setup again and choose **VulnHunter 4B (RAG)** |
| Ollama's memory keeps growing (`llama-server` several GB in Task Manager) | seen with Ollama 0.40 + qwen3.5 when the model stays loaded for many requests. The preset sets `keep_alive` 0 (the model is unloaded after each answer; reloading takes a few seconds). If you created the model by hand, set *Advanced Params → Keep Alive* to `0`. |
| `unknown model architecture` | the Ollama version is too old for Qwen 3.5: update Ollama (https://ollama.com/download) and pull the model again |
| Ollama or the PC becomes very slow, `llama-server` uses most of the memory | the PC has less than 16 GB of RAM: use the smaller model (section 1.2, `--base-model qwen3.5:4b-q4_K_M`), or pull it as well and choose **VulnHunter 4B (RAG)** |

---

## 7. Notes

- **Offline by design:** at analysis time only Ollama and Open WebUI on the local machine are used. No telemetry,
  no web search, no reranker download (the reranker setting is left empty on purpose). Checked with the official
  Docker images and the containers cut off from the internet (GitHub Actions workflow `openwebui-docker`): setup,
  a restart of Open WebUI and the chat worked. The only new outgoing attempts were a few DNS lookups when Open
  WebUI's own built-in OpenAI connection tried to list models (it has no key and VulnHunter does not use it;
  offline it only logs a "Connection error" line; it can be switched off in *Admin Panel → Settings → Connections*).
- **Scope:** the example programs in `examples/` are deliberately vulnerable and only meant to be *analyzed*; never
  deploy them. Attack scenarios are described at a high level, without working exploits.
- **Licenses:** code is MIT; CWE content © MITRE under the CWE Terms of Use; see `DATA_SOURCES.md`.
