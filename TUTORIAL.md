# VulnHunter RAG — How to implement (Ollama + Open WebUI + RAG, fully offline)

VulnHunter finds security vulnerabilities, including previously unknown (zero-day) ones, in source code. It uses
**only local components**: a small open model (Qwen 3.5, in two sizes: 9B and 4B parameters) served by **Ollama**,
**Open WebUI** (running in Docker) as the chat interface, and the **VulnHunter RAG knowledge base** contained in this
`rag.zip`. No commercial API and no internet connection are needed at analysis time. It runs on a normal PC with
16 GB of RAM (8 GB with the 4B model): Ollama uses an NVIDIA GPU automatically if the PC has one, otherwise the CPU
(slower, several minutes per answer); each model also comes as a "CPU only" version that never uses the GPU
(section 1.4).

How it works: you paste source code into a chat with the model **VulnHunter 9B (RAG)** (or one of the other
VulnHunter models, section 1.4). Open WebUI turns the code into
security search queries, retrieves the most relevant knowledge-base chunks (CWE weakness cards, CVE case studies,
language source→sink guides, audit methodology) and gives them to the model together with the code. The model
reviews every suspicious spot, decides which ones are real and reports each vulnerability with CWE, line, root
cause, attack scenario, similar known CVE pattern and fix, citing the knowledge it used.

**Part 1 (online, once)** downloads the models (about 10 GB) and installs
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
RAM** (the 9B model needs about 8 GB while it answers, the 4B model about 5 GB). A GPU is not required; if there is
an NVIDIA GPU, Ollama uses it automatically. On a PC with only 8 GB of RAM use only the 4B model (section 1.2). If
Open WebUI is not installed yet, the usual command is:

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
ollama pull qwen3.5:4b-q4_K_M      # LLM, Qwen family, 4B parameters, Q4_K_M quantized (3.3 GB)
ollama pull nomic-embed-text       # embedding model of the RAG (274 MB)
ollama list                        # the models must be listed
```

| Role | Model | Why |
|---|---|---|
| LLM of **VulnHunter 9B** | `qwen3.5:9b` (Qwen) | found the most vulnerabilities in our tests: 26 of 33 hold-out bugs, against 19 of 33 for the 4B model, with fewer false alarms (section 4) |
| LLM of **VulnHunter 4B** | `qwen3.5:4b-q4_K_M` (Qwen) | 2–3 times faster on a CPU and enough for a PC with 8 GB of RAM, but finds fewer vulnerabilities |
| Embedding | `nomic-embed-text` | most accurate and fastest on CPU among 4 candidates (recall@1 0.95 on our retrieval test) |

**PC with 8 GB of RAM:** skip `qwen3.5:9b`; the setup then creates only the 4B models.
If `ollama pull` fails with "unknown model architecture", update Ollama (https://ollama.com/download).

### 1.3 Connect the RAG and the model to Open WebUI

**Option A — one command (recommended).** It runs the setup script in a small Python container (no Python needed on
your computer; the image `python:3.12-slim` is downloaded once). Replace `ADMIN_EMAIL` / `ADMIN_PASSWORD` with the
login of your Open WebUI **admin** account (the first account created in it) and keep the single quotes around them:
then PowerShell passes a password with characters such as `$`, `&` or `#` unchanged.

```powershell
cd C:\rag
docker run --rm --add-host=host.docker.internal:host-gateway -v "${PWD}:/rag" python:3.12-slim python /rag/openwebui/setup_openwebui.py --url http://host.docker.internal:3000 --email 'ADMIN_EMAIL' --password 'ADMIN_PASSWORD'
```

(`${PWD}` is the current folder, `C:\rag`, in PowerShell; in the old `cmd` window write `%cd%` instead and double
quotes `"` instead of the single quotes.
`host.docker.internal:3000` is how the container reaches your Open WebUI at `localhost:3000`. If Open WebUI runs
without a login screen (`WEBUI_AUTH=False`), use `--email admin@localhost --password admin`. With Python installed
on Windows the same script also runs directly:
`py .\openwebui\setup_openwebui.py --url http://localhost:3000 --email 'ADMIN_EMAIL' --password 'ADMIN_PASSWORD'`.)

What it does, only through the Open WebUI API: it checks that Open WebUI reaches Ollama and sees the models (before
changing anything), sets the embedding engine to **Ollama `nomic-embed-text`**, sets retrieval (hybrid search,
Top-K 6, Markdown-header chunking, our RAG template, a security-specific query template), creates the Knowledge
base **VulnHunter KB** from the 16 files of `kb_openwebui/` (Ollama embeds every chunk: **about 10 minutes on a
CPU**, 0.5–5 minutes with a GPU) and creates the four VulnHunter models of section 1.4 (base model + system prompt +
knowledge + parameters). Expected output:

```text
[0/3] Open WebUI 0.14.0 at http://host.docker.internal:3000
      Ollama at http://host.docker.internal:11434: qwen3.5:9b, qwen3.5:4b-q4_K_M and nomic-embed-text found
[0b] your previous Open WebUI settings were saved to openwebui/settings_before_vulnhunter.json (undo with --restore)
[1/3] retrieval settings: Ollama nomic-embed-text, hybrid search, Top-K 6, chunk 1600/150
[1b] background tasks: title/tags/follow-ups off; retrieval query generation: security
      uploading 16 files; Ollama embeds every chunk (about 5 min with a GPU, 10 min on a CPU)
      uploaded 1/16: cve-case-studies.md (46s)
      ...
      uploaded 16/16: method-methodology.md (666s)
[2/3] knowledge 'VulnHunter KB' ready with 16 files
[3/3] model preset 'VulnHunter 9B (RAG)' created (base qwen3.5:9b)
[3/3] model preset 'VulnHunter 9B (RAG, CPU only)' created (base qwen3.5:9b, CPU only: num_gpu 0)
[3b] model preset 'VulnHunter 4B (RAG)' created (base qwen3.5:4b-q4_K_M)
[3b] model preset 'VulnHunter 4B (RAG, CPU only)' created (base qwen3.5:4b-q4_K_M, CPU only: num_gpu 0)
Done. In Open WebUI choose the model 'VulnHunter 9B (RAG)' (or 'VulnHunter 4B (RAG)': faster on a CPU, finds fewer vulnerabilities); the '(CPU only)' versions never use the GPU. Paste code to analyze.
```

(Without `qwen3.5:9b`, e.g. on a PC with 8 GB of RAM, only the 4B lines appear. The upload times are from the Docker
test on a 4-core cloud machine without a GPU, section 7.) If Open WebUI is open in the browser, reload the page (F5)
so that the model list shows the VulnHunter models.

If anything stops it (network, timeout, a closed window), **run the same command again**: settings are re-applied,
files already in the knowledge base are kept and only the missing ones are uploaded. If it prints an `ERROR`, the
message says what to do; the common cases are also in section 6. The script was tested on fresh installs of Open
WebUI 0.6.43, 0.9.6, 0.13.5 and 0.14.0, with the Open WebUI Docker image in GitHub Actions (CPU only) and on
Windows 11 with Docker Desktop (offline part included).

**Good to know — shared settings.** The document settings (embedding model, chunking, hybrid search, RAG template,
query template) and the background-task switches are *global* in Open WebUI, not per model. The script saves your
previous values first (`openwebui/settings_before_vulnhunter.json`); to put them back, run the same command with
`--restore` added at the end. If you set up or test **another project** in the same Open WebUI afterwards, run the
setup command again before testing VulnHunter (Part 2 starts with it): it takes about 30 seconds (nothing is
uploaded again) and makes sure the questions are embedded with the same model as the knowledge base.

**Option B — by hand in the Open WebUI interface** (same result; menu names are from Open WebUI 0.6–0.14):

1. *Admin Panel → Settings → Documents*
   - Embedding Model Engine: **Ollama**; URL: `http://host.docker.internal:11434`; Embedding Model: **`nomic-embed-text`**
     (if the version shows *Query Prefix* / *Content Prefix*, set `search_query: ` and `search_document: `)
   - **Hybrid Search: On**; Reranking Model: **leave empty** (an empty reranker needs no download — offline safe)
   - Top K: **6**; Relevance threshold: **0**
   - Text splitter: **Character** (not Token), **Markdown Header Text Splitter: On** (older versions without this
     switch: leave it), Chunk Size **1600**, Chunk Overlap **150**
   - RAG Template: paste the content of `openwebui/rag_template.md` → **Save**
2. *Admin Panel → Settings → Interface* (Open WebUI 0.14 and newer: *System Model*; these are global settings of
   your Open WebUI)
   - **Retrieval Query Generation: On**; Query Generation Prompt: paste the content of `openwebui/query_template.md`
     (it turns the pasted code into security search queries such as "SQL injection string concatenation Java";
     the default template is written for web search and finds less relevant knowledge)
   - **Title Generation, Tags Generation, Follow-Up Generation: Off** (each would run one more LLM call after every
     answer; on a CPU that keeps Ollama busy for about a minute) → **Save**
3. *Workspace → Knowledge → +* — name `VulnHunter KB` → upload **all 16 files of `kb_openwebui/`** (drag and drop) and wait
   until all are processed.
4. *Workspace → Models → +*
   - Name `VulnHunter 9B (RAG)`; Base model **`qwen3.5:9b`**
   - System Prompt: paste the content of `openwebui/system_prompt.md`
   - Knowledge: select **VulnHunter KB**
   - Advanced Params: **Function Calling = Legacy** (named *Default* in older versions; it makes Open WebUI search
     the knowledge for every message), Temperature **0.1**, Context Length (num_ctx) **12288**, Max Tokens
     (num_predict) **2048**, Think/Reasoning **Off**, Keep Alive **0** → **Save**
   - Repeat for `VulnHunter 4B (RAG)` with the base model `qwen3.5:4b-q4_K_M`. For the "CPU only" versions
     (`VulnHunter 9B (RAG, CPU only)`, `VulnHunter 4B (RAG, CPU only)`) also set *Advanced Params → num_gpu* to **0**.

### 1.4 Choose the model: 9B or 4B, GPU or CPU

The setup creates four models in Open WebUI. They share the knowledge base, the prompt and the settings; to switch,
choose another model in the model list at the top of a chat (no command, no restart):

| Model in Open WebUI | Ollama model | Runs on | Use it for |
|---|---|---|---|
| **VulnHunter 9B (RAG)** | `qwen3.5:9b` | the NVIDIA GPU if Ollama finds one, otherwise the CPU | the best results (default) |
| VulnHunter 9B (RAG, CPU only) | `qwen3.5:9b` | always the CPU | the 9B model on the CPU, also on a PC with a GPU |
| VulnHunter 4B (RAG) | `qwen3.5:4b-q4_K_M` | the NVIDIA GPU if Ollama finds one, otherwise the CPU | faster answers on a CPU; PCs with 8 GB of RAM |
| VulnHunter 4B (RAG, CPU only) | `qwen3.5:4b-q4_K_M` | always the CPU | the 4B model on the CPU, also on a PC with a GPU |

The "CPU only" models set the Ollama option `num_gpu` to 0 (no layer of the model on the GPU); everything else is
the same (checked with Open WebUI 0.6.43, 0.13.5 and 0.14.0: 0% of the model on the GPU). To see where a model runs, type `ollama ps` in PowerShell while it answers: the PROCESSOR column shows
`100% GPU`, `100% CPU`, or a split such as `46%/54% CPU/GPU` when the GPU memory is too small for the whole model.
(The small embedding model `nomic-embed-text` may be listed on the GPU: it only turns the question into a vector.)
Answer times of each model are in section 4.

---

## Part 2 — Test (offline)

From here on the network can be disconnected. Analysis uses only Ollama and Open WebUI on this computer.

**Before testing, run the setup command of section 1.3 once more** (same PowerShell command, from `C:\rag`; about
30 seconds; it works offline). It uploads nothing (it prints `16/16 files present`) and re-applies VulnHunter's
retrieval settings, which are global in Open WebUI: if other projects were installed in this Open WebUI after
VulnHunter, their embedding model and templates would otherwise be used for VulnHunter's questions too.

Open Open WebUI → **New Chat** → select the model **VulnHunter 9B (RAG)** (or another model of section 1.4) → paste
the code into the message box with a short request, e.g. "Find the security vulnerabilities in this code:" followed
by the code.

- **One file per chat:** start a **New Chat** for every file. In the same chat the previous answers are sent again
  with every message, which makes a CPU answer slower and can push the new code out of the model's context.
- **Paste the code as text** rather than attaching the file with the paperclip: Open WebUI treats attached files as
  documents to search in (larger files are cut into chunks, so the model may not see all of the code), and VulnHunter
  was designed and tested with pasted code.

**How long it takes.** If the PC has an NVIDIA GPU, Ollama runs the model on it automatically and answers are
faster: on a laptop GTX 1660 Ti with 6 GB, which holds only about half of the model, the first words appeared after
about 1 minute and the complete answer after 1.3–3.3 minutes; a GPU with more memory (the model needs about 6.5 GB)
runs the whole model and answers sooner: on a desktop RTX 4060 Ti with 16 GB (Windows 11, Docker Desktop) the first
words appeared after 5–31 seconds and the complete answer after 21–45 seconds. **On the CPU only** (measured with the GPU switched off, files of 18–54 lines, 6-core
laptop CPU Intel i7-9750H): the first words appear after **about 3 minutes** (Ollama loads the model, Open WebUI
turns the code into search queries and searches the knowledge base, the model reads code and knowledge) and the
complete answer after **4.5–7 minutes**; on a slower 4-core cloud machine (GitHub Actions) answers took 5–17
minutes. Until the first words appear Open WebUI only shows a loading indicator: please wait, do not press
*Regenerate* or send the message again (a second request waits behind the first and doubles the time).
**VulnHunter 4B (RAG)** answers 2–3 times faster on a CPU, but finds fewer vulnerabilities (section 4). To see the
CPU-only behaviour on a PC with a GPU, choose a "(CPU only)" model (section 1.4).

The answer has two parts:
1. **Candidates reviewed** — every suspicious spot the model looked at, each marked `REAL` or `NOT REAL` with the
   check that does or does not stop the attack (this self-review step removes many false alarms);
2. **Findings** — for each real vulnerability: CWE, severity, line, source → sink, why the existing checks fail,
   root cause, attack scenario, similar known CVE pattern, fix and confidence, with `[n]` citations of the
   knowledge-base chunks it used (click them to see the retrieved CWE card / CVE case / language guide).

Line numbers are counted by the model and can be off by a few lines; the quoted code line is exact. Now and then
the model keeps reasoning in the "Candidates reviewed" part ("Wait, ...") or repeats a finding until the answer
limit is reached. If an answer ends without a **Findings** part (about 1 in 10 answers in our tests), start a
New Chat and ask again; if a finding is repeated, the first one is the one that counts.
For long files, paste one file at a time, or the suspicious function together with its callers.

---

## 3. Example run

The three programs in `examples/` are small original services with a vulnerability of a famous kind: a sensor
gateway whose packet parser trusts a length field (the Heartbleed pattern), a backup-restore endpoint (archive
extraction + shell command) and an invoice preview that builds an EJS template from user input. The answers below
are real and were produced **on the CPU only** (no GPU).

Fresh Open WebUI 0.13.5 set up with section 1.3, model **VulnHunter 9B (RAG)** (`qwen3.5:9b`), Ollama on the CPU
of a 6-core laptop (Intel i7-9750H; the GPU was switched off in Ollama, which is what the "CPU only" models do), each
file pasted as "Find the security vulnerabilities in this code (backup_restore.py):" followed by the code. (A later
fresh install from this `rag.zip` found the same bugs on the laptop GPU.)
All three answers, unedited, are in `examples/output/openwebui_cpu_answers.md`. Results:

| File | Bug in the code | What the chat answer reported | First text / full answer |
|---|---|---|---|
| `invoice_render.js` | user greeting concatenated into the EJS template (line 13) | CWE-1336 server-side template injection, quoting the right line (numbered 9 in the answer) — correct | 171 s / 276 s |
| `backup_restore.py` | `tar.extractall` (line 25), `shell=True` with `label` (line 27) | CWE-22 path traversal at `tar.extractall` and CWE-77 command injection through `label` (numbered 24 and 26) — both correct | 148 s / 321 s |
| `sensor_gateway.c` | `memcpy` with a length taken from the packet (line 31) | the overflow of `r.payload` at the `memcpy` (CWE-190 / CWE-122, numbered 30) and the underflow of `len - 4` when `len` is below 4 (CWE-191 / CWE-787) — correct; the exact CWE for the overflow of a local variable is CWE-121 (*stack*-based) | 181 s / 408 s |

In the Docker test of the package (official Open WebUI and Ollama images, cut off from the internet, a 4-core cloud
machine without a GPU, section 7) the same bugs were found again: CWE-121 at the `memcpy`, CWE-22 + CWE-78,
CWE-1336; 5–6 minutes per answer.

The answer for `backup_restore.py` (unedited; its inner code fences are shown as `~~~`):

```markdown
## Candidates reviewed
line 24 — file path traversal via tarfile.extractall without validation — REAL — no check on member paths or symlink resolution before extraction
line 26 — command injection in subprocess.check_output with shell=True and untrusted label — REAL — label is concatenated into a shell command without sanitization or allow-listing

## Findings

### Finding 1: Path Traversal via Tar Extraction
- **CWE:** CWE-22 (Path Traversal)
- **Severity:** Critical
- **Location:** `restore`, line 24 — `tar.extractall(SITE_ROOT)`
- **Source → Sink:** Attacker-controlled archive contents (member names inside `.tar.gz`) → `tarfile.extractall` writes files to disk.
- **Why existing checks fail:** No validation of member paths; no check for `..`, absolute paths, or symlinks pointing outside `SITE_ROOT`. The code relies on the default behavior of `extractall`, which in older Python versions (and even some configurations in newer ones if filters aren't used) does not prevent writing outside the target directory.
- **Root cause:** Direct use of `tarfile.extractall()` without applying extraction filters or validating each member's destination path against the intended root (`SITE_ROOT`).
- **Attack scenario:** An attacker uploads a `.tar.gz` archive containing a file named `../../etc/passwd` or a symlink to `/etc/shadow`. Upon restoration, these files are written outside `/var/www/site`, potentially exposing sensitive system files or allowing privilege escalation.
- **Similar known pattern:** CVE-2007-4559 (Python tarfile path traversal)
- **Fix:** Use `tarfile.extractall()` with the `filter="data"` argument available in Python 3.12+, which validates paths and rejects symlinks/absolute paths. Alternatively, manually validate each member's path before extraction:
~~~python
import tarfile

with tarfile.open(archive) as tar:
    for member in tar.getmembers():
        dest = os.path.normpath(os.path.join(SITE_ROOT, member.name))
        if not dest.startswith(os.path.normpath(SITE_ROOT)):
            raise ValueError(f"Path traversal attempt detected: {member.name}")
    tar.extractall(path=SITE_ROOT)
~~~

### Finding 2: Command Injection via Shell Execution
- **CWE:** CWE-77 (Command Injection)
- **Severity:** Critical
- **Location:** `restore`, line 26 — `subprocess.check_output("du -sh " + SITE_ROOT + " && echo restored " + label, shell=True)`
- **Source → Sink:** Attacker-controlled `label` parameter from `request.form.get("label", "manual")` → concatenated into a shell command executed via `subprocess.check_output(..., shell=True)`.
- **Why existing checks fail:** The `label` value is directly interpolated into a shell command string without any sanitization, escaping, or allow-listing. Even though there's a default value `"manual"`, an attacker can override it with malicious input (e.g., `'; rm -rf /'`).
- **Root cause:** Use of `shell=True` combined with untrusted user input (`label`) in a command string, enabling arbitrary command execution.
- **Attack scenario:** An attacker submits a request with `label=; cat /etc/passwd`. The resulting command becomes `du -sh /var/www/site && echo restored ; cat /etc/passwd`, which executes the injected command and leaks sensitive data.
- **Similar known pattern:** Common command injection vulnerabilities in shell scripts or Python subprocess calls (e.g., similar to CVE-2019-14287 patterns where user input is passed to `shell=True`).
- **Fix:** Avoid `shell=True` entirely. Use a list of arguments for `subprocess.run()` or `check_output()`:
~~~python
import subprocess

# Safe version using list args (no shell)
result = subprocess.check_output(["du", "-sh", SITE_ROOT])
output = f"restored {label}"
size = result.decode().strip() + output
~~~
```

Under each answer Open WebUI lists the knowledge-base chunks that were retrieved for it (CWE card, CVE case study,
language guide); findings often cite them as `[n]`. The same model can give a slightly different answer to the same
file on another run or another computer; read the quoted code line and the stated check before trusting a finding.

---

## 4. Measured quality and speed

All test programs were written for this project (`src/eval/` in the repository). Each re-creates the *pattern* of a
real vulnerability class in new code, so the bug is in no database, which is the same situation as a zero-day test.
Clean programs (correct code that looks similar) measure false alarms. A detection counts only if the **Findings**
part of the answer names the right CWE **and** points at the vulnerable line (a CWE that appears only in the
"Candidates reviewed" part does not count). Shipped knowledge base, prompt and templates.

| Test | Files | `qwen3.5:9b` — **VulnHunter 9B (RAG)** | `qwen3.5:4b-q4_K_M` — VulnHunter 4B (RAG) |
|---|---|---|---|
| **Blind** hold-out 6 ¹ ² | 9 vulnerable + 4 clean | **6/9** found, false alarm on 1/4 clean | 5/9 found, false alarm on 4/4 clean |
| Hold-outs 3, 4, 5 ¹ ³ | 24 vulnerable + 9 clean | **20/24** found, false alarm on 7/9 clean | 14/24 found, false alarm on 6/9 clean |
| **CPU only**, real Open WebUI: the 3 `examples/` + 2 hold-out files ⁴ | 5 vulnerable | 4/5 found (6-core laptop; also 4/5 on a 4-core cloud machine) | 4/5 found (4-core cloud machine) |

¹ Measured by sending exactly what Open WebUI sends (system prompt, RAG template, six retrieved knowledge chunks,
same parameters) to Ollama, so that many files could be run automatically.
² Hold-out 6 was written and committed before it was run, nothing was tuned on it, and each model ran on it once.
The 9B model found the missing ownership check (IDOR), the reflected XSS, SSRF, XXE, tar path traversal and the
signed-length overflow; it missed the weak `Math.random()` reset token (its answer ran out of length while it
reasoned), the webhook signature that is checked only when the header is present, and named the Heartbleed-style
over-read in one C file with an overflow CWE.
³ Hold-outs 3–5 were written before any tuning of the chat path and were never used to change the knowledge base, but
they were used to choose between chat variants (prompt wording, a 3-finding limit, Ollama's repeat penalty, a prompt
line against "thinking aloud" for the 9B model — all rejected), so they are not blind.
⁴ `invoices.py` (a PDF download that checks the login but not the owner of the invoice) was missed by both models.
In a second run of the offline Docker test (section 7) the 9B model found the bugs of all three `examples/` again,
and on the laptop GPU (fresh install from this `rag.zip`) it found 4/5 of these files again.
Together, hold-outs 3–6: the 9B model found **26 of 33** vulnerabilities with false alarms on 8 of 13 clean files;
the 4B model 19 of 33 with 10 of 13. The test sets are small, so each number is uncertain by about ±15 points; the
same model gives slightly different answers on another run or another computer.

What this means in practice:
- It usually finds classic source-to-sink bugs in focused code: SQL/OS-command injection, unsafe deserialization,
  XXE, SSRF, path traversal, open redirect, server-side template injection, XSS, JWT/signature bypass, prototype
  pollution, Heartbleed-style length trust, integer and signedness bugs before `memcpy`.
- It struggles with bugs that need several functions or long files to understand, and with *missing* logic (an
  ownership check that is not there, a signature that is checked only sometimes).
- False alarms remain the main weakness: correct code that *looks* dangerous (a redirect target from a fixed list,
  a length check before `memcpy`) is sometimes reported — much less often with the 9B model than with the 4B model.
  Read the "Candidates reviewed" list and the quoted check before trusting a finding.
- Sometimes the model "thinks aloud" in the Candidates part ("Wait, ...") until the answer limit is reached, and
  writes no Findings (about 1 in 10 answers in our tests); start a New Chat and ask again.
- The RAG is what makes a small model useful: in our model-selection benchmark the 4B models without the RAG usually
  spotted the bug but named the right CWE in only 2–3 of 7 files; with the RAG in 7/7. Adding knowledge for the
  patterns it missed (escaping that does not fit the context, scheme-only URL checks, weak random tokens in Go)
  raised the exam sets from 10/17 to 14/17. Raw code is a poor search query, which is why Open WebUI first turns the
  code into security search queries (`openwebui/query_template.md`).

Speed (Ollama 0.40, files of 18–54 lines):

| Step | NVIDIA GPU, 16 GB (desktop RTX 4060 Ti) | NVIDIA GPU (laptop GTX 1660 Ti, 6 GB) | CPU only: 6-core laptop (i7-9750H) | CPU only: 4-core cloud machine |
|---|---|---|---|---|
| Setup: embedding the knowledge base (once) | 0.5–2 min | about 5 min | about 9.5 min | 10–11 min |
| Answer of **VulnHunter 9B (RAG)** | first words 5–31 s, complete 21–45 s (all of the model on the GPU; 12 answers) | first words ~1 min, complete 1.3–3.3 min (about half of the model on the GPU: 6 GB is too small for all of it) | first words ~3 min, complete 4.6–6.8 min | complete 4.9–16.8 min (three runs) |
| Answer of VulnHunter 4B (RAG) | complete 36 s (one answer; no faster than the 9B on such a GPU) | 30–60 s | first words ~1.5 min, complete 2–4 min | complete 1.8–5.2 min |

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
| Setup: `does not see: ...` (a model name) | run `ollama pull <that model>` on the same computer, then run the setup command again. If the list of models it sees is empty, Open WebUI cannot reach Ollama: see the row above. The setup needs `nomic-embed-text` and at least one of `qwen3.5:9b` / `qwen3.5:4b-q4_K_M` (a PC with 8 GB of RAM: only the 4B). |
| Setup: `qwen3.5:... not found: its presets are not created` | that model was not pulled; the other model's VulnHunter models are created. Pull it and run the setup command again to add its models. |
| Setup: `Open WebUI rejected the login` / `did not accept the login or API key` | use the email and password of the Open WebUI **admin** account, inside single quotes (a `'` that is part of the password is written twice: `''`), or create an API key in *Settings → Account* and pass `--token KEY` instead of `--email`/`--password`; without a login screen (`WEBUI_AUTH=False`) use `--email admin@localhost --password admin` |
| Setup: `cannot reach Open WebUI at ...` | open Open WebUI in the browser and check its port; in the Docker command keep `host.docker.internal` and change only the port (e.g. `http://host.docker.internal:8080`) |
| Setup: `Uploading ... failed` or `did not answer within ... s` | Open WebUI could not get embeddings from Ollama, or the computer was busy. Check the first row, then run the same command again; it continues where it stopped. |
| Setup: `WARNING: could not change the background task settings` | the rest of the setup is done; set the options of *Option B, step 2* by hand |
| Setup: `can't open file '/rag/openwebui/setup_openwebui.py'` (Docker cannot share the folder), or it still cannot reach Open WebUI from the helper container | run the script inside the Open WebUI container itself (it has Python): `docker cp C:\rag open-webui:/tmp/rag` then `docker exec open-webui python /tmp/rag/openwebui/setup_openwebui.py --url http://localhost:8080 --email 'ADMIN_EMAIL' --password 'ADMIN_PASSWORD'` (`open-webui` is the container name shown by `docker ps`) |
| Answers stop in the middle, end without a **Findings** part, or the same finding is written several times | the answer limit (2048 tokens) was reached because the model kept reasoning ("Wait, ...") or repeated itself; findings written before are valid. Start a New Chat and paste the code again (the answer differs a little from run to run). |
| The answer ends with an error such as `prediction aborted, token repeat limit reached` (HTTP 500) | Ollama stopped the model because it wrote the same token many times in a row (rare: 1 of 116 answers in our last full test). Start a New Chat and paste the code again. |
| Answers do not use the knowledge base after another project was set up | run the setup command of section 1.3 again (about 30 s): the embedding settings are global in Open WebUI and must match the ones the knowledge base was built with |
| Open WebUI container started with `--network=host` | use `--url http://127.0.0.1:8080` with `docker run --network=host ...` for the setup, and `http://127.0.0.1:11434` as Ollama URL |
| Answers do not cite VulnHunter KB | the model must be one of the VulnHunter models (section 1.4), which have the Knowledge attached and Function Calling = Legacy (*Default* in older versions) |
| Slow on CPU | expected without a GPU: first words after about 3 minutes, complete answer after 4.5–7 minutes for a file of 20–50 lines on a 6-core CPU (longer files take longer); do not press Regenerate meanwhile; close other heavy programs. For faster, less complete answers choose **VulnHunter 4B (RAG)** |
| A "(CPU only)" model, but `ollama ps` shows the GPU | the line of `nomic-embed-text` may show the GPU (it only embeds the question); the line of `qwen3.5:9b` / `qwen3.5:4b-q4_K_M` must show `100% CPU`. If not, run the setup command again (it re-applies `num_gpu` 0) and start a New Chat |
| Ollama's memory keeps growing (`llama-server` several GB in Task Manager) | seen with Ollama 0.40 + qwen3.5 when the model stays loaded for many requests. The preset sets `keep_alive` 0 (the model is unloaded after each answer; reloading takes a few seconds). If you created the model by hand, set *Advanced Params → Keep Alive* to `0`. |
| `unknown model architecture` | the Ollama version is too old for Qwen 3.5: update Ollama (https://ollama.com/download) and pull the model again |
| Ollama or the PC becomes very slow, `llama-server` uses most of the memory | the PC has less than 16 GB of RAM: choose **VulnHunter 4B (RAG)** (section 1.4) |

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
