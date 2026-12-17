# VulnHunter — step-by-step guide

VulnHunter finds security vulnerabilities in source code, including new (zero-day) ones. You paste code into a chat,
and it tells you what is wrong, on which line, and how to fix it.

Everything runs on your own computer, with no internet connection needed while you use it:

- **Ollama** runs a small open AI model (Qwen 3.5 with 9 billion parameters, `qwen3.5:9b`). It runs on the
  processor (CPU); if the PC has an NVIDIA graphics card, you can also run it there, which is much faster.
- **Open WebUI** is the chat window (it runs in Docker and you open it in your browser).
- **The VulnHunter knowledge base** (the RAG, inside this `rag.zip`) gives the model expert knowledge about
  vulnerabilities: 176 weakness types (CWE), 24 famous real-world cases (CVE) and guides for six programming languages.

**How long it takes:** about 30 minutes the first time, most of it waiting for downloads. You need the internet only for
Steps 1–4. Step 5, the test, works with the internet switched off.

**Contents**
- Steps: [Before you start](#before-you-start) · [Step 1 Unzip](#step-1--unzip-ragzip) ·
  [Step 2 Models](#step-2--download-the-ai-models) · [Step 3 Open WebUI](#step-3--start-open-webui-and-create-your-account) ·
  [Step 4 Connect](#step-4--connect-vulnhunter-to-open-webui) · [Step 5 Test](#step-5--test-it-without-the-internet) ·
  [Step 6 Faster with a GPU](#step-6--faster-with-an-nvidia-graphics-card-optional)
- [If something goes wrong](#if-something-goes-wrong)
- Details: [A. How the RAG works and is embedded with Ollama](#appendix-a--how-the-rag-works-and-how-it-is-embedded-with-ollama) ·
  [B. Setting it up by hand](#appendix-b--setting-it-up-by-hand-without-the-script) ·
  [C. Example run](#appendix-c--example-run-with-real-output) ·
  [D. Measured quality and speed](#appendix-d--measured-quality-and-speed) · [E. Notes](#appendix-e--notes) ·
  [F. The smaller 4B model](#appendix-f--the-smaller-4b-model-optional) ·
  [G. Open WebUI desktop app instead of Docker](#appendix-g--using-the-open-webui-desktop-app-instead-of-docker) ·
  [H. The multi-step agent](#appendix-h--the-multi-step-agent-optional-alternative)

---

## Before you start

You need a Windows PC with:

| What | How to check |
|---|---|
| **16 GB of RAM** | *Settings → System → About* |
| About **15 GB of free disk space** (the AI models take about 7 GB, Open WebUI about 6 GB) | File Explorer → *This PC* |
| **Ollama**, installed and running ([ollama.com/download](https://ollama.com/download)) | a llama icon near the clock |
| **Docker Desktop**, installed and running ([docker.com](https://www.docker.com/products/docker-desktop/)); or the Open WebUI desktop app instead ([see here](#appendix-g--using-the-open-webui-desktop-app-instead-of-docker)) | a whale icon near the clock; Docker Desktop shows "Engine running" |
| The file **`rag.zip`** from this project, in your **Downloads** folder | |

**No graphics card is needed.** VulnHunter runs on the processor (CPU); an answer then takes about 2–10 minutes,
depending on the processor. If the PC has an NVIDIA graphics card (GPU), you can choose the GPU version in Step 6: it
answers in under a minute.

All commands below go into **Windows PowerShell**: press the Windows key, type `PowerShell`, press Enter. To run a
command, copy it, right-click in the PowerShell window to paste it, and press Enter. Keep this window open for all
steps.

---

## Step 1 — Unzip rag.zip

Copy these three lines into PowerShell:

```powershell
cd $HOME\Downloads
Expand-Archive -Path .\rag.zip -DestinationPath C:\ -Force
cd C:\rag
```

**What you should see:** no error, and the last line of the window ends with `C:\rag>`. You now have a folder
`C:\rag`.

> If your browser saved the file under another name, such as `rag (1).zip`, use that name in the second line.

---

## Step 2 — Download the AI models

Copy these lines into PowerShell. The downloads are about 7 GB and can take 5–15 minutes.

```powershell
ollama pull qwen3.5:9b             # the AI model (6.6 GB)
ollama pull nomic-embed-text       # turns text into vectors for the knowledge search (274 MB)
ollama list                        # shows what is installed
```

**What you should see:** each download ends with `success`, and `ollama list` shows the two models.

> If you see `unknown model architecture`, your Ollama is too old: install the latest one from ollama.com and try again.

---

## Step 3 — Start Open WebUI and create your account

**Already using Open WebUI?** Then skip the command below. You only need the email and password of its **admin**
account (the first account that was created in it). Make sure it is open at http://localhost:3000; if it uses another
port, see the note under Step 4.

**No Open WebUI yet?** Copy this command into PowerShell. It downloads and starts Open WebUI in Docker:

```powershell
docker run -d -p 3000:8080 --add-host=host.docker.internal:host-gateway -v open-webui:/app/backend/data --name open-webui ghcr.io/open-webui/open-webui:main
```

Then:

1. Wait 1–3 minutes (the first start is slow), then open **http://localhost:3000** in your browser. If the page does
   not load yet, wait a minute and refresh it.
2. Click **Get started** and create an account: a name, an email and a password. This first account automatically
   becomes the **admin**. The email does not have to be real (for example `admin@example.com`).
3. **Write down the email and password.** You need them in the next step.

> **Do not use the double-quote character `"` in this password.** Windows PowerShell removes it when the password is
> passed on in Step 4, and the login then fails. All other characters are fine.

---

## Step 4 — Connect VulnHunter to Open WebUI

One command does all the work: it uploads the knowledge base into Open WebUI, lets Ollama embed it, and creates the
VulnHunter models: **VulnHunter 9B (RAG, CPU)** and **VulnHunter 9B (RAG, GPU)**. You do not need Python; the command
brings its own in a small Docker container.

1. Copy the two lines below into a text editor (for example Notepad).
2. Replace `ADMIN_EMAIL` with your admin email and `ADMIN_PASSWORD` with your password. **Keep the single quotes
   `'` around them.**
3. Copy the edited lines into PowerShell and press Enter.

```powershell
cd C:\rag
docker run --rm --add-host=host.docker.internal:host-gateway -v "${PWD}:/rag" python:3.12-slim python /rag/openwebui/setup_openwebui.py --url http://host.docker.internal:3000 --email 'ADMIN_EMAIL' --password 'ADMIN_PASSWORD'
```

For example, with the email `admin@example.com` and the password `MyPass#2026`, the second line ends like this:

```text
... --url http://host.docker.internal:3000 --email 'admin@example.com' --password 'MyPass#2026'
```

**What you should see** (it takes about 1 minute with a GPU, about 10 minutes on a PC without one):

```text
[0/3] Open WebUI 0.14.0 at http://host.docker.internal:3000
      Ollama at http://host.docker.internal:11434: qwen3.5:9b and nomic-embed-text found
      (optional) qwen3.5:4b-q4_K_M is not in Ollama, so the 4B presets are skipped
[0b] your previous Open WebUI settings were saved to openwebui/settings_before_vulnhunter.json (undo with --restore)
[1/3] retrieval settings: Ollama nomic-embed-text, hybrid search, Top-K 6, chunk 1600/150
[1b] background tasks: title/tags/follow-ups off; retrieval query generation: security
      uploading 16 files; Ollama embeds every chunk (0.5-5 min with a GPU, about 10 min on a CPU)
      uploaded 1/16: cve-case-studies.md (3s)
      ...
      uploaded 16/16: method-methodology.md (27s)
[2/3] knowledge 'VulnHunter KB' ready with 16 files
[3/3] model preset 'VulnHunter 9B (RAG, CPU)' created (base qwen3.5:9b, CPU only: num_gpu 0)
[3/3] model preset 'VulnHunter 9B (RAG, GPU)' created (base qwen3.5:9b)
Done. In Open WebUI choose the model 'VulnHunter 9B (RAG, CPU)' and paste code to analyze. With an NVIDIA graphics card, 'VulnHunter 9B (RAG, GPU)' answers much faster.
```

The last line, starting with `Done.`, means it worked. The `(optional) ... 4B` line is normal: the smaller 4B model is
an extra (Appendix F).

- **It stopped, or the window was closed?** Just run the same command again. Finished work is kept, and it continues
  where it stopped.
- **It says `Ollama ran out of local network connections for a moment`?** Wait: it pauses and then continues by
  itself.
- **It printed `ERROR`?** The message says what is wrong. The most common one is
  `Open WebUI rejected the login`: the email or password is not the one of the admin account, or no account was
  created yet (Step 3). More in [If something goes wrong](#if-something-goes-wrong).
- **Open WebUI uses another port** than 3000 (for example 8080)? Change only the number in
  `http://host.docker.internal:3000`; keep `host.docker.internal`.
- **Using the Open WebUI desktop app instead of Docker?** See [the desktop app section](#appendix-g--using-the-open-webui-desktop-app-instead-of-docker).

---

## Step 5 — Test it without the internet

1. **Switch the internet off**: turn Wi-Fi off and/or unplug the network cable.
2. **Run the Step 4 command once more** in the same PowerShell window (press the up arrow key until it appears,
   then Enter). It takes about 30 seconds and uploads nothing; it makes sure VulnHunter's search settings are active,
   in case another project was set up in the same Open WebUI after VulnHunter.
3. **Reload Open WebUI**: press F5 in the browser (desktop app: close its window and open the app again).
4. Click **New Chat** and open the **model list**. In Open WebUI 0.14 it is inside the message box, left of the
   microphone, and shows the name of the selected model (on a new install often `nomic-embed-text:latest`, which
   cannot chat); in older versions it is at the top left. Choose **VulnHunter 9B (RAG, CPU)**. Tip: **Set as
   default** (at the bottom of the list in 0.14) makes every New Chat start with this model.
5. Open a file to check. To try one of our examples, type this into PowerShell; it opens the file in Notepad:

   ```text
   notepad C:\rag\examples\sensor_gateway.c
   ```

   In Notepad, press Ctrl+A and then Ctrl+C to copy all of the code.
6. In the chat box, type `Find the security vulnerabilities in this code:`, press Shift+Enter for a new line, paste
   the code with Ctrl+V and press Enter.
7. **Wait.** On the processor the first words appear after 1–3 minutes and the complete answer after about 2–10 minutes,
   depending on the PC and on the length of the answer (we measured 1.5–6 minutes on a 6-core desktop, 4.5–7 minutes on
   a 6-core laptop and 3.5–10 minutes on 4 cloud cores). Until the first words appear, Open WebUI only shows a loading
   animation: do not press *Regenerate* or send the message again, as that only makes it slower. (The GPU version of
   Step 6 answers in under a minute.)

**What you should see:** an answer with two parts.

1. **Candidates reviewed**: every suspicious spot the model looked at, each marked `REAL` or `NOT REAL` together with
   the reason. This self-check drops many suspicious spots that are in fact protected.
2. **Findings**: each real vulnerability with its CWE number, severity, line, how attacker data reaches the dangerous
   code, why the existing checks fail, an attack scenario, a similar known CVE and a fix. Small numbers like `[1]`
   point to the knowledge-base entries it used (click them to read the entry).

For `sensor_gateway.c` the Findings should report a buffer overflow (for example CWE-121, CWE-122 or CWE-120) at the
`memcpy` line. A full real answer is shown in [Appendix C](#appendix-c--example-run-with-real-output).

Good to know:

- **Use a New Chat for every file.** Old messages in the same chat slow it down and can confuse the model.
- **Paste the code as text**, do not attach the file with the paperclip button (attached files are cut into pieces, so
  the model may not see all of the code).
- **Line numbers can be off by a few lines.** The model counts them itself; the code line it quotes is exact.
- **The same code usually gets the same answer** in the same Open WebUI with the same version (CPU or GPU): VulnHunter
  fixes the model's random seed. Another installation of Open WebUI answers a little differently, even on the same PC,
  so your answers will not be word for word the ones in Appendix C. Sometimes an answer stops without a Findings part,
  or repeats a finding (1–2 answers in 10 in our tests). Asking the same question again then gives the same answer, so
  paste only the suspicious part of the code instead (for example one function and the functions that call it). For a
  repeated finding, the first one counts.
- **Long files:** paste one file at a time, or the suspicious function together with the functions that call it.

When you are done, you can switch the internet on again.

---

## Step 6 — Faster with an NVIDIA graphics card (optional)

If the PC has an NVIDIA graphics card, click **New Chat**, choose **VulnHunter 9B (RAG, GPU)** in the model list and
ask again as in Step 5. It is the same model with the same knowledge and settings; it only runs on the graphics card,
so the answer comes in under a minute. Both versions stay in the list: you can switch between them at any time.

To see where the model runs, type this into PowerShell while VulnHunter is writing an answer:

```text
ollama ps
```

**What you should see** in the PROCESSOR column of the `qwen3.5:9b` line:

- with **VulnHunter 9B (RAG, CPU)**: `100% CPU` (correct: this version never uses the graphics card);
- with **VulnHunter 9B (RAG, GPU)**: `100% GPU` (the whole model is on the graphics card).

Other cases with the GPU version:

- `100% CPU`: Ollama did not find a usable NVIDIA GPU. Install the current NVIDIA driver and the latest Ollama,
  restart the PC and check again. Until then the GPU version simply runs on the CPU.
- A split such as `46%/54% CPU/GPU`: the graphics card's memory is too small for the whole model, which needs about
  6 GB of it (`ollama ps` shows the size). Answers then take 1–3 minutes.
- No line at all: VulnHunter unloads the model right after each answer (to free the memory), so run `ollama ps` while
  the answer is still being written. A line for the small `nomic-embed-text` model may also appear; it only prepares
  the knowledge search.

---

## If something goes wrong

| What you see | What to do |
|---|---|
| Step 4: `Open WebUI rejected the login` | Use the email and password of the **admin** account of this Open WebUI, inside single quotes. Does the account exist? Open http://localhost:3000: if it asks you to create an account, do Step 3 first. A password containing `"` does not work from PowerShell: change the password in Open WebUI (*Settings → Account*), or create an API key there and use `--token 'KEY'` instead of `--email ... --password ...`. A `'` inside the password must be typed twice (`''`). If Open WebUI runs without a login screen (`WEBUI_AUTH=False`), use `--email admin@localhost --password admin`. |
| Step 4: `cannot reach Open WebUI at ...` | Open WebUI is not running, or uses another port. Open it in the browser and check the port in the address bar; in the command change only the port number (for example `http://host.docker.internal:8080`). |
| Step 4: `does not see: ...` followed by a model name | Ollama does not have that model: run `ollama pull <that model>` and then the Step 4 command again. If it sees no models at all, Open WebUI cannot reach Ollama: see the next row. |
| Open WebUI cannot reach Ollama (no models in its list) | In Open WebUI go to *Admin Panel → Settings → Connections* and use `http://host.docker.internal:11434`. If that does not help, make Ollama listen on all network interfaces: type `setx OLLAMA_HOST 0.0.0.0` in PowerShell, quit Ollama from its icon near the clock, and start it again. |
| Step 4 stops with `lacked sufficient buffer space` or `queue was full` (after it already waited and tried again) | Windows ran out of free network connections between Ollama and its helper for a moment. Wait 2 minutes and run the Step 4 command again: it continues where it stopped. |
| Step 4: `Uploading ... failed` or `did not answer within ... s` | Open WebUI could not get the embeddings from Ollama, or the computer was too busy. Check the row above, then run the same command again; it continues where it stopped. |
| Step 4: `WARNING: could not change the background task settings` | Everything else is done. Set these options by hand: [Appendix B](#appendix-b--setting-it-up-by-hand-without-the-script), step 2. |
| Step 4: `can't open file '/rag/openwebui/setup_openwebui.py'`, or the helper container cannot reach Open WebUI | Run the script inside the Open WebUI container itself (it has Python): `docker cp C:\rag open-webui:/tmp/rag` and then `docker exec open-webui python /tmp/rag/openwebui/setup_openwebui.py --url http://localhost:8080 --email 'ADMIN_EMAIL' --password 'ADMIN_PASSWORD'` (`open-webui` is the container name shown by `docker ps`). |
| Desktop app: an error appears instead of Open WebUI after the app was started without internet | The app tried to update Open WebUI. Connect to the internet, quit the app completely (arrow `^` near the clock → right-click the Open WebUI icon → **Quit Open WebUI Desktop**) and start it again; then switch **Auto-update** off ([desktop app section](#appendix-g--using-the-open-webui-desktop-app-instead-of-docker)). |
| **VulnHunter 9B (RAG, CPU)** or **(RAG, GPU)** is not in the model list | Reload the page: F5 in the browser (desktop app: close its window and open the app again). Still missing? Run the Step 4 command again and check that it ends with `Done.` |
| No answer after 15 minutes | On the processor an answer takes about 2–10 minutes, longer for long files. Close other heavy programs. With an NVIDIA graphics card use **VulnHunter 9B (RAG, GPU)** ([Step 6](#step-6--faster-with-an-nvidia-graphics-card-optional)). |
| The answer stops in the middle, has no **Findings** part, or repeats a finding | The answer length limit was reached because the model kept thinking aloud ("Wait, ...") or repeated itself. Findings written before that are valid. Asking again usually gives the same answer (the seed is fixed): in a New Chat, paste only the suspicious part of the code, for example one function and the functions that call it. |
| The answer ends with an error such as `prediction aborted, token repeat limit reached` | Ollama stopped the model because it repeated itself (rare). In a New Chat, paste only the suspicious part of the code, as in the row above. |
| Answers do not use the knowledge base (no `[1]` references), for example after another project was set up | Run the Step 4 command again (about 30 seconds). Some settings are shared by all projects in Open WebUI and must match the ones VulnHunter's knowledge base was built with. Also check that the chosen model is one of the **VulnHunter** models. |
| `ollama ps` shows `100% CPU` with **VulnHunter 9B (RAG, GPU)** on a PC with an NVIDIA GPU | Ollama did not find the GPU. Install the current NVIDIA driver and the latest Ollama, restart the PC and check again. Until then it still works on the CPU, only slower. (With the CPU version, `100% CPU` is correct.) |
| The PC becomes very slow; `llama-server` uses most of the memory in Task Manager | The model runs on the CPU and needs about 8 GB of the RAM for itself. Close other programs; the CPU version needs a PC with 16 GB of RAM (or use the smaller 4B model, [Appendix F](#appendix-f--the-smaller-4b-model-optional)). |
| Open WebUI was started with `--network=host` | Use `--url http://127.0.0.1:8080` in the Step 4 command and add `--network=host` after `docker run`; in Open WebUI use `http://127.0.0.1:11434` as the Ollama URL. |
| You want your old Open WebUI settings back | Run the Step 4 command with ` --restore` added at the end. Step 4 saved your previous settings in `C:\rag\openwebui\settings_before_vulnhunter.json`. |

---

## Appendix A — How the RAG works and how it is embedded with Ollama

**What happens when you ask a question.** Open WebUI first turns your code into a few security search queries (for
example "SQL injection string concatenation Java"), using the model and the template in
`openwebui/query_template.md`. It searches the VulnHunter knowledge base with these queries, using hybrid search
(vector similarity plus BM25 keyword search), and gives the 6 best-matching pieces of knowledge to the model together
with your code (template: `openwebui/rag_template.md`). The model follows the instructions in
`openwebui/system_prompt.md`: list every suspicious spot, decide REAL or NOT REAL, then report the real ones.

**What is inside `rag.zip`:**

```text
rag/
├── TUTORIAL.md          this guide
├── EXPERIMENTS.md       everything we measured and decided, including what did not work
├── kb_openwebui/        the knowledge base: 16 Markdown files that Step 4 uploads to Open WebUI
│                        (176 MITRE CWE weakness cards, 24 CVE case studies, source→sink guides for C/C++, Python,
│                         Java, PHP, JavaScript/Node and Go, and the audit methodology)
├── openwebui/           setup_openwebui.py (the Step 4 script), system_prompt.md, rag_template.md, query_template.md
├── agent/               the optional multi-step agent (Appendix H) and its search index of the same knowledge
├── examples/            vulnerable example programs and real answers of the system (output/)
├── DATA_SOURCES.md      data sources, licenses and attributions
└── LICENSE              MIT
```

**How the knowledge base was built** ("RAG training", no fine-tuning). The documents were collected and written: the
MITRE CWE XML was turned into CWE cards, and the language guides and CVE case studies were written for this
project. They are organised so that every `##`/`###` section is a self-contained piece that names its CWE or CVE ID
and the API names it is about, because exact names are what the keyword search matches best.

**How it is embedded with Ollama** (this happens in Step 4, inside Open WebUI). Open WebUI splits every file at its
Markdown headings into chunks of at most 1600 characters (150 characters overlap), sends each chunk to **Ollama**
(`/api/embed`, model **`nomic-embed-text`**, with the prefix `search_document: `) and stores the vectors in its own
vector database. Every question is embedded the same way, with the prefix `search_query: `. You find these settings
in *Admin Panel → Settings → Documents*.

**Why these models.** `qwen3.5:9b` is the main model: it found about as many vulnerabilities as the smaller 4B model
but raised false alarms in far fewer clean development files (12–13 instead of 24 of 30; on the blind files both were
high, 11 and 12 of 15; EXPERIMENTS.md, section 3). The smaller `qwen3.5:4b-q4_K_M` is an option
([Appendix F](#appendix-f--the-smaller-4b-model-optional)). Both run on the CPU (the "CPU" presets set the Ollama
option `num_gpu` to 0, so no part of the model goes to the graphics card) or, with the "GPU" presets, on an NVIDIA
graphics card.
`nomic-embed-text` was the most accurate and the fastest on a CPU among 4 embedding models we compared (recall@1 0.95
on our retrieval test). Details in [Appendix D](#appendix-d--measured-quality-and-speed).

**To add knowledge,** write a Markdown file (one topic per file; start every `##` section with the CWE or CVE ID and
the API names it is about) and upload it in *Workspace → Knowledge → VulnHunter KB*; Open WebUI embeds it with Ollama
right away. The source of the knowledge base (207 single-topic files) and the scripts that build it from the MITRE
CWE XML are in the project repository (`kb/`, `src/kb_builder/`).

---

## Appendix B — Setting it up by hand (without the script)

This gives the same result as Step 4 and works with any Open WebUI, also one that does not run in Docker. Menu names
are from Open WebUI 0.6–0.14. Use the Ollama address that your Open WebUI uses: `http://host.docker.internal:11434`
when Open WebUI runs in Docker, `http://localhost:11434` when it runs directly on Windows (desktop app, `pip` or `uv`).

1. *Admin Panel → Settings → Documents*
   - Embedding Model Engine: **Ollama**; URL: the Ollama address above; Embedding Model: **`nomic-embed-text`**
     (if your version shows *Query Prefix* / *Content Prefix*, set `search_query: ` and `search_document: `)
   - **Hybrid Search: On**; Reranking Model: **leave empty** (an empty reranker needs no download, so it works offline)
   - Top K: **6**; Relevance threshold: **0** (if your version also has *Top K Reranker*: **6**)
   - Text splitter: **Character** (not Token), **Markdown Header Text Splitter: On** (if your version has this
     switch), Chunk Size **1600**, Chunk Overlap **150**
   - RAG Template: paste the content of `openwebui/rag_template.md` → **Save**
2. *Admin Panel → Settings → Interface* (in Open WebUI 0.14 and newer: *System Model*)
   - **Retrieval Query Generation: On**; Query Generation Prompt: paste the content of `openwebui/query_template.md`
     (it turns pasted code into security search queries; the default template is meant for web searches)
   - **Title Generation, Tags Generation, Follow-Up Generation: Off** (each would make the model work once more
     after every answer, which keeps a CPU busy for about a minute) → **Save**
3. *Workspace → Knowledge → +*: name it `VulnHunter KB` and upload **all 16 files of `kb_openwebui/`** (drag and drop).
   Wait until all of them are processed.
4. *Workspace → Models → +*
   - Name `VulnHunter 9B (RAG, GPU)`; Base model **`qwen3.5:9b`**
   - System Prompt: paste the content of `openwebui/system_prompt.md`
   - Knowledge: select **VulnHunter KB**
   - Advanced Params: **Function Calling = Legacy** (called *Default* in older versions; it makes Open WebUI search
     the knowledge for every message), Temperature **0.1**, Context Length (num_ctx) **12288**, Max Tokens
     (num_predict) **2048**, Think / Reasoning **Off**, Keep Alive **0**, Seed **42** → **Save**
5. Make the CPU version: in *Workspace → Models* clone `VulnHunter 9B (RAG, GPU)`, name the copy
   `VulnHunter 9B (RAG, CPU)` and set in its Advanced Params also **num_gpu = 0** (no part of the model on the
   graphics card) → **Save**

**Any other Open WebUI without Docker** (for example installed with `pip` or `uv`): if Python is installed, the Step 4
script also runs directly, from `C:\rag`: `py .\openwebui\setup_openwebui.py --url http://localhost:PORT --email 'ADMIN_EMAIL' --password 'ADMIN_PASSWORD'`
(with the port of that Open WebUI). For the Open WebUI desktop app see
[its own section](#appendix-g--using-the-open-webui-desktop-app-instead-of-docker).

---

## Appendix C — Example run with real output

The three programs in `examples/` are small original services, each with a vulnerability of a famous kind: a sensor
gateway whose packet parser trusts a length field (the Heartbleed pattern), a backup-restore endpoint (archive
extraction plus a shell command) and an invoice preview that builds an EJS template from user input.

The answers below are real. They were made **on the CPU only** with **VulnHunter 9B (RAG, CPU)**: Open WebUI 0.14.0
in Docker, set up with Step 4, and Ollama 0.40.21 on a 6-core desktop processor (Intel i5-11400F; `ollama ps` showed
`100% CPU` during every answer). Each file was sent exactly as in Step 5: `Find the security vulnerabilities in this
code:`, a new line and the code. All three answers, unedited, are in `examples/output/openwebui_cpu_answers.md`.

| File | Bug in the code | What the answer reported | First words / full answer |
|---|---|---|---|
| `invoice_render.js` | user greeting put into the EJS template (line 13) | CWE-1336 server-side template injection, quoting the right line (numbered 12 in the answer) — correct | 84 s / 217 s |
| `backup_restore.py` | `tar.extractall` (line 25), `shell=True` with `label` (line 27) | CWE-22 path traversal at `tar.extractall` and CWE-78 command injection through `label` (numbered 20 and 21) — both correct; but its suggested tar filter is not a safe fix (use `filter="data"`, Python 3.12+) | 66 s / 166 s |
| `sensor_gateway.c` | `memcpy` with a length taken from the packet (line 31) | CWE-121 stack-based buffer overflow at the `memcpy` (numbered 30) — correct | 94 s / 166 s |

The model counts the line numbers itself and is often a few lines off; the quoted code shows the real line. In the
Docker test of the package (official Open WebUI and Ollama images, cut off from the internet, a 4-core cloud machine
without a GPU, see Appendix E) the same bugs were found again in all five runs of this version: CWE-121 at the `memcpy`,
CWE-22 with CWE-77 or CWE-78, and CWE-1336, in 3.5–10 minutes per answer. With the whole model on a 16 GB GPU
(**VulnHunter 9B (RAG, GPU)**) the same three answers took 18–25 seconds.

The answer for `sensor_gateway.c` (the file of Step 5), unedited (its inner code fence is shown as `~~~`):

```markdown
## Candidates reviewed
line 28 — stack buffer overflow via `memcpy` into fixed-size array — REAL — check `len > frame_len` allows reading valid bytes but ignores that `payload_len = len - 4` can exceed `MAX_READING` (256), causing write past `r.payload` end.

## Findings

### Finding 1: Stack-based Buffer Overflow in Sensor Reading Storage
- **CWE:** CWE-121 Stack-based Buffer Overflow
- **Severity:** Critical
- **Location:** `parse_frame`, line 30 — `memcpy(r.payload, frame + 3, payload_len);`
- **Source → Sink:** Attacker-controlled UDP packet length field (`len`) → `memcpy` into fixed-size local buffer `r.payload[256]`
- **Why existing checks fail:** The check `if (len > frame_len)` ensures we don't read past the received buffer, but it does not verify that `payload_len = len - 4` is within bounds of `MAX_READING`. An attacker can send a frame with `len = 300`, making `payload_len = 296`, which overwrites 40 bytes beyond the 256-byte buffer, corrupting the stack (return address, saved registers).
- **Root cause:** Missing upper bound check on payload length relative to the fixed-size buffer capacity before copying.
- **Attack scenario:** Attacker sends a UDP packet with a crafted `len` field indicating a large payload (e.g., 300 bytes total frame). The parser copies 296 bytes into a 256-byte buffer, overwriting adjacent stack memory and potentially redirecting execution flow via return address overwrite.
- **Similar known pattern:** Matches classic CWE-121 patterns seen in many C network parsers (e.g., early versions of libxml2, custom protocol handlers). No direct CVE match for this exact code, but the mechanism is identical to Heartbleed-style over-reads adapted to writes.
- **Fix:** Add a bounds check ensuring `payload_len <= MAX_READING` before copying:
  ~~~c
  size_t payload_len = len - 4;
  if (payload_len > MAX_READING) return -1;
  memcpy(r.payload, frame + 3, payload_len);
  r.payload[payload_len] = '\0';
  ~~~
- **Confidence:** High
```

The finding is right, but the suggested fix has a mistake of its own: with `payload_len` equal to 256 the next line
still writes the terminating `'\0'` one byte past the buffer, so the check must be `payload_len >= MAX_READING`.

Under each answer Open WebUI lists the knowledge-base pieces it retrieved (CWE card, CVE case study, language
guide). Read the quoted code line and the stated check before trusting a finding, and check every suggested fix too.

---

## Appendix D — Measured quality and speed

All test programs were written for this project. Each one re-creates the *pattern* of a real vulnerability in new
code, so the bug is in no database: the same situation as a zero-day test. Clean programs (correct code that looks
dangerous) measure false alarms. A vulnerability counts as found only if the **Findings** part names the right CWE
**and** points at the vulnerable line. Every experiment, including the ones that did not work, is described in
**[EXPERIMENTS.md](EXPERIMENTS.md)** (also in this zip).

**Quality** (VulnHunter 9B, measured with the faster GPU version; the CPU version uses the same model, knowledge and
settings, and in our CPU tests its answers were about as good: EXPERIMENTS.md, section 5):

| | Development sets: 116 files, used while building the system | Blind sets: 36 files, kept apart while building the system |
|---|---|---|
| Vulnerabilities found | 60–66 of 86 (three runs) | 13 of 21 |
| Clean files with a false alarm | 12–13 of 30 | 11 of 15 |
| Vulnerable files without any finding | 7–11 of 86 | 7 of 21 |

On the same files the smaller 4B model (Appendix F) found as many vulnerabilities but raised more false alarms, the 9B
model without the knowledge base found fewer, and the multi-step agent (Appendix H) raised far fewer false alarms but
found fewer vulnerabilities on the blind files.

**Speed** (one answer to one file):

| Version | Computer | Time per answer |
|---|---|---|
| VulnHunter 9B (RAG, CPU) | desktop, Intel i5-11400F (6 cores) | 1.5–6 minutes, 3.7 on average, for 27 files of 18–135 lines (first words after 1–2 minutes) |
| VulnHunter 9B (RAG, CPU) | laptop, Intel i7-9750H (6 cores) | 4.6–6.8 minutes for files of 18–54 lines (first words after about 3 minutes) |
| VulnHunter 9B (RAG, CPU) | cloud machine with 4 cores, cut off from the internet | 3.5–10 minutes for the three examples |
| VulnHunter 9B (RAG, GPU) | desktop, NVIDIA RTX 4060 Ti (16 GB) | 24–28 seconds on average |

What this means in practice:

- It usually finds classic bugs where attacker data reaches dangerous code: SQL and OS-command injection, unsafe
  deserialization, XXE, SSRF, path traversal, open redirect, server-side template injection, XSS, JWT and signature
  bypass, prototype pollution, Heartbleed-style length trust, integer and signedness bugs before `memcpy`.
- It struggles with bugs that need several functions or long files to understand, and with *missing* logic (an
  ownership check that is not there, a signature that is checked only sometimes).
- False alarms are the main weakness: correct code that *looks* dangerous was still reported in 12–13 of our 30 clean
  development files and in 11 of the 15 clean blind files. Read the "Candidates reviewed" list and the quoted check
  before trusting a finding.
- If a false alarm costs you more than a missed finding, try the multi-step agent
  ([Appendix H](#appendix-h--the-multi-step-agent-optional-alternative)): on the blind files it raised a false alarm
  in only 2 of the 15 clean files, but it also found fewer vulnerabilities (10 of 21).
- Answers differ a little from run to run (EXPERIMENTS.md, section 6).

---

## Appendix E — Notes

- **Shared settings.** The document settings (embedding model, chunking, hybrid search, RAG template, query template)
  and the background-task switches are *global* in Open WebUI, not per model. Step 4 saves your previous values first
  (`openwebui/settings_before_vulnhunter.json`); to put them back, run the Step 4 command with `--restore` added at the
  end. If you set up another project in the same Open WebUI afterwards, run the Step 4 command again before testing
  VulnHunter (Step 5 does this).
- **Offline by design.** While you use it, only Ollama and Open WebUI on your own computer are used: no telemetry, no
  web search, no reranker download (the reranker setting is left empty on purpose). This was checked with the
  official Docker images and the containers cut off from the internet (GitHub Actions workflow `openwebui-docker`):
  setup, a restart of Open WebUI and the chat all worked. The firewall saw no attempt to open a new TCP connection;
  the only blocked packets came from Open WebUI itself (the end of connections it had opened before the cut, and failed
  DNS lookups of its built-in OpenAI connection).
- **Tested with** Open WebUI 0.14.0 (Windows 11 with Docker Desktop; in round 1 also with the network switched off) and
  0.14.1 (Windows 11 with Docker Desktop, and the Docker image in a GitHub Actions test, CPU only, cut off from the
  internet). The first version of VulnHunter was also tested with fresh installs of Open WebUI 0.6.43, 0.9.6 and
  0.13.5.
- **Memory.** With Ollama 0.40 and Qwen 3.5, Ollama's memory use grows while a model stays loaded. VulnHunter therefore
  unloads the model after each answer (Keep Alive 0; loading it again takes a few seconds).
- **Scope.** The example programs in `examples/` are deliberately vulnerable and only meant to be *analyzed*; never
  deploy them. Attack scenarios are described at a high level, without working exploits.
- **Licenses.** Code is MIT; CWE content © MITRE under the CWE Terms of Use; see `DATA_SOURCES.md`.

---

## Appendix F — The smaller 4B model (optional)

VulnHunter can also use the smaller model `qwen3.5:4b-q4_K_M` (3.4 GB). It needs about half the memory and answers 1.5–3
times faster on a CPU (on our 6-core desktop: 1.5–2.7 minutes instead of 2.6–4.7 minutes for the same five files). But
it raised false alarms in more of our clean files (24 instead of 12–13 of 30 development files), and in one of our two
CPU tests of the examples it missed the command injection in `backup_restore.py`, which the 9B model found in each of
our runs (EXPERIMENTS.md, section 3). To add it, download it and run the Step 4 command again (about 30 seconds; nothing
is uploaded twice):

```powershell
ollama pull qwen3.5:4b-q4_K_M
```

**What you should see:** the Step 4 command now also prints `model preset 'VulnHunter 4B (RAG, CPU)' created` and
`... 'VulnHunter 4B (RAG, GPU)' created`. Reload Open WebUI (F5); the model list then has all four VulnHunter models.

---

## Appendix G — Using the Open WebUI desktop app instead of Docker

The Open WebUI desktop app ([github.com/open-webui/desktop](https://github.com/open-webui/desktop)) runs Open WebUI on
your PC without Docker. VulnHunter works with it too (tested with the desktop app 0.1.4 and Open WebUI 0.14.0). Steps
1, 2, 5 and 6 stay the same; Steps 3 and 4 change, and one setting of the app must be switched off before Step 5:

**Step 3 with the app.** Start the app and click **Get Started**. In the window *Set up your environment* leave
*llama.cpp* switched off (VulnHunter uses Ollama) and click **Continue**. The app now installs Python and Open WebUI by
itself (about 2–5 minutes). When the Open WebUI page appears inside the app, create the first account there, exactly as
in Step 3: it becomes the admin.

**Step 4 with the app.** The app's Open WebUI runs at `http://127.0.0.1:8080` (if port 8080 is taken: the next free
port, 8081, ...) and finds Ollama by itself. Use one of these two ways:

- **If Docker Desktop is installed:** use the Step 4 command and change only the port: `3000` → `8080`
  (`--url http://host.docker.internal:8080`).
- **Without Docker:** the app brought its own Python, and the VulnHunter script runs with it. Copy these two lines into
  PowerShell, with your email and password, as in Step 4:

```powershell
cd C:\rag
& "$env:APPDATA\open-webui\python\python.exe" .\openwebui\setup_openwebui.py --url http://127.0.0.1:8080 --email 'ADMIN_EMAIL' --password 'ADMIN_PASSWORD'
```

The output is the same as in Step 4 and ends with `Done.` Then close the app window and open the app again: closing the
window keeps the app running in the background, and opening it again refreshes the model list, which now shows
**VulnHunter 9B (RAG, CPU)** and **VulnHunter 9B (RAG, GPU)**.

**Before Step 5 (no internet): switch off the app's automatic updates.** In the app open **Settings** (bottom left) →
**Open WebUI** and switch **Auto-update** off. With Auto-update on, the app tries to update Open WebUI every time it
starts; without internet that fails and Open WebUI does not start. (Tested: with Auto-update off the app started Open
WebUI without internet in 20 seconds and VulnHunter answered.) If it already happened, connect to the internet, quit the
app completely (click the arrow `^` near the clock, right-click the Open WebUI icon → **Quit Open WebUI Desktop**) and
start it again: it repairs itself. Then switch Auto-update off. Continue with Step 5.

---

## Appendix H — The multi-step agent (optional alternative)

VulnHunter also comes with a multi-step agent: a small Python program that checks a file in fixed steps instead of
answering in one chat message. It lists the dangerous calls in the code, lets the model propose suspicious spots,
searches the knowledge base for each one, analyses it and then double-checks it. It does not run inside Open WebUI: it
talks to Ollama directly and runs in the same small Python container as the Step 4 command, so nothing new has to be
installed. In our tests it raised far fewer false alarms than the chat (in 2 instead of 11 of the 15 clean blind
files) but also found fewer vulnerabilities (10 instead of 13 of 21; EXPERIMENTS.md, section 8). Use it as a second
opinion, or when a false alarm costs you more than a missed finding.

It uses the same model as the rest of VulnHunter, `qwen3.5:9b`, so nothing new has to be downloaded either.

To check one of the examples, copy these two lines into PowerShell:

```powershell
cd C:\rag
docker run --rm --add-host=host.docker.internal:host-gateway -v "${PWD}:/rag" -w /rag/agent python:3.12-slim python -m vulnhunter --host http://host.docker.internal:11434 --cpu scan /rag/examples/sensor_gateway.c --model qwen3.5:9b --index /rag/agent/index
```

**What you should see:** after about 5–20 minutes on the processor, depending on the PC (6 minutes on our 6-core
desktop; 6, 11.5 and 20.5 minutes in three runs on 4 cloud cores), a line that names the file, its findings and the
time in seconds:

```text
/rag/examples/sensor_gateway.c: 1 finding(s) CWE-121@31  [360.1s]
```

It is followed by the report: every finding with its CWE, line, explanation and fix. The CWE number can differ between
PCs: in one cloud run the agent named this overflow CWE-120, a close relative of CWE-121. Like the chat, the agent can
miss a bug: on our desktop's processor it once found nothing in this very file, in a test where the file had a neutral
name (`code.c`) instead of its real one, while the chat found the overflow (EXPERIMENTS.md, section 8).

- **Your own code:** copy the file into `C:\rag` (for example `C:\rag\mycode\app.py`) and write `/rag/mycode/app.py`
  in the command instead of the example; the container only sees the `C:\rag` folder. A whole folder works too
  (`/rag/mycode`): every source file in it is checked.
- **With an NVIDIA graphics card:** leave out `--cpu`; it is then much faster.
- **To keep the report:** add ` --out /rag/report` at the end; it is then also saved as `C:\rag\report\report.md`.
- It works without the internet, like the rest of VulnHunter.
