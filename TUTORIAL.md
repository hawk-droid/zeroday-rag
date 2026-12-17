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
- [Using the Open WebUI desktop app instead of Docker](#using-the-open-webui-desktop-app-instead-of-docker)
- [If something goes wrong](#if-something-goes-wrong)
- Details: [A. How the RAG works and is embedded with Ollama](#appendix-a--how-the-rag-works-and-how-it-is-embedded-with-ollama) ·
  [B. Setting it up by hand](#appendix-b--setting-it-up-by-hand-without-the-script) ·
  [C. Example run](#appendix-c--example-run-with-real-output) ·
  [D. Measured quality and speed](#appendix-d--measured-quality-and-speed) · [E. Notes](#appendix-e--notes) ·
  [F. The smaller 4B model](#appendix-f--the-smaller-4b-model-optional)

---

## Before you start

You need a Windows PC with:

| What | How to check |
|---|---|
| **16 GB of RAM** | *Settings → System → About* |
| About **15 GB of free disk space** (the AI models take about 7 GB, Open WebUI about 6 GB) | File Explorer → *This PC* |
| **Ollama**, installed and running ([ollama.com/download](https://ollama.com/download)) | a llama icon near the clock |
| **Docker Desktop**, installed and running ([docker.com](https://www.docker.com/products/docker-desktop/)); or the Open WebUI desktop app instead ([see here](#using-the-open-webui-desktop-app-instead-of-docker)) | a whale icon near the clock; Docker Desktop shows "Engine running" |
| The file **`rag.zip`** from this project, in your **Downloads** folder | |

**No graphics card is needed.** VulnHunter runs on the processor (CPU); an answer then takes about 4–7 minutes.
If the PC has an NVIDIA graphics card (GPU), you can choose the GPU version in Step 6: it answers in under a minute.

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
- **Using the Open WebUI desktop app instead of Docker?** See [the desktop app section](#using-the-open-webui-desktop-app-instead-of-docker).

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
7. **Wait.** On the CPU the first words appear after about 2–3 minutes and the full answer after 4–7 minutes
   (longer for long files). Meanwhile Open WebUI only shows a loading animation: do not press *Regenerate* or send
   the message again, as that only makes it slower. (The GPU version of Step 6 answers in under a minute.)

**What you should see:** an answer with two parts.

1. **Candidates reviewed**: every suspicious spot the model looked at, each marked `REAL` or `NOT REAL` together with
   the reason. This self-check removes many false alarms.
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
- **The same code always gets the same answer** on the same PC: VulnHunter fixes the model's random seed. Sometimes
  an answer stops without a Findings part, or repeats a finding (about 1 answer in 10). Asking the same question again
  then gives the same answer, so paste only the suspicious part of the code instead (for example one function and the
  functions that call it). For a repeated finding, the first one counts.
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

## Using the Open WebUI desktop app instead of Docker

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
| Desktop app: an error appears instead of Open WebUI after the app was started without internet | The app tried to update Open WebUI. Connect to the internet, quit the app completely (arrow `^` near the clock → right-click the Open WebUI icon → **Quit Open WebUI Desktop**) and start it again; then switch **Auto-update** off ([desktop app section](#using-the-open-webui-desktop-app-instead-of-docker)). |
| **VulnHunter 9B (RAG, CPU)** or **(RAG, GPU)** is not in the model list | Reload the page: F5 in the browser (desktop app: close its window and open the app again). Still missing? Run the Step 4 command again and check that it ends with `Done.` |
| No answer after 10 minutes | On the CPU, answers take 4–7 minutes for a file of 20–50 lines, longer for long files. Close other heavy programs. With an NVIDIA graphics card use **VulnHunter 9B (RAG, GPU)** ([Step 6](#step-6--faster-with-an-nvidia-graphics-card-optional)). |
| The answer stops in the middle, has no **Findings** part, or repeats a finding | The answer length limit was reached because the model kept thinking aloud ("Wait, ...") or repeated itself. Findings written before that are valid. Asking again gives the same answer (the seed is fixed): in a New Chat, paste only the suspicious part of the code, for example one function and the functions that call it. |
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
├── kb_openwebui/        the knowledge base: 16 Markdown files that Step 4 uploads to Open WebUI
│                        (176 MITRE CWE weakness cards, 24 CVE case studies, source→sink guides for C/C++, Python,
│                         Java, PHP, JavaScript/Node and Go, and the audit methodology)
├── openwebui/           setup_openwebui.py (the Step 4 script), system_prompt.md, rag_template.md, query_template.md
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

**Why these models.** `qwen3.5:9b` (Qwen family, 9B parameters, Q4_K_M) found the most vulnerabilities in our tests
with the fewest false alarms, so it is the main model. The smaller `qwen3.5:4b-q4_K_M` is an option
([Appendix F](#appendix-f--the-smaller-4b-model-optional)): faster on a CPU, but it finds fewer vulnerabilities and
gives more false alarms. Both run on the CPU (the "CPU" presets set the Ollama option `num_gpu` to 0, so no part of the
model goes to the graphics card) or, with the "GPU" presets, on an NVIDIA graphics card.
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
[its own section](#using-the-open-webui-desktop-app-instead-of-docker).

---

## Appendix C — Example run with real output

The three programs in `examples/` are small original services, each with a vulnerability of a famous kind: a sensor
gateway whose packet parser trusts a length field (the Heartbleed pattern), a backup-restore endpoint (archive
extraction plus a shell command) and an invoice preview that builds an EJS template from user input.

The answers below are real. They were made **on the CPU only** (no GPU): a fresh Open WebUI 0.13.5 set up with Step 4,
the 9B model with the settings of **VulnHunter 9B (RAG, CPU)**, Ollama on a 6-core laptop CPU (Intel i7-9750H; the GPU was switched off in Ollama to
measure the slowest case). Each file was pasted as "Find the security vulnerabilities in this code
(backup_restore.py):" followed by the code. All three answers, unedited, are in
`examples/output/openwebui_cpu_answers.md`.

| File | Bug in the code | What the answer reported | First words / full answer |
|---|---|---|---|
| `invoice_render.js` | user greeting put into the EJS template (line 13) | CWE-1336 server-side template injection, quoting the right line (numbered 9 in the answer) — correct | 171 s / 276 s |
| `backup_restore.py` | `tar.extractall` (line 25), `shell=True` with `label` (line 27) | CWE-22 path traversal at `tar.extractall` and CWE-77 command injection through `label` (numbered 24 and 26) — both correct | 148 s / 321 s |
| `sensor_gateway.c` | `memcpy` with a length taken from the packet (line 31) | the overflow of `r.payload` at the `memcpy` (CWE-190 / CWE-122, numbered 30) and the underflow of `len - 4` when `len` is below 4 (CWE-191 / CWE-787) — correct; the exact CWE for the overflow of a local variable is CWE-121 (*stack*-based) | 181 s / 408 s |

In the Docker test of the package (official Open WebUI and Ollama images, cut off from the internet, a 4-core cloud
machine without a GPU, see Appendix E) the same bugs were found again: CWE-121 at the `memcpy`, CWE-22 + CWE-78 and
CWE-1336, in 5–6 minutes per answer. With the whole model on a 16 GB GPU the same answers take 20–45 seconds.

The answer for `backup_restore.py`, unedited (its inner code fences are shown as `~~~`):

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

Under each answer Open WebUI lists the knowledge-base pieces it retrieved (CWE card, CVE case study, language
guide). Read the quoted code line and the stated check before trusting a finding.

---

## Appendix D — Measured quality and speed

All test programs were written for this project (`src/eval/` in the repository; hold-out 7 is kept outside it, see
below). Each one re-creates the *pattern* of a real vulnerability class in new code, so the bug is in no database: the
same situation as a zero-day test. Clean programs (correct code that looks similar) measure false alarms. A
vulnerability counts as found only if the **Findings** part names the right CWE **and** points at the vulnerable line.

| Test | Files | **VulnHunter 9B** |
|---|---|---|
| **Blind** hold-out 7, real Open WebUI 0.14.0 ¹ | 10 vulnerable + 4 clean | **6/10** found, false alarm on 2/4 clean |
| **Blind** hold-out 6 ² ³ | 9 vulnerable + 4 clean | **6/9** found, false alarm on 1/4 clean |
| Hold-outs 3, 4, 5 ² ⁴ | 24 vulnerable + 9 clean | **20/24** found, false alarm on 7/9 clean |
| All 9 test sets of the repository (hold-outs 1–6 included), real Open WebUI 0.14.0, two runs ⁵ | 86 vulnerable + 30 clean | **63–68/86** found, false alarm on 13–18/30 clean |
| **CPU only**, real Open WebUI: the 3 `examples/` + 2 hold-out files ⁶ | 5 vulnerable | 4/5 found (6-core laptop; also 4/5 on a 4-core cloud machine) |

**The smaller model (optional, [Appendix F](#appendix-f--the-smaller-4b-model-optional)), tested in the same way:**
`qwen3.5:4b-q4_K_M` found 5/10 on hold-out 7 with false alarms on 4/4 clean files, 5/9 on hold-out 6 (4/4), 14/24 on
hold-outs 3–5 (6/9) and 63–64/86 on all 9 sets (false alarms on 25–26/30). It is 2–3 times faster on a CPU, but it
reports a vulnerability in almost every clean file, so the 9B model is the main one.

¹ Hold-out 7 was written by the team and frozen before the last round of experiments (December 2026); nothing was tuned
on it. Each model ran on it once with exactly the Step 4 setup, through the Open WebUI chat (16 GB NVIDIA GPU); one more
run of the 9B model, with a candidate setting that was not adopted, is described in note ⁵. Unlike the older sets, its
file names give no hint whether a file is vulnerable. It is kept outside this repository so that it can stay blind
for later checks. The 9B model found the server-side template injection, the SQL injection through a `LIKE` filter,
the `XMLDecoder` deserialization, the PHP `include` path traversal, the shell injection through a file name and the
XSS behind a blocklist; it missed a missing authorization check, a zip-slip check that rejected only absolute paths, a
double `free` (reported as a heap overflow) and an off-by-one write (its candidate list marked the copy into the
buffer as REAL, but the Findings part said no vulnerability).
² Measured by sending exactly what Open WebUI sends (system prompt, RAG template, six retrieved knowledge pieces, same
parameters) directly to Ollama, so that many files could be run automatically.
³ Hold-out 6 was written and committed before it was run, nothing was tuned on it, and each model ran on it once.
The 9B model found the missing ownership check (IDOR), the reflected XSS, SSRF, XXE, tar path traversal and the
signed-length overflow; it missed the weak `Math.random()` reset token (its answer ran out of length while it
reasoned), the webhook signature that is checked only when the header is present, and named the Heartbleed-style
over-read in one C file with an overflow CWE.
⁴ Hold-outs 3–5 were written before any tuning of the chat and were never used to change the knowledge base, but they
were used to choose between chat variants (prompt wording, a 3-finding limit, Ollama's repeat penalty, a prompt line
against "thinking aloud" — all rejected), so they are not blind.
⁵ All 9 labelled sets of the repository, pasted through the Open WebUI chat API with exactly the Step 4 setup (16 GB
NVIDIA GPU, December 2026), twice, each time on a freshly set-up Open WebUI. The two runs differ by up to 5 files: the
model's answers vary from run to run. All of these files were used at some point while the system was built, so this
row is not blind; it is our largest measurement with the real interface. Giving the model 10 instead of 6 knowledge
pieces (Top K 10) was also tried: the 9B model found 72/86 here (false alarms 19/30) and 7/10 on hold-out 7 (false
alarms 2/4). It was not adopted: on hold-out 7 more answers ran out of length (4 instead of 2), and in the offline
cloud test the answer for `sensor_gateway.c` ran out of length before its Findings part. With the deadline close we
kept the setting that had passed every end-to-end test.
⁶ `invoices.py` (a PDF download that checks the login but not the owner of the invoice) was missed.
Together, hold-outs 3–6: the 9B model found **26 of 33** vulnerabilities with false alarms on 8 of 13 clean files (the
4B model 19 of 33 with 10 of 13). The test sets are small, so each number is uncertain by about ±15 points,
and the same model gives slightly different answers on another run or another computer.

What this means in practice:
- It usually finds classic bugs where attacker data reaches dangerous code: SQL and OS-command injection, unsafe
  deserialization, XXE, SSRF, path traversal, open redirect, server-side template injection, XSS, JWT and signature
  bypass, prototype pollution, Heartbleed-style length trust, integer and signedness bugs before `memcpy`.
- It struggles with bugs that need several functions or long files to understand, and with *missing* logic (an
  ownership check that is not there, a signature that is checked only sometimes).
- False alarms are the main weakness: correct code that *looks* dangerous is often reported (on about half of our
  clean files). Read the "Candidates reviewed" list and the quoted check before trusting a finding.
- The RAG is what makes a small model useful: in our model comparison the 4B models without the RAG usually spotted
  the bug but named the right CWE in only 2–3 of 7 files, with the RAG in 7 of 7. Adding knowledge for the patterns it
  missed (escaping that does not fit the context, URL checks that look only at the scheme, weak random tokens in Go)
  raised our exam sets from 10/17 to 14/17. Raw code is a poor search query, which is why Open WebUI first turns the
  code into security search queries.

Speed (Ollama 0.40, files of 18–54 lines):

| Step | NVIDIA GPU, 16 GB (desktop RTX 4060 Ti) | NVIDIA GPU, 6 GB (laptop GTX 1660 Ti) | CPU only: 6-core laptop (i7-9750H) | CPU only: 4-core cloud machine |
|---|---|---|---|---|
| Step 4: embedding the knowledge base (once) | 0.5–2 min | about 5 min | about 9.5 min | 10–11 min |
| Answer of the **9B** model (GPU version on a GPU, CPU version on a CPU) | complete 7–56 s, median 28 s (98 answers; whole model on the GPU); first words 5–31 s (12 answers) | first words ~1 min, complete 1.3–3.3 min (about half of the model fits on this GPU) | first words ~3 min, complete 4.6–6.8 min | complete 4–17 min |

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
  setup, a restart of Open WebUI and the chat all worked. The only outgoing attempts were a few DNS lookups by Open
  WebUI's own built-in OpenAI connection (it has no key and VulnHunter does not use it; it can be switched off in
  *Admin Panel → Settings → Connections*).
- **Tested with** fresh installs of Open WebUI 0.6.43, 0.9.6, 0.13.5 and 0.14.0, the Open WebUI Docker image in
  GitHub Actions (CPU only), and Windows 11 with Docker Desktop (offline part included).
- **Memory.** With Ollama 0.40 and Qwen 3.5, Ollama's memory use grows while a model stays loaded. VulnHunter therefore
  unloads the model after each answer (Keep Alive 0; loading it again takes a few seconds).
- **Scope.** The example programs in `examples/` are deliberately vulnerable and only meant to be *analyzed*; never
  deploy them. Attack scenarios are described at a high level, without working exploits.
- **Licenses.** Code is MIT; CWE content © MITRE under the CWE Terms of Use; see `DATA_SOURCES.md`.

---

## Appendix F — The smaller 4B model (optional)

VulnHunter can also use the smaller model `qwen3.5:4b-q4_K_M` (3.4 GB). On a CPU it answers 2–3 times faster and it
fits a PC with 8 GB of RAM, but it finds fewer vulnerabilities and gives more false alarms
([Appendix D](#appendix-d--measured-quality-and-speed)). To add it, download it and run the Step 4 command again
(about 30 seconds; nothing is uploaded twice):

```powershell
ollama pull qwen3.5:4b-q4_K_M
```

**What you should see:** the Step 4 command now also prints `model preset 'VulnHunter 4B (RAG, CPU)' created` and
`... 'VulnHunter 4B (RAG, GPU)' created`. Reload Open WebUI (F5); the model list then has all four VulnHunter models.
