# VulnHunter — experiments and results

This document lists what we measured, how we measured it, and what we decided from it, including the ideas that did not
work. The short version is in the README of the [GitHub repository](https://github.com/hawk-droid/zeroday-rag); how to
install and use the system is in [TUTORIAL.md](TUTORIAL.md).

**In short**

| What was asked | Our answer | Section |
|---|---|---|
| Runs offline with Ollama + Open WebUI in Docker | Tested with the official Docker images and the containers cut off from the internet: setup, restart and analysis all worked | [5](#5-cpu-and-gpu), TUTORIAL Appendix E |
| Runs on the CPU (GPU optional) | The default model "VulnHunter 9B (RAG, CPU)" never uses the graphics card; "VulnHunter 9B (RAG, GPU)" is the same system on an NVIDIA GPU. In our CPU tests the CPU answers were about as good as the GPU answers | [5](#5-cpu-and-gpu) |
| RAG integration | Same model with and without the knowledge base: with it, more vulnerabilities were found on the development sets (60–66 against 55 of 86) and on the blind sets (13 against 11 of 21); false alarms fell on the development sets (12 against 16 of 30 clean files) but rose on the blind sets (11 against 7 of 15) | [4](#4-what-the-rag-adds) |
| False alarms | The main weakness: the delivered version reported something on 12–13 of 30 clean development files and on 11 of 15 clean blind files. Two remedies were tested and rejected because they cost detections. The optional multi-step agent raised false alarms on only 4 of 30 and 2 of 15, but found fewer blind vulnerabilities (10 against 13 of 21) | [2](#2-all-configurations-compared), [7](#7-false-alarms-what-we-tried) |
| Performance | The CPU version answers in about 2–10 minutes, depending on the processor and on the length of the answer (6-core desktop: 1.5–6.2 min; 6-core laptop: 4.6–6.8 min; 4 cloud cores: 3.6–9.8 min); the GPU version in under a minute (24–28 s on average on an RTX 4060 Ti). The 4B model is 1.5–3 times faster on a CPU but raises more false alarms | [5](#5-cpu-and-gpu) |
| Reproducibility | Every preset uses a fixed seed (42), so the same code usually gets the same answer again in the same Open WebUI installation (GPU: 9 of 10 files identical in three runs; CPU: the same answer twice); a new installation answers differently, because Open WebUI puts the knowledge base's random ID into the text for the model. Without the seed not one of 116 answers repeated word for word. The test files, their labels, the scripts and every development-set answer are in the repository, so each development-set number can be recounted | [6](#6-reproducibility) |
| Comparison of approaches | Open WebUI with the 9B or 4B model, with and without RAG, and a multi-step agent with both models, all on the same files | [2](#2-all-configurations-compared), [3](#3-why-the-9b-model), [8](#8-the-multi-step-agent) |

---

## 1. How we test

**The zero-day setting.** Every test program was written for this project. Each one re-creates the *pattern* of a real
vulnerability class (for example the Heartbleed length bug, a zip-slip check that can be bypassed, a missing ownership
check) in new code, so the bug is in no database and no model has seen it. Clean programs (correct code that *looks*
dangerous, for example a parameterized query or a properly checked file path) measure false alarms.

**Test sets.**

| Set | Files | Use |
|---|---|---|
| Development sets: `cases`, hold-outs 1–6, `exam`, `exam2` (`src/eval/` in the GitHub repository) | 86 vulnerable + 30 clean | used while the system was built; good for comparing approaches, not blind |
| Blind hold-out 7 | 10 vulnerable + 4 clean | written on December 8; in round 1 it checked the final settings and confirmed one candidate setting (Top-K 10, later rejected for another reason, section 9), so it is no longer completely fresh |
| Blind hold-out 8 | 11 vulnerable + 11 clean | written on December 17, before any round-2 run; never used for tuning |

The blind sets are kept outside this repository so that they stay unseen; in round 2 every configuration ran on them
exactly once, and nothing was changed because of their results. They were written by the same team (with the same AI
assistant) that built the system, so they are independent of the tuning runs but not of the authors' knowledge of its
weak spots. Hold-out 8 has as many clean files as vulnerable ones, most of them "near misses": an API that often
appears in vulnerabilities, used with a correct defence.

**What counts as found.** A vulnerability counts only if the answer's **Findings** part names the right CWE (or a
close relative, for example CWE-121 for CWE-120) **and** points at the vulnerable line (±3 lines, or quotes it). A
clean file with any finding is a false alarm. An answer that never reaches its Findings part counts as "nothing
found".

**What the model gets.** Exactly what a person types in TUTORIAL Step 5: `Find the security vulnerabilities in this
code:`, a new line and the code, sent through Open WebUI's chat API to a VulnHunter model that was set up with the
TUTORIAL Step 4 command. No file name: in round 1 (December 5–9) the message also contained the file name, and most
clean development files are named like `c_copy_clean.c`, which could give the answer away. All round-2 numbers
(December 17) were measured again without it.

**Software and hardware.** Ollama 0.40.21; Open WebUI 0.14.0 in Docker (the offline cloud tests used the official images
of the day: Ollama 0.40.23 with Open WebUI 0.14.0 and, in the last two runs, 0.14.1); models `qwen3.5:9b` (Ollama id
56671c2ab938), `qwen3.5:4b-q4_K_M` (d8b0f5e9760c), `nomic-embed-text` (0a109f422b47). Quality was measured with the GPU
versions on an NVIDIA RTX 4060 Ti (16 GB), because that is about 15 times faster; the CPU versions use the same model,
knowledge and settings, and section 5 compares their answers. CPU times were measured on an Intel i5-11400F (6 cores)
desktop, an Intel i7-9750H (6 cores) laptop and, in the offline cloud test, on 4 virtual cores.

**Decision rules.** Before each experiment we wrote down what result would make us adopt it. A single run of the same
setup varies by several files (section 6), so small differences were never enough.

---

## 2. All configurations compared

**Development sets** (86 vulnerable + 30 clean files; quality measured with the GPU versions):

| Configuration | Found (of 86) | Clean files with a false alarm (of 30) | Vulnerable files without any finding | Answers that ran out of length (of 116) | Seconds per answer (GPU) |
|---|---|---|---|---|---|
| **Open WebUI + 9B + RAG, as delivered (seed 42)** | **65** | **13** | 7 | 11 | 24 |
| the same without the seed, two runs | 60, 66 | 12, 12 | 11, 9 | 15, 17 | 27 |
| Open WebUI + 4B + RAG | 63 | 24 | 7 | 17 | 17 |
| Open WebUI + 9B without RAG | 55 | 16 | 12 | 21 | 24 |
| Open WebUI + 9B + RAG with the F1 prompt (section 7, not adopted) | 63 | 9 | 13 | 13 | 24 |
| Multi-step agent + 9B (section 8) | 64 | 4 | 17 | – | 24 |
| Multi-step agent + 4B (section 8) | 68 | 7 | 9 | – | 14 |

**Blind sets** (hold-outs 7 and 8 together: 21 vulnerable + 15 clean files; every configuration ran once):

| Configuration | Found (of 21) | Clean files with a false alarm (of 15) | Vulnerable files without any finding | Answers that ran out of length (of 36) | Seconds per answer (GPU) | Hold-out 7: found, false alarms | Hold-out 8: found, false alarms |
|---|---|---|---|---|---|---|---|
| **Open WebUI + 9B + RAG, as delivered** | **13** | **11** | 7 | 7 | 28 | 6/10, 4/4 | 7/11, 7/11 |
| Open WebUI + 4B + RAG | 13 | 12 | 1 | 9 | 20 | 5/10, 3/4 | 8/11, 9/11 |
| Open WebUI + 9B without RAG | 11 | 7 | 7 | 10 | 26 | 7/10, 1/4 | 4/11, 6/11 |
| Multi-step agent + 9B | 10 | 2 | 8 | – | 31 | 6/10, 0/4 | 4/11, 2/11 |
| Multi-step agent + 4B | 11 | 2 | 7 | – | 16 | 6/10, 1/4 | 5/11, 1/11 |

All blind runs used a fixed seed (the presets' 42, the agent's own 7).

**What the blind sets show.** Every configuration found a smaller share of the vulnerabilities than on the development
sets (48–62% against 64–79%). The delivered version found 13 of 21 (development sets: 60–66 of 86) and raised a false
alarm on 11 of the 15 clean files (development sets: 12–13 of 30); most clean files of hold-out 8 are near misses on
purpose (an API that is often misused, used correctly). The agent kept its advantage in false alarms (2 of 15) but found
fewer vulnerabilities than the chat (10 and 11 of 21 against 13), while on the development sets it had found about as
many: the chat finds more, the agent is more precise. The 9B and 4B chat versions were level here (section 3), and the
version without RAG found 2 fewer vulnerabilities with 4 fewer false alarms (section 4).

How to read these numbers: on the development sets the same configuration varies by up to 6 found files from one run
to the next (section 6), and on the small blind sets one file is 5–7 percentage points. On the development sets the 4B,
no-RAG and F1 rows were measured once, without the seed. The agent was developed on most of the development sets in
round 1, so they favour it; the blind sets do not. All decisions in this document were taken on the development sets
with rules written down beforehand; the blind results changed none of them.

---

## 3. Why the 9B model

We compared the two sizes of the same model, `qwen3.5:9b` (6.6 GB) and `qwen3.5:4b-q4_K_M` (3.4 GB), with the same
knowledge base, prompt and settings.

- **False alarms:** on the development sets the 9B model reported something on 12–13 of the 30 clean files (three
  runs), the 4B model on 24 (round 1, with file names: 13–18 against 25–26). This is the clearest difference between
  the two.
- **Found vulnerabilities:** about the same: 60–66 and 63 of 86 on the development sets.
- **The blind sets did not separate them:** 13 of 21 found by each, false alarms on 11 and 12 of the 15 clean files;
  the 4B model left fewer vulnerable files without any finding (1 against 7).
- **Search queries:** the 4B model often copies the example queries of VulnHunter's query template instead of writing
  its own (in a round-1 check on 16 of 86 files, the 9B model on 4), so the right knowledge reaches it less often.
- **The TUTORIAL examples:** in the end-to-end test of December 17 both 9B versions (CPU and GPU) found the expected
  vulnerabilities in all three examples; the 4B CPU version named the path traversal of `backup_restore.py` with a
  wrong CWE and dismissed its command injection (in the CPU timing run of section 5, on the same PC, it found both).
- **Speed:** on the desktop CPU the 4B model reads and writes about 1.7 times faster, but it often writes longer answers
  (repeated findings), so its complete answers to five files came only about 1.5 times sooner (93–163 s against
  157–283 s; first words after 45–59 s against 66–97 s). On 4 cloud cores in round 1 the difference was about 3 times.
  It needs about half the memory (3.4 GB instead of 6.6 GB).

The 9B model has been the main model since round 1 (section 9). False alarms are part of the grading and the
instructor set no time limit, so we kept it; the 4B model is an option for slow PCs (TUTORIAL Appendix F).

---

## 4. What the RAG adds

**The knowledge base.** 176 weakness cards generated from MITRE CWE v5.0, 24 case studies that explain the code pattern
behind famous vulnerabilities (Heartbleed, Shellshock, Log4Shell, …), source-to-sink guides for six languages and an
audit method, in 16 Markdown files. Every `##`/`###` section stands on its own and names its CWE or CVE ID and the API
names it is about, because exact names are what keyword search matches best. Open WebUI splits the files at their
headings into pieces of at most 1600 characters, and Ollama's `nomic-embed-text` turns each piece into a vector (with
its search prefixes). For every question Open WebUI lets the model write security search queries from the code
(VulnHunter's query template), searches with vectors and BM25 keywords together (hybrid search), and gives the 6 best
pieces to the model with the code. In our own retrieval test of the knowledge base (65 hand-written queries) the
expected document was always among the top 5; with the queries written from real code the right card is found less
often (below).

**With and without the knowledge base.** We removed only the knowledge base from the 9B model (same model, prompt and
parameters) and ran the same files. On the development sets both sides ran without the seed, on the blind sets both
with it:

| | With RAG | Without RAG |
|---|---|---|
| Development sets: vulnerabilities found (of 86) | 60–66 (two runs) | 55 |
| Development sets: clean files with a false alarm (of 30) | 12 | 16 |
| Hold-outs 3–5 alone: found (of 24) | 16–20 | 10 |
| Development sets: answers that ran out of length (of 116) | 15–17 | 21 |
| Blind sets: vulnerabilities found (of 21) | 13 (hold-out 7: 6, hold-out 8: 7) | 11 (7, 4) |
| Blind sets: clean files with a false alarm (of 15) | 11 (hold-out 7: 4, hold-out 8: 7) | 7 (1, 6) |
| Blind sets: answers that ran out of length (of 36) | 7 | 10 |

**What this shows.** With the knowledge base the same model found more vulnerabilities on the development sets (5 to
11 more) and on the blind sets (2 more), and its answers ran out of length less often. Its effect on false alarms was
not consistent: on the development sets it raised fewer (12 against 16 of 30 clean files), on the blind sets more (11
against 7 of 15). So the knowledge helps the model to recognize a weakness and to name it correctly; it does not make
it better at deciding whether a defence works. A likely reason (not measured separately): the retrieved cards describe
how a dangerous API goes wrong, which can also push the model to report that API where it is used safely. In round 1
the effect on naming was the same on a tiny set: three small models named the right CWE for 2–3 of 7 bugs without the
knowledge base and for 7 of 7 with it (section 9).

**Did the right knowledge reach the model?** For every answer Open WebUI records which knowledge files the retrieved
pieces came from. For almost a third of the vulnerable development files (25–27 of 86), none of the six pieces came
from the file that holds the right CWE card; the model then found only 14–16 of them (56–59%). When that file was
among the pieces, it found 44–52 of 59–61 (75–85%). This is not a clean cause-and-effect measurement (a hard file is
also harder to search for), but it shows where the RAG can still improve: the search, not the content.

**Why the search misses.** A round-1 analysis of Open WebUI's own retrieval found that the knowledge base has a card
for every weakness the model missed. Open WebUI keeps the 6 best-scoring pieces over all of its search queries, and
queries with concrete API names (SQL, shell commands) score higher than abstract ones ("missing authorization check"),
so the card for a *missing* check is often crowded out. Ten pieces instead of six brought the right card for 61
instead of 50 of the 86 files, but that setting was not adopted (section 9).

---

## 5. CPU and GPU

**Two versions of the same system.** "VulnHunter 9B (RAG, CPU)" sets the Ollama option `num_gpu` to 0: Ollama keeps
the whole model in main memory and computes on the processor, even on a PC with a graphics card. "VulnHunter 9B (RAG,
GPU)" lets Ollama put the model on an NVIDIA GPU when it finds one. Everything else (model, knowledge base, prompts,
parameters) is identical. We checked where the model ran with `ollama ps` (`100% CPU` or `100% GPU`) and in Ollama's
log (`reason=cpu-only`).

**Time per answer.**

| Machine | Version | Time per answer |
|---|---|---|
| Desktop, Intel i5-11400F (6 cores), 32 GB RAM | CPU | 1.5–6.2 min, 3.7 on average, over 27 files of 18–135 lines (the five CPU test files: 2.6–4.7 min; the 22 files of hold-out 8: 1.5–6.2 min); first words after 1.1–2 min |
| Laptop, Intel i7-9750H (6 cores), 16 GB RAM | CPU | 4.6–6.8 min for files of 18–54 lines (round 1); first words after about 3 min |
| Cloud machine, 4 virtual cores, 16 GB RAM, cut off from the internet | CPU | 3.6–9.8 min for the three TUTORIAL examples (five runs: 301–477 s, 550–563 s, 292–394 s, 217–258 s and 491–587 s; the speed of these shared machines varies) |
| Desktop, NVIDIA RTX 4060 Ti (16 GB) | GPU | 24–27 s on average over the 116 development files (three runs) and 28 s over the 36 blind files; the whole model fits on the card |

The five CPU test files are the three TUTORIAL examples and two development files (`exam/inventory.go` and
`exam/CustomerDao.java`). For our files (up to 135 lines) the time depended on the length of the answer, not of the
file: on hold-out 8 the six answers that ran out of length took the longest (5.9–6.2 min), and the shortest (1.5–2 min)
were short answers without any finding.

**Memory.** On the CPU the 9B model needs about 7.7 GB of RAM for itself. On the 16 GB laptop at least 2.7 GB stayed
free with Open WebUI running, which is why the TUTORIAL asks for 16 GB. VulnHunter unloads the model after every answer
(Keep Alive 0), because Ollama 0.40 with Qwen 3.5 keeps growing in memory while a model stays loaded.

**Are the CPU answers as good?** About as good, but not the same. On the five CPU test files the CPU version found the
expected vulnerability in all five, like the GPU version. On hold-out 8 (its only blind run) it found 6 of the 11
vulnerabilities and raised a false alarm on 5 of the 11 clean files; the GPU version found 7 and raised false
alarms on 7. None of the 22 answers was word for word the same as on the GPU, and the outcome (found or not, false alarm
or not) differed on 7 of the 22 files, in both directions: 3 of the 11 vulnerable files and 4 of the 11 clean ones, most
of which are deliberate near misses. For comparison, two GPU runs of the development files differed on 26 of 116
(section 6); hold-out 8 has no second GPU run. The processor and the graphics card compute slightly differently, so the
seed gives the same answer only within one version.

**Offline.** The TUTORIAL was run end to end with the official Open WebUI and Ollama Docker images on a CPU-only cloud
machine (GitHub Actions workflow `openwebui-docker`). After the downloads the containers were cut off from the internet
by a firewall rule; the setup, a restart of Open WebUI and the answers to the three examples all worked. The firewall
also logs what it blocks. In one run on December 17 (GitHub Actions run 50005406207) it dropped 48 packets, all from
the Open WebUI container and none of them an attempt to open a new TCP connection (no SYN): 40 belonged to HTTPS
connections that Open WebUI had opened before the cut (on its first start it downloads a default embedding model from
Hugging Face, which VulnHunter does not use), and 8 were DNS lookups of Open WebUI's built-in OpenAI connection, which
failed. Neither Ollama nor VulnHunter's setup, knowledge search or agent tried to reach the internet. Two later runs that
day, with Open WebUI 0.14.1, blocked 70 packets (50028350882) and 96 packets (50048371491, the delivered version), again
with no new TCP connection: HTTPS packets of earlier connections and 8 DNS packets each. The same test passed on
Windows 11 with Docker Desktop and the network switched off (round 1).

---

## 6. Reproducibility

**The same setup does not always give the same answer.** We ran the Open WebUI + 9B configuration twice on the 116
development files, with nothing changed in between: it found 60 and 66 of the 86 vulnerabilities, and gave false
alarms on 12 and 12 of the 30 clean files — but not on the same 12. For 26 of the 116 files the two runs disagreed.
Two things vary from run to run: the model samples its words (temperature 0.1), and Open WebUI first lets the model
write the search queries for the knowledge base, so different queries can bring different knowledge pieces.

**A fixed seed makes the answers repeatable.** Without a seed, not one of the 116 answers of the two runs above was
word-for-word the same. With the Ollama option `seed` set to 42 (nothing else changed), we asked the same 10 files
three times, hours apart (twice in a pilot, once more in the full run): 9 of the 10 answers were identical all three
times; the tenth had the same knowledge pieces and the same finding, worded differently in one of the three runs (GPU
arithmetic is not perfectly deterministic). On all 116 development files the seeded setup found 65/86 with false
alarms on 13/30 clean files, as good as the runs without a seed, so we adopted it: all VulnHunter presets set seed 42.

**What the seed does and does not promise.** The same code usually gets the same answer again in the same Open WebUI
installation, with the same version of VulnHunter (CPU or GPU) and the same Ollama: in the GPU pilot, 9 of 10 files. On
the CPU we asked VulnHunter 9B (RAG, CPU) about `sensor_gateway.c` twice: the two answers were identical, word for word,
with the same knowledge pieces. A new installation answers differently, even on the same PC: Open WebUI 0.14 writes the
ID of the knowledge base, which is random for every installation, into the text it sends to the model with every
knowledge piece. Our two end-to-end tests on the desktop, each with a fresh Open WebUI, found the right vulnerabilities
in all three examples with both 9B versions, but not one answer was the same word for word in both tests (8 of 8
differed, including the optional 4B ones; a check on one file showed the same six knowledge pieces in two
installations). Another computer or the other version also changes the arithmetic slightly. And asking again no longer
gives a second chance: if an answer stops without its Findings part, ask about a smaller part of the code instead
(TUTORIAL Step 5).

**What this means for our numbers.** Differences of about ±6 files on the 116-file set are within the run-to-run
variation, so we decided only on larger differences, with the rules written down before each measurement, and we
report the development-set results of the main configuration as the range of its three runs (two without the seed, one
with it).

**Repeating our measurements.** The development sets, their labels, the scripts and every round-2 answer on them are in
the GitHub repository: `src/eval/eval_openwebui.py` sends every file of a set to a running Open WebUI exactly as in
TUTORIAL Step 5 and stores the answers, `src/eval/score_strict.py` applies the strict scoring of section 1 to stored
answers, and `src/eval/results/round2/` holds our answers, so every development-set number in this document can be
recounted.

---

## 7. False alarms: what we tried

False alarms on clean code are the main weakness of a small model. We read every false alarm of the two baseline runs
(development sets) and found three patterns:

1. **Arguing around a working check.** The model sees the defence (an allow-list, an exact match against a fixed set,
   a map lookup with a default, a bounded format like `%.40s`) and then invents a bypass that does not work in this
   code: "HTTP parameter pollution", "URL-encoded variants", "a negative `uint8_t`".
2. **Contradicting itself.** The finding's own text says the sink is protected ("None needed; the sink is protected
   by parameterization"), but the finding is still reported.
3. **Thinking aloud.** The model writes "Wait, ..." again and again, runs out of answer length, and the last thing it
   wrote is a finding (5 of the 12 false alarms of one run).

We tested two remedies, each with an acceptance rule written down before its first run: on a fixed set of 54 files
(30 clean, 24 vulnerable) it had to cut false alarms by at least 4 without losing more than 2 detections, and then on
all 116 development files cut false alarms by at least 4 without losing more than 3 detections or adding more than 2
empty answers (compared with the worse of the two baseline runs).

**F1 — "name the input that gets through".** Three sentences added to the system prompt: test every check on the path
with a concrete attacker input; a candidate is real only if you can name an input that passes every check and still
reaches the dangerous operation (or there is no check); before writing a finding, re-read why the checks fail, and drop
it if they work. On the 54 files: false alarms 12 → 8 of 30, detections 16 of 24 (baselines 16 and 20). On all 116
development files: false alarms on 9 of 30 clean files (baselines 12 and 12), 63 of 86 found, and 13 vulnerable files
without any finding (baselines 11 and 9). It removed 3 false alarms, one fewer than the rule required, and left more
vulnerable files without findings, so it was **not adopted**, and we did not run it again.

**F2 — a second check of every finding.** After the answer, every finding is checked again by the same model in a
separate request, with the skeptical review questions of our multi-step agent (is the data attacker-controlled, does
it reach the line, is it adequately protected?); rejected findings are removed. Simulated on the answers of both
baseline runs: false alarms fell from 12 to 6 and from 12 to 10 of 30, but the check also rejected real
vulnerabilities: detections fell from 60 to 55 and from 66 to 59 of 86, and the answers without any finding on
vulnerable files rose from 11 to 21 and from 9 to 17. **Not adopted**: for this course a missed vulnerability is the
worse error (a system that misses the instructor's zero-day fails), and the rule allowed at most 3 lost detections. It
would also add one more model request per finding (1–2 minutes each on a CPU).

---

## 8. The multi-step agent

Besides the Open WebUI chat we built a multi-step agent: a Python program (versions v3 to v10b, December 5–6) that
talks to Ollama directly and works in fixed steps instead of one chat answer:

1. a pattern scanner lists the dangerous calls of the file's language (for example `strcpy`, `pickle.loads`,
   `Runtime.exec`);
2. the model proposes up to 4 candidate vulnerabilities for the file;
3. for every candidate the agent searches the same knowledge base separately (its own hybrid index, also embedded with
   `nomic-embed-text`) and the model analyses the candidate with that knowledge;
4. a verification step asks skeptical questions (is the data attacker-controlled, does it reach the line, is it
   adequately protected?) and drops the candidates that fail;
5. it writes a report (Markdown and JSON).

The model settings are fixed (temperature 0, seed 7). It needs Python next to Ollama and does not run inside Open WebUI,
so the delivered system is the Open WebUI version, which matches the required setup (Ollama + Open WebUI in Docker).
For round 2 the agent was not changed (version v10b); it was run on the same files, with every file copied to a
neutral name first, because the agent tells the model the file name.

**Results.** On the development sets the agent raised far fewer false alarms than the chat: on 4 of the 30 clean files
with the 9B model and on 7 with the 4B model, against 13 for the delivered chat, while it found about as many of the
86 vulnerabilities (64 and 68; chat 65). Most of this happens in step 3: when the model judges one candidate at a time,
it drops most wrong candidates itself (on the clean files 32–37 candidates were dropped there, only 0–2 by the
verification step). The other side of the same coin: with the 9B model, 17 vulnerable
files ended without any finding (chat: 7), more than the 13 we accepted for changes to the main system (section 7). With
the 4B model the agent left only 9 vulnerable files without a finding; to use it, download it (TUTORIAL Appendix F)
and write `--model qwen3.5:4b-q4_K_M` instead of `--model qwen3.5:9b` in the agent's command.

**On the blind sets** the agent kept its advantage in false alarms (2 of the 15 clean files with either model, against
11 for the delivered chat) but found fewer vulnerabilities than the chat (9B: 10 of 21, 4B: 11, chat: 13) and left 7–8
of the 21 vulnerable files without any finding (chat: 7). So the two approaches make different mistakes: the chat
finds more and raises more false alarms, the agent is more precise and misses more.

**On the CPU** (the desktop and the five files of section 5, each file under a neutral name) the agent found the
expected vulnerability in 4 of the 5 files with either model; the 9B chat version found all 5 (the 4B chat version named
the right CWE in all 5, but in two its line was more than 3 lines off). The 9B agent found nothing in
`sensor_gateway.c`: its analysis step dismissed the real `memcpy` overflow with a wrong argument (that a valid frame
cannot exceed the buffer). Run under the file's real name, exactly as in TUTORIAL Appendix H, the same agent found the
overflow at line 31 (CWE-121) on the CPU (6 minutes) and on the GPU (40 seconds) of the same PC, and on the cloud
machine in three runs (6, 11.5 and 20.5 minutes; in the slowest it named the overflow CWE-120, a close relative).
Code, model, knowledge, settings and seed were the same; only the file name differed. The 4B agent named the template
injection of `invoice_render.js` as XSS. On the CPU the agent is also slower than the chat with the same model, because
it asks the model several times per file: with 9B 137–378 s per file (average 284 s) against 157–283 s (average 198 s)
for the chat; with 4B 79–173 s (average 136 s) against 93–163 s (average 129 s). On the GPU agent and chat took about
the same time (24 s per file on average with 9B).

Because it raised the fewest false alarms, the agent is included in `rag.zip` as an optional alternative (TUTORIAL
Appendix H), with the 9B model. That choice followed a rule written down before the agent runs: the model with the
better balance on the development sets, measured as the average of the share of vulnerabilities found and the share
of clean files without a false alarm (9B 0.805, 4B 0.779). On the blind sets the 4B model was one file ahead (0.70
against 0.67), within the noise of 21 files. The main system stays the Open WebUI version: it is what the assignment
asks for (Ollama + Open WebUI), it shows the knowledge it used, it finds more, and it is the easiest to use. The agent
is the better choice when a false alarm costs more than a missed finding.

---

## 9. Earlier experiments (round 1, December 5–9)

These were measured with the earlier test method: the message to the model also contained the **file name**, and most
clean development files have names such as `c_copy_clean.c`. Because that could give the answer away, round 2 measured
everything again without file names (section 1). On the development sets the difference turned out to be small and
within the run-to-run variation: 9B found 63–68/86 with false alarms on 13–18/30 clean files with file names, and
60–66/86 with 12/30 without; 4B 63–64/86 and 25–26/30 with file names, 63/86 and 24/30 without. Some earlier numbers
also come from a faster simulation of Open WebUI instead of the real one (marked "simulation"). They are kept here
because they explain the decisions; compare them only with each other.

**The numbers in our e-mail of December 8.** They came from hold-outs 3–5 (24 vulnerable + 9 clean) with the round-1
method (simulation, with file names): 4B 14/24, 9B 20/24, agent (4B) 18/24, false alarms on 4–7 of the 9 clean files.
Measured again in round 2 on the same files, in the real Open WebUI and without file names: 9B 16 and 20/24 (two runs,
false alarms 5 and 6 of 9), 4B 17/24 (8 of 9), 9B without RAG 10/24 (5 of 9), agent with 4B 19/24 (4 of 9), agent with
9B 17/24 (1 of 9).

**Model and embedding choice (December 5).** Small set (7 vulnerable + 2 clean files), answers as JSON:

| Model (Q4_K_M) | without RAG: right CWE | with RAG: right CWE | false alarms (with RAG) |
|---|---|---|---|
| qwen3:4b-instruct-2507 | 2/7 | 7/7 | 1/2 |
| qwen3.5:4b | 3/7 | 7/7 | 0/2 |
| qwen2.5-coder:7b | 3/7 | 7/7 | 1/2 |

Without the knowledge base the models usually *spotted* the bug but named the wrong weakness type; with it all of
them named it correctly. Embedding models on a retrieval test (19 queries): `nomic-embed-text` with its search prefixes
was the most accurate (recall@1 0.95; without the prefixes 0.79) and the fastest on a CPU (75 ms per query), ahead of
`embeddinggemma` (0.89), `qwen3-embedding:0.6b` (0.84) and `bge-m3` (0.79). On the full knowledge base the hybrid search
(vectors + BM25) put the expected document in the top 5 for 65 of 65 test queries.

**The chat answer format (December 6–7).** The answer has two parts: a list of every suspicious spot with a one-word
verdict (REAL / NOT REAL) and the check that stops or does not stop the attack, then the findings. This cut repeated
and invented findings sharply. Rejected variants (each measured before deciding): a limit of 3 findings (more
repetition, more false alarms), Ollama's repeat penalty 1.1 (better in the simulation, but in the real Open WebUI it
garbled CWE numbers), a query template that lists vulnerability names (better retrieval, but false alarms on 9/9 clean
files with the 4B model), the model's "thinking" mode (answers 8–15 minutes on a CPU, many cut off), an
"evidence first" answer format (fixed 1 of 6 false alarms, added another and lost a detection) and, for the 9B model,
an instruction against "thinking aloud" (more answers ran out of length).

**4B or 9B (December 7–9).** On the hold-outs 3–6 (33 vulnerable + 13 clean, simulation) the 9B model found 26 with
false alarms on 8 clean files, the 4B model 19 with 10. In the real Open WebUI on all 116 development files, twice: 9B
63–68/86 found, false alarms 13–18/30; 4B 63–64/86, 25–26/30. On the blind hold-out 7: 9B 6/10 with 2/4 false alarms,
4B 5/10 with 4/4. The 9B model became the main model.

**Answer length 4096 instead of 2048 tokens (December 8).** Tested on the answers that had hit the limit: only 1 of 3
missed files was recovered and a clean file turned into a false alarm. Not adopted.

**10 instead of 6 knowledge pieces (Top-K 10, December 9).** With Top-K 10 the right CWE card reached the model for
61 instead of 50 of the 86 vulnerable files (retrieval measured alone), and the 9B model found 72/86 (false alarms
19/30) and 7/10 on hold-out 7. It was not adopted: the 4B model got worse under the same global setting, more 9B
answers ran out of length, and in the offline cloud test the answer for `sensor_gateway.c` ran out of length before its
findings.

---

## 10. Limitations

- **Small test sets.** With 21 vulnerable and 15 clean blind files, one file is 5–7 percentage points; differences of
  a few files between configurations are not meaningful.
- **Written by the builders.** All test programs, including the blind ones, were written by the team (with the same
  AI assistant) that built the system. They are independent of the tuning runs, not of the authors' idea of what a
  vulnerability looks like. The instructor's own programs are the real test.
- **Strict scoring can be unfair in both directions.** A finding with a defensible but different CWE (for example a
  write CWE for an over-read) counts as a miss; a finding at the right line with an accepted CWE counts as found even
  if its explanation is partly wrong.
- **Quality was measured on a GPU.** The CPU version uses the same model, knowledge and settings; section 5 compares
  the two on five files and on hold-out 8 (22 files), not on every set.
- **One model family.** We compared two sizes of Qwen 3.5 (and in round 1 three small models on a tiny set); other
  families within the rules (Llama, Mistral) were not measured in depth.
- **What stays hard:** bugs that span several functions or long files, *missing* checks (an ownership check that is
  not there), and false alarms on correct code that looks dangerous.
