"""Instructor-style end-to-end test of TUTORIAL.md on Windows with Docker Desktop.

It runs the tutorial's own PowerShell commands, read from TUTORIAL.md inside rag.zip; only the placeholders
ADMIN_EMAIL / ADMIN_PASSWORD are replaced:
  Part 1, online: unpack rag.zip from Downloads to C:\\rag (Step 1), `ollama pull` (Step 2), start Open WebUI in
  Docker (the tutorial's command), create the admin account, run the setup command (Step 4) twice; the second run
  must find 16/16 files.
  Part 2, offline: asks you to disconnect the network (Wi-Fi off / cable out) and waits until the PC is offline,
  restarts the Open WebUI container (like a reboot), runs the setup command again (as Part 2 says), then asks the
  models about the examples through the chat API, with exactly the message of TUTORIAL Step 5 (code pasted, answer
  streamed): "VulnHunter 9B (RAG, CPU)" (the default) and "VulnHunter 9B (RAG, GPU)" about all three, and, when
  qwen3.5:4b-q4_K_M is in Ollama, "VulnHunter 4B (RAG, CPU)" and "VulnHunter 4B (RAG, GPU)" about one each.
  A CPU answer must have 0% of the model on the GPU, and the next answer of the same model with the GPU preset
  must be on the GPU (when the PC has an NVIDIA GPU). It records the time to the first text and to the full answer
  and how much of the model was on the GPU.
Ollama and Docker Desktop are used with their default settings: nothing is set up that the instructor's PC would
not have. The report goes to %USERPROFILE%\\vulnhunter-e2e\\<date-time>\\report.md (+ answers and logs); the
exit code is 0 only if every check passed.

Usage (normal PowerShell window in the repository folder; Docker Desktop and Ollama running; network connected):
    uv run python tools\\windows_docker_e2e.py --fresh          # recommended on a test PC
    uv run python tools\\windows_docker_e2e.py --from-github    # test the public rag.zip instead of this checkout's
Options: --fresh deletes C:\\rag (only if it is a VulnHunter package) and the container and volume "open-webui"
first; --skip-offline runs Part 2 online; --quick asks "VulnHunter 9B (RAG, GPU)" about the three examples and
the CPU preset only about the shortest one (CPU answers take minutes each); --dry-run only prints the tutorial
commands that would run.
Developer check of the chat part against a running Open WebUI:
    --chat-only http://localhost:8096 --email E --password-file F --examples-dir examples
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import platform
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PUBLIC_ZIP = "https://github.com/hawk-droid/zeroday-rag/raw/main/rag.zip"
OWUI = "http://localhost:3000"
OLLAMA = "http://127.0.0.1:11434"
RAG_DIR = Path("C:/rag")
CONTAINER = "open-webui"
ADMIN_EMAIL = "e2e-admin@example.com"
EXAMPLES = [("sensor_gateway.c", "c"), ("backup_restore.py", "python"), ("invoice_render.js", "javascript")]
LANGS = dict(EXAMPLES)
PRESETS = {  # preset id -> (Ollama model, CPU only)
    "vulnhunter-rag": ("qwen3.5:9b", False),
    "vulnhunter-rag-cpu": ("qwen3.5:9b", True),
    "vulnhunter-rag-4b": ("qwen3.5:4b-q4_K_M", False),
    "vulnhunter-rag-4b-cpu": ("qwen3.5:4b-q4_K_M", True),
}
# order matters: each CPU-only answer is followed by an answer of the same model with the normal preset, which must
# be back on the GPU (Ollama must not keep using a model it loaded for the CPU)
RUNS = [(name, "vulnhunter-rag-cpu") for name, _ in EXAMPLES] + [(name, "vulnhunter-rag") for name, _ in EXAMPLES] \
    + [("backup_restore.py", "vulnhunter-rag-4b-cpu"), ("invoice_render.js", "vulnhunter-rag-4b")]
QUICK_RUNS = [("invoice_render.js", "vulnhunter-rag-cpu")] + [(name, "vulnhunter-rag") for name, _ in EXAMPLES]
BLOCK_KEYS = {  # which PowerShell block of TUTORIAL.md is which step (each key must occur in exactly one block)
    "unpack": "Expand-Archive",
    "pull": "ollama pull qwen3.5:9b",
    "owui": "ghcr.io/open-webui/open-webui",
    "setup": "setup_openwebui.py --url http://host.docker.internal:3000",
}
CHECKS = {  # what a correct answer must contain in its Findings part
    "sensor_gateway.c": [("memory-safety CWE at the memcpy",
                          lambda f: bool(re.search(r"CWE-(119|120|121|122|125|787|805|130|190|191)\b", f))
                          and "memcpy" in f)],
    "backup_restore.py": [("CWE-22 path traversal", lambda f: bool(re.search(r"CWE-22\b", f))),
                          ("CWE-78/77 command injection", lambda f: bool(re.search(r"CWE-(78|77)\b", f)))],
    "invoice_render.js": [("CWE-1336/94 template injection", lambda f: bool(re.search(r"CWE-(1336|94|74)\b", f)))],
}


def say(msg: str = "") -> None:
    print(msg, flush=True)


def banner(msg: str) -> None:
    say("\n" + "=" * 100)
    for line in msg.strip().splitlines():
        say("  " + line)
    say("=" * 100 + "\n")


def http_json(url: str, body: dict | None = None, token: str | None = None, timeout: float = 60) -> dict:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None, headers=headers,
                                 method="POST" if body is not None else "GET")
    return json.loads(urllib.request.urlopen(req, timeout=timeout).read())


def is_online() -> bool:
    for host, port in [("1.1.1.1", 443), ("8.8.8.8", 443), ("140.82.112.3", 443)]:
        try:
            socket.create_connection((host, port), timeout=2).close()
            return True
        except OSError:
            pass
    return False


def run(cmd: list[str], timeout: float = 600) -> tuple[int, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, repr(e)
    return r.returncode, (r.stdout + r.stderr).strip()


def run_ps_block(block: str, log: Path, replace: dict[str, str] | None = None) -> tuple[int, str, float]:
    """Run a PowerShell block of the tutorial line by line, as typed into a PowerShell window.

    Each line runs unchanged inside `& { ... }` (location changes persist; stderr of native tools is shown as text);
    the block stops at the first native command with a non-zero exit code, like a user would.
    """
    lines = []
    for line in block.splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        for k, v in (replace or {}).items():
            line = line.replace(k, v)
        lines.append("& {\n" + line + "\n} 2>&1 | ForEach-Object { \"$_\" }\n"
                     "if ($LASTEXITCODE) { exit $LASTEXITCODE }")
    # progress bars off: with redirected output Windows PowerShell would print them as CLIXML
    script = ("try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }\n$ErrorActionPreference = 'Continue'\n"
              "$ProgressPreference = 'SilentlyContinue'\n"
              "$global:LASTEXITCODE = 0\n" + "\n".join(lines) + "\nexit 0\n")
    enc = base64.b64encode(script.encode("utf-16-le")).decode()
    t0 = time.time()
    p = subprocess.Popen(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out = []
    assert p.stdout is not None
    for raw in p.stdout:
        line = raw.decode("utf-8", "replace").rstrip("\r\n")
        if line.startswith(("#< CLIXML", "<Objs ")):
            continue
        out.append(line)
        say("      | " + line)
    rc = p.wait()
    text = "\n".join(out)
    log.write_text(text + f"\n[exit code {rc}]\n", encoding="utf-8")
    return rc, text, time.time() - t0


def tutorial_blocks(tutorial: str) -> dict[str, str]:
    blocks = re.findall(r"```powershell\n(.*?)```", tutorial, flags=re.S)
    found = {}
    for name, key in BLOCK_KEYS.items():
        hits = [b for b in blocks if key in b]
        if len(hits) != 1:
            raise SystemExit(f"TUTORIAL.md: expected one PowerShell block containing '{key}', found {len(hits)}; "
                             "update BLOCK_KEYS in this test")
        found[name] = hits[0].strip("\n")
    return found


def wait_for(url: str, seconds: float) -> float | None:
    t0 = time.time()
    last = 0.0
    while time.time() - t0 < seconds:
        try:
            urllib.request.urlopen(url, timeout=5).read()
            return time.time() - t0
        except Exception:
            if time.time() - last > 30:
                say(f"      waiting for {url} ({time.time() - t0:.0f}s) ...")
                last = time.time()
            time.sleep(3)
    return None


class GpuSampler(threading.Thread):
    """Samples Ollama /api/ps while an answer is generated: share of the model's memory that is on the GPU."""

    def __init__(self, model: str) -> None:
        super().__init__(daemon=True)
        self.model, self.samples, self.stop_ev = model, [], threading.Event()

    def run(self) -> None:
        while not self.stop_ev.is_set():
            try:
                for m in http_json(OLLAMA + "/api/ps", timeout=5).get("models", []):
                    if self.model in (m.get("name"), m.get("model")) and m.get("size"):
                        self.samples.append(round(100 * (m.get("size_vram") or 0) / m["size"]))
            except Exception:
                pass
            self.stop_ev.wait(3)

    def result(self) -> str:
        return f"{max(self.samples)}%" if self.samples else "not seen"


def chat(url: str, token: str, model: str, prompt: str) -> dict:
    body = json.dumps({"model": model, "stream": True, "messages": [{"role": "user", "content": prompt}]}).encode()
    req = urllib.request.Request(url + "/api/chat/completions", data=body, method="POST",
                                 headers={"Content-Type": "application/json", "Authorization": "Bearer " + token})
    t0, first, parts, nsrc, errors = time.time(), None, [], 0, []
    with urllib.request.urlopen(req, timeout=3600) as resp:
        for raw in resp:
            line = raw.decode("utf-8", "replace").strip()
            if not line.startswith("data:") or line == "data: [DONE]":
                continue
            try:
                d = json.loads(line[5:])
            except ValueError:
                continue
            if "sources" in d:
                nsrc += len(d["sources"])
            if d.get("error"):
                errors.append(str(d["error"])[:300])
            for c in d.get("choices") or []:
                piece = (c.get("delta") or {}).get("content")
                if piece:
                    if first is None:
                        first = time.time() - t0
                        say(f"      first text after {first:.0f}s ...")
                    parts.append(piece)
    return {"first_s": round(first, 1) if first is not None else None, "total_s": round(time.time() - t0, 1),
            "sources": nsrc, "errors": errors, "answer": "".join(parts)}


def ask_examples(url: str, token: str, examples_dir: Path, quick: bool, has_gpu: bool) -> list[dict]:
    results = []
    # as the browser does on page load: Open WebUI 0.14 answers chats only for presets in its reloaded model list
    listed = http_json(url + "/api/models", token=token, timeout=120) or {}
    present = {m.get("id") for m in (listed.get("data") or [])}
    for name, model in QUICK_RUNS if quick else RUNS:
        if model not in present and model.startswith("vulnhunter-rag-4b"):
            continue  # the 4B presets exist only when the optional 4B model is in Ollama
        code = (examples_dir / name).read_text(encoding="utf-8")
        prompt = f"Find the security vulnerabilities in this code:\n{code}"   # TUTORIAL Step 5, nothing more
        say(f"    {name} with {model} ...")
        base_model, cpu_only = PRESETS[model]
        sampler = GpuSampler(base_model)
        sampler.start()
        try:
            r = chat(url, token, model, prompt)
        except Exception as e:  # noqa: BLE001 - report and continue with the next file
            r = {"first_s": None, "total_s": None, "sources": 0, "errors": [repr(e)], "answer": ""}
        sampler.stop_ev.set()
        sampler.join(5)
        findings = r["answer"].split("## Findings", 1)[1] if "## Findings" in r["answer"] else ""
        checks = [("answer has a Findings part", bool(findings)), ("knowledge base used (sources)", r["sources"] > 0),
                  ("no stream error", not r["errors"])]
        found = [(label, fn(findings)) for label, fn in CHECKS[name]]
        if "4b" in model and len(found) > 1:
            # the optional 4B model is less reliable (EXPERIMENTS.md, section 3): one of the expected ones is enough here
            labels = " or ".join(label for label, _ in found)
            found = [(labels, any(ok for _, ok in found))]
        checks += found
        if cpu_only:
            checks.append(("ran on the CPU only (0% on the GPU)", bool(sampler.samples) and max(sampler.samples) == 0))
        elif has_gpu:
            checks.append(("used the NVIDIA GPU", bool(sampler.samples) and max(sampler.samples) > 0))
        r.update(file=name, model=model, gpu=sampler.result(), checks=checks, ok=all(ok for _, ok in checks))
        say(f"      {name}: first text {r['first_s']}s, full answer {r['total_s']}s, model on GPU {r['gpu']}, "
            f"{'PASS' if r['ok'] else 'FAIL: ' + ', '.join(l for l, ok in checks if not ok)}")
        results.append(r)
    return results


def has_nvidia_gpu(env: dict[str, str]) -> bool:
    return env.get("GPU", "no NVIDIA driver found") != "no NVIDIA driver found"


def environment() -> dict[str, str]:
    env = {"Windows": platform.platform()}
    rc, out = run(["powershell.exe", "-NoProfile", "-Command",
                   "$c=Get-CimInstance Win32_Processor|Select-Object -First 1; $m=Get-CimInstance Win32_ComputerSystem;"
                   "'{0}; {1} GB RAM' -f $c.Name.Trim(), [math]::Round($m.TotalPhysicalMemory/1GB)"])
    env["CPU / RAM"] = out if rc == 0 else "?"
    rc, out = run(["nvidia-smi", "--query-gpu=name,driver_version,memory.total", "--format=csv,noheader"])
    env["GPU"] = out if rc == 0 else "no NVIDIA driver found"
    rc, out = run(["docker", "version", "--format", "{{.Server.Platform.Name}} (engine {{.Server.Version}})"])
    env["Docker"] = out if rc == 0 else "not running"
    try:
        env["Ollama"] = http_json(OLLAMA + "/api/version", timeout=5)["version"]
    except Exception:
        env["Ollama"] = "not reachable"
    return env


def optional(a: dict) -> bool:
    """The 4B presets are the optional extra of TUTORIAL Appendix F: reported, but they do not decide PASS/FAIL."""
    return "4b" in a["model"]


def write_report(work: Path, env: dict, steps: list, answers: list, notes: list[str]) -> bool:
    main = [a for a in answers if not optional(a)]
    ok = all(s[1] for s in steps) and bool(main) and all(a["ok"] for a in main)
    extra = [a for a in answers if optional(a)]
    md = [f"# VulnHunter: Windows + Docker Desktop end-to-end test ({dt.datetime.now():%Y-%m-%d %H:%M})", "",
          f"**Result: {'PASS' if ok else 'FAIL'}** (the 9B models of the tutorial's main path"
          + (f"; the optional 4B models: {sum(a['ok'] for a in extra)} of {len(extra)} answers passed their checks, "
             "reported below but not counted" if extra else "") + ")", "", "| | |", "|---|---|"]
    md += [f"| {k} | {v} |" for k, v in env.items()]
    md += ["", "| Step | Result | Time | Notes |", "|---|---|---|---|"]
    md += [f"| {name} | {'ok' if good else '**FAIL**'} | {secs:.0f} s | {note} |" for name, good, secs, note in steps]
    md += ["", "| File | Model | First text | Full answer | Model on GPU | Sources | Checks |", "|---|---|---|---|---|---|---|"]
    for a in answers:
        failed = [label for label, good in a["checks"] if not good]
        md.append(f"| {a['file']} | {a['model']}{' (optional)' if optional(a) else ''} | {a['first_s']} s | "
                  f"{a['total_s']} s | {a['gpu']} | {a['sources']} | "
                  f"{'all passed' if not failed else '**failed:** ' + ', '.join(failed)} |")
    md += ["", *notes, "", "Full answers: `answers.md`; command output: `*.log` in this folder."]
    (work / "report.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    (work / "answers.json").write_text(json.dumps(answers, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    (work / "answers.md").write_text("\n\n".join(f"## {a['file']} ({a['model']}): first text {a['first_s']} s, full "
                                                 f"answer {a['total_s']} s\n\n{a['answer']}" for a in answers) + "\n",
                                     encoding="utf-8")
    say("\n" + "\n".join(md))
    say(f"\nReport: {work / 'report.md'}")
    return ok


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--fresh", action="store_true", help="delete C:\\rag and the open-webui container + volume first")
    ap.add_argument("--from-github", action="store_true", help="download the public rag.zip (as the instructor does)")
    ap.add_argument("--skip-offline", action="store_true", help="run Part 2 without disconnecting the network")
    ap.add_argument("--quick", action="store_true",
                    help="the GPU preset on the three examples, the CPU preset on one, no 4B answers")
    ap.add_argument("--dry-run", action="store_true", help="only print the tutorial commands that would run")
    ap.add_argument("--chat-only", metavar="URL", help="developer check: only the chat part, against this Open WebUI")
    ap.add_argument("--email", default=ADMIN_EMAIL)
    ap.add_argument("--password-file", type=Path)
    ap.add_argument("--examples-dir", type=Path, default=RAG_DIR / "examples")
    args = ap.parse_args()

    work = Path.home() / "vulnhunter-e2e" / dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    work.mkdir(parents=True, exist_ok=True)
    steps: list[tuple[str, bool, float, str]] = []

    if args.chat_only:
        password = args.password_file.read_text(encoding="utf-8").strip()
        token = http_json(args.chat_only + "/api/v1/auths/signin", {"email": args.email, "password": password})["token"]
        env = environment() | {"Open WebUI": http_json(args.chat_only + "/api/version")["version"] + " (chat-only check)"}
        answers = ask_examples(args.chat_only, token, args.examples_dir, args.quick, has_nvidia_gpu(env))
        return 0 if write_report(work, env, steps, answers, ["Chat part only (developer check)."]) else 1

    if platform.system() != "Windows":
        raise SystemExit("This test is for Windows (PowerShell + Docker Desktop).")
    zip_path = Path.home() / "Downloads" / "rag.zip"
    source = PUBLIC_ZIP if args.from_github else str(REPO / "rag.zip")
    src_zip = _download(PUBLIC_ZIP, work) if args.from_github else REPO / "rag.zip"
    with zipfile.ZipFile(src_zip) as z:
        tutorial = z.read("rag/TUTORIAL.md").decode("utf-8")
    blocks = tutorial_blocks(tutorial)
    if args.dry_run:
        for name, block in blocks.items():
            say(f"--- {name} ---\n{block}\n")
        say(f"rag.zip source: {source}; work folder: {work}")
        return 0

    # ---- preflight -----------------------------------------------------------------------------------------------
    env = environment()
    for k, v in env.items():
        say(f"  {k}: {v}")
    if env["Docker"] == "not running":
        raise SystemExit("Docker Desktop is not running: start it and wait until it shows 'Engine running'.")
    if env["Ollama"] == "not reachable":
        raise SystemExit("Ollama is not running: start 'Ollama' from the Start menu.")
    if not is_online():
        raise SystemExit("Part 1 needs the internet (model and image downloads): connect the network first.")
    rc, out = run(["docker", "ps", "-a", "--filter", f"name=^{CONTAINER}$", "--format", "{{.Names}}"])
    if out.strip() == CONTAINER:
        if not args.fresh:
            raise SystemExit(f"A container named '{CONTAINER}' exists. Run with --fresh to delete it and its data "
                             f"(volume '{CONTAINER}'), or remove it yourself.")
        say(f"  --fresh: removing the container and the volume '{CONTAINER}'")
        run(["docker", "rm", "-f", CONTAINER])
    if args.fresh:
        run(["docker", "volume", "rm", CONTAINER])
    if RAG_DIR.exists():
        if not args.fresh:
            say(f"  NOTE: {RAG_DIR} exists; the tutorial's Expand-Archive -Force overwrites it (use --fresh for a clean test)")
        elif (RAG_DIR / "TUTORIAL.md").exists() and (RAG_DIR / "openwebui" / "setup_openwebui.py").exists():
            say(f"  --fresh: deleting {RAG_DIR}")
            shutil.rmtree(RAG_DIR)
        else:
            raise SystemExit(f"{RAG_DIR} exists and is not a VulnHunter package: move it away first.")
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src_zip, zip_path)
    sha = hashlib.sha256(zip_path.read_bytes()).hexdigest()[:16]
    env["rag.zip"] = f"{source} (sha256 {sha}...)"
    notes: list[str] = []

    # ---- Part 1 (online) -----------------------------------------------------------------------------------------
    banner("PART 1 (online): the commands of TUTORIAL.md Steps 1-4")
    say("  [1.1] unpack rag.zip")
    rc, out, secs = run_ps_block(blocks["unpack"], work / "1_unpack.log")
    good = (RAG_DIR / "openwebui" / "setup_openwebui.py").exists()
    steps.append(("1.1 unpack rag.zip to C:\\rag", good, secs, ""))
    if not good:
        return finish(work, env, steps, [], notes)

    say("  [1.2] ollama pull")
    rc, out, secs = run_ps_block(blocks["pull"], work / "2_pull.log")
    steps.append(("Step 2: ollama pull (models of the tutorial)", rc == 0, secs, f"exit code {rc}"))

    say("  [Part 1] start Open WebUI in Docker (the tutorial's command)")
    rc, out, secs = run_ps_block(blocks["owui"], work / "3_open_webui.log")
    up = wait_for(OWUI + "/api/version", 1500) if rc == 0 else None
    steps.append(("Open WebUI container started", up is not None, secs + (up or 0), f"exit code {rc}"))
    if up is None:
        return finish(work, env, steps, [], notes)
    env["Open WebUI"] = http_json(OWUI + "/api/version")["version"]
    # characters PowerShell would change without the tutorial's single quotes, and a space; never starts with "-"
    password = "e2e $&;#(),@" + secrets.token_hex(10)
    (work / "pw.txt").write_text(password, encoding="utf-8")
    try:
        http_json(OWUI + "/api/v1/auths/signup", {"name": "E2E Admin", "email": ADMIN_EMAIL, "password": password})
        steps.append(("admin account created", True, 0, ADMIN_EMAIL))
    except urllib.error.HTTPError as e:
        steps.append(("admin account created", False, 0, f"HTTP {e.code}: use --fresh"))
        return finish(work, env, steps, [], notes)

    fill = {"ADMIN_EMAIL": ADMIN_EMAIL, "ADMIN_PASSWORD": password}
    tags = [m["name"] for m in http_json(OLLAMA + "/api/tags").get("models", [])]
    for i in (1, 2):
        say(f"  [1.3] setup command, run {i}")
        rc, out, secs = run_ps_block(blocks["setup"], work / f"4_setup_{i}.log", fill)
        need = ["[1b] background tasks:", "ready with 16 files"]
        if i == 1:
            need += ["preset 'VulnHunter 9B (RAG, CPU)' created (base qwen3.5:9b, CPU only: num_gpu 0)",
                     "preset 'VulnHunter 9B (RAG, GPU)' created (base qwen3.5:9b)"]
            if "qwen3.5:4b-q4_K_M" in tags:
                need += ["preset 'VulnHunter 4B (RAG, CPU)' created", "preset 'VulnHunter 4B (RAG, GPU)' created"]
        if i == 2:
            need = ["[1b] background tasks:", "16/16 files present"]
        missing = [n for n in need if n not in out]
        good = rc == 0 and not missing and "ERROR" not in out
        steps.append((f"1.3 setup command (run {i})", good, secs, "; ".join(f"missing: {m}" for m in missing)))
        if i == 1 and not good:
            return finish(work, env, steps, [], notes)

    # ---- Part 2 (offline) ----------------------------------------------------------------------------------------
    if args.skip_offline:
        notes.append("Part 2 ran ONLINE (--skip-offline).")
    else:
        banner("PART 2 (offline)\n\nDisconnect the network NOW: turn Wi-Fi off and/or unplug the network cable.\n"
               "The test continues by itself as soon as this PC is offline (it waits up to 20 minutes).")
        t0 = time.time()
        while is_online() and time.time() - t0 < 1200:
            time.sleep(3)
        if is_online():
            notes.append("The PC did not go offline within 20 minutes: Part 2 ran ONLINE.")
            say("  still online after 20 minutes: Part 2 runs online")
        else:
            say(f"  offline after {time.time() - t0:.0f}s: continuing")
            notes.append("Part 2 ran OFFLINE (no route to the internet, checked before and after).")

    say("  [Part 2] restart Open WebUI (like rebooting the PC)")
    t0 = time.time()
    run(["docker", "restart", CONTAINER], timeout=300)
    up = wait_for(OWUI + "/api/version", 600)
    steps.append(("Open WebUI restarted (Part 2)", up is not None, time.time() - t0, ""))
    if up is None:
        return finish(work, env, steps, [], notes, offline=not args.skip_offline)

    say("  [Part 2] setup command once more (as Part 2 says)")
    rc, out, secs = run_ps_block(blocks["setup"], work / "5_setup_part2.log", fill)
    good = rc == 0 and "16/16 files present" in out and "[1b] background tasks:" in out and "ERROR" not in out
    steps.append(("Part 2: setup command again", good, secs, ""))

    say("  [Part 2] the examples, pasted into chats with the VulnHunter models")
    token = http_json(OWUI + "/api/v1/auths/signin", {"email": ADMIN_EMAIL, "password": password})["token"]
    answers = ask_examples(OWUI, token, RAG_DIR / "examples", args.quick, has_nvidia_gpu(env))
    if not args.skip_offline and is_online():
        notes.append("WARNING: the PC was online again at the end of Part 2.")
    return finish(work, env, steps, answers, notes, offline=not args.skip_offline)


def _download(url: str, work: Path) -> Path:
    dest = work / "rag.zip"
    with urllib.request.urlopen(url, timeout=120) as r:
        dest.write_bytes(r.read())
    return dest


def finish(work: Path, env: dict, steps: list, answers: list, notes: list[str], offline: bool = False) -> int:
    if offline:
        banner("You can reconnect the network now.")
    return 0 if write_report(work, env, steps, answers, notes) else 1


if __name__ == "__main__":
    sys.exit(main())
