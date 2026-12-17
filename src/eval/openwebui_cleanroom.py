"""Clean-room test of the delivery on a development machine without Docker.

Starts a fresh Open WebUI VERSION with `uvx` (own DATA_DIR under --work), creates the admin account, runs
openwebui/setup_openwebui.py exactly as the tutorial does, then pastes each given file into a chat with the model
"VulnHunter 9B (RAG, GPU)" (or --model, e.g. vulnhunter-rag-cpu) through the chat API (streaming) and records the time to the first text and to the full answer.
Answers are written to <work>/vt_<VERSION>/answers.json. Run it again with the same --work to reuse the install
(the admin password is kept in pw.txt there; the setup then only re-applies settings).

To measure on the CPU only, start Ollama without GPU first (see CLAUDE.md, "CPU-only Ollama").

Usage:
    uv run python src/eval/openwebui_cleanroom.py 0.13.5 8093 --work %TEMP%\\owui examples/sensor_gateway.c
    uv run python src/eval/openwebui_cleanroom.py 0.13.5 8093 --setup C:\\rag\\openwebui\\setup_openwebui.py ...
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("version", help="Open WebUI version, e.g. 0.13.5")
    ap.add_argument("port")
    ap.add_argument("files", nargs="*", default=["examples/sensor_gateway.c"])
    ap.add_argument("--work", type=Path, required=True, help="folder for the Open WebUI data (outside the repo)")
    ap.add_argument("--model", default="vulnhunter-rag", help="model preset id to chat with (default %(default)s)")
    ap.add_argument("--setup", type=Path, default=REPO / "src/openwebui/setup_openwebui.py",
                    help="setup script to test (e.g. the one from an unpacked rag.zip)")
    args = ap.parse_args()

    base = args.work / f"vt_{args.version}"
    (base / "data").mkdir(parents=True, exist_ok=True)
    url = f"http://localhost:{args.port}"
    log = open(base / "server.log", "w", encoding="utf-8")
    env = dict(os.environ, DATA_DIR=str(base / "data"), PYTHONIOENCODING="utf-8")
    srv = subprocess.Popen(["uvx", "--python", "3.12", f"open-webui@{args.version}", "serve", "--port", args.port],
                           cwd=base, env=env, stdout=log, stderr=subprocess.STDOUT)

    def api(path, body=None, tok=None, timeout=60):
        h = {"Content-Type": "application/json"}
        if tok:
            h["Authorization"] = "Bearer " + tok
        r = urllib.request.Request(url + path, data=json.dumps(body).encode() if body is not None else None,
                                   headers=h, method="POST" if body is not None else "GET")
        return json.loads(urllib.request.urlopen(r, timeout=timeout).read())

    try:
        t0 = time.time()
        while True:
            try:
                print("server", api("/api/version"), f"{time.time() - t0:.0f}s", flush=True)
                break
            except Exception:
                if srv.poll() is not None or time.time() - t0 > 900:
                    raise SystemExit("server did not start; see " + str(base / "server.log"))
                time.sleep(5)
        pwf = base / "pw.txt"
        if not pwf.exists():
            pwf.write_text(secrets.token_urlsafe(16))
        pw = pwf.read_text().strip()
        try:
            tok = api("/api/v1/auths/signup", {"name": "Tester", "email": "tester@example.com", "password": pw})["token"]
        except Exception:
            tok = api("/api/v1/auths/signin", {"email": "tester@example.com", "password": pw})["token"]
        t1 = time.time()
        r = subprocess.run([sys.executable, str(args.setup), "--url", url, "--email", "tester@example.com",
                            "--password", pw], capture_output=True, text=True, encoding="utf-8")
        print(r.stdout + r.stderr, f"setup {time.time() - t1:.0f}s rc={r.returncode}", flush=True)
        if r.returncode:
            raise SystemExit(1)
        out = {}
        for f in args.files:
            p = (REPO / f) if not Path(f).is_absolute() else Path(f)
            # exactly the message of TUTORIAL Step 5 (no file name: it can give the answer away)
            prompt = f"Find the security vulnerabilities in this code:\n{p.read_text(encoding='utf-8')}"
            t2 = time.time()
            body = json.dumps({"model": args.model, "stream": True,
                               "messages": [{"role": "user", "content": prompt}]}).encode()
            req = urllib.request.Request(url + "/api/chat/completions", data=body, method="POST",
                                         headers={"Content-Type": "application/json", "Authorization": "Bearer " + tok})
            first, text, nsrc, errors = None, [], 0, []
            with urllib.request.urlopen(req, timeout=3600) as resp:
                for raw in resp:
                    line = raw.decode("utf-8", "replace").strip()
                    if not line.startswith("data:") or line == "data: [DONE]":
                        continue
                    try:
                        d = json.loads(line[5:])
                    except Exception:
                        continue
                    if "sources" in d:
                        nsrc += len(d["sources"])
                    if d.get("error"):
                        errors.append(str(d["error"])[:300])
                    for c in d.get("choices") or []:
                        piece = (c.get("delta") or {}).get("content")
                        if piece:
                            if first is None:
                                first = time.time() - t2
                            text.append(piece)
            ans = "".join(text)
            tot = time.time() - t2
            out[p.name] = {"first_token_s": round(first or -1, 1), "total_s": round(tot, 1), "sources": nsrc,
                           "errors": errors, "answer": ans}
            print(f"== {p.name}: first text {first or -1:.0f}s, total {tot:.0f}s, sources {nsrc}"
                  + (f", ERRORS {errors}" if errors else ""), flush=True)
            print(ans[:3000], flush=True)
        (base / "answers.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    finally:
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(srv.pid)], capture_output=True)


if __name__ == "__main__":
    main()
