"""One-command Open WebUI setup for VulnHunter (Python standard library only).

What it does, through the Open WebUI REST API:
  1. Sets the document embedding engine to Ollama / nomic-embed-text (+ query/document prefixes).
  2. Sets retrieval options: hybrid search (BM25 + vectors, no reranker download), Top-K,
     Markdown-header chunking, chunk size, and a security-focused RAG template.
  3. Creates the Knowledge collection "VulnHunter KB" and uploads the Markdown files of kb_openwebui/.
  4. Creates the model preset "VulnHunter (RAG)" = base model (qwen3.5:9b) + system prompt + parameters + knowledge,
     and "VulnHunter 4B (RAG)" with the same settings when the optional smaller model qwen3.5:4b-q4_K_M is in Ollama.

Steps 1-2 and the background-task settings are global in Open WebUI. Before changing them the first time, the
current values are saved to openwebui/settings_before_vulnhunter.json; --restore puts them back.

Usage (PowerShell or bash, from the unpacked rag folder):
    python openwebui/setup_openwebui.py --url http://localhost:3000 --email you@example.com --password ...
    python openwebui/setup_openwebui.py --url http://localhost:3000 --token <API key from Settings > Account>
    python openwebui/setup_openwebui.py --url http://localhost:3000 --email ... --password ... --restore

Options --base-model, --ollama-url, --skip-kb, --skip-model, --skip-settings are available (see --help).
Everything is sent only to the given Open WebUI URL; nothing else is contacted.
"""

from __future__ import annotations

import argparse
import json
import mimetypes
import socket
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent


def find_root() -> Path:
    for base in (HERE, *HERE.parents):
        if (base / "kb_openwebui").is_dir() or (base / "kb" / "method").is_dir():
            return base
    return HERE.parent


ROOT = find_root()
KB_NAME = "VulnHunter KB"
MODEL_ID = "vulnhunter-rag"
MODEL_NAME = "VulnHunter (RAG)"
MAIN_MODEL = "qwen3.5:9b"  # needs about 8 GB of RAM for itself (a PC with 16 GB)
# Smaller model: answers faster on a CPU and fits a PC with 8 GB of RAM, but finds fewer vulnerabilities in our
# tests. Its preset is created only when the model has been pulled into Ollama.
OPTIONAL_MODEL = "qwen3.5:4b-q4_K_M"
OPTIONAL_ID = "vulnhunter-rag-4b"
OPTIONAL_NAME = "VulnHunter 4B (RAG)"


class Api:
    def __init__(self, url: str, token: str | None = None):
        self.url = url.rstrip("/")
        self.token = token

    def request(self, method: str, path: str, body=None, headers: dict | None = None, raw: bytes | None = None,
                timeout: int = 3600):
        h = {"Accept": "application/json"}
        if self.token:
            h["Authorization"] = f"Bearer {self.token}"
        data = raw
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            h["Content-Type"] = "application/json"
        h.update(headers or {})
        req = urllib.request.Request(self.url + path, data=data, headers=h, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                text = resp.read().decode("utf-8", "replace")
            try:
                return json.loads(text) if text else None
            except ValueError:  # an HTML page: not Open WebUI, or an API this Open WebUI version does not have
                raise SystemExit(f"ERROR {method} {path}: the answer from {self.url} is not Open WebUI API data. "
                                 "Check that --url is the address of Open WebUI (the page you open in the "
                                 "browser).") from None
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")[:400]
            raise SystemExit(f"ERROR {method} {path}: HTTP {e.code} {detail}") from None
        except urllib.error.URLError as e:
            if isinstance(e.reason, (socket.timeout, TimeoutError)):
                raise SystemExit(f"ERROR {method} {path}: Open WebUI did not answer within {timeout} s. "
                                 "Run the same command again: finished steps are kept.") from None
            raise SystemExit(f"ERROR: cannot reach Open WebUI at {self.url} ({e.reason}).\n"
                             "Check that Open WebUI opens in the browser and that --url uses the same port "
                             "(from the Docker setup container: http://host.docker.internal:PORT).") from None
        except (socket.timeout, TimeoutError):
            raise SystemExit(f"ERROR {method} {path}: Open WebUI did not answer within {timeout} s. "
                             "Run the same command again: finished steps are kept.") from None

    def get(self, path):
        return self.request("GET", path)

    def post(self, path, body=None):
        return self.request("POST", path, body=body if body is not None else {})

    def upload(self, path: Path) -> dict:
        boundary = uuid.uuid4().hex
        ctype = mimetypes.guess_type(path.name)[0] or "text/markdown"
        payload = (
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{path.name}\"\r\n"
            f"Content-Type: {ctype}\r\n\r\n"
        ).encode("utf-8") + path.read_bytes() + f"\r\n--{boundary}--\r\n".encode("utf-8")
        return self.request("POST", "/api/v1/files/?process=true&process_in_background=false", raw=payload,
                            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})


def login(api: Api, email: str, password: str) -> str:
    try:
        r = api.post("/api/v1/auths/signin", {"email": email, "password": password})
    except SystemExit as e:
        if "HTTP 400" in str(e) or "HTTP 401" in str(e) or "HTTP 403" in str(e):
            raise SystemExit("ERROR: Open WebUI rejected the login. Use the email and password of an Open WebUI "
                             "ADMIN account (the first account created), or --token with an API key. "
                             "Open WebUI without a login screen (WEBUI_AUTH=False): --email admin@localhost --password admin") from None
        raise
    return r["token"]


OLLAMA_HELP = (
    "  - if a model is missing: run  ollama pull {missing}  on this computer, then run this command again;\n"
    "  - if Open WebUI cannot reach Ollama at all: in Open WebUI open Admin Panel > Settings > Connections and check\n"
    "    the Ollama URL (Docker: http://host.docker.internal:11434). If it still fails, quit Ollama from the tray,\n"
    "    run  setx OLLAMA_HOST 0.0.0.0  in PowerShell, start Ollama again and rerun this command.")


def preflight(api: Api, base_model: str) -> tuple[str | None, bool]:
    """Check before changing anything that Open WebUI sees Ollama and both models. Returns Ollama's URL
    as configured in Open WebUI (used for the embedding engine) or None if it cannot be read, and whether the
    optional smaller model is available."""
    ver = (api.get("/api/version") or {}).get("version", "?")  # exits with a clear message if unreachable
    print(f"[0/3] Open WebUI {ver} at {api.url}")
    try:
        me = api.get("/api/v1/auths/") or {}
    except SystemExit as e:
        raise SystemExit(f"ERROR: Open WebUI did not accept the login or API key ({e}).\n"
                         "  Use --email/--password of an Open WebUI ADMIN account, or a fresh API key.") from None
    if me.get("role") not in (None, "admin"):
        raise SystemExit(f"ERROR: the account {me.get('email', '')} is not an admin. Use the admin account "
                         "(the first account created in this Open WebUI).")
    ollama_url = None
    try:
        cfg = api.get("/ollama/config") or {}
        urls = cfg.get("OLLAMA_BASE_URLS") or []
        ollama_url = urls[0] if urls else None
    except SystemExit:
        pass
    try:
        tags = api.get("/ollama/api/tags") or {}
        names = {m.get("name") or m.get("model") or "" for m in tags.get("models", [])}
    except SystemExit as e:
        raise SystemExit(f"ERROR: Open WebUI cannot list the Ollama models ({e}).\n"
                         + OLLAMA_HELP.format(missing=f"{base_model} / nomic-embed-text")) from None

    def has(model: str) -> bool:
        want = model if ":" in model else model + ":latest"
        return want in names or model in names

    missing = [m for m in (base_model, "nomic-embed-text") if not has(m)]
    if missing:
        seen = ", ".join(sorted(n for n in names if n)) or "none"
        low_ram = (f"\n  - on a PC with less than 16 GB of RAM use the smaller model instead: ollama pull {OPTIONAL_MODEL}"
                   f"  and add  --base-model {OPTIONAL_MODEL}  to this command."
                   if base_model == MAIN_MODEL and MAIN_MODEL in missing else "")
        raise SystemExit(f"ERROR: Open WebUI (Ollama at {ollama_url or '?'}) does not see: {', '.join(missing)}.\n"
                         f"  Models it sees: {seen}\n" + OLLAMA_HELP.format(missing="  /  ollama pull ".join(missing))
                         + low_ram)
    print(f"      Ollama at {ollama_url or '?'}: {base_model} and nomic-embed-text found")
    optional = OPTIONAL_MODEL != base_model and has(OPTIONAL_MODEL)
    if optional:
        print(f"      optional smaller model {OPTIONAL_MODEL} found: the faster preset '{OPTIONAL_NAME}' will be added")
    return ollama_url, optional


BACKUP = HERE / "settings_before_vulnhunter.json"
# global settings this script changes (retrieval config keys; embedding and task configs are saved whole)
RETRIEVAL_KEYS = ["RAG_TEMPLATE", "TOP_K", "TOP_K_RERANKER", "RELEVANCE_THRESHOLD", "ENABLE_RAG_HYBRID_SEARCH",
                  "HYBRID_BM25_WEIGHT", "RAG_RERANKING_MODEL", "RAG_FULL_CONTEXT", "BYPASS_EMBEDDING_AND_RETRIEVAL",
                  "ENABLE_MARKDOWN_HEADER_TEXT_SPLITTER", "TEXT_SPLITTER", "CHUNK_MIN_SIZE_TARGET", "CHUNK_SIZE",
                  "CHUNK_OVERLAP"]


# Background task settings: /api/v1/tasks/config up to Open WebUI 0.13; 0.14 moved the same fields to
# /api/v1/system_model/config (and uses /api/v1/tasks for a to-do list feature).
TASK_CONFIG_PATHS = ("/api/v1/system_model/config", "/api/v1/tasks/config")


def get_task_config(api: Api):
    """(path, settings) of the background task settings in this Open WebUI version."""
    errors = []
    for path in TASK_CONFIG_PATHS:
        try:
            cfg = api.get(path)
        except (SystemExit, Exception) as e:
            errors.append(f"{path}: {e}")
            continue
        if isinstance(cfg, dict) and "ENABLE_TITLE_GENERATION" in cfg:
            return path, cfg
        errors.append(f"{path}: not the task settings")
    raise SystemExit("background task settings not found (" + "; ".join(errors) + ")")


def backup_settings(api: Api) -> None:
    """Save the global settings once, before this script changes them the first time (never fatal)."""
    if BACKUP.exists():
        return
    saved = {}
    for name, path in (("embedding", "/api/v1/retrieval/embedding"), ("retrieval", "/api/v1/retrieval/config")):
        try:
            saved[name] = api.get(path)
        except (SystemExit, Exception):
            pass
    try:
        saved["tasks_path"], saved["tasks"] = get_task_config(api)
    except (SystemExit, Exception):
        pass
    try:
        BACKUP.write_text(json.dumps(saved, indent=2), encoding="utf-8")
        print(f"[0b] your previous Open WebUI settings were saved to openwebui/{BACKUP.name} "
              "(undo with --restore)")
    except OSError as e:
        print(f"[0b] note: could not save the previous settings ({e}); --restore will not be available")


def restore_settings(api: Api) -> None:
    if not BACKUP.exists():
        raise SystemExit(f"ERROR: {BACKUP} not found (it is written by the first setup run)")
    saved = json.loads(BACKUP.read_text(encoding="utf-8"))
    if saved.get("embedding"):
        api.post("/api/v1/retrieval/embedding/update", saved["embedding"])
    if saved.get("retrieval"):
        api.post("/api/v1/retrieval/config/update",
                 {k: v for k, v in saved["retrieval"].items() if k in RETRIEVAL_KEYS})
    if saved.get("tasks"):
        api.post(saved.get("tasks_path", "/api/v1/tasks/config") + "/update", saved["tasks"])
    done = ", ".join(k for k in saved if k != "tasks_path")
    print(f"Restored the Open WebUI settings saved in openwebui/{BACKUP.name} ({done}).\n"
          f"The knowledge base '{KB_NAME}' and the model '{MODEL_NAME}' were kept; delete them in Workspace if you\n"
          "wish. To use VulnHunter again, run the setup command again (it re-applies its settings in seconds).")


def configure(api: Api, ollama_url: str | None) -> None:
    emb = api.get("/api/v1/retrieval/embedding")
    ollama_cfg = emb.get("ollama_config") or {}
    if ollama_url:
        ollama_cfg["url"] = ollama_url
    api.post("/api/v1/retrieval/embedding/update", {
        "RAG_EMBEDDING_ENGINE": "ollama",
        "RAG_EMBEDDING_MODEL": "nomic-embed-text",
        "RAG_EMBEDDING_QUERY_PREFIX": "search_query: ",
        "RAG_EMBEDDING_CONTENT_PREFIX": "search_document: ",
        "RAG_EMBEDDING_BATCH_SIZE": 16,
        "ollama_config": {"url": ollama_cfg.get("url", "http://host.docker.internal:11434"),
                          "key": ollama_cfg.get("key", "")},
    })
    template = (HERE / "rag_template.md").read_text(encoding="utf-8")
    settings = {
        "RAG_TEMPLATE": template,
        "TOP_K": 6,
        "TOP_K_RERANKER": 6,
        "RELEVANCE_THRESHOLD": 0.0,
        "ENABLE_RAG_HYBRID_SEARCH": True,
        "HYBRID_BM25_WEIGHT": 0.5,
        "RAG_RERANKING_MODEL": "",          # empty = no reranker download (offline safe)
        "RAG_FULL_CONTEXT": False,
        "BYPASS_EMBEDDING_AND_RETRIEVAL": False,
        "ENABLE_MARKDOWN_HEADER_TEXT_SPLITTER": True,
        "CHUNK_SIZE": 1600,
        "CHUNK_OVERLAP": 150,
    }
    # Chunk sizes are in characters: a token splitter left by another setup would make chunks ~4x larger
    # (6 of them would not fit the model's context). Older versions without the Markdown switch keep theirs.
    current = api.get("/api/v1/retrieval/config") or {}
    if "ENABLE_MARKDOWN_HEADER_TEXT_SPLITTER" in current or current.get("TEXT_SPLITTER") in ("token", "token_transformers"):
        settings["TEXT_SPLITTER"] = ""      # character splitter
    if "CHUNK_MIN_SIZE_TARGET" in current:
        settings["CHUNK_MIN_SIZE_TARGET"] = 0
    api.post("/api/v1/retrieval/config/update", settings)
    print("[1/3] retrieval settings: Ollama nomic-embed-text, hybrid search, Top-K 6, chunk 1600/150")


def configure_tasks(api: Api, query_mode: str) -> None:
    """Background LLM tasks. On a CPU every extra call keeps Ollama busy for tens of seconds, so title,
    tag, follow-up and autocomplete generation are switched off. The retrieval query is generated with a
    security-specific template (better knowledge-base hits than the raw code or the default web-search
    template)."""
    path, cfg = get_task_config(api)
    cfg.update({
        "ENABLE_TITLE_GENERATION": False,
        "ENABLE_TAGS_GENERATION": False,
        "ENABLE_FOLLOW_UP_GENERATION": False,
        "ENABLE_AUTOCOMPLETE_GENERATION": False,
        "ENABLE_SEARCH_QUERY_GENERATION": False,
        "ENABLE_RETRIEVAL_QUERY_GENERATION": query_mode != "off",
        "QUERY_GENERATION_PROMPT_TEMPLATE":
            (HERE / "query_template.md").read_text(encoding="utf-8") if query_mode == "security" else "",
    })
    api.post(path + "/update", cfg)
    print(f"[1b] background tasks: title/tags/follow-ups off; retrieval query generation: {query_mode}")


def knowledge_file_names(api: Api, kid: str) -> set[str]:
    """Names of the files already in a knowledge collection (newer and older Open WebUI APIs)."""
    entries: list = []
    try:
        r = api.get(f"/api/v1/knowledge/{kid}/files?limit=500") or {}
        entries = r.get("items", []) if isinstance(r, dict) else []
    except SystemExit:
        pass
    if not entries:
        try:
            entries = (api.get(f"/api/v1/knowledge/{kid}") or {}).get("files") or []
        except SystemExit:
            entries = []
    names = set()
    for f in entries:
        names.add(f.get("filename") or "")
        names.add((f.get("meta") or {}).get("name") or "")
    names.discard("")
    return names


def ensure_knowledge(api: Api, kb_dir: Path) -> dict:
    files = sorted(kb_dir.rglob("*.md"))
    if not files:
        raise SystemExit(f"ERROR: no .md files in {kb_dir}; run the command from the unpacked rag folder")
    existing = api.get("/api/v1/knowledge/")
    items = existing.get("items", existing) if isinstance(existing, dict) else existing
    k = next((x for x in items or [] if x.get("name") == KB_NAME), None)
    if k is not None:
        present = knowledge_file_names(api, k["id"])
        todo = [p for p in files if p.name not in present]
        print(f"[2/3] knowledge '{KB_NAME}' already exists: {len(files) - len(todo)}/{len(files)} files present")
    else:
        k = api.post("/api/v1/knowledge/create", {
            "name": KB_NAME,
            "description": "CWE cards, CVE pattern case studies, language source-to-sink guides and the audit "
                           "methodology.",
        })
        todo = files
    if todo:
        print(f"      uploading {len(todo)} files; Ollama embeds every chunk (about 5 min with a GPU, 10 min on a CPU)",
              flush=True)
    t0 = time.time()
    for i, path in enumerate(todo, 1):
        try:
            f = api.upload(path)
        except SystemExit as e:
            raise SystemExit(f"{e}\nUploading {path.name} failed. Usually Open WebUI cannot reach Ollama for the "
                             "embedding (see TUTORIAL.md section 6). Run the same command again afterwards: "
                             "files already uploaded are kept.") from None
        api.post(f"/api/v1/knowledge/{k['id']}/file/add", {"file_id": f["id"]})
        print(f"      uploaded {i}/{len(todo)}: {path.name} ({time.time() - t0:.0f}s)", flush=True)
    print(f"[2/3] knowledge '{KB_NAME}' ready with {len(files)} files")
    return k


def ensure_model(api: Api, base_model: str, knowledge: dict, model_id: str = MODEL_ID, model_name: str = MODEL_NAME,
                 step: str = "[3/3]", description: str = "") -> None:
    system = (HERE / "system_prompt.md").read_text(encoding="utf-8").strip()
    body = {
        "id": model_id,
        "base_model_id": base_model,
        "name": model_name,
        "meta": {
            "description": "Offline source-code vulnerability auditor (Ollama + VulnHunter RAG)." + description,
            "knowledge": [{"type": "collection", "id": knowledge["id"], "name": knowledge.get("name", KB_NAME),
                           "description": knowledge.get("description", "")}],
            "capabilities": {"citations": True},
        },
        "params": {
            "system": system,
            "temperature": 0.1,
            "num_ctx": 12288,
            "num_predict": 2048,
            "think": False,
            # 'legacy' = always retrieve from the attached knowledge for every message
            # (small models are unreliable at calling a knowledge-search tool themselves).
            "function_calling": "legacy",
            # unload after each answer: with qwen3.5 the Ollama runner's memory keeps growing while it stays
            # loaded (several GB after a few minutes of requests); reloading costs only a few seconds
            "keep_alive": "0",
        },
        "is_active": True,
    }
    try:
        exists = api.get(f"/api/v1/models/model?id={model_id}") is not None
    except SystemExit:  # 401/404 when the preset does not exist yet
        exists = False
    if exists:
        api.post("/api/v1/models/model/update", body)
        print(f"{step} model preset '{model_name}' updated (base {base_model})")
    else:
        api.post("/api/v1/models/create", body)
        print(f"{step} model preset '{model_name}' created (base {base_model})")


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", default="http://localhost:3000", help="Open WebUI address (default %(default)s)")
    ap.add_argument("--token", help="Open WebUI API key / JWT (Settings > Account)")
    ap.add_argument("--email")
    ap.add_argument("--password")
    ap.add_argument("--base-model", default=MAIN_MODEL,
                    help="Ollama model of the preset 'VulnHunter (RAG)' (default %(default)s; on a PC with less than "
                         "16 GB of RAM use qwen3.5:4b-q4_K_M)")
    ap.add_argument("--ollama-url", default=None,
                    help="Ollama URL as seen from Open WebUI (keep the current one if omitted)")
    default_kb = ROOT / "kb_openwebui" if (ROOT / "kb_openwebui").is_dir() else ROOT / "kb"
    ap.add_argument("--kb", type=Path, default=default_kb,
                    help="folder of Markdown files to upload (default: the 16-file bundle kb_openwebui/)")
    ap.add_argument("--query-mode", choices=["security", "default", "off"], default="security",
                    help="how Open WebUI builds the knowledge search query from the pasted code")
    ap.add_argument("--skip-settings", action="store_true")
    ap.add_argument("--skip-kb", action="store_true")
    ap.add_argument("--skip-model", action="store_true")
    ap.add_argument("--restore", action="store_true",
                    help="put back the global Open WebUI settings saved before the first setup run, then exit")
    args = ap.parse_args()

    api = Api(args.url)
    if args.token:
        api.token = args.token
    elif args.email and args.password:
        api.token = login(api, args.email, args.password)
    else:
        raise SystemExit("give --token, or --email and --password of an Open WebUI admin account")

    if args.restore:
        restore_settings(api)
        return
    seen_url, optional = preflight(api, args.base_model)
    if not args.skip_settings:
        backup_settings(api)
        configure(api, args.ollama_url or seen_url)
        try:
            configure_tasks(api, args.query_mode)
        except (SystemExit, Exception) as e:  # other Open WebUI versions may name these settings differently
            print(f"[1b] WARNING: could not change the background task settings ({e}).\n"
                  "     Set them by hand: TUTORIAL.md section 1.3, Option B step 2. Continuing.")
    kb = None
    if not args.skip_kb:
        kb = ensure_knowledge(api, args.kb)
    if not args.skip_model:
        if kb is None:
            items = api.get("/api/v1/knowledge/")
            items = items.get("items", items) if isinstance(items, dict) else items
            kb = next((k for k in items if k.get("name") == KB_NAME), None)
            if kb is None:
                raise SystemExit(f"knowledge '{KB_NAME}' not found; run without --skip-kb first")
        ensure_model(api, args.base_model, kb)
        if optional:
            ensure_model(api, OPTIONAL_MODEL, kb, OPTIONAL_ID, OPTIONAL_NAME, step="[3b]",
                         description=" Smaller model: faster on a CPU, finds fewer vulnerabilities.")
    if optional and not args.skip_model:
        print(f"Done. In Open WebUI choose the model '{MODEL_NAME}' (or '{OPTIONAL_NAME}' for faster, less complete "
              "answers) and paste code to analyze.")
    else:
        print(f"Done. In Open WebUI choose the model '{MODEL_NAME}' and paste code to analyze.")


if __name__ == "__main__":
    main()
