"""One-command Open WebUI setup for VulnHunter (Python standard library only).

What it does, through the Open WebUI REST API:
  1. Sets the document embedding engine to Ollama / nomic-embed-text (+ query/document prefixes).
  2. Sets retrieval options: hybrid search (BM25 + vectors, no reranker download), Top-K,
     Markdown-header chunking, chunk size, and a security-focused RAG template.
  3. Creates the Knowledge collection "VulnHunter KB" and uploads every Markdown file in kb/.
  4. Creates the model preset "VulnHunter (RAG)" = base model + system prompt + parameters + knowledge.

Usage (PowerShell or bash, from the unpacked rag folder):
    python openwebui/setup_openwebui.py --url http://localhost:3000 --email you@example.com --password ...
    python openwebui/setup_openwebui.py --url http://localhost:3000 --token <API key from Settings > Account>

Options --base-model, --ollama-url, --skip-kb, --skip-model, --skip-settings are available (see --help).
Everything is sent only to the given Open WebUI URL; nothing else is contacted.
"""

from __future__ import annotations

import argparse
import json
import mimetypes
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent


def find_root() -> Path:
    for base in (HERE, *HERE.parents):
        if (base / "kb" / "method").is_dir():
            return base
    return HERE.parent


ROOT = find_root()
KB_NAME = "VulnHunter KB"
MODEL_ID = "vulnhunter-rag"
MODEL_NAME = "VulnHunter (RAG)"


class Api:
    def __init__(self, url: str, token: str | None = None):
        self.url = url.rstrip("/")
        self.token = token

    def request(self, method: str, path: str, body=None, headers: dict | None = None, raw: bytes | None = None,
                timeout: int = 600):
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
                text = resp.read().decode("utf-8")
                return json.loads(text) if text else None
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")[:400]
            raise SystemExit(f"ERROR {method} {path}: HTTP {e.code} {detail}") from None
        except urllib.error.URLError as e:
            raise SystemExit(f"ERROR: cannot reach Open WebUI at {self.url} ({e.reason})") from None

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
    r = api.post("/api/v1/auths/signin", {"email": email, "password": password})
    return r["token"]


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
    api.post("/api/v1/retrieval/config/update", {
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
    })
    print("[1/3] retrieval settings: Ollama nomic-embed-text, hybrid search, Top-K 6, chunk 1600/150")


def configure_tasks(api: Api, query_mode: str) -> None:
    """Background LLM tasks. On a CPU every extra call keeps Ollama busy for tens of seconds, so title,
    tag, follow-up and autocomplete generation are switched off. The retrieval query is generated with a
    security-specific template (better knowledge-base hits than the raw code or the default web-search
    template)."""
    cfg = api.get("/api/v1/tasks/config")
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
    api.post("/api/v1/tasks/config/update", cfg)
    print(f"[1b] background tasks: title/tags/follow-ups off; retrieval query generation: {query_mode}")


def ensure_knowledge(api: Api, kb_dir: Path) -> dict:
    existing = api.get("/api/v1/knowledge/")
    items = existing.get("items", existing) if isinstance(existing, dict) else existing
    for k in items or []:
        if k.get("name") == KB_NAME:
            print(f"[2/3] knowledge '{KB_NAME}' already exists (id {k['id']}); delete it in the UI to re-upload")
            return k
    k = api.post("/api/v1/knowledge/create", {
        "name": KB_NAME,
        "description": "CWE cards, CVE pattern case studies, language source-to-sink guides and the audit methodology.",
    })
    files = sorted(kb_dir.rglob("*.md"))
    t0 = time.time()
    for i, path in enumerate(files, 1):
        f = api.upload(path)
        api.post(f"/api/v1/knowledge/{k['id']}/file/add", {"file_id": f["id"]})
        if i % 20 == 0 or i == len(files):
            print(f"      uploaded {i}/{len(files)} files ({time.time() - t0:.0f}s)", flush=True)
    print(f"[2/3] knowledge '{KB_NAME}' created with {len(files)} files")
    return k


def ensure_model(api: Api, base_model: str, knowledge: dict) -> None:
    system = (HERE / "system_prompt.md").read_text(encoding="utf-8").strip()
    body = {
        "id": MODEL_ID,
        "base_model_id": base_model,
        "name": MODEL_NAME,
        "meta": {
            "description": "Offline source-code vulnerability auditor (Ollama + VulnHunter RAG).",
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
        exists = api.get(f"/api/v1/models/model?id={MODEL_ID}") is not None
    except SystemExit:  # 401/404 when the preset does not exist yet
        exists = False
    if exists:
        api.post("/api/v1/models/model/update", body)
        print(f"[3/3] model preset '{MODEL_NAME}' updated (base {base_model})")
    else:
        api.post("/api/v1/models/create", body)
        print(f"[3/3] model preset '{MODEL_NAME}' created (base {base_model})")


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", default="http://localhost:3000", help="Open WebUI address (default %(default)s)")
    ap.add_argument("--token", help="Open WebUI API key / JWT (Settings > Account)")
    ap.add_argument("--email")
    ap.add_argument("--password")
    ap.add_argument("--base-model", default="qwen3.5:4b-q4_K_M", help="Ollama model to build on")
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
    args = ap.parse_args()

    api = Api(args.url)
    if args.token:
        api.token = args.token
    elif args.email and args.password:
        api.token = login(api, args.email, args.password)
    else:
        raise SystemExit("give --token, or --email and --password of an Open WebUI admin account")

    if not args.skip_settings:
        configure(api, args.ollama_url)
        try:
            configure_tasks(api, args.query_mode)
        except (SystemExit, Exception) as e:  # other Open WebUI versions may name these settings differently
            print(f"[1b] WARNING: could not change the background task settings ({e}).\n"
                  "     Set them by hand: TUTORIAL.md section 1.3, Option A2 step 2. Continuing.")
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
    print(f"Done. In Open WebUI choose the model '{MODEL_NAME}' and paste code to analyze.")


if __name__ == "__main__":
    main()
