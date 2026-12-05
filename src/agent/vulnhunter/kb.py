"""Knowledge-base chunking, index building and hybrid (dense + BM25) retrieval.

Index layout (directory):
    chunks.jsonl     one JSON object per chunk: id, doc, kind, title, section, text
    embeddings.npy   float32 [n_chunks, dim], L2-normalized
    meta.json        embedding model, prefixes, dim, chunk count, KB fingerprint
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

import numpy as np

from .ollama import Ollama

EMBED_MODEL = "nomic-embed-text"
DOC_PREFIX = "search_document: "
QUERY_PREFIX = "search_query: "
MAX_CHUNK_CHARS = 1800
RRF_K = 60

_TOKEN = re.compile(r"[a-z0-9_]+")
_STOP = set("""a an the of to in on for and or is are be by with as at from that this it its into not no
if then than but can may such when which while use used using via any all""".split())


# ------------------------------------------------------------------ chunking
def doc_kind(path: Path) -> str:
    return {"cwe": "cwe", "cve": "cve", "lang": "lang", "method": "method"}.get(path.parent.name, "other")


def split_markdown(path: Path, kb_root: Path) -> list[dict]:
    """Split a KB Markdown file into self-contained chunks at '## ' headings.

    The first chunk is the title + header block. Every chunk starts with the
    document title so it remains meaningful on its own.
    """
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    title = lines[0].lstrip("# ").strip() if lines else path.stem
    doc = path.relative_to(kb_root).as_posix()

    sections: list[tuple[str, list[str]]] = [("overview", [])]
    for ln in lines[1:]:
        if ln.startswith("## "):
            sections.append((ln[3:].strip(), []))
        else:
            sections[-1][1].append(ln)

    chunks = []
    for section, body in sections:
        body_text = "\n".join(body).strip()
        if not body_text:
            continue
        head = f"# {title}\n" + (f"## {section}\n" if section != "overview" else "")
        for part in _split_long(body_text, MAX_CHUNK_CHARS - len(head)):
            chunks.append({"doc": doc, "kind": doc_kind(path), "title": title, "section": section,
                           "text": head + part})
    for i, c in enumerate(chunks):
        c["id"] = f"{doc}#{i}"
    return chunks


def _split_long(text: str, limit: int) -> list[str]:
    if len(text) <= limit:
        return [text]
    parts, cur = [], ""
    for para in re.split(r"\n(?=\S)", text):   # keep code fences together where possible
        if cur and len(cur) + len(para) + 1 > limit:
            parts.append(cur)
            cur = para
        else:
            cur = f"{cur}\n{para}" if cur else para
    if cur:
        parts.append(cur)
    out = []
    for p in parts:                             # hard split anything still too long
        out.extend(p[i:i + limit] for i in range(0, len(p), limit))
    return out


def load_kb(kb_root: Path) -> list[dict]:
    chunks = []
    for path in sorted(kb_root.rglob("*.md")):
        chunks.extend(split_markdown(path, kb_root))
    return chunks


def kb_fingerprint(kb_root: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(kb_root.rglob("*.md")):
        h.update(p.relative_to(kb_root).as_posix().encode())
        h.update(p.read_bytes().replace(b"\r\n", b"\n"))
    return h.hexdigest()[:16]


def build_index(kb_root: Path, out_dir: Path, client: Ollama, model: str = EMBED_MODEL) -> dict:
    chunks = load_kb(kb_root)
    t0 = time.time()
    vecs = np.asarray(client.embed(model, [DOC_PREFIX + c["text"] for c in chunks]), dtype=np.float32)
    vecs /= np.linalg.norm(vecs, axis=1, keepdims=True) + 1e-12
    out_dir.mkdir(parents=True, exist_ok=True)
    with (out_dir / "chunks.jsonl").open("w", encoding="utf-8", newline="\n") as f:
        for c in chunks:
            f.write(json.dumps(c, ensure_ascii=False) + "\n")
    np.save(out_dir / "embeddings.npy", vecs)
    meta = {"embed_model": model, "doc_prefix": DOC_PREFIX, "query_prefix": QUERY_PREFIX,
            "dim": int(vecs.shape[1]), "chunks": len(chunks), "docs": len({c["doc"] for c in chunks}),
            "kb_fingerprint": kb_fingerprint(kb_root), "build_seconds": round(time.time() - t0, 1)}
    (out_dir / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


# ------------------------------------------------------------------ retrieval
def tokenize(text: str) -> list[str]:
    return [t for t in _TOKEN.findall(text.lower()) if t not in _STOP and len(t) > 1]


class BM25:
    def __init__(self, docs: list[list[str]], k1: float = 1.2, b: float = 0.75):
        self.k1, self.b = k1, b
        self.tf = [Counter(d) for d in docs]
        self.len = np.array([len(d) for d in docs], dtype=np.float32)
        self.avg = float(self.len.mean()) if len(docs) else 1.0
        df = Counter(t for d in docs for t in set(d))
        n = len(docs)
        self.idf = {t: math.log(1 + (n - f + 0.5) / (f + 0.5)) for t, f in df.items()}

    def scores(self, query: list[str]) -> np.ndarray:
        s = np.zeros(len(self.tf), dtype=np.float32)
        norm = self.k1 * (1 - self.b + self.b * self.len / self.avg)
        for t in set(query):
            idf = self.idf.get(t)
            if idf is None:
                continue
            for i, tf in enumerate(self.tf):
                f = tf.get(t)
                if f:
                    s[i] += idf * f * (self.k1 + 1) / (f + norm[i])
        return s


@dataclass
class Hit:
    chunk: dict
    score: float
    dense_rank: int | None
    bm25_rank: int | None


class Index:
    def __init__(self, index_dir: Path, client: Ollama):
        self.dir = Path(index_dir)
        self.client = client
        self.meta = json.loads((self.dir / "meta.json").read_text(encoding="utf-8"))
        with (self.dir / "chunks.jsonl").open(encoding="utf-8") as f:
            self.chunks = [json.loads(line) for line in f]
        self.vecs = np.load(self.dir / "embeddings.npy")
        self.bm25 = BM25([tokenize(c["text"]) for c in self.chunks])
        self.by_doc: dict[str, list[int]] = {}
        for i, c in enumerate(self.chunks):
            self.by_doc.setdefault(c["doc"], []).append(i)

    def embed_query(self, text: str) -> np.ndarray:
        v = np.asarray(self.client.embed(self.meta["embed_model"], [self.meta["query_prefix"] + text])[0],
                       dtype=np.float32)
        return v / (np.linalg.norm(v) + 1e-12)

    def search(self, query: str, k: int = 5, mode: str = "hybrid", kinds: set[str] | None = None,
               bm25_query: str | None = None, per_doc: int = 2) -> list[Hit]:
        """Hybrid search with reciprocal-rank fusion.

        bm25_query lets callers give a keyword-heavy query (e.g. API names) that
        differs from the semantic query used for the dense vector.
        """
        n = len(self.chunks)
        dense_rank = bm25_rank = None
        fused = np.zeros(n, dtype=np.float32)
        if mode in ("hybrid", "dense"):
            d = self.vecs @ self.embed_query(query)
            dense_rank = np.empty(n, dtype=np.int32)
            dense_rank[np.argsort(-d)] = np.arange(n)
            fused += 1.0 / (RRF_K + dense_rank)
        if mode in ("hybrid", "bm25"):
            s = self.bm25.scores(tokenize(bm25_query or query))
            bm25_rank = np.empty(n, dtype=np.int32)
            bm25_rank[np.argsort(-s)] = np.arange(n)
            fused += 1.0 / (RRF_K + bm25_rank)
        hits, seen = [], Counter()
        for i in np.argsort(-fused):
            c = self.chunks[i]
            if kinds and c["kind"] not in kinds:
                continue
            if seen[c["doc"]] >= per_doc:
                continue
            seen[c["doc"]] += 1
            hits.append(Hit(c, float(fused[i]),
                            int(dense_rank[i]) if dense_rank is not None else None,
                            int(bm25_rank[i]) if bm25_rank is not None else None))
            if len(hits) >= k:
                break
        return hits

    def doc_text(self, doc: str, sections: set[str] | None = None, max_chars: int = 4000) -> str:
        parts = []
        for i in self.by_doc.get(doc, []):
            c = self.chunks[i]
            if sections and not any(s in c["section"] for s in sections) and c["section"] != "overview":
                continue
            parts.append(c["text"] if not parts else c["text"].split("\n", 1)[1])
        return "\n".join(parts)[:max_chars]

    def find_doc(self, ident: str) -> str | None:
        """Map 'CWE-78' / 'CVE-2014-0160' to a KB document path."""
        ident = ident.upper().strip()
        for doc in self.by_doc:
            if Path(doc).stem.upper() == ident:
                return doc
        return None
