"""Minimal client for the local Ollama REST API (stdlib only, no network beyond the given host)."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

DEFAULT_HOST = os.environ.get("OLLAMA_HOST_URL", "http://127.0.0.1:11434")


class OllamaError(RuntimeError):
    pass


class Ollama:
    def __init__(self, host: str = DEFAULT_HOST, cpu_only: bool = False, timeout: int = 1800):
        self.host = host.rstrip("/")
        self.cpu_only = cpu_only
        self.timeout = timeout

    def _post(self, path: str, payload: dict) -> dict:
        req = urllib.request.Request(
            self.host + path,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            raise OllamaError(f"{path}: HTTP {e.code}: {e.read().decode('utf-8', 'replace')[:300]}") from e
        except urllib.error.URLError as e:
            raise OllamaError(f"cannot reach Ollama at {self.host} ({e.reason}). Is Ollama running?") from e

    def _options(self, extra: dict | None = None) -> dict:
        opts = dict(extra or {})
        if self.cpu_only:
            opts["num_gpu"] = 0
        return opts

    def embed(self, model: str, texts: list[str], num_ctx: int = 2048) -> list[list[float]]:
        out: list[list[float]] = []
        for i in range(0, len(texts), 32):
            r = self._post("/api/embed", {"model": model, "input": texts[i:i + 32], "truncate": True,
                                          "options": self._options({"num_ctx": num_ctx})})
            out.extend(r["embeddings"])
        return out

    def chat(self, model: str, messages: list[dict], *, schema: dict | None = None, num_ctx: int = 8192,
             num_predict: int = 1024, temperature: float = 0.0, think: bool = False) -> dict:
        payload = {
            "model": model,
            "messages": messages,
            "stream": False,
            "think": think,
            # num_predict caps runaway generation (small models can loop in JSON mode).
            "options": self._options({"num_ctx": num_ctx, "num_predict": num_predict,
                                      "temperature": temperature, "seed": 7}),
        }
        if schema is not None:
            payload["format"] = schema
        return self._post("/api/chat", payload)

    def unload(self, model: str) -> None:
        """Free the model's runner. Ollama 0.40 with qwen3.5 grows the runner's memory by ~1.5 GB per minute
        of requests (12-13 GB after ~15 files on a 16 GB laptop); reloading between files resets it and
        costs only a few seconds."""
        try:
            self._post("/api/generate", {"model": model, "keep_alive": 0})
        except OllamaError:
            pass

    def list_models(self) -> list[str]:
        req = urllib.request.Request(self.host + "/api/tags")
        with urllib.request.urlopen(req, timeout=30) as resp:
            return [m["name"] for m in json.loads(resp.read().decode("utf-8"))["models"]]
