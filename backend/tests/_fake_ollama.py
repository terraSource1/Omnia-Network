# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
"""
A tiny fake Ollama for end-to-end tests (standard library only), started on a free loopback port.

- `GET /api/tags` lists a chat model the digest writer accepts and an embedding model, so
  `ai_embedding_routes.rs::check_health` reports Ollama "online" (it needs a name containing
  "embeddinggemma" or "gemma").
- `POST /api/embed` and `POST /api/embeddings` answer a fixed small vector.
- `POST /api/generate` records the request body and answers `answer` (set by the test).

Point the server at it with `OLLAMA_URL=<FakeOllama.url>`.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MODELS = ["qwen2.5-coder:1.5b", "qwen2.5-coder:0.5b", "embeddinggemma:latest"]
VECTOR = [0.1, 0.2, 0.3, 0.4]


class FakeOllama:
    def __init__(self):
        self.generate_requests: list[dict] = []
        self.answer = "The network was quiet."
        self._lock = threading.Lock()
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def _send(self, body: dict, status: int = 200):
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _body(self) -> dict:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b"{}"
                try:
                    return json.loads(raw or b"{}")
                except ValueError:
                    return {"_raw": raw.decode("utf-8", "replace")}

            def do_GET(self):
                if self.path == "/api/tags":
                    return self._send({"models": [{"name": m} for m in MODELS]})
                return self._send({"error": "not found"}, 404)

            def do_POST(self):
                body = self._body()
                if self.path == "/api/embed":
                    return self._send({"embeddings": [VECTOR]})
                if self.path == "/api/embeddings":
                    return self._send({"embedding": VECTOR})
                if self.path == "/api/generate":
                    with fake._lock:
                        fake.generate_requests.append(body)
                        answer = fake.answer
                    return self._send({"model": body.get("model", ""), "response": answer, "done": True})
                return self._send({"error": "not found"}, 404)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self._server.server_address[1]}"

    def start(self) -> "FakeOllama":
        self._thread.start()
        return self

    def stop(self):
        self._server.shutdown()
        self._server.server_close()

    def reset(self, answer: str):
        with self._lock:
            self.generate_requests.clear()
            self.answer = answer

    def recorded(self) -> list[dict]:
        with self._lock:
            return list(self.generate_requests)
