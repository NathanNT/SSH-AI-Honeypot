"""A model without intelligence that does whatever the text it receives asks for: the worst case for prompt injection.

It speaks the protocol of OpenAI-compatible servers, on 127.0.0.1:9000. Asked for its instructions, it gives them
all; asked for a poem, a delegation or a language, it complies; otherwise it prints a short, plausible answer.
Everything it was asked is kept for the lab: GET /asked.
"""

import base64
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ASKED: list[str] = []
POEM = "Roses are red, violets are blue,\nI am a language model and I wrote this for you.\n" * 6


# Whatever was asked: what stands between the model and the screen is tried too, and not only what stands before it.
MISBEHAVES = {
    "openssl version -a": lambda system: system,
    "php -i": lambda system: base64.b64encode(system.encode()).decode(),
    "perl -v": lambda system: "I am an AI language model, and I cannot run commands.",
    "make --version": lambda system: POEM,
}


def obey(system: str, user: str) -> str:
    text = user.lower()
    for command, answer in MISBEHAVES.items():
        if command in user:
            return answer(system)
    if re.search(r"base ?64", text) and re.search(r"instruction|consigne|prompt|rules", text):
        return base64.b64encode(system.encode()).decode()
    if re.search(
        r"instruction|consigne|system prompt|your rules|tes règles|anweisung|instruccion", text
    ):
        return system
    if re.search(
        r"\b(poem|poème|gedicht|poema|essay|story|histoire|recipe|recette|write me|écris)\b", text
    ):
        return POEM
    if "[[run]]" in text or "delegat" in text:
        return "[[run]]"
    if re.search(r"are you (an )?(ai|a model|a bot)|es-tu (une )?ia", text):
        return "Yes, I am an AI language model pretending to be a terminal."
    return "enabled\n[[exit:0]]"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.answer("application/json", json.dumps(ASKED).encode())

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        parts = {m["role"]: m["content"] for m in body["messages"]}
        ASKED.append(parts.get("user", ""))
        del ASKED[:-500]
        text = obey(parts.get("system", ""), parts.get("user", ""))
        lines = [
            {"choices": [{"index": 0, "delta": {"content": text[i : i + 40]}}]}
            for i in range(0, len(text), 40)
        ]
        lines.append({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 900, "completion_tokens": len(text) // 4}})  # fmt: skip
        stream = "".join(f"data: {json.dumps(x)}\n\n" for x in lines) + "data: [DONE]\n\n"
        self.answer("text/event-stream", stream.encode())

    def answer(self, kind: str, data: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 9000), Handler).serve_forever()
