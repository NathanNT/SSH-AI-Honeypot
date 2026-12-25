"""Sends what a sensor records to the console: `ssh-ai-honeypot forward`."""

from __future__ import annotations

import json
import os
import secrets
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from .collector import pack, sign
from .config import ConfigError, Settings
from .sensors import READERS


class Forwarder:
    """Reads new records, sends them, then saves its position. At-least-once delivery."""

    def __init__(self, settings: Settings, client: httpx.Client | None = None):
        s = settings
        if s.sensor_engine not in READERS:
            raise ConfigError("HONEY_SENSOR_ENGINE must be cowrie, beelzebub or native")
        if not (s.sensor_name and s.sensor_secret and s.console_url):
            raise ConfigError("HONEY_SENSOR_NAME, HONEY_SENSOR_SECRET and HONEY_CONSOLE_URL are required")  # fmt: skip
        url = urlsplit(s.console_url)
        if url.scheme != "https" and url.hostname not in ("127.0.0.1", "localhost", "::1") and not s.console_allow_http:  # fmt: skip
            raise ConfigError("HONEY_CONSOLE_URL must use https (or HONEY_CONSOLE_ALLOW_HTTP=1 on a private link)")  # fmt: skip
        self.settings = s
        self.reader = READERS[s.sensor_engine](s.sensor_source or s.db_path, s.sensor_name)
        self.url = s.console_url.rstrip("/") + "/v1/events"
        self.client = client or httpx.Client(timeout=15, trust_env=False, follow_redirects=False)
        self.state = Path(s.sensor_state)

    def load(self) -> dict:
        try:
            return json.loads(self.state.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def save(self, cursor: dict) -> None:
        self.state.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.state.with_suffix(".tmp")
        temporary.write_text(json.dumps(cursor), encoding="utf-8")
        os.replace(temporary, self.state)

    def send(self, events: list[dict]) -> dict:
        body, stamp, nonce = pack(events), str(int(time.time())), secrets.token_hex(16)
        headers = {
            "X-Sensor": self.settings.sensor_name,
            "X-Time": stamp,
            "X-Nonce": nonce,
            "X-Signature": sign(self.settings.sensor_secret, stamp, nonce, body),
            "Content-Type": "application/gzip",
        }
        response = self.client.post(self.url, content=body, headers=headers)
        if response.status_code == 413 and len(events) > 1:
            half = len(events) // 2
            return self.send(events[:half]) | self.send(events[half:])
        response.raise_for_status()
        return response.json()

    def once(self) -> int:
        """Send one batch. Returns the number of events sent."""
        events, cursor = self.reader.read(self.load())
        for i in range(0, len(events), 500):
            answer = self.send(events[i : i + 500])
            if answer.get("error"):
                print(f"[forward] {answer['rejected']} events refused: {answer['error']}")
        self.save(cursor)
        return len(events)

    def run(self) -> None:
        wait = 2.0
        print(f"Forwarding {self.settings.sensor_engine} events as {self.settings.sensor_name}", flush=True)  # fmt: skip
        while True:
            try:
                if not self.once():
                    time.sleep(2)
                wait = 2.0
            except httpx.HTTPError as exc:
                code = getattr(getattr(exc, "response", None), "status_code", "")
                print(
                    f"[forward] {type(exc).__name__} {code}, next try in {wait:.0f} s", flush=True
                )
                time.sleep(wait)
                wait = min(wait * 2, 120)
