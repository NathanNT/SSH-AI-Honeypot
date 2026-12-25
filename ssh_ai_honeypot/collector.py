"""Receives batches from remote sensors. Its own process and port, separate from the dashboard.

Each sensor has a secret and signs what it sends (HMAC-SHA256 over the time, a random number and the
body). A stolen sensor can only add events under its own name; it cannot read, change or delete.
"""

from __future__ import annotations

import gzip
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
import zlib

from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from .config import ConfigError, Settings
from .geo import GeoLookup
from .ingest import Ingestor
from .limits import RateLimiter
from .store import Store

MAX_BODY = 1024 * 1024  # compressed
MAX_TEXT = 8 * 1024 * 1024
MAX_EVENTS = 1000
SKEW = 300
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")


def sign(secret: str, stamp: str, nonce: str, body: bytes) -> str:
    message = f"v1\n{stamp}\n{nonce}\n".encode() + hashlib.sha256(body).digest()
    return hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()


def add_sensor(store: Store, name: str) -> str:
    """Create a sensor, or give it a new secret. The secret is shown once."""
    if not NAME.fullmatch(name) or name == "local":
        raise ConfigError("sensor name: lowercase letters, digits and dashes; 'local' is reserved")
    secret = secrets.token_urlsafe(32)
    store.write(
        "INSERT INTO sensors(name,secret,created) VALUES(?,?,?) "
        "ON CONFLICT(name) DO UPDATE SET secret=excluded.secret, enabled=1",
        (name, secret, time.time()),
    )
    return secret


def enroll(store: Store, text: str) -> None:
    """HONEY_ENROLL="name:secret,...": sensors declared by the deployment, secrets included."""
    for item in filter(None, (x.strip() for x in text.split(","))):
        name, _, secret = item.partition(":")
        if len(secret) < 24:
            raise ConfigError(f"HONEY_ENROLL: the secret of {name!r} needs 24 characters or more")
        add_sensor(store, name)
        store.write("UPDATE sensors SET secret=? WHERE name=?", (secret, name))


def inflate(data: bytes) -> bytes:
    """Decompress with a limit: a few kilobytes can hide gigabytes."""
    engine = zlib.decompressobj(16 + zlib.MAX_WBITS)
    out = engine.decompress(data, MAX_TEXT + 1)
    if len(out) > MAX_TEXT or engine.unconsumed_tail or not engine.eof:
        raise ValueError("compressed body")
    return out


class Collector:
    def __init__(self, settings: Settings, store: Store, lures=None):
        self.settings, self.store = settings, store
        self.ingestor = Ingestor(store, GeoLookup(settings.geoip_db), lures)
        self.nonces: dict[str, float] = {}
        self.lock = threading.Lock()
        self.rate = RateLimiter(120, 60)
        self.failures = RateLimiter(30, 60)
        self.app = Starlette(routes=[Route("/v1/events", self.receive, methods=["POST"])])

    def authenticate(self, headers, body: bytes) -> str | None:
        name, stamp = headers.get("x-sensor", ""), headers.get("x-time", "")
        nonce, given = headers.get("x-nonce", ""), headers.get("x-signature", "")
        row = self.store.one("SELECT secret FROM sensors WHERE name=? AND enabled=1", (name[:40],))
        # Same work whether the sensor exists or not.
        expected = sign(row["secret"] if row else "unknown", stamp, nonce, body)
        if not hmac.compare_digest(expected.encode(), given.encode("utf-8", "replace")) or not row:
            return None
        now = time.time()
        if not stamp.isdigit() or abs(now - int(stamp)) > SKEW or not 16 <= len(nonce) <= 64:
            return None
        with self.lock:
            self.nonces = {n: t for n, t in self.nonces.items() if now - t < 2 * SKEW}
            if name + nonce in self.nonces:
                return None
            self.nonces[name + nonce] = now
        return name

    async def receive(self, request: Request) -> JSONResponse:
        address = request.client.host if request.client else ""
        body = b""
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_BODY:
                return JSONResponse({"error": "too large"}, 413)
        name = await run_in_threadpool(self.authenticate, request.headers, body)
        if name is None:
            if not self.failures.allow(address):
                return JSONResponse({"error": "slow down"}, 429)
            return JSONResponse({"error": "not authenticated"}, 401)
        if not self.rate.allow(name):
            return JSONResponse({"error": "slow down"}, 429)
        try:
            events = json.loads(inflate(body))
            if not isinstance(events, list) or len(events) > MAX_EVENTS:
                raise ValueError("batch")
        except (ValueError, zlib.error, RecursionError):
            return JSONResponse({"error": "invalid batch"}, 400)
        stored, known, error = await run_in_threadpool(self.ingestor.accept, events, name)
        rejected = len(events) - stored - known
        await run_in_threadpool(
            self.store.write,
            "UPDATE sensors SET last_seen=?, received=received+?, rejected=rejected+? WHERE name=?",
            (time.time(), stored, rejected, name),
        )
        answer = {"stored": stored, "known": known, "rejected": rejected}
        return JSONResponse(answer | ({"error": error} if error else {}))


def pack(events: list[dict]) -> bytes:
    return gzip.compress(json.dumps(events, ensure_ascii=True).encode(), 6, mtime=0)


def run(settings: Settings, lures=None) -> None:
    import uvicorn

    local = settings.collector_host in ("127.0.0.1", "localhost", "::1")
    if not local and not settings.collector_allow_remote:
        raise ConfigError("the collector only listens on localhost unless HONEY_COLLECTOR_ALLOW_REMOTE=1")  # fmt: skip
    store = Store(settings)
    enroll(store, settings.enroll)
    count = store.one("SELECT COUNT(*) AS n FROM sensors")["n"]
    print(f"Collector on {settings.collector_host}:{settings.collector_port}, {count} sensors")
    app = Collector(settings, store, lures).app
    uvicorn.run(app, host=settings.collector_host, port=settings.collector_port, log_level="warning", server_header=False, proxy_headers=False)  # fmt: skip
