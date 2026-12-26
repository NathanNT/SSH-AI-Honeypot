"""Configuration: everything comes from the environment (or a local .env file).

Nothing here reads a key and prints it. `Settings` is immutable so that a session
cannot alter the behaviour of another one.
"""

from __future__ import annotations

import ipaddress
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field, fields
from pathlib import Path
from urllib.parse import urlsplit

ALERTS = ("file", "person", "lure", "long", "model")
DISCORD = re.compile(r"https://discord\.com/api/webhooks/(\d{5,25})/([\w-]{20,200})", re.A)
TELEGRAM = re.compile(r"\d{5,20}:[\w-]{20,100}", re.A)
CHAT = re.compile(r"-?\d{1,20}|@\w{3,64}", re.A)


class ConfigError(ValueError):
    """A setting is missing or invalid; the program must not start."""


def read_dotenv(path: Path) -> dict[str, str]:
    """Parse KEY=VALUE lines. No interpolation, no shell evaluation."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip().removeprefix("export ").strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        elif " #" in value:
            value = value.split(" #", 1)[0].rstrip()
        values[key] = value
    return values


def environment(dotenv: Path | None = None) -> dict[str, str]:
    """The .env file, under the variables of the process."""
    return {**read_dotenv(dotenv or Path(".env")), **os.environ}


def numbered(text: str) -> bool:
    """An IP address and a port: 192.0.2.1:443, [2001:db8::1]:443."""
    match = re.fullmatch(r"(?:\[([0-9a-fA-F:.]+)\]|([0-9.]+)):(\d{1,5})", text, re.A)
    try:
        return bool(match and ipaddress.ip_address(match[1] or match[2]) and 0 < int(match[3]) < 65536)  # fmt: skip
    except ValueError:
        return False


def inside(url: str) -> bool:
    """HTTPS, or a host that is on this machine or on a private network: nothing readable goes further."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    if parts.scheme == "https":
        return bool(host)
    try:
        near = ipaddress.ip_address(host).is_private
    except ValueError:
        near = bool(host) and "." not in host  # the name of a service
    return parts.scheme == "http" and near


def words(text: str) -> list[str]:
    """A list written with commas."""
    return [x.strip() for x in text.split(",") if x.strip()]


def _env(name: str, default, kind=str):
    return field(default=default, metadata={"env": name, "kind": kind})


@dataclass(frozen=True)
class Settings:
    # --- SSH listener
    host: str = _env("HONEY_HOST", "127.0.0.1")
    port: int = _env("HONEY_PORT", 2222, int)
    hostkey_dir: str = _env("HONEY_HOSTKEY_DIR", "data/hostkeys")
    ssh_version: str = _env("HONEY_SSH_VERSION", "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u7")
    debug: bool = _env("HONEY_DEBUG", False, bool)
    allow_root: bool = _env("HONEY_ALLOW_ROOT", False, bool)
    check_target: str = _env("HONEY_CHECK_TARGET", "")

    # --- Persona
    hostname: str = _env("HONEY_HOSTNAME", "web01")
    domain: str = _env("HONEY_DOMAIN", "internal")
    private_ip: str = _env("HONEY_FAKE_PRIVATE_IP", "10.20.0.14")
    public_ip: str = _env("HONEY_FAKE_PUBLIC_IP", "")
    welcome: str = _env("HONEY_WELCOME", "")
    prompt: str = _env("HONEY_PROMPT", "")

    # --- Access and limits
    access_after_attempts: int = _env("HONEY_ACCESS_AFTER_ATTEMPTS", 3, int)
    attempt_reset_window: int = _env("HONEY_ATTEMPT_RESET_WINDOW_SEC", 600, int)
    rate_max_commands: int = _env("HONEY_RATE_MAX_COMMANDS", 100, int)
    rate_window: int = _env("HONEY_RATE_WINDOW_SEC", 60, int)
    ban_duration: int = _env("HONEY_BAN_DURATION_SEC", 300, int)
    max_connections: int = _env("HONEY_MAX_CONNECTIONS", 100, int)
    max_connections_per_ip: int = _env("HONEY_MAX_CONNECTIONS_PER_IP", 8, int)
    idle_timeout: int = _env("HONEY_IDLE_TIMEOUT_SEC", 300, int)
    session_timeout: int = _env("HONEY_SESSION_TIMEOUT_SEC", 3600, int)
    shell_workers: int = _env("HONEY_SHELL_WORKERS", 20, int)
    shell_workers_per_ip: int = _env("HONEY_SHELL_WORKERS_PER_IP", 4, int)
    shell_worker_mb: int = _env("HONEY_SHELL_WORKER_MB", 128, int)
    shell_total_mb: int = _env("HONEY_SHELL_TOTAL_MB", 512, int)
    max_sleep: float = _env("HONEY_MAX_SLEEP_SEC", 30.0, float)
    state_ttl: int = _env("HONEY_STATE_TTL_SEC", 3600, int)

    # --- Storage and privacy
    db_path: str = _env("HONEY_DB_PATH", "data/honeypot.db")
    db_max_mb: int = _env("HONEY_DB_MAX_MB", 2048, int)
    retention_days: int = _env("HONEY_RETENTION_DAYS", 30, int)
    store_passwords: str = _env("HONEY_STORE_PASSWORDS", "clear")  # clear | hash | none
    anonymize_ip: bool = _env("HONEY_ANONYMIZE_IP", False, bool)
    geoip_db: str = _env("HONEY_GEOIP_DB", "")

    # --- Files that visitors send (scp, sftp), kept in quarantine
    capture_files: bool = _env("HONEY_CAPTURE_FILES", True, bool)
    quarantine_dir: str = _env("HONEY_QUARANTINE_DIR", "data/quarantine")
    capture_file_mb: int = _env("HONEY_CAPTURE_MAX_FILE_MB", 10, int)
    capture_session_mb: int = _env("HONEY_CAPTURE_MAX_SESSION_MB", 50, int)
    capture_session_files: int = _env("HONEY_CAPTURE_MAX_SESSION_FILES", 50, int)
    capture_ip_mb: int = _env("HONEY_CAPTURE_MAX_IP_MB_PER_DAY", 100, int)
    capture_ip_files: int = _env("HONEY_CAPTURE_MAX_IP_FILES_PER_DAY", 200, int)
    capture_total_mb: int = _env("HONEY_CAPTURE_MAX_TOTAL_MB", 1024, int)
    capture_total_files: int = _env("HONEY_CAPTURE_MAX_TOTAL_FILES", 5000, int)
    capture_seconds: int = _env("HONEY_CAPTURE_MAX_SECONDS", 300, int)

    # --- Alerts, sent by a process of their own (`alerts run`)
    alerts_discord: str = field(
        default="", repr=False, metadata={"env": "HONEY_ALERTS_DISCORD_WEBHOOK", "kind": str}
    )
    alerts_telegram: str = field(
        default="", repr=False, metadata={"env": "HONEY_ALERTS_TELEGRAM_TOKEN", "kind": str}
    )
    alerts_chat: str = _env("HONEY_ALERTS_TELEGRAM_CHAT", "")
    alerts_on: str = _env("HONEY_ALERTS_ON", "file,person,lure,long")
    alerts_long: int = _env("HONEY_ALERTS_LONG_MINUTES", 10, int)
    alerts_per_hour: int = _env("HONEY_ALERTS_PER_HOUR", 6, int)
    alerts_lang: str = _env("HONEY_ALERTS_LANG", "fr")

    # --- AI
    ai_models: str = _env("HONEY_AI_MODELS", "")
    ai_first_token_timeout: float = _env("HONEY_AI_FIRST_TOKEN_TIMEOUT_SEC", 2.5, float)
    ai_total_timeout: float = _env("HONEY_AI_TOTAL_TIMEOUT_SEC", 8.0, float)
    ai_max_output_tokens: int = _env("HONEY_AI_MAX_OUTPUT_TOKENS", 700, int)
    ai_cache_ttl: int = _env("HONEY_AI_CACHE_TTL_SEC", 86400, int)
    ai_max_concurrency: int = _env("HONEY_AI_MAX_CONCURRENCY", 8, int)
    ai_prices: str = _env("HONEY_AI_PRICES", "")
    experiment: str = _env("HONEY_EXPERIMENT", "")  # name=models;name=models
    extra_system_prompt: str = _env("HONEY_SYSTEM_PROMPT", "")
    budget_global_day: float = _env("HONEY_BUDGET_GLOBAL_USD_PER_DAY", 1.0, float)
    budget_global_month: float = _env("HONEY_BUDGET_GLOBAL_USD_PER_MONTH", 10.0, float)
    budget_ip_day: float = _env("HONEY_BUDGET_IP_USD_PER_DAY", 0.05, float)
    ai_calls_ip_hour: int = _env("HONEY_AI_CALLS_PER_IP_PER_HOUR", 60, int)

    # --- The model broker: a process of its own that holds the keys (`models`)
    models_host: str = _env("HONEY_MODELS_HOST", "127.0.0.1")
    models_port: int = _env("HONEY_MODELS_PORT", 8792, int)
    models_allow_remote: bool = _env("HONEY_MODELS_ALLOW_REMOTE", False, bool)
    models_url: str = _env("HONEY_MODELS_URL", "")
    models_secret: str = field(
        default="", repr=False, metadata={"env": "HONEY_MODELS_SECRET", "kind": str}
    )
    models_calls_hour: int = _env("HONEY_MODELS_CALLS_PER_HOUR", 600, int)

    # --- Sandbox pass-through (off by default)
    sandbox_enabled: bool = _env("HONEY_SANDBOX_ENABLED", False, bool)
    sandbox_backend: str = _env("HONEY_SANDBOX_BACKEND", "")  # proxmox | libvirt | fake
    sandbox_timeout: float = _env("HONEY_SANDBOX_TIMEOUT_SEC", 5.0, float)
    sandbox_max_output: int = _env("HONEY_SANDBOX_MAX_OUTPUT_BYTES", 32768, int)
    sandbox_per_session: int = _env("HONEY_SANDBOX_MAX_PER_SESSION", 20, int)
    sandbox_per_ip_hour: int = _env("HONEY_SANDBOX_MAX_PER_IP_PER_HOUR", 40, int)
    sandbox_per_hour: int = _env("HONEY_SANDBOX_MAX_PER_HOUR", 200, int)
    sandbox_snapshot: str = _env("HONEY_SANDBOX_SNAPSHOT", "clean")
    proxmox_url: str = _env("HONEY_PROXMOX_URL", "")
    proxmox_node: str = _env("HONEY_PROXMOX_NODE", "")
    proxmox_vmid: int = _env("HONEY_PROXMOX_VMID", 0, int)
    proxmox_token_id: str = _env("HONEY_PROXMOX_TOKEN_ID", "")
    proxmox_token_secret: str = field(
        default="", repr=False, metadata={"env": "HONEY_PROXMOX_TOKEN_SECRET", "kind": str}
    )
    proxmox_ca_file: str = _env("HONEY_PROXMOX_CA_FILE", "")
    libvirt_uri: str = _env("HONEY_LIBVIRT_URI", "qemu:///system")
    libvirt_domain: str = _env("HONEY_LIBVIRT_DOMAIN", "")

    # --- Dashboard
    dash_host: str = _env("HONEY_DASH_HOST", "127.0.0.1")
    dash_port: int = _env("HONEY_DASH_PORT", 8787, int)
    dash_user: str = _env("HONEY_DASH_USER", "admin")
    dash_password_hash: str = _env("HONEY_DASH_PASSWORD_HASH", "")
    dash_allow_remote: bool = _env("HONEY_DASH_ALLOW_REMOTE", False, bool)
    dash_allowed_hosts: str = _env("HONEY_DASH_ALLOWED_HOSTS", "")
    dash_secure_cookie: bool = _env("HONEY_DASH_SECURE_COOKIE", False, bool)
    dash_lang: str = _env("HONEY_DASH_LANG", "fr")

    # --- Fictional company shared by all decoys (off without a seed)
    world_seed: str = field(
        default="", repr=False, metadata={"env": "HONEY_WORLD_SEED", "kind": str}
    )
    world_host: str = _env("HONEY_WORLD_HOST", "web01")
    world_marker: bool = _env("HONEY_WORLD_AGENT_MARKER", True, bool)

    # --- The director: prepares the decor behind the scenes (off by default)
    director: str = _env("HONEY_DIRECTOR", "")  # fake | claude | codex
    director_model: str = _env("HONEY_DIRECTOR_MODEL", "")  # provider:model@effort
    director_shell: bool = _env("HONEY_DIRECTOR_SHELL", False, bool)
    director_host: str = _env("HONEY_DIRECTOR_HOST", "127.0.0.1")
    director_port: int = _env("HONEY_DIRECTOR_PORT", 8790, int)
    director_allow_remote: bool = _env("HONEY_DIRECTOR_ALLOW_REMOTE", False, bool)
    director_url: str = _env("HONEY_DIRECTOR_URL", "http://127.0.0.1:8790")
    relay_host: str = _env("HONEY_RELAY_HOST", "127.0.0.1")
    relay_port: int = _env("HONEY_RELAY_PORT", 8791, int)
    relay_url: str = _env("HONEY_RELAY_URL", "http://127.0.0.1:8791")
    director_secret: str = field(
        default="", repr=False, metadata={"env": "HONEY_DIRECTOR_SECRET", "kind": str}
    )
    director_box_token: str = field(
        default="", repr=False, metadata={"env": "HONEY_DIRECTOR_BOX_TOKEN", "kind": str}
    )
    director_threshold: int = _env("HONEY_DIRECTOR_THRESHOLD", 4, int)
    director_seconds: int = _env("HONEY_DIRECTOR_MAX_SECONDS", 240, int)
    director_actions: int = _env("HONEY_DIRECTOR_MAX_ACTIONS", 40, int)
    director_runs_session: int = _env("HONEY_DIRECTOR_RUNS_PER_SESSION", 2, int)
    director_runs_ip_day: int = _env("HONEY_DIRECTOR_RUNS_PER_IP_PER_DAY", 4, int)
    director_runs_day: int = _env("HONEY_DIRECTOR_RUNS_PER_DAY", 20, int)
    director_usd_run: float = _env("HONEY_DIRECTOR_USD_PER_RUN", 0.5, float)
    director_usd_session: float = _env("HONEY_DIRECTOR_USD_PER_SESSION", 0.8, float)
    director_usd_day: float = _env("HONEY_DIRECTOR_USD_PER_DAY", 2.0, float)

    # --- Several sensors, one console
    collector_host: str = _env("HONEY_COLLECTOR_HOST", "127.0.0.1")
    collector_port: int = _env("HONEY_COLLECTOR_PORT", 8789, int)
    collector_allow_remote: bool = _env("HONEY_COLLECTOR_ALLOW_REMOTE", False, bool)
    enroll: str = field(default="", repr=False, metadata={"env": "HONEY_ENROLL", "kind": str})
    sensor_name: str = _env("HONEY_SENSOR_NAME", "")
    sensor_secret: str = field(
        default="", repr=False, metadata={"env": "HONEY_SENSOR_SECRET", "kind": str}
    )
    sensor_engine: str = _env("HONEY_SENSOR_ENGINE", "")  # cowrie | beelzebub | native
    sensor_source: str = _env("HONEY_SENSOR_SOURCE", "")
    sensor_state: str = _env("HONEY_SENSOR_STATE", "data/forward.json")
    console_url: str = _env("HONEY_CONSOLE_URL", "http://127.0.0.1:8789")
    console_allow_http: bool = _env("HONEY_CONSOLE_ALLOW_HTTP", False, bool)

    # Provider keys and base URLs. repr=False keeps them out of logs and tracebacks.
    secrets: Mapping[str, str] = field(default_factory=dict, repr=False)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None, dotenv: Path | None = None) -> Settings:
        if env is None:
            env = environment(dotenv)
        kwargs = {}
        for f in fields(cls):
            name = f.metadata.get("env")
            if not name or env.get(name, "") == "":
                continue
            raw, kind = env[name], f.metadata["kind"]
            try:
                if kind is bool:
                    low = raw.strip().lower()
                    if low not in {"1", "0", "true", "false", "yes", "no", "on", "off"}:
                        raise ValueError(raw)
                    kwargs[f.name] = low in {"1", "true", "yes", "on"}
                else:
                    kwargs[f.name] = kind(raw.strip()) if kind is not str else raw
            except ValueError as exc:
                raise ConfigError(f"{name}: invalid value {raw!r}") from exc
        # v1 compatibility: OPENAI_MODEL now has an effect.
        if "ai_models" not in kwargs and env.get("OPENAI_MODEL"):
            kwargs["ai_models"] = "openai:" + env["OPENAI_MODEL"].strip()
        secrets = {
            k: v
            for k, v in env.items()
            if v and (k.endswith("_API_KEY") or k.endswith("_BASE_URL"))
        }
        settings = cls(**kwargs, secrets=secrets)
        settings.validate()
        return settings

    def validate(self) -> None:
        def need(ok: bool, message: str) -> None:
            if not ok:
                raise ConfigError(message)

        need(0 <= self.port <= 65535, "HONEY_PORT must be between 0 and 65535")
        need(all(map(numbered, words(self.check_target))), "HONEY_CHECK_TARGET must look like 192.0.2.1:443 or [2001:db8::1]:443: a name that does not resolve would prove nothing")  # fmt: skip
        need(self.ssh_version.startswith("SSH-2.0-"), "HONEY_SSH_VERSION must start with SSH-2.0-")
        need(
            self.store_passwords in {"clear", "hash", "none"},
            "HONEY_STORE_PASSWORDS must be clear, hash or none",
        )
        need(self.retention_days >= 1, "HONEY_RETENTION_DAYS must be at least 1")
        need(self.shell_workers >= 1 and self.shell_workers_per_ip >= 1, "HONEY_SHELL_WORKERS and HONEY_SHELL_WORKERS_PER_IP must be at least 1")  # fmt: skip
        need(64 <= self.shell_worker_mb <= self.shell_total_mb, "HONEY_SHELL_WORKER_MB: at least 64, and not above HONEY_SHELL_TOTAL_MB")  # fmt: skip
        need(self.dash_lang in {"fr", "en"}, "HONEY_DASH_LANG must be fr or en")
        for f in fields(self):
            if f.name.startswith("capture_") and f.name != "capture_files":
                need(getattr(self, f.name) >= 1, f"{f.metadata['env']} must be at least 1")
        need(self.capture_file_mb <= 1024, "HONEY_CAPTURE_MAX_FILE_MB must not be above 1024")
        need(self.alerts_lang in {"fr", "en"}, "HONEY_ALERTS_LANG must be fr or en")
        need(self.alerts_long >= 1 and self.alerts_per_hour >= 1, "HONEY_ALERTS_LONG_MINUTES and HONEY_ALERTS_PER_HOUR must be at least 1")  # fmt: skip
        need(set(words(self.alerts_on)) <= set(ALERTS), f"HONEY_ALERTS_ON: a list of {', '.join(ALERTS)}")  # fmt: skip
        # These two are secrets: the message never repeats what was written.
        need(not self.alerts_discord or DISCORD.fullmatch(self.alerts_discord) is not None, "HONEY_ALERTS_DISCORD_WEBHOOK must look like https://discord.com/api/webhooks/NUMBER/TOKEN")  # fmt: skip
        need(not self.alerts_telegram or TELEGRAM.fullmatch(self.alerts_telegram) is not None, "HONEY_ALERTS_TELEGRAM_TOKEN must look like NUMBER:TOKEN")  # fmt: skip
        need(not self.alerts_telegram or CHAT.fullmatch(self.alerts_chat) is not None, "HONEY_ALERTS_TELEGRAM_CHAT is required with a token: a number, or @channel")  # fmt: skip
        need(
            0 < self.ai_first_token_timeout <= self.ai_total_timeout,
            "AI timeouts: first token must be positive and not above the total",
        )
        need(not self.models_url or inside(self.models_url), "HONEY_MODELS_URL must be https://, or http:// to a machine of your own network")  # fmt: skip
        need(self.models_calls_hour >= 0, "HONEY_MODELS_CALLS_PER_HOUR must not be negative")
        for name in ("budget_global_day", "budget_global_month", "budget_ip_day"):
            need(getattr(self, name) >= 0, f"{name} must not be negative")
        need(self.director in {"", "fake", "claude", "codex"}, "HONEY_DIRECTOR must be fake, claude or codex")  # fmt: skip
        for name in ("director_usd_run", "director_usd_session", "director_usd_day", "director_runs_day"):  # fmt: skip
            need(getattr(self, name) >= 0, f"{name} must not be negative")
        if self.sandbox_enabled:
            need(
                self.sandbox_backend in {"proxmox", "libvirt", "fake"},
                "HONEY_SANDBOX_BACKEND must be proxmox, libvirt or fake when the sandbox is enabled",
            )
