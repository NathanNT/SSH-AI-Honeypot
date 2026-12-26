"""The files an operator deploys: what each container is told, and a firewall that never claims what it did not do."""

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from ssh_ai_honeypot.config import Settings

ROOT = Path(__file__).parent.parent
SERVICES = yaml.safe_load((ROOT / "docker-compose.yml").read_text("utf-8"))["services"]
SETTINGS = {f.metadata["env"] for f in Settings.__dataclass_fields__.values() if "env" in f.metadata}  # fmt: skip
# Fixed by the file, of another service, or for a trial that the closed network forbids.
ELSEWHERE = re.compile(r"HONEY_(ALLOW_ROOT|MODELS_|ALERTS_|DASH_|SANDBOX_|PROXMOX_|LIBVIRT_|DIRECTOR|RELAY_|COLLECTOR_|ENROLL|SENSOR_|CONSOLE_)")  # fmt: skip


def test_every_setting_of_the_honeypot_reaches_it_and_nothing_else_does():
    told = set(SERVICES["honeypot"]["environment"])
    assert "env_file" not in SERVICES["honeypot"]
    assert {n for n in SETTINGS if not ELSEWHERE.match(n)} <= told
    assert {n for n in told if ELSEWHERE.match(n)} == {"HONEY_MODELS_URL", "HONEY_MODELS_SECRET"}
    assert not [n for n in told if n.endswith("_API_KEY")]


def test_the_broker_plays_the_same_machine_with_the_same_limits():
    told, shown = SERVICES["models"]["environment"], SERVICES["honeypot"]["environment"]
    for name in ("HONEY_HOSTNAME", "HONEY_DOMAIN", "HONEY_SYSTEM_PROMPT", "HONEY_WORLD_HOST", "HONEY_AI_MODELS", "HONEY_EXPERIMENT", "HONEY_AI_MAX_OUTPUT_TOKENS", "HONEY_AI_CALLS_PER_IP_PER_HOUR"):  # fmt: skip
        assert told[name].split(":-")[0] == shown[name].split(":-")[0], name


def test_only_the_honeypot_can_be_public():
    for name, service in SERVICES.items():
        for port in service.get("ports", ()):
            assert name == "honeypot" and "${HONEY_PUBLISH:-127.0.0.1}" in port or port.startswith("127.0.0.1:"), name  # fmt: skip
    assert "quarantine:/quarantine" not in str([s for n, s in SERVICES.items() if n != "honeypot"])


def fake(folder: Path, name: str, text: str) -> None:
    (folder / name).write_text("#!/bin/sh\n" + text, newline="\n")
    (folder / name).chmod(0o755)


@pytest.mark.skipif(os.name == "nt" or not shutil.which("sh"), reason="a shell script for Linux")
@pytest.mark.parametrize("broken", ["missing", "restore", "silent"])
def test_the_firewall_does_not_say_on_when_it_is_not(tmp_path, broken):
    """iptables absent, iptables that refuses, iptables that says yes and does nothing."""
    for tool in ("sh", "grep", "cat"):
        (tmp_path / tool).symlink_to(shutil.which(tool))
    if broken != "missing":
        for six in ("", "6"):
            fake(tmp_path, f"ip{six}tables", "exit 0\n")
            fake(tmp_path, f"ip{six}tables-restore", "cat >/dev/null\nexit " + ("1" if broken == "restore" else "0") + "\n")  # fmt: skip
    done = subprocess.run(["sh", ROOT / "deploy" / "firewall.sh", "on"], env={"PATH": str(tmp_path)}, capture_output=True, text=True, timeout=20)  # fmt: skip
    assert done.returncode != 0 and "on, checked" not in done.stdout
