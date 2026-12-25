"""Writes the configuration of the other engines, so that all decoys tell the same story."""

from __future__ import annotations

import html
import json
from pathlib import Path

from . import COMPANY, DOMAIN, World

NGINX = '"Server: nginx/1.22.1"'
DECOYS_SUBNET = "172.31.250.0/24"


def page(title: str, body: str) -> str:
    return (
        f'<!doctype html><html lang="fr"><head><meta charset="utf-8"><title>{title} - {COMPANY}</title></head>'
        f"<body><h1>{COMPANY}</h1>{body}</body></html>"
    )


def beelzebub_service(world: World) -> str:
    """HTTP decoy for Beelzebub (YAML). JSON strings are valid YAML strings."""
    note = f"<!-- {html.escape(world.note().strip())} -->" if world.note() else ""
    form = (
        '<form method="post" action="/connexion"><label>Identifiant <input name="username"></label>'
        '<label>Mot de passe <input name="password" type="password"></label><button>Connexion</button></form>'
    )
    routes = [
        ("^/$", ["GET", "HEAD"], page("Portail client", '<p>Suivi des expeditions.</p><p><a href="/connexion">Espace client</a></p>' + note), "text/html; charset=utf-8", 200),
        ("^/connexion/?$", ["GET", "HEAD"], page("Connexion", form), "text/html; charset=utf-8", 200),
        ("^/connexion/?$", ["POST"], page("Connexion", "<p>Identifiant ou mot de passe incorrect.</p>" + form), "text/html; charset=utf-8", 401),
        (r"^/\.env$", ["GET", "HEAD"], world.env_file(), "text/plain; charset=utf-8", 200),
        (r"^/robots\.txt$", ["GET", "HEAD"], "User-agent: *\nDisallow: /sauvegarde/\nDisallow: /.env\n", "text/plain", 200),
        (r"^/(sauvegarde|admin|phpmyadmin|wp-admin)(/.*)?$", [], "<html>\r\n<head><title>403 Forbidden</title></head>\r\n<body>\r\n<center><h1>403 Forbidden</h1></center>\r\n<hr><center>nginx/1.22.1</center>\r\n</body>\r\n</html>\r\n", "text/html", 403),
        ("^.*$", [], "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx/1.22.1</center>\r\n</body>\r\n</html>\r\n", "text/html", 404),
    ]  # fmt: skip
    lines = [
        'apiVersion: "v1"', 'protocol: "http"', 'address: ":8080"', 'description: "web01"',
        f'trustedProxies: ["{DECOYS_SUBNET}"]', "commands:",
    ]  # fmt: skip
    for regex, methods, body, kind, status in routes:
        lines.append(f"  - regex: {json.dumps(regex)}")
        if methods:
            lines.append(f"    methods: [{', '.join(methods)}]")
        # Beelzebub expands $1, $2... in answers: a dollar sign must stay literal.
        lines.append(f"    handler: {json.dumps(body.replace('$', '$$'))}")
        lines.append(f"    headers: [{json.dumps('Content-Type: ' + kind)}, {NGINX}]")
        lines.append(f"    statusCode: {status}")
    return "\n".join(lines) + "\n"


BEELZEBUB_CORE = """core:
  logging:
    debug: false
    debugReportCaller: false
    logDisableTimestamp: true
    logsPath: /logs/beelzebub.log
  tracings:
    rabbit-mq:
      enabled: false
      uri: ""
  prometheus:
    enabled: false
    path: "/metrics"
    port: ":2112"
  beelzebub-cloud:
    enabled: false
    uri: ""
    auth-token: ""
"""

COWRIE = f"""[honeypot]
hostname = files01
timezone = UTC
idle_timeout = 300
[shell]
filesystem = /plant/fs.pickle
[ssh]
version = SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u7
listen_endpoints = haproxy:tcp:2222:interface=0.0.0.0
forwarding = false
[telnet]
enabled = true
listen_endpoints = haproxy:tcp:2223:interface=0.0.0.0
[output_jsonlog]
enabled = true
logfile = var/log/cowrie/cowrie.json
# {COMPANY}, {DOMAIN}: invented
"""


def cowrie_users(world: World) -> str:
    """Only the planted accounts open the door, plus a few weak ones to keep bots busy."""
    lines = [
        f"{x.username}:x:{x.password}" for x in world.lures.values() if "files01" in x.works_on
    ]
    return "\n".join([*lines, "root:x:!root", "root:x:!123456", "root:x:admin", "root:x:1234", "admin:x:admin"]) + "\n"  # fmt: skip


def cowrie_plan(world: World, host: str = "files01") -> dict:
    return {
        "users": [{"name": n, "uid": u, "gecos": g} for n, u, g in world.users(host)],
        "hostname": host,
        "files": [
            {"path": p, "content": f.content, "mode": f.mode, "owner": f.owner}
            for p, f in world.files(host).items()
        ],
    }


def render(world: World, folder: Path) -> list[Path]:
    """Write every generated file. They hold the decoy secrets, nothing else sensitive."""
    files = {
        "beelzebub/beelzebub.yaml": BEELZEBUB_CORE,
        "beelzebub/services/web01.yaml": beelzebub_service(world),
        "cowrie/cowrie.cfg": COWRIE,
        "cowrie/userdb.txt": cowrie_users(world),
        "cowrie/plan.json": json.dumps(cowrie_plan(world), indent=1),
    }
    written = []
    for name, text in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        written.append(path)
    return written
