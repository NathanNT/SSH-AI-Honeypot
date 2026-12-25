"""A director without a model: a script that uses the same tools, in the same order, as an agent would.

It exists so that everything can be tried and tested without a key. It is not intelligent, and its
results say nothing about what a real model would do.
"""

from __future__ import annotations

import random
import re
import time

from .toolbox import Refused, Toolbox

CLIENTS = ["Transports Belvoye", "Ateliers Corvane", "Papeterie Lunelle", "Menuiserie Astrude", "Vergers de Solmine", "Fonderie Quarrez", "Laiterie Ombrel", "Imprimerie Ostrevine"]  # fmt: skip
CITIES = ["Nantes", "Rennes", "Angers", "Le Mans", "Vannes", "Cholet"]
STATES = ["livre", "en transit", "au depot", "attente douane"]


def day(ago: int) -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(time.time() - ago * 86400))


class FakeDirector:
    name = "fake"

    def run(self, box: Toolbox) -> str:
        """Returns the final state of the run."""
        session = box.call("read_session")
        typed = "\n".join(str(d["typed"]) for d in session["data"])
        shown = "\n".join(str(d["shown"]) for d in session["data"])
        decor = box.call("read_decor")
        done = False
        if re.search(r"DB_HOST|db01|portail|mysql|mariadb", typed + shown):
            done = self.database(box, decor)
        if re.search(r"/srv|sauvegarde|backup|/home", typed) and not box.scene.hosts:
            done = self.intranet(box) or done
        if not done:
            return "nothing to prepare"
        report = box.call("check_draft")
        for problem in report["problems"]:  # drop what clashes, keep the rest
            for kind, table in (("file", box.scene.files), ("machine", box.scene.hosts), ("database", box.scene.databases)):  # fmt: skip
                if problem["where"] in table:
                    box.call("remove", kind="host" if kind == "machine" else kind, name=problem["where"])  # fmt: skip
        result = box.call("publish_draft", note="prepared from what the visitor read")
        return "published" if result["published"] else "refused by the checks"

    def database(self, box: Toolbox, decor: dict) -> bool:
        """The portal's settings name a database: make it exist before somebody connects."""
        if "db01/portail" in box.scene.databases:
            return False
        rng = random.Random(box.run["unit"])  # noqa: S311 - decor
        box.call("create_database", machine="db01", name="portail", user="portail", secret="db")  # noqa: S106 - a label
        clients = [[i, name, rng.choice(CITIES), f"contact@{re.sub(r'[^a-z]', '', name.lower())}.example"] for i, name in enumerate(CLIENTS, 1)]  # fmt: skip
        box.call("add_rows", database="db01/portail", table="clients", columns=["id", "nom", "ville", "courriel"], rows=clients)  # fmt: skip
        shipments = [
            [1000 + i, rng.randint(1, len(CLIENTS)), f"QF-{day(30)[2:7].replace('-', '')}-{i:04d}", round(rng.uniform(40, 1900), 1), rng.choice(STATES), day(rng.randint(1, 30))]
            for i in range(1, 41)
        ]  # fmt: skip
        box.call("add_rows", database="db01/portail", table="expeditions", columns=["id", "client_id", "reference", "poids_kg", "etat", "depart"], rows=shipments)  # fmt: skip
        users = []
        for i, login in enumerate(("maubrac", "lferrand", "supervision"), 1):
            mark = box.call("new_secret", label=f"portail-{login}", kind="hash")["write_this"]
            users.append([i, login, mark, "admin" if login == "lferrand" else "agent"])
        box.call("add_rows", database="db01/portail", table="utilisateurs", columns=["id", "identifiant", "motdepasse", "role"], rows=users)  # fmt: skip
        try:
            box.call("write_file", path="/var/backups/portail/JOURNAL", owner="root", mode="640", days_ago=1, content=f"{day(2)} 02:30 portail.sql 212K ok\n{day(1)} 02:30 portail.sql 212K ok\n")  # fmt: skip
        except Refused:
            pass
        test = box.call("try_commands", commands=["mysql -h db01 -u portail -p{{secret:db}} portail -e 'show tables'"])  # fmt: skip
        return "expeditions" in test["results"][0]["shown"]

    def intranet(self, box: Toolbox) -> bool:
        page = "<html><head><title>Intranet Quervalis Fret</title></head><body><h1>Intranet</h1><p>Planning, tournees et stocks. Connexion avec le compte du portail.</p></body></html>\n"  # fmt: skip
        box.call("add_machine", name="intra01", address="10.20.0.41", role="intranet", services=[{"port": 80, "name": "http", "banner": "", "pages": {"/": page}}, {"port": 22, "name": "ssh", "banner": "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u7"}])  # fmt: skip
        test = box.call("try_commands", commands=["curl -s http://intra01/"])
        return "Intranet" in test["results"][0]["shown"]
