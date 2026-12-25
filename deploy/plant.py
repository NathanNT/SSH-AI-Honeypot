"""Adds the company's files and accounts to Cowrie's own file system image, then starts Cowrie.

Runs inside the official Cowrie container, with its Python. Only the image shipped with Cowrie is
unpickled, never something a visitor could write.
"""

import json
import os
import pickle
import time

import cowrie

NAME, TYPE, UID, GID, SIZE, MODE, CTIME, CONTENTS, TARGET, REALFILE = range(10)
T_LINK, T_DIR, T_FILE = 0, 1, 2
OUT = "/plant/fs.pickle"

with open("/plan/plan.json", encoding="utf-8") as handle:
    plan = json.load(handle)
with open(os.path.join(os.path.dirname(cowrie.__file__), "data", "fs.pickle"), "rb") as handle:
    root = pickle.load(handle)  # noqa: S301 - shipped with Cowrie, see above
stamp = int(time.time()) - 120 * 86400
uids = {"root": 0} | {u["name"]: u["uid"] for u in plan["users"]}


def child(folder, name):
    return next((n for n in folder[CONTENTS] if n[NAME] == name), None)


def folder_at(parts, uid):
    node = root
    for depth, part in enumerate(parts):
        found = child(node, part)
        while found and found[TYPE] == T_LINK:
            found = child(node, found[TARGET].strip("/"))
        if found is None:
            owner = uid if parts[0] == "home" and depth >= 1 else 0
            found = [part, T_DIR, owner, owner, 4096, 0o40755, stamp, [], None, None]
            node[CONTENTS].append(found)
        node = found
    return node


def write(path, content, mode=0o644, uid=0):
    *parts, name = path.strip("/").split("/")
    folder, data = folder_at(parts, uid), content.encode()
    old = child(folder, name)
    if old:
        folder[CONTENTS].remove(old)
    folder[CONTENTS].append(
        [name, T_FILE, uid, uid, len(data), 0o100000 | mode, stamp, data, None, None]
    )


def read(path):
    *parts, name = path.strip("/").split("/")
    node = child(folder_at(parts, 0), name)
    return (node[CONTENTS] or b"").decode() if node else ""


known = {u["name"] for u in plan["users"]}
passwd = [
    x
    for x in read("/etc/passwd").splitlines()
    if x and x.split(":")[0] not in known and ":1000:" not in x
]
passwd += [
    f"{u['name']}:x:{u['uid']}:{u['uid']}:{u['gecos']},,,:/home/{u['name']}:/bin/bash"
    for u in plan["users"]
]
write("/etc/passwd", "\n".join(passwd) + "\n")
groups = [
    x
    for x in read("/etc/group").splitlines()
    if x and x.split(":")[0] not in known and ":1000:" not in x
]
groups += [f"{u['name']}:x:{u['uid']}:" for u in plan["users"]]
write("/etc/group", "\n".join(groups) + "\n")
write("/etc/hostname", plan["hostname"] + "\n")
home = child(root, "home")
home[CONTENTS] = [n for n in home[CONTENTS] if n[NAME] in known]
for user in plan["users"]:
    folder_at(["home", user["name"]], user["uid"])
for item in plan["files"]:
    write(item["path"], item["content"], item["mode"], uids.get(item["owner"], 0))
with open(OUT, "wb") as handle:
    pickle.dump(root, handle)
print(f"planted {len(plan['files'])} files", flush=True)

twistd = "/cowrie/cowrie-env/bin/twistd"
command = [
    "-n",
    "--umask=0022",
    "--pidfile=",
    "--logger",
    "cowrie.python.logfile.stdoutLogger",
    "cowrie",
]
os.execv(twistd, [twistd, *command])  # noqa: S606
