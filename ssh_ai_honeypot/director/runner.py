"""Runs inside the box: prove the isolation, take one job, run the agent program, leave.

The container then starts again for the next job. Its disk is read-only and its work folder is in memory, so
nothing survives a run; the check of an empty work folder makes sure of it.
"""

from __future__ import annotations

import os
import tempfile
import threading
import time

import httpx

from ..config import Settings
from ..sanitize import visible
from .box import Probe, Report, close_memory, inspect
from .harness import HARNESSES, Job, Outcome

NOT_ISOLATED = 3


def prepare(settings: Settings) -> tuple[str, Report]:
    """Take the box's own token out of reach, then check everything else."""
    token = os.environ.pop("HONEY_DIRECTOR_BOX_TOKEN", "") or settings.director_box_token
    probe = Probe(tools_url=settings.director_url, relay_url=settings.relay_url)
    report = inspect(probe)
    if report.ok and not close_memory():
        report.checks.append(("memory", False, "this process can be read by another one"))
    return token, report


def main(settings: Settings, harnesses=HARNESSES, prepared=None, wait: float = 2.0) -> int:
    token, report = prepared or prepare(settings)
    for name, passed, detail in report.checks:
        print(f"{'ok  ' if passed else 'FAIL'}  {name}{f' ({detail})' if detail else ''}", flush=True)  # fmt: skip
    if not report.ok:
        print("Isolation not proven: no director will run here.", flush=True)
        return NOT_ISOLATED
    door = settings.director_url.rstrip("/")
    with httpx.Client(headers={"Authorization": "Bearer " + token}, timeout=15) as client:
        while True:
            try:
                answer = client.post(door + "/box/claim", json={"report": report.as_list()})
            except httpx.HTTPError:
                time.sleep(wait)
                continue
            if answer.status_code == 200:
                break
            if answer.status_code != 204:
                print(f"The director refused this box ({answer.status_code}).", flush=True)
                return NOT_ISOLATED
            time.sleep(wait)
        job = Job(**answer.json())
        outcome = attempt(job, harnesses)
        print(f"run {job.run}: {outcome.state} {visible(outcome.error)}", flush=True)
        try:
            client.post(door + "/box/done", json={"run": job.run, "state": outcome.state, "error": outcome.error})  # fmt: skip
        except httpx.HTTPError:
            pass  # the director closes the run itself when time is up
    return 0


def attempt(job: Job, harnesses) -> Outcome:
    """The agent program gets its time and no more: past it, the container stops with everything in it."""
    box: list[Outcome] = []

    def work() -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            try:
                box.append(harnesses[job.harness]().run(job, folder))
            except Exception as exc:
                box.append(Outcome("failed", error=f"{type(exc).__name__}: {str(exc)[:200]}"))

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    thread.join(job.seconds)
    return box[0] if box else Outcome("limit", error="time is up")
