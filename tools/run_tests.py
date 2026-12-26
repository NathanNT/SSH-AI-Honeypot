# ruff: noqa: S603 - our own Python, with the names of our own tests
"""The whole test suite in about a minute: independent parts at the same time, then the tests that need a quiet computer.

python tools/run_tests.py [parts]
"""

import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ALONE = "tests/test_workers.py"  # measures time and memory: nothing else may run meanwhile
PYTEST = [sys.executable, "-m", "pytest", "-p", "no:cacheprovider"]


def names() -> list[str]:
    """Every test but those of ALONE, with its parameters."""
    done = subprocess.run([*PYTEST, "--collect-only", f"--ignore={ALONE}", "tests"], cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")  # fmt: skip
    found = [line for line in done.stdout.splitlines() if re.match(r"tests[/\\]\S+?::", line)]
    if done.returncode or not found:
        sys.exit(done.stdout[-2000:] + done.stderr[-2000:])
    return found


def functions(found: list[str]) -> list[str]:
    """Without parameters, some of which no command line can carry. A function stays in one part."""
    return list(dict.fromkeys(name.partition("[")[0] for name in found))


def main(parts: int) -> int:
    sys.stdout.reconfigure(errors="backslashreplace")  # a failure quotes hostile text
    began, found = time.time(), names()
    chosen = functions(found)
    running = [subprocess.Popen([*PYTEST, *chosen[n::parts]], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace") for n in range(parts)]  # fmt: skip
    texts = [process.communicate()[0] for process in running]
    codes = [process.returncode for process in running]
    last = subprocess.run([*PYTEST, ALONE], cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")  # fmt: skip
    texts.append(last.stdout + last.stderr)
    codes.append(last.returncode)
    total = {"passed": 0, "failed": 0, "error": 0, "skipped": 0}
    for text, code in zip(texts, codes, strict=True):
        summary = text.rstrip().splitlines()[-1] if text.strip() else "nothing"
        for number, what in re.findall(r"(\d+) (passed|failed|error|skipped)", summary):
            total[what] += int(number)
        print(summary)
        if code:
            print(text[-6000:])
    counted = sum(total.values())
    print(", ".join(f"{n} {what}" for what, n in total.items() if n), f"in {time.time() - began:.0f} s")  # fmt: skip
    if counted < len(found):
        print(f"{len(found)} tests were found, and more run alone: some did not run")
        return 1
    return max(map(bool, codes))


if __name__ == "__main__":
    raise SystemExit(main(int(sys.argv[1]) if len(sys.argv) > 1 else 8))
