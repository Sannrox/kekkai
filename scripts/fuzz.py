#!/usr/bin/env python3
"""Fuzz one target for a short time without printing the input that fails.

The repository and its logs are public, and a failing input may show a sandbox
bypass. libFuzzer, cargo-fuzz and panic messages all print it, so the output of
the run is dropped. A failure reports the target, the SHA-256 of the input, and
the command that searches again. The input stays in fuzz/artifacts/ (ignored
by Git).

Usage: python3 scripts/fuzz.py TARGET
"""

from __future__ import annotations

import hashlib
import pathlib
import shlex
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
FUZZ = ["cargo", "+nightly", "fuzz"]
LIMITS = ["-max_total_time=20", "-rss_limit_mb=2048"]


def main(argv: list[str]) -> None:
    if len(argv) != 1:
        raise SystemExit("usage: fuzz.py TARGET")
    target = argv[0]
    # Built on its own first, so compiler errors stay visible.
    if subprocess.run([*FUZZ, "build", target], cwd=ROOT).returncode != 0:
        raise SystemExit(f"fuzz target {target} does not build")

    artifacts = ROOT / "fuzz" / "artifacts" / target
    artifacts.mkdir(parents=True, exist_ok=True)
    found = pathlib.Path(tempfile.mkdtemp(prefix="run-", dir=artifacts))
    search = [*FUZZ, "run", target, "--", *LIMITS]
    code = subprocess.run(
        [*search, f"-artifact_prefix={found}/"],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ).returncode
    inputs = sorted(found.iterdir())
    if code == 0 and not inputs:
        found.rmdir()
        print(f"fuzz target {target}: no failure")
        return
    print(f"fuzz target {target} failed (exit {code}); its output is withheld")
    for path in inputs:
        print(f"input sha256: {hashlib.sha256(path.read_bytes()).hexdigest()}")
    print(f"search again locally: {shlex.join(search)}")
    print("report a sandbox bypass privately, see SECURITY.md")
    raise SystemExit(1)


if __name__ == "__main__":
    main(sys.argv[1:])
