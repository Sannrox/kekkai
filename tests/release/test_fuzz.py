"""fuzz.py against a fake cargo: a failing input never reaches the public log."""

import hashlib
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

from tests.release import ROOT

INPUT = "CONNECT secret-input"

# Prints and saves INPUT on `fuzz run`, as cargo-fuzz does for a crash.
CARGO = f"""#!/bin/sh
[ "$3" = build ] && exit "$BUILD_EXIT"
[ "$RUN_EXIT" = 0 ] && exit 0
echo "{INPUT}"
echo "{INPUT}" >&2
for arg; do
  case "$arg" in -artifact_prefix=*) printf %s "{INPUT}" >"${{arg#*=}}crash-1" ;; esac
done
exit "$RUN_EXIT"
"""


class Fuzz(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix=f"fuzz{os.getpid()}-")
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        (self.root / "scripts").mkdir()
        shutil.copy(ROOT / "scripts" / "fuzz.py", self.root / "scripts")
        (self.root / "bin").mkdir()
        cargo = self.root / "bin" / "cargo"
        cargo.write_text(CARGO)
        cargo.chmod(0o755)

    def fuzz(self, build: int = 0, run: int = 0) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(self.root / "scripts" / "fuzz.py"), "proxy"],
            env={
                **os.environ,
                "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}",
                "BUILD_EXIT": str(build),
                "RUN_EXIT": str(run),
            },
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )

    def test_failure_reports_the_digest_and_withholds_the_input(self):
        result = self.fuzz(run=77)
        self.assertEqual(result.returncode, 1)
        self.assertNotIn(INPUT, result.stdout)
        self.assertIn(hashlib.sha256(INPUT.encode()).hexdigest(), result.stdout)
        self.assertIn("cargo +nightly fuzz run proxy -- ", result.stdout)
        saved = list((self.root / "fuzz" / "artifacts" / "proxy").glob("*/crash-1"))
        self.assertEqual([path.read_text() for path in saved], [INPUT])

    def test_clean_run_passes_and_a_broken_build_fails(self):
        self.assertEqual(self.fuzz().returncode, 0)
        self.assertNotEqual(self.fuzz(build=101).returncode, 0)


if __name__ == "__main__":
    unittest.main()
