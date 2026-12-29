#!/usr/bin/python3
"""Run claripy's own pytest suite (tests/) and print one parseable summary line.

Invoked through the /mayhem/claripy-tests ELF launcher (not directly) so the verify-repo sabotage check
can neuter it. The suite asserts known answers (arithmetic, simplification, solver models, FP, VSA,
serialization), so a no-op patch cannot pass.

    RUNTESTS tests=<n> passed=<p> failed=<f> skipped=<s>
"""

import os
import sys

SRC = os.environ.get("SRC", "/mayhem")
sys.path.insert(0, SRC)
os.chdir(SRC)

import pytest  # noqa: E402


class Counter:
    def __init__(self):
        self.passed = self.failed = self.skipped = 0

    def pytest_runtest_logreport(self, report):
        if report.when == "call":
            if report.passed:
                self.passed += 1
            elif report.failed:
                self.failed += 1
        if report.skipped and report.when in ("setup", "call"):
            self.skipped += 1
        if report.failed and report.when != "call":
            self.failed += 1


c = Counter()
rc = pytest.main(["tests", "-q", "-p", "no:cacheprovider", "-p", "no:randomly"], plugins=[c])
print(f"RUNTESTS tests={c.passed + c.failed + c.skipped} passed={c.passed} failed={c.failed} skipped={c.skipped}")
sys.exit(0 if rc == 0 and c.failed == 0 else 1)
