#!/usr/bin/env python3
"""Verify the sole reviewed historical false positive and scanner scope (#38)."""

import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

COMMIT = "e426ce6cf24ea68dde57b65d95e420593b0f0a7f"
VECTOR = "docs/security/M3_TEST_VECTORS.md"
RULE = "generic-api-key"
LINE = 70
FINGERPRINT = f"{COMMIT}:{VECTOR}:{RULE}:{LINE}"
ROOT = Path(__file__).resolve().parents[1]


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def git(*args, cwd=ROOT):
    return subprocess.check_output(
        ["git", *args], cwd=cwd, text=True, stderr=subprocess.PIPE
    ).strip()


def scan(source, report=None):
    command = [
        "gitleaks", "detect", "--source", str(source),
        "--redact", "--exit-code=2",
    ]
    if report is not None:
        command += ["--report-format=json", "--report-path", str(report)]
    # Do not echo scanner output: even negative controls must not publish matches.
    return subprocess.run(command, cwd=source, capture_output=True, check=False).returncode


def main():
    ignore_path = ROOT / ".gitleaksignore"
    ignore = ignore_path.read_text(encoding="utf-8")
    entries = [
        line.strip() for line in ignore.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    require(entries == [FINGERPRINT], "Unreviewed Gitleaks ignore scope")
    historical = git("show", f"{COMMIT}:{VECTOR}").splitlines()
    token = re.fullmatch(r"- invite token: [\x60]([0-9a-f]{64})[\x60]", historical[LINE - 2])
    digest = re.fullmatch(
        r"- SHA-256 of invite token: [\x60]([0-9a-f]{64})[\x60]", historical[LINE - 1]
    )
    require(token is not None and digest is not None, "Historical vector format changed")
    require(
        hashlib.sha256(bytes.fromhex(token.group(1))).hexdigest() == digest.group(1),
        "Historical finding is not the documented synthetic digest",
    )

    # No event-specific log range: reproduce the scheduled full-history scan.
    require(scan(ROOT) == 0, "Full-history Gitleaks scan failed")
    print("Gitleaks full-history scan: PASS")

    # The exact same line, file and rule in another commit must still fail.
    # Generate only disposable public test-vector data outside the repository.
    with tempfile.TemporaryDirectory(prefix="kenato-gitleaks-") as directory:
        root = Path(directory)
        repo = root / "repo"
        repo.mkdir()
        git("init", "--quiet", cwd=repo)
        fixture = repo / VECTOR
        fixture.parent.mkdir(parents=True)
        fixture.write_text("\n" * (LINE - 1) + historical[LINE - 1] + "\n", encoding="utf-8")
        (repo / ".gitleaksignore").write_text(ignore, encoding="utf-8")
        git("add", "--", VECTOR, ".gitleaksignore", cwd=repo)
        git(
            "-c", "user.name=Kenato test", "-c", "user.email=test@example.invalid",
            "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
            "commit", "--quiet", "-m", "Synthetic negative control", cwd=repo,
        )
        commit = git("rev-parse", "HEAD", cwd=repo)
        require(commit != COMMIT, "Unexpected historical commit reuse")
        report = root / "report.json"
        require(scan(repo, report) == 2, "Unrelated synthetic finding did not fail scan")
        findings = json.loads(report.read_text(encoding="utf-8"))
        expected = f"{commit}:{VECTOR}:{RULE}:{LINE}"
        require(
            any(f.get("Fingerprint") == expected for f in findings),
            "Expected same-path/rule/line finding in another commit missing",
        )
    print("Gitleaks exact-fingerprint negative control: PASS")


if __name__ == "__main__":
    main()
