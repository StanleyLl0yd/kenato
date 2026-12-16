#!/usr/bin/env python3
"""Regression tests for the CI supply-chain static guard."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

GUARD = Path(__file__).with_name("verify_ci_supply_chain.py").resolve()
SHA = "a" * 40


class SupplyChainGuardTest(unittest.TestCase):
    def check_workflow(self, steps: str, expected_error: str | None = None) -> None:
        with tempfile.TemporaryDirectory() as root:
            workflows = Path(root) / ".github" / "workflows"
            workflows.mkdir(parents=True)
            (workflows / "test.yml").write_text(
                "permissions: {}\njobs:\n  test:\n    steps:\n" + steps,
                encoding="utf-8",
            )
            result = subprocess.run(
                [sys.executable, str(GUARD)], cwd=root,
                capture_output=True, text=True, timeout=10,
            )
        if expected_error is None:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(expected_error, result.stderr)

    def test_short_step_requires_immutable_pin(self) -> None:
        self.check_workflow(
            "      - uses: actions/setup-go@v7\n",
            "must use a full 40-character commit SHA",
        )

    def test_short_checkout_requires_explicit_credentials_setting(self) -> None:
        self.check_workflow(
            f"      - uses: actions/checkout@{SHA}\n",
            "checkout must set persist-credentials: false",
        )

    def test_next_step_cannot_supply_checkout_setting(self) -> None:
        self.check_workflow(
            f"      - uses: actions/checkout@{SHA}\n"
            f"      - uses: actions/checkout@{SHA}\n"
            "        with:\n          persist-credentials: false\n",
            "checkout must set persist-credentials: false",
        )

    def test_comment_cannot_supply_checkout_setting(self) -> None:
        self.check_workflow(
            f"      - name: Checkout\n        uses: actions/checkout@{SHA}\n"
            "        with:\n          # persist-credentials: false\n",
            "checkout must set persist-credentials: false",
        )

    def test_both_step_forms_accept_correctly_pinned_checkout(self) -> None:
        for step in (
            f"      - uses: actions/checkout@{SHA}\n",
            f"      - name: Checkout\n        uses: actions/checkout@{SHA}\n",
        ):
            with self.subTest(step=step):
                self.check_workflow(
                    step + "        with:\n          persist-credentials: false\n"
                )


if __name__ == "__main__":
    unittest.main()
