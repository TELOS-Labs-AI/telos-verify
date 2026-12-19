"""Any nesting depth gives a plain refusal, never a Python traceback.

A receipt, chain line or bundle nested more than MAX_JSON_DEPTH containers deep
is refused as INCOMPLETE (exit 2) with TV-LOAD-001, before any recursive walk
runs. With --json the output is still one valid JSON object, and the library
returns its usual result dict instead of raising RecursionError. The depth is
checked by an iterative walk, so the answer does not depend on the Python
version's recursion limit.
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path[:0] = [str(REPO), str(REPO / "tests")]

import test_bundle as TB  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

LIMIT = 100
# Depths above the limit, including the band (about 500 to 1000) where the
# parser accepts the text but a recursive walk used to overflow.
OVER = (LIMIT + 1, 700, 900, 1500, 3000, 20000)
REFUSAL = "nested too deeply"


def nest(n: int) -> str:
    return '{"a":' * n + "1" + "}" * n


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-B", str(REPO / "telos_verify.py"), *args],
        capture_output=True, text=True, timeout=120,
    )


class NestingDepth(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="telos-verify-depth-")
        self.tmp = pathlib.Path(self._tmp.name)
        self.receipt = (REPO / "vectors" / "valid" / "000_sb243.json").read_text(encoding="utf-8")
        self.assertIn('"payload": {', self.receipt)
        self.bundle = json.dumps(TB.bundle(Ed25519PrivateKey.generate()))
        self.assertIn('"pa": {', self.bundle)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    # A receipt is depth 2 (receipt, payload) before the inserted nesting.
    def deep_receipt(self, total: int) -> pathlib.Path:
        p = self.tmp / f"r{total}.json"
        p.write_text(self.receipt.replace('"payload": {', '"payload": {"n": ' + nest(total - 2) + ", ", 1),
                     encoding="utf-8")
        return p

    def deep_bundle(self, total: int) -> pathlib.Path:
        p = self.tmp / f"b{total}.json"
        p.write_text(self.bundle.replace('"pa": {', '"pa": {"n": ' + nest(total - 2) + ", ", 1),
                     encoding="utf-8")
        return p

    def assert_refused(self, proc: subprocess.CompletedProcess, label: str) -> None:
        self.assertNotIn("Traceback", proc.stderr, label)
        self.assertEqual(proc.returncode, 2, f"{label}: {proc.stdout[-300:]} {proc.stderr[-300:]}")
        self.assertIn(REFUSAL, proc.stdout + proc.stderr, label)

    def assert_refused_json(self, proc: subprocess.CompletedProcess, label: str) -> None:
        self.assertNotIn("Traceback", proc.stderr, label)
        self.assertEqual(proc.returncode, 2, label)
        doc = json.loads(proc.stdout)  # one valid JSON object, nothing else
        self.assertEqual(doc["exit_code"], 2, label)
        self.assertIn("TV-LOAD-001", json.dumps(doc["checks"]), label)

    def test_limit_constant(self) -> None:
        from telos_verify_lib.common import MAX_JSON_DEPTH
        self.assertEqual(MAX_JSON_DEPTH, LIMIT)

    def test_receipt_at_the_limit_is_read_and_checked(self) -> None:
        # Depth exactly LIMIT is not refused for depth: the added member breaks
        # the hash, so the receipt FAILS (exit 1) on its own merits.
        proc = run(str(self.deep_receipt(LIMIT)))
        self.assertNotIn("Traceback", proc.stderr)
        self.assertEqual(proc.returncode, 1, proc.stdout[-300:])
        self.assertNotIn(REFUSAL, proc.stdout + proc.stderr)

    def test_receipt_over_the_limit_is_refused(self) -> None:
        for total in OVER:
            with self.subTest(depth=total):
                path = self.deep_receipt(total)
                self.assert_refused(run(str(path)), f"receipt {total}")
                self.assert_refused_json(run("--json", str(path)), f"receipt --json {total}")

    def test_chain_line_over_the_limit_is_refused(self) -> None:
        line = self.deep_receipt(900).read_text(encoding="utf-8").replace("\n", " ")
        p = self.tmp / "chain.jsonl"
        p.write_text(line + "\n", encoding="utf-8")
        self.assert_refused(run(str(p)), "chain line 900")

    def test_bundle_at_the_limit_is_read_and_checked(self) -> None:
        proc = run("--bundle", str(self.deep_bundle(LIMIT)))
        self.assertNotIn("Traceback", proc.stderr)
        self.assertNotIn(REFUSAL, proc.stdout + proc.stderr)
        self.assertEqual(proc.returncode, 1, proc.stdout[-300:])

    def test_bundle_over_the_limit_is_refused(self) -> None:
        from telos_verify_lib import verify_bundle
        for total in OVER:
            with self.subTest(depth=total):
                path = self.deep_bundle(total)
                self.assert_refused(run("--bundle", str(path)), f"bundle {total}")
                self.assert_refused_json(run("--json", "--bundle", str(path)), f"bundle --json {total}")
                doc = verify_bundle(path)  # returns, never raises RecursionError
                self.assertEqual(doc["exit_code"], 2)
                self.assertIn("TV-LOAD-001", json.dumps(doc["checks"]))

    def test_depth_walk_is_iterative(self) -> None:
        from telos_verify_lib.inputs import json_depth
        deep = cur = []
        for _ in range(200000):
            nxt = []
            cur.append(nxt)
            cur = nxt
        self.assertEqual(json_depth(deep), 200001)
        self.assertEqual(json_depth({"a": [1, {"b": 2}]}), 3)
        self.assertEqual(json_depth(5), 0)


if __name__ == "__main__":
    unittest.main()
