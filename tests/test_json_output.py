#!/usr/bin/env python3
"""--json: one telos.verify.result.v1 object on stdout (contract A3).

Each invalid input is tested beside a valid one, and every assertion is on the
real CLI in a subprocess, because the JSON and the exit code are what a CI
action or pytest plugin wires in.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parent.parent
TOOL = [sys.executable, "-B", str(REPO / "telos_verify.py")]
VALID = REPO / "vectors" / "valid"
TAMPERED = REPO / "vectors" / "tampered"


def run(*args):
    p = subprocess.run(TOOL + list(args), capture_output=True, text=True, timeout=60)
    return p.returncode, p.stdout, p.stderr


def doc(*args):
    rc, out, _ = run(*args, "--json")
    return rc, json.loads(out)  # raises if stdout is not exactly one JSON document


def list_check_ids():
    _, out, _ = run("--list-checks")
    return {line.split()[1] for line in out.splitlines() if line.startswith("CHECK ")}


class JsonOutput(unittest.TestCase):
    def test_valid_is_verified(self):
        rc, d = doc(str(VALID))
        self.assertEqual(rc, 0)
        self.assertEqual(d["schema"], "telos.verify.result.v1")
        self.assertEqual(d["verdict"], "VERIFIED")
        self.assertEqual(d["exit_code"], 0)
        self.assertEqual(d["tool"]["name"], "telos-verify")
        self.assertEqual(d["input"]["kind"], "directory")
        self.assertRegex(d["input"]["sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(d["chain"]["length"], 9)
        self.assertRegex(d["chain"]["head"], r"^sha256:[0-9a-f]{64}$")
        self.assertIsNone(d["chain"]["expected_head_matched"])
        self.assertEqual(d["signatures"], {"ed25519": "ABSENT", "slh_dsa_sha2_128s": "ABSENT"})
        self.assertEqual(d["capture"], {"live_wrap": 0, "live_hook": 0, "imported_trace": 0})
        self.assertEqual(d["pa"], {"sha256": None, "bound": False})
        self.assertFalse([c for c in d["checks"] if c["status"] != "PASS"])

    def test_tampered_beside_valid_is_failed(self):
        self.assertEqual(doc(str(VALID))[0], 0)
        rc, d = doc(str(TAMPERED))
        self.assertEqual(rc, 1)
        self.assertEqual(d["verdict"], "FAILED")
        self.assertEqual(d["exit_code"], 1)
        fails = [c for c in d["checks"] if c["status"] == "FAIL"]
        self.assertTrue(fails)
        self.assertTrue(all(c["detail"] for c in fails))

    def test_missing_input_beside_valid_is_incomplete(self):
        self.assertEqual(doc(str(VALID))[0], 0)
        with tempfile.TemporaryDirectory() as t:
            rc, d = doc(str(pathlib.Path(t) / "absent.json"))
        self.assertEqual(rc, 2)
        self.assertEqual(d["verdict"], "INCOMPLETE")
        self.assertTrue([c for c in d["checks"] if c["status"] == "UNAVAILABLE"])
        self.assertFalse([c for c in d["checks"] if c["status"] == "FAIL"])

    def test_expected_head(self):
        _, good = doc(str(VALID))
        head = good["chain"]["head"]
        rc, d = doc(str(VALID), "--expected-head", head)
        self.assertEqual((rc, d["chain"]["expected_head_matched"]), (0, True))
        wrong = "sha256:" + ("0" * 64 if not head.endswith("0" * 64) else "1" * 64)
        rc, d = doc(str(VALID), "--expected-head", wrong)
        self.assertEqual((rc, d["verdict"]), (1, "FAILED"))
        self.assertIs(d["chain"]["expected_head_matched"], False)

    def test_check_ids_are_registered(self):
        known = list_check_ids()
        for path in (VALID, TAMPERED):
            _, d = doc(str(path))
            for c in d["checks"]:
                self.assertIn(c["id"], known)

    def test_exit_code_field_matches_process(self):
        for path in (VALID, TAMPERED, REPO / "no-such-dir"):
            rc, d = doc(str(path))
            self.assertEqual(d["exit_code"], rc)

    def test_input_sha256_tracks_content(self):
        _, a = doc(str(VALID))
        with tempfile.TemporaryDirectory() as t:
            copy = pathlib.Path(t) / "v"
            shutil.copytree(VALID, copy)
            _, b = doc(str(copy))
            self.assertEqual(a["input"]["sha256"], b["input"]["sha256"])
            f = sorted(copy.iterdir())[0]
            f.write_bytes(f.read_bytes() + b"\n")
            _, c = doc(str(copy))
            self.assertNotEqual(a["input"]["sha256"], c["input"]["sha256"])

    def test_file_input_sha256_is_file_hash(self):
        f = sorted(VALID.iterdir())[0]
        _, d = doc(str(f))
        self.assertEqual(d["input"]["kind"], "receipt")
        self.assertEqual(d["input"]["sha256"], hashlib.sha256(f.read_bytes()).hexdigest())

    def test_without_json_output_is_unchanged_text(self):
        rc, out, _ = run(str(VALID), "--quiet")
        self.assertEqual(rc, 0)
        self.assertTrue(out.startswith("VERIFIED"))
        with self.assertRaises(json.JSONDecodeError):
            json.loads(out)

    def test_tool_version_matches_pyproject(self):
        import re as _re
        want = _re.search(r'^version = "([^"]+)"', (REPO / "pyproject.toml").read_text(), _re.M).group(1)
        self.assertEqual(doc(str(VALID))[1]["tool"]["version"], want)


if __name__ == "__main__":
    unittest.main()
