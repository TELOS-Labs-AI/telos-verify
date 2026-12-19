"""Regression checks for the file boundary of the optional session CLI."""
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import BytesIO, TextIOWrapper
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from telos_verify_lib.inputs import load
from telos_verify_lib.result import Result
from telos_verify_lib.session import read_file, session

SCRIPT = Path(__file__).resolve().parents[1] / "telos_verify.py"


class SessionInput(unittest.TestCase):
    def test_ordinary_cli_distinguishes_session_header_from_receipts(self):
        guide = b"https://telos-labs.ai/TES/verify-steps"
        receipt = (SCRIPT.parent / "vectors/sample-receipt.json").read_bytes()
        cases = [
            ("receipt.json", receipt, 0, b"UNSIGNED INTEGRITY ONLY"),
            ("download.txt", b"TES-SESSION-BUNDLE/2\n\xff", 2, guide),
            ("download.jsonl", b"TES-SESSION-BUNDLE/1\nbody\n", 2, guide),
            ("broken.json", b"{bad", 2, b"not valid JSON"),
            ("lookalike.txt", b"TES-SESSION-BUNDLE/20\n", 2, b"not valid JSON"),
            ("later.txt", b"junk\nTES-SESSION-BUNDLE/2\n", 2, b"not valid JSON"),
            ("binary.json", b"\xff", 2, b"unreadable"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for name, content, code, diagnostic in cases:
                with self.subTest(name=name):
                    path = Path(tmp) / name
                    path.write_bytes(content)
                    result = subprocess.run([sys.executable, "-BS", str(SCRIPT), path],
                                            capture_output=True, check=False)
                    self.assertEqual(result.returncode, code, result.stderr)
                    self.assertIn(diagnostic, result.stdout)
                    self.assertEqual(guide in result.stdout, diagnostic == guide)

    def test_ordinary_probe_leaves_session_body_unread(self):
        with tempfile.TemporaryFile() as wire:
            wire.write(b"TES-SESSION-BUNDLE/2\n" + b"x" * 100_000)
            wire.seek(0)
            # The duplicate stream shares the file offset with the observer.
            def open_download(*args, **kwargs):
                return os.fdopen(os.dup(wire.fileno()), *args, **kwargs)

            with patch.object(Path, "open", side_effect=open_download):
                result = Result()
                self.assertIsNone(load(Path("download"), result))
            self.assertEqual(result.state, 2)
            self.assertLessEqual(wire.tell(), 8192)

    def test_read_stops_after_one_overflow_byte(self):
        with tempfile.TemporaryDirectory() as tmp:
            wire = Path(tmp) / "download"
            wire.write_bytes(b"abcdef")
            self.assertEqual(read_file(wire, 6), b"abcdef")
            self.assertEqual(read_file(wire, 2), b"abc")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires a FIFO")
    def test_regular_file_and_fifo(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "download"
            path.write_bytes(b"abc")
            self.assertEqual(read_file(path, 3), b"abc")
            path.unlink()
            os.mkfifo(path)
            with self.assertRaises(OSError):
                read_file(path, 3)

    def test_receipt_and_session_without_sdk(self):
        env = dict(os.environ, PYTHONPATH="")
        cmd = [sys.executable, "-BS", str(SCRIPT)]
        receipt = SCRIPT.parent / "vectors/sample-receipt.json"
        action = subprocess.run([*cmd, receipt], env=env, capture_output=True, check=False)
        self.assertEqual(action.returncode, 0)
        self.assertIn(b"UNSIGNED INTEGRITY ONLY", action.stdout)
        session = subprocess.run([*cmd, "--session", receipt, receipt.parent], env=env, capture_output=True, check=False)
        self.assertEqual(session.returncode, 2)
        expected = b"DEPENDENCY" if sys.version_info >= (3, 11) else b"USAGE OR PYTHON VERSION"
        self.assertEqual(session.stdout.splitlines()[0], b"UNAVAILABLE: " + expected)

    @unittest.skipIf(sys.version_info < (3, 11), "session checks need Python 3.11")
    def test_every_public_file_reaches_the_sdk_and_a_missing_one_is_left_out(self):
        names = ("ROOT-KEY.md", "entries/commissioning/15.json", "entries/commissioning/18.json",
                 "entries/commissioning/19.json", "trust/slh-dsa/witness-enrollment.json")
        seen = []

        def verify_session(wire, public):
            seen.append(public)
            return {"lines": ["checked"], "exit_code": 0}

        with tempfile.TemporaryDirectory() as tmp, \
                patch.dict(sys.modules, telos_receipt=SimpleNamespace(verify_session=verify_session)), \
                redirect_stdout(TextIOWrapper(BytesIO())):
            wire = Path(tmp) / "download"
            wire.write_bytes(b"TES-SESSION-BUNDLE/2\n")
            for name in names:
                (Path(tmp) / name).parent.mkdir(parents=True, exist_ok=True)
                (Path(tmp) / name).write_bytes(name.encode())
            self.assertEqual(session([str(wire), tmp]), 0)
            (Path(tmp) / names[-1]).unlink()
            self.assertEqual(session([str(wire), tmp]), 0)
        self.assertEqual(seen, [{n: n.encode() for n in names}, {n: n.encode() for n in names[:-1]}])
