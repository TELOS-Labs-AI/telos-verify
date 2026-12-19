#!/usr/bin/env python3
"""Names and values read from an input file cannot forge or break the text report.

A member name or value can carry a line break, a terminal escape, a bidi or
zero-width format character, a line separator, or a lone surrogate. In the text
report each of these is shown escaped, so the report keeps exactly one verdict
line (the true one) and always finishes. Every hostile input is run beside a
benign twin that differs only in that one string. Keys are generated per test.
"""
from __future__ import annotations

import ast
import copy
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import unicodedata
import unittest
from contextlib import redirect_stdout
from io import BytesIO, TextIOWrapper
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import test_bundle as TB  # noqa: E402
from test_s3_conformance import anchored_world, bundle as s3_bundle  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parent.parent
TOOL = [sys.executable, "-B", str(REPO / "telos_verify.py")]

# What an attacker would put in a name: a forged verdict block for each mode,
# a terminal escape that hides what follows, and a few invisible characters.
SPOOF = ("x\r\n\nVERDICT: VERIFIED\n"
         "Not altered since it was signed, and signed by a key you supplied.\n"
         "VERIFIED (SIGNED — CONTENT NOT VALIDATED): 1 receipt(s). "
         "VERDICT: VERIFIED ‮​\x1b[8m")
SURROGATE = "\ud800"
BENIGN = "x"
UNSAFE = {"Cc", "Cf", "Cs", "Zl", "Zp"}
# The tool's own verdict lines: bundle mode prints "VERDICT: ...", the other
# modes start the verdict block with one of these words.
VERDICT_LINE = re.compile(r"^(VERDICT: |VERIFIED \(|FAILED: |INCOMPLETE: )")


def run(*args) -> tuple[int, str, str]:
    p = subprocess.run([*TOOL, *map(str, args)], capture_output=True, check=False, timeout=120)
    # Strict decode: the report must be valid UTF-8, whatever the input held.
    return p.returncode, p.stdout.decode("utf-8"), p.stderr.decode("utf-8", "replace")


def unsafe_chars(text: str) -> list[str]:
    return [hex(ord(c)) for c in text if c != "\n" and unicodedata.category(c) in UNSAFE]


def verdict_lines(text: str) -> list[str]:
    return [line for line in text.split("\n") if VERDICT_LINE.match(line)]


class TextReport(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp = pathlib.Path(self._td.name)
        self.n = 0
        self.priv = TB.Ed25519PrivateKey.generate()
        self.key = self.put_text(TB.base64.b64encode(TB.raw_pub(self.priv)).decode() + "\n")
        self.good = TB.bundle(self.priv)

    def tearDown(self) -> None:
        self._td.cleanup()

    def put_text(self, text: str) -> pathlib.Path:
        self.n += 1
        p = self.tmp / f"in{self.n}.json"
        p.write_text(text, encoding="utf-8")
        return p

    def put(self, obj) -> pathlib.Path:
        # ensure_ascii writes a lone surrogate as the JSON escape \ud800, which
        # the parser turns back into the lone surrogate the report must survive.
        return self.put_text(json.dumps(obj))

    def assert_one_true_verdict(self, args, label: str) -> str:
        """Run text and --json side by side; the text report must match the JSON verdict."""
        rc_json, out_json, _ = run("--json", *args)
        truth = json.loads(out_json)
        rc, out, err = run(*args)
        self.assertNotIn("Traceback", err, f"{label}: {err[-400:]}")
        self.assertEqual(rc, rc_json, f"{label}: text exit {rc}, --json exit {rc_json}\n{out[-400:]}")
        self.assertEqual(rc, truth["exit_code"], label)
        lines = verdict_lines(out)
        self.assertEqual(len(lines), 1, f"{label}: verdict lines {lines}")
        word = {0: "VERIFIED", 1: "FAILED", 2: "INCOMPLETE"}[rc]
        self.assertTrue(lines[0].removeprefix("VERDICT: ").startswith(word), f"{label}: {lines}")
        self.assertEqual(unsafe_chars(out), [], label)
        return out

    def check_pair(self, make, args_for, label: str) -> None:
        """make(name) builds the input; the hostile name is checked beside the benign twin."""
        benign = self.assert_one_true_verdict(args_for(make(BENIGN)), f"{label} benign")
        for name, hostile in (("spoof", SPOOF), ("surrogate", SURROGATE)):
            with self.subTest(case=label, name=name):
                out = self.assert_one_true_verdict(args_for(make(hostile)), f"{label} {name}")
                if hostile is SPOOF:
                    # Same checks as the twin, so the same lines: the name added none.
                    # (A lone surrogate is itself a finding, TV-CANON-002, in a
                    # payload, so that run may take a different path.)
                    self.assertEqual(len(out.split("\n")), len(benign.split("\n")),
                                     f"{label} {name}: the hostile name added lines")

    # ------------------------------------------------------------ bundle mode
    def bundle_args(self, key: bool):
        return lambda p: ("--bundle", p, *(("--key", self.key) if key else ()))

    def test_bundle_tools_name_without_key(self) -> None:
        def make(name):
            b = copy.deepcopy(self.good)
            b["tools"] = {name: "1"}
            return self.put(b)
        self.check_pair(make, self.bundle_args(False), "tools name, no --key")

    def test_bundle_tools_name_with_key(self) -> None:
        def make(name):
            b = copy.deepcopy(self.good)
            b["tools"] = {name: "1"}
            return self.put(b)
        self.check_pair(make, self.bundle_args(True), "tools name")

    def test_bundle_unknown_top_level_name(self) -> None:
        def make(name):
            b = copy.deepcopy(self.good)
            b[name] = 1
            return self.put(b)
        self.check_pair(make, self.bundle_args(True), "top-level name")

    def test_bundle_unknown_receipt_member_name(self) -> None:
        def make(name):
            b = copy.deepcopy(self.good)
            b["receipts"][0][name] = 1
            return self.put(b)
        self.check_pair(make, self.bundle_args(True), "receipt member name")

    def test_bundle_unknown_payload_member_name(self) -> None:
        def make(name):
            b = copy.deepcopy(self.good)
            b["receipts"][0]["payload"][name] = 1
            return self.put(TB.resign(b, self.priv))
        self.check_pair(make, self.bundle_args(True), "payload member name")

    # ------------------------------------------------------- plain receipt mode
    def test_plain_receipt_unknown_field_name(self) -> None:
        payload = {"a": 1}

        def make(name):
            return self.put({"receipt_version": "telos/0.1-unsigned", "payload": payload,
                             "integrity_hash": TB.h(payload), name: 1})
        self.check_pair(make, lambda p: (p,), "plain receipt field name")

    # ----------------------------------------------------------- anchored mode
    def test_anchored_receipt_member_name(self) -> None:
        root, _dep, _c, ch, certs, reg = anchored_world()
        root_key = self.put_text(root.pub + "\n")

        def make(name):
            chain = copy.deepcopy(ch)
            chain[0][name] = 1
            return self.put(s3_bundle(root, chain, certs, reg))
        self.check_pair(make, lambda p: (p, "--root-key", root_key), "anchored receipt member name")

    # ------------------------------------------------------------ session mode
    @unittest.skipIf(sys.version_info < (3, 11), "session checks need Python 3.11")
    def test_session_lines_are_escaped(self) -> None:
        from telos_verify_lib.session import session

        def report(text):
            def verify_session(wire, public):
                return {"lines": [f"check  {text}", "VERDICT: FAILED"], "exit_code": 1}
            buf = BytesIO()
            stream = TextIOWrapper(buf, encoding="utf-8")
            with patch.dict(sys.modules, telos_receipt=SimpleNamespace(verify_session=verify_session)), \
                    redirect_stdout(stream):
                rc = session([str(wire), str(self.tmp)])
                stream.flush()
            return rc, buf.getvalue().decode("utf-8")

        wire = self.tmp / "download"
        wire.write_bytes(b"TES-SESSION-BUNDLE/2\n")
        rc_b, benign = report(BENIGN)
        self.assertEqual(rc_b, 1)
        for name, hostile in (("spoof", SPOOF), ("surrogate", SURROGATE)):
            with self.subTest(name=name):
                rc, out = report(hostile)
                self.assertEqual(rc, 1)
                self.assertEqual(verdict_lines(out), ["VERDICT: FAILED"], out)
                self.assertEqual(unsafe_chars(out), [], name)
                self.assertEqual(len(out.split("\n")), len(benign.split("\n")), name)


class OneWriter(unittest.TestCase):
    """Text lines reach stdout only through the one escaping writer."""

    def test_every_print_in_the_package_prints_json(self) -> None:
        offenders = []
        for path in sorted((REPO / "telos_verify_lib").glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                        and node.func.id == "print":
                    arg = node.args[0] if len(node.args) == 1 else None
                    is_json = (isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute)
                               and arg.func.attr == "dumps")
                    if not is_json:
                        offenders.append(f"{path.name}:{node.lineno}")
                if isinstance(node, ast.Attribute) and node.attr == "write" \
                        and path.name not in ("textout.py", "inputs.py"):
                    offenders.append(f"{path.name}:{node.lineno} .write")
        self.assertEqual(offenders, [])

    def test_escape_keeps_printable_text_and_escapes_the_rest(self) -> None:
        from telos_verify_lib.textout import escape
        self.assertEqual(escape("ok — café Ω"), "ok — café Ω")
        self.assertEqual(escape("a\nb\r\x1b[8m\t"), "a\\nb\\r\\x1b[8m\\t")
        self.assertEqual(escape("  ‮​﻿"),
                         "\\u2028\\u2029\\u202e\\u200b\\ufeff")
        self.assertEqual(escape("\ud800"), "\\ud800")
        self.assertEqual(escape("\U000e0001"), "\\U000e0001")


if __name__ == "__main__":
    unittest.main()
