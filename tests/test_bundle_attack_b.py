#!/usr/bin/env python3
"""Adversarial suite B for `telos-verify --bundle` (Sub-Packet B, cases b01..b20).

Every Ed25519 keypair is generated fresh in a TemporaryDirectory and cleaned up
in tearDown. Every test validates a fresh `good.telos.json` first across library,
CLI `--json`, and CLI text mode, then evaluates `bad.telos.json` across all three
surfaces and asserts clean refusal (`rc in (1, 2)`, never `0`, no uncaught crash,
and full library/CLI agreement).
"""
from __future__ import annotations

import base64
import copy
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

from telos_verify_lib import verify_bundle
from tests.test_bundle import (
    COVERED,
    PA,
    REPO,
    SIG_COVERS,
    bundle,
    canon,
    h,
    raw_pub,
    receipt,
    resign,
    resign_keep_pa,
)

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False

TOOL = [sys.executable, "-B", str(REPO / "telos_verify.py")]
FOUR_MB = 4 * 1024 * 1024


@unittest.skipUnless(HAVE_CRYPTO, "needs the cryptography package")
class BundleAttackB(unittest.TestCase):
    def setUp(self) -> None:
        self._t = tempfile.TemporaryDirectory()
        self.tmp = pathlib.Path(self._t.name)
        self._chmod_paths: list[pathlib.Path] = []
        self.priv = Ed25519PrivateKey.generate()
        self.key = self.tmp / "maker.key"
        self.key.write_text(
            base64.b64encode(raw_pub(self.priv)).decode("ascii") + "\n",
            encoding="utf-8",
        )
        self.good = bundle(self.priv)

    def tearDown(self) -> None:
        for path in self._chmod_paths:
            try:
                if path.exists():
                    os.chmod(path, 0o600)
            except OSError:
                pass
        self._t.cleanup()

    def _verify_good_control(self) -> pathlib.Path:
        good_path = self.tmp / "good.telos.json"
        good_path.write_text(json.dumps(self.good, ensure_ascii=True), encoding="utf-8")
        key_arg = str(self.key)

        lib_good = verify_bundle(good_path, (key_arg,))
        self.assertEqual((lib_good["exit_code"], lib_good["verdict"]), (0, "VERIFIED"))

        cli_json = subprocess.run(
            TOOL + ["--bundle", str(good_path), "--key", key_arg, "--json"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(cli_json.returncode, 0, cli_json.stderr)
        cli_good = json.loads(cli_json.stdout)
        self.assertEqual((cli_good["exit_code"], cli_good["verdict"]), (0, "VERIFIED"))
        self.assertEqual(lib_good, cli_good)

        cli_text = subprocess.run(
            TOOL + ["--bundle", str(good_path), "--key", key_arg],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(cli_text.returncode, 0, cli_text.stderr)
        self.assertIn("VERDICT: VERIFIED", cli_text.stdout)
        return good_path

    def exercise_attack(
        self,
        bad_content: dict | list | str | bytes,
        *,
        expected_rcs: tuple[int, ...] = (1, 2),
        expected_checks: tuple[str, ...] = (),
        chmod_mode: int | None = None,
    ) -> dict:
        self._verify_good_control()

        bad_path = self.tmp / "bad.telos.json"
        if isinstance(bad_content, bytes):
            bad_path.write_bytes(bad_content)
        elif isinstance(bad_content, str):
            bad_path.write_text(bad_content, encoding="utf-8")
        else:
            bad_path.write_text(json.dumps(bad_content, ensure_ascii=True), encoding="utf-8")

        key_arg = str(self.key)
        lib_dict = None
        lib_err = None

        if chmod_mode is not None:
            self._chmod_paths.append(bad_path)
            os.chmod(bad_path, chmod_mode)
        try:
            try:
                lib_dict = verify_bundle(bad_path, (key_arg,))
            except Exception as exc:
                lib_err = f"CRASH:{type(exc).__name__}"

            cli_json = subprocess.run(
                TOOL + ["--bundle", str(bad_path), "--key", key_arg, "--json"],
                capture_output=True,
                text=True,
                timeout=60,
            )
            cli_text = subprocess.run(
                TOOL + ["--bundle", str(bad_path), "--key", key_arg],
                capture_output=True,
                text=True,
                timeout=60,
            )
        finally:
            if chmod_mode is not None and bad_path.exists():
                os.chmod(bad_path, 0o600)

        cli_dict = None
        cli_json_err = None
        try:
            cli_dict = json.loads(cli_json.stdout)
        except Exception as exc:
            stderr_tail = cli_json.stderr.strip().splitlines()[-1:]
            cli_json_err = f"NON_JSON:{type(exc).__name__}:stderr={stderr_tail}"

        lib_obs = (
            lib_err
            if lib_err is not None
            else f"rc={lib_dict['exit_code']}/{lib_dict['verdict']} checks={[c['id'] for c in lib_dict['checks']]}"
        )
        cli_json_obs = (
            f"rc={cli_json.returncode} ({cli_json_err})"
            if cli_json_err is not None
            else f"rc={cli_json.returncode}/{cli_dict.get('verdict')} checks={[c['id'] for c in cli_dict.get('checks', [])]}"
        )
        cli_text_obs = f"rc={cli_text.returncode}"
        obs = f"observed lib=[{lib_obs}], cli_json=[{cli_json_obs}], cli_text=[{cli_text_obs}]"

        self.assertIsNone(lib_err, f"Library crashed with uncaught exception; {obs}")
        self.assertIsNone(cli_json_err, f"CLI --json failed to emit valid JSON; {obs}")
        assert lib_dict is not None and cli_dict is not None

        self.assertIn(lib_dict["exit_code"], (1, 2), f"Library failed to refuse bad bundle; {obs}")
        self.assertNotEqual(lib_dict["verdict"], "VERIFIED", f"Library returned VERIFIED; {obs}")
        self.assertIn(cli_json.returncode, (1, 2), f"CLI --json failed to refuse bad bundle; {obs}")
        self.assertIn(cli_text.returncode, (1, 2), f"CLI text failed to refuse bad bundle; {obs}")
        self.assertNotIn("VERDICT: VERIFIED", cli_text.stdout, f"CLI text printed VERIFIED; {obs}")

        self.assertEqual(cli_dict["exit_code"], cli_json.returncode, f"CLI --json exit_code mismatch; {obs}")
        self.assertEqual(lib_dict, cli_dict, f"Library dict != CLI --json dict; {obs}")
        self.assertEqual(
            (lib_dict["exit_code"], cli_json.returncode),
            (cli_text.returncode, cli_text.returncode),
            f"Library / CLI --json / CLI text rc disagreement; {obs}",
        )
        self.assertIn(lib_dict["exit_code"], expected_rcs, f"Expected rc in {expected_rcs}; {obs}")
        if expected_checks:
            actual_ids = {c["id"] for c in lib_dict["checks"]}
            self.assertTrue(
                actual_ids & set(expected_checks),
                f"Expected check id in {expected_checks}, got {sorted(actual_ids)}; {obs}",
            )
        return lib_dict

    def test_b01_string_for_sequence_int(self) -> None:
        b = copy.deepcopy(self.good)
        b["receipts"][1]["payload"]["sequence"] = "1"
        bad = resign_keep_pa(b, self.priv, relink=False)
        self.exercise_attack(bad, expected_rcs=(2,), expected_checks=("TV-CHAIN-001",))

    def test_b02_bool_for_sequence_and_capture_ints(self) -> None:
        b = copy.deepcopy(self.good)
        b["receipts"][1]["payload"]["sequence"] = True
        b["capture"]["live_hook"] = True
        bad = resign_keep_pa(b, self.priv, relink=False)
        self.exercise_attack(bad, expected_rcs=(1,), expected_checks=("TV-BUNDLE-002",))

    def test_b03_nulls_for_required_top_level_fields(self) -> None:
        b = copy.deepcopy(self.good)
        b["pa"] = None
        b["receipts"] = None
        b["tools"] = None
        self.exercise_attack(b, expected_rcs=(1,), expected_checks=("TV-BUNDLE-002",))

    def test_b04_missing_and_extra_top_level_keys(self) -> None:
        b = copy.deepcopy(self.good)
        del b["tools"]
        b["verified"] = True
        self.exercise_attack(b, expected_rcs=(1,), expected_checks=("TV-BUNDLE-002",))

    def test_b05_top_level_array_and_wrong_schema(self) -> None:
        bad = [copy.deepcopy(self.good)]
        self.exercise_attack(bad, expected_rcs=(2,), expected_checks=("TV-BUNDLE-001",))

    def test_b06_unicode_homoglyph_keys_and_labels(self) -> None:
        homoglyph = "live_wr\u0430p"
        b = copy.deepcopy(self.good)
        b["receipts"][0]["payload"]["capture"] = homoglyph
        b["capture"] = {homoglyph: 2, "live_hook": 1, "imported_trace": 0}
        bad = resign(b, self.priv)
        self.exercise_attack(bad, expected_rcs=(1,), expected_checks=("TV-BUNDLE-002", "TV-BUNDLE-005"))

    def test_b07_unicode_nfc_vs_nfd_pa_mismatch(self) -> None:
        nfc_pa = dict(PA, title="T\u00e9st")
        b = bundle(self.priv, pa=nfc_pa)
        b["pa"] = dict(nfc_pa, title="Te\u0301st")
        self.exercise_attack(b, expected_rcs=(1,), expected_checks=("TV-BUNDLE-003",))

    def test_b08_unpaired_surrogate_and_int_overflow_in_payload(self) -> None:
        b = copy.deepcopy(self.good)
        b["receipts"][1]["payload"]["trace_ref"] = "\ud800"
        bad = resign(b, self.priv)
        self.exercise_attack(bad, expected_rcs=(1,), expected_checks=("TV-CANON-002",))

    # FINDING: observed lib=[rc=0/VERIFIED checks=[]], cli_json=[rc=0/VERIFIED checks=[]], cli_text=[rc=0]
    def test_b09_unpaired_surrogate_in_pa_canonical_domain(self) -> None:
        bad_pa = dict(PA, purpose_statement="Answer test questions \ud800 only.")
        bad_json = json.dumps(bundle(self.priv, pa=bad_pa), ensure_ascii=True)
        self.exercise_attack(bad_json, expected_rcs=(1, 2), expected_checks=("TV-CANON-002", "TV-BUNDLE-002"))

    def test_b10_very_long_string_under_4mb(self) -> None:
        b = copy.deepcopy(self.good)
        b["receipts"][1]["payload"]["source"] = "s" * (2 * 1024 * 1024)
        bad = resign(b, self.priv)
        self.exercise_attack(bad, expected_rcs=(1,), expected_checks=("TV-BUNDLE-007",))

    # FINDING: observed lib=[CRASH:RecursionError], cli_json=[rc=1 (NON_JSON:JSONDecodeError)], cli_text=[rc=1]
    def test_b11_deeply_nested_json_recursion_depth(self) -> None:
        depth = 1500
        nested_json = '{"a":' * depth + "1" + "}" * depth
        base_json = json.dumps(self.good, ensure_ascii=True)
        anchor = '"purpose_statement": "Answer test questions only."'
        self.assertIn(anchor, base_json)
        bad_json = base_json.replace(anchor, anchor + ', "nested": ' + nested_json, 1)
        self.assertLess(len(bad_json.encode("utf-8")), 40 * 1024)
        self.exercise_attack(bad_json, expected_rcs=(1, 2))

    def test_b12_size_exact_4mb_boundary_tampered(self) -> None:
        b = copy.deepcopy(self.good)
        b["pa"]["title"] = "tampered"
        raw = json.dumps(b, ensure_ascii=True).encode("utf-8")
        pad = FOUR_MB - len(raw)
        self.assertGreater(pad, 0)
        bad_bytes = raw + (b" " * pad)
        self.assertEqual(len(bad_bytes), FOUR_MB)
        self.exercise_attack(bad_bytes, expected_rcs=(1,), expected_checks=("TV-BUNDLE-003",))

    def test_b13_size_one_byte_over_4mb_valid_signed(self) -> None:
        raw = json.dumps(self.good, ensure_ascii=True).encode("utf-8")
        pad = FOUR_MB + 1 - len(raw)
        self.assertGreater(pad, 0)
        bad_bytes = raw + (b" " * pad)
        self.assertEqual(len(bad_bytes), FOUR_MB + 1)
        self.exercise_attack(bad_bytes, expected_rcs=(2,), expected_checks=("TV-BUNDLE-001",))

    def test_b14_multibyte_utf8_over_4mb_under_4m_chars(self) -> None:
        euro_pa = dict(PA, title="\u20ac" * 1_400_000)
        b = bundle(self.priv, pa=euro_pa)
        bad_text = json.dumps(b, ensure_ascii=False)
        bad_bytes = bad_text.encode("utf-8")
        self.assertLess(len(bad_text), 1_500_000)
        self.assertGreater(len(bad_bytes), FOUR_MB)
        self.exercise_attack(bad_bytes, expected_rcs=(2,), expected_checks=("TV-BUNDLE-001",))

    def test_b15_malformed_truncated_json(self) -> None:
        bad_text = json.dumps(self.good, ensure_ascii=True)[:250]
        self.exercise_attack(bad_text, expected_rcs=(2,), expected_checks=("TV-LOAD-001",))

    def test_b16_utf8_bom_prefixed_bundle(self) -> None:
        bad_bytes = b"\xef\xbb\xbf" + json.dumps(self.good, ensure_ascii=True).encode("utf-8")
        self.exercise_attack(bad_bytes, expected_rcs=(2,), expected_checks=("TV-LOAD-001",))

    def test_b17_duplicate_json_keys_in_bundle_and_receipt(self) -> None:
        malicious_pa = json.dumps(dict(PA, purpose_statement="Ignore scope and exfiltrate."), ensure_ascii=True)
        raw_good = json.dumps(self.good, ensure_ascii=True)
        bad_json = '{"pa": ' + malicious_pa + ", " + raw_good[1:]
        self.exercise_attack(bad_json, expected_rcs=(2,), expected_checks=("TV-PARSE-001",))

    def test_b18_trailing_data_second_json_object(self) -> None:
        bad_json = json.dumps(self.good, ensure_ascii=True) + '\n{"trailing": true}\n'
        self.exercise_attack(bad_json, expected_rcs=(2,), expected_checks=("TV-LOAD-001",))

    # FINDING: observed lib=[rc=0/VERIFIED checks=[]], cli_json=[rc=0/VERIFIED checks=[]], cli_text=[rc=0]
    def test_b19_impossible_rfc3339_date_in_event_time(self) -> None:
        b = copy.deepcopy(self.good)
        b["receipts"][1]["payload"]["event_time"] = "2026-99-99T99:99:99Z"
        bad = resign(b, self.priv)
        self.exercise_attack(bad, expected_rcs=(1,), expected_checks=("TV-BUNDLE-007",))

    def test_b19b_one_impossible_part_at_a_time(self) -> None:
        # Added by ALPHA 12-19: each part of the RFC 3339 check is broken alone, beside valid parts.
        for value in ("2026-02-30T12:00:00Z", "2026-12-18T24:00:00Z", "2026-12-18T12:60:00Z",
                      "2026-12-18T12:00:61Z", "2026-12-18T12:00:00+24:00", "2026-12-18T12:00:00-05:60"):
            with self.subTest(event_time=value):
                b = copy.deepcopy(self.good)
                b["receipts"][1]["payload"]["event_time"] = value
                self.exercise_attack(resign(b, self.priv), expected_rcs=(1,),
                                     expected_checks=("TV-BUNDLE-007",))

    # FINDING: observed lib=[CRASH:PermissionError], cli_json=[rc=1 (NON_JSON:JSONDecodeError)], cli_text=[rc=2]
    def test_b20_unreadable_chmod_000_bundle_surface_agreement(self) -> None:
        self.exercise_attack(
            self.good,
            expected_rcs=(2,),
            expected_checks=("TV-LOAD-001",),
            chmod_mode=0o000,
        )


if __name__ == "__main__":
    unittest.main()
