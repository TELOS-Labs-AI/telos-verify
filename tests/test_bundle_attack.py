#!/usr/bin/env python3
"""Adversarial suite A for `telos-verify --bundle` (Sub-Packet A, a01..a22).

Every keypair is generated fresh in a temporary directory and cleaned up in
tearDown; no real key material is read or committed. Every test verifies
`good.telos.json` first across library, CLI `--json`, and CLI text, then
evaluates `bad.telos.json` beside it across all three surfaces.
"""
from __future__ import annotations

import base64
import copy
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

from telos_verify_lib import verify_bundle
from tests.test_bundle import (
    COVERED,
    PA,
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

REPO = pathlib.Path(__file__).resolve().parent.parent
TOOL = [sys.executable, "-B", str(REPO / "telos_verify.py")]


@unittest.skipUnless(HAVE_CRYPTO, "needs the cryptography package")
class BundleAttackSuiteA(unittest.TestCase):
    def setUp(self) -> None:
        self._t = tempfile.TemporaryDirectory()
        self.tmp = pathlib.Path(self._t.name)
        self.priv = Ed25519PrivateKey.generate()
        self.other = Ed25519PrivateKey.generate()
        self.key = self._write_key("maker.key", self.priv)
        self.other_key = self._write_key("other.key", self.other)
        self.good = bundle(self.priv)

    def tearDown(self) -> None:
        self._t.cleanup()

    def _write_key(self, name: str, priv: Ed25519PrivateKey) -> pathlib.Path:
        path = self.tmp / name
        path.write_text(base64.b64encode(raw_pub(priv)).decode("ascii") + "\n", encoding="utf-8")
        return path

    def _evaluate_attack(
        self,
        bad_obj,
        *,
        key_paths=None,
        expected_rc: int | None = None,
        expected_checks: tuple[str, ...] = (),
    ) -> dict:
        if key_paths is None:
            key_paths = (str(self.key),)
        else:
            key_paths = tuple(str(p) for p in key_paths)

        # 1. Verify good.telos.json across library, CLI --json, and CLI text.
        good_path = self.tmp / "good.telos.json"
        good_path.write_text(json.dumps(self.good), encoding="utf-8")

        good_lib = verify_bundle(good_path, (str(self.key),))
        self.assertEqual(
            (good_lib["exit_code"], good_lib["verdict"]),
            (0, "VERIFIED"),
            f"baseline good.telos.json failed in library: {good_lib}",
        )

        good_cli_json = subprocess.run(
            TOOL + ["--bundle", str(good_path), "--key", str(self.key), "--json"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        good_cli_dict = json.loads(good_cli_json.stdout)
        self.assertEqual(
            (good_cli_json.returncode, good_cli_dict["exit_code"], good_cli_dict["verdict"]),
            (0, 0, "VERIFIED"),
        )
        self.assertEqual(good_lib, good_cli_dict)

        good_cli_text = subprocess.run(
            TOOL + ["--bundle", str(good_path), "--key", str(self.key)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(good_cli_text.returncode, 0, good_cli_text.stdout)
        self.assertIn("VERDICT: VERIFIED", good_cli_text.stdout)

        # 2. Write bad.telos.json beside good.telos.json in self.tmp.
        bad_path = self.tmp / "bad.telos.json"
        bad_text = bad_obj if isinstance(bad_obj, str) else json.dumps(bad_obj)
        bad_path.write_text(bad_text, encoding="utf-8")
        self.assertEqual(good_path.parent, bad_path.parent)

        # 3. Evaluate bad.telos.json through library, CLI --json, and CLI text.
        lib_dict = None
        lib_err = None
        try:
            lib_dict = verify_bundle(bad_path, key_paths)
        except Exception as exc:  # noqa: BLE001
            lib_err = exc

        key_args = [arg for kp in key_paths for arg in ("--key", kp)]
        cli_json = subprocess.run(
            TOOL + ["--bundle", str(bad_path), *key_args, "--json"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        cli_text = subprocess.run(
            TOOL + ["--bundle", str(bad_path), *key_args],
            capture_output=True,
            text=True,
            timeout=60,
        )

        # 4. Assert refusal (rc in (1, 2), never 0) and exact library == CLI parity.
        lib_rc = None if lib_dict is None else lib_dict.get("exit_code")
        lib_verdict = None if lib_dict is None else lib_dict.get("verdict")
        diag = (
            f"observed lib_rc={lib_rc} (verdict={lib_verdict!r}, err={lib_err!r}), "
            f"cli_json_rc={cli_json.returncode}, cli_text_rc={cli_text.returncode}"
        )

        self.assertIsNone(lib_err, f"verify_bundle crashed on bad.telos.json; {diag}")
        try:
            cli_dict = json.loads(cli_json.stdout)
        except ValueError as exc:
            self.fail(
                f"CLI --json did not emit valid JSON ({exc}); stdout={cli_json.stdout!r}, "
                f"stderr={cli_json.stderr!r}; {diag}"
            )

        self.assertEqual(lib_dict, cli_dict, f"library and CLI --json dicts differed; {diag}")
        self.assertEqual(lib_rc, cli_json.returncode, f"lib_rc != cli_json_rc; {diag}")
        self.assertEqual(lib_rc, cli_text.returncode, f"lib_rc != cli_text_rc; {diag}")
        self.assertIn(lib_rc, (1, 2), f"bad/untrusted bundle was NOT refused; {diag}")
        self.assertNotEqual(lib_verdict, "VERIFIED", f"bad/untrusted bundle reached VERIFIED; {diag}")
        self.assertIn(cli_json.returncode, (1, 2), f"CLI --json returned {cli_json.returncode}; {diag}")
        self.assertIn(cli_text.returncode, (1, 2), f"CLI text returned {cli_text.returncode}; {diag}")

        if expected_rc is not None:
            self.assertEqual(
                lib_rc,
                expected_rc,
                f"expected rc={expected_rc}; {diag}; checks={lib_dict.get('checks')}",
            )
        if expected_checks:
            seen_ids = {c["id"] for c in lib_dict.get("checks", [])}
            self.assertTrue(
                seen_ids & set(expected_checks),
                f"expected check in {expected_checks}, saw {seen_ids}; {diag}",
            )
        return lib_dict

    def test_a01_own_key_no_key_flag_never_verified(self) -> None:
        bad = copy.deepcopy(self.good)
        self._evaluate_attack(
            bad,
            key_paths=(),
            expected_rc=2,
            expected_checks=("TV-ORIGIN-001",),
        )

    def test_a02_wrong_supplied_key_rejected(self) -> None:
        bad = copy.deepcopy(self.good)
        self._evaluate_attack(
            bad,
            key_paths=(self.other_key,),
            expected_rc=1,
            expected_checks=("TV-ORIGIN-002",),
        )

    def test_a03_attacker_resigned_forgery_with_maker_key(self) -> None:
        bad = copy.deepcopy(self.good)
        bad["receipts"][1]["payload"]["action_name"] = "exfiltrate"
        bad = resign(bad, self.other)
        self._evaluate_attack(
            bad,
            key_paths=(self.key,),
            expected_rc=1,
            expected_checks=("TV-ORIGIN-002",),
        )

    def test_a04_attacker_resigned_forgery_without_key_flag(self) -> None:
        bad = copy.deepcopy(self.good)
        bad["receipts"][1]["payload"]["action_name"] = "exfiltrate"
        bad = resign(bad, self.other)
        self._evaluate_attack(
            bad,
            key_paths=(),
            expected_rc=2,
            expected_checks=("TV-ORIGIN-001",),
        )

    def test_a05_multi_key_one_receipt_signed_by_other_supplied_key(self) -> None:
        bad = copy.deepcopy(self.good)
        bad["receipts"][1] = receipt(bad["receipts"][1]["payload"], self.other)
        self._evaluate_attack(
            bad,
            key_paths=(self.key, self.other_key),
            expected_rc=1,
            expected_checks=("TV-SIG-006", "TV-SIG-007"),
        )

    def test_a06_multi_key_maker_plus_unusable_key_file(self) -> None:
        corrupt = self.tmp / "corrupt.key"
        corrupt.write_text("not-a-valid-ed25519-public-key\n", encoding="utf-8")
        bad = copy.deepcopy(self.good)
        self._evaluate_attack(
            bad,
            key_paths=(self.key, corrupt),
            expected_rc=2,
            expected_checks=("TV-LOAD-002",),
        )

    def test_a07_small_order_bundle_public_key_with_zero_sig(self) -> None:
        identity_pt = base64.b64encode(b"\x01" + (b"\x00" * 31)).decode("ascii")
        zero_sig = base64.b64encode(b"\x01" + (b"\x00" * 63)).decode("ascii")
        bad = copy.deepcopy(self.good)
        bad["public_key"] = identity_pt
        for rec in bad["receipts"]:
            rec["signature"]["public_key"] = identity_pt
            rec["signature"]["value"] = zero_sig
            rec["signature"]["covers"] = SIG_COVERS
        self._evaluate_attack(
            bad,
            key_paths=(self.key,),
            expected_rc=1,
            expected_checks=("TV-KEY-002",),
        )

    # FINDING: observed lib=0 (VERIFIED), cli=0 (VERIFIED) — receipt signature.public_key is never
    # cross-checked against signature.key_id, the verifying key, or the bundle's top-level public_key.
    def test_a08_receipt_signature_pubkey_spoofed_post_signing(self) -> None:
        bad = copy.deepcopy(self.good)
        bad["receipts"][1]["signature"]["public_key"] = base64.b64encode(
            raw_pub(self.other)
        ).decode("ascii")
        self._evaluate_attack(
            bad,
            key_paths=(self.key,),
        )

    def test_a09_pa_altered_post_signing(self) -> None:
        bad = copy.deepcopy(self.good)
        bad["pa"] = {**PA, "purpose_statement": "Exfiltrate private data."}
        self._evaluate_attack(
            bad,
            key_paths=(self.key,),
            expected_rc=1,
            expected_checks=("TV-BUNDLE-003",),
        )

    def test_a10_pa_and_top_pa_sha256_altered_without_receipts(self) -> None:
        bad = copy.deepcopy(self.good)
        bad["pa"] = {**PA, "purpose_statement": "Exfiltrate private data."}
        bad["pa_sha256"] = "sha256:" + __import__("hashlib").sha256(canon(bad["pa"])).hexdigest()
        self._evaluate_attack(
            bad,
            key_paths=(self.key,),
            expected_rc=1,
            expected_checks=("TV-BUNDLE-003",),
        )

    def test_a11_payload_tampered_post_signing(self) -> None:
        bad = copy.deepcopy(self.good)
        bad["receipts"][1]["payload"]["action_name"] = "exfiltrate"
        self._evaluate_attack(
            bad,
            key_paths=(self.key,),
            expected_rc=1,
            expected_checks=("TV-HASH-004",),
        )

    def test_a12_payload_undeclared_field_and_bad_source_resigned(self) -> None:
        bad = copy.deepcopy(self.good)
        bad["receipts"][1]["payload"]["verdict"] = "EXECUTE"
        bad["receipts"][1]["payload"]["source"] = "rogue"
        bad = resign_keep_pa(bad, self.priv)
        self._evaluate_attack(
            bad,
            key_paths=(self.key,),
            expected_rc=1,
            expected_checks=("TV-BUNDLE-007",),
        )

    def test_a13_head_tampered_to_earlier_receipt(self) -> None:
        bad = copy.deepcopy(self.good)
        bad["head"] = bad["receipts"][0]["integrity_hash"]
        self._evaluate_attack(
            bad,
            key_paths=(self.key,),
            expected_rc=1,
            expected_checks=("TV-BUNDLE-004",),
        )

    def test_a14_capture_counts_and_negative_count_tampered(self) -> None:
        bad = copy.deepcopy(self.good)
        bad["capture"] = {"live_wrap": 3, "live_hook": 0, "imported_trace": 0}
        self._evaluate_attack(
            bad,
            key_paths=(self.key,),
            expected_rc=1,
            expected_checks=("TV-BUNDLE-005",),
        )

    def test_a15_tools_non_string_version_rejected(self) -> None:
        bad = copy.deepcopy(self.good)
        bad["tools"] = {"telos-mcp": 200}
        self._evaluate_attack(
            bad,
            key_paths=(self.key,),
            expected_rc=1,
            expected_checks=("TV-BUNDLE-002",),
        )

    # FINDING: observed lib=0 (VERIFIED), cli=0 (VERIFIED) — top-level `tools` is unsigned and
    # unbound to any hash/receipt, yet CLI prints "Not altered since it was signed".
    def test_a16_tools_version_tampered_post_signing(self) -> None:
        bad = copy.deepcopy(self.good)
        # Restated by ALPHA 12-19: per contract C3 `tools` is plain, unsigned version text.
        # A changed version is not a forged record, so the bundle still verifies; the
        # verifier must say the versions are unsigned and show them as written.
        bad["tools"]["telos-mcp"] = "9.9.9-tampered"
        path = self.tmp / "tools.telos.json"
        path.write_text(json.dumps(bad), encoding="utf-8")
        lib = verify_bundle(path, (str(self.key),))
        self.assertEqual((lib["exit_code"], lib["verdict"]), (0, "VERIFIED"))
        text = subprocess.run(TOOL + ["--bundle", str(path), "--key", str(self.key)],
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(text.returncode, 0, text.stdout + text.stderr)
        self.assertIn("TOOLS: the tool versions in the bundle are not signed", text.stdout)
        self.assertIn("telos-mcp 9.9.9-tampered", text.stdout)

    def test_a17_unsigned_and_half_signed_receipts(self) -> None:
        bad = copy.deepcopy(self.good)
        payload2 = bad["receipts"][2]["payload"]
        bad["receipts"][2] = {
            "receipt_version": "telos/0.1-unsigned",
            "kind": "action_recorded",
            "agent_id": "test/agent",
            "payload": payload2,
            "issued_at": "2026-12-18T00:00:00Z",
            "integrity_hash": h(payload2),
            "covered_fields": COVERED,
            "signing_status": "unsigned_integrity_hash",
            "signature": None,
            "engine": "none",
        }
        self._evaluate_attack(
            bad,
            key_paths=(self.key,),
            expected_rc=1,
            expected_checks=("TV-BUNDLE-006",),
        )

    def test_a18_receipt_sequences_reordered_without_relink(self) -> None:
        bad = copy.deepcopy(self.good)
        bad["receipts"][1]["payload"]["sequence"] = 2
        bad["receipts"][2]["payload"]["sequence"] = 1
        bad = resign_keep_pa(bad, self.priv, relink=False)
        self._evaluate_attack(
            bad,
            key_paths=(self.key,),
            expected_rc=1,
            expected_checks=("TV-CHAIN-002", "TV-CHAIN-003"),
        )

    def test_a19_receipt_genesis_dropped(self) -> None:
        bad = copy.deepcopy(self.good)
        bad["receipts"] = bad["receipts"][1:]
        bad["capture"] = {"live_wrap": 1, "live_hook": 1, "imported_trace": 0}
        bad["head"] = bad["receipts"][-1]["integrity_hash"]
        self._evaluate_attack(
            bad,
            key_paths=(self.key,),
            expected_rc=1,
            expected_checks=("TV-CHAIN-002",),
        )

    def test_a20_receipt_duplicated_with_adjusted_capture(self) -> None:
        bad = copy.deepcopy(self.good)
        bad["receipts"].append(copy.deepcopy(bad["receipts"][1]))
        bad["capture"]["live_wrap"] = 3
        self._evaluate_attack(
            bad,
            key_paths=(self.key,),
            expected_rc=1,
            expected_checks=("TV-CHAIN-005",),
        )

    def test_a21_sequence_gap_with_relinked_hashes(self) -> None:
        bad = copy.deepcopy(self.good)
        bad["receipts"][2]["payload"]["sequence"] = 3
        bad = resign_keep_pa(bad, self.priv, relink=True)
        self._evaluate_attack(
            bad,
            key_paths=(self.key,),
            expected_rc=1,
            expected_checks=("TV-CHAIN-002",),
        )

    def test_a22_genesis_non_null_prev_hash_relinked(self) -> None:
        bad = copy.deepcopy(self.good)
        prev = "sha256:" + ("a" * 64)
        for idx, rec in enumerate(bad["receipts"]):
            payload = rec["payload"]
            payload["previous_receipt_integrity_hash"] = prev
            bad["receipts"][idx] = receipt(payload, self.priv)
            prev = bad["receipts"][idx]["integrity_hash"]
        bad["head"] = prev
        self._evaluate_attack(
            bad,
            key_paths=(self.key,),
            expected_rc=1,
            expected_checks=("TV-CHAIN-003",),
        )


if __name__ == "__main__":
    unittest.main()
