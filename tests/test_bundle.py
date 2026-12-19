#!/usr/bin/env python3
"""--bundle: one telos.bundle.v1 proof bundle (shared contract C3, amendments 2-3).

Every keypair is generated fresh in a temporary directory and destroyed with
it; no key material is committed. Each invalid bundle is checked beside the
valid one it was made from, on the real CLI in a subprocess. The guarantee the
whole format exists for is tested directly: a bundle re-signed by someone else
under their own key never reaches VERIFIED.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parent.parent
TOOL = [sys.executable, "-B", str(REPO / "telos_verify.py")]
COVERED = "payload (canonical JSON, sort_keys, compact separators)"
SIG_COVERS = "integrity_hash (ASCII bytes of the sha256: string)"
INCOMPLETE_LINE = "Not altered since it was signed. Who made it: not yet confirmed."

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False


def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("utf-8")


def h(obj) -> str:
    return "sha256:" + hashlib.sha256(canon(obj)).hexdigest()


def raw_pub(priv) -> bytes:
    return priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


PA = {"id": "pa.test.bundle.v1", "version": "1.0.0", "title": "Test purpose",
      "purpose_statement": "Answer test questions only.",
      "in_scope": [{"action": "answer"}], "out_of_scope": [{"action": "send mail"}]}


def receipt(payload: dict, priv) -> dict:
    ih = h(payload)
    pub = raw_pub(priv)
    return {
        "receipt_version": "telos/0.2-ed25519", "kind": "action_recorded",
        "agent_id": "test/agent", "payload": payload, "issued_at": "2026-12-18T00:00:00Z",
        "integrity_hash": ih, "covered_fields": COVERED, "signing_status": "ed25519_signed",
        "signature": {"algorithm": "ed25519", "covers": SIG_COVERS,
                      "public_key": base64.b64encode(pub).decode("ascii"),
                      "key_id": "sha256:" + hashlib.sha256(pub).hexdigest(),
                      "value": base64.b64encode(priv.sign(ih.encode("ascii"))).decode("ascii")},
        "engine": "none",
    }


def payloads(captures, pa_sha):
    out, prev = [], None
    for seq, cap in enumerate(captures):
        p = {"action_name": "pa_bind" if seq == 0 else f"tool_{seq}",
             "action_params_hash": h({"n": seq}), "result_hash": None,
             "source": "wrap" if cap == "live_wrap" else "claude-code",
             "capture": cap, "pa_sha256": pa_sha, "sequence": seq,
             "event_time": f"2026-12-18T00:00:{seq:02d}Z",
             "previous_receipt_integrity_hash": prev}
        out.append(p)
        prev = h(p)
    return out


def bundle(priv, captures=("live_wrap", "live_wrap", "live_hook"), pa=PA) -> dict:
    pa_sha = h(pa)
    recs = [receipt(p, priv) for p in payloads(captures, pa_sha)]
    counts = {c: list(captures).count(c) for c in ("live_wrap", "live_hook", "imported_trace")}
    return {"schema": "telos.bundle.v1", "pa": pa, "pa_sha256": pa_sha,
            "public_key": base64.b64encode(raw_pub(priv)).decode("ascii"),
            "head": recs[-1]["integrity_hash"], "receipts": recs, "capture": counts,
            "tools": {"telos-mcp": "0.2.0"}}


def resign(b: dict, priv) -> dict:
    """Rebuild every hash and signature of `b` under `priv`, keeping its payloads."""
    b = copy.deepcopy(b)
    b["pa_sha256"] = h(b["pa"])
    prev = None
    for n, r in enumerate(b["receipts"]):
        p = r["payload"]
        p["pa_sha256"] = b["pa_sha256"]
        p["previous_receipt_integrity_hash"] = prev
        b["receipts"][n] = receipt(p, priv)
        prev = b["receipts"][n]["integrity_hash"]
    b["head"] = prev
    b["public_key"] = base64.b64encode(raw_pub(priv)).decode("ascii")
    return b


def ids(d, status):
    return {c["id"] for c in d["checks"] if c["status"] == status}


@unittest.skipUnless(HAVE_CRYPTO, "needs the cryptography package")
class Bundle(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.tmp = pathlib.Path(self._t.name)
        self.priv = Ed25519PrivateKey.generate()
        self.other = Ed25519PrivateKey.generate()
        self.key = self.write_key("maker.key", self.priv)
        self.other_key = self.write_key("other.key", self.other)
        self.good = bundle(self.priv)

    def tearDown(self):
        self._t.cleanup()

    def write_key(self, name, priv):
        p = self.tmp / name
        p.write_text(base64.b64encode(raw_pub(priv)).decode("ascii") + "\n")
        return p

    def write(self, obj, name="b.telos.json"):
        p = self.tmp / name
        p.write_text(obj if isinstance(obj, str) else json.dumps(obj))
        return p

    def run_json(self, b, *args):
        p = subprocess.run(TOOL + ["--bundle", str(self.write(b))] + list(args) + ["--json"],
                           capture_output=True, text=True, timeout=60)
        d = json.loads(p.stdout)
        self.assertEqual(d["exit_code"], p.returncode)
        return p.returncode, d

    def assert_good_verified(self):
        rc, d = self.run_json(self.good, "--key", str(self.key))
        self.assertEqual((rc, d["verdict"]), (0, "VERIFIED"), d["checks"])
        return d

    # --- the three origin states (amendment 2) ---------------------------------
    def test_matching_key_is_verified(self):
        d = self.assert_good_verified()
        self.assertEqual(d["checks"], [])
        self.assertEqual(d["input"]["kind"], "bundle")
        self.assertEqual(d["pa"], {"sha256": self.good["pa_sha256"][7:], "bound": True})
        self.assertEqual(d["origin"], {"state": "established",
                                       "key_fingerprint": "sha256:" + hashlib.sha256(raw_pub(self.priv)).hexdigest()})
        self.assertEqual(d["capture"], {"live_wrap": 2, "live_hook": 1, "imported_trace": 0})
        self.assertEqual(d["chain"]["length"], 3)
        self.assertEqual(d["chain"]["head"], self.good["head"])
        self.assertEqual(d["signatures"]["ed25519"], "PASS")

    def test_no_key_is_incomplete_never_verified(self):
        self.assert_good_verified()
        rc, d = self.run_json(self.good)
        self.assertEqual((rc, d["verdict"]), (2, "INCOMPLETE"))
        self.assertEqual(ids(d, "UNAVAILABLE"), {"TV-ORIGIN-001"})
        self.assertEqual(ids(d, "FAIL"), set())
        self.assertEqual(d["origin"]["state"], "not_established")

    def test_other_key_is_failed(self):
        self.assert_good_verified()
        rc, d = self.run_json(self.good, "--key", str(self.other_key))
        self.assertEqual((rc, d["verdict"]), (1, "FAILED"))
        self.assertIn("TV-ORIGIN-002", ids(d, "FAIL"))
        self.assertEqual(d["origin"]["state"], "mismatch")

    def test_resigned_forgery_never_verified(self):
        self.assert_good_verified()
        forged = copy.deepcopy(self.good)
        forged["receipts"][1]["payload"]["action_name"] = "send_mail"
        forged = resign(forged, self.other)
        rc, d = self.run_json(forged)
        self.assertEqual(rc, 2)
        self.assertEqual(ids(d, "UNAVAILABLE"), {"TV-ORIGIN-001"})
        rc, d = self.run_json(forged, "--key", str(self.key))
        self.assertEqual(rc, 1)
        self.assertIn("TV-ORIGIN-002", ids(d, "FAIL"))

    # --- tampering is caught without any key ------------------------------------
    def test_tampered_payload_fails_without_key(self):
        self.assertEqual(self.run_json(self.good)[0], 2)
        b = copy.deepcopy(self.good)
        b["receipts"][1]["payload"]["action_name"] = "send_mail"
        rc, d = self.run_json(b)
        self.assertEqual(rc, 1)
        self.assertIn("TV-HASH-004", ids(d, "FAIL"))

    def test_bad_signature_fails_without_key(self):
        self.assertEqual(self.run_json(self.good)[0], 2)
        b = copy.deepcopy(self.good)
        b["receipts"][2]["signature"]["value"] = b["receipts"][1]["signature"]["value"]
        rc, d = self.run_json(b)
        self.assertEqual(rc, 1)
        self.assertTrue(ids(d, "FAIL") & {"TV-SIG-006", "TV-SIG-007"})

    # --- bundle checks, one defect per bundle -----------------------------------
    def assert_fails(self, b, check):
        self.assert_good_verified()
        rc, d = self.run_json(b, "--key", str(self.key))
        self.assertEqual(rc, 1, d["checks"])
        self.assertIn(check, ids(d, "FAIL"))
        return d

    def test_pa_altered(self):
        b = copy.deepcopy(self.good)
        b["pa"]["purpose_statement"] = "Do anything."
        d = self.assert_fails(b, "TV-BUNDLE-003")
        self.assertFalse(d["pa"]["bound"])

    def test_receipt_names_another_pa(self):
        b = copy.deepcopy(self.good)
        b["receipts"][2]["payload"]["pa_sha256"] = h({"other": 1})
        self.assert_fails(resign_keep_pa(b, self.priv), "TV-BUNDLE-003")

    def test_head_differs(self):
        b = copy.deepcopy(self.good)
        b["head"] = b["receipts"][1]["integrity_hash"]
        self.assert_fails(b, "TV-BUNDLE-004")

    def test_capture_label_unknown(self):
        b = copy.deepcopy(self.good)
        b["receipts"][2]["payload"]["capture"] = "made_up"
        self.assert_fails(resign_keep_pa(b, self.priv), "TV-BUNDLE-005")

    def test_capture_label_unknown_with_counts_adjusted(self):
        b = copy.deepcopy(self.good)
        b["receipts"][2]["payload"]["capture"] = "made_up"
        b["capture"] = {"live_wrap": 2, "live_hook": 0, "imported_trace": 0}
        self.assert_fails(resign_keep_pa(b, self.priv), "TV-BUNDLE-005")

    def test_capture_counts_differ(self):
        b = copy.deepcopy(self.good)
        b["capture"] = {"live_wrap": 3, "live_hook": 0, "imported_trace": 0}
        self.assert_fails(b, "TV-BUNDLE-005")

    def test_unsigned_receipt(self):
        b = copy.deepcopy(self.good)
        p = b["receipts"][2]["payload"]
        b["receipts"][2] = {"receipt_version": "telos/0.1-unsigned", "kind": "action_recorded",
                            "agent_id": "test/agent", "payload": p,
                            "issued_at": "2026-12-18T00:00:00Z", "integrity_hash": h(p),
                            "covered_fields": COVERED, "signing_status": "unsigned_integrity_hash",
                            "signature": None, "engine": "none"}
        self.assert_fails(b, "TV-BUNDLE-006")

    def test_unsequenced_receipt(self):
        b = copy.deepcopy(self.good)
        for k in ("sequence", "previous_receipt_integrity_hash"):
            del b["receipts"][2]["payload"][k]
        self.assert_fails(resign_keep_pa(b, self.priv, relink=False), "TV-BUNDLE-006")

    def test_payload_form(self):
        cases = {
            "no event_time": lambda p: p.pop("event_time"),
            "bad event_time": lambda p: p.update(event_time="yesterday"),
            "bare hex params hash": lambda p: p.update(action_params_hash="a" * 64),
            "bad result hash": lambda p: p.update(result_hash="sha256:xyz"),
            "unknown source": lambda p: p.update(source="somewhere"),
            "empty action": lambda p: p.update(action_name=""),
            "undeclared member": lambda p: p.update(verdict="EXECUTE"),
        }
        for what, edit in cases.items():
            with self.subTest(what):
                b = copy.deepcopy(self.good)
                edit(b["receipts"][2]["payload"])
                self.assert_fails(resign_keep_pa(b, self.priv), "TV-BUNDLE-007")

    def test_scored_kind_refused(self):
        b = copy.deepcopy(self.good)
        b["receipts"][1]["kind"] = "action_governed"
        self.assert_fails(b, "TV-BUNDLE-007")

    def test_bind_only_bundle_verifies(self):
        self.assert_good_verified()
        one = bundle(self.priv, captures=("live_wrap",))
        rc, d = self.run_json(one, "--key", str(self.key))
        self.assertEqual((rc, d["verdict"]), (0, "VERIFIED"), d["checks"])
        self.assertEqual(d["chain"], {"length": 1, "head": one["head"], "expected_head_matched": None})
        bad = copy.deepcopy(one)
        bad["receipts"][0]["payload"]["sequence"] = 1
        bad["receipts"][0]["payload"]["action_name"] = "tool_1"  # pa_bind is sequence 0 only
        rc, d = self.run_json(resign_keep_pa(bad, self.priv, relink=False), "--key", str(self.key))
        self.assertEqual(rc, 2)
        self.assertIn("TV-BUNDLE-004", ids(d, "UNAVAILABLE"))

    def test_receipt_signed_by_another_supplied_key(self):
        self.assert_good_verified()
        b = copy.deepcopy(self.good)
        b["receipts"][2] = receipt(b["receipts"][2]["payload"], self.other)
        rc, d = self.run_json(b, "--key", str(self.key), "--key", str(self.other_key))
        self.assertEqual(rc, 1)
        self.assertTrue(ids(d, "FAIL") & {"TV-SIG-006", "TV-SIG-007"})

    def test_list_order_does_not_matter(self):
        b = copy.deepcopy(self.good)
        b["receipts"].reverse()
        rc, d = self.run_json(b, "--key", str(self.key))
        self.assertEqual((rc, d["verdict"]), (0, "VERIFIED"), d["checks"])

    def test_extra_top_level_key(self):
        b = copy.deepcopy(self.good)
        b["note"] = "trust me"
        self.assert_fails(b, "TV-BUNDLE-002")

    def test_public_key_not_32_bytes(self):
        b = copy.deepcopy(self.good)
        b["public_key"] = base64.b64encode(b"x" * 31).decode("ascii")
        self.assert_fails(b, "TV-BUNDLE-002")

    def test_empty_receipts(self):
        b = copy.deepcopy(self.good)
        b["receipts"] = []
        self.assert_fails(b, "TV-BUNDLE-002")

    def test_reordered_receipts_break_chain(self):
        b = copy.deepcopy(self.good)
        b["receipts"][1]["payload"]["sequence"], b["receipts"][2]["payload"]["sequence"] = 2, 1
        rc, d = self.run_json(resign_keep_pa(b, self.priv, relink=False), "--key", str(self.key))
        self.assertEqual(rc, 1)
        self.assertTrue(ids(d, "FAIL") & {"TV-CHAIN-002", "TV-CHAIN-003"})

    def test_unknown_schema_is_incomplete(self):
        self.assert_good_verified()
        b = copy.deepcopy(self.good)
        b["schema"] = "telos.bundle.v9"
        rc, d = self.run_json(b, "--key", str(self.key))
        self.assertEqual(rc, 2)
        self.assertIn("TV-BUNDLE-001", ids(d, "UNAVAILABLE"))

    def test_over_4mb_is_incomplete(self):
        self.assert_good_verified()
        b = copy.deepcopy(self.good)
        b["tools"]["padding"] = "x" * (4 * 1024 * 1024)
        rc, d = self.run_json(b, "--key", str(self.key))
        self.assertEqual(rc, 2)
        self.assertIn("TV-BUNDLE-001", ids(d, "UNAVAILABLE"))

    # --- surfaces agree -----------------------------------------------------------
    def test_library_matches_cli(self):
        from telos_verify_lib import verify_bundle
        path = self.write(self.good)
        for keys in ((), (str(self.key),), (str(self.other_key),)):
            args = sum((["--key", k] for k in keys), [])
            p = subprocess.run(TOOL + ["--bundle", str(path), *args, "--json"],
                               capture_output=True, text=True, timeout=60)
            self.assertEqual(verify_bundle(path, keys), json.loads(p.stdout))

    def test_text_report_says_who_made_it_not_confirmed(self):
        p = subprocess.run(TOOL + ["--bundle", str(self.write(self.good))],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 2)
        self.assertIn(INCOMPLETE_LINE, p.stdout)
        b = copy.deepcopy(self.good)
        b["receipts"][1]["payload"]["action_name"] = "send_mail"
        p = subprocess.run(TOOL + ["--bundle", str(self.write(b))],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 1)
        self.assertNotIn(INCOMPLETE_LINE, p.stdout)
        # INCOMPLETE for a second reason (no head) must not read as "not altered".
        one = bundle(self.priv, captures=("live_wrap",))
        one["receipts"][0]["payload"]["sequence"] = 1
        one["receipts"][0]["payload"]["action_name"] = "tool_1"  # pa_bind is sequence 0 only
        p = subprocess.run(TOOL + ["--bundle", str(self.write(resign_keep_pa(one, self.priv, relink=False)))],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 2)
        self.assertIn("TV-BUNDLE-004", p.stdout)
        self.assertNotIn(INCOMPLETE_LINE, p.stdout)

    def test_new_ids_are_registered(self):
        out = subprocess.run(TOOL + ["--list-checks"], capture_output=True, text=True).stdout
        listed = {line.split()[1] for line in out.splitlines() if line.startswith("CHECK ")}
        want = {f"TV-BUNDLE-00{n}" for n in range(1, 8)} | {"TV-ORIGIN-001", "TV-ORIGIN-002"}
        self.assertLessEqual(want, listed)


def resign_keep_pa(b: dict, priv, relink=True) -> dict:
    """Re-sign each receipt over its (edited) payload, keeping the edit to pa_sha256."""
    b = copy.deepcopy(b)
    prev = None
    for n, r in enumerate(b["receipts"]):
        p = r["payload"]
        if relink and "sequence" in p:
            p["previous_receipt_integrity_hash"] = prev
        b["receipts"][n] = receipt(p, priv)
        prev = b["receipts"][n]["integrity_hash"]
    b["head"] = prev
    return b


if __name__ == "__main__":
    unittest.main()
