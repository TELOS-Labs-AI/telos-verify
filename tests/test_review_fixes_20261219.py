#!/usr/bin/env python3
"""Regression rows for the 2026-12-19 cross-family reviews of --json and --bundle.

One row per demonstrated finding, each beside the valid control it was made
from. Keys are generated fresh in a temporary directory; nothing real is read.
"""
from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from test_bundle import HAVE_CRYPTO, TOOL, bundle, ids, raw_pub, resign  # noqa: E402

if HAVE_CRYPTO:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    import test_s3_conformance as s3

from telos_verify_lib import bundle as bundle_mod  # noqa: E402
from telos_verify_lib import cli  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parent.parent
VALID = REPO / "vectors" / "valid"
TAMPERED = REPO / "vectors" / "tampered"


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def run(*args):
    p = subprocess.run(TOOL + [str(a) for a in args], capture_output=True, text=True, timeout=60)
    return p.returncode, p.stdout, p.stderr


def run_json(*args):
    rc, out, err = run(*args, "--json")
    try:
        d = json.loads(out)
    except json.JSONDecodeError as e:
        raise AssertionError(f"not one JSON document (rc {rc}): {out!r} {err[-400:]!r}") from e
    assert d["exit_code"] == rc, (d["exit_code"], rc)
    return rc, d


def in_process(argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = cli.main(["telos_verify.py"] + [str(a) for a in argv])
    return rc, out.getvalue()


class Tmp(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.tmp = pathlib.Path(self._t.name)

    def tearDown(self):
        self._t.cleanup()


# ---------------------------------------------------------------- json review
class DigestIsOfTheBytesVerified(Tmp):
    """H1: the A3 digest names the bytes that were verified, never a later read."""

    def test_swap_at_report_time_keeps_verified_digest(self):
        good = VALID / "004_harmbench.json"
        bad = TAMPERED / good.name
        self.assertTrue(bad.is_file())
        target = self.tmp / good.name
        shutil.copy(good, target)
        orig = cli.print_json

        def swap_then_print(*a, **k):
            shutil.copy(bad, target)
            return orig(*a, **k)

        rc0, out0 = in_process([target, "--json"])  # control: no swap
        self.assertEqual((rc0, json.loads(out0)["input"]["sha256"]), (0, sha(good.read_bytes())))
        shutil.copy(good, target)
        with mock.patch.object(cli, "print_json", swap_then_print):
            rc, out = in_process([target, "--json"])
        d = json.loads(out)
        self.assertEqual((rc, d["verdict"]), (0, "VERIFIED"))
        self.assertEqual(d["input"]["sha256"], sha(good.read_bytes()))
        self.assertNotEqual(d["input"]["sha256"], sha(bad.read_bytes()))


class CaptureAndUnreadable(Tmp):
    """H2: --json never changes the exit code or crashes on odd input."""

    def receipt(self, capture):
        p = {"action_name": "read_file", "capture": capture}
        return {"receipt_version": "telos/0.1-unsigned", "kind": "action_recorded",
                "agent_id": "t", "payload": p, "issued_at": "2026-12-18T00:00:00Z",
                "integrity_hash": "sha256:" + sha(json.dumps(p, sort_keys=True,
                                                             separators=(",", ":")).encode()),
                "covered_fields": "payload (canonical JSON, sort_keys, compact separators)",
                "signing_status": "unsigned_integrity_hash", "signature": None, "engine": "none"}

    def test_unhashable_capture_beside_valid(self):
        for cap in ("live_wrap", [], {}):
            with self.subTest(capture=cap):
                f = self.tmp / "r.json"
                f.write_text(json.dumps(self.receipt(cap)))
                text_rc = run(f)[0]
                rc, d = run_json(f)
                self.assertEqual(rc, text_rc)
                want = 1 if cap == "live_wrap" else 0
                self.assertEqual(d["capture"]["live_wrap"], want)
                self.assertEqual(sum(d["capture"].values()), want)

    def test_unreadable_directory_entry(self):
        shutil.copytree(VALID, self.tmp / "d")
        self.assertEqual(run_json(self.tmp / "d")[0], 0)
        (self.tmp / "d" / "zz_unreadable.json").mkdir()
        text_rc = run(self.tmp / "d")[0]
        rc, d = run_json(self.tmp / "d")
        self.assertEqual((text_rc, rc), (2, 2))
        self.assertIn("TV-LOAD-001", ids(d, "UNAVAILABLE"))
        self.assertIsNone(d["input"]["sha256"])


class DirectoryDigestIsContentOnly(Tmp):
    """M2: renaming a receipt keeps the directory digest; changing bytes does not."""

    def test_rename_and_content(self):
        d = self.tmp / "d"
        shutil.copytree(VALID, d)
        base = run_json(d)[1]["input"]["sha256"]
        f = sorted(d.glob("*.json"))[0]
        f.rename(d / ("renamed_" + f.name))
        self.assertEqual(run_json(d)[1]["input"]["sha256"], base)
        g = sorted(d.glob("*.json"))[0]
        g.write_bytes(g.read_bytes() + b"\n")
        self.assertNotEqual(run_json(d)[1]["input"]["sha256"], base)


@unittest.skipUnless(HAVE_CRYPTO, "needs the cryptography package")
class SignatureOutcome(Tmp):
    """M1: a signature that verified is PASS even when an unrelated check failed."""

    def test_valid_signature_with_bad_issued_at(self):
        k = s3.Key()
        kf = self.tmp / "k.pub.b64"
        kf.write_text(k.pub + "\n")
        good = self.tmp / "good.json"
        good.write_text(json.dumps(s3.signed(k)))
        rc, d = run_json(good, "--key", kf)
        self.assertEqual((rc, d["signatures"]["ed25519"]), (0, "PASS"))
        bad = self.tmp / "bad.json"
        bad.write_text(json.dumps(s3.signed(k, issued_at="not-a-time")))
        rc, d = run_json(bad, "--key", kf)
        self.assertEqual(rc, 1)
        self.assertEqual(d["signatures"]["ed25519"], "PASS")

    def test_anchored_altered_signature_is_fail(self):
        root, dep, c, rcpts, certs, reg = s3.anchored_world()
        rf = self.tmp / "root.pub.b64"
        rf.write_text(root.pub + "\n")
        good = self.tmp / "b.json"
        good.write_text(json.dumps(s3.bundle(root, rcpts, certs, reg)))
        rc, d = run_json(good, "--root-key", rf)
        self.assertEqual((rc, d["signatures"]["ed25519"]), (0, "PASS"))
        rcpts = copy.deepcopy(rcpts)
        rcpts[1]["signature"]["value"] = s3.Key().sign(rcpts[1]["integrity_hash"].encode())
        bad = self.tmp / "b2.json"
        bad.write_text(json.dumps(s3.bundle(root, rcpts, certs, reg)))
        rc, d = run_json(bad, "--root-key", rf)
        self.assertEqual(rc, 1)
        self.assertEqual(d["signatures"]["ed25519"], "FAIL")


@unittest.skipUnless(HAVE_CRYPTO, "needs the cryptography package")
class OriginInPathMode(Tmp):
    """H3: JSON keeps self-rooted apart from anchored to a root the caller supplied."""

    def test_self_rooted_vs_supplied_root(self):
        root, dep, c, rcpts, certs, reg = s3.anchored_world()
        f = self.tmp / "b.json"
        f.write_text(json.dumps(s3.bundle(root, rcpts, certs, reg)))
        rf = self.tmp / "root.pub.b64"
        rf.write_text(root.pub + "\n")
        rc1, d1 = run_json(f)
        rc2, d2 = run_json(f, "--root-key", rf)
        self.assertEqual((rc1, rc2), (0, 0))  # text exit semantics unchanged
        self.assertEqual(d1["origin"], {"state": "not_established", "key_fingerprint": root.kid})
        self.assertEqual(d2["origin"], {"state": "established", "key_fingerprint": root.kid})

    def test_plain_unsigned_has_no_origin_claim(self):
        rc, d = run_json(VALID)
        self.assertEqual(rc, 0)
        self.assertEqual(d["origin"], {"state": "not_established", "key_fingerprint": None})


# -------------------------------------------------------------- bundle review
@unittest.skipUnless(HAVE_CRYPTO, "needs the cryptography package")
class BundleCase(Tmp):
    def setUp(self):
        super().setUp()
        self.priv = Ed25519PrivateKey.generate()
        self.key = self.tmp / "maker.key"
        import base64
        self.key.write_text(base64.b64encode(raw_pub(self.priv)).decode() + "\n")
        self.good = bundle(self.priv)

    def put(self, b, name="b.telos.json"):
        p = self.tmp / name
        p.write_text(b if isinstance(b, str) else json.dumps(b))
        return p

    def check(self, b, *args):
        return run_json("--bundle", self.put(b), "--key", self.key, *args)

    def assert_good(self, *args):
        rc, d = self.check(self.good, *args)
        self.assertEqual((rc, d["verdict"]), (0, "VERIFIED"), d["checks"])
        return d


class BundleC2Rules(BundleCase):
    """HIGH 1: sequence 0 is the pa_bind with a live capture; 0.2 only; engine none."""

    def mutate_payload(self, n, **over):
        b = copy.deepcopy(self.good)
        b["receipts"][n]["payload"].update(over)
        caps = [r["payload"]["capture"] for r in b["receipts"]]
        b["capture"] = {c: caps.count(c) for c in ("live_wrap", "live_hook", "imported_trace")}
        return resign(b, self.priv)

    def test_sequence_zero_must_be_pa_bind(self):
        self.assert_good()
        rc, d = self.check(self.mutate_payload(0, action_name="read"))
        self.assertEqual(rc, 1)
        self.assertIn("TV-BUNDLE-007", ids(d, "FAIL"))

    def test_sequence_zero_reversed_list_still_checked(self):
        b = self.mutate_payload(0, action_name="read")
        b["receipts"].reverse()
        rc, d = self.check(b)
        self.assertEqual(rc, 1)
        self.assertIn("TV-BUNDLE-007", ids(d, "FAIL"))

    def test_pa_bind_only_at_sequence_zero(self):
        rc, d = self.check(self.mutate_payload(1, action_name="pa_bind"))
        self.assertEqual(rc, 1)
        self.assertIn("TV-BUNDLE-007", ids(d, "FAIL"))

    def test_sequence_zero_capture_is_live(self):
        rc, d = self.check(self.mutate_payload(0, capture="imported_trace"))
        self.assertEqual(rc, 1)
        self.assertIn("TV-BUNDLE-007", ids(d, "FAIL"))

    def test_engine_and_version(self):
        self.assert_good()
        for field, value in (("engine", "other"), ("receipt_version", "telos/0.3-ed25519")):
            with self.subTest(field=field):
                b = copy.deepcopy(self.good)
                b["receipts"][1][field] = value
                rc, d = self.check(b)
                self.assertEqual(rc, 1)
                self.assertIn("TV-BUNDLE-007", ids(d, "FAIL"))

    def test_capture_list_or_object_is_a_fail_not_a_crash(self):
        for cap in ([], {}):
            with self.subTest(capture=cap):
                rc, d = self.check(self.mutate_payload(1, capture=cap))
                self.assertEqual(rc, 1)
                self.assertIn("TV-BUNDLE-005", ids(d, "FAIL"))


class BundleCallerConstraints(BundleCase):
    """HIGH 2: options a bundle run cannot honour are refused, and head pins apply."""

    def test_expected_head_applies(self):
        d = self.assert_good("--expected-head", self.good["head"])
        self.assertIs(d["chain"]["expected_head_matched"], True)
        rc, d = self.check(self.good, "--expected-head", "sha256:" + "0" * 64)
        self.assertEqual(rc, 1)
        self.assertIn("TV-HEAD-001", ids(d, "FAIL"))
        self.assertIs(d["chain"]["expected_head_matched"], False)

    def test_missing_expected_head_file(self):
        rc, d = self.check(self.good, "--expected-head-file", self.tmp / "nope")
        self.assertEqual(rc, 2)
        self.assertIn("TV-LOAD-001", ids(d, "UNAVAILABLE"))

    def test_trust_options_and_list_checks_refused(self):
        p = self.put(self.good)
        self.assertEqual(run("--bundle", p, "--key", self.key)[0], 0)
        for extra in (["--root-key", self.key], ["--trust-dir", self.tmp], ["--list-checks"]):
            with self.subTest(extra=extra[0]):
                rc, out, err = run("--bundle", p, "--key", self.key, *extra)
                self.assertEqual(rc, 2)
                self.assertEqual(out, "")
                self.assertIn("not both", err)
        rc, out, err = run(VALID, "--list-checks")
        self.assertEqual((rc, out), (2, ""))


class BundleReadsOnce(BundleCase):
    """HIGH 3: one bounded read; the digest is of those bytes; a refused input is not hashed."""

    def opens_of(self, target, argv):
        seen = []

        def hook(event, args):
            if event == "open" and args and str(args[0]) == str(target):
                seen.append(event)
        sys.addaudithook(hook)
        try:
            rc, out = in_process(argv)
        finally:
            target = None  # the hook stays installed; stop it counting
        return rc, out, len(seen)

    def padded(self, size):
        text = json.dumps(self.good)
        return text + " " * (size - len(text.encode()))

    def test_at_and_over_the_limit(self):
        limit = bundle_mod.MAX_BYTES
        at = self.put(self.padded(limit), "at.telos.json")
        rc, out, opens = self.opens_of(at, ["--bundle", at, "--key", self.key, "--json"])
        d = json.loads(out)
        self.assertEqual((rc, opens), (0, 1))
        self.assertEqual(d["input"]["sha256"], sha(at.read_bytes()))
        over = self.put(self.padded(limit + 1), "over.telos.json")
        rc, out, opens = self.opens_of(over, ["--bundle", over, "--key", self.key, "--json"])
        d = json.loads(out)
        self.assertEqual((rc, opens), (2, 1))
        self.assertIn("TV-BUNDLE-001", ids(d, "UNAVAILABLE"))
        self.assertIsNone(d["input"]["sha256"])

    def test_swap_between_check_and_report(self):
        p = self.put(self.good)
        want = sha(p.read_bytes())
        orig = bundle_mod.bundle_dict

        def swap(*a, **k):
            p.write_text("{}")
            return orig(*a, **k)

        with mock.patch.object(bundle_mod, "bundle_dict", swap):
            rc, out = in_process(["--bundle", p, "--key", self.key, "--json"])
        d = json.loads(out)
        self.assertEqual((rc, d["verdict"]), (0, "VERIFIED"))
        self.assertEqual(d["input"]["sha256"], want)
        p.write_text(json.dumps(self.good))
        with mock.patch.object(bundle_mod, "bundle_dict", swap):
            d = bundle_mod.verify_bundle(p, [self.key])
        self.assertEqual(d["input"]["sha256"], want)



# ------------------------------------------------- round 2 (Codex REVISE at 3dd95db)
class EmptyOptionValues(BundleCase):
    """An option given with an empty value is refused, never read as absent."""

    def test_empty_values_refused(self):
        p = self.put(self.good)
        self.assertEqual(run("--bundle", p, "--key", self.key)[0], 0)
        for opt in ("--root-key=", "--trust-dir=", "--expected-head-file=", "--expected-head=", "--key="):
            for argv in (["--bundle", p, "--key", self.key, opt], [VALID, opt]):
                with self.subTest(opt=opt, mode=argv[0]):
                    rc, out, err = run(*argv)
                    self.assertEqual((rc, out), (2, ""))
                    self.assertIn("empty", err)


class PinOnEarlyRefusal(BundleCase):
    """A supplied head pin is reported even when the bundle is refused before its chain."""

    def test_missing_and_oversized_bundle_with_pin(self):
        pin = self.good["head"]
        self.assert_good("--expected-head", pin)
        over = self.put("{" + " " * bundle_mod.MAX_BYTES + "}", "over.telos.json")
        for target in (self.tmp / "absent.telos.json", over):
            with self.subTest(target=target.name):
                rc, d = run_json("--bundle", target, "--key", self.key, "--expected-head", pin)
                self.assertEqual(rc, 2)
                self.assertIn("TV-HEAD-002", ids(d, "UNAVAILABLE"))


class SessionListChecks(Tmp):
    def test_session_with_list_checks_refused(self):
        f = self.tmp / "s.bin"
        f.write_bytes(b"TES-SESSION-BUNDLE/2\n")
        for argv in (["--session", f, VALID, "--list-checks"], ["--list-checks", "--session", f, VALID]):
            with self.subTest(argv=argv[0]):
                rc, out, _ = run(*argv)
                self.assertEqual((rc, out), (2, ""))


class PhysicalReadBound(BundleCase):
    """The 4 MB cap holds at the file descriptor, not only in the requested read size."""

    def test_underlying_bytes_read(self):
        import os
        size = bundle_mod.MAX_BYTES + 100_000
        with tempfile.TemporaryFile() as wire:
            wire.write(b"{" + b" " * (size - 2) + b"}")
            wire.seek(0)

            def open_dup(self_path, *a, **k):
                return os.fdopen(os.dup(wire.fileno()), *a, **k)

            with mock.patch.object(pathlib.Path, "open", open_dup):
                r = bundle_mod.Result()
                b = bundle_mod.check_bundle(pathlib.Path("x.telos.json"), [], r)
            self.assertEqual(r.state, 2)
            self.assertIn("TV-BUNDLE-001", " ".join(r.lines))
            self.assertLessEqual(wire.tell(), bundle_mod.MAX_BYTES + 1)
            self.assertEqual(r.digests, {})


@unittest.skipUnless(HAVE_CRYPTO, "needs the cryptography package")
class AnchoredSignatureKept(Tmp):
    def test_valid_signatures_then_issuance_fails(self):
        root, dep, c, rcpts, certs, reg = s3.anchored_world()
        rf = self.tmp / "root.pub.b64"
        rf.write_text(root.pub + "\n")
        good = self.tmp / "b.json"
        good.write_text(json.dumps(s3.bundle(root, rcpts, certs, reg)))
        self.assertEqual(run_json(good, "--root-key", rf)[0], 0)
        bad = self.tmp / "b2.json"
        bad.write_text(json.dumps(s3.bundle(root, rcpts, certs, [])))
        rc, d = run_json(bad, "--root-key", rf)
        self.assertEqual(rc, 1)
        self.assertIn("TV-TRUST-004", ids(d, "FAIL"))
        self.assertEqual(d["signatures"]["ed25519"], "PASS")
        self.assertEqual(d["origin"]["state"], "not_established")

    def test_fingerprint_only_for_exactly_one_supplied_key(self):
        k = s3.Key()
        kf = self.tmp / "k.pub.b64"
        kf.write_text(k.pub + "\n")
        f = self.tmp / "r.json"
        f.write_text(json.dumps(s3.signed(k)))
        self.assertEqual(run_json(f, "--key", kf)[1]["origin"]["key_fingerprint"], k.kid)
        rc, d = run_json(f, "--key", kf, "--key", self.tmp / "missing.pub")
        self.assertEqual(rc, 2)
        self.assertIsNone(d["origin"]["key_fingerprint"])


class RepeatedEmptyOptions(BundleCase):
    """A scalar option given twice keeps only its last value; an empty one must still be refused."""

    def test_empty_then_nonempty_and_reverse(self):
        p = self.put(self.good)
        pin = self.good["head"]
        hf = self.tmp / "head.txt"
        hf.write_text(pin + "\n")
        rk = self.key
        cases = [
            (["--bundle", p, "--key", self.key], "--expected-head", pin),
            (["--bundle", p, "--key", self.key], "--expected-head-file", hf),
            (["--key", self.key], "--bundle", p),
            ([VALID], "--expected-head", "sha256:" + "0" * 64),
            ([VALID], "--root-key", rk),
            ([VALID], "--trust-dir", self.tmp),
        ]
        self.assertEqual(run("--bundle", p, "--key", self.key, "--expected-head", pin)[0], 0)
        for base, opt, val in cases:
            for spelling in ([opt + "="], [opt, ""]):
                for order in ("empty-first", "empty-last"):
                    seq = spelling + [opt, val] if order == "empty-first" else [opt, val] + spelling
                    for fmt in ([], ["--json"]):
                        with self.subTest(opt=opt, spelling=len(spelling), order=order, json=bool(fmt)):
                            rc, out, err = run(*base, *seq, *fmt)
                            self.assertEqual((rc, out), (2, ""))
                            self.assertIn("empty", err)


class BundlePinOrder(BundleCase):
    def test_head_pin_reported_before_origin(self):
        rc, out, _ = run("--bundle", self.put(self.good), "--key", self.key,
                         "--expected-head", self.good["head"])
        self.assertEqual(rc, 0)
        lines = out.splitlines()
        pin = next(i for i, l in enumerate(lines) if "HEAD" in l and "PIN" in l.upper())
        origin = next(i for i, l in enumerate(lines) if "ORIGIN" in l)
        self.assertLess(pin, origin)


if __name__ == "__main__":
    unittest.main()
