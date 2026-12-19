"""--json: the run as one telos.verify.result.v1 object (shared contract A3).

Built only from what the run recorded in Result. `checks` lists every check
that reported FAIL or UNAVAILABLE (INCOMPLETE); the tool does not track passes
per check, so an empty list means no check reported a problem, and the verdict
field, not the list, carries the result.
"""
from __future__ import annotations

import hashlib
import json
import re

from .common import FAILED, INCOMPLETE, VERIFIED
from .result import Result

SCHEMA = "telos.verify.result.v1"
VERDICTS = {VERIFIED: "VERIFIED", FAILED: "FAILED", INCOMPLETE: "INCOMPLETE"}
LINE = re.compile(r"^(FAIL|INCOMPLETE) \[([A-Z0-9-]+)\] (.*)$", re.S)
CAPTURES = ("live_wrap", "live_hook", "imported_trace")
# A failed signature check: Ed25519 itself, or the certified-key check in anchored mode.
SIG_FAIL = ("TV-SIG-", "TV-TRUST-003")


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def describe_input(kind: str, paths: list, r: Result) -> dict:
    """The input's kind and digest, from the bytes the run read (never a second read).

    A file's digest is the sha256 of its bytes. A directory's is the sha256 of
    its receipts' digests, sorted, one per line: it changes when any receipt's
    bytes change, and not when a receipt is only renamed. If any input could
    not be read, there is no digest to give, and sha256 is null.
    """
    got = [r.digests.get(p) for p in paths]
    if not got or None in got:
        return {"kind": kind, "sha256": None}
    if kind == "directory":
        return {"kind": kind, "sha256": _sha("".join(sorted(d + "\n" for d in got)).encode("ascii"))}
    return {"kind": kind, "sha256": got[0]}


def signature_state(r: Result, checks: list) -> str:
    """FAIL if any signature failed, PASS if any verified, else ABSENT."""
    if any(c["status"] == "FAIL" and c["id"].startswith(SIG_FAIL) for c in checks):
        return "FAIL"
    return "PASS" if r.sig_ok or r.anchored_ok else "ABSENT"


def capture_counts(loaded: list) -> dict:
    counts = dict.fromkeys(CAPTURES, 0)
    for _, rec in loaded:
        c = (rec.get("payload") or {}).get("capture") if isinstance(rec, dict) else None
        if isinstance(c, str) and c in counts:
            counts[c] += 1
    return counts


def result_dict(r: Result, inp: dict, loaded: list, version: str, origin: dict) -> dict:
    checks = []
    for line in r.lines:
        m = LINE.match(line)
        if m:
            status = "FAIL" if m.group(1) == "FAIL" else "UNAVAILABLE"
            checks.append({"id": m.group(2), "status": status, "detail": m.group(3)})
    return {
        "schema": SCHEMA,
        "verdict": VERDICTS[r.state],
        "exit_code": r.state,
        "tool": {"name": "telos-verify", "version": version},
        "input": inp,
        "checks": checks,
        "chain": {
            "length": r.chain_linked if r.chain_checked else 0,
            "head": r.chain_head,
            "expected_head_matched": r.head_pin_matched if r.head_pin_checked else None,
        },
        "capture": capture_counts(loaded),
        "signatures": {"ed25519": signature_state(r, checks), "slh_dsa_sha2_128s": "ABSENT"},
        "pa": {"sha256": None, "bound": False},
        "origin": origin,
    }


def print_json(r: Result, inp: dict, loaded: list, version: str, origin: dict) -> None:
    print(json.dumps(result_dict(r, inp, loaded, version, origin), sort_keys=True))
