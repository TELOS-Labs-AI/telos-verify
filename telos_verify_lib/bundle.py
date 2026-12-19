"""--bundle: one telos.bundle.v1 proof bundle (shared contract C3, amendments 2-3).

Every receipt in the bundle runs the ordinary receipt and chain checks. The
bundle adds its own: shape, the PA hash, the head, capture labels, and origin.

Origin is a check of its own. The bundle carries its maker's public key, and
that key is NOT a trust anchor: anyone can re-sign a whole bundle under a key
of their own. Without --key, signatures are checked against the bundle's key
only so that tampering still FAILS; origin stays UNAVAILABLE and the verdict
can never be VERIFIED. With --key, signatures are checked against the
supplied keys only, and the bundle's key must be one of them.
"""
from __future__ import annotations

import hashlib
import pathlib

from .chain import check_expected_head, verify_chain
from .common import INCOMPLETE, SIGNED_VERSION, SIGNED_VERSIONS, VERIFIED, rfc3339_ok
from .inputs import _UNUSABLE, parse_json_text, read_text
from .keys import HAVE_CRYPTO, KeyRefused, key_id, raw_public_key
from .receipt import verify_one
from .result import Result
from .schema import canon_problems, canonical_bytes, valid_sha256

SCHEMA = "telos.bundle.v1"
MAX_BYTES = 4 * 1024 * 1024
TOP = {"schema", "pa", "pa_sha256", "public_key", "head", "receipts", "capture", "tools"}
CAPTURES = ("live_wrap", "live_hook", "imported_trace")
KIND = "action_recorded"
BIND = "pa_bind"
LIVE = ("live_wrap", "live_hook")
SOURCES = ("wrap", "claude-code", "cursor", "codex-cli", "vercel-ai", "otel", "langfuse", "other")
PAYLOAD = {"action_name", "action_params_hash", "result_hash", "source", "capture", "pa_sha256",
           "sequence", "previous_receipt_integrity_hash", "event_time"}
PAYLOAD_OPTIONAL = {"trace_ref"}
INCOMPLETE_LINE = "Not altered since it was signed. Who made it: not yet confirmed."


class BundleRun:
    """What one bundle check found, beyond the Result every check reports into."""

    def __init__(self, r: Result):
        self.r = r
        self.loaded: list = []
        self.pa_sha256 = None       # 64 hex, set only when the PA hash matched
        self.origin = None          # amendment 2 origin dict, None if never reached


def check_bundle(path: pathlib.Path, keys: list, r: Result, expected_head=None) -> BundleRun:
    """Check the bundle at `path` against caller-trusted `keys` ((key_id, key) pairs).

    `expected_head`, when given, is an independent pin on the chain head, checked
    exactly as for a PATH run (the bundle's own `head` cannot stand in for it).
    """
    b = BundleRun(r)
    _check(path, keys, b, expected_head)
    # A supplied pin is always reported, also when the bundle was refused before its chain.
    if expected_head is not None and r.expected_head is None:
        check_expected_head(expected_head, b.r)
    if r.saw_failed and r.saw_incomplete:
        r.lines.append("FAIL [TV-EXIT-001] this run has both FAILED and INCOMPLETE results; "
                       "FAILED outranks INCOMPLETE, so the exit code is 1")
    return b


def _check(path: pathlib.Path, keys: list, b: BundleRun, expected_head) -> None:
    doc = _load(path, b.r)
    if doc is None:
        return
    raw = _shape(doc, path.name, b.r)
    if raw is None:
        return
    _pa(doc, b)
    _receipts(doc, raw, keys, path.name, b)
    _head(doc, b.r)
    if expected_head is not None:
        check_expected_head(expected_head, b.r)
    _origin(raw, keys, b)
    if doc["tools"]:
        listed = ", ".join(f"{k} {v}" for k, v in sorted(doc["tools"].items()))
        b.r.note(f"note  TOOLS: the tool versions in the bundle are not signed, so they are "
                 f"shown as written and not checked: {listed}")
    if b.r.state == VERIFIED and len(b.loaded) < len(doc["receipts"]):
        b.r.incomplete("TV-LOAD-001", f"only {len(b.loaded)} of {len(doc['receipts'])} "
                       "receipt(s) passed; verification needs every receipt fully checked")


def _load(path: pathlib.Path, r: Result):
    # One bounded read: the size refusal, the parse and the A3 digest all see the same bytes.
    text = read_text(path, r, limit=MAX_BYTES)
    if text is None:
        return None
    doc = parse_json_text(text, str(path), r)
    if doc is _UNUSABLE:
        return None
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA:
        got = doc.get("schema") if isinstance(doc, dict) else type(doc).__name__
        r.incomplete("TV-BUNDLE-001", f"{path.name}: schema is {got!r}; this tool checks {SCHEMA!r}")
        return None
    return doc


def _shape(doc: dict, name: str, r: Result):
    """The bundle key's 32 raw bytes if the bundle has the C3 shape; else None after a FAIL."""
    problems = []
    if set(doc) != TOP:
        extra, missing = sorted(set(doc) - TOP), sorted(TOP - set(doc))
        problems += [f"undeclared key(s) {', '.join(extra)}"] if extra else []
        problems += [f"missing key(s) {', '.join(missing)}"] if missing else []
    if not isinstance(doc.get("pa"), dict):
        problems.append("`pa` is not an object")
    for k in ("pa_sha256", "head"):
        if not valid_sha256(doc.get(k)):
            problems.append(f"`{k}` is not sha256: plus 64 lowercase hex digits")
    recs = doc.get("receipts")
    if not (isinstance(recs, list) and recs and all(isinstance(x, dict) for x in recs)):
        problems.append("`receipts` is not a nonempty list of objects")
    cap = doc.get("capture")
    if not (isinstance(cap, dict) and set(cap) == set(CAPTURES)
            and all(type(v) is int and v >= 0 for v in cap.values())):
        problems.append("`capture` is not a count for each of " + ", ".join(CAPTURES))
    tools = doc.get("tools")
    if not (isinstance(tools, dict) and all(isinstance(v, str) for v in tools.values())):
        problems.append("`tools` is not an object of version strings")
    try:
        raw = raw_public_key(doc.get("public_key"))
    except KeyRefused as e:
        r.fail("TV-KEY-002", f"{name}: bundle public_key: {e}")
        return None
    if raw is None:
        problems.append("`public_key` is not canonical base64 of 32 bytes")
    if problems:
        r.fail("TV-BUNDLE-002", f"{name}: not a telos.bundle.v1 shape: " + "; ".join(problems))
        return None
    return raw


def _pa(doc: dict, b: BundleRun) -> None:
    try:
        got = "sha256:" + hashlib.sha256(canonical_bytes(doc["pa"])).hexdigest()
    except ValueError:
        b.r.fail("TV-BUNDLE-002", "`pa` has no canonical JSON form (NaN or infinity)")
        return
    domain = canon_problems(doc["pa"], "pa")
    for check, msg in domain:
        b.r.fail(check, f"bundle {msg}")
    if domain:
        return
    if got != doc["pa_sha256"]:
        b.r.fail("TV-BUNDLE-003", f"the purpose (pa) hashes to {got}, not the bundle's pa_sha256")
        return
    b.pa_sha256 = got[len("sha256:"):]
    b.r.note(f"ok    PA HASH: the purpose in the bundle hashes to its pa_sha256 {got}")


def _receipts(doc: dict, raw: bytes, keys: list, name: str, b: BundleRun) -> None:
    r = b.r
    fp = key_id(raw)
    # Every receipt must be signed by the bundle's key: with --key, check only
    # the supplied key that IS the bundle's key (origin decides if none is).
    check_keys = [k for k in keys if k[0] == fp] or keys or _own_key(raw)
    items, counts = [], dict.fromkeys(CAPTURES, 0)
    for n, rec in enumerate(doc["receipts"]):
        label = pathlib.Path(f"{name} receipts[{n}]")
        items.append((label, rec))
        p = rec.get("payload") if isinstance(rec.get("payload"), dict) else {}
        if rec.get("receipt_version") not in SIGNED_VERSIONS:
            r.fail("TV-BUNDLE-006", f"{label}: is {rec.get('receipt_version')!r}; every receipt in a "
                   "bundle must be signed")
        if "sequence" not in p:
            r.fail("TV-BUNDLE-006", f"{label}: carries no `sequence`; every receipt in a bundle "
                   "must be in its chain")
        form = _form_problems(rec, p)
        if form:
            r.fail("TV-BUNDLE-007", f"{label}: not an {KIND} receipt: " + "; ".join(form))
        if p.get("pa_sha256") != doc["pa_sha256"]:
            r.fail("TV-BUNDLE-003", f"{label}: names purpose {p.get('pa_sha256')!r}, not the "
                   "bundle's pa_sha256")
        cap = p.get("capture")
        if isinstance(cap, str) and cap in counts:
            counts[cap] += 1
        else:
            r.fail("TV-BUNDLE-005", f"{label}: capture {p.get('capture')!r} is not one of "
                   + ", ".join(CAPTURES))
        if verify_one(label, rec, r, check_keys):
            b.loaded.append((label, rec))
    if counts != doc["capture"]:
        r.fail("TV-BUNDLE-005", f"declared capture counts {doc['capture']} differ from the "
               f"receipts' own labels {counts}")
    if len(items) == 1 and len(b.loaded) == 1 and _genesis(p):
        _single_genesis(items[0][1], r)
    elif len(b.loaded) == len(items):
        verify_chain(b.loaded, r)
    elif all(id(rec) in r.bound for _, rec in items) and not r.saw_failed:
        verify_chain(items, r)


def _genesis(p: dict) -> bool:
    return type(p.get("sequence")) is int and p["sequence"] == 0 and \
        "previous_receipt_integrity_hash" in p and p["previous_receipt_integrity_hash"] is None


def _single_genesis(rec: dict, r: Result) -> None:
    """A bind-only bundle: one receipt at sequence 0 is the whole chain and its head."""
    r.chain_checked = True
    r.chain_linked = 1
    r.chain_head = rec["integrity_hash"]
    r.chain_top_seq = 0
    r.note(f"ok    CHAIN: one receipt, sequence 0, no previous receipt; head {r.chain_head}")


def _form_problems(rec: dict, p: dict) -> list:
    """What makes a receipt not the C2 action_recorded form (amendment 3)."""
    out = []
    if rec.get("kind") != KIND:
        out.append(f"kind is {rec.get('kind')!r}")
    if rec.get("receipt_version") in SIGNED_VERSIONS and rec["receipt_version"] != SIGNED_VERSION:
        out.append(f"receipt_version is {rec['receipt_version']!r}, not {SIGNED_VERSION!r}")
    if rec.get("engine") != "none":
        out.append(f"engine is {rec.get('engine')!r}, not 'none'")
    # Sequence 0 is the bind receipt, made by the binding host, and only it is.
    seq = p.get("sequence")
    if type(seq) is int and seq == 0:
        if p.get("action_name") != BIND:
            out.append(f"sequence 0 is {p.get('action_name')!r}; it must be the {BIND} receipt")
        if p.get("capture") not in LIVE:
            out.append(f"the {BIND} receipt's capture is {p.get('capture')!r}, not one of "
                       + ", ".join(LIVE))
    elif p.get("action_name") == BIND:
        out.append(f"{BIND} appears at sequence {seq!r}; only sequence 0 is the bind receipt")
    extra = sorted(set(p) - PAYLOAD - PAYLOAD_OPTIONAL)
    missing = sorted(PAYLOAD - set(p) - {"sequence", "previous_receipt_integrity_hash"})
    out += [f"undeclared member(s) {', '.join(extra)}"] if extra else []
    out += [f"missing member(s) {', '.join(missing)}"] if missing else []
    if "action_name" in p and not (isinstance(p["action_name"], str) and p["action_name"]):
        out.append("`action_name` is not a nonempty string")
    if "action_params_hash" in p and not valid_sha256(p["action_params_hash"]):
        out.append("`action_params_hash` is not sha256: plus 64 lowercase hex digits")
    if "result_hash" in p and not (p["result_hash"] is None or valid_sha256(p["result_hash"])):
        out.append("`result_hash` is neither null nor sha256: plus 64 lowercase hex digits")
    if "source" in p and p["source"] not in SOURCES:
        out.append(f"`source` {p['source']!r} is not one of " + ", ".join(SOURCES))
    if "event_time" in p and not rfc3339_ok(p["event_time"]):
        out.append("`event_time` is not an RFC 3339 date-time")
    if "trace_ref" in p and not isinstance(p["trace_ref"], str):
        out.append("`trace_ref` is not a string")
    return out


def _own_key(raw: bytes) -> list:
    """The bundle's own key, for tamper detection only; never establishes origin."""
    if not HAVE_CRYPTO:
        return []
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    return [(key_id(raw), Ed25519PublicKey.from_public_bytes(raw))]


def _head(doc: dict, r: Result) -> None:
    if not r.chain_checked:
        r.incomplete("TV-BUNDLE-004", "the bundle's head could not be checked: no linked chain "
                     "head was established from its receipts")
    elif r.chain_head != doc["head"]:
        r.fail("TV-BUNDLE-004", f"the bundle's head {doc['head']} is not the verified chain "
               f"head {r.chain_head}")


def _origin(raw: bytes, keys: list, b: BundleRun) -> None:
    fp = key_id(raw)
    if not keys:
        b.origin = {"state": "not_established", "key_fingerprint": fp}
        b.r.incomplete("TV-ORIGIN-001", f"no key was supplied independently (--key), so who made "
                       f"this bundle is not confirmed. It is signed by key {fp}; the key a bundle "
                       "carries is not a trust anchor.")
    elif fp in {kid for kid, _ in keys}:
        b.origin = {"state": "established", "key_fingerprint": fp}
        b.r.note(f"ok    ORIGIN: the bundle is signed by a key you supplied, {fp}")
    else:
        b.origin = {"state": "mismatch", "key_fingerprint": fp}
        b.r.fail("TV-ORIGIN-002", f"the bundle is signed by key {fp}, which is not a key you "
                 "supplied (--key)")


def only_origin_unknown(r: Result) -> bool:
    """INCOMPLETE solely because origin was not established: the Q10 amber line applies."""
    flagged = [line for line in r.lines if line.startswith(("FAIL [", "INCOMPLETE ["))]
    return r.state == INCOMPLETE and flagged and all(
        line.startswith("INCOMPLETE [TV-ORIGIN-001]") for line in flagged)


def verify_bundle(path, key_paths=()) -> dict:
    """Library entry (contract A4): the A3 dict for one bundle, as `--bundle --json` prints it."""
    from .cli import caller_keys
    from .common import TOOL_VERSION

    r = Result()
    keys = caller_keys(list(key_paths), r)
    path = pathlib.Path(path).expanduser()
    return bundle_dict(check_bundle(path, keys, r), path, TOOL_VERSION)


def bundle_dict(b: BundleRun, path: pathlib.Path, version: str) -> dict:
    from .jsonout import describe_input, result_dict

    d = result_dict(b.r, describe_input("bundle", [path], b.r), b.loaded, version, b.origin)
    d["pa"] = {"sha256": b.pa_sha256, "bound": b.pa_sha256 is not None}
    return d
