"""Read a TES download and its separately supplied public Record files."""
from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

from .textout import emit

PUBLIC_FILES = ("ROOT-KEY.md", "entries/commissioning/15.json",
                "entries/commissioning/18.json", "entries/commissioning/19.json",
                "trust/slh-dsa/witness-enrollment.json")
# The standalone checker's scope line also applies to errors before SDK dispatch.
LIMITS = ("A passing attestation check links this bundle's payload digest to the row-15-enrolled Witness key under the supplied root key. "
          "It does not establish trusted signing time, who operated the key, per-row human approval, complete event capture, or the truth "
          "or correctness of the recorded work. Any constitutive fidelity readings are recorded measurements, not proof that the work followed the declared specification.")


def read_file(path, limit):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("expected a regular file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            return stream.read(limit + 1)
    finally:
        os.close(fd)


def session(args):
    if len(args) != 2 or sys.version_info < (3, 11):
        emit("UNAVAILABLE: USAGE OR PYTHON VERSION")
        emit(LIMITS)
        return 2
    try:
        from telos_receipt import verify_session
    except ImportError:
        emit("UNAVAILABLE: DEPENDENCY")
        emit(LIMITS)
        return 2
    try:
        wire = read_file(args[0], 4_000_000)
    except OSError:
        emit("UNAVAILABLE: IO")
        emit(LIMITS)
        return 2
    public = {}
    if wire.startswith(b"TES-SESSION-BUNDLE/2\n"):
        for name in PUBLIC_FILES:
            try:
                public[name] = read_file(Path(args[1]) / name, 512_000)
            except OSError:
                # The SDK reports missing material at the check that needs it.
                continue
    result = verify_session(wire, public)
    for line in result["lines"]:
        emit(line)
    return result["exit_code"]
