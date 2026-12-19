"""Prepare a digest-checked brew or direct-download asset from a local sdist."""

import argparse
import hashlib
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory

if __name__ == "__main__" and not __package__:
    print("From the repository root run python3 -B -m tools.attribution.brew_asset [--direct] SDIST",
          file=sys.stderr)
    sys.exit(2)

from tools.listings import gen


def check_digest(path, expected):
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if digest != expected:
        raise ValueError("copy differs from sdist_sha256 (SHA-256 mismatch)")
    return digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sdist", type=Path)
    parser.add_argument("--direct", action="store_true", help="prepare the direct download instead of brew")
    args = parser.parse_args()
    source = args.sdist
    channel = "github-release" if args.direct else "brew"
    try:
        release = gen.load()
        if release["status"] != "release":
            raise ValueError("expected release status")
        asset = source.with_name(release["channels"][channel]["artifact"])
        expected = release["sdist_sha256"]
        with TemporaryDirectory(dir=source.parent) as tmp:
            staged = Path(tmp) / asset.name
            shutil.copyfile(source, staged)
            check_digest(staged, expected)
            try:
                asset.hardlink_to(staged)
            except FileExistsError:
                raise ValueError(f"{asset} already exists and was not checked. "
                                 "Stop, move the existing file aside and rerun.") from None
            # Cleanup skips a different inode at check time. samefile follows
            # symlinks and cannot detect a swap between the check and unlink.
            try:
                digest = check_digest(asset, expected)
            except (OSError, ValueError):
                if asset.samefile(staged):
                    asset.unlink()
                raise
        print(digest, asset)
        return 0
    except (ValueError, OSError) as error:
        print(f"{channel} asset: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
