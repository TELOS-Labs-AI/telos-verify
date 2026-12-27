"""Check the session SDK before release and also the verifier and README links after tagging."""

import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.request import urlopen

README = Path(__file__).resolve().parents[2] / "README.md"
REFERENCE = README.parent / "docs" / "REFERENCE.md"
BASE = "https://github.com/TELOS-Labs-AI/telos-verify/blob/v"


def blob_urls(text, version):
    return re.findall(re.escape(f"{BASE}{version}/") + r"""[^\s)<>"'`]+""", text)


def fetch_status(url):
    with urlopen(url, timeout=15) as response:
        return response.status


def download(package, runner):
    # Check public PyPI even on machines configured to use a private index.
    env = {k: v for k, v in os.environ.items() if not k.startswith("PIP_")}
    env["PIP_CONFIG_FILE"] = os.devnull
    with tempfile.TemporaryDirectory() as directory:
        result = runner(
            [sys.executable, "-m", "pip", "download", package, "--no-deps", "--no-cache-dir"],
            cwd=directory, env=env, capture_output=True, timeout=120,
        )
    return result.returncode


def main(argv=None, *, runner=subprocess.run, fetch=fetch_status):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", required=True, choices=("pre", "post"))
    parser.add_argument("--version", required=True)
    args = parser.parse_args(argv)
    version = args.version
    packages = ["telos-receipt[native]==0.1.3"]
    if args.stage == "post":
        packages.append(f"telos-verify=={version}")
    failed = False
    for package in packages:
        try:
            rc = download(package, runner)
        except Exception as exc:
            print(f"FAIL {package} ({type(exc).__name__})")
            failed = True
        else:
            print(f"{'OK' if rc == 0 else 'FAIL'} {package} (pip exit {rc})")
            failed |= rc != 0

    if args.stage == "pre":
        return int(failed)

    try:
        urls = blob_urls("\n".join(p.read_text(encoding="utf-8") for p in (README, REFERENCE)), version)
    except (OSError, UnicodeError) as exc:
        print(f"FAIL README.md ({type(exc).__name__})")
        return 1
    if not urls:
        print(f"FAIL README.md (no blob/v{version}/ links)")
        return 1
    for url in urls:
        try:
            status = fetch(url)
            ok = status == 200
        except Exception as exc:
            print(f"FAIL {url} ({type(exc).__name__})")
            failed = True
        else:
            print(f"{'OK' if ok else 'FAIL'} {url} (HTTP {status})")
            failed |= not ok
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
