"""Generate offline listings. --check returns 1 for drift, 2 for invalid inputs."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
from urllib.parse import unquote, urlsplit

try:
    import tomllib
except ImportError:
    print("listings: tomllib requires Python 3.11 or later", file=sys.stderr)
    sys.exit(2)

ROOT = Path(__file__).resolve().parents[2]
OWNED = Path("release/listings")
ROOT_FILES = (".pre-commit-hooks.yaml", "CITATION.cff", "action.yml")
FIELDS = set("name version description license homepage repository pypi sdist_url "
             "sdist_sha256 authors keywords status channels".split())
CHANNEL_FIELDS = {"artifact", "counted_at", "count_source", "notes"}
SOURCES = {
    "pip": "pypistats",
    "brew": "github-release-download-count",
    "docker": "docker-hub-pull-count",
    "github-release": "github-release-download-count",
    "mcp-registry": "none",
}
NUMBER = r"(?:0|[1-9][0-9]*)"
PRE = rf"(?:{NUMBER}|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
SEMVER = re.compile(rf"{NUMBER}\.{NUMBER}\.{NUMBER}(?:-{PRE}(?:\.{PRE})*)?"
                    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")


def read_toml(path):
    with (ROOT / path).open("rb") as source:
        return tomllib.load(source)


def validate_channels(data):
    channels = data["channels"]
    if not isinstance(channels, dict) or channels.keys() != SOURCES.keys():
        raise ValueError("missing or unknown channel")
    artifacts = set()
    for name, channel in channels.items():
        fields = CHANNEL_FIELDS | {"tap_formula"} if name == "brew" else CHANNEL_FIELDS
        if not isinstance(channel, dict) or channel.keys() != fields:
            raise ValueError(f"missing or unknown fields in channels.{name}")
        for field, value in channel.items():
            if not isinstance(value, str) or not value or not value.isprintable() or value != value.strip():
                raise ValueError(f"invalid channels.{name}.{field}")
        if channel["count_source"] != SOURCES[name]:
            raise ValueError(f"invalid count_source for {name}")
        asset = channel["artifact"].replace("{version}", data["version"])
        if asset in artifacts:
            raise ValueError(f"shared channel artifact: {asset}")
        artifacts.add(asset)
        if name in ("brew", "github-release"):
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", asset):
                raise ValueError(f"expected a release asset name for {name}")
            if data["status"] == "release" and "{version}" not in channel["artifact"]:
                raise ValueError(f"{name} release asset must contain {{version}}")
        channel["artifact"] = asset
    if channels["pip"]["artifact"] != data["pypi"]:
        raise ValueError("pip artifact differs from pypi")
    sdist = unquote(urlsplit(data["sdist_url"]).path).split("/")[-1]
    if channels["brew"]["artifact"] == sdist:
        raise ValueError("brew needs a distinct asset from the PyPI sdist")


def load():
    data = read_toml("release/release.toml")
    if data.keys() != FIELDS:
        raise ValueError(f"missing or unknown fields: {sorted(FIELDS ^ data.keys())}")
    for field, value in data.items():
        if field == "channels":
            continue
        if field in ("authors", "keywords"):
            if not isinstance(value, list) or not value:
                raise ValueError(f"expected a nonempty list for {field}")
            items = value
        elif field in ("sdist_url", "sdist_sha256") and value == "" and data["status"] == "draft":
            continue
        else:
            items = [value]
        if any(not isinstance(s, str) or not s.strip() or not s.isprintable() for s in items):
            raise ValueError(f"invalid or empty {field}")

    if data["status"] not in ("draft", "release"):
        raise ValueError("expected draft or release")
    if not SEMVER.fullmatch(data["version"]):
        raise ValueError("expected a semantic version")
    if data["sdist_sha256"] and not re.fullmatch("[0-9a-f]{64}", data["sdist_sha256"]):
        raise ValueError("invalid sdist_sha256")
    for field in ("homepage", "repository", "sdist_url"):
        if data[field]:
            url = urlsplit(data[field])
            if url.scheme != "https" or not url.hostname or url.username is not None or " " in data[field]:
                raise ValueError(f"expected an HTTPS URL for {field}")
    if data["status"] == "release":
        filename = unquote(urlsplit(data["sdist_url"]).path.rsplit("/", 1)[-1])
        name = data["name"].replace("-", "_")
        # The sdist spells a SemVer release candidate such as 0.2.0-rc.1 as 0.2.0rc1.
        version = re.sub(r"^([0-9.]+)-rc\.([0-9]+)(?=\+|$)", r"\1rc\2", data["version"])
        expected = f"{name}-{version}.tar.gz"
        if filename != expected:
            raise ValueError(f"expected sdist filename {expected}")

    project = read_toml("pyproject.toml").get("project")
    if not isinstance(project, dict):
        raise ValueError("missing [project] in pyproject.toml")
    for field in ("name", "version", "description", "license"):
        expected = project.get(field)
        if field == "license" and isinstance(expected, dict):
            expected = expected.get("text")
        if data[field] != expected:
            raise ValueError(f"{field} differs from pyproject.toml")
    scripts = project.get("scripts")
    if (data["name"] != "telos-verify" or data["pypi"] != data["name"]
            or not isinstance(scripts, dict) or not scripts.get(data["name"])):
        raise ValueError("expected telos-verify package and console script")
    validate_channels(data)
    return data


def quote(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def formula(d):
    if d["status"] == "release":
        asset = d["channels"]["brew"]["artifact"]
        d = dict(d, sdist_url=f"{d['repository']}/releases/download/v{d['version']}/{asset}")
    # Ruby double-quoted strings also interpret interpolation markers.
    fields = {k: quote(d[k]).replace("#", r"\#")
              for k in ("description", "homepage", "sdist_url", "version", "sdist_sha256", "license")}
    draft = "# Draft only. Supply the sdist URL and SHA-256 before installation.\n"
    return (draft if d["status"] == "draft" else "") + """class TelosVerify < Formula
  include Language::Python::Virtualenv

  desc {description}
  homepage {homepage}
  url {sdist_url}
  version {version}
  sha256 {sdist_sha256}
  license {license}

  depends_on "cryptography"
  depends_on "python@3.14"

  # Build the sdist offline with the backend pinned by pyproject.toml.
  resource "hatchling" do
    url "https://files.pythonhosted.org/packages/08/e7/ae38d7a6dfba0533684e0b2136817d667588ae3ec984c1a4e5df5eb88482/hatchling-1.27.0-py3-none-any.whl", using: :nounzip
    sha256 "d3a2f3567c4f926ea39849cdf924c7e99e6686c9c8e288ae1037c8fa2a5d937b"
  end

  resource "packaging" do
    url "https://files.pythonhosted.org/packages/ba/7b/5504f91c9c2733f693d7759e50ede5d27119d4da7e5836c46d3b5ff81d56/packaging-26.4-py3-none-any.whl", using: :nounzip
    sha256 "81383611a09c1bc0b08b76e0fd5829d7c6824c65b27a6aee339da133f4233ea2"
  end

  resource "pathspec" do
    url "https://files.pythonhosted.org/packages/f1/d9/7fb5aa316bc299258e68c73ba3bddbc499654a07f151cba08f6153988714/pathspec-1.1.1-py3-none-any.whl", using: :nounzip
    sha256 "a00ce642f577bf7f473932318056212bc4f8bfdf53128c78bbd5af0b9b20b189"
  end

  resource "pluggy" do
    url "https://files.pythonhosted.org/packages/40/9e/2b38731e0fc536806f16490e1a12d7f0dc2a1235aa8cc07bcc75416a7daa/pluggy-1.7.0-py3-none-any.whl", using: :nounzip
    sha256 "7dd7b0d8832ba3cb632c306926ded123429211b83641b35dc5c41ad2d34f9bec"
  end

  resource "trove-classifiers" do
    url "https://files.pythonhosted.org/packages/30/81/0da8afb52a71d0a4f2bd3152357b1a441e393b286374802b9d3addab4ab5/trove_classifiers-2026.9.21.13-py3-none-any.whl", using: :nounzip
    sha256 "8b1ff4f9c191b1040b71c37f1e445ab99732911e3cd91de52838453a854d7a17"
  end

  def install
    ENV["PIP_NO_INDEX"] = "1"
    venv = virtualenv_create(libexec, "python3.14")
    venv.pip_install resources
    venv.pip_install_and_link buildpath, build_isolation: false
  end

  test do
    system libexec/"bin/python", "-c", "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey"
    system bin/"telos-verify", "--list-checks"
  end
end
""".format(**fields)


# The action accepts one path per invocation. A proof bundle is named bundle-<head8>.telos.json.
BUNDLE = r"(^|/)bundle-[0-9a-f]{8}\.telos\.json$"


def action(d):
    return f"""description: {quote(d['description'])}
inputs:
  bundle:
    default: "auto"
    description: "Use true for a telos.bundle.v1 file of any name, false for a receipt, auto for bundle-<head8>.telos.json"
    required: false
  json:
    default: "false"
    description: "Emit a telos.verify.result.v1 JSON object"
    required: false
  key:
    description: "Path to an independently trusted public key. Requires signed receipts when set."
    required: false
  path:
    description: "Path to verify"
    required: true
name: {quote(d['name'])}
outputs:
  exit-code:
    description: "Verifier exit code (0 verified, 1 failed, 2 incomplete)"
    value: ${{{{ steps.verify.outputs.exit-code }}}}
runs:
  steps:
    - run: python3 -m pip install "{d['pypi']}[signed]=={d['version']}"
      shell: bash
    - env:
        AS_BUNDLE: ${{{{ inputs.bundle }}}}
        AS_JSON: ${{{{ inputs.json }}}}
        VERIFY_KEY: ${{{{ inputs.key }}}}
        VERIFY_PATH: ${{{{ inputs.path }}}}
      id: verify
      run: |
        trap 'echo "exit-code=$?" >> "$GITHUB_OUTPUT"' EXIT
        [[ -n "$VERIFY_PATH" ]] || exit 2
        set --
        case "$AS_JSON" in
          true) set -- --json ;;
          false) ;;
          *) exit 2 ;;
        esac
        if [[ -n "$VERIFY_KEY" ]]; then
          set -- "$@" --key="$VERIFY_KEY" --require-signature
        fi
        case "$AS_BUNDLE" in
          auto) if [[ $VERIFY_PATH =~ {BUNDLE} ]]; then AS_BUNDLE=true; else AS_BUNDLE=false; fi ;;
          true|false) ;;
          *) exit 2 ;;
        esac
        if [[ $AS_BUNDLE == true ]]; then
          telos-verify "$@" --bundle="$VERIFY_PATH"
        else
          telos-verify "$@" -- "$VERIFY_PATH"
        fi
      shell: bash
  using: composite
"""


def hook(d):
    return rf"""- entry: |
    bash -c '
      keys=()
      while (( $# )); do
        case "$1" in
          --key) shift; key=$1 ;;
          --key=*) key=${{1#--key=}} ;;
          *) break ;;
        esac
        [[ -n "$key" ]] || {{ echo "Expected a public key path after --key" >&2; exit 2; }}
        keys+=(--key="$key")
        shift
      done
      (( $# )) || exit 2
      if (( ${{#keys[@]}} )); then keys+=(--require-signature); fi
      rc=0
      for path do
        if [[ $path =~ {BUNDLE} ]]; then
          input=(--bundle="$path")
        else
          input=(-- "$path")
        fi
        telos-verify "${{keys[@]}}" "${{input[@]}}" || {{
          status=$?
          echo "Verification exited $status for $path" >&2
          if (( rc != 1 )); then rc=$status; fi
        }}
      done
      exit "$rc"
    ' --
  files: '{BUNDLE}|(^|[./_-])receipt([._-][^/]*)?\.json$'
  additional_dependencies: ["cryptography"]
  id: telos-verify
  language: python
  name: "{d['name']} {d['version']}"
"""


def render(d):
    citation = {
        "abstract": d["description"], "authors": [{"name": a} for a in d["authors"]],
        "cff-version": "1.2.0", "keywords": d["keywords"], "license": d["license"],
        "message": "If you use this software, please cite it using this metadata.",
        "repository-code": d["repository"], "title": d["name"], "type": "software",
        "url": d["homepage"], "version": d["version"],
    }
    wikidata = {
        "description": d["description"], "label": d["name"], "license": d["license"],
        "software version": d["version"], "source code repository": d["repository"],
        "website": d["homepage"],
    }
    return {
        ".pre-commit-hooks.yaml": hook(d),
        "CITATION.cff": "".join(f"{k}: {quote(v)}\n" for k, v in sorted(citation.items())),
        "release/listings/Formula/telos-verify.rb": formula(d),
        "action.yml": action(d),
        "release/listings/channels.json": json.dumps(d["channels"], indent=2, sort_keys=True) + "\n",
        "release/listings/wikidata-fields.json": json.dumps(wikidata, indent=2, sort_keys=True) + "\n",
    }


def check(listings):
    present = {name for name in ROOT_FILES if (ROOT / name).is_file()}
    present.update(p.relative_to(ROOT).as_posix() for p in (ROOT / OWNED).rglob("*") if p.is_file())
    drift = present ^ listings.keys()
    for name in present & listings.keys():
        if (ROOT / name).read_bytes() != listings[name].encode("utf-8"):
            drift.add(name)
    for name in sorted(drift):
        print(f"listing drift: {name}", file=sys.stderr)
    return int(bool(drift))


def write(listings):
    # Replace only the three registry files and the exclusively generated directory.
    # Stage on the same filesystem and undo completed moves if a later one fails.
    with TemporaryDirectory(dir=ROOT) as tmp, ExitStack() as rollback:
        stage = Path(tmp)
        for name, text in listings.items():
            path = stage / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(text.encode("utf-8"))
        for name in (*ROOT_FILES, OWNED):
            dest = ROOT / name
            if dest.exists():
                if name in ROOT_FILES and not dest.is_file():
                    raise ValueError(f"expected a file: {dest}")
                backup = stage / ("old-" + dest.name)
                dest.replace(backup)
                rollback.callback(backup.replace, dest)
            (stage / name).replace(dest)
            rollback.callback(dest.replace, stage / name)
        rollback.pop_all()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    try:
        listings = render(load())
        for directory in (ROOT / OWNED, ROOT / OWNED / "Formula"):
            if directory.exists() and not directory.is_dir():
                raise ValueError(f"expected a directory: {directory}")
        if args.check:
            return check(listings)
        write(listings)
        return 0
    except (ValueError, OSError) as error:
        print(f"listings: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
