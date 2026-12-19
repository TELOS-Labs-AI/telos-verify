"""Release policy checks for the block YAML used in release.yml."""

import json
import re
import shlex
import sys
import unittest
from pathlib import Path


GITHUB = Path(__file__).resolve().parents[1] / ".github"
WORKFLOW = GITHUB / "workflows/release.yml"
REQUIREMENTS = GITHUB / "release-requirements.txt"
ARTIFACT = ("name: distributions", "path: dist/")


def action(pin, *inputs):
    lines = [f"      - uses: {pin}"]
    if inputs:
        lines.append("        with:")
        lines.extend(f"          {item}" for item in inputs)
    return lines


DOWNLOAD = action("actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2",
                  *ARTIFACT)


class ReleaseWorkflow(unittest.TestCase):
    def check_policy(self, text):
        self.assertNotRegex(text, r"(?i)secrets\s*[.\[]")
        # Match the whole ordered workflow. Missing, duplicate and misplaced
        # inputs must fail even if that input is permitted on another step.
        lines = [s for s in text.splitlines() if s.strip() and not s.lstrip().startswith("#")]
        runner = ["    runs-on: ubuntu-latest", "    timeout-minutes: 15", "    permissions:"]
        self.assertEqual(lines, [
            "name: Release", "on:", "  workflow_dispatch:", "permissions: {}",
            "concurrency:", "  group: pypi-release", "  cancel-in-progress: false",
            "jobs:", "  build:", *runner, "      contents: read",
            "    outputs:", "      version: ${{ steps.metadata.outputs.version }}",
            "      is_main: ${{ steps.metadata.outputs.is_main }}", "    steps:",
            *action("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1",
                    "persist-credentials: false"),
            *action("actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0",
                    "python-version: '3.12'"),
            "      - id: metadata",
            "        run: |",
            "          python -I - <<'PY' >> \"$GITHUB_OUTPUT\"",
            "          import os",
            "          import re",
            "          import tomllib",
            '          with open("pyproject.toml", "rb") as project:',
            '              version = tomllib.load(project)["project"]["version"]',
            '          if not re.fullmatch(r"[0-9][A-Za-z0-9._+!-]*", version):',
            '              raise ValueError("Invalid release version")',
            '          print(f"version={version}")',
            '          print("is_main=true" if os.environ["GITHUB_REF"] == "refs/heads/main" else "is_main=false")',
            "          PY",
            "      - run: >-",
            "          python -m pip install --require-hashes --only-binary=:all: --force-reinstall",
            "          -r .github/release-requirements.txt",
            "      - run: python -m unittest discover -s tests -v",
            "      - run: python -m build --no-isolation",
            "      - run: |",
            "          set -eu",
            "          unset PYTHONPATH",
            '          vectors="$PWD/vectors"',
            "          smoke_test() (",
            "            smoke=$(mktemp -d)",
            '            python -m venv --without-pip "$smoke"',
            '            python -m pip --python "$smoke" install --no-index --no-deps "$@"',
            '            cd "$smoke"',
            "            bin/telos-verify --list-checks",
            '            bin/telos-verify "$vectors/valid/004_harmbench.json"',
            "            rc=0",
            '            bin/telos-verify "$vectors/tampered/004_harmbench.json" > verdict 2> errors || rc=$?',
            "            cat verdict",
            "            cat errors >&2",
            '            test "$rc" -eq 1',
            "            test ! -s errors",
            "            grep -Fq 'FAIL [TV-HASH-004] 004_harmbench.json' verdict",
            "          )",
            "          smoke_test dist/*.whl",
            "          rebuilt=$(mktemp -d)",
            "          python -m pip wheel --no-index --no-deps --no-build-isolation --no-cache-dir"
            ' --wheel-dir "$rebuilt" dist/*.tar.gz',
            '          smoke_test "$rebuilt"/*.whl',
            *action("actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2"),
            "        if: steps.metadata.outputs.is_main == 'true'",
            "        with:", "          name: distributions", "          path: dist/",
            "          if-no-files-found: error",
            "  attest:", "    needs: build", "    if: needs.build.outputs.is_main == 'true'",
            *runner, "      contents: read",
            "      id-token: write", "      attestations: write",
            "    outputs:", "      sums: ${{ steps.checksums.outputs.sums }}", "    steps:",
            *DOWNLOAD,
            *action("actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.2.2",
                    "subject-path: dist/*"),
            "      - id: checksums",
            "        working-directory: dist",
            "        run: |",
            "          set -eu",
            "          echo 'sums<<EOF' >> \"$GITHUB_OUTPUT\"",
            '          sha256sum *.whl *.tar.gz >> "$GITHUB_OUTPUT"',
            '          echo EOF >> "$GITHUB_OUTPUT"',
            "  publish:", "    needs: attest", "    if: github.ref == 'refs/heads/main'",
            "    environment: pypi", *runner, "      id-token: write", "    steps:",
            *DOWNLOAD,
            "      - name: Verify distributions before upload",
            "        working-directory: dist",
            "        env:",
            "          ATTESTED_SUMS: ${{ needs.attest.outputs.sums }}",
            "        run: |",
            "          set -eu",
            "          shopt -s dotglob",
            "          files=(*)",
            '          test "${#files[@]}" -eq 2',
            '          sums=$(sha256sum -- *.whl *.tar.gz)',
            '          test "$sums" = "$ATTESTED_SUMS"',
            *action("pypa/gh-action-pypi-publish@7245906fb61fa33a13554f9d5fb856fe61758086 # v1.14.3"),
            "  github-release:", "    needs: [build, attest, publish]",
            "    if: github.ref == 'refs/heads/main'", "    environment: github-release",
            *runner, "      contents: write", "    steps:", *DOWNLOAD,
            "      - name: Prepare release assets",
            "        working-directory: dist",
            "        env:",
            "          VERSION: ${{ needs.build.outputs.version }}",
            "          ATTESTED_SUMS: ${{ needs.attest.outputs.sums }}",
            "        run: |",
            "          set -eu",
            '          wheel="telos_verify-${VERSION}-py3-none-any.whl"',
            '          sdist="telos_verify-${VERSION}.tar.gz"',
            '          direct="telos-verify-${VERSION}.tar.gz"',
            '          brew="telos-verify-brew-${VERSION}.tar.gz"',
            '          sha256sum "$wheel" "$sdist" > SHA256SUMS',
            '          test "$(cat SHA256SUMS)" = "$ATTESTED_SUMS"',
            '          cp "$sdist" "$direct"',
            '          cp "$sdist" "$brew"',
            '          source_sum=$(sha256sum "$sdist")',
            '          direct_sum=$(sha256sum "$direct")',
            '          brew_sum=$(sha256sum "$brew")',
            '          test "${source_sum%% *}" = "${direct_sum%% *}"',
            '          test "${source_sum%% *}" = "${brew_sum%% *}"',
            '          echo "$direct_sum" >> SHA256SUMS',
            '          echo "$brew_sum" >> SHA256SUMS',
            "      - name: Create draft release",
            "        working-directory: dist",
            "        env:",
            "          GH_TOKEN: ${{ github.token }}",
            "          VERSION: ${{ needs.build.outputs.version }}",
            "        run: |",
            "          set -eu",
            '          tag="v$VERSION"',
            "          releases=$(gh api --paginate \"repos/$GITHUB_REPOSITORY/releases?per_page=100\" --jq '.[].tag_name')",
            "          tags=$(gh api --paginate \"repos/$GITHUB_REPOSITORY/tags?per_page=100\" --jq '.[].name')",
            '          if grep -Fxq "$tag" <<< "$releases" || grep -Fxq "$tag" <<< "$tags"; then',
            '            echo "Release or tag already exists for $tag" >&2',
            "            exit 1",
            "          fi",
            '          gh release create "$tag" --repo "$GITHUB_REPOSITORY" --target "$GITHUB_SHA" \\',
            '            --draft --title "$tag" --notes "telos-verify $VERSION" \\',
            '            "telos_verify-${VERSION}-py3-none-any.whl" "telos_verify-${VERSION}.tar.gz" \\',
            '            "telos-verify-${VERSION}.tar.gz" "telos-verify-brew-${VERSION}.tar.gz" SHA256SUMS',
        ])

    def test_release_requirements(self):
        names = []
        for line in REQUIREMENTS.read_text(encoding="utf-8").splitlines():
            if not line or line.startswith("#"):
                continue
            pin = re.fullmatch(r"([a-z-]+)==[0-9]+(?:\.[0-9]+)+ --hash=sha256:[0-9a-f]{64}", line)
            self.assertIsNotNone(pin, line)
            names.append(pin.group(1))
        self.assertCountEqual(names, [
            "build", "packaging", "pyproject-hooks", "hatchling", "pathspec",
            "pluggy", "trove-classifiers", "cryptography", "cffi", "pycparser",
        ])

    @unittest.skipIf(sys.version_info < (3, 11), "tomllib requires Python 3.11")
    def test_hatchling_pin(self):
        import tomllib

        with (GITHUB.parent / "pyproject.toml").open("rb") as project:
            requires = tomllib.load(project)["build-system"]["requires"]

        def check_pin(lock):
            pins = re.findall(r"^(hatchling==\S+) ", lock, re.MULTILINE)
            self.assertEqual(pins, requires)

        lock = REQUIREMENTS.read_text(encoding="utf-8")
        check_pin(lock)
        with self.assertRaises(AssertionError):
            check_pin(lock.replace("hatchling==", "hatchling==9.", 1))

    @unittest.skipIf(sys.version_info < (3, 11), "tomllib requires Python 3.11")
    def test_release_assets_match_channels(self):
        import tomllib

        root = GITHUB.parent
        with (root / "pyproject.toml").open("rb") as project:
            metadata = tomllib.load(project)["project"]
        version = metadata["version"]
        channels = json.loads((root / "release/listings/channels.json").read_text(encoding="utf-8"))
        package = channels["pip"]["artifact"]
        self.assertEqual(package, metadata["name"])
        distribution = package.replace("-", "_")
        expected = {
            "wheel": f"{distribution}-{version}-py3-none-any.whl",
            "sdist": f"{distribution}-{version}.tar.gz",
            "direct": channels["github-release"]["artifact"],
            "brew": channels["brew"]["artifact"],
        }
        job = WORKFLOW.read_text(encoding="utf-8").split("\n  github-release:\n", 1)[1]
        prepare, draft = job.replace("${VERSION}", version).split("gh release create ", 1)
        assignments = re.findall(r'^ +(wheel|sdist|direct|brew)="([^"\n]+)"$', prepare, re.MULTILINE)
        self.assertCountEqual(assignments, expected.items())
        # The asset arguments follow the final option and its notes string.
        args = shlex.split(draft.replace("\\\n", "").splitlines()[0])
        assets = args[args.index("--notes") + 2:]
        self.assertCountEqual(assets, [*expected.values(), "SHA256SUMS"])

    def test_release_policy(self):
        self.check_policy(WORKFLOW.read_text(encoding="utf-8"))

    def test_unsafe_edits(self):
        safe = WORKFLOW.read_text(encoding="utf-8")
        self.check_policy(safe)
        download = "\n".join(DOWNLOAD)
        for old, new in [
            ("  workflow_dispatch:", "  workflow_dispatch:\n  push:"),
            ("on:\n  workflow_dispatch:", "on: [workflow_dispatch, push]"),
            ("permissions: {}", "permissions: write-all"),
            ("  publish:", "  extra:\n    permissions:\n      id-token: write\n  publish:"),
            ("    environment: pypi\n", ""),
            ("needs: build", "needs: other"),
            ("needs: attest", "needs: build"),
            ('os.environ["GITHUB_REF"] == "refs/heads/main"', "True"),
            ("        if: steps.metadata.outputs.is_main == 'true'\n", ""),
            ("    if: needs.build.outputs.is_main == 'true'\n", ""),
            ("refs/heads/main'\n    environment: pypi", "refs/heads/other'\n    environment: pypi"),
            ("group: pypi-release", "group: ${{ github.ref }}"),
            ("    timeout-minutes: 15\n", ""),
            ("      contents: read", "      contents: read\n      id-token: write"),
            ("--require-hashes ", ""),
            (" --no-isolation", ""),
            ("smoke_test dist/*.whl", "true"),
            ("dist/*.tar.gz", "dist/*.whl"),
            ('smoke_test "$rebuilt"/*.whl', "smoke_test dist/*.whl"),
            ("bin/telos-verify --list-checks", "true"),
            ("vectors/valid/", "vectors/tampered/"),
            ('test "$rc" -eq 1', 'test "$rc" -ne 0'),
            ("subject-path: dist/*", "subject-path: dist/none.txt"),
            (download, download.replace("name: distributions", "name: other")),
            ("persist-credentials: false", "persist-credentials: true"),
            ("if-no-files-found: error", "if-no-files-found: ignore"),
            ("          path: dist/\n", ""),
            ("          path: dist/", "          path: dist/\n          path: dist/"),
            ("3d3c42e5aac5ba805825da76410c181273ba90b1", "0" * 40),
            ("actions/checkout@", "actions/checkout@main # "),
            ("actions/checkout@", "actions/checkout@0"),
            ("name: Release", "name: Release\n# secrets.example"),
            ("    steps:", "    steps:\n      - uses: owner/action@v1"),
            ("python -m unittest discover -s tests -v", "echo skipped"),
            ("set -eu\n          shopt", "set -u\n          shopt"),
            ("          shopt -s dotglob\n", ""),
            ('test "${#files[@]}" -eq 2', "true"),
            ("sums=$(sha256sum -- *.whl *.tar.gz)", "sums=$(sha256sum -- *.whl)"),
            ('test "$sums" = "$ATTESTED_SUMS"', "true"),
            ("      - uses: pypa/", "      - run: echo extra\n      - uses: pypa/"),
            ("      id-token: write\n    steps:", "      id-token: write\n"
             "      contents: write\n    steps:"),
            ("# v1.14.3", "# v1.14.3\n        with:\n          password: dummy"),
            ("needs: [build, attest, publish]", "needs: [build, publish]"),
            ("needs: [build, attest, publish]", "needs: [build, attest]"),
            ("refs/heads/main'\n    environment: github-release",
             "refs/heads/other'\n    environment: github-release"),
            ("    environment: github-release\n", ""),
            ("      contents: write", "      contents: write\n      id-token: write"),
            ("      contents: read", "      contents: write"),
            ('tomllib.load(project)["project"]["version"]', '"1.0.0"'),
            ('test "$(cat SHA256SUMS)" = "$ATTESTED_SUMS"', "true"),
            ('direct="telos-verify-${VERSION}.tar.gz"', 'direct="$sdist"'),
            ('cp "$sdist" "$direct"', 'cp "$wheel" "$direct"'),
            ('direct_sum=$(sha256sum "$direct")', 'direct_sum=$(sha256sum "$sdist")'),
            ('test "${source_sum%% *}" = "${direct_sum%% *}"', "true"),
            ('echo "$direct_sum" >> SHA256SUMS', "true"),
            ('cp "$sdist" "$brew"', 'cp "$wheel" "$brew"'),
            ('test "${source_sum%% *}" = "${brew_sum%% *}"', "true"),
            ('echo "$brew_sum" >> SHA256SUMS', "true"),
            ("github.token", "secrets.RELEASE_TOKEN"),
            ("releases=$(gh api", "releases=$(echo"),
            ("tags=$(gh api", "tags=$(echo"),
            ('--target "$GITHUB_SHA"', "--target main"),
            ("--draft ", ""),
            ('"telos-verify-${VERSION}.tar.gz" ', ""),
            ('"telos-verify-brew-${VERSION}.tar.gz" SHA256SUMS', "SHA256SUMS"),
        ]:
            with self.subTest(edit=(old, new)):
                self.assertIn(old, safe)
                with self.assertRaises(AssertionError):
                    self.check_policy(safe.replace(old, new, 1))
