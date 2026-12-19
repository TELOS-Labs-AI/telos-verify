# Releasing telos-verify to PyPI and GitHub

Only the maintainer merges, publishes or pushes.
The maintainer approves PyPI publication first, then approves creation of a GitHub
draft. Only the maintainer publishes the draft, by hand, after comparing it with PyPI.

## One-time setup for the maintainer

1. Confirm two-factor authentication on the PyPI and GitHub accounts. Use a
   hardware security key if available and keep recovery codes offline.
2. In the repository settings, create two environments, `pypi` and
   `github-release`. For each, make the maintainer the required reviewer, disable
   administrator bypass and restrict deployments to the reviewed `main`
   branch. Stop if the maintainer cannot start the run and approve both deployments
   with the required protections in place.
3. Verify both saved environment protections before adding the GitHub trusted
   publisher for `telos-verify` in PyPI. Use a pending publisher if the project
   has no release yet. Enter owner `TELOS-Labs-AI`, repository `telos-verify`,
   workflow filename `release.yml` and environment `pypi`. The environment must
   match exactly. Leave API tokens out of GitHub.
4. Enable immutable releases in the repository settings and verify the setting
   before publishing. Complete the assets while the release is still a draft.
5. First confirm that [release.yml](../.github/workflows/release.yml) exists
   on the default branch. GitHub requires this before you can
   [dispatch the workflow from another branch](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow).
6. Before approving any `pypi` deployment, open **Actions → Release → Run
   workflow**. Select a reviewed non-`main` branch with the same workflow
   and pins, then start the dry run. Confirm that `pip install --require-hashes`
   installs the pinned wheels on `ubuntu-latest`, the tests and build pass,
   and both the original wheel and the wheel rebuilt from the sdist pass
   their smoke checks.
   Verify that the artifact upload, `attest`, `publish` and `github-release`
   are skipped. Stop if any check fails or a deployment requests approval.

The dry run writes the distributions only on the runner. GitHub keeps the
run record and logs, which may be public. The workflow uploads no artifact,
writes no attestation to a public transparency log, publishes nothing to
PyPI and creates no GitHub draft, release or tag. Only `refs/heads/main`
can upload or attest the files. For public repositories,
[GitHub's artifact attestation documentation](https://docs.github.com/en/actions/concepts/security/artifact-attestations)
describes the permanent, publicly readable log.

## Each release

1. Set the new version in `pyproject.toml` and
   [release/release.toml](../release/release.toml). Set `TOOL_VERSION` in
   [telos_verify_lib/common.py](../telos_verify_lib/common.py) to the same
   version. Update the version in the README's `blob/v…` links and its GitHub Actions paragraph.
   In `release.toml`, reset
   `status = "draft"` and clear both `sdist_url = ""` and `sdist_sha256 = ""`.
   Run `python3 -B tools/listings/gen.py` and include the regenerated listings
   in the version bump. Check that the reviewed commit on `main` includes
   [release.yml](../.github/workflows/release.yml) and [pyproject.toml](../pyproject.toml).
   The project uses Hatchling and maps `telos-verify` to `telos_verify_lib.cli:main`.
   Check that the version is unused on PyPI and that no GitHub release
   (including drafts) or tag exists for `v{version}`. Confirm that the
   entry point accepts a call without arguments and the Hatchling
   requirement matches
   [the pinned tools](../.github/release-requirements.txt).

   **Before step 2**, run
   `python3 -B tools/release/prepublish_check.py --stage pre --version {version}`.
   Do not start the release unless the command exits 0. `telos-receipt`
   0.1.3 must already be available on public PyPI. Only the maintainer publishes it.

   Run the same check before merging the release README to public `main`,
   and do not merge until it exits 0. Start step 2 right after the merge.
2. In GitHub Actions, the maintainer selects **Release**, chooses **Run workflow** on
   `main` and confirms the run's commit SHA. Pushing a branch or tag does
   not start it.
3. Before approving, the maintainer checks that the tests, build and both smoke checks
   passed. CI installs the release wheel and a wheel rebuilt offline from the
   source archive in separate clean environments. Each installation must
   list its checks, accept the valid receipt and reject
   the tampered receipt with exit code 1 and `TV-HASH-004`. Inspect the
   `distributions` artifact for the expected wheel and source archive. Match
   both files' SHA-256 digests to the GitHub build attestations for that
   commit. Reject the deployment if any file, version or digest differs.

   **Complete steps 4 through 8 back to back.** The release README is already
   on `main`. Keep the time that PyPI shows links to a tag that does not yet
   exist to just a few minutes.
4. The maintainer approves the waiting `pypi` deployment. The publish job downloads that
   run's artifact and checks that it contains exactly the wheel and source
   archive whose filenames and SHA-256 digests the attestation job recorded.
   Any discrepancy stops the upload. The job uses GitHub's short-lived
   identity to publish the same files without rebuilding them or storing
   a PyPI password.
5. On PyPI, check the version, both file hashes and their provenance against
   the approved run. Stop on any mismatch or incomplete upload. Check which
   files reached PyPI before deciding how to proceed.
6. The maintainer approves the separate `github-release` deployment for the same run.
   It checks the downloaded files against the hashes from the attestation
   job, then copies the sdist for direct downloads and Homebrew. The job
   stops if either copy's SHA-256 digest differs from the sdist's. It uses
   the runner's `gh` and the job's `GITHUB_TOKEN` to create a draft targeting
   the run's commit. If a tag or release exists, a lookup fails or an upload
   stops partway, inspect the tag and drafts before any further action.
   Do not publish a partial draft or repeat the PyPI upload.
   CI prepares the brew asset automatically. For local preparation, see [Prepare the brew asset](ATTRIBUTION.md#prepare-the-brew-asset-before-publication).
7. In **Releases**, open the draft and check `v{version}` against
   `pyproject.toml` and the target against the approved commit SHA. Download
   the five attached assets into an empty directory.

   - Wheel — `telos_verify-{version}-py3-none-any.whl`
   - Source distribution (sdist) — `telos_verify-{version}.tar.gz`
   - Direct GitHub download — `telos-verify-{version}.tar.gz`
   - Homebrew download — `telos-verify-brew-{version}.tar.gz`
   - Checksum manifest — `SHA256SUMS`

   The wheel and sdist must match the filenames and SHA-256 digests on
   PyPI and in the build attestations. Check that `SHA256SUMS` lists exactly
   the four files above it and run `shasum -a 256 -c SHA256SUMS` there.
   Both download copies must have the same SHA-256 digest as the sdist.
   Compare each copy with the sdist using `cmp` to confirm byte equality.
8. Recheck that the tag is still unused and immutable releases are enabled.
   Stop if anything differs. The maintainer reviews the notes, selects **Edit** on the
   draft and clicks **Publish release** by hand. Verify the published tag
   points to the approved SHA, the release is immutable and the downloaded
   assets still match the reviewed hashes.

   Immediately run
   `python3 -B tools/release/prepublish_check.py --stage post --version {version}`.
   Until it exits 0, do not push any follow-up README change for this release
   to public `main` or announce the release. On failure, stop and inspect the output.
9. Before updating the Homebrew tap, set `status = "release"` in
   [release/release.toml](../release/release.toml). Enter the published PyPI
   sdist URL in `sdist_url` and its SHA-256 digest in `sdist_sha256`.
   Run `python3 -B tools/listings/gen.py` from the repository root, then
   confirm `python3 -B tools/listings/gen.py --check` exits 0. Check that the
   [Homebrew formula](../release/listings/Formula/telos-verify.rb) points to
   the dedicated GitHub brew asset and contains the PyPI sdist digest.

## Regenerating the listings

Use Python 3.11 or later to run `python3 -B tools/listings/gen.py` from the
repository root after updating `release/release.toml` and matching project
metadata. Run it with `--check` to detect drift without rewriting files.
The action, hook and citation live at the repository root for discovery.
The generator replaces all of `release/listings/` with the Homebrew formula,
Wikidata fields and `channels.json`. The
[install channel map](ATTRIBUTION.md#channel-map)
describes those channels. Keep hand-written files outside that directory.

For `status = "release"`, the decoded archive filename must match
`telos_verify-<version>.tar.gz`. For example, version `0.2.0-rc.1` uses
`telos_verify-0.2.0rc1.tar.gz`. Only the `-rc.N` prerelease form is normalized.
