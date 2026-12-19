# Install channel attribution

Each channel MUST have a distinct artifact name or URL in
[`release/release.toml`](../release/release.toml). Count at the registry that
serves the artifact. The verifier and counter MUST work offline. Neither
collects usage data or sends a request.

## Channel map

These are draft routes for version `0.1.0`. A declared name does not establish
that a package, image, tap, listing or release exists.

| Channel | Artifact or listing | Registry and measurement |
| --- | --- | --- |
| pip | `telos-verify` | PyPI downloads in pypistats `data.last_month` |
| brew | `telos-verify-brew-0.1.0.tar.gz` | GitHub Releases `download_count` for the dedicated asset |
| docker | `teloslabsai/telos-verify` | Docker Hub repository `pull_count` across all tags |
| github-release | `telos-verify-0.1.0.tar.gz` | GitHub Releases `download_count` for the direct asset only |
| mcp-registry | `io.github.TELOS-Labs-AI/telos-verify` | No install counter. The source is `none` |

Run `python3 -B tools/listings/gen.py` with Python 3.11 or later after changing
the metadata. Both GitHub asset names MUST contain the literal `{version}`
placeholder for a release. The generator expands it and writes
[`channels.json`](../release/listings/channels.json). With `status = "release"`,
the formula for this version uses
`https://github.com/TELOS-Labs-AI/telos-verify/releases/download/v0.1.0/telos-verify-brew-0.1.0.tar.gz`.
The brew asset MUST be a byte-for-byte copy of the sdist under its own name
because the formula checks `sdist_sha256`. Reserve this URL for the formula.

## Prepare the brew asset before publication

The `github-release` job creates and attaches both copies. Use these fallback steps only when the job cannot run.

The release maintainer makes the brew asset and the direct download as
independent copies of the same local PyPI sdist. Verify its attestation
before preparing either file for the immutable GitHub release.

1. Set `status = "release"` and record the attested sdist URL and SHA-256 in
   `release/release.toml`. Regenerate the listings and run the drift check.
2. From the repository root, use Python 3.11 or later to prepare the
   `brew` and `github-release` filenames from the channel map. For example,
   run the following commands in order, stopping on any failure.

   ```sh
   python3 -B -m tools.attribution.brew_asset dist/telos_verify-0.1.0.tar.gz
   python3 -B -m tools.attribution.brew_asset --direct dist/telos_verify-0.1.0.tar.gz
   ```

   Each command checks the staged copy's SHA-256 against `sdist_sha256`,
   links it beside the source, then repeats the check at the destination.
   A mismatch or existing destination exits 2. An existing file stays in
   place unchecked. Move it aside before rerunning. The maintainer checks
   provenance separately.
3. Compare both printed digests with the attested digest. Stop on any
   discrepancy. The offline tool performs no upload.
4. With approval for the release, the maintainer must create a draft GitHub release
   for `v{version}` targeting the approved commit and attach all five files
   listed in [step 7 of the release guide](RELEASING.md#each-release).
   Attach the wheel, the original PyPI sdist, the direct and Homebrew copies
   under their printed names, and `SHA256SUMS` covering those four files.
   Follow steps 7 and 8 to verify the draft before the maintainer publishes it.

## Save the public responses by hand

For the draft names above, save the JSON bodies from these URLs in one
directory. Use the matching tag for another version. Preserve each file's
modification time when copying it.

| File | GET URL |
| --- | --- |
| `pypistats.json` | <https://pypistats.org/api/packages/telos-verify/recent> |
| `docker-hub-pull-count.json` | <https://hub.docker.com/v2/repositories/teloslabsai/telos-verify/> |
| `github-release-download-count.json` | <https://api.github.com/repos/TELOS-Labs-AI/telos-verify/releases/tags/v0.1.0> |
| `brew-analytics.json` | <https://formulae.brew.sh/api/analytics/install/30d.json> |

From the repository root, check the map and read the saved responses.

```sh
python3 -B tools/listings/gen.py --check && python3 -B tools/attribution/counts.py path/to/responses
```

The counter prints a tab-separated table. Each `as-of` is the saved file's
modification time in UTC. It indicates when the snapshot was saved. Registry
reporting periods and update times can differ. For a local example, use
`tests/fixtures/attribution` as the directory. Its data is synthetic.

The generator exits 1 for drift in check mode. Invalid metadata exits 2 before
any listing is written. A missing or malformed response, absent or ambiguous
match, or invalid count MUST produce `unavailable` for the affected measurement
and exit 2. Other measurements remain visible. Only an explicit zero counts
as zero. With all four sources available the counter exits 0, including when
MCP shows `unavailable` by design.
Missing or extra channels, non-string field values and a `count_source`
that does not match its channel cause exit 2 before the table is printed.
Only `mcp-registry` accepts `none`.

## Interpretation

- The brew analytics row uses `channels.brew.tap_formula` from the release
  metadata, currently `telos-labs-ai/tap/telos-verify`. The 30-day report
  includes upgrades and reinstalls. A new tap may be absent before its first
  installs. Expect `unavailable` and exit 2 in that case.
  Users can opt out. Keep it separate from downloads of the brew asset.
- PyPI includes uv, uvx and any image builds that download the package.
  Separating pip from mirrors requires the PyPI BigQuery field
  `details.installer.name`. The recent response cannot make that split.
- The **GitHub Action** uses pip to install `telos-verify[signed]` at the
  release version. Downloads from PyPI land in the **pip** count. Repeated CI
  runs can raise that count, while cache hits can avoid a download.
- The **pre-commit** Python hook installs the checked-out repository with pip
  and adds `cryptography`. The checkout itself produces no PyPI download of
  `telos-verify`. If a hook environment fetches `telos-verify` from PyPI,
  that download lands in the **pip** count. Neither integration has a separate
  counter, so the pip figure cannot tell how many times either ran.
- MCP registries expose no listing install count. Installs reach the underlying
  package or image registry, which cannot identify the listing that referred
  them. A Claude Code plugin in an author's own marketplace provides no
  author usage signal. Repository clones cannot establish plugin installs.
- Downloads, pulls and installs measure operations with different windows.
  Do not sum them or infer unique users.
