"""Exercise the offline counter with saved, synthetic registry responses."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
COUNTS = Path("tools/attribution/counts.py")
FIXTURES = ROOT / "tests/fixtures/attribution"
GITHUB = "github-release-download-count"
DOCKER = "docker-hub-pull-count"
EXPECTED = {
    ("pip", "pypistats"): ("telos-verify", "117"),
    ("docker", DOCKER): ("teloslabsai/telos-verify", "543"),
    ("brew", GITHUB): ("telos-verify-brew-0.1.0.tar.gz", "17"),
    ("github-release", GITHUB): ("telos-verify-0.1.0.tar.gz", "42"),
    ("brew", "brew-analytics"): ("telos-labs-ai/tap/telos-verify", "1234"),
    ("mcp-registry", "none"): ("io.github.TELOS-Labs-AI/telos-verify", "unavailable"),
}


class Attribution(unittest.TestCase):
    def setUp(self):
        tree = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(tree.cleanup)
        self.inputs = Path(tree.name) / "responses"
        self.script = Path(tree.name) / COUNTS
        self.script.parent.mkdir(parents=True)
        shutil.copyfile(ROOT / COUNTS, self.script)
        self.channels = Path(tree.name) / "release/listings/channels.json"
        self.channels.parent.mkdir(parents=True)
        shutil.copyfile(ROOT / "tests/golden/listings/channels.json", self.channels)
        self.reset_inputs()

    def reset_inputs(self):
        shutil.copytree(FIXTURES, self.inputs, dirs_exist_ok=True)
        for path in self.inputs.iterdir():
            os.utime(path, (1704067200, 1704067200))

    def execute(self, rc):
        output = io.StringIO()
        errors = io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors), \
                patch.object(sys, "argv", [str(self.script), str(self.inputs)]), \
                patch("socket.socket", side_effect=AssertionError("socket attempted")) as sock, \
                self.assertRaises(SystemExit) as exit_code:
            runpy.run_path(str(self.script), run_name="__main__")
        sock.assert_not_called()
        self.assertNotIn("Traceback", errors.getvalue())
        self.assertEqual(exit_code.exception.code, rc, errors.getvalue() + output.getvalue())
        return output.getvalue()

    def invoke(self, rc=0):
        header, *lines = self.execute(rc).splitlines()
        self.assertEqual(header, "channel\tartifact\tcount\tsource\tas-of")
        self.assertEqual(len(lines), len(EXPECTED))
        rows = {}
        for line in lines:
            channel, artifact, count, source, as_of = line.split("\t")
            rows[channel, source] = (artifact, count)
            if not rc and source != "none":
                self.assertEqual(as_of, "2024-01-01T00:00:00Z")
        self.assertEqual(rows.keys(), EXPECTED.keys())
        return rows

    def test_pypistats_last_month(self):
        self.assertEqual(self.invoke()["pip", "pypistats"], ("telos-verify", "117"))

    def test_docker_repository_pulls(self):
        self.assertEqual(self.invoke()["docker", DOCKER], ("teloslabsai/telos-verify", "543"))

    def test_github_counts_assets_separately(self):
        rows = self.invoke()
        for channel in ("brew", "github-release"):
            self.assertEqual(rows[channel, GITHUB], EXPECTED[channel, GITHUB])

    def test_brew_analytics_exact_tap(self):
        self.assertEqual(self.invoke()["brew", "brew-analytics"], ("telos-labs-ai/tap/telos-verify", "1234"))
        channels = json.loads(self.channels.read_text())
        channels["brew"]["tap_formula"] = "other/tap/telos-verify"
        self.channels.write_text(json.dumps(channels))
        self.assertEqual(self.invoke()["brew", "brew-analytics"], ("other/tap/telos-verify", "8888"))

    def test_incomplete_map_refused_before_printing(self):
        valid = self.channels.read_text()
        channels = json.loads(valid)
        cases = {f"missing {key}": {k: v for k, v in channels.items() if k != key}
                 for key in channels}
        cases["empty"] = {}
        cases["extra"] = {**channels, "extra": channels["pip"]}
        for case, invalid in cases.items():
            with self.subTest(case=case):
                self.channels.write_text(valid)
                self.assertEqual(self.invoke(), EXPECTED)
                self.channels.write_text(json.dumps(invalid))
                self.assertEqual(self.execute(2), "")

    def test_invalid_channel_values_refused_before_printing(self):
        valid = self.channels.read_text()
        for channel, field, value in (
            ("brew", "artifact", 42),
            ("brew", "tap_formula", None),
            ("docker", "counted_at", False),
            ("github-release", "notes", []),
            ("pip", "count_source", {}),
            ("pip", "count_source", "unknown"),
            ("pip", "count_source", "none"),
            ("mcp-registry", "count_source", "pypistats"),
        ):
            with self.subTest(channel=channel, field=field, value=value):
                self.channels.write_text(valid)
                self.assertEqual(self.invoke(), EXPECTED)
                channels = json.loads(valid)
                channels[channel][field] = value
                self.channels.write_text(json.dumps(channels))
                self.assertEqual(self.execute(2), "")

    def test_deep_json(self):
        depth = sys.getrecursionlimit() + 100
        nested = "[" * depth + "0" + "]" * depth
        self.assertEqual(self.invoke(), EXPECTED)
        (self.inputs / "pypistats.json").write_text(nested)
        expected = EXPECTED.copy()
        expected["pip", "pypistats"] = ("telos-verify", "unavailable")
        self.assertEqual(self.invoke(2), expected)
        self.reset_inputs()
        self.assertEqual(self.invoke(), EXPECTED)
        self.channels.write_text(nested)
        self.assertEqual(self.execute(2), "")

    def test_offline_table_includes_uncountable_mcp(self):
        self.assertEqual(self.invoke(), EXPECTED)

    def test_reads_asset_name_from_channel_map(self):
        self.assertEqual(self.invoke(), EXPECTED)
        self.channels.write_text(self.channels.read_text().replace("telos-verify-brew-0.1.0", "other"))
        self.assertEqual(self.invoke()["brew", GITHUB], ("other.tar.gz", "900"))

    def test_explicit_zero(self):
        path = self.inputs / "pypistats.json"
        path.write_text(path.read_text().replace("117", "0"))
        os.utime(path, (1704067200, 1704067200))
        self.assertEqual(self.invoke()["pip", "pypistats"][1], "0")

    def test_missing_and_malformed_alongside_good_sources(self):
        for source in {s for _, s in EXPECTED} - {"none"}:
            for bad in (None, "{", "[]", "{}"):
                with self.subTest(source=source, bad=bad):
                    self.reset_inputs()
                    self.assertEqual(self.invoke(), EXPECTED)
                    path = self.inputs / f"{source}.json"
                    if bad is None:
                        path.unlink()
                    else:
                        path.write_text(bad)
                    rows = self.invoke(2)
                    for key, (artifact, count) in EXPECTED.items():
                        expected = "unavailable" if key[1] == source else count
                        self.assertEqual(rows[key], (artifact, expected))

    def test_invalid_value_only_affects_its_row(self):
        for channel, source, old, bad in (
            ("pip", "pypistats", "117", "true"),
            ("pip", "pypistats", "117", '117, "last_month": 0'),
            ("pip", "pypistats", "telos-verify", "another-project"),
            ("docker", DOCKER, "543", "-1"),
            ("docker", DOCKER, "543", '543, "extra": NaN'),
            ("docker", DOCKER, "teloslabsai", "another-owner"),
            ("brew", "brew-analytics", "1,234", "1,2,34"),
            ("brew", "brew-analytics", "telos-labs-ai", "unrelated"),
            ("brew", "brew-analytics", "other/tap", "telos-labs-ai/tap"),
            ("brew", GITHUB, "17", "null"),
            ("brew", GITHUB, "other.tar.gz", "telos-verify-brew-0.1.0.tar.gz"),
            ("github-release", GITHUB, "42", "4.2"),
            ("github-release", GITHUB, "telos-verify-0.1.0", "other"),
        ):
            with self.subTest(source=source, bad=bad):
                self.reset_inputs()
                self.assertEqual(self.invoke(), EXPECTED)
                path = self.inputs / f"{source}.json"
                path.write_text(path.read_text().replace(old, bad))
                expected = EXPECTED.copy()
                expected[channel, source] = (expected[channel, source][0], "unavailable")
                self.assertEqual(self.invoke(2), expected)
