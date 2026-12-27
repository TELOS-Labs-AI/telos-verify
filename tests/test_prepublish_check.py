"""Exercise the release checks without invoking pip or contacting GitHub."""

import contextlib
import io
import re
import subprocess
import sys
import tomllib
import unittest
from pathlib import Path
from unittest.mock import Mock, call, patch

from tools.release import prepublish_check as check

BASE = "https://github.com/TELOS-Labs-AI/telos-verify/blob/v"
URLS = [BASE + "1.2.3/" + path for path in ("first.md", "docs/second.md")]
README = f"[first]({URLS[0]}) [other]({BASE}1.2.30/skip.md) [second]({URLS[1]})"
PACKAGES = ["telos-receipt[native]==0.1.3", "telos-verify==1.2.3"]


class PrepublishCheck(unittest.TestCase):
    def exercise(self, pip=(0, 0), http=(200, 200), failed=None, readme=README, urls=URLS,
                 stage="post"):
        runner = Mock(side_effect=[rc if isinstance(rc, Exception) else subprocess.CompletedProcess([], rc)
                                   for rc in pip])
        fetch = Mock(side_effect=http)
        output = io.StringIO()
        with patch.object(check, "README") as source, contextlib.redirect_stdout(output):
            source.read_text.return_value = readme
            rc = check.main(["--stage", stage, "--version", "1.2.3"], runner=runner, fetch=fetch)
        self.assertEqual(rc, 0 if failed is None else 1, output.getvalue())
        if stage == "pre":
            runner.assert_called_once()
            source.read_text.assert_not_called()
            fetch.assert_not_called()
            packages = PACKAGES[:1]
            labels = packages
        else:
            packages = PACKAGES
            self.assertEqual(fetch.call_args_list, [call(url) for url in urls])
            labels = packages + (urls or ["README.md"])
        self.assertEqual([c.args[0] for c in runner.call_args_list], [
            [sys.executable, "-m", "pip", "download", package, "--no-deps", "--no-cache-dir"]
            for package in packages
        ])
        lines = output.getvalue().splitlines()
        self.assertEqual(len(lines), len(labels))
        for label, line in zip(labels, lines):
            self.assertIn(label, line)
            self.assertTrue(line.startswith("FAIL " if label == failed else "OK "), line)

    def test_pre_only_checks_receipt(self):
        project = Path(__file__).resolve().parents[1] / "pyproject.toml"
        with project.open("rb") as source:
            extras = tomllib.load(source)["project"]["optional-dependencies"]
        self.assertEqual(PACKAGES[:1], extras["session"])
        for error in (1, OSError("pip unavailable")):
            with self.subTest(error=error):
                self.exercise(stage="pre", pip=(0,))
                self.exercise(stage="pre", pip=(error,), failed=PACKAGES[0])

    def test_stage_required_and_known(self):
        for args in ([], ["--stage", "other"]):
            with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()):
                runner, fetch = Mock(), Mock()
                with self.assertRaises(SystemExit) as error:
                    check.main(["--version", "1.2.3", *args], runner=runner, fetch=fetch)
                self.assertEqual(error.exception.code, 2)
                runner.assert_not_called()
                fetch.assert_not_called()

    def test_release_check_order(self):
        guide = Path(__file__).resolve().parents[1] / "docs/RELEASING.md"
        steps = guide.read_text(encoding="utf-8").split("## Each release\n", 1)[1]
        before_two, rest = steps.split("\n2. ", 1)
        step_eight, _ = rest.split("\n8. ", 1)[1].split("\n9. ", 1)
        for stage, section in [("pre", before_two), ("post", step_eight)]:
            with self.subTest(stage=stage):
                self.assertIn(f"--stage {stage} --version {{version}}", section)
        with self.subTest(stage="merge"):
            self.assertIn(
                "Run the same check before merging the release README to public `main`, "
                "and do not merge until it exits 0. Start step 2 right after the merge.",
                " ".join(before_two.split()),
            )
        with self.subTest(stage="follow-up"):
            self.assertIn("any follow-up README change for this release", " ".join(step_eight.split()))

    def test_receipt_unavailable(self):
        for error in (1, OSError("pip unavailable")):
            with self.subTest(error=error):
                self.exercise()
                self.exercise(pip=(error, 0), failed=PACKAGES[0])

    def test_verifier_unavailable(self):
        self.exercise()
        self.exercise(pip=(0, 1), failed=PACKAGES[1])

    def test_each_broken_link_fails_the_run(self):
        for statuses, url in [((404, 200), URLS[0]), ((200, 404), URLS[1]),
                              ((503, 200), URLS[0]), ((204, 200), URLS[0]),
                              ((200, 302), URLS[1])]:
            with self.subTest(statuses=statuses):
                self.exercise()
                self.exercise(http=statuses, failed=url)

    def test_fetch_exception(self):
        self.exercise()
        self.exercise(http=(TimeoutError("offline"), 200), failed=URLS[0])

    def test_no_matching_links(self):
        self.exercise()
        self.exercise(readme=f"[old]({BASE}1.2.2/old.md)", urls=[], failed="README.md")

    def test_a_broken_link_in_the_reference_page_fails_the_run(self):
        with patch.object(check, "REFERENCE") as page:
            page.read_text.return_value = f"[third]({BASE}1.2.3/third.md)"
            more = [*URLS, BASE + "1.2.3/third.md"]
            self.exercise(http=(200, 200, 200), urls=more)
            self.exercise(http=(200, 200, 404), urls=more, failed=more[-1])

    def test_repository_readme_links(self):
        root = Path(__file__).resolve().parents[1]
        readme = "\n".join((root / name).read_text(encoding="utf-8") for name in ("README.md", "docs/REFERENCE.md"))
        paths = ["REVIEWING.md", "telos_verify.py", "docs/ATTRIBUTION.md", "docs/SPEC_NOTE.md"]
        links = re.findall(r"github\.com/TELOS-Labs-AI/telos-verify/(?:blob|tree|raw)/([^/\s)]+)/([^\s)#]+)", readme)
        self.assertCountEqual(links, [("main", path) for path in paths])
        for path in paths:
            with self.subTest(path=path):
                self.assertTrue((root / path).is_file())
