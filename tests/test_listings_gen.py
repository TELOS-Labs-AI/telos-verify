"""Exercise both CLI modes in disposable trees, including the hidden hook file."""

import contextlib
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest import mock

from tools.listings import gen

ROOT = Path(__file__).resolve().parents[1]
GEN = Path("tools/listings/gen.py")
GOLDEN = ROOT / "tests/golden/listings"
URL = "https://files.pythonhosted.org/packages/source/t/telos-verify/telos_verify-0.1.0.tar.gz"
PIN = "ab09" * 16
AT_ROOT = (".pre-commit-hooks.yaml", "CITATION.cff", "action.yml")


def files(root):
    return {p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}


class Listings(unittest.TestCase):
    def setUp(self):
        tree = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(tree.cleanup)
        self.root = Path(tree.name)
        (self.root / GEN).parent.mkdir(parents=True)
        shutil.copyfile(ROOT / GEN, self.root / GEN)
        self.project = self.root / "pyproject.toml"
        self.release = self.root / "release/release.toml"
        self.release.parent.mkdir()
        self.out = self.release.parent / "listings"
        self.reset_inputs()

    def reset_inputs(self):
        for path in (self.release, self.project):
            shutil.copyfile(ROOT / path.relative_to(self.root), path)

    def output_path(self, name):
        return (self.root if str(name) in AT_ROOT else self.out) / name

    def outputs(self):
        return {**files(self.out), **{Path(n): self.output_path(n).read_bytes() for n in AT_ROOT}}

    def invoke(self, expected, *args, cwd=None):
        result = subprocess.run([sys.executable, "-B", GEN, *args], cwd=cwd or self.root,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, expected, result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def change(self, path, **fields):
        text = path.read_text(encoding="utf-8")
        for key, value in fields.items():
            line = "" if value is None else f"{key} = {json.dumps(value)}"
            text, count = re.subn(rf"^{key} = .*$", lambda _: line, text, flags=re.M)
            self.assertEqual(count, 1)
        path.write_text(text, encoding="utf-8")

    def test_repository_listings_are_current(self):
        self.invoke(0, "--check", cwd=ROOT)

    def test_golden(self):
        # Keep the reference draft stable across package version bumps.
        self.change(self.project, version="0.1.0")
        self.change(self.release, version="0.1.0", status="draft", sdist_url="", sdist_sha256="")
        self.invoke(0)
        self.assertEqual(self.outputs(), files(GOLDEN))
        self.invoke(0)
        self.assertEqual(self.outputs(), files(GOLDEN))

    def test_check_does_not_repair_drift(self):
        self.invoke(1, "--check")
        self.assertFalse(self.out.exists())
        self.invoke(0)
        self.invoke(0, "--check")
        for name, content in self.outputs().items():
            with self.subTest(name=name):
                target = self.output_path(name)
                self.invoke(0, "--check")
                target.write_bytes(content.replace(b"\n", b"\r\n"))
                self.invoke(1, "--check")
                self.assertEqual(target.read_bytes(), content.replace(b"\n", b"\r\n"))
                target.unlink()
                self.invoke(1, "--check")
                self.assertFalse(target.exists())
                target.write_bytes(content)
        extra = self.out / "obsolete.yml"
        extra.write_bytes(b"obsolete\n")
        self.invoke(1, "--check")
        self.assertEqual(extra.read_bytes(), b"obsolete\n")
        unrelated = self.root / "handwritten.yml"
        unrelated.write_bytes(b"retain\n")
        self.invoke(0)
        self.assertFalse(extra.exists())
        self.assertEqual(unrelated.read_bytes(), b"retain\n")
        self.invoke(0, "--check")

    def test_root_drift_from_release(self):
        self.invoke(0)
        self.invoke(0, "--check")
        old = self.outputs()
        self.change(self.release, version="0.2.0")
        self.change(self.project, version="0.2.0")
        self.invoke(0)
        for name in AT_ROOT:
            with self.subTest(name=name):
                target = self.root / name
                self.invoke(0, "--check")
                current = target.read_bytes()
                target.write_bytes(old[Path(name)])
                self.invoke(1, "--check")
                target.write_bytes(current)

    def test_release_and_version_bump(self):
        version = "1.2.3-rc.1+build.7"
        url = URL.replace("0.1.0", "1.2.3rc1+build.7")
        self.change(self.project, version=version)
        self.change(self.release, version=version, status="release", sdist_url=url, sdist_sha256=PIN)
        self.invoke(0)
        self.invoke(0, "--check")
        for name, content in self.outputs().items():
            self.assertIn(version.encode(), content, name)
            self.assertNotIn(b"0.1.0", content, name)
        formula = (self.out / "Formula/telos-verify.rb").read_text()
        self.assertIn(f'url "{url}"', formula)
        self.assertIn(f'sha256 "{PIN}"', formula)
        self.assertNotIn("Draft", formula)

    def assert_closed(self, invalidate, **baseline):
        self.reset_inputs()
        self.change(self.release, **baseline)
        self.invoke(0)
        self.invoke(0, "--check")
        # Make every output distinguishable from a rewrite of the valid baseline.
        for name in self.outputs():
            self.output_path(name).write_bytes(b"keep me\n")
        invalidate()
        before = files(self.root)
        self.invoke(2)
        self.assertEqual(files(self.root), before)
        self.invoke(2, "--check")
        self.assertEqual(files(self.root), before)

    def test_required_fields(self):
        for key in tomllib.loads(self.release.read_text()):
            with self.subTest(key=key):
                self.assert_closed(lambda: self.change(self.release, **{key: None}))

    def test_rejects_invalid_metadata(self):
        for changes in (dict(status="ready"), dict(version="999.0.1"), dict(description="Drift"),
                        dict(authors=[]), dict(keywords=["ok", 7]), dict(pypi="other"),
                        dict(sdist_url="file:///tmp/source"), dict(sdist_sha256="bad")):
            with self.subTest(changes=changes):
                self.assert_closed(lambda: self.change(self.release, **changes))
        for suffix in ('extra = "unknown"\n', 'invalid = [\n'):
            with self.subTest(suffix=suffix):
                self.assert_closed(lambda: self.release.write_text(self.release.read_text() + suffix))

    def test_semver_independent_of_project_match(self):
        for version in ("1.2", "01.2.3", "1.2.3-01", "1.2.3+", "1.2.3-rc..1"):
            with self.subTest(version=version):
                def invalidate():
                    self.change(self.release, version=version)
                    self.change(self.project, version=version)
                self.assert_closed(invalidate)

    def test_release_requires_url_and_digest(self):
        for changes in (dict(sdist_url=""), dict(sdist_sha256=""), dict(sdist_sha256="f" * 63),
                        dict(sdist_sha256="f" * 65), dict(sdist_sha256="g" * 64)):
            with self.subTest(changes=changes):
                self.assert_closed(lambda: self.change(self.release, **changes),
                                   status="release", sdist_url=URL, sdist_sha256=PIN)

    def test_invalid_project(self):
        self.assert_closed(self.project.unlink)
        self.assert_closed(lambda: self.project.write_text("project = 7\n"))

    def test_project_name_and_license(self):
        for change in (dict(name="other"), dict(license="MIT")):
            with self.subTest(change=change):
                self.assert_closed(lambda: self.change(self.project, **change))

    def test_url_checks(self):
        for url in ("http://example.org", "https://user@example.org"):
            with self.subTest(url=url):
                self.assert_closed(lambda: self.change(self.release, homepage=url))

    def test_ruby_interpolation(self):
        self.invoke(0)
        self.change(self.release, homepage="https://example.org/#{version}")
        self.invoke(0)
        self.assertIn(r'homepage "https://example.org/\#{version}"',
                      (self.out / "Formula/telos-verify.rb").read_text())

    def test_lowercase_digest(self):
        self.assert_closed(lambda: self.change(self.release, sdist_sha256=PIN.upper()),
                           status="release", sdist_url=URL, sdist_sha256=PIN)

    def test_sdist_project_and_percent_decoding(self):
        self.change(self.project, version="0.2.0")
        url = URL.replace("0.1.0", "0.2.0")
        self.change(self.release, version="0.2.0", status="release", sdist_url=url, sdist_sha256=PIN)
        self.invoke(0)
        self.invoke(0, "--check")
        self.change(self.release, sdist_url=url.replace("telos_verify", "telos%5Fverify"))
        self.invoke(0)
        self.invoke(0, "--check")
        before = self.outputs()
        for name in ("other", "telos_verify_extra"):
            with self.subTest(name=name):
                self.change(self.release, sdist_url=url.replace("telos_verify", name))
                self.invoke(2)
                self.invoke(2, "--check")
                self.assertEqual(self.outputs(), before)

    def test_sdist_filename(self):
        for url in (URL, URL + "?v=0.2.0", URL.replace("0.1.0", "10.2.0"),
                    URL.replace("0.1.0", "0.2.0-rc.1")):
            with self.subTest(url=url):
                def invalidate():
                    self.change(self.project, version="0.2.0")
                    self.change(self.release, version="0.2.0", sdist_url=url)
                self.assert_closed(invalidate, status="release", sdist_url=URL, sdist_sha256=PIN)

    def test_missing_tomllib(self):
        self.invoke(0)
        self.invoke(0, "--check")
        before = files(self.root)
        script = ("import runpy,sys; sys.modules['tomllib']=None; "
                  "runpy.run_path('tools/listings/gen.py', run_name='__main__')")
        for args in ([], ["--check"]):
            p = subprocess.run([sys.executable, "-B", "-c", script, *args],
                               cwd=self.root, capture_output=True, text=True)
            self.assertEqual(p.returncode, 2, p.stderr)
            self.assertIn("tomllib", p.stderr)
            self.assertNotIn("Traceback", p.stderr)
            self.assertEqual(files(self.root), before)

    def test_write_errors_restore_previous_set(self):
        self.invoke(0)
        self.invoke(0, "--check")
        self.change(self.release, version="0.2.0")
        self.change(self.project, version="0.2.0")
        for method, missing in (("write_bytes", False), ("replace", False), ("replace", True)):
            with self.subTest(method=method, missing=missing):
                if missing:
                    (self.root / "CITATION.cff").unlink()
                before = files(self.root)
                original = getattr(Path, method)

                def fail_on_action(path, target):
                    installing = method == "write_bytes" or target == self.root / "action.yml"
                    if path.name == "action.yml" and installing:
                        raise OSError("injected storage failure")
                    return original(path, target)

                err = io.StringIO()
                with (
                    mock.patch.object(gen, "ROOT", self.root),
                    mock.patch.object(sys, "argv", ["gen"]),
                    mock.patch.object(Path, method, fail_on_action),
                    contextlib.redirect_stderr(err),
                ):
                    self.assertEqual(gen.main(), 2)
                self.assertIn("injected storage failure", err.getvalue())
                self.assertEqual(files(self.root), before)

    def test_blocked_formula_directory(self):
        self.invoke(0)
        self.invoke(0, "--check")
        shutil.rmtree(self.out / "Formula")
        (self.out / "Formula").write_text("blocked")
        (self.root / "action.yml").write_text("keep me")
        before = files(self.root)
        self.invoke(2)
        self.assertEqual(files(self.root), before)

    def test_root_directory_is_not_owned(self):
        self.invoke(0)
        self.invoke(0, "--check")
        path = self.root / "action.yml"
        path.unlink()
        path.mkdir()
        (path / "other").write_text("untouched")
        before = files(self.root)
        self.invoke(2)
        self.assertEqual(files(self.root), before)
