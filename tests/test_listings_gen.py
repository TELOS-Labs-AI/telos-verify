"""Exercise both CLI modes in disposable trees, including the hidden hook file."""

import contextlib
import hashlib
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

from tools.attribution import brew_asset
from tools.listings import gen

ROOT = Path(__file__).resolve().parents[1]
GEN = Path("tools/listings/gen.py")
FIXTURES = ROOT / "tests/fixtures/listings"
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
            shutil.copyfile(FIXTURES / path.name, path)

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

    def test_live_metadata_matches_fixtures_between_releases(self):
        live = tomllib.loads((ROOT / "release/release.toml").read_text(encoding="utf-8"))
        fixture = tomllib.loads(self.release.read_text(encoding="utf-8"))
        for field in ("version", "status", "sdist_url", "sdist_sha256"):
            del live[field], fixture[field]
        self.assertEqual(live, fixture, "if this change is intended, update tests/fixtures/listings/")

        live = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        fixture = tomllib.loads(self.project.read_text(encoding="utf-8"))
        del live["project"]["version"], fixture["project"]["version"]
        self.assertEqual(live, fixture, "if this change is intended, update tests/fixtures/listings/")

    def test_golden(self):
        self.invoke(0)
        self.assertEqual(self.outputs(), files(GOLDEN))
        self.invoke(0)
        self.assertEqual(self.outputs(), files(GOLDEN))

    def test_check_does_not_repair_drift(self):
        self.invoke(1, "--check")
        self.assertFalse(self.out.exists())
        self.invoke(0)
        self.invoke(0, "--check")
        self.assertTrue((self.out / "channels.json").is_file())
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
        asset = f"telos-verify-brew-{version}.tar.gz"
        channels = json.loads((self.out / "channels.json").read_text())
        self.assertEqual(channels["brew"]["artifact"], asset)
        repo = tomllib.loads(self.release.read_text())["repository"]
        self.assertIn(f'url "{repo}/releases/download/v{version}/{asset}"', formula)
        self.assertNotIn(url, formula)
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
                if key == "channels":
                    self.assert_closed(lambda: self.release.write_text(
                        self.release.read_text().split("[channels.", 1)[0]))
                else:
                    self.assert_closed(lambda: self.change(self.release, **{key: None}))

    def test_invalid_channels_write_nothing(self):
        def edit(old, new):
            text = self.release.read_text()
            self.assertIn(old, text)
            self.release.write_text(text.replace(old, new, 1))

        for old, new in (
            ("[channels.pip]", "[channels.npm]"),
            ("[channels.pip]", "[channels.npm]\n[channels.pip]"),
            ("[channels.pip]", "[channels]\nnpm = 42\n[channels.pip]"),
            ("[channels.pip]", '[channels.pip]\nextra = "unknown"'),
            ('artifact = "telos-verify"', 'artifact = " "'),
            ('artifact = "telos-verify"', 'artifact = 42'),
            ('artifact = "telos-verify"', 'artifact = "other-package"'),
            ('counted_at = "PyPI"', 'counted_at = ""'),
            ('tap_formula = ', '# tap_formula = '),
            ('tap_formula = "telos-labs-ai/tap/telos-verify"', 'tap_formula = ""'),
            ('notes = "Package downloads last month, including uv and uvx."', 'notes = ""'),
            ('count_source = "pypistats"', 'count_source = "unknown"'),
            ('count_source = "pypistats"', 'count_source = "none"'),
            ('count_source = "none"', 'count_source = "pypistats"'),
            ("telos-verify-brew-{version}", "telos-verify-{version}"),
            ("telos-verify-brew-{version}", "telos-verify-0.1.0"),
            ("telos-verify-brew-{version}", "../other"),
        ):
            with self.subTest(old=old, new=new):
                self.assert_closed(lambda: edit(old, new))
        self.assert_closed(lambda: self.release.write_text(
            self.release.read_text().split("[channels.mcp-registry]", 1)[0]))
        for key in ("artifact", "counted_at", "count_source", "notes"):
            with self.subTest(missing=key):
                self.assert_closed(lambda: edit(f"{key} = ", f"# {key} = "))
        self.assert_closed(lambda: edit("telos-verify-brew-{version}", "telos_verify-{version}"),
                           status="release", sdist_url=URL, sdist_sha256=PIN)

    def test_brew_asset_comes_from_metadata(self):
        self.change(self.release, status="release", sdist_url=URL, sdist_sha256=PIN)
        self.release.write_text(self.release.read_text().replace("telos-verify-brew-", "tap-only-")
                               .replace("telos-labs-ai/tap/", "other/tap/"))
        self.invoke(0)
        channels = json.loads((self.out / "channels.json").read_text())
        self.assertEqual(channels["brew"]["tap_formula"], "other/tap/telos-verify")
        formula = (self.out / "Formula/telos-verify.rb").read_text()
        self.assertIn('/tap-only-0.1.0.tar.gz"', formula)

    def test_release_assets_require_version_placeholder(self):
        for prefix in ("telos-verify-brew-", "telos-verify-"):
            for version in ("", "0.0.9", "0.1.0"):
                with self.subTest(prefix=prefix, version=version):
                    def invalidate():
                        text = self.release.read_text()
                        template = prefix + "{version}.tar.gz"
                        self.assertEqual(text.count(template), 1)
                        self.release.write_text(text.replace(template, prefix + version + ".tar.gz"))
                    self.assert_closed(invalidate, status="release", sdist_url=URL, sdist_sha256=PIN)

    def prepare_sdist(self):
        tool = Path("tools/attribution/brew_asset.py")
        (self.root / tool).parent.mkdir(parents=True)
        shutil.copyfile(ROOT / tool, self.root / tool)
        sdist = self.root / "telos_verify-0.1.0.tar.gz"
        content = b"synthetic sdist\x00\xff"
        sdist.write_bytes(content)
        digest = hashlib.sha256(content).hexdigest()
        self.change(self.release, status="release", sdist_url=URL, sdist_sha256=digest)
        self.release.write_text(self.release.read_text().replace("telos-verify-brew-", "tap-only-")
                               .replace("telos-verify-{version}", "direct-{version}"))
        return sdist

    def build_asset(self, sdist, rc, *options, by_path=False):
        tool = ["tools/attribution/brew_asset.py"] if by_path else ["-m", "tools.attribution.brew_asset"]
        result = subprocess.run([sys.executable, "-B", *tool, *options, sdist],
                                cwd=self.root, capture_output=True, text=True)
        self.assertEqual(result.returncode, rc, result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        if rc:
            self.assertEqual(result.stdout, "")
            return result.stderr
        return result.stdout

    def test_local_brew_copy(self):
        sdist = self.prepare_sdist()
        valid = self.release.read_text()
        for options, name in (((), "tap-only-0.1.0.tar.gz"), (("--direct",), "direct-0.1.0.tar.gz")):
            asset = self.root / name
            for invalid in ("mismatch", "draft", "existing"):
                with self.subTest(name=name, invalid=invalid):
                    asset.unlink(missing_ok=True)
                    self.release.write_text(valid)
                    output = self.build_asset(sdist, 0, *options)
                    digest = hashlib.sha256(sdist.read_bytes()).hexdigest()
                    self.assertEqual(output, f"{digest} {asset}\n")
                    self.assertEqual(asset.read_bytes(), sdist.read_bytes())
                    self.assertFalse(asset.samefile(sdist))
                    if invalid == "existing":
                        asset.write_bytes(b"existing release asset")
                        error = self.build_asset(sdist, 2, *options)
                        self.assertIn("was not checked", error)
                        self.assertIn("move", error)
                        self.assertIn("rerun", error)
                        self.assertEqual(asset.read_bytes(), b"existing release asset")
                        continue
                    asset.unlink()
                    if invalid == "mismatch":
                        self.change(self.release, sdist_sha256=PIN)
                    else:
                        self.change(self.release, status="draft")
                    before = files(self.root)
                    error = self.build_asset(sdist, 2, *options)
                    self.assertIn("SHA-256" if invalid == "mismatch" else "release", error)
                    self.assertEqual(files(self.root), before)

    def test_asset_by_path_names_module(self):
        sdist = self.prepare_sdist()
        self.build_asset(sdist, 0)
        (self.root / "tap-only-0.1.0.tar.gz").unlink()
        before = files(self.root)
        error = self.build_asset(sdist, 2, by_path=True)
        self.assertEqual(len(error.splitlines()), 1)
        self.assertIn("-m tools.attribution.brew_asset", error)
        self.assertEqual(files(self.root), before)

    def test_changed_copy_refused(self):
        sdist = self.prepare_sdist()
        asset = self.root / "tap-only-0.1.0.tar.gz"
        copyfile = shutil.copyfile
        link = Path.hardlink_to
        original_open = Path.open

        def corrupt_copy(source, staged):
            copyfile(source, staged)
            staged.write_bytes(b"damaged during copy")

        def link_asset(destination, staged):
            if fault == "after hash":
                staged.write_bytes(b"damaged after hashing")
            link(destination, staged)
            if fault == "replaced":
                destination.unlink()
                destination.write_bytes(b"unrelated file")

        def open_file(path, *args, **kwargs):
            if fault == "unreadable" and path == asset:
                raise PermissionError("unreadable destination")
            return original_open(path, *args, **kwargs)

        for fault in ("during copy", "after hash", "replaced", "unreadable"):
            with (
                self.subTest(fault=fault),
                mock.patch.object(gen, "ROOT", self.root),
                mock.patch.object(sys, "argv", ["brew_asset", str(sdist)]),
                contextlib.redirect_stdout(io.StringIO()) as output,
                contextlib.redirect_stderr(io.StringIO()) as error,
            ):
                asset.unlink(missing_ok=True)
                self.assertEqual(brew_asset.main(), 0)
                self.assertEqual(asset.read_bytes(), sdist.read_bytes())
                asset.unlink()
                output.seek(0)
                output.truncate()
                copy = corrupt_copy if fault == "during copy" else copyfile
                with mock.patch.object(shutil, "copyfile", copy), \
                        mock.patch.object(Path, "open", open_file), \
                        mock.patch.object(Path, "hardlink_to", autospec=True, side_effect=link_asset) as publish:
                    self.assertEqual(brew_asset.main(), 2)
                self.assertEqual(publish.call_count, 0 if fault == "during copy" else 1)
                self.assertIn("unreadable destination" if fault == "unreadable" else "SHA-256", error.getvalue())
                self.assertEqual(output.getvalue(), "")
                if fault == "replaced":
                    self.assertEqual(asset.read_bytes(), b"unrelated file")
                else:
                    self.assertFalse(asset.exists())

    def test_rejects_invalid_metadata(self):
        for changes in (dict(status="ready"), dict(version="999.0.1"), dict(description="Drift"),
                        dict(authors=[]), dict(keywords=["ok", 7]), dict(pypi="other"),
                        dict(sdist_url="file:///tmp/source"), dict(sdist_sha256="bad")):
            with self.subTest(changes=changes):
                self.assert_closed(lambda: self.change(self.release, **changes))
        for suffix in ('extra = "unknown"\n', 'invalid = [\n'):
            with self.subTest(suffix=suffix):
                self.assert_closed(lambda: self.release.write_text(suffix + self.release.read_text()))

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
