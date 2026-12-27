from __future__ import annotations

import pathlib
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
PAGES = [ROOT / "README.md", ROOT / "docs" / "REFERENCE.md"]
README = PAGES[0].read_text(encoding="utf-8")
LINKED_FROM_OUTSIDE = {"anchored-mode", "signed-receipts", "structure-and-field-checks", "from-a-repository-checkout"}


def headings(page):
    text = re.sub(r"```.*?```", "", page.read_text(encoding="utf-8"), flags=re.S)
    return {re.sub(r"[^\w\- ]", "", line.lower()).replace(" ", "-")
            for line in re.findall(r"^#+ (.+)$", text, re.M)}


def broken_links(page, text=None):
    out = []
    for target in re.findall(r"\]\(([^)\s]+)\)", text or page.read_text(encoding="utf-8")):
        if "://" in target:
            continue
        name, _, anchor = target.partition("#")
        held = (page.parent / name).resolve() if name else page
        if not held.is_file() or (anchor and anchor not in headings(held)):
            out.append(target)
    return out


class Links(unittest.TestCase):
    def test_every_relative_link_and_heading_exists(self):
        for page in PAGES:
            with self.subTest(page=page.name):
                self.assertEqual(broken_links(page), [])
                self.assertEqual(broken_links(page, "[a](LICENCE-not-there) [b](#not-a-heading)"),
                                 ["LICENCE-not-there", "#not-a-heading"])

    def test_headings_that_other_pages_link_to_stay(self):
        self.assertLessEqual(LINKED_FROM_OUTSIDE, headings(PAGES[0]))


class Commands(unittest.TestCase):
    def setUp(self):
        held = tempfile.TemporaryDirectory()
        self.addCleanup(held.cleanup)
        self.clone = pathlib.Path(held.name) / "telos-verify"
        self.clone.mkdir()
        for name in ("telos_verify.py", "telos_sign.py"):
            shutil.copy(ROOT / name, self.clone)
        for name in ("telos_verify_lib", "vectors"):
            shutil.copytree(ROOT / name, self.clone / name, ignore=shutil.ignore_patterns("__pycache__"))
        self.commands = [line for block in re.findall(r"```bash\n(.*?)```", README, re.S)
                         for line in block.splitlines() if "telos_" in line and line.startswith("python3")]

    def ask(self, command, code):
        self.assertIn(command, self.commands)
        return self.also(command, code)

    def also(self, command, code):
        p = subprocess.run([sys.executable, "-B", *shlex.split(command)[1:]], cwd=self.clone,
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, code, p.stdout + p.stderr)
        return p.stdout

    def alter(self, path):
        text = path.read_text(encoding="utf-8")
        self.assertEqual(text.count("0.92"), 1)
        path.write_text(text.replace("0.92", "0.99"), encoding="utf-8")

    def shown(self, out):
        blocks = [b.strip() for kind, b in re.findall(r"^```(\w*)\n(.*?)^```$", README, re.S | re.M) if not kind]
        self.assertTrue([b for b in blocks if b.rstrip(".") in out], out)

    def test_the_sample_passes_and_the_altered_sample_fails(self):
        plain = "python3 telos_verify.py vectors/sample-receipt.json --quiet"
        self.shown(self.ask(plain, 0).splitlines()[0])
        self.alter(self.clone / "vectors/sample-receipt.json")
        self.shown(self.also(plain.replace(" --quiet", ""), 1))

    def test_a_folder_without_its_newest_receipts_passes_until_the_head_is_given(self):
        self.assertIn("with the newest receipts removed, the rest still passes unless you give `--expected-head`", README)
        plain = "python3 telos_verify.py vectors/valid"
        pinned = plain + " --expected-head-file vectors/valid/HEAD.sha256"
        self.also(plain, 0)
        self.also(pinned, 0)
        sorted((self.clone / "vectors/valid").glob("*.json"))[-1].unlink()
        self.also(plain, 0)
        self.assertIn("FAIL [TV-HEAD-001]", self.also(pinned, 1))

    def test_the_practice_key_signs_and_only_that_key_passes(self):
        for command in self.commands[1:3]:
            self.ask(command, 0)
        check = self.commands[3]
        self.shown(self.ask(check, 0))
        signed = self.clone.parent / "telos-try/signed/sample-receipt.json"
        self.also("python3 telos_sign.py keygen --out-dir ../other", 0)
        self.assertIn("FAILED", self.also(check.replace("telos-try/telos-public", "other/telos-public"), 1))
        self.assertIn("INCOMPLETE", self.also(check.partition(" --key")[0], 2))
        self.alter(signed)
        self.assertIn("FAILED", self.also(check, 1))

    def test_require_signature_refuses_an_unsigned_receipt(self):
        self.also("python3 telos_sign.py keygen --out-dir ../telos-try", 0)
        more = " --require-signature --key ../telos-try/telos-public-key.pem"
        self.assertIn("INCOMPLETE", self.also("python3 telos_verify.py vectors/sample-receipt.json" + more, 2))


if __name__ == "__main__":
    unittest.main()
