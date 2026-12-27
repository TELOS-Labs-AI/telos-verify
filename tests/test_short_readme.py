from __future__ import annotations

import json
import pathlib
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_bundle import bundle  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
PAGES = [ROOT / "README.md", ROOT / "docs" / "REFERENCE.md"]
README = PAGES[0].read_text(encoding="utf-8")
TABLE_ROWS = 5
OPTION = r"(?<![\w-])--[a-z][\w-]*"
UNSIGNED_PASSES = ""
KINDS = {"SIGNED": "which kind: signed,", "UNSIGNED INTEGRITY ONLY": "unsigned integrity only",
         "MIXED AUTHENTICATION": "a mix of the two", "SELF-ROOTED TEST BUNDLE": "a test bundle under its own key"}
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

    def shown(self, number, out):
        blocks = [b.strip() for kind, b in re.findall(r"^```(\w*)\n(.*?)^```$", README, re.S | re.M) if not kind]
        start, cut, _ = blocks[number].partition("...")
        if cut:
            self.assertRegex(start, r":\s?$")
        self.assertTrue([line for line in out.splitlines() if line == start or cut and line.startswith(start)], out)

    def trusted(self):
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        self.also("python3 telos_sign.py keygen --out-dir ../trusted", 0)
        held = self.clone.parent / "trusted"
        self.also("python3 telos_sign.py sign vectors/valid --key ../trusted/telos-signing-key.pem --out ../trusted/folder", 0)
        maker = load_pem_private_key((held / "telos-signing-key.pem").read_bytes(), None)
        (held / "bundle.json").write_text(json.dumps(bundle(maker)), encoding="utf-8")
        return {"PATH": "../trusted/folder", "FOLDER": "../trusted/folder", "FILE": "../trusted/bundle.json",
                "trusted.pub": "../trusted/telos-public-key.pem",
                "sha256:...": (self.clone / "vectors/valid/HEAD.sha256").read_text(encoding="ascii").strip()}

    def test_every_command_in_the_table_runs(self):
        table = README.partition("## Commands")[2].partition("\n## ")[0]
        told = re.findall(r"^\| .+ \| (add )?`([^`]+)` \|$", table, re.M)
        self.assertEqual([command for add, command in told if add], ["--json"])
        self.assertEqual(len(told), TABLE_ROWS)
        names = self.trusted()
        for add, command in told:
            if add:
                continue
            with self.subTest(command):
                program, *words = shlex.split(command.replace("python3 telos_verify.py", "telos-verify"))
                self.assertEqual(program, "telos-verify")
                command = shlex.join(["python3", "telos_verify.py", *[names.get(word, word) for word in words]])
                if "--key" not in words:
                    command = command.replace("../trusted/folder", "vectors/valid")
                self.also(command, 0)
                self.assertEqual(json.loads(self.also(command + " --json", 0))["exit_code"], 0)

    def test_every_option_on_the_page_exists(self):
        known = set(re.findall(OPTION, self.also("python3 telos_verify.py --help", 0)))
        for part in ("keygen", "sign"):
            known |= set(re.findall(OPTION, self.also(f"python3 telos_sign.py {part} --help", 0)))
        named = set(re.findall(OPTION, README))
        self.assertIn("--expected-head", named)
        self.assertEqual(named - known, set())

    def test_the_page_names_every_field_that_can_change_unnoticed(self):
        named, = re.findall(r"\(((?:`\w+`, )+`\w+`)\) are outside the fingerprint and the signature", README)
        self.also("python3 telos_sign.py keygen --out-dir ../k", 0)
        self.also("python3 telos_sign.py sign vectors/sample-receipt.json --key ../k/telos-signing-key.pem --out ../k/signed", 0)
        for source, more in ((self.clone / "vectors/sample-receipt.json", UNSIGNED_PASSES),
                             (self.clone.parent / "k/signed/sample-receipt.json", " --key ../k/telos-public-key.pem")):
            with self.subTest(source.parent.name):
                good, free = json.loads(source.read_text(encoding="utf-8")), set()
                changed = self.clone / "changed.json"
                for field, value in [(None, None), *good.items()]:
                    held = json.loads(json.dumps(good))
                    if field == "payload":
                        held[field]["composite_score"] = 0.99
                    elif field:
                        held[field] = value[:-1] + chr(ord(value[-1]) ^ 1) if isinstance(value, str) else "x"
                    changed.write_text(json.dumps(held), encoding="utf-8")
                    p = subprocess.run([sys.executable, "-B", "telos_verify.py", "changed.json", *shlex.split(more)],
                                       cwd=self.clone, capture_output=True, text=True, timeout=60)
                    if field is None:
                        self.assertEqual(p.returncode, 0, p.stdout)
                    elif p.returncode == 0:
                        free.add(field)
                self.assertEqual(free, set(re.findall(r"\w+", named)))

    def test_the_sample_passes_and_the_altered_sample_fails(self):
        plain = "python3 telos_verify.py vectors/sample-receipt.json --quiet"
        self.shown(0, self.ask(plain, 0).splitlines()[0])
        self.alter(self.clone / "vectors/sample-receipt.json")
        self.shown(1, self.also(plain.replace(" --quiet", ""), 1))

    def test_a_folder_without_its_newest_receipts_passes_until_the_head_is_given(self):
        self.assertIn("with the newest receipts removed, the rest still passes unless you give `--expected-head` or `--expected-head-file`", README)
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
        self.shown(2, self.ask(check, 0))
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


class Results(unittest.TestCase):
    def test_the_table_names_every_kind_of_pass(self):
        kinds = set(re.findall(r"VERIFIED \(([A-Z][A-Z -]+[A-Z]) — ", (ROOT / "telos_verify_lib/report.py").read_text(encoding="utf-8")))
        self.assertEqual(kinds, set(KINDS))
        row, = re.findall(r"^\| 0 \| `VERIFIED` \| (.+) \|$", README, re.M)
        for words in KINDS.values():
            self.assertIn(words, row)


if __name__ == "__main__":
    unittest.main()
