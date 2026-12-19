"""Run the generated shell commands offline with the real project entry point."""

import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import textwrap
import tomllib
import unittest

from tests import test_s3_conformance as s3
from tests.test_bundle import Ed25519PrivateKey, bundle, raw_pub, receipt
from tools.listings import gen

ROOT = Path(__file__).resolve().parents[1]
PROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]


class Consumers(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        # Mirror the console-script call convention without invoking pip or a package index.
        module, func = PROJECT["scripts"]["telos-verify"].split(":")
        cli = self.work / "telos-verify"
        cli.write_text(f"#!{sys.executable} -B\nfrom {module} import {func}\nraise SystemExit({func}())\n")
        cli.chmod(0o755)
        self.env = dict(os.environ, PYTHONPATH=str(ROOT), PATH=f"{self.work}:{os.environ['PATH']}")
        self.action = (ROOT / "action.yml").read_text()
        self.hook = (ROOT / ".pre-commit-hooks.yaml").read_text()
        self.hook_cmd = shlex.split(self.hook.split("entry: |\n")[1].split("\n  files:")[0])

    def command(self, args, rc, *, error=None, **env):
        p = subprocess.run(args, cwd=self.work, env={**self.env, **env},
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(p.returncode, rc, p.stdout + p.stderr)
        self.assertNotIn("Traceback", p.stderr)
        if error:
            self.assertIn(error, p.stderr)
        return p.stdout

    def test_installed_entry_point(self):
        out = self.command(["telos-verify", "--list-checks"], 0)
        self.assertIn("CHECK TV-", out)

    def test_install_dependencies(self):
        self.assertEqual(PROJECT["optional-dependencies"]["signed"], ["cryptography"])
        self.assertIn(f'python3 -m pip install "telos-verify[signed]=={PROJECT["version"]}"', self.action)
        self.assertIn("language: python", self.hook)
        self.assertIn('additional_dependencies: ["cryptography"]', self.hook)
        formula = gen.formula(gen.load())
        self.assertIn('depends_on "cryptography"', formula)
        self.assertIn("from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey", formula)
        self.assertIn('resource "hatchling"', formula)
        self.assertIn("hatchling-1.27.0-py3-none-any.whl", formula)
        for name in ("packaging", "pathspec", "pluggy", "trove-classifiers"):
            self.assertIn(f'resource "{name}"', formula)
        self.assertIn('ENV["PIP_NO_INDEX"] = "1"', formula)
        self.assertIn("venv.pip_install resources", formula)
        self.assertIn("venv.pip_install_and_link buildpath, build_isolation: false", formula)

    def make_bundles(self):
        priv = Ed25519PrivateKey.generate()
        (self.work / "maker.pub").write_text(raw_pub(priv).hex())
        doc = bundle(priv)
        good, bad = "bundle-0123abcd.telos.json", "bundle-99999999.telos.json"
        (self.work / good).write_text(json.dumps(doc))
        doc["receipts"][1]["payload"]["action_name"] = "changed"
        (self.work / bad).write_text(json.dumps(doc))
        return good, bad

    def run_action(self, rc, **inputs):
        # Read the env bindings from the generated step. Never run the installation step.
        output = self.work / "outputs"
        output.write_text("")
        values = {"json": "true", "bundle": "auto", "key": "", **inputs}
        env = {k: values[v] for k, v in re.findall(r"(\w+): \$\{\{ inputs\.(\w+) \}\}", self.action)}
        script = textwrap.dedent(self.action.split("run: |\n")[1].split("      shell:")[0])
        out = self.command(["bash", "-eo", "pipefail", "-c", script], rc,
                           GITHUB_OUTPUT=str(output), **env)
        self.assertEqual(output.read_text(), f"exit-code={rc}\n")
        return out

    def test_action_bundle(self):
        self.assertIn("  key:\n", self.action)
        self.assertIn("  bundle:\n", self.action)
        self.assertIn("  exit-code:\n", self.action)
        self.assertIn("value: ${{ steps.verify.outputs.exit-code }}", self.action)
        self.assertIn("id: verify", self.action)
        good, bad = self.make_bundles()
        arbitrary = "-arbitrary proof.data"
        (self.work / arbitrary).write_bytes((self.work / good).read_bytes())
        for path, mode, key, rc, verdict in (
                (good, "auto", "maker.pub", 0, "VERIFIED"),
                (arbitrary, "true", "maker.pub", 0, "VERIFIED"),
                (bad, "auto", "maker.pub", 1, "FAILED"),
                (good, "auto", "", 2, "INCOMPLETE")):
            with self.subTest(path=path, key=key):
                result = json.loads(self.run_action(rc, path=path, bundle=mode, key=key))
                self.assertEqual(result["input"]["kind"], "bundle")
                self.assertEqual((result["exit_code"], result["verdict"]), (rc, verdict))

    def test_action_receipt_and_options(self):
        path = "-stats-bundle.json"
        (self.work / path).write_bytes((ROOT / "vectors/sample-receipt.json").read_bytes())
        self.assertIn("VERIFIED", self.run_action(0, path=path, json="false"))
        forced = "bundle-abcdef12.telos.json"
        (self.work / forced).write_bytes((self.work / path).read_bytes())
        self.assertIn("VERIFIED", self.run_action(0, path=forced, bundle="false", json="false"))
        for invalid in ({"path": ""}, {"json": "yes"}, {"bundle": "maybe"}):
            self.assertEqual(self.run_action(2, **{"path": path, **invalid}), "")

    def test_key_requires_signed_receipt(self):
        priv = Ed25519PrivateKey.generate()
        (self.work / "maker.pub").write_text(raw_pub(priv).hex())
        unsigned = self.work / "unsigned-receipt.json"
        unsigned.write_bytes((ROOT / "vectors/sample-receipt.json").read_bytes())
        signed = self.work / "signed-receipt.json"
        signed.write_text(json.dumps(receipt(json.loads(unsigned.read_bytes())["payload"], priv)))

        with self.subTest(consumer="action"):
            good = json.loads(self.run_action(0, path=signed.name, key="maker.pub"))
            self.assertEqual(good["verdict"], "VERIFIED")
            self.assertEqual(good["origin"]["state"], "established")
            bad = json.loads(self.run_action(2, path=unsigned.name, key="maker.pub"))
            self.assertEqual(bad["verdict"], "INCOMPLETE")
            self.assertIn("TV-SIG-008", {check["id"] for check in bad["checks"]})
        for args in (["--key", "maker.pub"], ["--key=maker.pub"]):
            with self.subTest(consumer="hook", args=args):
                cmd = self.hook_cmd + args
                self.assertIn("VERIFIED", self.command(cmd + [signed.name], 0))
                self.assertIn("TV-SIG-008", self.command(cmd + [unsigned.name], 2))

    def test_key_rejects_self_rooted_bundle_named_as_receipt(self):
        trusted = s3.Key()
        (self.work / "trusted.pub").write_text(trusted.raw.hex())
        signed = self.work / "signed-receipt.json"
        signed.write_text(json.dumps(s3.signed(trusted)))
        root, _, _, chain, certs, registry = s3.anchored_world()
        disguised = self.work / "self-rooted-receipt.json"
        disguised.write_text(json.dumps(s3.bundle(root, chain, certs, registry)))

        with self.subTest(consumer="action"):
            good = json.loads(self.run_action(0, path=signed.name, key="trusted.pub"))
            self.assertEqual(good["verdict"], "VERIFIED")
            bad = json.loads(self.run_action(2, path=disguised.name, key="trusted.pub"))
            self.assertEqual(bad["verdict"], "INCOMPLETE")
            self.assertIn("TV-LOAD-002", {check["id"] for check in bad["checks"]})
        with self.subTest(consumer="hook"):
            cmd = self.hook_cmd + ["--key", "trusted.pub"]
            self.assertIn("VERIFIED (SIGNED", self.command(cmd + [signed.name], 0))
            out = self.command(cmd + [disguised.name], 2)
            self.assertIn("INCOMPLETE:", out)
            self.assertIn("INCOMPLETE [TV-LOAD-002]", out)
            self.assertNotIn("VERIFIED", out)

    def test_hook_repeated_keys(self):
        good, _ = self.make_bundles()
        (self.work / "other.pub").write_text(raw_pub(Ed25519PrivateKey.generate()).hex())
        maker, other = ["--key", "maker.pub"], ["--key", "other.pub"]
        for args in (maker + other, other + maker, ["--key=maker.pub", "--key=other.pub"]):
            with self.subTest(args=args):
                self.assertIn("VERDICT: VERIFIED", self.command(self.hook_cmd + args + [good], 0))
        self.assertIn("TV-ORIGIN-002", self.command(self.hook_cmd + other + [good], 1))

    def test_hook_files(self):
        pattern = re.search(r"files: '(.+)'", self.hook)[1]
        for path in (".telos/bundle-1234abcd.telos.json", "receipt.json", "dir/sample-receipt.json"):
            self.assertRegex(path, pattern)
        for path in ("stats-bundle.json", "package.bundle.json", "bundle-stats.json",
                     "dir/bundle-deadbeef.json", "bundle-1234abcd.telos.json.bak"):
            self.assertNotRegex(path, pattern)

    def test_hook_key_and_all_failures(self):
        cmd = self.hook_cmd
        good, bad = self.make_bundles()
        keyed = cmd + ["--key", "maker.pub"]
        self.assertIn("VERDICT: VERIFIED", self.command(keyed + [good], 0))
        self.assertIn("VERDICT: FAILED", self.command(keyed + [bad], 1))
        self.assertIn("TV-ORIGIN-001", self.command(cmd + [good], 2))
        receipt = "sample-receipt.json"
        (self.work / receipt).write_bytes((ROOT / "vectors/sample-receipt.json").read_bytes())
        self.assertIn("VERIFIED", self.command(cmd + [receipt], 0))
        missing = "missing-receipt.json"
        for paths in ([bad, missing, good], [missing, bad, good]):
            out = self.command(keyed + paths, 1)
            self.assertIn(bad, out)
            self.assertIn(missing, out)
            self.assertIn("VERDICT: VERIFIED", out)
        self.command(keyed, 2)
        for args in (["--key", "", good], ["--key=", good], ["--key"]):
            with self.subTest(args=args):
                self.command(cmd + args, 2, error="Expected a public key path")
