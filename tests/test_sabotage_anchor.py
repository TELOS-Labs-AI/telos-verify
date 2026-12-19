"""The sabotage harness's catastrophic control must find the real CLI entrypoint."""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import sabotage_harness as h  # noqa: E402

CLI = h.REPO / "telos_verify_lib" / "cli.py"


class CatastrophicAnchor(unittest.TestCase):
    def test_anchor_matches_current_cli_once(self):
        src = CLI.read_text(encoding="utf-8")
        broken = h.catastrophic_source(src)
        self.assertNotEqual(broken, src)
        self.assertEqual(broken.count("catastrophic harness validation"), 1)
        # The raise lands inside main(), directly after its def line.
        i = broken.index(h.S0_ANCHOR)
        self.assertTrue(broken[i + len(h.S0_ANCHOR):].lstrip("\n").startswith(
            '    raise RuntimeError("catastrophic harness validation")'))

    def test_missing_anchor_fails_closed(self):
        with self.assertRaises(AssertionError):
            h.catastrophic_source("def other():\n    pass\n")


if __name__ == "__main__":
    unittest.main()
