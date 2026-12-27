"""Pin the approved TES and Witness definitions in the reference page."""

import unittest
from pathlib import Path

README = (Path(__file__).resolve().parents[1] / "docs" / "REFERENCE.md").read_bytes()


class ReadmeTerms(unittest.TestCase):
    def test_definitions_are_exact_lines(self):
        lines = README.splitlines()
        for definition in (
            b"- **TES** is the TELOS AI agent in the demo, and a TES download "
            b"is a record of a session with that agent.",
            b"- **Witness** is the signer whose public keys in the Record of Trust "
            b"let you check signatures on TES session records.",
        ):
            with self.subTest(definition=definition):
                self.assertIn(definition, lines)

    def test_retired_wording_is_absent(self):
        for phrase in (b"TES** is the TELOS service", b"for checking session attestations"):
            with self.subTest(phrase=phrase):
                self.assertNotIn(phrase, README)


if __name__ == "__main__":
    unittest.main()
