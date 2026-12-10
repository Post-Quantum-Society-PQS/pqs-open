# SPDX-License-Identifier: Apache-2.0
"""The method note says how it was frozen: first before the pilots, amended after them, frozen again before any reading
of the 500. Its amendments section exists and names the first freeze's hash."""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NOTE = os.path.join(ROOT, "docs", "release", "release-two-method.md")
FIRST = "6d3e7cf4314fc49c510e7a8a5216df37e67749534ddf12780d611bf809494ff4"   # the record written before the first pilot
HEAD = "## Amendments since the first freeze\n"


class Amendments(unittest.TestCase):
    def setUp(self):
        with open(NOTE, encoding="utf-8") as f:
            self.text = f.read()

    def test_the_section_exists_and_names_the_first_hash(self):
        self.assertEqual(self.text.count(HEAD), 1)
        section = self.text.split(HEAD, 1)[1].split("\n## ", 1)[0]
        self.assertIn(FIRST, section)
        self.assertIn("made after the pilots' output had been seen", section)
        self.assertGreater(len(re.findall(r"^- ", section, re.M)), 1, "the section lists the amendments")

    def test_no_sentence_says_frozen_before_the_first_live_read(self):
        self.assertNotIn("before the first live read", " ".join(self.text.split()))


if __name__ == "__main__":
    unittest.main()
