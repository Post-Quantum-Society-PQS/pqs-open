# SPDX-License-Identifier: Apache-2.0
"""rules.py: the two rules versions, and the control-0 scanner (classify.py) pinned by its hash."""
import hashlib
import os
import sys
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "exposure-scanner"))

import classify  # noqa: E402
import rules  # noqa: E402

# SHA-256 of exposure-scanner/classify.py. control-0's rules are frozen, so any change to the file must be deliberate
# and must update this value. Last changed for the source release: Keccak-256 imported from ecrecover.py, comments.
CLASSIFY_SHA256 = "b523e53b4511d55911d9c3859e9c2c9fa63ea70ad2cd6ff57008a928ce39d6cc"


class TestS02(unittest.TestCase):
    def test_rules_known_and_frozen(self):
        self.assertEqual(rules.RULES, ("control-0", "control-1"))

    def test_classify_exports_importable(self):
        self.assertEqual(rules.CONTROL0_EXPORTS, ("Scanner", "cost", "summarise", "describe_node"))
        for name in rules.CONTROL0_EXPORTS:
            self.assertTrue(callable(getattr(classify, name)), name)

    def test_classify_untouched(self):
        with open(os.path.join(REPO, "exposure-scanner", "classify.py"), "rb") as fh:
            self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), CLASSIFY_SHA256)


if __name__ == "__main__":
    unittest.main()
