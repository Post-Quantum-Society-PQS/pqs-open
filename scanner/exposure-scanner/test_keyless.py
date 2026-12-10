# SPDX-License-Identifier: Apache-2.0
import unittest

from keyless import is_keyless


class Keyless(unittest.TestCase):
    def test_list(self):
        for a in ("0x" + "0" * 40, "0x000000000000000000000000000000000000dEaD",
                  "0xdead000000000000000042069420694206942069", "0x" + "0" * 39 + "1", "0x" + "0" * 36 + "ffff"):
            self.assertTrue(is_keyless(a), a)
        for a in ("0x" + "0" * 35 + "10000", "0x" + "1" * 40, "0xdead", "eip155:1:0x" + "0" * 40, None, 0):
            self.assertFalse(is_keyless(a), a)


if __name__ == "__main__":
    unittest.main()
