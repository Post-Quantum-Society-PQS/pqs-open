# SPDX-License-Identifier: Apache-2.0
"""endpoints.py: the file probe.py reads, equal to rpc.py's Ethereum list; an existing file is never replaced."""
import contextlib
import io
import json
import os
import tempfile
import unittest

import endpoints
import probe
import rpc


class Endpoints(unittest.TestCase):
    def test_writes_rpc_list_probe_accepts_and_never_overwrites(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "endpoints.json")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(endpoints.main(["--out", out]), 0)
            with open(out) as f:
                got = json.load(f)
            self.assertEqual(got, {"eip155:1": rpc.ENDPOINTS})
            probe.check_endpoints(got)                                   # raises if probe would refuse it
            with open(out, "w") as f:
                f.write("kept")
            with contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(endpoints.main(["--out", out]), 2)
            self.assertIn("refused", err.getvalue())
            with open(out) as f:
                self.assertEqual(f.read(), "kept")


if __name__ == "__main__":
    unittest.main()
