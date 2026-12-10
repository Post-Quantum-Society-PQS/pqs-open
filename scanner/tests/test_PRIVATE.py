# SPDX-License-Identifier: Apache-2.0
"""rpc.add_private: keyed endpoints go first in their chain's list, and their URL never reaches a log or an error."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "exposure-scanner"))
import net  # noqa: E402
import rpc  # noqa: E402

URL = "https://some-name.quiknode.pro/SECRETTOKEN/"


class Private(unittest.TestCase):
    def setUp(self):
        for urls in [v[-1] for v in (*rpc.CHAINS.values(), *rpc.EVIDENCE.values())]:
            self.addCleanup(urls.__setitem__, slice(None), list(urls))
        saved = set(rpc.SECRETS)          # add_private fills a module set: later tests must not see these keys
        self.addCleanup(lambda: (rpc.SECRETS.clear(), rpc.SECRETS.update(saved)))

    def add(self, text):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write(text)
        self.addCleanup(os.unlink, f.name)
        rpc.add_private(f.name)

    def test_goes_first_and_placeholders_are_skipped(self):
        before = list(rpc.EVIDENCE["base"][1])
        self.add("# comment\n\nethereum %s\nbase PASTE-HERE\n" % URL)
        self.assertEqual(rpc.ENDPOINTS[0], URL)
        self.assertEqual(rpc.chosen(rpc.ENDPOINTS, ["quiknode.pro"]), [URL])
        self.assertEqual(rpc.EVIDENCE["base"][1], before)

    def test_a_bad_line_is_refused_without_showing_the_url(self):
        for bad in ("etherium %s\n" % URL, "ethereum http://plain.example/SECRETTOKEN\n"):
            with self.assertRaises(ValueError) as e:
                self.add(bad)
            self.assertNotIn("SECRETTOKEN", str(e.exception))

    def test_no_host_serves_two_chains(self):
        lists = [(n, v[-1]) for n, v in (*rpc.CHAINS.items(), *rpc.EVIDENCE.items())]
        seen = {}
        for name, urls in lists:
            for u in urls:
                self.assertEqual(seen.setdefault(net.host(u), name), name, net.host(u))
        with self.assertRaises(ValueError) as e:
            self.add("ethereum %s\nbase %s\n" % (URL, URL.replace("SECRETTOKEN", "SECRETTOKEN/base")))
        self.assertNotIn("SECRETTOKEN", str(e.exception))

    def test_a_failing_keyed_endpoint_shows_its_host_only(self):
        said = []

        def down(url, payload, timeout):
            raise OSError("connection refused")
        with self.assertRaises(rpc.RpcError) as e:
            rpc.Rpc(endpoints=[URL], pause=0, transport=down, log=said.append)._send([("eth_blockNumber", [])])
        text = str(e.exception) + " ".join(said)
        self.assertIn("some-name.quiknode.pro", text)
        self.assertNotIn("SECRETTOKEN", text)
        self.assertEqual(net.host(URL), "some-name.quiknode.pro")


if __name__ == "__main__":
    unittest.main()
