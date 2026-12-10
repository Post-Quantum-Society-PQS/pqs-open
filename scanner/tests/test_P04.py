# SPDX-License-Identifier: Apache-2.0
"""The clean-tree export `tools/clean_tree.py` (package P04; R-PUB-1 code, AT-CLEAN).

Every name, address and domain here is made up. The test builds its own trees and its own rows file;
it never reads `index/rows.json`.
"""
import base64
import contextlib
import gzip
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "exposure-scanner"))

_spec = importlib.util.spec_from_file_location("clean_tree", os.path.join(REPO, "tools", "clean_tree.py"))
clean_tree = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(clean_tree)

ADDR_A = "0xAbCdEf0123456789aBcDeF0123456789AbCdEf01"
ADDR_B = "0x00112233445566778899aAbBcCdDeEfF00112233"
ROWS = [
    {"row_id": "r1", "name": "Zorblax Finance", "category": "toy", "target": "eip155:1:" + ADDR_A,
     "address_source": "made up", "doc_urls": ["https://docs.zorblax.example/a"],
     "web_domains": ["docs.zorblax.example", "etherscan.io"]},
    {"row_id": "r2", "name": "Qz Protocol (Vault v2)", "category": "toy", "target": "eip155:1:" + ADDR_B,
     "address_source": "made up", "doc_urls": [], "web_domains": ["qzproto.example"]},
    {"row_id": "r3", "name": "Mox Labs", "category": "toy", "target": "eip155:1:0x" + "9" * 40,
     "address_source": "made up", "doc_urls": [], "web_domains": ["moxpay.com.au"]},
    {"row_id": "r4", "name": "Quillbeam Zorbit", "category": "toy", "target": "eip155:1:0x" + "8" * 40,
     "address_source": "made up", "doc_urls": [], "web_domains": []},
]
ADDR_C = "00a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3"
ROWS += [
    {"row_id": "r7", "name": "Harbor Vault", "category": "toy", "target": "eip155:1:0x" + "5" * 40,
     "address_source": "made up", "doc_urls": [], "web_domains": ["vault.example"]},
    {"row_id": "r8", "name": "Quorvex", "category": "toy", "target": "eip155:1:0x" + "4" * 40,
     "address_source": "made up", "doc_urls": [], "web_domains": ["qvx.example"]},
    {"row_id": "r9", "name": "Plover Nine", "category": "toy", "target": "eip155:1:0x" + ADDR_C,
     "address_source": "made up", "doc_urls": [], "web_domains": []},
    {"row_id": "r10", "name": "Gh Jk", "category": "toy", "target": "eip155:1:0x" + "3" * 40,
     "address_source": "made up", "doc_urls": [], "web_domains": []},
    {"row_id": "r11", "name": "Qrvex Labs", "category": "toy", "target": "eip155:1:0x" + "2" * 40,
     "address_source": "made up", "doc_urls": [], "web_domains": []},
]
DICT_WORDS = ["Finance", "labs", "protocol", "vault", "quillbeam"]

CLEAN = {
    "README.md": "A toy tool. It handles finance, labs, vaults and protocol upgrades safely.\n",
    "pkg/code.py": "# finance helper for the vault protocol, v2; see example.com\nX = 1\n",
}


class CleanTreeTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = self._tmp.name
        self.src = os.path.join(self.tmp, "src")
        self.out = os.path.join(self.tmp, "out")
        self.rows = os.path.join(self.tmp, "rows.json")
        with open(self.rows, "w") as f:
            json.dump(ROWS, f)
        self.write(CLEAN)
        self.listed = None  # None: every top-level entry of src at export time
        self._dict = clean_tree.DICT_PATH
        clean_tree.DICT_PATH = os.path.join(self.tmp, "words")
        with open(clean_tree.DICT_PATH, "w") as f:
            f.write("\n".join(DICT_WORDS) + "\n")

    def tearDown(self):
        clean_tree.DICT_PATH = self._dict
        self._tmp.cleanup()

    def write(self, files):
        for rel, data in files.items():
            path = os.path.join(self.src, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb" if isinstance(data, bytes) else "w") as f:
                f.write(data)

    def export(self, allow=None):
        entries = self.listed if self.listed is not None else sorted(os.listdir(self.src))
        lst = os.path.join(self.tmp, "list.txt")
        with open(lst, "w") as f:
            f.write("# allow-list\n\n" + "\n".join(entries) + "\n")
        allow_path = None
        if allow is not None:
            allow_path = os.path.join(self.tmp, "allow.txt")
            with open(allow_path, "w") as f:
                f.write("# exceptions\n" + "".join("%s | %s | %s\n" % e for e in allow))
        return clean_tree.export(self.src, self.out, lst, self.rows, allow_path)

    def copied(self):
        found = set()
        for d, _, names in os.walk(self.out):
            for n in names:
                found.add(os.path.relpath(os.path.join(d, n), self.out).replace(os.sep, "/"))
        return found

    def assertFails(self, files):
        self.write(files)
        self.assertEqual(self.export(), 1)

    # AT-CLEAN
    def test_golden_review_fixture_excluded(self):
        self.write({
            "index/internal/golden-r1.json": json.dumps({"row": "Zorblax Finance", "target": ADDR_A}),
            "index/reviews/r1-a.json": "review of Zorblax Finance",
            "docs/index-review.md": "Zorblax Finance review",
            "tests/fixtures/rec-r1.json": json.dumps({"address": ADDR_A.lower()}),
            "pkg/tests/test_zorblax_case.py": "NAME = 'Zorblax'\n",
            "exposure-scanner/out/results.md": "Zorblax",
            "out/x.txt": "Zorblax", "runs/r1/log.txt": "Zorblax",
            "pkg/cache-calls.json": json.dumps({"a": ADDR_A}),
            "pkg/__pycache__/code.cpython-314.pyc": b"\x00\x01binary",
            "tests/test_clean.py": "import unittest\n",
            "pkg/target/debug/x.txt": "Zorblax", "pkg/.git/HEAD": "Zorblax",
            "pkg/node_modules/m/i.js": "Zorblax", ".remember/n.md": "Zorblax",
        })
        self.assertEqual(self.export(), 0)
        self.assertEqual(self.copied(), set(CLEAN) | {"tests/test_clean.py"})

    def test_stray_name_fails(self):
        self.assertFails({"pkg/other.py": "x = 2  # copied from the zorblax deployment\n"})

    def test_address_case_variants(self):
        for i, variant in enumerate([ADDR_A, ADDR_A.lower(), ADDR_A.upper().replace("0X", "0x"), ADDR_A[2:].upper(),
                                     "eip155:1:" + ADDR_A.lower()]):
            with self.subTest(variant=i):
                self.out = os.path.join(self.tmp, "out%d" % i)
                self.write({"pkg/addr.py": "A = '%s'\n" % variant})
                self.assertEqual(self.export(), 1)

    def test_clean_tree_passes_with_common_words(self):
        self.assertEqual(self.export(), 0)
        self.assertEqual(self.copied(), set(CLEAN))

    def test_full_name_variants(self):
        for i, text in enumerate(["qz protocol", "QzProtocol", "qz_protocol", "QZ-PROTOCOL", "qz\n# protocol",
                                  "Qz%20Protocol", "Qz&#32;Protocol", "Qz​Protocol", "mox labs"]):
            with self.subTest(text=i):
                self.out = os.path.join(self.tmp, "out%d" % i)
                self.write({"pkg/n.py": "s = '''%s'''\n" % text})
                self.assertEqual(self.export(), 1)

    def test_distinctive_token_variants(self):
        for i, text in enumerate(["ZorblaxVault", "zorblax_v2", "ZORBLAX", "Zorb%6Cax", "zorbl\nax", "Zorbit", "quillbeam zorbit"]):
            with self.subTest(text=i):
                self.out = os.path.join(self.tmp, "out%d" % i)
                self.write({"pkg/n.py": "s = '''%s'''\n" % text})
                self.assertEqual(self.export(), 1)

    def test_short_token_alone_passes(self):
        # "qz" is under the minimum length: caught only as part of the full name.
        self.write({"pkg/n.py": "qz = 1  # the qz variable, mox too\n", "pkg/m.py": "moxie = 'moxie'\n",
                    "pkg/o.py": "# a quillbeam is an ordinary word in this dictionary\n"})
        self.assertEqual(self.export(), 0)

    def test_dictionary_fallback(self):
        # No dictionary: every run of 5 or more characters is checked alone (stricter); shorter ones not.
        clean_tree.DICT_PATH = os.path.join(self.tmp, "no-such-words")
        self.write({"pkg/o.py": "# labs\n", "README.md": "toy\n", "pkg/code.py": "X = 1\n"})
        self.assertEqual(self.export(), 0)
        for i, word in enumerate(["finance", "quillbeam"]):
            with self.subTest(word=word):
                self.out = os.path.join(self.tmp, "out%d" % i)
                self.assertFails({"pkg/o.py": "# a %s\n" % word})

    def test_dictionary_word_needs_five(self):
        # A run under 5 characters is never checked alone, even when not in the dictionary.
        ROWS.append({"row_id": "r5", "name": "Qrst Vault", "category": "toy", "target": "eip155:1:0x" + "7" * 40,
                     "address_source": "made up", "doc_urls": [], "web_domains": []})
        try:
            with open(self.rows, "w") as f:
                json.dump(ROWS, f)
            self.write({"pkg/o.py": "qrst = 1\n"})
            self.assertEqual(self.export(), 0)
        finally:
            ROWS.pop()

    def test_ordinary_host_label(self):
        # A host label that is an ordinary word is not checked alone; the full host always is.
        ROWS.append({"row_id": "r6", "name": "Plinth Quorvex", "category": "toy", "target": "eip155:1:0x" + "6" * 40,
                     "address_source": "made up", "doc_urls": [], "web_domains": ["docs.vault.example"]})
        try:
            with open(self.rows, "w") as f:
                json.dump(ROWS, f)
            self.write({"pkg/o.py": "# the vault\n"})
            self.assertEqual(self.export(), 0)
            self.out = os.path.join(self.tmp, "out2")
            self.assertFails({"pkg/o.py": "# https://vault.example/x\n"})
        finally:
            ROWS.pop()

    def test_second_level_suffix_label(self):
        self.assertFails({"pkg/o.py": "# moxpay.com.au\n"})

    def test_allow_exact_entry_passes(self):
        self.write({"pkg/form.py": "# form named after the zorbit origin\n"})
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(self.export([("pkg/form.py", "zorbit", "public origin")]), 0)
        self.assertIn(clean_tree.path_id("pkg/form.py") + ": 1 hits passed by exception", buf.getvalue())
        self.assertIn("pkg/form.py", self.copied())

    def test_allow_mismatch_and_stale_fail(self):
        # Each case fails for one reason only: every file but the one named holds no project term.
        self.write({"pkg/form.py": "# zorbit\n"})
        cases = [
            [("pkg/form.py", "zorbi", "term differs")],
            [("pkg/form.py", "zorbit", "ok"), ("pkg/form2.py", "zorbit", "path not exported")],
            [("pkg/form.py", "zorbit", "ok"), ("README.md", "zorbit", "term not hit there")],
            [("pkg/form.py", "zorbit", "ok"), ("pkg/addr.py", ADDR_A[2:].lower(), "address")],
            [("pkg/form.py", "zorbit")],
            [("pkg/form.py", "zorbit", "only this path")],  # pkg/two.py holds the same term, no entry
            [("pkg/form.py", "zorbit", "only this term")],  # pkg/form.py also holds another term
        ]
        for i, allow in enumerate(cases):
            with self.subTest(case=i):
                self.out = os.path.join(self.tmp, "out%d" % i)
                for rel in ("pkg/addr.py", "pkg/two.py"):
                    if os.path.exists(os.path.join(self.src, rel)):
                        os.remove(os.path.join(self.src, rel))
                self.write({"pkg/form.py": "# zorbit\n"})
                if i == 3:
                    self.write({"pkg/addr.py": "A = '%s'\n" % ADDR_A})
                if i == 5:
                    self.write({"pkg/two.py": "# zorbit\n"})
                if i == 6:
                    self.write({"pkg/form.py": "# zorbit and zorblax\n"})
                if i == 4:
                    path = os.path.join(self.tmp, "allow-bad.txt")
                    with open(path, "w") as f:
                        f.write("pkg/form.py | zorbit\n")
                    lst = os.path.join(self.tmp, "l.txt")
                    with open(lst, "w") as f:
                        f.write("pkg/\n")
                    self.assertEqual(clean_tree.export(self.src, self.out, lst, self.rows, path), 1)
                else:
                    self.assertEqual(self.export(allow), 1)

    def test_allow_file_not_exported(self):
        self.write({"pkg/form.py": "# zorbit\n", "pkg/allow.txt": "pkg/form.py | zorbit | origin\n"})
        self.listed = ["README.md", "pkg/"]
        lst = os.path.join(self.tmp, "l.txt")
        with open(lst, "w") as f:
            f.write("README.md\npkg/\n")
        with contextlib.redirect_stdout(io.StringIO()):
            rc = clean_tree.export(self.src, self.out, lst, self.rows, os.path.join(self.src, "pkg/allow.txt"))
        self.assertEqual(rc, 0)
        self.assertNotIn("pkg/allow.txt", self.copied())

    def test_only_listed_paths_read(self):
        self.write({"build/blob.bin": b"\x00\x01", "build/z.py": "# Zorblax Finance\n", "pkg2/a.py": "A = 1\n"})
        self.listed = ["README.md", "pkg/", "pkg2/a.py"]
        self.assertEqual(self.export(), 0)
        self.assertEqual(self.copied(), set(CLEAN) | {"pkg2/a.py"})

    def test_bad_list_entries_fail(self):
        os.makedirs(os.path.join(self.tmp, "sib"))
        os.symlink(os.path.join(self.tmp, "sib"), os.path.join(self.src, "linkdir"))
        for i, entries in enumerate([["pkg", "missing.py"], ["../sib"], ["/etc"], ["/pkg"], ["linkdir"], []]):
            with self.subTest(entries=i):
                self.listed = entries
                self.out = os.path.join(self.tmp, "out%d" % i)
                self.assertEqual(self.export(), 1)
                self.assertFalse(os.path.exists(self.out))

    def test_domain_fails(self):
        self.assertFails({"pkg/n.py": "URL = 'https://qzproto.example/x'\n"})

    def test_name_in_path_fails(self):
        self.assertFails({"pkg/zorblax/__init__.py": ""})

    def test_compressed_and_binary_refused(self):
        self.assertFails({"pkg/data.gz": gzip.compress(b"nothing here")})
        self.out = os.path.join(self.tmp, "out2")
        os.remove(os.path.join(self.src, "pkg/data.gz"))
        self.assertFails({"pkg/blob.bin": b"\x00\x01\x02"})
        self.out = os.path.join(self.tmp, "out3")
        os.remove(os.path.join(self.src, "pkg/blob.bin"))
        self.assertFails({"pkg/latin1.txt": "caf\xe9".encode("latin-1")})

    def test_symlink_not_copied(self):
        target = os.path.join(self.tmp, "outside.txt")
        with open(target, "w") as f:
            f.write("Zorblax Finance")
        os.symlink(target, os.path.join(self.src, "pkg", "link.txt"))
        self.assertEqual(self.export(), 0)
        self.assertEqual(self.copied(), set(CLEAN))

    def test_failed_export_leaves_no_tree(self):
        self.write({"pkg/other.py": "# Zorblax\n"})
        self.assertEqual(self.export(), 1)
        self.assertFalse(os.path.exists(self.out))

    def test_out_must_be_fresh_and_outside_src(self):
        os.makedirs(self.out)
        with open(os.path.join(self.out, "old.txt"), "w") as f:
            f.write("x")
        self.assertEqual(self.export(), 1)
        self.out = os.path.join(self.src, "export")
        self.assertEqual(self.export(), 1)

    def test_bad_rows_file_fails_closed(self):
        with open(self.rows, "w") as f:
            json.dump([], f)
        self.assertEqual(self.export(), 1)

    def test_cli(self):
        lst = os.path.join(self.tmp, "cli-list.txt")
        with open(lst, "w") as f:
            f.write("README.md\npkg/\n")
        self.assertEqual(clean_tree.main(["--list", lst, "--src", self.src, "--out", self.out, "--rows", self.rows]), 0)

    # Security review fixes (7 December).
    def each_fails(self, texts, rel="pkg/n.py"):
        for i, text in enumerate(texts):
            with self.subTest(case=i):
                self.out = os.path.join(self.tmp, "each%d" % i)
                self.write({rel: text})
                self.assertEqual(self.export(), 1)

    def test_subdomains_of_hosts(self):
        self.each_fails(["see https://docs.vault.example/x", "www.vault.example", "https://app.qvx.example/"])

    def test_unreadable_output_fails(self):
        old = os.umask(0o400)
        try:
            self.assertEqual(self.export(), 1)
        finally:
            os.umask(old)
        self.assertFalse(os.path.exists(self.out))

    def test_copied_equals_checked(self):
        real = clean_tree._put
        def put_and_hide(dest, data):
            real(dest, data)
            if dest.endswith("code.py"):
                os.rename(dest, os.path.join(os.path.dirname(dest), ".hidden-but-walked"))
                os.remove(os.path.join(os.path.dirname(dest), ".hidden-but-walked"))
        clean_tree._put = put_and_hide
        try:
            self.assertEqual(self.export(), 1)
        finally:
            clean_tree._put = real

    def test_address_forms(self):
        a = ADDR_C
        self.each_fails(["0x" + a.lstrip("0"), str(int(a, 16)), ", ".join("0x" + a[i:i + 2] for i in range(0, 40, 2)),
                         "".join("\\x" + a[i:i + 2] for i in range(0, 40, 2)), "0x" + "0" * 24 + a])

    def test_name_forms(self):
        self.each_fails(["Z\u00f3rblax", "Zorb\\u006cax", "Zorb\\x6cax", "Zorb%26%23108%3Bax", "Zorb&#37;6Cax",
                         "Zorb%25256Cax", "5a6f72626c6178", "Quorve\u0301x", "Zorb\ufe0flax",
                         "\uff3a\uff4f\uff52\uff42\uff4c\uff41\uff58"])

    def test_decoding_several_rounds(self):
        self.write({"pkg/n.py": "# x%252541 plain\n"})  # three rounds, settles, names nothing
        self.assertEqual(self.export(), 0)

    def test_second_level_suffix_host(self):
        self.write({"pkg/n.py": "# https://shop.com.au/\n"})  # the row's host is moxpay.com.au, not com.au
        self.assertEqual(self.export(), 0)

    def test_decoding_must_settle(self):
        self.each_fails(["x%" + "25" * 9 + "41 nothing named"])

    def test_lookalike_letters_fold(self):
        # Cyrillic and Greek letters that look Latin are folded to Latin, then searched like any view.
        self.each_fails(["Z" + chr(0x43E) + "rblax", "Qu" + chr(0x3BF) + "rvex", "v" + chr(0x430) + "ult.example",
                         chr(0x396) + "orbl" + chr(0x3B1) + "x"])

    def test_non_latin_text_passes(self):
        self.write({"pkg/n.py": "# a v" + chr(0x430) + "ult\n# \u65e5\u672c\u8a9e\u306e\u30c6\u30ad\u30b9\u30c8\n"
                                "# took 10\u00b5s, \u0394x = 3, \u03bb calculus\n"})
        self.assertEqual(self.export(), 0)

    # Retest rulings (7 December): number lists, base64, defanged hosts, build errors, leftovers.
    def test_number_lists(self):
        a = bytes.fromhex(ADDR_C)
        self.each_fails(["X = [" + ", ".join(str(b) for b in a) + "]", "let a: [u8; 20] = [" + ",".join(map(str, a)) + "];",
                         " ".join(map(str, a)), "NAME = [90, 111, 114, 98, 108, 97, 120]"])

    def test_number_list_clean(self):
        self.write({"pkg/n.py": "A = [1, 2, 3, 4, 5, 6, 7, 8]\nB = 10, 20, 30, 40\nC = [255, 0, 255, 0]\nD = [1000, 2000, 3000, 4000]\nE = [300, 400, 500, 600]\n"
                                "F = [" + ", ".join(str(b + 256) for b in bytes.fromhex(ADDR_C)) + "]\n"})
        self.assertEqual(self.export(), 0)

    def test_base64(self):
        a = bytes.fromhex(ADDR_C)
        self.each_fails([base64.b64encode(b"docs for Zorblax Finance users").decode(),
                         base64.urlsafe_b64encode(b"\xff\xff\xff" + a).decode().rstrip("="),  # starts "____"
                         base64.b64encode(b"docs at https://vault.example/x").decode(),
                         "data:application/octet-stream;base64," + base64.b64encode(a + b"\x01\x02\x03").decode(),
                         '{"addr":"' + base64.b64encode(a).decode() + '"}',
                         "key" + base64.b64encode(b"the Zorblax Finance team wrote").decode()])

    def test_base64_logo_clean(self):
        logo = bytes(range(0, 256, 7)) * 3
        self.write({"pkg/logo.py": "LOGO = 'data:image/png;base64," + base64.b64encode(logo).decode() + "'\n"})
        self.assertEqual(self.export(), 0)

    def test_defanged_hosts(self):
        self.each_fails(["vault[.]example", "hxxps://qvx(.)example/x", "docs[dot]vault[dot]example",
                         "qvx(dot)example"])

    # Last widening round (7 December): each form below must fail; the same made-up address throughout.
    def test_regex_escaped_host(self):
        self.each_fails(['re.compile(r"https://docs\\.vault\\.example/.*")', 'r"qvx\\.example\\/x"'])

    def test_java_signed_bytes(self):
        a = bytes.fromhex(ADDR_C)
        self.each_fails(["byte[] a = {" + ", ".join(str(b - 256 if b > 127 else b) for b in a) + "};"])

    def test_semicolon_number_list(self):
        self.each_fails(["; ".join(map(str, bytes.fromhex(ADDR_C)))])

    def test_json_uint8array(self):
        a = bytes.fromhex(ADDR_C)
        self.each_fails([json.dumps({str(i): b for i, b in enumerate(a)}, separators=(",", ":"))])

    def test_short_base64_label(self):
        self.each_fails(["label: " + base64.b64encode(b"Quorvex").decode()])

    def test_nested_base64(self):
        x = b"see the Zorblax Finance docs"
        for _ in range(3):
            x = base64.b64encode(x)
        self.each_fails([x.decode()])

    def test_wrapped_base64(self):
        payload = b"x" * 50 + bytes.fromhex(ADDR_C) + b"y" * 60  # the address crosses the first line break
        enc = base64.b64encode(payload).decode()
        self.each_fails(["\n".join(enc[i:i + w] for i in range(0, len(enc), w)) for w in (22, 64, 76)])

    def test_defang_spaces_and_braces(self):
        self.each_fails(["vault [.] example", "vault{.}example", "qvx{dot}example", "qvx ( dot ) example"])

    def test_rare_lookalikes(self):
        self.each_fails(["Zorb" + chr(0x4CF) + "ax", "Z" + chr(0x585) + "rblax", "Z" + chr(0x1D0F) + "rblax"])

    def test_braced_js_escape(self):
        self.each_fails(["'\\u{5a}orblax Finance'", "'\\u{0005A}orblax'", "'Zorb\\u{6C}ax'"])

    def test_octal_escape(self):
        self.each_fails(["'\\132orblax'", "'Zorb\\154ax'", "b'\\132\\157rblax'"])

    def test_work_bound(self):
        old = clean_tree.WORK_FACTOR, clean_tree.WORK_EXTRA
        clean_tree.WORK_FACTOR, clean_tree.WORK_EXTRA = 0, 0
        try:
            self.each_fails(["X = '" + base64.b64encode(b"nothing named here").decode() + "'"])
        finally:
            clean_tree.WORK_FACTOR, clean_tree.WORK_EXTRA = old

    def test_work_bound_counts_every_view(self):
        # The bound charges every view searched (decoding rounds, derived views), not only base64 output:
        # this text has no base64 run but four decoding stages, so a bound of twice its size is passed.
        old = clean_tree.WORK_FACTOR, clean_tree.WORK_EXTRA
        self.listed = ["pkg/n.py"]
        self.write({"pkg/n.py": "# x%252541 plain"})
        self.assertEqual(self.export(), 0)
        self.out = os.path.join(self.tmp, "out-bound")
        clean_tree.WORK_FACTOR, clean_tree.WORK_EXTRA = 2, 0
        try:
            self.each_fails(["# x%252541 plain"])
        finally:
            clean_tree.WORK_FACTOR, clean_tree.WORK_EXTRA = old

    def test_base64_short_runs_clean(self):
        self.write({"pkg/n.py": "def function_with_long_identifier(parameter, variable):\n"
                                "    return transformation(parameter) + calculate(variable)  # standard\n"})
        self.assertEqual(self.export(), 0)

    def test_build_error_reports_no_path(self):
        self.write({"pkg/zorblax-secret/a.py": "x = 1\n"})
        locked = os.path.join(self.src, "pkg", "zorblax-secret")
        os.chmod(locked, 0)
        err = io.StringIO()
        try:
            with contextlib.redirect_stderr(err):
                self.assertEqual(self.export(), 1)
        finally:
            os.chmod(locked, 0o755)
        self.assertIn("PermissionError", err.getvalue())
        self.assertNotIn("zorblax", err.getvalue().lower())
        self.assertFalse(os.path.exists(self.out))

    def test_duplicate_list_entries(self):
        self.listed = ["README.md", "pkg/", "pkg/code.py", "pkg"]
        self.assertEqual(self.export(), 0)
        self.assertEqual(self.copied(), set(CLEAN))

    def test_leftover_partial_refused(self):
        left = os.path.join(self.tmp, ".out.partial-abc123")
        os.makedirs(left)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(self.export(), 1)
        self.assertIn("leftover", err.getvalue())
        self.assertTrue(os.path.isdir(left))
        self.assertFalse(os.path.exists(self.out))

    def test_show_paths(self):
        self.write({"pkg/zorblax/a.py": "x = 1\n"})
        lst = os.path.join(self.tmp, "l.txt")
        with open(lst, "w") as f:
            f.write("pkg/\n")
        args = ["--list", lst, "--src", self.src, "--out", self.out, "--rows", self.rows]
        for flag, shown in (([], False), (["--show-paths"], True)):
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(clean_tree.main(args + flag), 1)
            self.assertEqual("pkg/zorblax/a.py" in err.getvalue(), shown)

    def test_nfkc_before_script_check(self):
        self.write({"pkg/n.py": "# \uff46oo\n"})  # fullwidth f then ASCII: one script after NFKC
        self.assertEqual(self.export(), 0)

    def test_format_characters_removed(self):
        self.each_fails(["G\u200bh Jk", "G\u00adh Jk", "G\u200fh Jk", "\u011dh Jk"])

    def test_short_full_name(self):
        self.each_fails(["gh jk", "GhJkVault"])

    def test_camel_case_five_letter_word(self):
        self.each_fails(["QrvexVault"])

    def test_generic_host_skipped(self):
        self.write({"pkg/n.py": "# https://etherscan.io/address/x\n"})
        self.assertEqual(self.export(), 0)

    def test_archive_extension_refused(self):
        self.each_fails(["plain text, nothing named\n"], rel="pkg/notes.tar")

    def test_symlink_in_output_fails(self):
        real = clean_tree._put
        def put_link(dest, data):
            if dest.endswith("code.py"):
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                os.symlink(os.path.join(self.src, "README.md"), dest)  # clean target: only the link fails
            else:
                real(dest, data)
        clean_tree._put = put_link
        try:
            self.assertEqual(self.export(), 1)
        finally:
            clean_tree._put = real

    def test_test_file_named_by_path_left_out(self):
        self.write({"tests/test_zorblax.py": "import unittest\n"})
        self.assertEqual(self.export(), 0)
        self.assertNotIn("tests/test_zorblax.py", self.copied())

    def test_exclusions_ignore_case(self):
        self.write({"pkg/Docs/x.md": "plain\n", "pkg/.GIT/config": "[core]\n", "Index/notes.md": "plain\n"})
        self.assertEqual(self.export(), 0)
        self.assertEqual(self.copied(), set(CLEAN))

    def test_summary_counts_and_hygiene(self):
        os.makedirs(os.path.join(self.tmp, "elsewhere"))
        os.symlink(os.path.join(self.tmp, "elsewhere"), os.path.join(self.src, "pkg", "linkdir"))
        self.write({"pkg/docs/a.md": "x", "pkg/docs/b.md": "y"})
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(self.export(), 0)
        self.assertIn("left out, docs/: 2 files", buf.getvalue())
        self.assertIn("left out, symlink: 1 files", buf.getvalue())
        self.out = os.path.join(self.tmp, "out2")
        self.write({"pkg/zorblax/a.py": "# Zorblax Finance\n"})
        self.listed = ["README.md", "pkg/", "pkg/zorblax-missing.py"]
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(self.export(), 1)
        self.assertNotIn("zorblax", err.getvalue().lower())
        self.listed = None
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(self.export(), 1)
        self.assertIn(clean_tree.path_id("pkg/zorblax/a.py"), err.getvalue())
        self.assertNotIn("zorblax", err.getvalue().lower())

    def test_killed_run_leaves_no_out(self):
        real = clean_tree._put
        def die(dest, data):
            raise KeyboardInterrupt
        clean_tree._put = die
        try:
            with self.assertRaises(KeyboardInterrupt):
                self.export()
        finally:
            clean_tree._put = real
        self.assertFalse(os.path.exists(self.out))
        self.assertEqual([n for n in os.listdir(self.tmp) if "partial" in n], [])


if __name__ == "__main__":
    unittest.main()
