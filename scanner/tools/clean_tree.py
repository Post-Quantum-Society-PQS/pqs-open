#!/usr/bin/env python3
"""Build the publishable code tree: copy only listed files, and refuse if any names a project or address
(package P04; R-PUB-1, code part; AT-CLEAN).

    python3 tools/clean_tree.py --list LIST --out DIR [--src DIR] [--rows index/rows.json] [--allow FILE]

Exit 0: DIR holds the clean tree. Exit 1: something naming a project, an unsearchable file or a bad
argument was found. Output never shows a path, a list entry or a matched term: a path is shown as
`p:` + the first 12 hex digits of SHA-256 of its '/'-separated text relative to `src` (path_id), and a
hit as its row id and kind. The tree is built in a temporary folder beside DIR, checked there, and renamed
to DIR only when clean; a failed or killed run leaves no DIR. Standard library only.

Scope (a ruling of 7 December): the tool guards against our own files leaking a project name or
address by accident or through ordinary code forms, not against someone hiding one on purpose. Known
limits, out of scope: reversed text, a value split across two constants, UTF-7, a hex dump whose value
crosses a row with offsets between, character codes above 255, names spelt differently from the rows
file, and a short or ordinary word standing alone (see the ponytail note). Also out (the same ruling: ways
to hide on purpose, for the export review to catch, not forms our files carry by accident):
- compressed data inside base64 (gzip and the like);
- quoted-printable (`=5A`);
- CSS escapes (`\\5a `).

--show-paths prints the path behind each `p:<hash>` to stderr. It is for local use only: never use it
where logs are kept (CI, shared terminals, files), because those paths can name projects.

What is copied. An allow-list: LIST names files or folders, one per line, relative to `src`; blank lines
and `#` comments are ignored. Only what it names is read at all. An entry that does not exist, is
absolute, contains "..", or goes through a symlink is an error. There is no git here, so "tracked
files" means every regular file under a listed path that no exclusion matches. Symlinks (to files or
folders) are not followed and not copied; source files are opened with O_NOFOLLOW and the bytes checked
are the bytes written. Exclusions (EXCLUDE plus ALWAYS_OUT) apply inside the list to the lower-cased path:
"name/" without an inner slash drops every folder of that name at any depth; "a/b/" drops that path from
`src`; "*...*" is matched against each base name at any depth. A test or fixture file (a path part in
TEST_DIRS, or a base name test_*.py, *_test.py, conftest.py) whose contents or path name a project is
left out. Any other file that names a project fails the export. The summary counts files left out per
rule. Unsearchable files fail the export: a known archive or compressed extension, a NUL byte, or bytes
that are not UTF-8.

The check runs on the copied tree, every file and every file and folder path, against terms taken from
each row of the rows file:
- `target`: the address's 40 hex digits, the same with leading zeros stripped, and its decimal value,
  searched in the text with every non-letter-digit removed, and again with `0x` and `\\x` also removed
  (catches checksum case, quotes, line splits, 32-byte words, byte arrays and escaped bytes).
- `name` (accents stripped before use): (a) the full name, its letter/digit runs in order with any
  separators (none, space, newline, punctuation) between them, whole-word, always; (b) for a name of
  several runs, each run of at least MIN_WORD (5) characters that is not an ordinary English word,
  alone, whole-word. Ordinary = in DICT_PATH (/usr/share/dict/words, lower-cased); without that file
  every run of 5 or more is checked alone (stricter). Whole-word: no letter right before or after
  (digits and `_` are boundaries); camelCase humps are boundaries too. The full name joined and each
  run of (b), when at least SQUASH_MIN (6) characters, are also searched in the separator-free text.
  The hex of the UTF-8 bytes of the name and of each run of (b) (as written, lower, upper, capitalised)
  is searched in the separator-free text.
- `web_domains`: each host minus generic platforms (GENERIC_HOSTS), always: its registrable part (the
  last two labels, three after a second-level suffix such as "com.au" or a platform such as
  "x.gitbook.io"), not preceded by a letter, digit or hyphen, so "docs." or "www." in front does not hide
  it; and its project label (the label before the suffix) alone under rule (b).
Views searched (a closed list: a form not listed here is a stated limit):
- the text and every stage of decoding it, URL (%XX, +), HTML entities and escapes (`\\uXXXX`, `\\u{X...}`,
  `\\xXX`, `\\UXXXXXXXX`, octal `\\N` to `\\NNN`) applied
  together, repeated until the text stops changing (at most DECODE_CAP rounds; still changing at the cap
  fails the export);
- for each stage, a view with backslash-escaped punctuation unescaped (`\\.`, `\\-`, `\\/`, as in a regex)
  and defanged hosts restored (`[.]`, `(.)`, `{.}`, `[dot]`, `(dot)`, `{dot}`, spaces allowed inside and
  around); "hxxp" needs no rewrite, as the host match does not depend on the scheme;
- base64: every run of B64_MIN (8) or more characters, standard or URL-safe, padded or not (four start
  offsets at the top level, one inside), including runs wrapped over consecutive lines at any width; the
  decoded latin-1 text goes through all these views again, down to B64_DEPTH (3) levels of nesting, and
  the decoded bytes are also searched as hex. The characters of every view searched (decoding stages,
  derived views, decoded text at each level) are bounded per file by WORK_FACTOR x the file size +
  WORK_EXTRA; past that the export fails ("work-bound");
- number lists: every run of NUM_RUN (4) or more integers in -128..255 separated by commas, semicolons or
  whitespace (JSON byte lists, Rust [u8; 20], Uint8Array and Java signed-byte prints, with
  JSON.stringify's quoted index keys dropped), negative n read as 256 + n, searched as hex for addresses
  and name hex.
Each view has lookalike letters mapped to Latin (LOOKALIKE: Cyrillic, Greek, palochka, Armenian o, small
capitals), compatibility forms folded, and accents, format characters (zero-width space, soft hyphen,
direction marks) and variation selectors removed (NFKD, drop Mn and Cf). Other scripts (Japanese,
`10µs`, `Δx`) are left as they are.

Exceptions (`--allow FILE`, the project's rulings): lines `path | term | reason`, `#` comments. A content hit
passes only when its exported path and its matched term (the lower-cased, whitespace-collapsed text the
pattern matched; for a separator-free match the joined term or hex) both equal an entry exactly. An
address or undecodable hit never passes. An entry whose path is not exported, whose term is
not hit there, or that names an address fails the export (no stale exceptions). Path-name hits are never
excepted. The exceptions file (or a hard link to it) is never exported. Passed hits are counted per path.
"""
import argparse
import base64
import binascii
import fnmatch
import glob
import hashlib
import html
import json
import os
import re
import shutil
import sys
import tempfile
import unicodedata
from urllib.parse import unquote_plus

EXCLUDE = ("docs/", "out/", "runs/", "index/", "exposure-scanner/out/", "__pycache__/", "*cache*.json")
ALWAYS_OUT = ("target/", ".git/", "node_modules/", ".remember/")
MIN_WORD = 5
SQUASH_MIN = 6
DECODE_CAP = 8
DICT_PATH = "/usr/share/dict/words"
TEST_DIRS = {"tests", "test", "fixtures", "fixture", "testdata", "test-data", "test_data", "__fixtures__"}
ARCHIVE_EXT = (".zip", ".gz", ".tgz", ".tar", ".bz2", ".tbz", ".xz", ".txz", ".lz", ".lzma", ".lz4", ".zst",
               ".7z", ".rar", ".jar", ".whl", ".egg", ".br", ".z", ".cab", ".apk", ".dmg", ".iso", ".pyc")
GENERIC_HOSTS = {"etherscan.io", "github.com", "gitbook.io", "gitlab.com", "medium.com", "mirror.xyz",
                 "notion.site", "readthedocs.io", "x.com", "twitter.com", "blockscout.com", "sourcify.dev"}
SLD = {"co", "com", "net", "org", "gov", "edu", "ac"}
NEVER_EXCEPTED = ("address", "undecodable", "work-bound")
NUM_RUN = 4
B64_MIN = 8
B64_DEPTH = 3
WORK_FACTOR = 64  # decoded text per file is bounded by WORK_FACTOR x its size + WORK_EXTRA characters
WORK_EXTRA = 1 << 20
# Lookalike letters (Cyrillic, Greek, palochka, Armenian, small capitals), as code points so this file
# holds none itself.
LOOKALIKE = {cp: latin for cp, latin in (
    (0x430, "a"), (0x435, "e"), (0x43E, "o"), (0x440, "p"), (0x441, "c"), (0x445, "x"), (0x443, "y"),
    (0x456, "i"), (0x458, "j"), (0x455, "s"), (0x43A, "k"), (0x43C, "m"), (0x442, "t"), (0x432, "b"),
    (0x43D, "h"), (0x410, "A"), (0x415, "E"), (0x41E, "O"), (0x420, "P"), (0x421, "C"), (0x425, "X"),
    (0x423, "Y"), (0x406, "I"), (0x408, "J"), (0x405, "S"), (0x41A, "K"), (0x41C, "M"), (0x422, "T"),
    (0x412, "B"), (0x41D, "H"), (0x3BF, "o"), (0x3B1, "a"), (0x3B5, "e"), (0x3B9, "i"), (0x3BA, "k"),
    (0x3BD, "v"), (0x3C1, "p"), (0x3C4, "t"), (0x3C5, "u"), (0x3C7, "x"), (0x39F, "O"), (0x391, "A"),
    (0x395, "E"), (0x399, "I"), (0x39A, "K"), (0x39D, "N"), (0x3A1, "P"), (0x3A4, "T"), (0x3A5, "Y"),
    (0x3A7, "X"), (0x392, "B"), (0x396, "Z"), (0x397, "H"), (0x39C, "M"),
    (0x4C0, "l"), (0x4CF, "l"), (0x585, "o"),
    (0x1D00, "a"), (0x299, "b"), (0x1D04, "c"), (0x1D05, "d"), (0x1D07, "e"), (0x262, "g"), (0x29C, "h"),
    (0x26A, "i"), (0x1D0A, "j"), (0x1D0B, "k"), (0x29F, "l"), (0x1D0D, "m"), (0x274, "n"), (0x1D0F, "o"),
    (0x1D18, "p"), (0x280, "r"), (0xA731, "s"), (0x1D1B, "t"), (0x1D1C, "u"), (0x1D20, "v"), (0x1D21, "w"),
    (0x28F, "y"), (0x1D22, "z"))}
_DEFANG = re.compile(r"\s*(?:\[\s*(?:\.|dot)\s*\]|\(\s*(?:\.|dot)\s*\)|\{\s*(?:\.|dot)\s*\})\s*", re.I)
_PUNCT_ESC = re.compile(r"\\([./-])")
_JSON_KEYS = re.compile(r'"\d+"\s*:\s*')
_NUMS = re.compile(r"(?<![\d.-])-?\d{1,3}(?:[\s,;]+-?\d{1,3}){%d,}(?![\d.])" % (NUM_RUN - 1))
_B64 = re.compile(r"[A-Za-z0-9+/_-]{%d,}" % B64_MIN)
_B64_LINE = re.compile(r"^[ \t]*[A-Za-z0-9+/_-]+=*[ \t]*$")
_ESC = re.compile(r"\\u\{([0-9a-fA-F]+)\}|\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})|\\U([0-9a-fA-F]{8})|\\([0-7]{1,3})")


_SEEN = {}  # path id -> path, printed only under --show-paths
_SHOW = [False]


def path_id(rel):
    """How output names a path: never the path itself."""
    pid = "p:" + hashlib.sha256(rel.encode("utf-8")).hexdigest()[:12]
    _SEEN[pid] = rel
    return pid


def _fold(text):
    """Compatibility forms folded; accents, variation selectors and format characters removed."""
    return "".join(c for c in unicodedata.normalize("NFKD", text) if unicodedata.category(c) not in ("Mn", "Cf"))


def _unescape(text):
    def one(m):
        try:
            if m.group(5):
                return chr(int(m.group(5), 8))
            return chr(int(m.group(1) or m.group(2) or m.group(3) or m.group(4), 16))
        except (ValueError, OverflowError):
            return m.group(0)
    return _ESC.sub(one, text)


def _b64(run, offsets):
    """Decoded bytes of a base64 run at the given start offsets: padded (which holds every byte the
    cut-to-whole-groups form holds), or cut when padding cannot be valid or fails."""
    run = run.replace("-", "+").replace("_", "/")
    out = []
    for off in range(offsets):
        t = run[off:]
        tries = [t + "=" * (-len(t) % 4)] if len(t) % 4 != 1 else []
        for c in tries + [t[:len(t) // 4 * 4]]:
            try:
                out.append(base64.b64decode(c, validate=True))
                break
            except (binascii.Error, ValueError):
                pass
    return out


def _b64_blocks(text):
    """Runs of two or more consecutive lines made only of base64 characters, joined (wrapped base64)."""
    out, block = [], []
    for line in text.splitlines() + [""]:
        if _B64_LINE.match(line) and line.strip():
            block.append(line.strip())
            continue
        if len(block) > 1:
            out.append("".join(block))
        block = []
    return out


def _numhex(text):
    """Hex of every run of NUM_RUN or more integers in -128..255 (negative n read as 256 + n)."""
    out = []
    for m in _NUMS.finditer(_JSON_KEYS.sub("", text)):
        nums = [int(x) for x in re.findall(r"-?\d+", m.group(0))]
        if all(-128 <= n <= 255 for n in nums):
            out.append(bytes(n % 256 for n in nums).hex())
    return out


class _WorkBound(Exception):
    pass


def _expand(text, depth, budget):
    """(stages, hexes, settled) of `text`: decoding rounds, derived views and nested base64.

    Every view's characters are charged to `budget` (they are what the terms are matched against)."""
    stages, t, settled = [text], text, False
    for _ in range(DECODE_CAP):
        n = _unescape(html.unescape(unquote_plus(t)))
        if n == t:
            settled = True
            break
        stages.append(n)
        t = n
    hexes, decoded = [], []
    for s in list(stages):
        d = _DEFANG.sub(".", _PUNCT_ESC.sub(r"\1", s))
        if d != s:
            stages.append(d)
        hexes.extend(_numhex(s))
        if depth < B64_DEPTH:
            for src in [s] + _b64_blocks(s):
                for m in _B64.finditer(src):
                    for data in _b64(m.group(0), 4 if depth == 0 else 1):
                        decoded.append(data.decode("latin-1"))
                        hexes.append(data.hex())
    budget[0] -= sum(map(len, stages))
    if budget[0] < 0:
        raise _WorkBound
    if decoded:
        sub, subhex, _ = _expand("\n".join(decoded), depth + 1, budget)
        stages += sub
        hexes += subhex
    return stages, hexes, settled


def _views(text):
    """(word views, separator-free views, address views, settled, within work bound)."""
    try:
        stages, hexes, settled = _expand(text, 0, [WORK_FACTOR * len(text) + WORK_EXTRA])
        bounded = True
    except _WorkBound:
        stages, hexes, settled, bounded = [text], [], True, False
    words = set()
    for s in stages:
        f = _fold(s.translate(LOOKALIKE))
        words.add(f.lower())
        words.add(re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", " ", f).lower())
    squashed = {re.sub(r"[^a-z0-9]", "", w) for w in words} | {"|".join(hexes)}
    addrs = squashed | {re.sub(r"[^a-z0-9]", "", re.sub(r"0x|\\x", "", w)) for w in words}
    return words, squashed, addrs, settled, bounded


def _word(term):
    return re.compile(r"(?<![a-z])" + term + r"(?![a-z])")


def _hexes(rid, written, terms):
    for form in {written, written.lower(), written.upper(), written.capitalize()}:
        terms.append((rid, "name", None, form.encode("utf-8").hex()))


def load_terms(rows_path):
    """[(row_id, kind, compiled whole-word regex or None, separator-free string or None)]; raises ValueError."""
    with open(rows_path, encoding="utf-8") as f:
        rows = json.load(f)
    if not isinstance(rows, list) or not rows:
        raise ValueError("rows file holds no rows")
    try:
        with open(DICT_PATH, encoding="utf-8", errors="replace") as f:
            ordinary = {w.strip().lower() for w in f}
    except OSError:
        ordinary = set()  # no dictionary: check every long run alone (stricter)
    # ponytail: a project known by one ordinary English word (in DICT_PATH), whether a word of its
    # multi-word name or its host label, is caught only by its full name, full host and address; a
    # dictionary cannot tell that word from code. A hand-kept list of brand words per row would close it.
    terms = []

    def token(rid, tok, kind, written):
        terms.append((rid, kind, _word(re.escape(tok)), tok if len(tok) >= SQUASH_MIN else None))
        _hexes(rid, written, terms)

    for r in rows:
        rid, name, target = r.get("row_id"), r.get("name"), r.get("target")
        if not all(isinstance(x, str) and x for x in (rid, name, target)):
            raise ValueError("a row lacks row_id, name or target")
        m = re.search(r"(?:0x)?([0-9a-fA-F]{40})$", target)
        if m:
            body = m.group(1).lower()
            forms = {body, str(int(body, 16))}
            if len(body.lstrip("0")) >= 16:
                forms.add(body.lstrip("0"))
        else:
            forms = {re.sub(r"[^a-z0-9]", "", target.rsplit(":", 1)[-1].lower())}
        terms.extend((rid, "address", None, a) for a in forms)
        name = _fold(name)
        parts = re.findall(r"[a-z0-9]+", name.lower())
        if not parts:
            raise ValueError("row %s has an empty name" % rid)
        joined = "".join(parts)
        terms.append((rid, "name", _word(r"[^a-z0-9]*".join(map(re.escape, parts))),
                      joined if len(joined) >= SQUASH_MIN else None))
        _hexes(rid, name.strip(), terms)
        if len(parts) > 1:
            for written in re.findall(r"[A-Za-z0-9]+", name):
                p = written.lower()
                if len(p) >= MIN_WORD and p not in ordinary:
                    token(rid, p, "name", written)
        for host in r.get("web_domains") or []:
            labels = host.lower().strip(".").split(".")
            if len(labels) < 2:
                continue
            wide = ".".join(labels[-2:]) in GENERIC_HOSTS or labels[-2] in SLD
            core = labels[-3:] if wide and len(labels) > 2 else labels[-2:]
            if ".".join(core) in GENERIC_HOSTS:
                continue
            terms.append((rid, "domain", re.compile(r"(?<![a-z0-9-])" + re.escape(".".join(core)) +
                                                    r"(?![a-z0-9-])"), None))
            if len(core[0]) >= MIN_WORD and core[0] not in ordinary:
                token(rid, core[0], "domain", core[0])
    return terms


def matches(text, terms):
    """{(row id, kind, matched term)}. Row id "*" marks text whose decoding never settles."""
    words, squashed, addrs, settled, bounded = _views(text)
    hits = set()
    if not settled:
        hits.add(("*", "undecodable", ""))
    if not bounded:
        hits.add(("*", "work-bound", ""))
    for rid, kind, rx, sq in terms:
        if rx:
            for w in words:
                hits.update((rid, kind, " ".join(m.group(0).split())) for m in rx.finditer(w))
        if sq and any(sq in x for x in (addrs if kind == "address" else squashed)):
            hits.add((rid, kind, sq))
    return hits


def find(text, terms):
    """Sorted 'row id kind' hits for `text`; never the matched text itself."""
    return sorted({"%s %s" % (rid, kind) for rid, kind, _ in matches(text, terms)})


def _excluded(rel, is_dir):
    """The EXCLUDE or ALWAYS_OUT pattern that drops `rel` (compared lower-cased), or None."""
    rel = rel.lower()
    parts = rel.split("/")
    for pat in EXCLUDE + ALWAYS_OUT:
        if pat.endswith("/"):
            p = pat[:-1]
            if "/" in p:
                if rel == p or rel.startswith(pat):
                    return pat
            elif p in (parts if is_dir else parts[:-1]):
                return pat
        elif fnmatch.fnmatch(parts[-1], pat):
            return pat
    return None


def _is_test(rel):
    parts = rel.split("/")
    b = parts[-1]
    return (any(p in TEST_DIRS for p in parts[:-1]) or fnmatch.fnmatch(b, "test_*.py")
            or fnmatch.fnmatch(b, "*_test.py") or b == "conftest.py")


def _read(path):
    """(bytes, None) or (None, reason); never follows a symlink."""
    if path.lower().endswith(ARCHIVE_EXT):
        return None, "archive or compressed file, not searchable"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as f:
            return f.read(), None
    except OSError as e:
        return None, "unreadable (%s)" % e.__class__.__name__


def _text(data):
    """(text, None) or (None, reason) for bytes that cannot be searched."""
    if b"\x00" in data:
        return None, "binary file, not searchable"
    try:
        return data.decode("utf-8"), None
    except UnicodeDecodeError:
        return None, "not UTF-8 text, not searchable"


def _put(dest, data):
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    with open(dest, "xb") as f:
        f.write(data)


def _inside(a, b):
    return os.path.commonpath([a, b]) == b


def _count_files(top):
    return sum(len(files) for _, _, files in os.walk(top))


def read_list(src, list_path):
    """Listed paths relative to `src` ('/'-separated, no trailing slash); raises ValueError (ids only)."""
    with open(list_path, encoding="utf-8") as f:
        lines = [ln.split("#", 1)[0].strip() for ln in f]
    entries, bad = [], []
    for e in filter(None, lines):
        rel = e.rstrip("/")
        path = os.path.join(src, *rel.split("/"))
        if (not rel or rel.startswith("/") or os.path.isabs(e) or ".." in rel.split("/")
                or os.path.realpath(path) != os.path.normpath(path) or not os.path.exists(path)):
            bad.append(path_id(e))
        else:
            entries.append(rel)
    # A folder plus a file or folder inside it: keep the outer one only.
    entries = [e for e in sorted(set(entries)) if not any(e.startswith(o + "/") for o in entries)]
    if bad:
        raise ValueError("%d entries missing, outside src or through a symlink: %s" % (len(bad), ", ".join(bad)))
    if not entries:
        raise ValueError("list names nothing")
    return entries


def read_allow(allow_path):
    """{(path, term): reason} from the exceptions file; raises ValueError."""
    allow = {}
    with open(allow_path, encoding="utf-8") as f:
        for i, ln in enumerate(f, 1):
            ln = ln.split("#", 1)[0].strip()
            if not ln:
                continue
            parts = [x.strip() for x in ln.split("|")]
            if len(parts) != 3 or not all(parts):
                raise ValueError("line %d is not 'path | term | reason'" % i)
            allow[(parts[0], parts[1])] = parts[2]
    return allow


def _raise(e):
    raise e


def _remove(path):
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    for d, dirs, _ in os.walk(path, onerror=lambda e: None):
        for n in dirs:
            try:
                os.chmod(os.path.join(d, n), 0o700)
            except OSError:
                pass
    shutil.rmtree(path, ignore_errors=True)


def export(src, out, include, rows_path="index/rows.json", allow_path=None, show_paths=False):
    """Copy the files `include` (the allow-list file) names, minus exclusions, then check them. 0 or 1."""
    _SEEN.clear()
    _SHOW[0] = show_paths
    src = os.path.realpath(src)
    if not os.path.isabs(rows_path):
        rows_path = os.path.join(src, rows_path)
    try:
        terms = load_terms(rows_path)
    except (OSError, ValueError) as e:
        return _fail(["rows file: %s" % e])
    try:
        entries = read_list(src, include)
    except (OSError, ValueError) as e:
        return _fail(["list file: %s" % e])
    try:
        allow = read_allow(allow_path) if allow_path else {}
        allow_st = os.stat(allow_path) if allow_path else None
    except (OSError, ValueError) as e:
        return _fail(["allow file: %s" % e])
    out = os.path.realpath(out)
    if _inside(out, src):  # src inside out cannot happen: out must be missing or empty
        return _fail(["out: must be outside src"])
    if os.path.lexists(out) and (not os.path.isdir(out) or os.listdir(out)):
        return _fail(["out: must not exist or be an empty folder"])
    prefix = "." + os.path.basename(out) + ".partial-"
    if glob.glob(os.path.join(glob.escape(os.path.dirname(out)), glob.escape(prefix) + "*")):
        return _fail(["out: a leftover temp folder %s* is beside it (a killed run?); check and remove it" % prefix])
    os.makedirs(os.path.dirname(out), exist_ok=True)
    tmp = tempfile.mkdtemp(prefix=prefix, dir=os.path.dirname(out))
    try:
        return _build(src, out, tmp, entries, terms, allow, allow_st)
    except OSError as e:
        where = os.path.realpath(str(e.filename or "?"))
        base = tmp if _inside(where, os.path.realpath(tmp)) else src
        rel = os.path.relpath(where, base).replace(os.sep, "/")
        return _fail(["%s: build error (%s)" % (path_id(rel), e.__class__.__name__)])
    finally:
        if os.path.lexists(tmp):
            _remove(tmp)


def _build(src, out, tmp, entries, terms, allow, allow_st):
    problems, left_out, copied = [], {}, [0]

    def leave(rule, n=1):
        left_out[rule] = left_out.get(rule, 0) + n

    def take(rel):
        path = os.path.join(src, *rel.split("/"))
        rule = _excluded(rel, False)
        if rule:
            return leave(rule)
        if os.path.islink(path):
            return leave("symlink")
        if not os.path.isfile(path):
            return leave("not a regular file")
        st = os.stat(path)
        if allow_st and (st.st_dev, st.st_ino) == (allow_st.st_dev, allow_st.st_ino):
            return leave("exceptions file")
        data, why = _read(path)
        text, why = (None, why) if why else _text(data)
        if why:
            return problems.append("%s: %s" % (path_id(rel), why))
        if _is_test(rel) and (find(text, terms) or find(rel, terms)):
            return leave("test or fixture naming a project")
        _put(os.path.join(tmp, *rel.split("/")), data)
        copied[0] += 1

    for entry in entries:
        top = os.path.join(src, *entry.split("/"))
        if not os.path.isdir(top):
            take(entry)
            continue
        rule = _excluded(entry, True)
        if rule:
            leave(rule, _count_files(top))
            continue
        for d, dirs, files in os.walk(top, onerror=_raise):
            reld = os.path.relpath(d, src).replace(os.sep, "/") + "/"
            keep = []
            for n in sorted(dirs):
                if os.path.islink(os.path.join(d, n)):
                    leave("symlink")
                elif _excluded(reld + n, True):
                    leave(_excluded(reld + n, True), _count_files(os.path.join(d, n)))
                else:
                    keep.append(n)
            dirs[:] = keep
            for n in sorted(files):
                take(reld + n)

    # The check proper, on what was copied: contents and every file and folder path.
    checked, used, passed, exported = 0, set(), {}, set()
    try:
        walk = list(os.walk(tmp, onerror=_raise))
    except OSError as e:
        return _fail(problems + ["output: unreadable (%s)" % e.__class__.__name__])
    for d, dirs, files in walk:
        for n in dirs + files:
            path = os.path.join(d, n)
            rel = os.path.relpath(path, tmp).replace(os.sep, "/")
            hits = find(rel, terms)
            if hits:
                problems.append("%s: path names %s" % (path_id(rel), ", ".join(hits)))
            if n not in files:
                continue
            data, why = _read(path)  # O_NOFOLLOW: a symlink in the output is unreadable and fails
            text, why = (None, why) if why else _text(data)
            if why:
                problems.append("%s: %s" % (path_id(rel), why))
                continue
            checked += 1
            exported.add(rel)
            left = set()
            for rid, kind, term in matches(text, terms):
                if kind not in NEVER_EXCEPTED and (rel, term) in allow:
                    used.add((rel, term))
                    passed[rel] = passed.get(rel, 0) + 1
                else:
                    left.add("%s %s" % (rid, kind))
            if left:
                problems.append("%s: content names %s" % (path_id(rel), ", ".join(sorted(left))))
    if checked != copied[0]:
        problems.append("output: %d files copied but %d checked" % (copied[0], checked))
    for n, (rel, term) in enumerate(sorted(allow), 1):
        if rel not in exported:
            problems.append("allow file: entry %d: path not exported" % n)
        elif (rel, term) not in used:
            problems.append("allow file: entry %d: term not hit there, or never excepted" % n)
    if problems:
        return _fail(problems)
    os.chmod(tmp, 0o755)
    if os.path.isdir(out):
        os.rmdir(out)
    os.rename(tmp, out)
    for rule in sorted(left_out):
        print("clean tree: left out, %s: %d files" % (rule, left_out[rule]))
    for rel in sorted(passed):
        print("clean tree: %s: %d hits passed by exception" % (path_id(rel), passed[rel]))
    print("clean tree: %d files copied to %s" % (checked, out))
    return 0


def _fail(problems):
    for p in sorted(set(problems)):
        print("clean_tree: " + p, file=sys.stderr)
    if _SHOW[0]:  # --show-paths: local use only
        text = "\n".join(problems)
        for pid in sorted(_SEEN):
            if pid in text:
                print("clean_tree: %s is %s" % (pid, _SEEN[pid]), file=sys.stderr)
    print("clean_tree: FAILED, %d problems; no output written" % len(set(problems)), file=sys.stderr)
    return 1


def main(argv=None):
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ap = argparse.ArgumentParser(description="Build the publishable clean code tree (R-PUB-1).")
    ap.add_argument("--list", required=True, help="allow-list: one path or folder per line, relative to --src")
    ap.add_argument("--out", required=True)
    ap.add_argument("--src", default=root)
    ap.add_argument("--rows", default="index/rows.json", help="relative paths are read from --src")
    ap.add_argument("--allow", help="exceptions: lines 'path | term | reason' (the project's rulings)")
    ap.add_argument("--show-paths", action="store_true",
                    help="print the path behind each p:<hash> to stderr; local use only, never where logs are kept")
    a = ap.parse_args(argv)
    return export(a.src, a.out, a.list, a.rows, a.allow, a.show_paths)


if __name__ == "__main__":
    sys.exit(main())
