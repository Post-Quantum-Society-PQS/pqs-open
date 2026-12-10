# SPDX-License-Identifier: Apache-2.0
"""Test support only: route net.py (the scanner's one network path) to a test's fake `urllib.request.urlopen`.

Since net.py builds its own opener, replacing `urllib.request.urlopen` no longer intercepts the scanner. `route`
puts one fake https handler in `net.EXTRA_HANDLERS`; for each request it calls whatever `urllib.request.urlopen` is
at that moment (so the tests' existing fakes, swapped in and out, keep working) and opens no socket. When that is
None, urllib's own function, or a stand-in that raises AssertionError ("no network in this check"), the request is
refused with NetworkUsed, a BaseException: net.py and the code under test catch Exception only, so it reaches the
test and fails it there. It is also recorded, and the cleanup fails if anything swallowed it all the same.
"""
import email.message
import os
import shutil
import tempfile
import unittest
import urllib.request
import urllib.response

import net

ASKED_WHILE_OFF = []


class NetworkUsed(BaseException):
    """Not an Exception on purpose: no `except Exception` on the way can turn it into a failed read."""


class _Route(urllib.request.HTTPSHandler):
    no_socket = True                      # the mark net.py's live-read guard asks for

    def https_open(self, req):
        fake = urllib.request.urlopen
        if fake is None or getattr(fake, "__module__", None) == "urllib.request":
            ASKED_WHILE_OFF.append(req.host)
            raise NetworkUsed("net.py was asked for %s while this test has no network" % req.host)
        try:
            resp = fake(req, timeout=req.timeout)
        except AssertionError as exc:
            ASKED_WHILE_OFF.append(req.host)
            raise NetworkUsed("%s (asked for %s)" % (exc, req.host)) from None
        out = urllib.response.addinfourl(resp, email.message.Message(), req.full_url, 200)
        out.msg = "OK"                    # urllib's HTTPErrorProcessor reads .msg
        return out


def route(add_cleanup=None):
    """Install the route; undo it in `add_cleanup` (a TestCase.addCleanup, or unittest.addModuleCleanup by default).
    The cleanup fails if net.py was asked while the test's network was off. The request log goes to a fresh
    temporary file."""
    saved, saved_log, start = net.EXTRA_HANDLERS, net.LOG, len(ASKED_WHILE_OFF)
    log = tempfile.mkdtemp(prefix="fakenet-")
    net.EXTRA_HANDLERS = list(saved) + [_Route]
    net.LOG = os.path.join(log, "requests.log")            # net.py logs every request it lets through, fakes too

    def undo():
        net.EXTRA_HANDLERS, net.LOG = saved, saved_log
        shutil.rmtree(log, ignore_errors=True)
        asked = ASKED_WHILE_OFF[start:]
        del ASKED_WHILE_OFF[start:]
        if asked:
            raise AssertionError("net.py was asked while the network was off: %s" % ", ".join(sorted(set(asked))))
    (add_cleanup or unittest.addModuleCleanup)(undo)
