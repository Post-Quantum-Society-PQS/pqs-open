# SPDX-License-Identifier: Apache-2.0
"""No-network guard for test runs.

Put this folder on PYTHONPATH. Python imports `usercustomize` at start, in the test process and in every Python
child that inherits the environment, before any test loads. After that, connect, connect_ex, sendto, sendmsg (with
an address) and name lookups (getaddrinfo, gethostbyname, gethostbyname_ex, gethostbyaddr, getnameinfo) work for
this machine only; anything else raises NoNetwork and nothing is sent.

Not covered (ponytail: Python only; wrap the run in sandbox-exec if these ever need blocking):
- direct use of `_socket` (or ctypes into libc), which skips the patched `socket` module;
- a Python child started with -I, -s, -E or -S, with PYTHONNOUSERSITE set, inside a venv (no user site, so no
  usercustomize), or with a fresh environment that drops PYTHONPATH;
- non-Python tools (cast, forge, openssl, cargo).
Places that start such children today, none opens a socket today:
- index/cmd.py:359 (env without PYTHONPATH; test_R01 runs a Python stand-in for cast through it);
- statement/pes/sig.py:96 (ENV without PYTHONPATH; test_wp04 runs a Python stand-in for openssl through it);
- statement/tests/test_wp04_tester.py:692 (a stand-in started with `-I`).
"""
import ipaddress
import socket


class NoNetwork(OSError):
    pass


def _local(host):
    if host is None or host in ("", "localhost", b"", b"localhost"):
        return True
    if isinstance(host, bytes):
        host = host.decode("ascii", "replace")
    try:
        return ipaddress.ip_address(str(host).split("%")[0]).is_loopback
    except ValueError:
        return False


def _refuse(what, host):
    raise NoNetwork("no network in a test run: %s %r refused (tools/nonet)" % (what, host))


def _addr_guard(name, addr_at=-1, min_args=1):
    real = getattr(socket.socket, name)

    def guarded(self, *args):
        # connect(addr), sendto(data[, flags], addr), sendmsg(buffers[, anc[, flags[, addr]]]): addr only as 4th
        if len(args) >= min_args and self.family in (socket.AF_INET, socket.AF_INET6):
            addr = args[addr_at]
            if not _local(addr[0]):
                _refuse(name, addr[0])
        return real(self, *args)
    setattr(socket.socket, name, guarded)


def _name_guard(name):
    real = getattr(socket, name)

    def guarded(host, *args, **kwargs):
        target = host[0] if name == "getnameinfo" else host      # getnameinfo((host, port), flags)
        if not _local(target):
            _refuse(name, target)
        return real(host, *args, **kwargs)
    setattr(socket, name, guarded)


if not getattr(socket, "_pq_nonet", False):
    for _n in ("connect", "connect_ex", "sendto"):
        _addr_guard(_n)
    _addr_guard("sendmsg", addr_at=3, min_args=4)
    for _n in ("getaddrinfo", "gethostbyname", "gethostbyname_ex", "gethostbyaddr", "getnameinfo"):
        _name_guard(_n)
    socket._pq_nonet = True
