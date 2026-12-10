# SPDX-License-Identifier: Apache-2.0
"""The no-network guard (tools/nonet/usercustomize.py): lookups, connections, sends and urlopen to public hosts are
refused, loopback works, and a Python child is guarded too. Run as: PYTHONPATH=tools/nonet python3
tools/nonet/test_nonet.py (exit 0 only if the guard is active)."""
import socket
import subprocess
import sys
import urllib.request

assert getattr(socket, "_pq_nonet", False), "guard not active: nothing was tried"   # checked before any call below
NoNetwork = sys.modules["usercustomize"].NoNetwork


def refused(f):
    try:
        f()
    except NoNetwork:
        return True
    return False


assert refused(lambda: socket.getaddrinfo("example.com", 443))
assert refused(lambda: socket.create_connection(("192.0.2.1", 443), timeout=1))        # TEST-NET-1, numeric
assert refused(lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", ("192.0.2.1", 53)))
assert refused(lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendmsg([b"x"], [], 0, ("192.0.2.1", 53)))
assert refused(lambda: socket.gethostbyaddr("192.0.2.1"))                               # a reverse lookup is a query
assert refused(lambda: socket.getnameinfo(("192.0.2.1", 53), 0))
try:
    urllib.request.urlopen("https://example.com/", timeout=1)
    raise SystemExit("urlopen was not refused")
except OSError as exc:
    assert "tools/nonet" in str(exc), exc
srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)                        # loopback still works
socket.create_connection(srv.getsockname(), timeout=2).close(); srv.close()
child = subprocess.run([sys.executable, "-c", "import socket; print(getattr(socket, '_pq_nonet', False))"],
                       capture_output=True, text=True)
assert child.stdout.strip() == "True", "a Python child is not guarded"
print("nonet guard active: public lookup, reverse lookup, connect, sendto, sendmsg and urlopen refused; loopback works; child guarded")
