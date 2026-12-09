"""Durable private writes for the key folder (a mode-600 file, forced to disk) and `b32`. Python 3 standard
library only.
"""
import fcntl
import os


def b32(x):
    return x.to_bytes(32, "big")


def full_sync(fd):
    """Force a file or a directory to the disk itself."""
    os.fsync(fd)
    if hasattr(fcntl, "F_FULLFSYNC"):  # macOS: fsync alone may stop at the drive's cache
        fcntl.fcntl(fd, fcntl.F_FULLFSYNC)


def write_private(path, data, how=os.O_TRUNC):
    """Write `data` to a mode-600 file and force it to disk before returning."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | how, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        full_sync(f.fileno())
