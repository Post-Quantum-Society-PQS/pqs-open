# SPDX-License-Identifier: Apache-2.0
"""Addresses that can never sign (finding F3): the zero address, the two common burn addresses, and every
address below 0x10000 (the precompile range and below). A holder on this list is no key."""
import re

BURN = ("0x000000000000000000000000000000000000dead", "0xdead000000000000000042069420694206942069")
_ADDR = re.compile(r"0x[0-9a-f]{40}")


def is_keyless(address):
    """True for a listed address (any case); False for anything else, including text that is not an address."""
    a = address.lower() if isinstance(address, str) else ""
    return bool(_ADDR.fullmatch(a)) and (a in BURN or int(a, 16) < 0x10000)
