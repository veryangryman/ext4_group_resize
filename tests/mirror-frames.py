# SPDX-License-Identifier: GPL-2.0-only
"""Independent decoder shared by file and guest CLI mirror tests."""
from hashlib import sha256
from struct import unpack_from


def frames(data, B):
    prev = bytes(32)
    pos = 0
    result = []
    while pos < len(data):
        magic, event, pages = unpack_from('<8sQQ', data, pos)
        assert magic == b'E4GRMIR1'
        end = pos + 24 + B * (1 + pages)
        prev = sha256(prev + data[pos:end]).digest()
        assert prev == data[end:end+32]
        h = data[pos+24:pos+24+B]
        assert h.startswith(b'E4GRJNL5') and sha256(h[:-32]).digest() == h[-32:]
        result.append((event, h, data[pos+24+B:end]))
        pos = end + 32
    assert pos == len(data)
    return result
