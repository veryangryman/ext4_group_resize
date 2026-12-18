# SPDX-License-Identifier: GPL-2.0-only
"""Independent MAP/PARAMS vectors. Emit both objects, then their two roots."""
import hashlib
import struct
import sys


def pages(kind, records):
    index = 0
    first = 0
    previous = bytes(32)
    while first < len(records):
        data = bytearray()
        count = 0
        for row in records[first:]:
            if len(data) + len(row) > 4032:
                break
            data.extend(row)
            count += 1
        assert count > 0
        magic = [b'E4GRMAP6', b'E4GRPAR6'][kind-1]
        prefix = struct.pack('<8s16sIIQQ16x', magic, b'o'*16, kind, count, index, first)
        raw = (prefix + data).ljust(4096, b'\0')
        sys.stdout.buffer.write(raw)
        context = struct.pack('<I16sQ', kind, b'o'*16, index)
        previous = hashlib.sha256(b'E4GR/v6/fixed\0'+context+previous+raw).digest()
        first += count
        index += 1
    assert index == 2
    return previous


def field(tag, *values):
    return struct.pack('<II'+'Q'*len(values), tag, len(values)*8, *values)


runs = [(0, 0, 100, 32), (1, 0, 200, 2), (2, 0, 300, 6)]
runs.extend((3, i, 400+2*i, 1) for i in range(124))
runs += [(3, 124, 800, 76), (4, 0, 900, 100), (5, 0, 1000, 2),
         (6, 0, 1100, 6), (7, 0, 1200, 200), (8, 0, 1400, 100)]
params = [
    field(1, 32000, 4096, 8192, 256, 1024, 896, 64),
    field(2, 1, 1, 1, 0, 3),
    field(3, 2, 10000, *struct.unpack('<QQ', bytes(range(16)))),
    field(4, 64, 128, 10, 20),
]
params.extend(field(5, x, x+1) for x in range(4000, 4322, 2))
m = pages(1, [struct.pack('<4Q', *run) for run in runs])
p = pages(2, params)
sys.stdout.buffer.write(m+p)
