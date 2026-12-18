# SPDX-License-Identifier: GPL-2.0-only
"""Independent vectors for a fragmented plan, sparse UNDO and two X pages."""
import hashlib
import struct
import sys


def sha(*parts):
    return hashlib.sha256(b''.join(parts)).digest()


def pack(fmt, *values):
    return struct.pack('<'+fmt, *values)


op = b'o'*16
fixed = bytes.fromhex(sys.argv[1]) + bytes.fromhex(sys.argv[2])
manifests = bytes([4])*32 + bytes([90])*32
streams = [[], [], [], []]
roots = [bytes(32), bytes(32)]
points = [None, None]


def index(which, records, first):
    tag, kind, width = [(b'E4GRMOV6', 3, 504), (b'E4GRROW6', 4, 42)][which]
    for start in range(0, len(records), width):
        page = len(streams[which])
        chunk = records[start:start+width]
        prefix = pack('8s16sIIQQ16x', tag, op, kind, len(chunk), page, first+start)
        data = (prefix + b''.join(chunk)).ljust(4096, b'\0')
        streams[which].append(data)
        roots[which] = sha(b'E4GR/v6/index\0', pack('I16sQ', kind, op, page),
                           roots[which], data)


def point(packets):
    built = packets + 1
    sizes = pack('8Q', built, 505, packets, 64, *map(len, streams))
    body = sizes + fixed + manifests + b''.join(roots)
    points[built % 2] = (b'E4GRBLD6' + op + pack('Q', 1) + body).ljust(4096, b'\0')
    return sha(b'E4GR/v6/plan\0', op, body)


index(0, [pack('II', 11+i, 2000+i) for i in range(505)], 0)
point(0)
for packet, ids in enumerate([range(67, 131), range(3, 67), [1, 2], [0]], 1):
    rows = []
    first = len(streams[2])
    for i in ids:
        block = 2000+i if i else 0
        ordinal = len(streams[2])
        new = bytes([21+i])*4096
        streams[2].append(new)
        after = sha(b'E4GR/v6/block\0', pack('I16sQQ', 5, op, ordinal, block), new)
        free = i % 3 == 1
        if free:
            rank, before = 2**64-1, bytes(32)
        else:
            rank = len(streams[3])
            old = bytes([1+i])*4096
            streams[3].append(old)
            before = sha(b'E4GR/v6/block\0', pack('I16sQQ', 6, op, ordinal, block), old)
        rows.append(pack('QQQII', block, ordinal, rank, 1 if i else 2, free)+after+before)
    index(1, rows, first)
    final = point(packet)

assert list(map(len, streams)) == [2, 6, 131, 87]
for pages in [*streams, points]:
    sys.stdout.buffer.write(b''.join(pages))
sys.stdout.buffer.write(sha(b'E4GR/v6/checkpoint\0', points[1])+final)
