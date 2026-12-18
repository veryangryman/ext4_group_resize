# SPDX-License-Identifier: GPL-2.0-only
"""Independent little-endian control-page vectors for the Rust unit test."""
import hashlib
import struct
import sys


def run():
    page = bytearray(4096)

    def put(offset, fmt, *args):
        struct.pack_into('<' + fmt, page, offset, *args)

    def stamp(offset, value):
        page[offset:offset+32] = bytes([value])*32

    def emit(seq, phase, outcome=0):
        put(16, 'QII', seq, phase, outcome)
        put(656, 'Q', max(0, phase-9))
        page[4064:] = hashlib.sha256(b'E4GR/v6/control\0' + page[:4064]).digest()
        sys.stdout.buffer.write(page)
        page[416:448] = page[4064:]

    put(0, '8sHHI', b'E4GRJNL6', 6, 0, 4096)
    page[32:80] = b'o'*32 + b'u'*16
    put(80, '8Q', 1048576, 32768*4096+512, 32000, 6553, 26214, 1024, 896, 64)
    put(144, '10Q', 2, 3, 7, 3, 11, 1, 13, 1, 16, 4)
    for i in range(4):
        stamp(224+32*i, i+1)
    for i, length in enumerate((32, 2, 6, 200, 100)):
        put(480+24*i, 'Q', length)
    put(696, '8Q', 1700000000123456789, 1700000000123456789, 0, 32, 1, 0, 32, 1)
    stamp(760, 5)
    stamp(792, 5)
    put(2872, 'Q', 1)
    put(2920, 'QQ16s', 2, 10000, bytes(range(16)))
    emit(1, 1)

    put(672, 'Q', 1)
    put(488, 'Q', 32)
    emit(2, 2)
    for i, length in enumerate((2, 6, 200, 100)):
        put(512+24*i, 'Q', length)
    emit(3, 2)
    stamp(448, 7)
    put(520, 'Q', 2)
    put(616, 'Q', 505)
    put(688, 'Q', 1)
    emit(4, 2)
    for seq, w, u, rows in [(5, 64, 40, 2), (6, 66, 41, 3), (7, 67, 42, 4)]:
        stamp(448, seq+3)
        put(544, 'Q', rows)
        put(568, 'Q', w)
        put(592, 'Q', u)
        put(600, '4Q', w, u, 505, seq-4)
        put(688, 'Q', seq-3)
        emit(seq, 2)
    stamp(352, 11)
    stamp(384, 12)
    emit(8, 3)
    emit(9, 4)
    put(632, 'Q', 1)
    emit(10, 4)
    put(648, 'Q', 2)
    emit(11, 6)
    put(680, 'Q', 1)
    put(824, 'Q', 1025)
    emit(12, 6)
    put(640, 'Q', 1)
    emit(13, 6)
    put(640, 'Q', 2)
    emit(14, 6)
    emit(15, 8, 2)
    emit(16, 10, 2)
    put(664, 'Q', 648)
    emit(17, 10, 2)
    emit(18, 11, 2)
    emit(19, 12, 2)


if __name__ == '__main__':
    run()
