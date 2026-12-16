# SPDX-License-Identifier: GPL-2.0-only
"""Cross-check the standalone read-only CLI on disposable virtio targets."""
from pathlib import Path
from struct import unpack_from


def exercise(kernel, fixture, boot, virtio_hash):
    run, block, seal, B = (fixture[k] for k in ('run', 'block', 'seal', 'B'))
    target, copy = 'e4gr-v5-target', 'e4gr-v5-copy'
    source = fixture['geometry_image'](Path('source.img'), 31, 1024, B)
    disk, control = Path('status.raw'), Path('control.raw')
    control.write_bytes(source[:-B])
    mib = 1 << 20
    length = len(source)
    volume = length//B
    slots = (volume//5, volume*4//5)
    assert slots != ((volume-1)//5, (volume-1)*4//5)

    def inspect(**kwargs):
        before = disk.read_bytes()
        result = boot(kernel, disk, '-', 'status', **kwargs)
        assert result == before and control.read_bytes() == source[:-B]

    # Whole-disk control. Mount competitors only on this disposable branch.
    disk.write_bytes(source[:-B])
    inspect(status_fields=dict(journal='not_found'), isolation='unknown')
    assert boot(kernel, disk, '-', 'matrix') == source[:-B]
    print('CLI status: clean disk, redirected streams and four claim conflicts OK', flush=True)

    def layout(data, start):
        disk.write_bytes(b'\x6d' * (36 << 20))
        table = f'label: gpt\n\nstart={start//512}, size={length//512}, type=L\n'
        run('sfdisk', '--no-reread', '--no-tell-kernel', '--wipe', 'never',
            '--wipe-partitions', 'never', disk, input=table, text=True)
        run('sfdisk', '--verify', disk)
        with disk.open('r+b') as f:
            f.seek(start)
            f.write(data)

    layout(source, mib)
    original = disk.read_bytes()
    def stage(action, op='-'):
        raw = boot(kernel, disk, op, action, part=1, offset=mib, length=length)
        assert raw[:mib] == original[:mib] and raw[mib+length-B:] == original[mib+length-B:]
        assert control.read_bytes() == source[:-B]
        return raw[mib:mib+length]

    # Only the test runner creates the journal. Read its fields directly.
    started = stage('start')
    op = block(started, slots[0]+1)[40:56].hex()
    ready = stage('plan', op)
    pages = [block(ready, addr+i) for addr in slots for i in (0, 1)]
    h = max((p for p in pages if p[:8] == b'E4GRJNL5' and p == seal(p)),
            key=lambda p: unpack_from('<Q', p, 24)[0])
    seq, = unpack_from('<Q', h, 24)
    assert pages[seq%2] == pages[2+seq%2] == h and unpack_from('<I', h, 16) == (2,)
    assert unpack_from('<5Q', h, 72) == (mib, length, volume-1, *slots)
    assert h[240:272] == virtio_hash(target) and h[40:56].hex() == op
    anchor, = unpack_from('<Q', h, 272)
    assert anchor < volume-1 and fixture['digest'](block(ready, anchor)) == h[280:312]
    expected = dict(op=op, command=h[2424:2440].hex(), hash=fixture['digest'](h).hex(),
                    seq=seq, phase=2, scheme=1, target=virtio_hash(target).hex(),
                    offset=mib, length=length, observed_scheme=1, observed_length=length,
                    observed_offset=mib, observed=virtio_hash(target).hex(), control_ok='true',
                    copies=2, isolated='true', ipg=64)
    opts = dict(part=1, offset=mib, length=length)
    inspect(**opts, slot='vda', isolation='continuous', status_fields=expected)
    inspect(**opts, serial=copy, refusal=b'wrong guest disk')
    inspect(**dict(opts, offset=2*mib), refusal=b'wrong guest offset')
    print('CLI status: PREPARED on renamed partition, wrong disk and offset refused OK', flush=True)

    layout(ready, 2*mib)
    inspect(part=1, offset=2*mib, length=length, serial=copy, selected=copy, isolation='broken',
            status_fields=dict(expected, observed=virtio_hash(copy).hex(),
                               observed_offset=2*mib, isolated='false'))
    # A surviving singleton must be reported without repairing its peer.
    layout(fixture['damage'](ready, slots[0]+seq%2), mib)
    inspect(**opts, isolation='continuous', status_fields=dict(expected, copies=1))
    layout(fixture['damage'](ready, anchor), mib)
    inspect(**opts, isolation='continuous', status_fields=dict(expected, control_ok='false'))
    layout(fixture['damage'](ready, *(a+i for a in slots for i in (0, 1))), mib)
    inspect(**opts, refusal=b'no verified header')
    print('CLI status: moved copy, singleton, damaged control and lost headers, no disk changes OK', flush=True)
