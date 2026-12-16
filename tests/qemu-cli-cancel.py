# SPDX-License-Identifier: GPL-2.0-only
"""Crash during explicit cancellation or automatic cancellation of an empty plan."""
import os
from pathlib import Path
import runpy
from struct import pack, unpack_from

cleanup = runpy.run_path(Path(__file__).with_name('qemu-cli-cleanup.py'))
headers = runpy.run_path(Path(__file__).with_name('qemu-cli-headers.py'))
B = cleanup['B']


def fixed_point(image, fixture):
    # Prepare the input before the first boot. Require real movement here
    # and an empty second projection in the guest.
    args = ['--image', str(image), '--ipg=512', '--inode-policy=full', '--write-map']
    fixture['run'](fixture['unit'], '--exact', 'sample::project', '--ignored', '--nocapture',
                   env=fixture['env'], input='\n'.join(args)+'\n', text=True)
    data = bytearray(image.read_bytes())
    with Path('ipg=512 strategy=identity policy=full.blocks').open('rb') as pages:
        while raw := pages.read(8):
            n, = unpack_from('<Q', raw)
            assert 0 < n < len(data)//B
            page = pages.read(B)
            assert len(page) == B
            fixture['replace'](data, n, page)
    assert data != image.read_bytes()
    image.write_bytes(data)


def exercise(disk, start, source, fixture, invoke, inject, slots, scenario):
    empty = scenario.startswith('cli-empty-')
    action = 'resume' if empty else 'cancel'
    reason = b'cancel reason=' + (b'empty_write_set' if empty else b'requested')
    options = dict(guest_policy='full', keep_ipg=True, start_args=['--inode-policy=full']) if empty else {}
    op, areas = invoke('prepare', replay=True, phase=1, cut=4, **options)

    def fs(raw):
        return raw[start:start+len(source)]

    def run(verb, **kwargs):
        invoke(verb, op, areas, replay=True, **kwargs)
        return disk.read_bytes()

    initial = bytearray(disk.read_bytes())
    layout = cleanup['cleanup_schedule'](fs(initial), fixture, slots, areas, phase=1)
    header, _, streams, _, _, _ = layout
    assert unpack_from('<QQ', header, 24) == (1, 0)
    assert bool(header[12] & 4) == empty
    # At progress zero no stream page is live. Give the whole arena distinct
    # nonzero contents so even a torn zero write can be distinguished.
    for n in streams:
        fixture['replace'](initial, start//B+n, pack('<Q', n)*(B//8))
    disk.write_bytes(initial)
    clean = run(action, expected=areas, completed_checks=2, check=reason)
    fs_clean = fs(clean)
    assert all(fixture['block'](fs_clean, n) == bytes(B) for n in areas)
    disk.write_bytes(initial)
    if scenario.endswith('-cancelled'):
        return publications(disk, start, fixture, run, inject, fs, op, layout, initial, clean, action)

    cancelled = run(action, phase=8, cut=2, check=reason)
    cleanup['check_cleanup'](disk, start, fixture, run, inject, fs, op, slots, layout, cancelled, clean,
                             scenario=scenario, phase=8, seq=2, action='cancel', targets={})


class CancelDisk(headers['HeaderDisk']):
    """Only an empty projection may also write temporary sort pages."""

    def __init__(self, disk, start, length, kind, addr, pair, scratch):
        super().__init__(disk, start, length, kind, addr, pair, set())
        self.scratch = scratch
        self.sorted_pages = {}

    def process(self, file, cmd, offset, size, data):
        if cmd == headers['faults']['nbd']['WRITE']:
            first = (offset-self.start)//B
            if first in self.scratch:
                # Scratch can be merged, reordered and rewritten. Give it
                # write-through semantics independently of the header fault.
                assert offset % B == size % B == 0 and size
                for i in range(size//B):
                    assert first+i in self.scratch
                    self.sorted_pages[first+i] = data[i*B:(i+1)*B]
                assert os.pwrite(file, data, offset) == size
                return 0, b''
            assert first in self.pair
        return super().process(file, cmd, offset, size, data)


def publications(disk, start, fixture, run, inject, fs, op, layout, initial, clean, action):
    block, seal, replace = (fixture[k] for k in ('block', 'seal', 'replace'))
    previous, (a,b,c,d), _, _, erase, tail = layout
    before = fs(initial)
    pair = (a,b)
    scratch = set()
    if action == 'resume':
        m0, _, _, rows = unpack_from('<4Q', previous, 112)
        pages, = unpack_from('<I', previous, 2612)
        stream = []
        for i in range(rows):
            kind, off, addr, count = unpack_from('<4Q', before, m0*B+i*32)
            if kind == 2:
                assert off == len(stream)
                stream.extend(range(addr, addr+count))
        scratch = set(stream[2:2+pages])
        assert len(scratch) == pages > 0

    def fail(kind, i):
        disk.write_bytes(initial)
        addr = pair[i]
        dev = CancelDisk(disk, start, len(before), kind, addr, pair, scratch)
        actual = inject(action, op, dev)
        assert dev.hits == 1 and dev.attempted == set(pair[:i+1])
        trace = [('write',a), ('flush',a)] if i else []
        if kind.startswith('flush'):
            trace.append(('write', addr))
        assert dev.trace == trace+[(kind+'-error', addr)], dev.trace
        page = dev.pages[0]
        assert dev.pages == [page]*(i+1) and page == seal(page)
        assert unpack_from('<IIQQ', page, 16) == (8, 1, 2, 0)
        assert page[:16] == previous[:16] and page[40:3952] == previous[40:3952]
        assert page[3968:4064] == previous[3968:4064]
        copies = i + int(kind == 'flush-late')
        expected = bytearray(before)
        assert bool(dev.sorted_pages) == bool(scratch)
        for n, data in dev.sorted_pages.items():
            replace(expected, n, data)
        for n in pair[:copies]:
            replace(expected, n, page)
        if kind == 'partial':
            expected[addr*B:addr*B+512] = page[:512]
            torn = block(expected, addr)
            assert torn != seal(torn) and torn != block(before, addr)
        assert actual == expected
        print(f'CLI {action}: CANCELLED copy={i+1} fault={kind} durable={copies}', flush=True)

        # The decision is binding from the first surviving copy. The other
        # one must be repaired verbatim and flushed before erasing any stream.
        remaining = [{n} for n in pair[copies:]]
        if kind == 'flush-late' and i == 0:
            run('status', check=b'phase=8 progress=0 cleanup=1 copies=1')
            run('resume', refusal=b'guest command not allowed in current phase')
            run('cancel', isolation='broken', refusal=b'guest isolation not confirmed')
            run('cancel', cid='0'*32, refusal=b'stale command ID')
            repaired = run('cancel', phase=8, barriers=remaining, cut=1)
            replace(expected, b, page)
            assert fs(repaired) == expected
            remaining = []
        if not copies and kind == 'partial':
            run('status', check=b'phase=1 progress=0 cleanup=0 copies=2')
            # Without a decision the original work is still resumable.
            if scratch:
                assert run('resume', completed_checks=2, check=b'cancel reason=empty_write_set') == clean
                return
            interrupted = disk.read_bytes()
            run('resume', phase=2, check=b'paused PREPARED')
            disk.write_bytes(interrupted)
        recovered = run('cancel', barriers=remaining+erase+[{c},{d}]+tail, check=b'cleaned phase=8')
        assert recovered == clean

    for i in (0, 1):
        for kind in ('write', 'partial', 'flush', 'flush-late'):
            fail(kind, i)
    print(f'CLI {action}: both CANCELLED slots, repair and cleanup OK', flush=True)
