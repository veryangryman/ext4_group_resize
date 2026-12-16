# SPDX-License-Identifier: GPL-2.0-only
"""Repeat the file audit on a GPT partition with a distinct ext4 boundary."""
from pathlib import Path
from struct import unpack_from


def exercise(kernel, fixture, boot, virtio_hash):
    run, block, seal, B = (fixture[k] for k in ('run', 'block', 'seal', 'B'))
    disk = Path('geometry.raw')
    control = Path('control.raw')
    sentinel = b'\xa7' * (1 << 20)
    control.write_bytes(sentinel)
    target = virtio_hash('e4gr-v5-target')

    def case(size, group, tail):
        print(f'GPT ext4_mib={size} bpg={group} tail_bytes={tail}', flush=True)
        f = Path(f'fs-{size}-{group}-{tail}.img')
        initial = fixture['geometry_image'](f, size, group, tail)
        length, fs = len(initial), size << 20
        used = fixture['occupied'](f, fs//B)
        assert 0 in used and len(used) < fs//B
        start = 2 << 20
        end = start + length
        disk.write_bytes(b'\x6d' * (37 << 20))
        table = (f'label: gpt\nunit: sectors\n\nstart={start//512}, size={length//512}, type=L\n'
                 f'start={end//512}, size=2048, type=L\n')
        run('sfdisk', '--no-reread', '--no-tell-kernel', '--wipe', 'never',
            '--wipe-partitions', 'never', disk, input=table, text=True)
        run('sfdisk', '--verify', disk)
        with disk.open('r+b') as out:
            out.seek(start)
            out.write(initial)
        original = disk.read_bytes()
        assert original[start+fs:end] == b'\xd1' * tail
        assert original[end:end+B] == b'\x6d' * B
        op = '-'

        def invoke(action, **kwargs):
            raw = boot(kernel, disk, op, action, length=length, part=1, offset=start, **kwargs)
            assert control.read_bytes() == sentinel
            assert raw[:start] == original[:start] and raw[start+fs:] == original[start+fs:]
            return raw[start:end]

        def header(data, phase):
            # Grid relative to the partition, never to ext4 or the parent disk.
            n = length//B
            slots = (n//5, 4*n//5)
            pages = [block(data, addr+i) for addr in slots for i in (0, 1)]
            valid = [p for p in pages if p[:8] == b'E4GRJNL5' and p == seal(p)]
            h = max(valid, key=lambda p: unpack_from('<Q', p, 24)[0])
            parity = unpack_from('<Q', h, 24)[0] % 2
            assert pages[parity] == pages[2+parity] == h
            assert unpack_from('<I', h, 16) == (phase,)
            assert unpack_from('<5Q', h, 72) == (start, length, fs//B, *slots)
            assert h[240:272] == target
            return h[40:56].hex()

        def unchanged(data):
            assert all(block(data, n) == block(initial, n) for n in used)

        def check(data, ipg):
            assert unpack_from('<I', data, 1028) == (fs//B,)
            assert unpack_from('<3I', data, 1056) == (group, group, ipg)
            f.write_bytes(data[:fs])
            run('e2fsck', '-fn', f)

        assert invoke('guard') == initial
        started = invoke('start', check=b'bootstrap_initial')
        unchanged(started)
        op = header(started, 1)
        prepared = invoke('plan', slot='vda', check=b'prepared seq=')
        unchanged(prepared)
        assert header(prepared, 2) == op
        verified = invoke('verify')
        assert header(verified, 4) == op
        check(verified, 64)
        snapshot = disk.read_bytes()
        committed = invoke('resume', check=b'cleaned phase=6')
        check(committed, 64)
        disk.write_bytes(snapshot)
        # Undo from VERIFIED also checks the target before replaying undo.
        restored = invoke('rollback', check=b'cleaned phase=7', completed_checks=3)
        check(restored, 512)
        unchanged(restored)
        assert all(b'E4GRJNL5' not in data for data in (committed, restored))
        print('GPT geometry: CLI guard, commit, rollback and both boundaries OK', flush=True)

    for args in fixture['GEOMETRIES']:
        case(*args)
