# SPDX-License-Identifier: GPL-2.0-only
"""One durable APPLYING checkpoint on a sparse 2 GiB partition, two recoveries."""
from mmap import ACCESS_READ, mmap
from pathlib import Path
import runpy
from struct import pack_into, unpack_from

suite = Path(__file__).parent
decode_plan = runpy.run_path(suite/'qemu-apply.py')['decode_plan']
cleanup_schedule = runpy.run_path(suite/'qemu-commit.py')['cleanup_schedule']
namespace = runpy.run_path(suite/'qemu-roundtrip.py')['namespace']


def populate(run, image):
    # More objects than the new group can hold, plus two names for a file
    # with real data. Reopening the same paths must preserve their identity.
    Path('payload').write_bytes(b'first page\n'*419 + bytes(8192) + b'last byte')
    commands = ['mkdir /tree', 'write payload /early']
    commands.extend(f'write /dev/null /tree/item{i}' for i in range(96))
    commands += ['write payload /tree/data', 'ln /tree/data /alias',
                 'set_inode_field /tree/data links_count 2', 'symlink /link tree/data']
    run('debugfs', '-w', '-f', '-', image, input='\n'.join(commands)+'\n', text=True)


def exercise(fixture, disk, control, start, original, used, ready, areas, reserved, ranges, command, sparse):
    B, run, seal, digest = (fixture[k] for k in ('B', 'run', 'seal', 'digest'))
    length = control.stat().st_size
    zero = bytes(B)
    h = ready[areas['A'][0]]
    op = h[40:56].hex()
    names = namespace(control)
    assert names['/alias'] == names['/tree/data']
    assert names['/alias'][-1] == names['/early'][-1] == Path('payload').read_bytes()
    assert names['/link'][-1] == b'tree/data'
    assert all(f'/tree/item{i}' in names for i in range(96))

    def plan(_data):
        d0, d1, scratch = (areas[k] for k in ('D0', 'D1', 'S'))
        first = ready[d0[0]]
        assert first[:8] == b'E4GRPLN1'
        size, = unpack_from('<Q', first, 64)
        assert 0 < size <= min(len(d0), len(d1), len(scratch)-2)
        for i in range(size):
            assert ready.get(d0[i]) == ready.get(d1[i]) == ready.get(scratch[i+2])
        return h, d0[:size], d1[:size], scratch

    # The existing plan decoder reads only the indicated pages. Release
    # both read-only mappings before any further boot or snapshot restore.
    with control.open('rb') as src, disk.open('rb') as dst, \
            mmap(src.fileno(), length, access=ACCESS_READ) as source, \
            mmap(dst.fileno(), length, access=ACCESS_READ, offset=start) as data:
        slots, groups, redo, undo = decode_plan(source, data, used, reserved, fixture, plan, 64)
        _, _, _, fixed, erase, _ = cleanup_schedule(data, fixture, slots, reserved, phase=2)
    assert set(redo) == undo
    for interval in ranges:
        a, b = map(int, interval.split('..'))
        assert (reserved | undo).isdisjoint(range(a, b))
    assert any(redo[n] != original.get(n, zero) for n in groups[0])
    clean_source = {n: page for n, page in original.items() if n not in reserved}

    def patch(pages, updates):
        out = pages.copy()
        for n in updates:
            if redo[n] == zero:
                out.pop(n, None)
            else:
                out[n] = redo[n]
        return out

    def restore(snapshot):
        # Recreate the exact pre-boot disk, including zeros overwritten by
        # nonzero pages in the other branch. There is no live VM here.
        current = sparse(disk, start)
        with disk.open('r+b') as f:
            for n in current.keys() | snapshot.keys():
                if current.get(n) != snapshot.get(n):
                    assert 0 <= n < length//B
                    f.seek(start+n*B)
                    f.write(snapshot.get(n, zero))
        assert sparse(disk, start) == snapshot

    def pair(seq):
        return [{n+seq%2} for n in slots]

    def replay(seq, batches):
        barriers = []
        for i, group in enumerate(batches, 1):
            barriers += [group]+pair(seq+i)
        return barriers

    def finish(decision):
        return (pair(decision)+erase+pair(decision+1)+[{n} for n in fixed]
                +pair(decision)+pair(decision+1))

    def checkpoint(image, seq, progress, updates):
        expected = patch(ready, updates)
        for generation in (seq-1, seq):
            phase = 4 if generation == seq and progress == 0 else 3
            done = (len(groups) if progress == 0 else progress-1) if generation < seq else progress
            page = bytearray(h)
            pack_into('<IIQQ', page, 16, phase, 0, generation, done)
            page[3952:3968] = image[slots[0]+generation%2][3952:3968]
            for n in slots:
                expected[n+generation%2] = seal(page)
        assert image == expected

    def status(mixed):
        page = mixed[slots[0]]
        result = command('status', op, expected_ranges=ranges, check=[
            f'op={op} command={op} seq=6 hash={digest(page).hex()}'.encode(),
            b'phase=3 progress=1 cleanup=0 copies=2 ', b'control_ok=true'])
        assert result == mixed

    def verify(image, ipg):
        assert image == (clean_source if ipg == 512 else patch(clean_source, redo))
        assert image[0][1128:1144] == original[0][1128:1144]
        assert unpack_from('<I', image[0], 1064)[0] == ipg
        path = Path('grid-result.img')
        with path.open('wb') as f:
            f.truncate(length)
            for n, page in image.items():
                if 0 <= n < length//B:
                    f.seek(n*B)
                    f.write(page)
        run('e2fsck', '-fn', path)
        assert namespace(path) == names
        run('sfdisk', '--verify', disk)
        assert command('status', check=b'journal=not_found') == image

    verified_seq = 6+len(groups)
    forward = pair(5)+replay(5, groups)+pair(verified_seq)

    def convert(resume):
        action = 'resume' if resume else 'apply'
        barriers = forward[5:] if resume else forward
        verified = command(action, op, barriers=barriers, completed_checks=1, check=b'paused VERIFIED')
        checkpoint(verified, verified_seq, 0, redo)
        image = command('commit', op, barriers=finish(verified_seq+1), check=b'cleaned phase=6')
        verify(image, 64)
        return image

    reference = convert(False)
    restore(ready)
    mixed = command('apply', op, barriers=forward[:5], cut=5)
    checkpoint(mixed, 6, 1, groups[0])
    status(mixed)
    assert convert(True) == reference
    print(f'CLI grid replay: slots={slots} J={len(reserved)} confirmed={len(groups[0])} '
          f'resumed={len(redo)-len(groups[0])} identical commit OK', flush=True)

    restore(mixed)
    status(mixed)
    reverse = pair(7)+replay(7, groups)+finish(8+len(groups))
    rolled = command('rollback', op, barriers=reverse, completed_checks=2, check=b'cleaned phase=7')
    verify(rolled, 512)
    print(f'CLI grid replay: same seq=6 rollback={len(undo)} paths={len(names)} '
          'links, exclusions and journal cleanup OK', flush=True)
