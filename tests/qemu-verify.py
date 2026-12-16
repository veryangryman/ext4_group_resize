# SPDX-License-Identifier: GPL-2.0-only
"""Check the guest's verification policy against independently sampled ext4 blocks."""
from pathlib import Path
import runpy
from struct import pack, unpack_from

decode_plan = runpy.run_path(Path(__file__).with_name('qemu-apply.py'))['decode_plan']


def errors(invoke):
    mismatch = b'guest verification selection mismatch'
    invoke('prepare', start_args=['--verify-data=metadata'], refusal=mismatch)
    invoke('prepare', guest_verify='1:8192', start_args=['--verify-data=blocks', '--sample-bytes=4096'],
           refusal=mismatch)
    invoke('convert', replay='convert', guest_verify='1:4096',
           start_args=['--verify-data', 'files', '--sample-ppm', '4096'], refusal=mismatch)
    invoke('convert', replay='convert', guest_verify='0:0', refusal=mismatch)
    invalid = b'invalid verification mode or sample size'
    syntax = b'expected --verify-data'
    for args, reason in [
        (['--verify-data=blocks'], syntax),
        (['--verify-data=files', '--sample-bytes=4096'], syntax),
        (['--verify-data=full', '--sample-ppm=1'], syntax),
        (['--verify-data=blocks', '--sample-bytes=4096', '--sample-ppm=1'], syntax),
        (['--verify-data=blocks', '--sample-bytes=4095'], invalid),
        (['--verify-data=files', '--sample-ppm=0'], invalid),
        (['--verify-data=files', '--sample-ppm=1000001'], invalid),
        (['--sample-bytes=18446744073709551616'], b'invalid sample count'),
    ]:
        invoke('prepare', start_args=args, refusal=reason)
    print('CLI verify: mismatched controller selections and invalid samples refused without writes')


def exercise(disk, start, source, original, used, fixture, invoke, plan, verify, contents):
    B, run, block = (fixture[k] for k in ('B', 'run', 'block'))
    volume = len(source)//B+1
    slots = (volume//5, volume*4//5)
    path = Path('manifest.img')
    path.write_bytes(source)

    def addresses(name):
        return list(map(int, run('debugfs', '-R', 'blocks '+name, path, text=True).split()))

    files = {}
    for name in contents:
        if name != '/x15':
            extents = addresses(name)
            files[extents[0]] = set(extents)
    unwritten = set(addresses('/x15'))
    blocks = set().union(*files.values())
    assert len(files) == 4 and len(blocks) == 15 and len(unwritten) == 3
    assert blocks.isdisjoint(unwritten) and blocks | unwritten <= used

    def fs():
        return disk.read_bytes()[start:start+len(source)]

    def confirm(data, phase, op, mode, arg):
        # Compare both latest slots to the public sampling algorithm. A new
        # operation has a new seed even when converting the same input.
        pages = [block(data, s+i) for s in slots for i in (0, 1)]
        h = max(pages, key=lambda p: unpack_from('<Q', p, 24)[0])
        seq, = unpack_from('<Q', h, 24)
        assert pages[seq%2] == pages[2+seq%2] == h == fixture['seal'](h)
        seed = bytes.fromhex(op)
        assert h[40:56] == seed and unpack_from('<I', h, 16) == (phase,)
        assert h[2472:2488] == pack('<HB5xQ', 1, mode, arg)
        selected = fixture['sampled'](seed, files, mode, arg)
        if mode == 2:
            assert sum(group <= selected for group in files.values()) == 2
            assert all(group <= selected or group.isdisjoint(selected) for group in files.values())
        else:
            assert len(selected) == {0:0, 1:6, 3:15}[mode]
        def root(raw, occupied):
            return fixture['content_root'](raw, seed, mode, arg, occupied-blocks-unwritten, selected)
        initial = root(source, used)
        assert h[312:344] == fixture['parameter_hash'](h, initial)
        if phase == 1:
            assert h[2488:2552] == bytes(64)
        elif phase == 2:
            assert h[2488:2520] == initial
        else:
            assert phase == 4
            path.write_bytes(data)
            verify(path, 64, contents)
            assert h[2488:2552] == initial + root(data, fixture['occupied'](path))
        return selected, h[2488:2552]

    for mode, arg, args in [
        (1, 6*B+111, ['--sample-bytes', str(6*B+111), '--verify-data=blocks']),
        (2, 500000, ['--verify-data', 'files', '--sample-ppm=500000']),
        (0, 0, ['--verify-data=metadata']),
        (3, 0, ['--verify-data', 'full']),
    ]:
        options = dict(guest_verify=f'{mode}:{arg}', start_args=args)
        disk.write_bytes(original)
        op, areas = invoke('prepare', phase=1, cut=4, replay=True, **options)
        selected, _ = confirm(fs(), 1, op, mode, arg)
        planning = disk.read_bytes()
        if mode == 1:
            invoke('resume', op, replay=True, guest_verify='3:0', refusal=b'cannot change saved verification')
            invoke('status', op, guest_verify='1:24687', refusal=b'cannot change saved verification')
        if selected:
            disk.write_bytes(fixture['damage'](planning, start//B+min(selected)))
            invoke('resume', op, replay=True, refusal=b'planning source mismatch')
            disk.write_bytes(planning)
        invoke('resume', op, areas, phase=2, replay=True, check=b'paused PREPARED')
        ready = disk.read_bytes()
        prepared, roots = confirm(fs(), 2, op, mode, arg)
        assert prepared == selected
        invoke('status', op, check=f'verify_mode={mode} verify_arg={arg} '.encode())
        _, groups, redo, undo = decode_plan(source, fs(), used, areas, fixture, plan, 64)
        assert set(redo) == undo and undo.isdisjoint(blocks | unwritten)
        if selected:
            disk.write_bytes(fixture['damage'](ready, start//B+min(selected)))
            invoke('apply', op, replay=True, refusal=b'source projection manifest mismatch')
        if blocks-selected:
            disk.write_bytes(fixture['damage'](ready, start//B+min(blocks-selected)))
            invoke('resume', op, replay=True, unchanged=True, check=b'paused PREPARED')
        disk.write_bytes(ready)
        invoke('apply', op, areas, replay=True, phase=4, targets=redo, writes=undo,
               completed_checks=1, check=b'paused VERIFIED')
        assert confirm(fs(), 4, op, mode, arg) == (selected, roots)
        disk.write_bytes(original)
        def pair(seq):
            return [{s+seq%2} for s in slots]
        schedule = pair(4)+pair(5)
        for i, group in enumerate(groups):
            schedule += [group]+pair(6+i)
        schedule += pair(6+len(groups))
        other, journal = invoke('convert', phase=4, replay='convert', targets=redo, writes=undo,
                                barriers=schedule, planning_prefix=True,
                                completed_checks=2, check=b'paused VERIFIED', **options)
        assert other != op and journal == areas
        converted, _ = confirm(fs(), 4, other, mode, arg)
        print(f'CLI verify mode={mode} arg={arg} prepare={len(selected)} convert={len(converted)} '
              'independent roots OK', flush=True)
