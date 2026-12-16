# SPDX-License-Identifier: GPL-2.0-only
"""Final forward batch on disposable virtio. Compare every WRITE and FLUSH."""
from pathlib import Path
import runpy
from struct import unpack_from


def exercise(fixture, ready, areas, boot, verify):
    Disk = runpy.run_path(Path(__file__).with_name('qemu-disk.py'))['Disk']
    B,V = fixture['B'],fixture['V']
    block,replace,experiment = (fixture[k] for k in ('block','replace','experiment'))
    disk = Path('fault.raw')
    d0,d1 = areas['D0'],areas['D1']
    n,_,batches,_,length = unpack_from('<5Q',block(ready,d0[0]),24)
    source = bytearray(experiment(ready,f'resume {batches-1}'))
    applied = experiment(ready,f'resume {batches}')
    verified = experiment(applied,'verify 2')
    final = block(applied,0)
    replace(source,0,b'X'*B)
    bad,peer = d0[length+n-1],d1[length+n-1]
    assert block(source,bad)==block(source,peer)==final
    seq = max(unpack_from('<Q',block(source,k),24)[0] for k in areas['A'])
    current = [areas[k][seq%2] for k in ('A','B')]
    progress = [areas[k][1-seq%2] for k in ('A','B')]
    order = [0,*progress,*current]

    def synced(pages):
        return [(op,n) for n in pages for op in ('write','flush')]

    def run(image, fault='none', where=None, **kwargs):
        disk.write_bytes(image)
        dev = Disk(disk,range(V),fault,where)
        with dev.connect() as backend:
            outcome = boot(disk,'verify',backend=backend,**kwargs)
        return outcome,dev.trace

    # A guest can observe new bytes before the backend has flushed them.
    before,trace = run(source,cut=1,side='before',check=b'pre-sync readback block=0 ok')
    assert trace in ([],[('write',0)]) and before==source,trace
    del before
    after,trace = run(source,cut=1,check=b'direct_batch ')
    assert trace==synced([0]) and block(after,0)==final and after[B:]==source[B:],trace
    # Even a fully written page must be replayed until progress is durable.
    paused,trace = run(after,check=b'paused VERIFIED ')
    assert trace==synced(order) and paused==verified,trace
    del after,paused
    # Starting at VERIFIED also checks the target before undo.
    rolled = boot(disk,'rollback',completed_checks=3)
    verify(rolled,experiment(verified,'rollback'),512)
    del rolled
    print('final batch: volatile and durable W[0], repeat and explicit rollback OK',flush=True)

    for fault in ('write','flush','flush-late'):
        stopped,trace = run(source,fault,0,refusal=b'Input/output error',check=b'direct_batch ')
        prefix = [] if fault=='write' else [('write',0)]
        assert trace==prefix+[(fault+'-error',0)],trace
        assert stopped[B:]==source[B:]
        assert block(stopped,0)==(final if fault=='flush-late' else block(source,0))
        del stopped

    # Tear the superblock or either publication of progress or VERIFIED.
    # Only a surviving progress record allows the next boot to skip W[0].
    for i,addr in enumerate(order):
        torn,trace = run(source,'partial',addr,refusal=b'Input/output error')
        assert trace==synced(order[:i])+[('partial-error',addr)],trace
        expected = bytearray(source)
        for j,page in enumerate(order[:i+1]):
            new = block(applied if j<3 else verified,page)
            if j==i:
                new = new[:512]+block(source,page)[512:]
            replace(expected,page,new)
        assert torn==expected
        del expected
        recovered,trace = run(torn,check=b'paused VERIFIED ')
        assert trace==synced(order[0 if i<2 else i:]),(i,trace)
        assert recovered==verified
        del torn,recovered
    print('final batch: three I/O failures and five torn writes, exact recovery traces OK',flush=True)

    # Accessing the old bad physical address is unnecessary until cleanup.
    damaged = fixture['damage'](source,peer)
    stopped,trace = run(damaged,'read',bad,refusal=b'both copies damaged')
    assert stopped==damaged and len(trace)>=3 and all(e==('read-error',bad) for e in trace),trace
    del damaged,stopped
    repaired,trace = run(source,'read',bad,check=b'replacements=1 superblock=true')
    ops = [e for e in trace if e!=('read-error',bad)]
    assert ops==synced([areas['R'][0],*progress,0,*current,*progress]),trace
    moved = experiment(source,'resume 1',faults=[f'eio:{bad}'])
    assert repaired==experiment(moved,'verify 2')
    assert block(repaired,areas['R'][0])==final
    del moved,repaired
    committed = boot(disk,'resume')
    verify(committed,experiment(ready,'resume'),64)
    print('QEMU: final redo EIO, spare before W[0], verified pause and commit OK',flush=True)
