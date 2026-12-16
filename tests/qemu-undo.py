# SPDX-License-Identifier: GPL-2.0-only
"""Cold undo restarts on disposable virtio, including sparse batches."""
from pathlib import Path
import runpy
from struct import unpack_from


def exercise(fixture, ready, areas, boot, verify):
    Disk = runpy.run_path(Path(__file__).with_name('qemu-disk.py'))['Disk']
    B,V = fixture['B'],fixture['V']
    block,replace,experiment = (fixture[k] for k in ('block','replace','experiment'))
    disk = Path('fault.raw')
    d0,d1 = areas['D0'],areas['D1']
    n,u,batches,_,length = unpack_from('<5Q',block(ready,d0[0]),24)
    groups = [[] for _ in range(batches)]
    free = []
    for i in range(n):
        page = block(ready,d0[1+i//46])
        addr,group,protected = unpack_from('<QQI',page,(i%46)*88)
        (groups[group] if protected else free).append(addr)
    assert free and groups[-1]==[0] and sum(map(len,groups))==u
    assert len(groups[0])>=2
    verified = experiment(experiment(ready,f'resume {batches}'),'verify 2')
    undone = experiment(verified,f'rollback {batches}')

    def seq(image):
        return max(unpack_from('<Q',block(image,k),24)[0] for k in areas['A'])

    def slots(generation):
        return [areas[k][generation%2] for k in ('A','B')]

    def synced(order):
        return [(step,addr) for addr in order for step in ('write','flush')]

    def run(image,action='resume',fault='none',where=None,**kwargs):
        disk.write_bytes(image)
        dev = Disk(disk,range(V),fault,where,batches=groups)
        with dev.connect() as backend:
            outcome = boot(disk,action,backend=backend,**kwargs)
        return outcome,dev.trace

    # Independent trace from row flags. Even a batch with no undo data
    # needs both progress slots. Never issue WRITE to a formerly free W.
    first = seq(verified)+1
    # One item per barrier, singleton for a slot or an isolated target.
    order = slots(first)
    for i,rows in enumerate(groups):
        assert not set(free).intersection(rows)
        if rows:
            order.append(tuple(rows) if len(rows)>1 else rows[0])
        order.extend(slots(first+1+i))
    assert not set(free).intersection(order)

    def barriers(items):
        return [event for item in items for event in (
            [('batch-flush',item)] if isinstance(item,tuple) else synced([item]))]

    for cut in (1,4):
        partial,trace = run(verified,'rollback',cut=cut,check=b'direct_undo ')
        assert trace==barriers(order[:cut]),trace
        start = int(cut>1)
        expected = bytearray(experiment(verified,f'rollback {start}'))
        prev = verified if not start else experiment(verified,'rollback 0')
        replace(expected,order[cut],block(prev,order[cut]))
        assert partial==expected
        del prev,expected
        finished,trace = run(partial,cut=len(order)-cut,
                             check=f'direct_undo seq={first+start} progress={start} '.encode())
        assert trace==barriers(order[cut:]),trace
        assert finished==undone
        del partial,finished
    print(f'undo: {u} protected, {len(free)} skipped, two single-slot restarts OK',flush=True)

    # A torn second target invalidates progress for the entire first batch.
    active = bytearray(experiment(verified,'rollback 0'))
    bad = groups[0][1]
    # Current-batch contents can already be torn. Give both sector
    # ranges distinct bytes so another partial write is observable.
    replace(active,bad,b'X'*B)
    torn,trace = run(active,fault='partial',where=bad,refusal=b'Input/output error')
    assert trace==[('partial-error',bad)],trace
    expected = bytearray(active)
    replace(expected,bad,block(ready,bad)[:512]+block(active,bad)[512:])
    assert torn==expected
    del expected,active
    result,trace = run(torn,cut=len(order)-2)
    assert trace==barriers(order[2:]) and result==undone,trace
    del result,torn

    # Interrupt restoration of the primary superblock and both progress
    # slots. An intact first slot authorizes repair of B without rewriting W.
    last = bytearray(experiment(verified,f'rollback {batches-1}'))
    replace(last,0,b'X'*B)
    tail = order[-3:]
    assert tail==[0,*slots(seq(last)+1)]
    for i,addr in enumerate(tail):
        torn,trace = run(last,fault='partial',where=addr,refusal=b'Input/output error')
        assert trace==synced(tail[:i])+[('partial-error',addr)],trace
        expected = bytearray(last)
        for page in tail[:i]:
            replace(expected,page,block(undone,page))
        replace(expected,addr,block(undone,addr)[:512]+block(last,addr)[512:])
        assert torn==expected
        del expected
        pending = tail if i<2 else tail[2:]
        result,trace = run(torn,cut=len(pending))
        assert trace==synced(pending) and result==undone,trace
        del torn,result
    print('undo: torn ordinary target, superblock and both progress slots OK',flush=True)

    # Lose a final undo copy. Publish the replacement pair before touching 0.
    bad,peer = d0[length+n+u-1],d1[length+n+u-1]
    assert block(last,bad)==block(last,peer)==block(ready,0)
    damaged = fixture['damage'](last,peer)
    refused,trace = run(damaged,fault='read',where=bad,refusal=b'both copies damaged')
    assert refused==damaged and len(trace)>=3 and all(e==('read-error',bad) for e in trace),trace
    del damaged,refused
    writes = [areas['R'][0],*slots(seq(last)+1),0,*slots(seq(last)+2)]
    repaired,trace = run(last,fault='read',where=bad,cut=len(writes),check=b'replacements=1 superblock=true')
    assert trace.count(('read-error',bad))>=3
    assert [e for e in trace if e!=('read-error',bad)]==synced(writes),trace
    assert repaired==experiment(last,'rollback 1',faults=[f'eio:{bad}'])
    del repaired
    result = boot(disk,'resume',check=b'cleaned phase=7')
    verify(result,experiment(verified,'rollback'),512)
    print('QEMU: undo EIO, double loss, spare before block 0, restored source OK',flush=True)
