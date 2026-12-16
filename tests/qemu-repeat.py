# SPDX-License-Identifier: GPL-2.0-only
"""Independent v5 byte checks for the grown, initially clean virtio fixture."""
from hashlib import sha256
from mmap import ACCESS_COPY, mmap
from struct import pack_into, unpack_from

B = 4096


def page(data, n):
    assert 0 <= n < len(data)//B
    return data[n*B:(n+1)*B]


def digest(data):
    return sha256(data).digest()


def negative_control(path, n, replacement, check, stage):
    # Corrupt one page in a private mapping, never the VM's recovery input.
    with path.open('rb') as f, mmap(f.fileno(),0,access=ACCESS_COPY) as view:
        assert page(view,n) != replacement and len(replacement) == B
        view[n*B:(n+1)*B] = replacement
        try:
            check(view)
        except AssertionError as error:
            assert error.args == ((stage,n),), error
        else:
            raise AssertionError(f'{stage} accepted wrong block {n}')


class Plan:
    def header(self, image, phase):
        pairs = []
        for offset in (0,1):
            a,b = [page(image,n+offset) for n in self.slots]
            assert a == b and a[:8] == b'E4GRJNL5' and digest(a[:-32]) == a[-32:]
            seq, = unpack_from('<Q',a,24)
            assert seq % 2 == offset and a[40:72] == self.identity
            pairs.append((seq,a))
        seq,h = max(pairs)
        assert unpack_from('<II',h,16) == (phase,0)
        assert unpack_from('<4Q',h,80) == (len(image),self.blocks,*self.slots)
        assert unpack_from('<II',h,160) == (64,512)
        assert unpack_from('<I',h,356) == (0,)  # no relocations
        return seq,h

    def __init__(self, before, ready, used, gdt, initial):
        self.before, self.ready, self.used = before, ready, used
        self.blocks = len(before)//B
        self.slots = (self.blocks//5,4*self.blocks//5)
        self.identity = initial[40:72]
        assert len(before) == len(ready) and initial[56:72] == before[1128:1144]
        self.seq,h = self.header(ready,2)
        self.prepared = h
        self.gdt = gdt
        a,b,pages,count,offset,index_len = unpack_from('<6Q',h,112)
        assert offset == 0 and pages == (count+127)//128
        raw = ready[a*B:(a+pages)*B]
        assert raw == ready[b*B:(b+pages)*B] and digest(raw) == h[176:208]
        spare,capacity = unpack_from('<QI',h,344)
        self.headers = {p+i for p in self.slots for i in (0,1)}
        self.journal = set(self.headers)
        def reserve(start, size):
            assert 0 < size <= self.blocks-start
            region = range(start,start+size)
            assert self.journal.isdisjoint(region)
            self.journal.update(region)
            return region

        reserve(a,pages)
        reserve(b,pages)
        reserve(spare,capacity)
        streams = [[],[],[]]
        for i in range(count):
            stream,off,start,size = unpack_from('<4Q',raw,32*i)
            assert len(streams[stream]) == off
            streams[stream].extend(reserve(start,size))
        assert self.journal.isdisjoint(used)
        assert all(page(before,n) == page(ready,n) for n in range(self.blocks) if n not in self.journal)
        d0,d1,_ = streams
        index = b''.join(page(ready,n) for n in d0[:index_len])
        assert digest(index) == h[208:240]
        writes,undos,batches = unpack_from('<3Q',index,24)
        length = index_len+writes+undos
        assert length <= len(d0) == len(d1)
        assert all(page(ready,d0[i]) == page(ready,d1[i]) for i in range(length))
        self.redo = {}
        undo = 0
        for i in range(writes):
            pos = B*(1+i//46)+88*(i%46)
            addr,batch,has_old = unpack_from('<2QI',index,pos)
            assert addr not in self.journal and addr not in self.redo and addr < self.blocks
            assert batch < batches and has_old == int(addr in used)
            data = page(ready,d0[index_len+i])
            assert digest(data) == index[pos+24:pos+56]
            if has_old:
                old = page(ready,d0[index_len+writes+undo])
                assert old == page(before,addr) and digest(old) == index[pos+56:pos+88]
                undo += 1
            self.redo[addr] = data
            if addr == gdt:
                assert has_old and data != page(before,addr)
                self.progress = batch
                # Two APPLYING slots, three barriers per completed batch,
                # then the shared data barrier of the batch containing GDT.
                self.cut = 2+3*batch+1
                self.prefix = set(self.redo)
            elif gdt in self.redo and batch == self.progress:
                self.prefix.add(addr)
        assert undo == undos and gdt in self.redo and 0 in self.redo and 0 not in self.prefix
        assert 0 < self.progress < batches and writes > len(self.prefix)
        print(f'occupied={len(used)} journal={len(self.journal)} undo={undos}',flush=True)
        print(f'GDT block={gdt}, cut after {len(self.prefix)}/{writes} W, '
              f'{self.progress}/{batches} confirmed batches, sync #{self.cut}',flush=True)

    def check_cut(self, mixed):
        seq,h = self.header(mixed,3)
        assert seq == self.seq+1+self.progress
        assert unpack_from('<Q',h,32) == (self.progress,)
        # Both slot pairs must still describe the last two confirmed batches.
        for progress in (self.progress-1,self.progress):
            expected = bytearray(self.prepared)
            generation = self.seq+1+progress
            pack_into('<IIQQ',expected,16,3,0,generation,progress)
            expected[-32:] = digest(expected[:-32])
            for slot in self.slots:
                addr = slot+generation%2
                assert page(mixed,addr) == expected, ('cut',addr)
        for n in range(self.blocks):
            if n not in self.headers:
                expected = self.redo[n] if n in self.prefix else page(self.ready,n)
                assert page(mixed,n) == expected, ('cut',n)

    def test_cut(self, path, mixed):
        self.check_cut(mixed)
        # Missed GDT write, then a premature superblock publication.
        negative_control(path,self.gdt,page(self.before,self.gdt),self.check_cut,'cut')
        negative_control(path,0,self.redo[0],self.check_cut,'cut')

    def test_final(self, path, mixed, final, action):
        def check(data):
            self.check_final(mixed,data,action)
        check(final)
        opposite = page(self.before,self.gdt) if action == 'resume' else self.redo[self.gdt]
        negative_control(path,self.gdt,opposite,check,action)
        slot = self.slots[0]
        negative_control(path,slot,page(mixed,slot),check,action)

    def check_final(self, mixed, final, action):
        # Rollback need not restore the old contents of free space. Check
        # all occupied pages and require complete erasure of the journal.
        assert len(final) == len(self.before) and final[1128:1144] == self.before[1128:1144]
        for n in range(self.blocks):
            if n in self.journal:
                expected = bytes(B)
            elif n in self.redo and action == 'resume':
                expected = self.redo[n]
            elif n in self.prefix and n not in self.used:
                expected = page(mixed,n)
            else:
                expected = page(self.before,n)
            assert page(final,n) == expected, (action,n)
