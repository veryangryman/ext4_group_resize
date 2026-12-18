# SPDX-License-Identifier: GPL-2.0-only
"""Single-use local NBD test disk for QEMU. No TCP, devices or external files."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import errno
import os
from pathlib import Path
import socket
import struct

B = 4096
READ, WRITE, DISC, FLUSH = range(4)
REQUEST = struct.Struct('>II8sQI')
REPLY = struct.Struct('>II8s')


class Server:
    def serve(self, listener):
        client, _ = listener.accept()
        with client, self.path.open('r+b',buffering=0) as f:
            client.settimeout(30)
            capacity = os.fstat(f.fileno()).st_size
            # Oldstyle handshake. Advertise only HAS_FLAGS and SEND_FLUSH.
            client.sendall(struct.pack('>8sQQI124x',b'NBDMAGIC',0x420281861253,capacity,5))
            with client.makefile('rb') as stream:
                while raw := stream.read(REQUEST.size):
                    magic, cmd, cookie, offset, size = REQUEST.unpack(raw)
                    assert magic == 0x25609513 and offset+size <= capacity
                    if cmd == DISC:
                        return
                    assert cmd in (READ,WRITE,FLUSH), cmd
                    data = stream.read(size) if cmd == WRITE else b''
                    assert cmd != WRITE or len(data) == size
                    error, reply = self.process(f.fileno(),cmd,offset,size,data)
                    client.sendall(REPLY.pack(0x67446698,error,cookie)+reply)

    @contextmanager
    def connect(self):
        # The controller creates a fresh private tmpfs per suite invocation.
        assert Path.cwd() == Path('/tmp') and self.path in (Path('fault.raw'), Path('mirror.raw'))
        assert self.path.is_file() and not self.path.is_symlink() and self.path.stat().st_nlink == 1
        path = self.path.absolute().with_suffix('.sock')
        with socket.socket(socket.AF_UNIX) as listener, ThreadPoolExecutor(1) as executor:
            listener.bind(str(path))
            listener.listen(1)
            listener.settimeout(10)
            task = executor.submit(self.serve,listener)
            try:
                yield 'nbd:unix:'+str(path)
            finally:
                path.unlink()
                task.result()


class Disk(Server):
    def __init__(self, path, blocks, fault='none', target=None, erase=(), batches=()):
        assert path == Path('fault.raw') and Path.cwd() == Path('/tmp')
        assert path.is_file() and not path.is_symlink() and path.stat().st_nlink == 1
        self.path = path
        self.mapping = {n:i for i,n in enumerate(blocks)}
        assert len(self.mapping) == len(blocks)
        assert fault in ('none', 'read', 'write', 'partial', 'flush', 'flush-late')
        self.fault, self.target = fault, target
        self.trace = []
        self.hits = 0
        self.read_sizes = []
        self.pending = None
        self.erase = set(erase)
        self.zeros = {}
        self.targets = {n: tuple(group) for group in batches if len(group)>1 for n in group}
        self.dirty = {}

    def flush_batch(self, file):
        # Record the exact set of targets sharing a FLUSH. The kernel can
        # reorder or merge writes inside a batch. Reject cross-batch writes.
        group = self.targets[next(iter(self.dirty))]
        if self.hits and self.fault in ('write','partial'):
            return errno.EIO, b''
        assert tuple(sorted(self.dirty)) == group, (group, self.dirty.keys())
        fault = self.fault if self.target in group else 'none'
        if fault != 'flush':
            for pos,buf in self.dirty.values():
                assert os.pwrite(file,buf,pos) == B
            self.dirty.clear()
            os.fdatasync(file)
        if fault in ('flush','flush-late'):
            self.hits += 1
            self.trace.append((fault+'-error',group))
            return errno.EIO, b''
        self.trace.append(('batch-flush',group))
        return 0,b''

    def process(self, file, cmd, offset, size, data):
        # Identity mapping for the whole virtio disk or only live.img
        # extents when an outer filesystem has unrelated metadata writes.
        if cmd == FLUSH:
            assert offset == size == 0
            if self.dirty:
                return self.flush_batch(file)
            if self.zeros:
                assert self.pending is None
                for pos in self.zeros:
                    assert os.pwrite(file, bytes(B), pos) == B
                self.trace.append(('erase-flush', sorted(self.zeros.values())))
                self.zeros.clear()
            if self.pending:
                n, pos, buf = self.pending
                if self.fault == 'flush' and n == self.target:
                    self.hits += 1
                    self.trace.append(('flush-error',n))
                    return errno.EIO, b''
                assert os.pwrite(file,buf,pos) == B
                self.pending = None
                if self.fault == 'flush-late' and n == self.target:
                    # Persistence succeeded, but the caller still sees EIO.
                    os.fdatasync(file)
                    self.hits += 1
                    self.trace.append(('flush-late-error',n))
                    return errno.EIO, b''
                self.trace.append(('flush',n))
            os.fdatasync(file)
            return 0, b''

        touched = [self.mapping[n] for n in range(offset//B, (offset+size+B-1)//B)
                   if n in self.mapping]
        if cmd == READ:
            if self.fault == 'read' and self.target in touched:
                self.hits += 1
                self.trace.append(('read-error',self.target))
                self.read_sizes.append(size)
                return errno.EIO, b''
            result = os.pread(file,size,offset)
            assert len(result) == size
            for pos,buf in self.dirty.values():
                lo, hi = max(offset,pos), min(offset+size,pos+B)
                if lo < hi:
                    result = result[:lo-offset]+buf[lo-pos:hi-pos]+result[hi-offset:]
            for pos in self.zeros:
                lo, hi = max(offset,pos), min(offset+size,pos+B)
                if lo < hi:
                    result = result[:lo-offset]+bytes(hi-lo)+result[hi-offset:]
            if self.pending:
                _, pos, buf = self.pending
                lo, hi = max(offset,pos), min(offset+size,pos+B)
                if lo < hi:
                    result = result[:lo-offset]+buf[lo-pos:hi-pos]+result[hi-offset:]
            return 0, result

        assert cmd == WRITE
        if not touched:
            assert os.pwrite(file,data,offset) == size
            return 0, b''
        if any(n in self.targets for n in touched):
            assert self.pending is None and not self.zeros and offset % B == 0
            assert size == len(touched)*B and all(n in self.targets for n in touched)
            if self.target in touched and self.fault in ('write','partial'):
                if self.fault == 'partial':
                    pos = offset + touched.index(self.target)*B
                    assert os.pwrite(file,data[pos-offset:pos-offset+512],pos) == 512
                    os.fdatasync(file)
                self.hits += 1
                self.trace.append((self.fault+'-error',self.target))
                return errno.EIO,b''
            for i,n in enumerate(touched):
                assert n not in self.dirty
                self.dirty[n] = offset+i*B,data[i*B:(i+1)*B]
            return 0,b''
        assert not self.dirty
        # The guest may merge and reorder zero writes within one erase batch.
        # Keep all other paths strict, including both publication barriers.
        if self.erase.intersection(touched):
            assert self.pending is None and offset % B == 0
            assert size == len(touched)*B and not any(data)
            assert self.erase.issuperset(touched)
            if self.fault == 'write' and self.target in touched:
                self.hits += 1
                self.trace.append(('write-error',self.target))
                return errno.EIO, b''
            for i,n in enumerate(touched):
                pos = offset+i*B
                assert pos not in self.zeros
                self.zeros[pos] = n
            assert len(self.zeros) <= 4096
            return 0, b''
        assert not self.zeros
        assert size == B and offset % B == 0 and self.pending is None, (offset,size,self.trace)
        n, = touched
        if n == self.target and self.fault in ('write','partial'):
            if self.fault == 'partial':
                old = os.pread(file,B,offset)
                assert old[:512] != data[:512] and old[512:] != data[512:]
                assert os.pwrite(file,data[:512],offset) == 512
                os.fdatasync(file)
            self.hits += 1
            self.trace.append((self.fault+'-error',n))
            return errno.EIO, b''
        self.trace.append(('write',n))
        self.pending = n,offset,data
        return 0, b''
