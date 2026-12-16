# SPDX-License-Identifier: GPL-2.0-only
"""Reboot on the faulted mirror filesystem, without restoring any of its bytes."""
from pathlib import Path
import runpy
from struct import unpack_from

mirror = runpy.run_path(Path(__file__).with_name('qemu-cli-mirror.py'))
media, frames = mirror['media'], mirror['frames']


class Reopen:
    def __init__(self, fixture, record, fault):
        self.run = fixture['run']
        self.B = fixture['B']
        self.record = record
        self.fault = fault
        self.identity = media.stat().st_ino, self.superblock()[104:120]
        self.prefix = self.read()
        assert (self.prefix is None) == (record[0] == 1)

    def superblock(self):
        with media.open('rb') as f:
            f.seek(1024)
            sb = f.read(1024)
        assert sb[56:58] == b'\x53\xef'
        return sb

    def recovery_flag(self):
        inode, uuid = self.identity
        sb = self.superblock()
        assert media.stat().st_ino == inode and sb[104:120] == uuid
        return bool(unpack_from('<I', sb, 96)[0] & 4)

    def read(self):
        self.run('e2fsck', '-fn', media)
        listing = self.run('debugfs', '-R', 'ls -p /', media)
        assert b'/lost+found/' in listing
        if b'/journal/' not in listing:
            return None
        assert b'Mode:  0600' in self.run('debugfs', '-R', 'stat /journal', media)
        return self.run('debugfs', '-R', 'cat /journal', media)

    def probe(self, invoke, image, op):
        # A read-only guest mount may replay ext4's journal. Inspect only
        # after the VM has unmounted it, independently of the CLI output.
        pending = self.recovery_flag()
        event, phase, step, seq, progress = self.record

        def inspect():
            assert not self.recovery_flag()
            raw = self.read()
            self.raw = raw
            print(f'CLI reopen {self.fault} event={event} seq={seq} needs_recovery={pending}->False '
                  f'bytes={len(raw) if raw is not None else "absent"}', flush=True)
            if not raw:
                assert event == 1
                reason = b'No such file or directory' if raw is None else b'empty or changed mirror'
                return b'journal mirror: '+reason, []
            history = frames(raw, self.B)
            self.history = history
            last, h, _ = history[-1]
            state = 'no_active_header'
            markers = []
            if event == 1:
                assert self.fault == 'flush-late'
                assert len(history) == 1 and last == 1
                assert unpack_from('<IIQQ', h, 16) == (phase, step, seq, progress)
            else:
                assert raw.startswith(self.prefix)
                self.check_chain(history, op)
                if event == 2:
                    current = unpack_from('<Q', h, 24)[0]
                    assert last == 2 and current in (seq-1, seq)
                    assert current < seq or self.fault == 'flush-late'
                    for slot in unpack_from('<2Q', h, 96):
                        pos = (slot+current%2)*self.B
                        assert image[pos:pos+self.B] == h
                    state = 'matched' if current == seq else 'behind'
                    self.behind = current != seq
                    markers.append(f'phase={phase} progress={progress} cleanup={step} copies=2 '.encode())
                else:
                    assert last in (2, 3) and unpack_from('<IIQQ', h, 16) == (phase, step, seq, progress)
                    assert last == 2 or self.fault == 'flush-late'
            if state == 'no_active_header':
                markers.append(b'journal=not_found')
            p, c, n, done = unpack_from('<IIQQ', h, 16)
            print(f'CLI reopen comparison={state} last={last} seq={n}', flush=True)
            markers.append((f'journal_mirror integrity=ok comparison={state} op={h[40:56].hex()} '
                            f'seq={n} phase={p} progress={done} cleanup={c} '
                            f'cleaned={str(last == 3).lower()} plan={str(event != 1).lower()} '
                            f'bytes={len(raw)} ').encode())
            return None, markers

        invoke('status', op, replay=True, mirror=True, mirror_probe=inspect)
        if event == 2 and self.behind:
            invoke('repair-journal', op, replay=True, mirror=True, refusal=mirror['EXACT'])
            assert self.read() == self.raw

    @staticmethod
    def check_chain(history, op):
        assert all(h[40:56].hex() == op for _, h, _ in history)
        assert history[0][0] == 1 and history[0][1] == history[1][1]
        assert sum(bool(body) for _, _, body in history) == 2
        if history[-1][0] == 3:
            assert history[-1] == (3, history[-2][1], b'')
            history = history[:-1]
        for seq, (event, h, _) in enumerate(history[1:], 1):
            assert event == 2 and unpack_from('<Q', h, 24)[0] == seq

    def finished(self, current, op, terminal):
        history = frames(self.read(), self.B)
        assert history[:len(self.history)] == self.history
        self.check_chain(history, op)
        assert history[-1][0] == 3
        assert unpack_from('<II', history[-1][1], 16) == (terminal, 2)
        assert current in [h for _, h, _ in history]
