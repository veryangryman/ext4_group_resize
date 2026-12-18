# SPDX-License-Identifier: GPL-2.0-only
"""Build only in a private tmpfs. The caller owns device selection and checks."""
from pathlib import Path
import os
import re
import shutil
import signal
import subprocess as sp
import sys


def build(cleanup=False):
    root = Path(__file__).resolve().parents[1]
    copy = Path('/tmp/v6-cut-source')
    copy.mkdir()
    for name in ['Cargo.toml', 'Cargo.lock', 'build.rs']:
        shutil.copyfile(root/name, copy/name)
    for name in ['src', 'native']:
        shutil.copytree(root/name, copy/name)
    if cleanup:
        pause_cleanup(copy/'src/journal/v6/device.rs')
    else:
        pause_packet(copy/'src/journal/v6/plan/reader/execute.rs')
    sp.run(['cargo', 'build', '--locked', '--offline', '--release', '--features', 'device-v6',
            '--bin', 'ext4-group-convert', '--target-dir', '/tmp/v6-cut-build'],
           cwd=copy, check=True)


def pause_packet(executor):
    source = executor.read_text()
    written = '(self.event)(&self.h, Event::Written(first))?;'
    if source.count(written) != 1:
        raise SystemExit('v6 packet writer changed')
    # Do not split writes or insert an extra sync. Stop after a whole extent.
    executor.write_text(source.replace(written, written+'''
            if number == 1 && end >= targets.len().div_ceil(2) && end < targets.len() {
                eprintln!("v6-cut phase={:?} packet={} width={} written={} last={}",
                          self.h.phase, number, targets.len(), end, targets[end-1]);
                loop { std::thread::park(); }
            }'''))


def pause_cleanup(device):
    source = device.read_text()
    handler = "fn event(h: &Header, e: Event<'_>) -> Result<()> {"
    if source.count(handler) != 1:
        raise SystemExit('v6 event handler changed')
    # Address of the completed write, or slot index after erase and readback.
    device.write_text(source.replace(handler, handler+'''
    let point = match &e {
        Event::Erasing(addr) => Some(*addr),
        Event::Removed(slot) => Some(*slot as u64),
        _ => None,
    };
    if let Some(point) = point {
        let tag = format!("{:?}/{}", h.phase, point);
        if std::env::var("E4GR_CLEANUP_CUT").as_deref() == Ok(tag.as_str()) {
            eprintln!("v6-cut cleanup={tag}");
            loop { std::thread::park(); }
        }
    }'''))


def kill_at_marker(binary, command, args, log, progress, env=None):
    """Run only in a private PID namespace on an isolated disposable target."""
    with sp.Popen([binary, 'v6', command, *args], stdout=log,
                  stderr=sp.PIPE, text=True, env=env) as child:
        try:
            for line in child.stderr:
                if not line.startswith('v6-cut '):
                    progress.write(line)
                    continue
                child.kill()
                if child.wait() != -signal.SIGKILL:
                    raise RuntimeError('expected SIGKILL')
                print(line, end='', flush=True)
                return line
        except BaseException:
            # A failed progress log must not leave a parked child holding the device.
            if child.poll() is None:
                child.kill()
            raise
    raise RuntimeError(f'missed v6 cut, child status {child.returncode}')


def interrupt(binary, command, args, log, progress):
    phase = {'apply': 'Applying', 'rollback': 'Rollback'}[command]
    line = kill_at_marker(binary, command, args, log, progress)
    hit = re.fullmatch(rf'v6-cut phase={phase} packet=1 width=(\d+) '
                       r'written=(\d+) last=(\d+)\n', line)
    if hit:
        width, written, last = map(int, hit.groups())
        if 0 < (width + 1)//2 <= written < width:
            return width, written, last
    raise RuntimeError('invalid v6 cut marker')


def interrupt_cleanup(binary, phase, point, args, log, progress):
    command = {'EraseBody': 'rollback', 'EraseFixed': 'resume', 'Release': 'resume'}[phase]
    tag = f'{phase}/{point}'
    env = dict(os.environ, E4GR_CLEANUP_CUT=tag)
    line = kill_at_marker(binary, command, args, log, progress, env)
    if line != f'v6-cut cleanup={tag}\n':
        raise RuntimeError('invalid cleanup cut marker')


def check_prefix(targets, before, after, count, read):
    """All targets in journal order, including preceding and subsequent packets."""
    if not (len(targets) == len(before) == len(after) and 0 < count < len(targets)):
        raise ValueError('invalid prefix')
    changed = pending = 0
    for i, (block, old, new) in enumerate(zip(targets, before, after)):
        if read(block) != (new if i < count else old):
            raise ValueError(f'unexpected bytes at target {i}, block {block}')
        if new != old:
            if i < count:
                changed += 1
            else:
                pending += 1
    if not changed or not pending:
        raise ValueError('no evidence for both versions')
    return changed, pending


def selftest():
    targets = [9, 12, 15, 0]
    for old, new in [(b'abcd', b'xycz'), (b'xycz', b'abcd')]:
        state = dict(zip(targets, new[:2] + old[2:]))
        if check_prefix(targets, old, new, 2, state.get) != (2, 1):
            raise AssertionError('wrong evidence count')
        for block in targets:
            try:
                check_prefix(targets, old, new, 2, {**state, block: 0}.get)
            except ValueError:
                continue
            raise AssertionError(f'missed damage at {block}')
    # The reserve can already contain zero pages on both sides of the cut.
    zero = bytes(4)
    old = b'\0MP\0'
    state = dict(zip(targets, zero[:2] + old[2:]))
    if check_prefix(targets, old, zero, 2, state.get) != (1, 1):
        raise AssertionError('wrong cleanup evidence count')
    for count in (1, 3):
        try:
            check_prefix(targets, old, zero, count, state.get)
        except ValueError:
            continue
        raise AssertionError(f'accepted wrong cleanup cursor {count}')


if __name__ == '__main__':
    selftest()
    if sys.argv[1:] == ['build']:
        build()
    elif sys.argv[1:] == ['build-cleanup']:
        build(cleanup=True)
    elif sys.argv[1:] != ['--selftest']:
        raise SystemExit('usage: journal-v6-cut.py --selftest | build | build-cleanup')
