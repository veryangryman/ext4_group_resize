# SPDX-License-Identifier: GPL-2.0-only
"""Build an isolated copy with a precise pause. No test hooks in normal builds."""
from pathlib import Path
import shutil
import subprocess as sp
import sys


def build():
    root = Path(__file__).resolve().parents[1]
    copy = Path('/tmp/cut-source')
    copy.mkdir()
    for name in ['Cargo.toml', 'Cargo.lock', 'build.rs']:
        shutil.copyfile(root/name, copy/name)
    for name in ['src', 'native']:
        shutil.copytree(root/name, copy/name)
    batch = copy / 'src/journal/v5/completion/direct/batch.rs'
    text = batch.read_text()
    write = 'io.write_block(p.target as u64, &block)?;'
    if text.count(write) != 1:
        raise SystemExit('replay implementation changed')
    batch.write_text(text.replace(write, write+'''
            if h.phase == APPLYING && h.progress == h.batches() / 2
                && rows.len() >= 2 && std::ptr::eq(p, &rows[rows.len() / 2 - 1]) {
                eprintln!("cut_after={} width={} progress={} batches={}",
                          rows.len() / 2, rows.len(), h.progress, h.batches());
                loop { std::thread::park(); }
            }'''))
    sp.run(['cargo', 'build', '--locked', '--offline', '--release', '--features', 'device',
            '--bin', 'ext4-group-convert', '--target-dir', '/tmp/cut-build'], cwd=copy, check=True)


def cut(args):
    import re
    import signal
    with sp.Popen(['/tmp/cut-build/release/ext4-group-convert', 'apply',
                   '--progress=off', *args], stderr=sp.PIPE, text=True) as child:
        for line in child.stderr:
            print(line, end='', flush=True)
            hit = re.fullmatch(r'cut_after=(\d+) width=(\d+) progress=(\d+) batches=(\d+)\n', line)
            if hit:
                child.kill()
                written, width, progress, total = map(int, hit.groups())
                if (child.wait() == -signal.SIGKILL and 0 < progress == total // 2
                        and 0 < written == width // 2):
                    return
                break
    raise SystemExit('did not interrupt the middle batch')


if __name__ == '__main__':
    if sys.argv[1:] == ['build']:
        build()
    elif sys.argv[1:2] == ['cut']:
        cut(sys.argv[2:])
    else:
        raise SystemExit('usage: populated-cut.py build | cut TARGET --isolated --op OP')
