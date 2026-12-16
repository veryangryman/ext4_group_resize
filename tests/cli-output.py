# SPDX-License-Identifier: GPL-2.0-only
"""Run inside analyzer.sh's private tmpfs. Optionally compare a previous binary."""
from hashlib import sha256
import os
from pathlib import Path
import resource
import signal
import subprocess as sp
import sys
import tempfile


exe = '/tmp/target/release/ext4-group-analyze'


def broken_pipe(args, stream):
    reader, writer = os.pipe()
    os.close(reader)
    with os.fdopen(writer, 'wb') as dest:
        opts = dict(stdout=sp.PIPE, stderr=sp.PIPE)
        opts[stream] = dest
        return sp.run([exe, *args], **opts)


def output_error(result):
    assert result.returncode == 1, (result.returncode, result.stderr)
    assert b'stdout:' in result.stderr and b'panicked' not in result.stderr, result.stderr


def check(args, marker, sink):
    cmd = [exe, *args]
    ok = sp.run(cmd, capture_output=True, check=True)
    assert marker in ok.stdout and not ok.stderr, (args, ok.stderr)
    with sink.open('rb') as dest:
        output_error(sp.run(cmd, stdout=dest, stderr=sp.PIPE))
    assert sink.stat().st_size == 0
    output_error(broken_pipe(args, 'stdout'))
    return ok.stdout


def cut_at(args, reference, offset, sink):
    # Limit only the child. A short write followed by EFBIG must reach main
    # even if the data was still in a BufWriter at the end of the stage.
    def limit():
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE, (offset, offset))

    with sink.open('wb') as dest:
        result = sp.run([exe, *args], stdout=dest, stderr=sp.PIPE, preexec_fn=limit)
    output_error(result)
    assert 0 < offset < len(reference) and sink.read_bytes() == reference[:offset]


with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
    image = Path(tmp) / 'input.img'
    with image.open('xb') as f:
        f.truncate(31 << 20)
    sp.run(['mkfs.ext4', '-q', '-b', '4096', '-I', '256', '-g', '1024', '-N', '4096',
            '-O', 'meta_bg,^resize_inode,^orphan_file,^metadata_csum_seed', image], check=True)
    image.chmod(0o444)
    before = sha256(image.read_bytes()).digest()
    sink = Path(tmp) / 'output'
    sink.touch()
    check(['--help'], b'--image FILE', sink)
    check(['--version'], b'ext4-group-analyze ', sink)
    base = ['--image', image, '--ipg', '512']
    short = check(base, b'stage=inode-bitmap', sink)
    maps = ['--image', image, '--ipg', '256,512,896', '--inode-policy=full',
            '--table-map', '--group-map', '--link-map', '--write-map', '--journal-map',
            '--block-map']
    long = check(maps, b'recommendation=selected', sink)
    auto = [*maps,'--index-dir',tmp,'--map-memory-mib=1','--scratch-blocks=auto']
    full = check(auto, b'recommendation=selected', sink)
    assert full.count(b'stage=journal-placement ')==1
    assert broken_pipe([*auto,'--stats'],'stderr').returncode==1
    def short_stage():
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE, (len(full)-1, len(full)-1))
    failed = sp.run([exe,*auto],capture_output=True,preexec_fn=short_stage)
    assert failed.returncode==1 and not failed.stdout and b'File too large' in failed.stderr,failed
    assert len(long) > 8192
    for marker in (b'groups_by_used_inodes', b'table ipg=', b'virtual_group ',
                   b'recommendation=selected', b'range='):
        cut_at(maps, long, long.index(b'\n' + marker) + 5, sink)
    cut_at(maps, long, len(long) - 1, sink)
    stats = sp.run([exe, *base, '--stats'], capture_output=True, check=True)
    assert stats.stdout == short and b'elapsed_ms=' in stats.stderr
    assert broken_pipe([*base, '--stats'], 'stderr').returncode == 1
    assert broken_pipe(['--unknown'], 'stderr').returncode == 2
    with sink.open('rb') as dest:
        assert sp.run([exe, *base, '--stats'], stdout=sp.PIPE, stderr=dest).returncode == 1
        assert sp.run([exe, *base], stdout=dest, stderr=dest).returncode == 1
    if len(sys.argv) == 2:
        for opts, expected in ((base, short), (maps, long)):
            assert sp.check_output([sys.argv[1], *opts]) == expected
        print('CLI output: identical to previous binary, bytes', len(short), len(long))
    assert sha256(image.read_bytes()).digest() == before
    print('CLI output: read-only descriptors, broken pipes, six partial reports and stats OK')
