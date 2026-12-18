# SPDX-License-Identifier: GPL-2.0-only
"""Boot the actual device converter with an MBR partition and a partial last page."""
import lzma
from hashlib import sha256
import os
from pathlib import Path
import re
import runpy
import shutil
import struct
import subprocess as sp

assert __debug__ and Path.cwd() == Path('/tmp')
kernel = max((k for k in Path('/boot').glob('vmlinuz-*')
              if os.access(k, os.R_OK) and (Path('/lib/modules')/k.name[8:]/'modules.dep').is_file()),
             key=lambda k: k.stat().st_mtime)
root = Path('guest')
for d in ('bin', 'usr/sbin', 'dev', 'proc', 'sys', 'tmp', 'modules', 'mnt'):
    (root/d).mkdir(parents=True)
for name, src in [('bin/ext4-group-convert', 'target/release/ext4-group-convert'),
                  ('bin/od', shutil.which('od')),
                  ('usr/sbin/e2fsck', shutil.which('e2fsck')), ('bin/busybox', shutil.which('busybox'))]:
    shutil.copy(src, root/name)
    if name == 'bin/ext4-group-convert' and os.environ['E4GR_V6_SUITE'] == 'kit':
        assert b'(NEEDED)' not in sp.check_output(['readelf', '-d', src])
        assert b'INTERP' not in sp.check_output(['readelf', '-l', src])
        continue
    deps = sp.run(['ldd', src], stdout=sp.PIPE, stderr=sp.STDOUT, text=True)
    assert 'not found' not in deps.stdout
    for lib in re.findall(r'(/\S+) \(0x', deps.stdout):
        dest = root/lib[1:]
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(lib, dest)
(root/'bin/sh').symlink_to('busybox')
shutil.copyfile(Path(__file__).with_name('qemu-v6-init.sh'), root/'init')
(root/'init').chmod(0o755)
modules = set()
for driver in ('virtio_pci', 'virtio_scsi', 'sd_mod', 'ext4'):
    for line in sp.check_output(['modprobe', '--set-version', kernel.name[8:], '--show-depends', driver], text=True).splitlines():
        if line.startswith('builtin '):
            continue
        assert line.startswith('insmod '), line
        path = Path(line.split()[1])
        if path in modules:
            continue
        modules.add(path)
        data = path.read_bytes()
        if path.suffix == '.xz':
            data = lzma.decompress(data)
        elif path.suffix == '.zst':
            data = sp.check_output(['zstd', '-dc', path])
        else:
            assert path.suffix == '.ko'
        (root/'modules'/f'{len(modules):03d}.ko').write_bytes(data)
names = ''.join(str(p.relative_to(root))+'\n' for p in sorted(root.rglob('*')))
with open('initrd', 'xb') as out:
    sp.run(['cpio', '-o', '-H', 'newc', '--owner=0:0'], cwd=root, input=names, text=True,
           stdout=out, check=True)
src = Path('source.img').read_bytes()
prefix = bytearray(1 << 20)
prefix[440:444] = bytes.fromhex('78563412')
prefix[446:462] = struct.pack('<B3xB3xII', 0, 0x83, len(prefix)//512, len(src)//512+1)
prefix[510:512] = b'\x55\xaa'
tail = b'X' * 4096
disk = Path('target.raw')
disk.write_bytes(prefix + src + tail)
cmd = ['qemu-system-x86_64', '-machine', 'accel=tcg', '-cpu', 'max', '-m', '768',
       '-nodefaults', '-display', 'none', '-serial', 'stdio', '-no-reboot', '-nic', 'none',
       '-kernel', kernel, '-initrd', 'initrd', '-append', 'console=ttyS0 quiet panic=1 e4gr_v6=1',
       '-device', 'virtio-scsi-pci,id=scsi0', '-drive', 'file=target.raw,format=raw,if=none,id=disk',
       '-device', 'scsi-hd,bus=scsi0.0,drive=disk,wwn=0x500123456789abcd']

def boot(stage, op='', wwn='0x500123456789abcd'):
    args = cmd.copy()
    if stage in ('preview', 'boundary', 'kit'):
        args[args.index('-drive')+1] += ',readonly=on'
    if stage in ('boundary', 'finish', 'cancel-first', 'cancel-prefix'):
        args[args.index('-initrd')+1] = 'initrd-boundary'
    args[args.index('-append') + 1] += f' pass={stage} saved={op}'
    args[-1] = args[-1].split('wwn=')[0] + 'wwn=' + wwn
    guest = sp.run(args, stdout=sp.PIPE, stderr=sp.STDOUT, timeout=150)
    log = re.sub(rb'v6 receipt=[0-9a-f]+', b'v6 receipt=<saved>', guest.stdout)
    print(log.decode(errors='replace')[-2000:], flush=True)
    assert guest.returncode == 0 and b'guest failed' not in log
    return log


def compare_preview(log, image):
    # Match the last successful preview against actual authenticated control
    # records and the physical MAP. No constants copied from the report.
    block = 4096
    def page(n):
        offset = len(prefix) + n*block
        return image[offset:offset+block]
    def word(p, i):
        return struct.unpack_from('<Q', p, i)[0]
    headers = [p for n in range(len(src)//block) if (p := page(n))[:8] == b'E4GRJNL6'
               and p[-32:] == sha256(b'E4GR/v6/control\0'+p[:-32]).digest()]
    h = max(headers, key=lambda p: word(p, 16))
    assert headers.count(h) == 2 and h[24] in (3, 5)
    section, marker, _ = log.rsplit(b'v6 dry_run=true ', 1)[1].partition(b'v6 dry_run=complete unchanged=false')
    assert marker and b' ok=false ' not in section
    assert re.findall(rb'v6 stage=(\S+) ok=true', section) == [
        b'preflight', b'check-source', b'plan', b'reserve', b'verify-source', b'check-init']
    stats = dict(re.findall(rb'(\w+)=([\d,]+)', section))
    fixed = [word(h, i) for i in range(152, 224, 16)]
    maps = [page(word(h, 144)+i) for i in range(fixed[0])]
    runs = sum(struct.unpack_from('<I', p, 28)[0] for p in maps)
    journal = 4 + sum(fixed) + sum(word(p, i*32+88) for p in maps
                                   for i in range(struct.unpack_from('<I', p, 28)[0]))
    moves, writes, undo = (word(h, i) for i in (616, 600, 608))
    pairs, rows = (word(h, i) for i in (504, 528))
    index = block*(pairs+rows) + max(moves*4, writes*8)
    # This fixture only changes inode numbering and table lengths. Count
    # physical claims on the original image, including the internal journal.
    groups = [s.split(':') for s in sp.check_output(
        ['dumpe2fs', '-g', 'source.img'], text=True).splitlines() if s[:1].isdigit()]
    assert len(groups) == 8
    claims = targets = dirs = 0
    for group, _, superblock, gdt, _, bitmap, table in groups:
        claims += 3 + (superblock != '-1') + (gdt != '-1')
        bits = int.from_bytes(src[int(bitmap)*block:int(bitmap)*block+64], 'little')
        while bits:
            i = (bits & -bits).bit_length()-1
            bits &= bits-1
            ino = int(group)*512+i+1
            if ino <= 10 and ino not in (2, 8):
                continue
            at = int(table)*block+i*256
            magic, count, _, depth = struct.unpack_from('<4H', src, at+40)
            assert magic == 0xf30a and not depth and not struct.unpack_from('<I', src, at+104)[0]
            claims += count
            targets += ino != 8
            dirs += src[at+1] >> 4 == 4
    assert targets == 4096 - struct.unpack_from('<I', src, 1024+16)[0] - 9
    assert dirs == 3  # root, lost+found and /parent
    resident = block*(pairs+rows) + 8*writes + len(groups)*(word(h,120)+word(h,128))//8
    available = (12<<30)-resident
    assert section.count(b'recovery_scope=source_windows recovery_memory=single_pass ') == 1
    expected = dict(ipg=word(h, 120), target_ipg=word(h, 128), moves=moves,
                    writes=writes, undo=undo, pairs_pages=pairs, rows_pages=rows,
                    recovery_limit_bytes=12<<30, recovery_resident_bytes=resident,
                    recovery_window_bytes=available, recovery_min_bytes=max(index, resident+48),
                    recovery_shortfall_bytes=0, recovery_single_pass_gib=1,
                    owner_claims=claims, owner_capacity=available//48, owner_passes=1,
                    owner_rescans=0, link_targets=targets, link_dirs=dirs, link_passes=1,
                    runs=runs, map_pages=fixed[0], params_pages=fixed[2], journal_blocks=journal,
                    journal_bytes=block*journal, receipt_hex_chars=2*block*(1+fixed[0]+fixed[2]),
                    index_bytes=index, index_limit_bytes=8<<30, index_headroom_bytes=(8<<30)-index,
                    index_excess_bytes=0, memory_bytes=16<<30, slots=f'{word(h,104)},{word(h,112)}')
    def mismatches(actual):
        return {k for k, v in expected.items() if actual.get(k.encode()) != str(v).encode()}
    assert not mismatches(stats), (mismatches(stats), stats)
    for field in expected:
        assert mismatches({**stats, field.encode(): b'-1'}) == {field}
    assert int(stats[b'peak_rss_kib']) > 0 and int(stats[b'child_peak_rss_kib']) > 0
    assert moves and writes and undo
    print(f'dry-run matches disk P={moves} W={writes} U={undo} J={journal}', flush=True)


suite = os.environ['E4GR_V6_SUITE']
if suite == 'kit':
    log = boot('kit')
    binary = Path('target/release/ext4-group-convert')
    assert b'build_id=' + sha256(binary.read_bytes()).hexdigest().encode() in log
    assert b'guest kit complete' in log and disk.read_bytes() == prefix + src + tail
    reports = log.split(b'v6 dry_run=true read_only=true ')[1:]
    assert len(reports) == 2
    for ipg, report in zip((896, 512), reports):
        assert report.startswith(f'ipg=2048 target_ipg={ipg} policy=hybrid '.encode())
        assert b'memory_bytes=34359738368' in report
        assert b'recovery_scope=source_windows recovery_memory=single_pass ' in report
        assert b'v6 dry_run=complete unchanged=false' in report
        assert b'v6 op=' not in report and b'v6 receipt=' not in report
        assert re.findall(rb'v6 stage=(\S+) ok=true', report) == [
            b'preflight', b'check-source', b'plan', b'reserve', b'verify-source', b'check-init']
    print('v6 kit OK, 2048 -> 896 and 512, read-only disk unchanged')
    raise SystemExit(0)
if suite in ('power', 'io-errors', 'commit-errors', 'cleanup-errors', 'prepare-errors', 'boundary-errors'):
    script = {'power': 'qemu-v6-power.py', 'prepare-errors': 'qemu-v6-prepare.py',
              'boundary-errors': 'qemu-v6-boundary.py'}.get(suite, 'qemu-v6-io-errors.py')
    test = runpy.run_path(Path(__file__).with_name(script))
    test['run'](cmd, disk, boot, prefix, src, tail, compare_preview)
    raise SystemExit(0)

readonly = boot('preview')
assert b'guest read-only complete' in readonly and b'read-only block device' in readonly
assert disk.read_bytes() == prefix + src + tail
log = boot('start')
assert b'v6 needs two free control positions' in log and b'v6 stage=reserve ok=false' in log
assert b'v6 boundary=Start' in log and log.count(b'v6 boundary=Finish(2)') == 4
assert b'v6 boundary=Finish(2) erased_slot=none' in log
assert b'guest mirror repair complete' in log
assert b'v6 mirror=no_header disk_seq=none' in log
behind = re.search(rb'v6 mirror=behind disk_seq=(\d+) mirror_seq=(\d+)', log)
assert behind and int(behind[1]) > int(behind[2])
compare_preview(log, disk.read_bytes())
op = re.search(rb'guest verified ([a-f0-9]{32})', log)[1].decode()
assert b'block device mounted' in log and b'filesystem UUID mismatch' in log
assert b'v6 paused=prepared' in log and b'v6 paused=verified' in log
assert b'wrong v6 operation' in log and b'cleanup=complete outcome=2' in log
assert b'cleanup=complete outcome=3' in log
# A sector lost from one latest control page after the VM goes away.
image = bytearray(disk.read_bytes())
at = [i for i in range(len(prefix), len(image), 4096) if image[i:i+8] == b'E4GRJNL6']
assert len(at) == 4
seq = int(re.findall(rb'phase=Verified seq=(\d+)', log)[-1])
start = at[seq % 2]
image[start:start+512] = bytes(512)
disk.write_bytes(image)
assert b'v6 device binding mismatch' in boot('wrong', op, '0x500123456789abce')
assert disk.read_bytes() == image
assert b'guest v6 complete' in boot('recover', op)
data = disk.read_bytes()
assert data.startswith(prefix) and data.endswith(tail)
result = data[len(prefix):-len(tail)]
assert b'E4GRJNL6' not in result
assert struct.unpack_from('<I', result, 1024 + 40)[0] == 128
Path('result.img').write_bytes(result)
sp.run(['e2fsck', '-fn', 'result.img'], check=True)
inodes = set()
for name in ['/alias', '/parent/data']:
    assert sp.check_output(['debugfs', '-R', 'cat '+name, 'result.img']) == Path('payload').read_bytes()
    stat = sp.check_output(['debugfs', '-R', 'stat '+name, 'result.img'])
    inodes.add(re.search(rb'Inode: (\d+)', stat)[1])
assert len(inodes) == 1
print('v6 device OK, IPG 512 -> 64 -> rollback -> 64 -> 128, intact MBR and tail')
