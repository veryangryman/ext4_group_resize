# SPDX-License-Identifier: GPL-2.0-only
"""Power cuts, disk faults and exclusive access in networkless TCG guests."""
import lzma
import os
from pathlib import Path
import re
import runpy
import select
import shutil
import signal
from struct import pack, unpack_from
import subprocess as sp
import time

mode = os.environ['E4GR_SUITE']
grid_replay = mode == 'qemu-device-grid-replay'
grid_suite = grid_replay or mode == 'qemu-device-grid'
assert __debug__ and Path.cwd() == Path('/tmp')
cleanup_modes = {f'qemu-device-cli-{verb}-{step}': (action,)
                 for verb, action in [('commit', 'resume'), ('rollback', 'rollback'),
                                      ('cancel', 'cancel'), ('empty', 'cancel')]
                 for step in ('streams', 'fixed', 'maps')}
multi_faults = {f'qemu-device-cli-relocate-multi-{verb}': (verb,)
                for verb in ('apply', 'rollback', 'commit')}
multi_faults['qemu-device-cli-relocate-multi-applying'] = ('resume',)
multi_faults['qemu-device-cli-relocate-multi-undo'] = ('rollback',)
for step in ('erase', 'readback', 'fixed', 'slots'):
    multi_faults[f'qemu-device-cli-relocate-multi-{step}-commit'] = ('resume',)
    multi_faults[f'qemu-device-cli-relocate-multi-{step}-rollback'] = ('rollback',)
multi_modes = {*multi_faults, 'qemu-device-cli-relocate-multi', 'qemu-device-cli-relocate-multi-cleanup',
               'qemu-device-cli-relocate-multi-switch'}
relocation_modes = multi_modes | {f'qemu-device-cli-relocate{suffix}' for suffix in ('', '-faults', '-cleanup')}
cli_fault_actions = {
    **{mode: ('resume', 'commit') for mode in relocation_modes},
    'qemu-device-cli-relocate-multi': ('resume', 'apply', 'rollback', 'commit'),
    **multi_faults,
    **cleanup_modes,
    'qemu-device-cli-cancelled': ('cancel',),
    'qemu-device-cli-empty-cancelled': ('resume',),
    'qemu-device-cli-faults': ('apply', 'rollback'),
    'qemu-device-cli-applying': ('apply',),
    'qemu-device-cli-apply-progress': ('resume',),
    'qemu-device-cli-rollback-progress': ('rollback',),
    'qemu-device-cli-rollback': ('rollback',),
    'qemu-device-cli-rolled-back': ('rollback',),
    'qemu-device-cli-verified': ('resume',),
    'qemu-device-cli-committed': ('commit',),
}
policy_suite = mode in ('qemu-device-policy', 'qemu-device-policy-errors') or mode.startswith('qemu-device-cli-empty-')
verify_suite = mode in ('qemu-device-verify', 'qemu-device-verify-errors')
mirror_binding = mode in ('qemu-device-cli-mirror-rebind', 'qemu-device-cli-mirror-adopt')
mirror_reopen = mode.startswith('qemu-device-cli-mirror-reopen-')
mirror_suite = mirror_binding or mirror_reopen or mode in ('qemu-device-cli-mirror', 'qemu-device-cli-mirror-faults')
preparing = grid_suite or policy_suite or verify_suite or mirror_suite or mode in cli_fault_actions or mode in (
    'qemu-device-prepare', 'qemu-device-commit', 'qemu-device-apply', 'qemu-device-fragmented',
    'qemu-device-resume', 'qemu-device-roundtrip', 'qemu-device-convert',
    'qemu-device-ranges', 'qemu-device-range-errors', 'qemu-device-cli-binding')
assert preparing or mode in (
    'qemu', 'qemu-faults', 'qemu-device', 'qemu-device-power', 'qemu-device-faults',
    'qemu-device-decisions', 'qemu-device-final', 'qemu-device-undo', 'qemu-device-repeat',
    'qemu-device-partition', 'qemu-device-status', 'qemu-device-geometry', 'qemu-device-binding')
direct = mode.startswith('qemu-device')
can_grow = mode in ('qemu-device-power','qemu-device-repeat')
GROWN = 288 << 20
suite = Path(__file__).parent
fixture = runpy.run_path(suite/'journal-replay.py')
run, block, experiment = (fixture[k] for k in ('run', 'block', 'experiment'))
B, V = fixture['B'], fixture['V']


def build_guest():
    kernels = [p for p in Path('/boot').glob('vmlinuz-*')
               if os.access(p, os.R_OK) and (Path('/lib/modules')/p.name[8:]/'modules.dep').is_file()]
    assert kernels, 'need a readable /boot/vmlinuz-* with matching local modules'
    kernel = max(kernels, key=lambda p: p.stat().st_mtime)
    release = kernel.name[8:]
    print('guest kernel', release, flush=True)
    root = Path('guest')
    for name in ('bin','dev','proc','sys','work','tmp','modules'):
        (root/name).mkdir(parents=True)
    shutil.copyfile(suite/'qemu-init.sh',root/'init')
    (root/'init').chmod(0o755)
    if direct:
        shutil.copyfile(suite/'qemu-device.sh',root/'device.sh')
        run('cc','-std=gnu11','-Wall','-Wextra','-Werror','-O2','-static',
            suite/'qemu-probe.c','-o',root/'bin/probe')
    tools = [('runner',fixture['unit']),('busybox',shutil.which('busybox')),
             ('e2fsck',shutil.which('e2fsck'))]
    if can_grow:
        tools.append(('resize2fs',shutil.which('resize2fs')))
    if preparing or mode in ('qemu-device-geometry','qemu-device-status'):
        tools.append(('ext4-group-convert',Path('/tmp/target/release/ext4-group-convert')))
    for name, path in tools:
        assert path, f'missing {name}'
        shutil.copy(path, root/'bin'/name)
        deps = sp.run(['ldd',path], stdout=sp.PIPE,stderr=sp.STDOUT,text=True)
        assert deps.returncode == 0 or 'not a dynamic executable' in deps.stdout, deps.stdout
        assert 'not found' not in deps.stdout, deps.stdout
        for lib in re.findall(r'(/\S+) \(0x',deps.stdout):
            dest = root/lib[1:]
            dest.parent.mkdir(parents=True,exist_ok=True)
            shutil.copy(lib,dest)
    if direct:
        (root/'bin/e2fsck').rename(root/'bin/e2fsck-real')
        (root/'bin/e2fsck').symlink_to('probe')
        if preparing:
            (root/'usr/sbin').mkdir(parents=True, exist_ok=True)
            (root/'usr/sbin/e2fsck').symlink_to('/bin/probe')
    (root/'bin/sh').symlink_to('busybox')
    modules = []
    for driver in ('virtio_pci','virtio_blk','ext4'):
        lines = run('modprobe','--set-version',release,'--show-depends',driver,text=True)
        for line in lines.splitlines():
            if line.startswith('builtin '):
                continue
            assert line.startswith('insmod '), line
            path = Path(line.split()[1])
            if path in modules:
                continue
            modules.append(path)
            data = path.read_bytes()
            if path.suffix == '.xz':
                data = lzma.decompress(data)
            elif path.suffix == '.zst':
                data = run('zstd','-dc',path)
            else:
                assert path.suffix == '.ko', path
            (root/'modules'/f'{len(modules):03d}.ko').write_bytes(data)
    names = ''.join(str(p.relative_to(root))+'\n' for p in sorted(root.rglob('*')))
    with open('initrd','xb') as out:
        sp.run(['cpio','-o','-H','newc','--owner=0:0'],cwd=root,input=names,text=True,
               stdout=out,check=True)
    return kernel


def make_disk(data):
    # Allocate a dense regular file before placing the inner image. No
    # allocation or length change should be necessary during a guest write.
    seed = Path('seed')
    seed.mkdir()
    (seed/'live.img').write_bytes(b'\x55' * len(data))
    disk = Path('outer.raw')
    with disk.open('xb') as f:
        f.truncate(96 << 20)
    run('mkfs.ext4','-q','-b','4096','-E','lazy_itable_init=0,lazy_journal_init=0',
        '-d',seed,disk)
    blocks = list(map(int,run('debugfs','-R','blocks /live.img',disk).split()))
    assert len(blocks) == len(set(blocks)) == V, 'need dense file without external extent nodes'
    with disk.open('r+b') as f:
        for i,n in enumerate(blocks):
            assert 0 < n < disk.stat().st_size//B
            f.seek(n*B)
            f.write(block(data,i))
    run('e2fsck','-fn',disk)
    assert read_image(disk) == data
    return disk


def read_image(disk):
    return run('debugfs','-R','cat /live.img',disk)


def virtio_hash(serial):
    namespace = b'qemu.virtio-blk-v1'
    raw = serial.encode('ascii')
    return fixture['digest'](b'E4GRVID1'+pack('<HH',1,len(namespace))+namespace+pack('<H',len(raw))+raw)


def verify_status(log, refusal, expected):
    begin, rest = log.split(b'guest CLI begin\r\n')
    cli, runner = rest.split(b'guest CLI exit=')
    assert b'guest CLI arguments checked' in begin
    if refusal:
        assert runner.startswith(b'1\r\n') and b'guest command stopped: '+refusal in cli, cli
        assert refusal in runner, runner[-1700:]
        assert b'status op=' not in cli and b'journal=not_found' not in cli
        return
    assert runner.startswith(b'0\r\n'), cli
    # libtest writes its name and the first diagnostic on the same line.
    _, reference = runner.split(b'test journal::v5::simulation::device_experiment ... ')
    reference, _ = reference.split(b'\r\nok\r\n', 1)
    assert cli.splitlines() == reference.splitlines(), rest[-3200:]
    lines = cli.splitlines()
    assert any(b'read_only=true' in line for line in lines)
    assert any(b'exclusive=true flock=true' in line for line in lines)
    report, = [line.decode() for line in lines if line.startswith(b'status ')]
    fields = dict(kv.split('=', 1) for kv in report.split()[1:])
    assert expected and all(fields.get(k) == str(v) for k,v in expected.items()), (fields,expected)
    assert fields['deep_check'] == 'not_run'


def boot(kernel, disk, op, action, cut=0, side='after', check=None, refusal=None, backend=None,
         serial='e4gr-v5-target', length=V*B, completed_checks=2, slot='vdb',
         selected='e4gr-v5-target', isolation=None, cid=None, duplicate=False, part=0, offset=0,
         binding=None, status_fields=None, unchanged=False, replay=False, target_ipg=64,
         cli_fault=False, ranges=(), range_args=(), expected_ranges=None,
         guest_verify=None, start_args=(), guest_policy=None, keep_ipg=False, ipg_arg=None,
         bind_override=None, mirror=False, dry_run=False, mirror_ro=False, mirror_backend=None,
         mirror_probe=None):
    assert not (cut and refusal)
    # The test runner can create genuine journals without a PREPARED pause.
    standalone = preparing and action not in ('start', 'plan')
    large = length == GROWN
    fragmented = mode in multi_modes or mode == 'qemu-device-fragmented'
    if grid_suite:
        assert part == 1 and length == (2 << 30) and backend and replay == grid_replay
        assert not cut or (grid_replay and action == 'apply' and cut == 5)
    elif mode == 'qemu-device-geometry':
        assert part == 1 and length in (V*B, V*B+B, 32<<20, (32<<20)+B)
    elif fragmented:
        assert part == 1 and length == (32<<20)+B and target_ipg == 256
    elif preparing or mode == 'qemu-device-status':
        assert length == V*B or (part == 1 and length == V*B+B)
    else:
        assert length == V*B or (large and mode == 'qemu-device-repeat')
    if cli_fault:
        assert action in cli_fault_actions[mode]
        assert backend and refusal and not cut and replay
    if mirror_backend:
        assert (mirror_binding or mirror_reopen or mode == 'qemu-device-cli-mirror-faults')
        assert mirror and backend and not cut
    injected = cli_fault or (backend is not None and refusal is not None and (not preparing or bool(mirror_backend)))
    if action == 'grow':
        assert can_grow and not (backend or refusal or cut)
        assert disk.stat().st_size == GROWN
    # Only the lock-release test kills just the owner. A power cut
    # terminates the entire VM with its dirty pages still in memory.
    owner_cut = bool(cut and mode == 'qemu-device')
    power_cut = cut and not owner_cut
    # The grown disk is larger than all guest RAM during projection.
    memory = '256M' if large and action == 'plan' else '384M'
    args = ['qemu-system-x86_64','-nodefaults','-no-user-config','-no-reboot',
            '-accel','tcg','-cpu','max','-m',memory,'-display','none','-nic','none',
            '-monitor','none','-serial','stdio','-kernel',kernel,'-initrd','initrd']
    if direct:
        assert slot in ('vda','vdb')
        control = ['-drive','file=control.raw,format=raw,if=none,id=control,readonly=on',
                   '-device','virtio-blk-pci,drive=control,serial=e4gr-v5-control']
        target = ['-drive',f'file={backend or disk},format=raw,if=none,id=target,cache=writeback,rerror=report,werror=report',
                  '-device',f'virtio-blk-pci,drive=target,serial={serial}']
        args += control+target if slot=='vdb' else target+control
        if mirror:
            assert mirror_suite and standalone and not duplicate
            assert Path('mirror.raw').stat().st_size == 32<<20
            args += ['-drive', f'file={mirror_backend or "mirror.raw"},format=raw,if=none,id=mirror,cache=writeback,rerror=report,werror=report',
                     '-device', 'virtio-blk-pci,drive=mirror,serial=e4gr-v5-mirror']
        if duplicate:
            args += ['-drive','file=duplicate.raw,format=raw,if=none,id=clone,readonly=on',
                     '-device',f'virtio-blk-pci,drive=clone,serial={serial}']
    else:
        args += ['-drive',f'file={backend or disk},format=raw,if=virtio,cache=writeback,rerror=report,werror=report']
    args += ['-append',f'console=ttyS0 quiet panic=1 rdinit=/init e4gr_guest=1 action={action} '
                       f'length={length} op={op} cut={cut} side={side} fault={int(injected)} device={int(direct)} '
                       f'owner_cut={int(owner_cut)}']
    if direct:
        if isolation is None:
            isolation = 'maintenance' if op=='-' else 'continuous'
        assert part in (0,1,2)
        node = slot+str(part) if part else slot
        args[-1] += f' slot={slot} selected_serial={selected} isolation={isolation} cid={cid or op}'
        args[-1] += f' selected_node={node} selected_offset={offset}'
        if mode == 'qemu-device-status':
            args[-1] += ' guest_cli=1'
        if standalone:
            args[-1] += ' guest_prepare=1'
            if mirror:
                assert not dry_run or action == 'repair-journal'
                access = {'status': 'status', 'repair-journal': 'dry' if dry_run else 'repair'}
                args[-1] += f' guest_mirror={access.get(action, "update")} mirror_ro={int(mirror_ro)}'
            if action in ('prepare', 'convert'):
                assert (target_ipg in (64, 384) or (fragmented and target_ipg == 256)
                        or (policy_suite and target_ipg in (80, 512))
                        or (target_ipg == 512 and mode in ('qemu-device-roundtrip','qemu-device-ranges')))
                assert not keep_ipg or (policy_suite and target_ipg == 512)
                args[-1] += f' target_ipg={"current" if keep_ipg else target_ipg}'
                if ipg_arg is not None:
                    assert mode == 'qemu-device-policy-errors' and ipg_arg in ('current', 512)
                    args[-1] += f' ipg_arg={ipg_arg}'
            if guest_policy is not None:
                assert policy_suite and guest_policy in ('hybrid', 'full')
                args[-1] += f' guest_policy={guest_policy}'
            if replay == 'convert':
                assert policy_suite or verify_suite or fragmented or mode in (
                    'qemu-device-convert', 'qemu-device-ranges', 'qemu-device-range-errors')
                args[-1] += ' guest_replay=convert'
            elif replay:
                assert replay is True
                args[-1] += ' guest_replay=1'
            for key, values in (('guest_ranges', ranges), ('range_args', range_args)):
                if values:
                    assert grid_suite or fragmented or mode in ('qemu-device-ranges', 'qemu-device-range-errors')
                    assert all(re.fullmatch(r'[0-9.]+', value) for value in values)
                    args[-1] += f' {key}=' + ','.join(values)
            if guest_verify is not None:
                assert verify_suite and re.fullmatch(r'[0-3]:[0-9]+', guest_verify)
                args[-1] += f' guest_verify={guest_verify}'
            if start_args:
                assert (policy_suite or verify_suite or mode == 'qemu-device-convert') and action in ('prepare', 'convert')
                assert all(re.fullmatch(r'[a-z0-9=-]+', v) for v in start_args)
                args[-1] += ' start_args=' + ','.join(start_args)
            assert len(args[-1]) < 2048
        if binding is not None:
            assert action in ('rebind','adopt-copy')
            origin,seq,header,target = binding
            args[-1] += f' origin={origin} expected_seq={seq} expected_header={header} expected_target={target}'
            if bind_override:
                key, value = bind_override
                assert mode == 'qemu-device-cli-binding' and key in ('offset','length','proof')
                assert re.fullmatch(r'[0-9]+|same|copy', str(value))
                args[-1] += f' bind_{key}={value}'
            assert len(args[-1]) < 2048
    mark = (f'paused {side} sync' if power_cut else 'guest complete').encode()
    if injected:
        mark = b'guest fault stop'
    log = bytearray()
    begin = time.monotonic()
    with sp.Popen(args,stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.STDOUT) as vm:
        try:
            while mark not in log:
                left = begin + (300 if large else 90) - time.monotonic()
                if left <= 0 or not select.select([vm.stdout],[],[],left)[0]:
                    raise TimeoutError(log[-2500:])
                chunk = os.read(vm.stdout.fileno(),8192)
                assert chunk, log[-2500:]
                log.extend(chunk)
            if power_cut or injected:
                vm.kill()
                assert vm.wait(timeout=10) == -signal.SIGKILL
            else:
                assert vm.wait(timeout=10) == 0, log[-2500:]
            if mirror_probe:
                # Only the unmounted filesystem after guest journal replay
                # can tell us which append, if any, became visible.
                assert mirror_reopen and mirror and action == 'status' and not (cut or refusal or check)
                refusal, check = mirror_probe()
            if standalone and not cut:
                assert f'prepare CLI exit={int(bool(refusal))}'.encode() in log, log[-2500:]
                if action == 'repair-journal':
                    assert b'direct_batch ' not in log and b'cleaned phase=' not in log
                    assert b'direct_decision ' not in log and b'replayed direction=' not in log
                if refusal:
                    assert b'guest command stopped: '+refusal in log, log[-2500:]
                if mirror_backend and refusal:
                    assert b'cleaned phase=' not in log and b'paused VERIFIED' not in log, log[-1500:]
                    if binding:
                        assert b'bound op=' not in log and b'direct_batch ' not in log, log[-1500:]
                if cli_fault and mode in relocation_modes:
                    assert b'direct_batch ' not in log and b'cleaned phase=' not in log
                    assert b'paused PREPARED' not in log and b'replayed direction=' not in log
                    if mode in multi_faults:
                        assert b'relocated seq=' not in log and b'direct_decision ' not in log, log[-2000:]
                        if '-multi-erase-' in mode:
                            assert b'direct_streams ' not in log and b'direct_cleanup ' not in log
                        if '-multi-readback-' in mode:
                            assert b'direct_streams ' in log and b'direct_cleanup ' not in log
                        if '-multi-fixed-' in mode or '-multi-slots-' in mode:
                            assert b'direct_streams ' not in log and b'direct_cleanup ' in log
                elif cli_fault:
                    assert b'replayed direction=' not in log
                    if mode in cleanup_modes:
                        assert b'direct_batch ' not in log and b'direct_decision ' not in log
                        assert b'guest isolation=continuous confirmed=true' in log
                        writing = refusal.startswith(b'sync image:')
                        assert (b'direct_streams ' in log) == (writing and mode.endswith('-streams'))
                        assert (b'direct_cleanup ' in log) == (writing and mode.endswith('-fixed'))
                    else:
                        assert b'direct_streams ' not in log
                    if mode.endswith('-cancelled'):
                        reason = b'empty_write_set' if action == 'resume' else b'requested'
                        assert b'cancel reason='+reason in log and b'direct_batch ' not in log
                        assert b'prepared seq=' not in log and b'direct_cleanup ' not in log
                    assert (b'direct_decision phase=4 ' in log) == (action == 'commit')
                    assert (b'direct_decision phase=5 ' in log) == (mode == 'qemu-device-cli-rolled-back')
                    if mode == 'qemu-device-cli-rollback':
                        assert b'direct_undo ' in log and b'direct_batch ' not in log
                    if mode == 'qemu-device-cli-applying':
                        assert b'direct_forward ' in log and b'direct_batch ' not in log
                        assert b'from_phase=2' in log
                    if mode.endswith('-progress'):
                        direction = b'forward' if action == 'resume' else b'undo'
                        assert b'direct_'+direction+b' ' in log and b'direct_batch ' in log
                    assert (b'direct_verify ' in log) == (mode == 'qemu-device-cli-verified')
                    assert b'paused VERIFIED' not in log and b'cleaned phase=' not in log
            elif not cut and action not in ('matrix','grow','guard'):
                status = re.search(rb'guest runner status=(\d+)',log)
                assert status, log[-2500:]
                if refusal:
                    assert int(status[1]) != 0 and b'1 failed' in log and refusal in log, log[-2500:]
                else:
                    assert int(status[1]) == 0 and b'1 passed' in log, log[-2500:]
        finally:
            if vm.poll() is None:
                vm.kill()
    assert f'guest running {action} {side} {cut}'.encode() in log
    if direct:
        assert re.search(rb' /work tmpfs [^\r\n]*size=8192k\b',log), log[:1000]
        if mode == 'qemu-device-status' and action == 'status':
            verify_status(bytes(log), refusal, status_fields)
        if action == 'plan' and b'planning resumed=0 projected=true' in log:
            assert f'projection_input=descriptor bytes={length} probes=2'.encode() in log, log[-2500:]
            assert b'direct_scratch pages=' in log and b'plan_stream blocks=' in log, log[-2500:]
    if check:
        for marker in (check,) if isinstance(check, bytes) else check:
            assert marker in log, (marker, log[-2500:])
    if expected_ranges is not None:
        assert action == 'status' and not refusal
        reported = re.findall(rb'^reserve_range=(\S+)', log, re.M)
        assert reported == [value.encode() for value in expected_ranges], reported
        assert f'exclusions={len(reported)} '.encode() in log
    if preparing and action == 'resume' and not replay:
        assert b'direct_batch ' not in log and b'direct_forward ' not in log, log[-2000:]
    if action == 'grow':
        assert b'grown device checked and unmounted' in log, log[-2000:]
        return
    if direct and (power_cut or injected or (not refusal and action not in ('matrix','guard'))):
        assert f'guest claimed {node} bytes={length} exclusive=true flock=true'.encode() in log,log[-1500:]
        identity = f'guest identity scheme=1 observed={virtio_hash(serial).hex()} offset={offset} length={length}'
        assert identity.encode() in log,log[-1500:]
    if direct and (power_cut or injected):
        print(f'guest device {action} stopped at {mark.decode()} #{cut}',flush=True)
        if grid_suite:
            return
        return disk.read_bytes()
    if direct:
        assert b'released: both locks available' in log, log[-2000:]
        if action == 'guard':
            assert b'file CLI refused status' in log and b'file CLI refused prepare' in log
        elif action == 'matrix':
            if mode == 'qemu-device-status':
                assert b'blocked redirected output' in log
            for name, reason in [(b'visible',b'guest disk mounted'),
                                 (b'hidden',b'guest exclusive open: Device or resource busy'),
                                 (b'exclusive',b'guest exclusive open: Device or resource busy'),
                                 (b'flock',b'guest flock:')]:
                case = log.split(b'case '+name)[1].split(b'case ')[0]
                assert reason in case and b'1 failed' in case, case
                if mode == 'qemu-device-status':
                    assert b'guest command stopped: '+reason in case, case
            assert b'matrix complete' in log and b'guest claimed' not in log
        elif cut:
            assert b'paused after sync' in log and b'held: claim and mount EBUSY, flock blocked' in log
            print(re.search(rb'held: [^\r\n]+',log)[0].decode(),flush=True)
        stats = re.findall(rb'disk writes=(\d+) sectors=(\d+) discards=(\d+) discarded=(\d+)',log)
        assert len(stats) == 2, log[-2000:]
        delta = [int(y)-int(x) for x,y in zip(*stats)]
        checked_refusal = bool(refusal and unchanged)
        if checked_refusal:
            # Bootstrap can reject a range after read-only e2fsck. Its
            # flushes count as I/O. The NBD recorder must see zero writes.
            assert backend and standalone
            assert (action == 'prepare' or (fragmented and action == 'convert')
                    or (mirror and action == 'apply') or (mirror_binding and mirror and (binding or action == 'rollback')))
            assert delta[1:] == [0,0,0], delta
        elif refusal or action in ('matrix','status','guard'):
            assert delta == [0,0,0,0], delta
        elif unchanged:
            # A successful PREPARED preflight issues a flush. The guest
            # counts it as an I/O with zero sectors. Check WRITE at NBD too.
            assert delta[1:] == [0,0,0], delta
        else:
            assert delta[0] > 0 and delta[1] > 0 and delta[2:] == [0,0], delta
            if cut:
                pages = cut
                if cut == 3 and action == 'resume':
                    pages += int(re.search(rb'direct_batch .*? blocks=(\d+)',log)[1])-1
                assert delta[1] == pages * B//512, delta
        checks = len(re.findall(rb'^checked\r?$',log,re.M))
        complete = action in ('resume','rollback') and not cut and not refusal
        paused = action=='verify' and not cut and not refusal
        changed = binding is not None and not refusal
        if changed:
            assert b'stopped=true freshness=unproven' in log and b'direct_batch ' not in log
        if checked_refusal:
            assert checks == (completed_checks if mirror_binding else int(action != 'apply')), log[-2000:]
        elif standalone:
            assert checks == (0 if refusal or action == 'status' else completed_checks), log[-2000:]
        else:
            assert checks == (completed_checks if complete or changed else int(paused)), log[-2000:]
        print(f'guest device {action} writes={delta[0]} sectors={delta[1]} checks={checks} '
              f'({time.monotonic()-begin:.1f}s)',flush=True)
        if grid_suite:
            # The controller compares sparse pages, never a 2 GiB byte string.
            return
        return disk.read_bytes()
    if not cut and not injected:
        run('e2fsck','-fn',disk)
    result = f'{mark.decode()} #{cut}' if cut else ('refused as expected' if refusal else 'OK')
    print(f'guest {action} {result} ({time.monotonic()-begin:.1f}s)',flush=True)
    return read_image(disk)


def verify_result(image, expected, ipg, contents):
    assert image == expected, 'final image differs from uninterrupted snapshot'
    path = Path(f'result-{ipg}.img')
    path.write_bytes(image)
    verify_filesystem(path,ipg,contents)
    print(f'IPG={ipg}: full image, e2fsck, free inode count, data and hard links OK',flush=True)


def verify_filesystem(path, ipg, contents, *, grown=False, extra=0):
    assert b'Pass 5:' in run('e2fsck','-fn',path)
    info = run('dumpe2fs','-h',path,text=True)
    groups, blocks, used = (72, 72*1024, 513) if grown else (8, V, 512+extra)
    for key, value in [('Block count',blocks), ('Blocks per group',1024), ('Inodes per group',ipg),
                       ('Inode count',ipg*groups), ('Free inodes',ipg*groups-used)]:
        assert re.search(rf'^{key}:\s+{value}$',info,re.M),(key,value)
    clip = '/parent/child/grand/clip'
    for name, data in {**contents, '/parent/alias':contents[clip]}.items():
        assert run('debugfs','-R','cat '+name,path) == data, name
    stats = [run('debugfs','-R','stat '+name,path) for name in (clip,'/parent/alias')]
    assert all(b'Links: 2' in row for row in stats)
    assert len({re.search(rb'Inode: (\d+)',row)[1] for row in stats}) == 1


def grow(kernel, disk, ipg, contents):
    # The controller changes only the capacity of the offline raw device.
    # The guest runs resize2fs and allocates the next inode via the kernel.
    with disk.open('r+b') as f:
        assert os.fstat(f.fileno()).st_size == V*B
        uuid = os.pread(f.fileno(),16,1128)
        f.truncate(GROWN)
    boot(kernel,disk,'-','grow')
    with disk.open('rb') as f:
        assert os.pread(f.fileno(),16,1128) == uuid
    verify_filesystem(disk,ipg,{**contents,'/parent/new':b'post-recovery\n'+contents['/x12']},grown=True)
    stat = run('debugfs','-R','stat /parent/new',disk)
    ino = int(re.search(rb'Inode: (\d+)',stat)[1])
    assert 11 < ino <= ipg*72 and (ipg != 64 or ino > 512), ino
    report = run('/tmp/target/release/ext4-group-analyze','--image',disk,'--verify-data=full')
    assert b'inventory=verified' in report and b'selected_blocks=24 ' in report
    print(f'guest resize2fs IPG={ipg}: 8 -> 72 groups, UUID, contents and links OK, new inode={ino}',flush=True)


def decisions(kernel, contents, ready, areas, op):
    Disk = runpy.run_path(suite/'qemu-disk.py')['Disk']
    disk = Path('fault.raw')
    d0,d1 = areas['D0'],areas['D1']
    n,_,batches,_,length = unpack_from('<5Q',block(ready,d0[0]),24)
    assert length>1 and length+n<len(d0)
    verified = experiment(experiment(ready,f'resume {batches}'),'verify 2')
    undone = experiment(verified,f'rollback {batches}')

    def synced(*pages):
        return [(step,n) for n in pages for step in ('write','flush')]

    for start,phase,ipg in ((verified,4,64),(undone,5,512)):
        # Consecutive undo batches both carry ROLLBACK. Only the newest
        # generation has reached the final checkpoint.
        seq = max(unpack_from('<Q',block(start,i),24)[0] for i in areas['A']
                  if unpack_from('<I',block(start,i),16)==(phase,))
        old = [areas[k][seq%2] for k in ('A','B')]
        pair = [areas[k][1-seq%2] for k in ('A','B')]
        complete = experiment(start,'finish 2')
        clean = experiment(start,'resume')
        mark = f'direct_decision phase={phase} seq={seq} '.encode()

        # EIO affects a multi-page object or a single redo/undo page.
        # Reject loss of both copies, then publish a separate replacement
        # generation before either terminal slot. No erasure while EIO lasts.
        objects = [('map', areas['map0'][0],areas['map1'][0]),
                   ('index',d1[1],d0[1])] if phase==4 else [
                   ('redo',d0[length],d1[length]),('undo',d1[length+n],d0[length+n])]
        for kind,bad,peer in objects:
            for lost in (True,False):
                image = fixture['damage'](start,peer) if lost else start
                disk.write_bytes(image)
                dev = Disk(disk,range(V),'read',bad)
                with dev.connect() as addr:
                    result = boot(kernel,disk,op,'resume',backend=addr,
                        refusal=b'both copies damaged' if lost else b'cleanup held: unreadable image',
                        check=f'error=EIO kind={kind} '.encode() if lost else
                        (f'direct_decision phase={phase} seq={seq+1} repaired=0 replacements=1 '
                         f'next_phase={phase+2} next_seq={seq+2}').encode())
                trace = [e for e in dev.trace if e!=('read-error',bad)]
                assert dev.hits>=3
                if lost:
                    assert not trace and result==image
                else:
                    spare = areas['R'][0]
                    assert trace==synced(spare,*pair,*old),dev.trace
                    repaired = experiment(start,'finish 2',faults=[f'eio:{bad}'],cut=3)
                    assert block(repaired,spare)==block(start,peer)
                    assert result==experiment(repaired,'finish 2')
                    del repaired
                del image,result
            print(f'direct decision phase={phase}: {kind} EIO, no writes on double loss, spare before decision OK',flush=True)

        # Tear either slot after one sector. Before A is valid, rollback
        # from VERIFIED remains possible. After A, a retry can only clean.
        for i,slot in enumerate(pair):
            disk.write_bytes(start)
            dev = Disk(disk,range(V),'partial',slot)
            with dev.connect() as addr:
                torn = boot(kernel,disk,op,'resume',backend=addr,
                            refusal=b'Input/output error',check=mark)
            assert dev.trace==synced(*pair[:i])+[('partial-error',slot)],dev.trace
            expected = bytearray(start if i==0 else experiment(start,'finish 1'))
            expected[slot*B:slot*B+512] = block(complete,slot)[:512]
            assert torn==expected
            if i==0:
                if phase==4:
                    assert boot(kernel,disk,op,'rollback',cut=2)==experiment(start,'rollback 0')
                else:
                    assert boot(kernel,disk,op,'rollback',cut=2,check=mark)==complete
            else:
                assert boot(kernel,disk,op,'rollback',refusal=b'terminal decision prevents rollback')==torn
                final = boot(kernel,disk,op,'resume',check=b'repaired=1 ranges=')
                verify_result(final,clean,ipg,contents)
                del final
            del expected,torn

        # Lose B of the prior state. Require a repair and two distinct
        # flushes before cleanup touches the very first stream block.
        damaged = fixture['damage'](start,old[1])
        disk.write_bytes(damaged)
        dev = Disk(disk,range(V))
        with dev.connect() as addr:
            result = boot(kernel,disk,op,'resume',backend=addr,cut=3,check=mark+b'repaired=1 ')
        assert dev.trace==synced(old[1],*pair),dev.trace
        assert result==complete
        del damaged,result,complete,clean
    print('QEMU: both terminal decisions, EIO, torn writes, direction and flush order OK',flush=True)


def faults(kernel, source, contents, ready, areas, op):
    Disk = runpy.run_path(suite/'qemu-disk.py')['Disk']
    if direct:
        template = Path('prepared.raw')
        template.write_bytes(ready)
        blocks = range(V)
    else:
        template = make_disk(ready)
        blocks = list(map(int,run('debugfs','-R','blocks /live.img',template).split()))
    disk = Path('fault.raw')
    a,b = [areas[k][0]+1 for k in ('A','B')]
    index = block(ready,areas['D0'][1])
    rows = [unpack_from('<Q',index,i*88)[0] for i in range(9)]
    first, second = rows[:2]
    applying = experiment(ready,'resume 0')
    batch = experiment(ready,'resume 1')
    writes,_,batches = unpack_from('<QQQ',block(ready,areas['D0'][0]),24)
    groups = [[] for _ in range(batches)]
    for i in range(writes):
        addr,g = unpack_from('<QQ',block(ready,areas['D0'][1+i//46]),i%46*88)
        groups[g].append(addr)
    assert groups[0] == rows[:8] and groups[-1] == [0]
    assert all(block(ready,n) != block(batch,n) for n in (first,second))
    def synced(*pages):
        return [(step,n) for n in pages for step in ('write','flush')]

    def inject(kind, target, trace, expected, recovery='resume'):
        shutil.copyfile(template,disk)
        dev = Disk(disk,blocks,kind,target,batches=groups)
        refusal = None if kind == 'none' else b'Input/output error (os error 5)'
        if kind == 'read':
            refusal = b'unreadable target after two retries'
        check = None
        if refusal:
            check = (f'read block {target}:' if kind == 'read' else 'sync image:').encode()
        try:
            with dev.connect() as addr:
                result = boot(kernel,disk,op,'resume',cut=3 if not refusal else 0,
                              backend=addr,refusal=refusal,check=check)
        finally:
            print(f'NBD {kind} block={target} hits={dev.hits} trace={dev.trace[:12]}',flush=True)
        if kind == 'read':
            assert dev.read_sizes.count(B) >= 2 and dev.trace == trace * dev.hits, dev.read_sizes
        else:
            assert dev.hits == int(bool(refusal)) and dev.trace == trace
        assert result == expected, (kind, [n for n in range(V) if block(result,n)!=block(expected,n)])
        if not refusal:
            return
        final = boot(kernel,disk,op,recovery,check=b'cleaned phase=7' if recovery=='rollback'
                     else b'cleaned phase=6')
        verify_result(final,experiment(ready,recovery),512 if recovery=='rollback' else 64,contents)
        if recovery == 'rollback':
            fixture['inspect'](final,source.read_bytes(),fixture['occupied'](source))

    durable = bytearray(applying)
    for addr in groups[0]:
        fixture['replace'](durable,addr,block(batch,addr))
    group = tuple(groups[0])
    barrier = [('batch-flush',group)]
    inject('none',None,synced(a,b)+barrier,durable)
    inject('write',second,synced(a,b)+[('write-error',second)],applying,'rollback')
    inject('flush',first,synced(a,b)+[('flush-error',group)],applying)
    inject('flush-late',first,synced(a,b)+[('flush-late-error',group)],durable)
    torn = bytearray(applying)
    fixture['replace'](torn,b,block(applying,b)[:512]+block(ready,b)[512:])
    assert block(torn,b) != fixture['seal'](block(torn,b))
    inject('partial',b,synced(a)+[('partial-error',b)],torn)
    # Tear the first undo-covered target of the second batch. The previous
    # eight targets and both progress records must already be durable.
    target = rows[8]
    assert unpack_from('<QI',index,8*88+8) == (1,1)
    next_batch = experiment(ready,'resume 2')
    torn = bytearray(batch)
    fixture['replace'](torn,target,block(next_batch,target)[:512]+block(batch,target)[512:])
    assert block(torn,target) not in (block(next_batch,target),block(batch,target))
    inject('partial',target,synced(a,b)+barrier+synced(a-1,b-1)+[('partial-error',target)],torn)
    if direct:
        # Valid hashes and manifests, impossible mapping of occupied numbers.
        for which,action,reason in [('collision','resume',b'retained inode 12 only in source'),
                                    ('free','rollback',b'is free or already paired')]:
            bad = fixture['misplaced_pair'](ready,areas,which)
            disk.write_bytes(bad)
            refused = boot(kernel,disk,op,action,refusal=reason,check=b'view_check side=target ')
            assert refused==bad
            del bad,refused
        bad = fixture['misplaced_pair'](ready,areas,'swap')
        disk.write_bytes(bad)
        refused = boot(kernel,disk,op,'resume',refusal=b'object or reference mismatch: inode',
                       check=b'bijective=true')
        assert refused==bad
        del bad,refused
        print('inode pairs: collision, free source and swapped destinations rejected with zero writes',flush=True)
        # A matching hash does not make file data a usable control block.
        for name,action in [('/x12','resume'),('/x15','rollback')]:
            addr = int(run('debugfs','-R',f'blocks {name}',source).split()[0])
            bad = fixture['misplaced_control'](ready,areas,addr)
            disk.write_bytes(bad)
            refused = boot(kernel,disk,op,action,
                           refusal=f'source control overlaps file data at block {addr}'.encode(),
                           check=b'state_check phase=2')
            assert refused == bad
            del bad,refused
        print('control: file and unwritten extent rejected with zero writes',flush=True)
        # Exactly the same torn block is forbidden before APPLYING and
        # after its batch is confirmed. Guest virtio counters must stay put.
        for image, action, reason in [(ready,'resume','untouched suffix mismatch'),
                                      (next_batch,'rollback','confirmed prefix mismatch')]:
            bad = bytearray(image)
            fixture['replace'](bad,target,block(torn,target))
            disk.write_bytes(bad)
            refused = boot(kernel,disk,op,action,refusal=f'{reason} at block {target} batch 1'.encode(),
                           check=b'payload_check redo=')
            assert refused == bad
            del bad,refused
        del image
        print(f'W block {target}: same torn bytes rejected outside current batch with zero writes',flush=True)
    del next_batch,torn
    inject('read',first,[('read-error',first)],ready)

    if direct:
        # Exercise the pre-mirror map reader on actual guest EIO. The first
        # three durable writes must be the spare and its two slot pointers.
        m, peer, spare = (areas[k][0] for k in ('map0','map1','R'))
        damaged = fixture['damage'](ready,peer)
        disk.write_bytes(damaged)
        dev = Disk(disk,blocks,'read',m)
        with dev.connect() as addr:
            refused = boot(kernel,disk,op,'resume',backend=addr,refusal=b'both copies damaged',
                           check=b'error=EIO kind=map copy=0 logical=0')
        assert dev.read_sizes.count(B) >= 2 and dev.trace == [('read-error',m)]*dev.hits
        assert refused == damaged
        del damaged, refused
        disk.write_bytes(ready)
        dev = Disk(disk,blocks,'read',m)
        with dev.connect() as addr:
            repaired = boot(kernel,disk,op,'resume',backend=addr,cut=3,
                            check=b'copies=1 selected=1 missing=1 ')
        assert dev.read_sizes.count(B) >= 2
        assert dev.trace == [('read-error',m)]*dev.hits + synced(spare,a,b), dev.trace
        assert repaired == experiment(ready,'resume',faults=[f'eio:{m}'],cut=3)
        assert block(repaired,spare) == block(ready,peer)
        # The active spare must be used even if the old page is readable.
        disk.write_bytes(fixture['damage'](repaired,m))
        final = boot(kernel,disk,op,'resume',check=b'copies=2 selected=0 missing=0 ')
        verify_result(final,experiment(ready,'resume'),64,contents)
        print('map EIO: damaged peer refused, spare published and rediscovered OK',flush=True)
        del repaired, final

        # A lost redo page must also block rollback; a lost undo page must
        # block resume. Test opposite copies and both recovery directions.
        prefix = block(ready,areas['D0'][0])
        count, undo = unpack_from('<QQ',prefix,24)
        pages, used = unpack_from('<QQ',prefix,56)
        assert count and undo and used == pages+count+undo
        for kind,logical,copy,action in [('redo',pages,0,'rollback'),
                                          ('undo',used-1,1,'resume')]:
            bad = areas[f'D{copy}'][logical]
            peer = areas[f'D{1-copy}'][logical]
            damaged = fixture['damage'](ready,peer)
            disk.write_bytes(damaged)
            dev = Disk(disk,blocks,'read',bad)
            with dev.connect() as addr:
                refused = boot(kernel,disk,op,action,backend=addr,refusal=b'both copies damaged',
                               check=f'error=EIO kind={kind} copy={copy} logical={logical} '.encode())
            assert dev.read_sizes.count(B) >= 2 and dev.trace == [('read-error',bad)]*dev.hits
            assert refused == damaged
            del damaged, refused
            disk.write_bytes(ready)
            dev = Disk(disk,blocks,'read',bad)
            with dev.connect() as addr:
                repaired = boot(kernel,disk,op,action,backend=addr,cut=3,
                                check=b'missing=1 verified=true')
            assert dev.read_sizes.count(B) >= 2
            assert dev.trace == [('read-error',bad)]*dev.hits + synced(spare,a,b), dev.trace
            assert repaired == experiment(ready,action,faults=[f'eio:{bad}'],cut=3)
            assert block(repaired,spare) == block(ready,peer)
            disk.write_bytes(fixture['damage'](repaired,bad))
            final = boot(kernel,disk,op,action,check=b'degraded_redo=0 degraded_undo=0 missing=0 verified=true')
            verify_result(final,experiment(ready,action),512 if action=='rollback' else 64,contents)
            print(f'{kind} EIO: no writes on double loss, spare and cold {action} OK',flush=True)
            del repaired, final

    # A read failure in the index, unlike one in W, has a verified peer.
    # Relocate before APPLYING. The bad address must block final cleanup.
    n,spare = areas['D0'][0], areas['R'][0]
    # Negative control: unreadable D0 plus a readable D1 with an invalid
    # digest cannot justify even the first spare write.
    peer = areas['D1'][0]
    damaged = fixture['damage'](ready,peer)
    shutil.copyfile(template,disk)
    with disk.open('r+b') as f:
        f.seek(blocks[peer]*B)
        f.write(block(damaged,peer))
    dev = Disk(disk,blocks,'read',n)
    with dev.connect() as addr:
        refused = boot(kernel,disk,op,'resume',backend=addr,refusal=b'both copies damaged',
                       check=f'error=EIO kind=index copy=0 logical=0 original={n} physical={n} retries=2'.encode())
    assert dev.read_sizes.count(B) >= 2 and dev.trace == [('read-error',n)] * dev.hits
    assert refused == damaged
    print('index EIO + damaged peer: no writes OK',flush=True)
    del damaged,refused
    shutil.copyfile(template,disk)
    dev = Disk(disk,blocks,'read',n,batches=groups)
    try:
        with dev.connect() as addr:
            held = boot(kernel,disk,op,'resume',backend=addr,
                        refusal=b'cleanup held: unreadable image, pointers retained',
                        check=b'relocated seq=5 phase=2 kind=index copy=0')
    finally:
        print(f'index EIO read sizes={dev.read_sizes} trace={dev.trace[:14]} ... {dev.trace[-4:]}',flush=True)
    assert dev.hits >= 3 and dev.read_sizes.count(B) >= 2
    assert block(held,spare) == block(ready,areas['D1'][0])
    # Compare the entire write/flush sequence, including repeated writes
    # to the same slots that a final byte comparison alone would miss.
    sequence = synced(spare,a,b,a-1,b-1)
    for stage,group in enumerate(groups+[[],[]]):
        sequence += [('batch-flush',tuple(group))] if len(group)>1 else synced(*group)
        sequence += synced(a-stage%2,b-stage%2)
    # Direct cleanup probes the retired physical address again after
    # COMMITTED. Both failures must bracket the exact write/flush sequence.
    error = ('read-error',n)
    prefix = dev.trace.index(('write',spare))
    suffix = dev.hits-prefix
    assert prefix>=3 and suffix>=3,dev.trace
    assert dev.trace == [error]*prefix + sequence + [error]*suffix
    print(f'validated {writes} W writes in {batches} batches through COMMITTED',flush=True)
    applied = experiment(ready,f'resume {batches}',faults=[f'eio:{n}'])
    verified = experiment(applied,'verify 2')
    assert held == experiment(verified,'finish 2')

    # Cold recovery while the retired address is still unreadable cannot
    # release the journal or change the terminal decision.
    dev = Disk(disk,blocks,'read',n)
    with dev.connect() as addr:
        retry = boot(kernel,disk,op,'resume',backend=addr,
                     refusal=b'cleanup held: unreadable image, pointers retained',
                     check=f'read block {n}: EIO confirmed retries=2'.encode())
    assert dev.read_sizes.count(B) >= 2 and dev.trace == [('read-error',n)]*dev.hits
    assert retry == held
    del retry

    # Fail the request covering the second index page. Other requests in
    # the same batch can reach disk regardless of the failed write.
    streams = areas['D0']+areas['D1']+areas['S']
    second_page = areas['D0'][1]
    dev = Disk(disk,blocks,'write',second_page,erase=streams)
    with dev.connect() as addr:
        interrupted = boot(kernel,disk,op,'resume',backend=addr,refusal=b'sync image:',
                           check=b'Input/output error (os error 5)')
    assert dev.hits and all(e[0]=='erase-flush' or e==('write-error',second_page) for e in dev.trace)
    assert block(held,n) != bytes(B) and block(held,second_page) != bytes(B)
    expected = bytearray(held)
    for event,pages in dev.trace:
        if event == 'erase-flush':
            assert second_page not in pages and set(pages) <= set(streams[:256])
            for page in pages:
                fixture['replace'](expected,page,bytes(B))
    assert interrupted == expected
    print('cleanup: persistent read error and failed second erase held pointers OK',flush=True)
    if direct:
        # The same user-data error must block erasure whether the map is
        # still required or both copies have already been erased.
        data_block = int(run('debugfs','-R','blocks /x12',source).split()[0])
        maps = areas['map0']+areas['map1']
        writes = sum(len(areas[k]) for k in ('D0','D1','S')) + 2 + len(maps)
        fixed = experiment(interrupted,f'finish {writes}')
        assert all(block(fixed,i)==bytes(B) for i in maps)
        for state,mark in [(interrupted,b'map_check pages='),(fixed,b'map_check skipped=cleanup_step_2')]:
            damaged = fixture['damage'](state,data_block)
            disk.write_bytes(damaged)
            refused = boot(kernel,disk,op,'resume',refusal=b'actual manifest mismatch',check=mark)
            assert refused==damaged
            del damaged,refused
        print('actual filesystem: content error stopped both cleanup stages with zero writes',flush=True)
        # Step one can still repair map pages. Start with a relocated
        # index and a partially erased stream. EIO must hold the journal
        # even after a second spare and both pointers are durable.
        m, other = maps
        previous = next(k for k in areas['A'] if unpack_from('<II',block(interrupted,k),16)==(6,1))
        seq, = unpack_from('<Q',block(interrupted,previous),24)
        new_pair = [areas[k][0]+(seq+1)%2 for k in ('A','B')]
        spare_map = areas['R'][1]
        for bad in [True,False]:
            start = fixture['damage'](interrupted,other) if bad else interrupted
            disk.write_bytes(start)
            dev = Disk(disk,blocks,'read',m)
            with dev.connect() as addr:
                repaired = boot(kernel,disk,op,'resume',backend=addr,
                    refusal=b'both copies damaged' if bad else b'cleanup held: unreadable image',
                    check=b'error=EIO kind=map' if bad else b'kind=map copy=0 logical=0 original='+str(m).encode()+b' physical='+str(m).encode()+b' error=EIO')
            trace = [('read-error',m)]*dev.hits
            assert dev.hits >= 3 and dev.trace == trace+([] if bad else synced(spare_map,*new_pair)),dev.trace
            if bad:
                assert repaired==start
        assert repaired==experiment(interrupted,'resume',faults=[f'eio:{m}'],cut=3)
        assert block(repaired,spare_map)==block(interrupted,other)
        # Lose the second publication while the original is still bad.
        # Restore B even though cleanup cannot start. No additional spare.
        single = bytearray(repaired)
        fixture['replace'](single,new_pair[1],block(interrupted,new_pair[1]))
        disk.write_bytes(single)
        dev = Disk(disk,blocks,'read',m)
        with dev.connect() as addr:
            held_again = boot(kernel,disk,op,'resume',backend=addr,
                refusal=b'cleanup held: unreadable image',
                check=f'read block {m}: EIO confirmed retries=2'.encode())
        # Reads of a nearby page may also touch m before the repair.
        # The three probes of the retired address must follow the FLUSH.
        assert held_again==repaired
        err = ('read-error',m)
        assert dev.trace[-3:]==[err]*3 and dev.read_sizes.count(B)>=2,dev.trace
        assert [e for e in dev.trace if e!=err]==synced(new_pair[1]),dev.trace
        print(f'repaired B with retired map EIO: reads={dev.read_sizes} trace={dev.trace}',flush=True)
        del held_again,single
        # Reopen with only the spare usable. Both maps and all of R
        # must survive until the second new header has been flushed.
        start = fixture['damage'](repaired,m,other)
        disk.write_bytes(start)
        step_two = [areas[k][0]+seq%2 for k in ('A','B')]
        dev = Disk(disk,blocks,erase=streams)
        barriers = [('erase-flush', sorted(group)) for group in fixture['erase_batches'](streams)]
        with dev.connect() as addr:
            advanced = boot(kernel,disk,op,'resume',backend=addr,cut=len(barriers)+2,
                            check=b'copies=1 selected=0 missing=0 ')
        assert dev.trace==barriers+synced(*step_two),dev.trace
        assert advanced==experiment(start,f'finish {len(streams)+2}')
        assert all(block(advanced,i)==block(start,i) for i in maps+areas['R'])
        clean = boot(kernel,disk,op,'resume',check=b'direct_cleanup phase=6')
        assert clean==experiment(interrupted,'resume')
        print('direct streams: map EIO, only spare usable, physical erasure and handoff OK',flush=True)
        del repaired, start, advanced, clean
        # Direct cleanup must use the original physical addresses even
        # when the header contains a retired index page and a spare.
        fixed = bytearray(fixed)
        order = maps + areas['R']
        for i in order:
            fixture['replace'](fixed,i,bytes([1+i%255])*B)
        seq, = (unpack_from('<Q',block(fixed,k),24)[0] for k in areas['A']
                if unpack_from('<II',block(fixed,k),16)==(6,2))
        pair = [areas[k][0]+seq%2 for k in ('A','B')]
        old = [areas[k][0]+1-seq%2 for k in ('A','B')]
        for fault,where in [('read',order[-1]),('write',order[1]),('flush',order[2]),
                            ('flush-late',order[2]),('partial',pair[0])]:
            disk.write_bytes(fixed)
            dev = Disk(disk,blocks,fault,where)
            with dev.connect() as addr:
                stopped = boot(kernel,disk,op,'resume',backend=addr,
                               refusal=b'Input/output error',check=b'actual_check phase=6 cleanup=2')
            if fault=='read':
                assert dev.hits and dev.trace==[('read-error',where)]*dev.hits
                assert stopped==fixed
                continue
            prefix = (order+old) if fault=='partial' else order[:order.index(where)]
            trace = synced(*prefix)
            if fault.startswith('flush'):
                trace.append(('write',where))
            assert dev.trace==trace+[(fault+'-error',where)],dev.trace[-8:]
            expected = bytearray(fixed)
            for page in prefix:
                fixture['replace'](expected,page,bytes(B))
            if fault=='flush-late':
                fixture['replace'](expected,where,bytes(B))
            if fault=='partial':
                fixture['replace'](expected,where,bytes(512)+block(fixed,where)[512:])
            assert stopped==expected
        # Only B still has a signature. Compare every write and barrier
        # including republication, erased pages and the two generations.
        dev = Disk(disk,blocks)
        with dev.connect() as addr:
            clean = boot(kernel,disk,op,'resume',backend=addr,check=b'repaired=1 map_pages=')
        assert dev.trace==synced(pair[0],*order,*old,*pair)
        assert clean==experiment(interrupted,'resume')
        print('direct cleanup: read, write, both flush faults, torn A and cold restart OK',flush=True)
        disk.write_bytes(interrupted)
        del fixed
    final = boot(kernel,disk,op,'resume',check=b'actual_check phase=6 cleanup=1 side=target')
    verify_result(final,experiment(ready,'resume'),64,contents)
    print('QEMU: injected disk errors and cold recovery OK',flush=True)


def unconfirmed(ready, auth=None):
    result = bytearray(experiment(ready,'resume 1',auth=auth))
    applying = experiment(ready,'resume 0',auth=auth)
    for slot in (V//5,4*V//5):
        fixture['replace'](result,slot,block(applying,slot))
    assert result != applying
    return result


def device(kernel, source, original, contents):
    # A separate, same-size read-only disk prevents using the first disk by habit.
    control = Path('control.raw')
    control.write_bytes(original)
    disk = Path('target.raw')
    disk.write_bytes(original)
    def invoke(action, op='-', *, conflict=False, **kwargs):
        # Mount tests run on a disposable branch. Never continue the
        # conversion on a disk intentionally exposed to another consumer.
        target = Path('conflict.raw') if conflict else disk
        if conflict:
            shutil.copyfile(disk,target)
        image = boot(kernel,target,op,action,**kwargs)
        assert control.read_bytes() == original and len(image) == len(original)
        return image

    assert invoke('start',serial='different',refusal=b'wrong guest disk') == original
    assert invoke('start',isolation='unknown',refusal=b'guest isolation not confirmed') == original
    assert invoke('matrix',conflict=True) == original
    print('identity, visible and hidden mounts, exclusive holder and flock refused without changes',flush=True)
    initial = invoke('start',check=b'bootstrap_initial')
    a,b = V//5,4*V//5
    header = block(initial,a+1)
    assert header == block(initial,b+1) == fixture['seal'](header)
    assert header[:8] == b'E4GRJNL5' and unpack_from('<IIQQ',header,16) == (1,0,1,0)
    op = header[40:56].hex()
    used = fixture['occupied'](source)
    assert all(block(initial,n) == block(original,n) for n in used)
    expected = virtio_hash('e4gr-v5-target')
    assert header[240:272]==expected and unpack_from('<H',header,2410)==(1,)
    # Reverse the PCI order. The same target now has a new path and dev_t.
    ready = invoke('plan',op,slot='vda',check=b'prepared seq=')
    assert ready == experiment(initial,'plan 30000')
    assert all(block(ready,n) == block(original,n) for n in used)
    # Deliberate control on the disposable PREPARED image. There is no
    # live owner between boots. The journal alone cannot block a mount.
    assert invoke('matrix',op,conflict=True) == ready
    assert invoke('resume','0'*32,refusal=b'wrong operation ID') == ready
    assert invoke('rollback',op,cid='0'*32,refusal=b'stale command ID') == ready
    # The controller explicitly selects the other disk. The guest accepts
    # this physical selection, then rejects the journal's stored binding.
    copy = 'e4gr-v5-copy'
    different = dict(conflict=True,serial=copy,selected=copy)
    assert invoke('resume',op,**different,refusal=b'target mismatch',
                  check=b'guest claimed vdb') == ready
    evidence = (f'scheme=1 target={expected.hex()} offset=0 length={V*B} '
                f'observed_scheme=1 observed={virtio_hash(copy).hex()} observed_offset=0 '
                f'observed_length={V*B} control_ok=true isolated=false')
    assert invoke('status',op,**different,isolation='broken',check=evidence.encode()) == ready
    Path('duplicate.raw').write_bytes(ready)
    assert invoke('resume',op,duplicate=True,refusal=b'unexpected additional guest disk') == ready
    assert Path('duplicate.raw').read_bytes()==ready
    for action,proof in [('resume','maintenance'),('resume','unknown'),('rollback','broken')]:
        assert invoke(action,op,conflict=True,isolation=proof,
                      refusal=b'guest isolation not confirmed') == ready
    print('QEMU: changed slot, wrong serial, duplicate, stale command, status and isolation OK',flush=True)

    # Lose the owner after APPLYING and one W batch. Both branches start
    # from the exact bytes left by that guest, including the journal.
    mixed = invoke('resume',op,cut=3)
    assert mixed == unconfirmed(ready)
    committed = invoke('resume',op,slot='vda',check=b'cleaned phase=6')
    verify_result(committed,experiment(ready,'resume'),64,contents)
    disk.write_bytes(mixed)
    rolled = invoke('rollback',op,check=b'cleaned phase=7')
    verify_result(rolled,experiment(mixed,'rollback'),512,contents)
    fixture['inspect'](rolled,original,used)
    print('QEMU: exclusive virtio claim, restart, commit and rollback OK',flush=True)

    # A new operation after rollback. Only the first boot specifies full.
    initial = invoke('reorganize',check=b'ipg=512 strategy=identity policy=full')
    header = block(initial,a+1)
    assert header == block(initial,b+1) == fixture['seal'](header)
    assert unpack_from('<I',header,12)==(4,) and unpack_from('<II',header,160)==(512,512)
    assert unpack_from('<I',header,2576)==(0,)
    assert all(block(initial,n)==block(rolled,n) for n in used)
    op = header[40:56].hex()
    ready = invoke('plan',op,check=b'prepared seq=')
    assert ready == experiment(initial,'plan 30000')
    plan, = [page for page in (block(ready,a),block(ready,a+1)) if unpack_from('<I',page,16)==(2,)]
    writes,undo,pairs = unpack_from('<QQQ',plan,2584)
    assert writes==undo>0 and pairs>0
    mixed = invoke('resume',op,cut=3)
    assert block(mixed,0)==block(rolled,0)
    assert mixed == unconfirmed(ready)
    committed = invoke('resume',op,check=b'cleaned phase=6')
    assert block(committed,0)==block(rolled,0)
    verify_result(committed,experiment(ready,'resume'),512,contents)
    print(f'QEMU: standalone full, {pairs} moves, {writes} writes, interrupted first batch OK',flush=True)


def partition(kernel, source, original, contents):
    # Keep a non-zero guard on both sides, including the sibling and backup GPT.
    mib = 1 << 20
    size = 36*mib
    control = Path('control.raw')
    control.write_bytes(original)
    disk = Path('partition.raw')
    target = virtio_hash('e4gr-v5-target')
    used = fixture['occupied'](source)

    def layout(data, start=mib, part=1, *, overlap=False):
        assert len(data) in (V*B,V*B+B)
        disk.write_bytes(bytes([0x6d])*size)
        if overlap:
            # Linux can expose overlapping DOS partitions. Deliberately
            # avoid asking a partition editor to accept this layout.
            mbr = bytearray(512)
            for i,begin in enumerate((start,start+mib)):
                mbr[446+16*i:462+16*i] = pack('<B3sB3sII',0,b'',0x83,b'',begin//512,
                                               (len(data) if i==0 else mib)//512)
            mbr[510:] = b'\x55\xaa'
            with disk.open('r+b') as f:
                f.write(mbr)
        else:
            table = f'label: gpt\nunit: sectors\n\nstart={start//512}, size={len(data)//512}, type=L\n'
            if part==2:
                # The extra partition starts exactly at the old range's end.
                table = table.replace('\n\n',f'\n\nstart={(start+len(data))//512}, size=2048, type=L\n')
            run('sfdisk','--no-reread','--no-tell-kernel','--wipe','never','--wipe-partitions',
                'never',disk,input=table,text=True)
            run('sfdisk','--verify',disk)
        with disk.open('r+b') as f:
            f.seek(start)
            f.write(data)

    def invoke(action, op='-', *, start=mib, part=1, expected=None, **kwargs):
        before = disk.read_bytes()
        raw = boot(kernel,disk,op,action,part=part,offset=start if expected is None else expected,**kwargs)
        end = start+len(original)
        assert control.read_bytes()==original
        assert raw[:start]==before[:start] and raw[end:]==before[end:]
        if kwargs.get('refusal') or action=='status':
            assert raw==before
        return raw[start:end]

    layout(original,start=mib+512)
    invoke('start',start=mib+512,refusal=b'unaligned block range')
    layout(original)
    assert invoke('matrix')==original
    layout(original)
    invoke('start',expected=2*mib,refusal=b'wrong guest offset')
    invoke('start',part=0,expected=0,refusal=b'overlapping partition')
    initial = invoke('start',check=b'bootstrap_initial')
    a,b = V//5,4*V//5
    h = block(initial,a+1)
    assert h==block(initial,b+1)==fixture['seal'](h)
    assert h[240:272]==target and unpack_from('<QQ',h,72)==(mib,len(original))
    assert all(block(initial,n)==block(original,n) for n in used)
    op = h[40:56].hex()
    auth = fixture['access'](op,device='virtio:e4gr-v5-target',mode='stable',offset=mib)
    ready = invoke('plan',op,slot='vda',check=b'prepared seq=')
    assert ready==experiment(initial,'plan 30000',auth=auth)
    print('partition: GPT, parent refusal, offset and PREPARED on renamed disk OK',flush=True)

    # The same starting address with an added block must fail before discovery.
    layout(ready+bytes(B))
    invoke('resume',op,refusal=b'wrong guest disk')
    # Same parent identity, bytes, operation and length. Only the start changed.
    layout(ready,start=2*mib)
    invoke('resume',op,start=2*mib,check=b'guest claimed vdb1',refusal=b'target mismatch')
    evidence = (f'target={target.hex()} offset={mib} length={len(original)} '
                f'observed_scheme=1 observed={target.hex()} observed_offset={2*mib} ')
    invoke('status',op,start=2*mib,check=evidence.encode())
    layout(ready,overlap=True)
    invoke('rollback',op,refusal=b'overlapping partition')
    print('partition: same bytes at another offset and overlapping sibling refused OK',flush=True)

    # Renumber the partition while keeping the same parent and byte range.
    layout(ready,part=2)
    mixed = invoke('resume',op,part=2,cut=3)
    assert mixed == unconfirmed(ready,auth)
    interrupted = disk.read_bytes()
    for action,ipg in [('resume',64),('rollback',512)]:
        if action=='rollback':
            disk.write_bytes(interrupted)
        final = invoke(action,op,slot='vda',part=2,check=b'cleaned phase=')
        verify_result(final,experiment(mixed,action,auth=auth),ipg,contents)
        if action=='rollback':
            fixture['inspect'](final,original,used)
    print('partition: renumber, power cut, commit, rollback, sibling and both GPTs OK',flush=True)


def repeat(kernel, source, original, contents):
    # All mutations, including both bootstraps, are performed by the guest.
    control = Path('control.raw')
    control.write_bytes(original)
    disk = Path('target.raw')
    disk.write_bytes(original)
    # First interrupt after map A. With neither slot published the next
    # start may repeat placement. Then lose power after just one header.
    one_map = boot(kernel,disk,'-','start',cut=1,check=b'bootstrap_initial')
    initial = boot(kernel,disk,'-','start',cut=3,check=b'actual_check phase=1')
    a,b = V//5+1,4*V//5+1
    header = block(initial,a)
    assert header == fixture['seal'](header) and header[:8]==b'E4GRJNL5'
    m0,m1,count = unpack_from('<3Q',header,112)
    assert count==1 and block(initial,m0)==block(initial,m1)==block(one_map,m0)
    assert fixture['digest'](block(one_map,m0)) == header[176:208]
    assert [i for i in range(V) if block(one_map,i)!=block(original,i)]==[m0]
    assert [i for i in range(V) if block(initial,i)!=block(one_map,i)]==sorted([m1,a])
    assert block(initial,b)==block(original,b)
    # On a separate disk force a failed FLUSH of map B, then a torn
    # first header. No other write is allowed beyond either fault.
    Disk = runpy.run_path(suite/'qemu-disk.py')['Disk']
    backing = Path('fault.raw')
    prefix = [('write',m0),('flush',m0)]
    for kind,n,trace in (
        ('flush',m1,prefix+[('write',m1),('flush-error',m1)]),
        ('partial',a,prefix+[('write',m1),('flush',m1),('partial-error',a)]),
    ):
        backing.write_bytes(original)
        dev = Disk(backing,range(V),kind,n)
        with dev.connect() as addr:
            failed = boot(kernel,backing,'-','start',backend=addr,refusal=b'sync image:')
        assert dev.hits==1 and dev.trace==trace,dev.trace
        if kind=='flush':
            assert failed==one_map
        else:
            torn = block(failed,a)
            assert torn[:8]==b'E4GRJNL5' and torn!=fixture['seal'](torn)
            assert torn[512:]==block(original,a)[512:]
            assert all(block(failed,i)==block(initial,i) for i in range(V) if i!=a)
            assert boot(kernel,backing,'-','start',refusal=b'no verified header')==failed
    print('direct start: map FLUSH failure and torn first header stopped publication OK',flush=True)
    del one_map,failed
    first_op = header[40:56].hex()
    ready = boot(kernel,disk,first_op,'plan',check=b'prepared seq=')
    assert ready == experiment(initial,'plan 30000')
    small = boot(kernel,disk,first_op,'resume',check=b'cleaned phase=6')
    verify_result(small,experiment(ready,'resume'),64,contents)
    del small, ready, initial
    grow(kernel,disk,64,contents)
    files = {**contents,'/parent/new':b'post-recovery\n'+contents['/x12']}
    before = disk.read_bytes()
    used = fixture['occupied'](disk,GROWN//B)
    # Derive the descriptor address independently of the Rust plan.
    groups = run('dumpe2fs','-g',disk,text=True).splitlines()
    group, = (row.split(':') for row in groups if row.startswith('64:'))
    gdt = int(group[3])
    assert gdt == 65536 and gdt in used

    # Stale capacity must stop the open even with the expected serial.
    assert boot(kernel,disk,'-','expand',refusal=b'wrong guest disk') == before
    initial = boot(kernel,disk,'-','expand',length=GROWN,check=b'seq=1 direct=true')
    assert all(block(initial,n) == block(before,n) for n in used)
    header = block(initial,(GROWN//B)//5+1)
    assert header == block(initial,4*(GROWN//B)//5+1) == fixture['seal'](header)
    assert header[:8] == b'E4GRJNL5' and unpack_from('<II',header,160) == (64,512)
    op = header[40:56].hex()
    assert op != first_op
    del initial
    ready = boot(kernel,disk,op,'plan',length=GROWN,check=b'prepared seq=')
    assert boot(kernel,disk,first_op,'rollback',length=GROWN,refusal=b'wrong operation ID') == ready

    Plan = runpy.run_path(suite/'qemu-repeat.py')['Plan']
    plan = Plan(before,ready,used,gdt,header)
    mixed = boot(kernel,disk,op,'resume',length=GROWN,cut=plan.cut)
    plan.test_cut(disk,mixed)
    undo = Path('rollback.raw')
    shutil.copyfile(disk,undo)
    assert undo.read_bytes() == mixed
    for path, action, phase, ipg in [(disk,'resume',6,512),(undo,'rollback',7,64)]:
        final = boot(kernel,path,op,action,length=GROWN,check=f'cleaned phase={phase}'.encode())
        plan.test_final(path,mixed,final,action)
        verify_filesystem(path,ipg,files,grown=True)
        if action == 'rollback':
            assert fixture['occupied'](path,GROWN//B) == used
        report = run('/tmp/target/release/ext4-group-analyze','--image',path,'--verify-data=full')
        assert b'inventory=verified' in report and b'selected_blocks=24 ' in report
        print(f'grown {action} IPG={ipg} checked all blocks, inode counts, contents and links',flush=True)
        del final
    assert source.read_bytes() == control.read_bytes() == original
    print('QEMU: 512 -> 64 -> grow -> 512, second operation resumed and rolled back OK',flush=True)


def main():
    kernel = build_guest()
    if grid_suite:
        return runpy.run_path(suite/'qemu-grid.py')['exercise'](kernel, fixture, boot, virtio_hash, grid_replay)
    if preparing:
        return runpy.run_path(suite/'qemu-prepare.py')['exercise'](
            kernel, fixture, boot, virtio_hash, verify_filesystem, mode.removeprefix('qemu-device-'))
    if mode == 'qemu-device-status':
        return runpy.run_path(suite/'qemu-status.py')['exercise'](kernel, fixture, boot, virtio_hash)
    if mode == 'qemu-device-geometry':
        return runpy.run_path(suite/'qemu-geometry.py')['exercise'](kernel, fixture, boot, virtio_hash)
    lab = Path('/tmp/content')
    lab.mkdir()
    source, contents = fixture['content_fixture'](lab)
    original = source.read_bytes()
    if mode == 'qemu-device-partition':
        return partition(kernel,source,original,contents)
    if mode == 'qemu-device-repeat':
        return repeat(kernel,source,original,contents)
    if mode == 'qemu-device':
        return device(kernel,source,original,contents)
    initial, areas, _ = fixture['start_planning'](original,verify=(3,0))
    ready = experiment(initial,'plan 30000',check='prepared seq=')
    a,b = [areas[k][0] for k in ('A','B')]
    op = block(initial,a+1)[40:56].hex()

    if direct:
        Path('control.raw').write_bytes(original)
    if mode == 'qemu-device-binding':
        runpy.run_path(suite/'qemu-binding.py')['exercise'](
            fixture,ready,areas,virtio_hash,
            lambda disk,action,**kwargs: boot(kernel,disk,op,action,**kwargs),
            lambda image,expected,ipg: verify_result(image,expected,ipg,contents))
        assert Path('control.raw').read_bytes()==original
        return
    if mode in ('qemu-device-final','qemu-device-undo'):
        script = 'qemu-undo.py' if mode=='qemu-device-undo' else 'qemu-final.py'
        runpy.run_path(suite/script)['exercise'](
            fixture,ready,areas,
            lambda disk,action,**kwargs: boot(kernel,disk,op,action,**kwargs),
            lambda image,expected,ipg: verify_result(image,expected,ipg,contents))
        assert Path('control.raw').read_bytes()==original
        return
    if mode=='qemu-device-decisions':
        decisions(kernel,contents,ready,areas,op)
        assert Path('control.raw').read_bytes()==original
        return
    if mode.endswith('-faults'):
        faults(kernel,source,contents,ready,areas,op)
        if direct:
            assert Path('control.raw').read_bytes() == original
        return

    # Restart from the first sealed run S. Only the disk crosses boots.
    if direct:
        disk = Path('target.raw')
        disk.write_bytes(initial)
    else:
        disk = make_disk(initial)
    length = len(areas['D0'])
    plan_batches = (length+255)//256
    saved = boot(kernel,disk,op,'plan',plan_batches+3)
    header = block(saved,a)
    assert header == block(saved,b) == fixture['seal'](header)
    assert unpack_from('<IIQQ',header,16) == (1,0,2,1)
    assert all(block(saved,n) == block(original,n) for n in fixture['occupied'](source))
    mark = b'planning resumed=1 projected=false direct=true'
    if direct:
        # Cut D0 before its first barrier, then restart from the same S
        # checkpoint. Only the first issued page can have reached raw disk.
        first = areas['D0'][0]
        readback = f'pre-sync readback block={first} ok'.encode()
        before = boot(kernel,disk,op,'plan',1,'before',check=(mark,readback))
        assert before in (saved, experiment(saved,'plan 1'))
        after = boot(kernel,disk,op,'plan',1,check=mark)
        assert after == experiment(saved,f'plan {min(length,256)}')
        assert block(after,a) == block(after,b) == header
        del before, after
        print('PLANNING: D0 before/after its first flush, S still authoritative OK',flush=True)
        # One durable S+D0 slot. Repair its peer before the first D1 write.
        one = boot(kernel,disk,op,'plan',plan_batches+2,check=mark)
        assert one == experiment(saved,f'plan {length+2}')
        assert block(one,a+1)==block(ready,a+1) and block(one,b+1)==block(saved,b+1)
        # An I/O failure is not evidence of a damaged checkpoint. The
        # second slot is still absent, so even a repair would be visible.
        Disk = runpy.run_path(suite/'qemu-disk.py')['Disk']
        backing = Path('fault.raw')
        backing.write_bytes(one)
        for target in (areas['S'][2],areas['D0'][-1]):
            dev = Disk(backing,range(V),'read',target)
            with dev.connect() as addr:
                refused = boot(kernel,backing,op,'plan',backend=addr,
                               refusal=f'read block {target}:'.encode(),
                               check=b'actual_check phase=1')
            assert dev.hits and dev.trace==[('read-error',target)]*dev.hits and refused==one
        del refused
        print('PLANNING: read EIO on S and D0, zero writes with a missing slot OK',flush=True)
        mark = b'planning resumed=2 projected=false direct=true'
        cut = boot(kernel,disk,op,'plan',2,check=mark+b' repaired=1')
        assert cut == experiment(one,f'plan {1+min(length,256)}')
        assert block(cut,b+1)==block(ready,b+1)
        del one,cut
    del saved
    assert boot(kernel,disk,op,'plan',check=mark) == ready
    second = Path('second.raw')
    shutil.copyfile(disk,second)

    applying = experiment(ready,'resume 0',check='snapshot phase=3 progress=0 ')
    changed = experiment(ready,'resume 1',check='snapshot phase=3 progress=1 ')
    index = block(ready,areas['D0'][1])
    first, = unpack_from('<Q',index)
    group = tuple(unpack_from('<Q',index,i*88)[0] for i in range(8))
    assert block(applying,first) != block(changed,first)
    expected = bytearray(applying)
    fixture['replace'](expected,first,block(changed,first))
    readback = f'pre-sync readback block={first} ok'.encode()
    if direct:
        # Killing the guest does not discard bytes already in the host cache.
        # Observe the raw backend, then explicitly lose any unflushed NBD data.
        sample = Path('observation.raw')
        shutil.copyfile(disk,sample)
        observed = boot(kernel,sample,op,'resume',3,'before',check=readback)
        diff = [n for n in range(V) if block(observed,n) != block(applying,n)]
        print(f'raw backend before sync: changed blocks={diff[:12]} total={len(diff)}',flush=True)
        assert observed == applying or observed == expected, diff[:12]
        del observed
        prefix = [(step,n) for n in (a+1,b+1) for step in ('write','flush')]
        def barrier(path,side):
            backing = Path('fault.raw')
            shutil.copyfile(path,backing)
            dev = Disk(backing,range(V),batches=[group])
            with dev.connect() as addr:
                image = boot(kernel,backing,op,'resume',3,side,backend=addr,
                             check=readback if side=='before' else None)
            print(f'virtio {side} sync: {dev.trace}',flush=True)
            if side == 'before':
                assert dev.trace == prefix
                assert not dev.dirty or dev.dirty == {first:(first*B,block(expected,first))}
            else:
                assert dev.trace == prefix+[('batch-flush',group)]
                assert not dev.dirty
            shutil.copyfile(backing,path)
            return image
        before = barrier(disk,'before')
        after = barrier(second,'after')
    else:
        before = boot(kernel,disk,op,'resume',3,'before',check=readback)
        after = boot(kernel,second,op,'resume',3)
    assert before == applying, 'unflushed write was not lost, control inconclusive'
    for addr in group:
        fixture['replace'](expected,addr,block(changed,addr))
    assert after == expected, 'synced W batch did not survive'
    print(f'control OK, durable W batch {group}',flush=True)
    del before, expected

    # Complete batch 0, but publish progress only in A. The next boot
    # repairs B, writes the remaining batches, verifies, then commits A.
    progress = boot(kernel,disk,op,'resume',2)
    expected = bytearray(changed)
    fixture['replace'](expected,b,block(applying,b))
    assert progress == expected and block(changed,b) != block(applying,b)
    del progress, expected, applying, changed
    writes, _, batches = unpack_from('<QQQ',block(ready,areas['D0'][0]),24)
    applied = experiment(ready,f'resume {batches}')
    verified = experiment(applied,'verify 2')
    decision = boot(kernel,disk,op,'resume',1+3*(batches-1)+2+1,
                    check=b'repaired_headers=1')
    assert decision == experiment(verified,'finish 1')
    assert unpack_from('<II',block(decision,a+(batches+7)%2),16) == (6,1)
    # One surviving terminal decision is already binding. A stale request
    # for the reverse direction must leave every inner byte untouched.
    assert boot(kernel,disk,op,'rollback',refusal=b'terminal decision prevents rollback') == decision
    del applied, decision
    # Repair COMMITTED in B, then cut after the first stream barrier.
    n = sum(len(areas[k]) for k in ('D0','D1','S'))
    partial = boot(kernel,disk,op,'resume',2,check=b'direct_streams phase=6')
    assert partial == experiment(verified,f'finish {2+min(n,256)}')
    assert block(partial,areas['D0'][0]) == bytes(B)
    if direct:
        # Kill the guest after the first step-two publication. The next boot
        # must repair the missing peer before erasing either map.
        barriers = sum(1 for _ in fixture['erase_batches'](range(n)))
        single = boot(kernel,disk,op,'resume',barriers+1)
        assert single == experiment(partial,f'finish {n+1}')
        seq = batches+8
        pair = [x+seq%2 for x in (a,b)]
        assert unpack_from('<IIQ',block(single,pair[0]),16) == (6,2,seq)
        repaired = boot(kernel,disk,op,'resume',1,check=b'actual_check phase=6 cleanup=2')
        assert repaired==experiment(single,'finish 1')
        assert block(repaired,pair[0])==block(repaired,pair[1])
        # A cold restart with only B still present must republish A.
        count = sum(len(areas[k]) for k in ('map0','map1','R'))+3
        last = boot(kernel,disk,op,'resume',count,check=b'direct_cleanup phase=6')
        assert last==experiment(repaired,f'finish {count}')
        assert block(last,pair[0])==bytes(B) and block(last,pair[1])==block(repaired,pair[1])
        del single,repaired,last
    del partial, verified
    committed = boot(kernel,disk,op,'resume',check=b'repaired=1 map_pages=' if direct else b'cleaned phase=6')
    verify_result(committed,experiment(ready,'resume'),64,contents)
    del committed

    # The other guest lost power after W[0]. Record rollback in A only.
    # The final command is ordinary resume and must follow that decision.
    undo = boot(kernel,second,op,'rollback',1)
    expected = bytearray(experiment(after,'rollback 0'))
    fixture['replace'](expected,b,block(after,b))
    assert undo == expected and unpack_from('<I',block(undo,a),16) == (5,)
    del undo, expected
    rolled = boot(kernel,second,op,'resume',check=b'cleaned phase=7')
    verify_result(rolled,experiment(after,'rollback'),512,contents)
    fixture['inspect'](rolled,original,fixture['occupied'](source))
    if direct:
        assert Path('control.raw').read_bytes() == original
        grow(kernel,disk,64,contents)
        grow(kernel,second,512,contents)
        assert Path('control.raw').read_bytes() == original
    assert source.read_bytes() == original
    print('QEMU: cold restarts, commit and rollback OK',flush=True)


if __name__ == '__main__':
    main()
