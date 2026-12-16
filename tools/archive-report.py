# SPDX-License-Identifier: GPL-2.0-only
"""Read-only archive comparison. Run the packaged copy with python3 -I."""

import argparse
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile


def arguments():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--device", type=Path, help="Linux block node (offline unless --mounted-estimate)")
    src.add_argument("--image", type=Path, help="immutable regular image")
    parser.add_argument("--expect-uuid")
    parser.add_argument("--expect-partuuid")
    parser.add_argument("--work-dir", required=True, type=Path,
                        help="existing directory on separate storage for reports and temporary indexes")
    parser.add_argument("--memory-gib", type=int, help="default half of MemTotal")
    parser.add_argument("--target-blocks", type=int, default=150397018868,
                        help="future size in 4 KiB blocks (default twice the archive partition)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--mounted-estimate", action="store_true",
                      help="online ext4 counter sample only, no planning or temporary indexes")
    mode.add_argument("--geometry-only", action="store_true",
                        help="skip planning, only inspect geometry and inode allocation")
    args = parser.parse_args()
    if args.mounted_estimate and (not args.device or args.memory_gib is not None):
        parser.error("--mounted-estimate requires --device and does not use --memory-gib")
    if args.device and not args.expect_uuid:
        parser.error("--device requires --expect-uuid")
    if args.image and (args.expect_uuid is not None or args.expect_partuuid is not None):
        parser.error("device identifiers require --device")
    if (args.memory_gib is not None and args.memory_gib < 1) or args.target_blocks < 1:
        parser.error("memory and target size must be positive")
    return args


def source(args):
    if not args.work_dir.is_dir():
        raise ValueError("work directory does not exist")
    if args.image:
        if not args.image.is_file():
            raise ValueError("expected a regular image")
        return ["--image", str(args.image)]
    node = args.device.lstat()
    if not stat.S_ISBLK(node.st_mode):
        raise ValueError("expected a block node, not an alias")
    if node.st_rdev == args.work_dir.stat().st_dev:
        raise ValueError("work directory on source device")
    selected = ["--device", str(args.device), "--expect-uuid", args.expect_uuid]
    if args.expect_partuuid is not None:
        selected += ["--expect-partuuid", args.expect_partuuid]
    return selected


def summary(directory, calculator, memory, geometry):
    pending = directory / "summary.partial"
    report = directory / "report.txt"
    # Keep only aggregate lines. The raw report can be much larger.
    with pending.open("x") as out, report.open() as data:
        for line in data:
            if line.startswith(("stage=", "image_bytes=", "flags=", "original_ipg=",
                                "target_blocks=", "ipg=", "  inode_checks_ok=", "  above_limit=",
                                "mapping=verified ", "references ipg=", "locality ipg=",
                                "write_set=verified ")):
                out.write(line)
        if geometry:
            return True
        out.flush()
        data.seek(0)
        result = subprocess.run([sys.executable, "-I", calculator, *memory],
                                stdin=data, capture_output=True, text=True)
        if result.returncode:
            raise ValueError(result.stderr.strip() or "index cost failed")
        out.write(result.stdout)
        seen = set()
        for line in result.stdout.splitlines():
            row = dict(item.split("=", 1) for item in line.split())
            seen.add((row["ipg"], row["policy"]))
        return seen == {(p, m) for p in ("512", "896") for m in ("hybrid", "full")}


def main():
    args = arguments()
    root = Path(__file__).resolve().parent
    analyzer = root / "ext4-group-analyze"
    calculator = root / "index-cost.py"
    if not analyzer.is_file() or not calculator.is_file():
        raise ValueError("run the packaged script beside ext4-group-analyze and index-cost.py")
    os.umask(0o077)
    command = [analyzer, *source(args), "--ipg", "512,896", "--target-blocks",
               str(args.target_blocks), "--stats"]
    memory = ["--memory-gib", str(args.memory_gib)] if args.memory_gib else []
    work = Path(tempfile.mkdtemp(prefix="ext4-report-", dir=args.work_dir))
    print(f"Каталог отчёта {work}", flush=True)
    if args.mounted_estimate:
        command.append("--mounted-estimate")
        print("Предварительная оценка на смонтированной ext4. Состояние может меняться во время чтения.", flush=True)
    elif not args.geometry_only:
        command += ["--inode-policy=full", "--write-set", "--index-dir", work, *memory]
        space = os.statvfs(work)
        print(f"Под временные индексы доступно {space.f_bavail * space.f_frsize / 2**30:.1f} ГиБ", flush=True)
    with (work / "report.partial").open("xb") as out, (work / "stats.txt").open("xb") as log:
        code = subprocess.run(command, stdout=out, stderr=log).returncode
    if code:
        raise ValueError(f"Анализ прерван, код {code}. Подробности в {work / 'stats.txt'}")
    (work / "report.partial").rename(work / "report.txt")
    if not summary(work, calculator, memory, args.geometry_only or args.mounted_estimate):
        raise ValueError("Нет проверенного плана для всех четырёх вариантов. Проверь report.txt")
    (work / "summary.partial").rename(work / "summary.txt")
    print(f"Готово. Сводка в {work / 'summary.txt'}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError) as exc:
        sys.exit(f"archive-report: {exc}")
