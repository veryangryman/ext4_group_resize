# SPDX-License-Identifier: GPL-2.0-only
"""Run only from analyzer.sh, in its private tmpfs with its test adapter."""
import ctypes as ct
from hashlib import sha256
import os
from pathlib import Path
import re
import struct
import subprocess as sp


def call(*args, commands=None):
    return sp.run(args, input=commands, capture_output=True, check=True, text=True).stdout


def debug(image, command):
    return call("debugfs", "-R", command, image)


def rows(output, kind):
    return [dict(kv.split("=", 1) for kv in line.split()[1:])
            for line in output.splitlines() if line.startswith(kind + " ")]


def file_hash(image):
    digest = sha256()
    with image.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.digest()


def new_image(name, *options):
    image = Path(name)
    with image.open("xb") as f:
        f.truncate(31 << 20)
    call("mkfs.ext4", "-q", "-b", "4096", "-I", "256", "-g", "1024", "-N",
         "4096", *options, image)
    return image


def deep_tree():
    image = new_image("deep", "-O", "meta_bg,^resize_inode,^orphan_file,^metadata_csum_seed")
    commands = "".join(f"write /dev/null /x{i}\n" for i in range(12, 129))
    commands += "write /dev/null /deep\nset_inode_field /deep generation 12345678\n"
    commands += "".join(f"fallocate /deep {i} {i}\n" for i in range(0, 2841, 2))
    call("debugfs", "-w", "-f", "-", image, commands=commands+"rm /x30\n")
    call("e2fsck", "-fn", image)
    stat = debug(image, "stat /deep")
    assert stat.startswith("Inode: 129 ") and "Generation: 12345678 " in stat
    assert stat.count("(ETB0)") == 1 and stat.count("(ETB1)") == 5
    return image


def indexed():
    root = Path("tree-input")
    (root/"index").mkdir(parents=True)
    (root/"payload").touch()
    for i in range(8200):
        os.link(root/"payload", root/"index"/(f"{i:05d}"+"q"*240))
    image = new_image("htree", "-O", "resize_inode,orphan_file", "-d", root)
    rc = sp.run(["e2fsck", "-fyD", image], capture_output=True).returncode
    assert rc in (0, 1)
    call("e2fsck", "-fn", image)
    stat = debug(image, "stat /index")
    assert int(re.search(r"Flags: (0x\w+)", stat)[1], 16) & 0x1000
    assert "Indirect levels: 1" in debug(image, "htree_dump /index")
    assert "Links: 8201 " in debug(image, "stat /payload")
    return image, int(re.search(r"Inode: (\d+)", stat)[1])


def source_blocks(image, dirs, files):
    # Get membership and owners from debugfs, independent of the Rust index.
    with image.open("rb") as src:
        for ino in dirs + files:
            stat = debug(image, f"stat <{ino}>")
            nodes = {int(b) for b in re.findall(r"\(ETB\d+\):(\d+)", stat)}
            if ino in dirs:
                is_indexed = int(re.search(r"Flags: (0x\w+)", stat)[1], 16) & 0x1000
                data = [int(b) for b in debug(image, f"blocks <{ino}>").split()
                        if int(b) not in nodes]
                for logical, b in enumerate(data):
                    src.seek(b*4096)
                    raw = src.read(4096)
                    pos, entries = 0, {}
                    while pos < len(raw):
                        target, size = struct.unpack_from("<IH", raw, pos)
                        assert size >= 8 and size % 4 == 0 and pos + size <= len(raw)
                        if target:
                            entries[pos] = target
                        pos += size
                    kind = "directory"
                    if is_indexed and not logical:
                        kind = "dx_root"
                    elif is_indexed and raw[:8] == struct.pack("<IHH", 0, 4096, 0):
                        kind = "dx_node"
                    yield b, ino, kind, entries, 4092, raw
            for b in sorted(nodes):
                src.seek(b*4096)
                raw = src.read(4096)
                magic, used, capacity, depth = struct.unpack_from("<4H", raw)
                assert magic == 0xf30a and 0 < used <= capacity
                yield b, ino, "extent_index" if depth else "extent_leaf", {}, 12+capacity*12, raw


def check_block(row, block, owner, kind, entries, tail, original, phi, lib, fs):
    target = phi.get(owner, owner)
    data = bytearray(original)
    edits = 0
    for offset, old in entries.items():
        if old in phi:
            struct.pack_into("<I", data, offset, phi[old])
            edits += 1
    assert (int(row["block"]), int(row["owner"]), int(row["new_owner"]), row["kind"],
            int(row["edits"]), int(row["checksum_offset"])) == (block, owner, target, kind, edits, tail)
    assert int(row["old_csum"], 16) == struct.unpack_from("<I", original, tail)[0]
    reference = ct.create_string_buffer(bytes(data), 4096)
    rc = lib.oracle_link(fs, owner, target, kind.startswith("extent_"), reference)
    assert rc == 0, (rc, block, owner, target)
    expected = reference.raw
    checksum, = struct.unpack_from("<I", expected, tail)
    assert checksum == int(row["new_csum"], 16), (row, hex(checksum))
    payload = expected[:tail] + expected[tail+4:]
    assert int(row["payload_crc32c"], 16) == lib.ext2fs_crc32c_le(0xffffffff, payload, len(payload))
    struct.pack_into("<I", data, tail, checksum)
    assert data == expected and expected != original
    return edits


def verify(image, dirs, files, *options):
    image.chmod(0o444)
    before = file_hash(image)
    exe = "/tmp/target/release/ext4-group-analyze"
    output = call(exe, "--image", image, "--link-map", "--inode-map", *options)
    assert output.startswith("stage=virtual-links ")
    compact = call(exe, "--image", image, "--build-links", "--inode-map", *options)
    def normalized(report):
        return [s.split(" map_bytes=")[0] for s in report.splitlines()
                if not s.startswith("external_index=")]
    for opt, baseline in [("--build-links", compact), ("--link-map", output)]:
        external = call(exe, "--image", image, opt, "--inode-map", *options,
                        "--index-dir=/tmp", "--map-memory-mib=1")
        assert "external_index=anonymous" in external
        assert normalized(external) == normalized(baseline), (image, opt)
    assert compact == "".join(line for line in output.splitlines(True) if not line.startswith("virtual_link "))
    assert "qqqqqqqq" not in output and "write_set=unknown journal_space=unknown" in output
    complete = call(exe, "--image", image, "--write-map", *options)
    assert rows(complete, "virtual_links=verified") == rows(output, "virtual_links=verified")
    lib = ct.CDLL("/tmp/oracle.so")
    lib.oracle_open.argtypes = [ct.c_char_p]
    lib.oracle_open.restype = ct.c_void_p
    lib.oracle_link.argtypes = [ct.c_void_p, ct.c_uint32, ct.c_uint32, ct.c_int, ct.c_void_p]
    lib.ext2fs_free.argtypes = [ct.c_void_p]
    lib.ext2fs_free.restype = None
    lib.ext2fs_crc32c_le.argtypes = [ct.c_uint32, ct.c_void_p, ct.c_size_t]
    lib.ext2fs_crc32c_le.restype = ct.c_uint32
    fs = lib.oracle_open(bytes(image))
    assert fs
    captured = list(source_blocks(image, dirs, files))
    reports = rows(output, "virtual_links=verified")
    assert len(reports) == len(rows(output, "virtual_tables=verified")) > 0
    challenged = set()
    for report in reports:
        def select(kind):
            return [r for r in rows(output, kind)
                    if all(r[k] == report[k] for k in ("ipg", "strategy", "policy"))]
        phi = {int(r["old"]): int(r["new"]) for r in select("assignment")}
        actual = select("virtual_link")
        assert [int(r["block"]) for r in actual] == sorted(set(int(r["block"]) for r in actual))
        per_block = {int(r["block"]): r for r in actual}
        covered = {}
        for r in rows(complete, "write_range"):
            if r["kind"] not in ("extent_node", "directory") or any(
                    r[k] != report[k] for k in ("ipg", "strategy", "policy")):
                continue
            assert r["undo"] == "true"
            for block in range(int(r["start"]), int(r["end"])):
                assert block not in covered
                covered[block] = r["kind"]
        assert covered == {b: "extent_node" if r["kind"].startswith("extent_") else "directory"
                           for b, r in per_block.items()}
        edits = 0
        for item in captured:
            b, owner, kind, entries, tail, raw = item
            if owner not in phi and not any(i in phi for i in entries.values()):
                continue
            row = per_block.pop(b)
            edits += check_block(row, *item, phi, lib, fs)
            if kind not in challenged:
                for key in ("new_csum", "payload_crc32c"):
                    bad = dict(row)
                    bad[key] = "%08x" % (int(row[key], 16) ^ 1)
                    try:
                        check_block(bad, *item, phi, lib, fs)
                    except AssertionError:
                        pass
                    else:
                        raise AssertionError(f"oracle accepted an incorrect {kind} {key}")
                challenged.add(kind)
        assert not per_block and edits == int(report["edits"])
        assert int(report["entry_blocks"]) == sum(int(r["edits"]) > 0 for r in actual)
        assert int(report["directory_blocks"]) == sum(not r["kind"].startswith("extent_") for r in actual)
        table, = select("virtual_tables=verified")
        assert int(report["link_blocks"]) == len(actual)
        assert int(report["combined_blocks"]) == int(table["subset_blocks"]) + len(actual)
        assert int(report["combined_undo_blocks"]) == int(table["subset_undo_blocks"]) + len(actual)
    lib.ext2fs_free(fs)
    assert challenged
    assert file_hash(image) == before
    return reports


def reject_corruption(image, ino, expected_kind, message):
    b, _, _, _, tail, raw = next(item for item in source_blocks(image, [ino] if expected_kind == "dx_node" else [],
                                                              [ino] if expected_kind == "extent_index" else [])
                                if item[2] == expected_kind)
    copy = Path("damaged-" + expected_kind)
    copy.write_bytes(image.read_bytes())
    with copy.open("r+b") as f:
        f.seek(b*4096 + tail)
        f.write(bytes([raw[tail] ^ 1]))
    copy.chmod(0o444)
    before = file_hash(copy)
    for extra in [[], ["--index-dir=/tmp", "--map-memory-mib=1"]]:
        result = sp.run(["/tmp/target/release/ext4-group-analyze", "--image", copy,
                         "--build-links", "--inode-policy=full", *extra], text=True, capture_output=True)
        assert result.returncode == 1 and not result.stdout and message in result.stderr, result
    assert before == file_hash(copy)


if __name__ == "__main__":
    assert Path.cwd() == Path("/tmp") and Path("oracle.so").is_file()
    verify(Path("number-tree"), [2, 11, 513, 514, 515], [], "--ipg", "64", "--inode-policy=full")
    verify(Path("owners"), [2, 11], [15], "--ipg", "896", "--inode-policy=full")
    verify(Path("meta"), [2, 11], [], "--ipg", "512")
    extent_image = deep_tree()
    deep = verify(extent_image, [2, 11], [129], "--ipg", "16")
    reject_corruption(extent_image, 129, "extent_index", "extent tree read or checksum")
    assert len(deep) == 3
    assert all(r["extent_indexes"] == "1" and r["extent_leaves"] == "5"
               and r["link_blocks"] == "7" and r["edits"] == "1" for r in deep)
    print("virtual links: nested directories, hard links and two-level extent checksums OK")
    image, index = indexed()
    base, full = verify(image, [2, 11, index], [], "--inode-policy=full")
    assert base["combined_blocks"] == "0" and base["read_blocks"] == "0"
    assert full["dx_roots"] == "1" and full["dx_nodes"] == "2"
    assert full["edits"] == "8205" and full["checksum_only_dir_blocks"] == "5"
    reject_corruption(image, index, "dx_node", "read or checksum failed")
    print("virtual links: HTree root, two interior nodes, leaves and 8201 names of one file OK")
