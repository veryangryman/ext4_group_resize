// SPDX-License-Identifier: GPL-2.0-only
/* Fixed, freshly formatted sparse fixture in the private tmpfs of live-inodes.sh. */
#include <ext2fs/ext2fs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_BRANCHES 256

#define CHECK(expr) do { \
    errcode_t err_ = (expr); \
    if (err_) { \
        fprintf(stderr, "%s at line %d: %ld\n", #expr, __LINE__, (long)err_); \
        exit(1); \
    } \
} while (0)

static blk64_t regular(ext2_filsys fs, ext2_ino_t ino, unsigned links, blk64_t *next)
{
    struct ext2_inode inode = {
        .i_mode = LINUX_S_IFREG | 0644,
        .i_links_count = links,
        .i_size = 4096,
    };
    ext2_extent_handle_t handle;
    blk64_t block;

    /* A real allocated extent for locality, with zero payload supplied
       by the hole in the fresh host file. No per-file data writes. */
    CHECK(ext2fs_new_block2(fs, *next, NULL, &block));
    ext2fs_block_alloc_stats2(fs, block, 1);
    *next = block + 1;
    CHECK(ext2fs_extent_open2(fs, ino, &inode, &handle));
    CHECK(ext2fs_extent_set_bmap(handle, 0, block, 0));
    ext2fs_extent_free(handle);
    CHECK(ext2fs_iblk_set(fs, &inode, 1));
    CHECK(ext2fs_write_new_inode(fs, ino, &inode));
    ext2fs_inode_alloc_stats2(fs, ino, 1, 0);
    return block;
}

static ext2_ino_t directory(unsigned i)
{
    return 12 + 2048 * (i % 512);
}

/* Odd multiplier permutes the 16-bit file IDs. Leave the adjacent
   inode slot for the directory at the beginning of each group. */
static ext2_ino_t file_number(unsigned i)
{
    return 13 + 16 * ((40503 * i) % 65536);
}

static void scattered(ext2_filsys fs)
{
    char name[16];
    blk64_t next = 1;

    CHECK(ext2fs_expand_dir(fs, EXT2_ROOT_INO));
    for (unsigned i = 0; i < 512; i++) {
        snprintf(name, sizeof(name), "d%03u", i);
        CHECK(ext2fs_mkdir(fs, EXT2_ROOT_INO, directory(i), name));
    }
    for (unsigned pass = 0; pass < 2; pass++)
        for (unsigned i = 0; i < 512; i++)
            CHECK(ext2fs_expand_dir(fs, directory(i)));

    for (unsigned i = 0; i < 65536; i++)
        regular(fs, file_number(i), 4, &next);
    /* Place the second name in the original directory after both
       cross-directory aliases, so the duplicates span distinct blocks. */
    const unsigned shifts[] = {0, 37, 251, 0};
    for (unsigned pass = 0; pass < 4; pass++) {
        for (unsigned i = 0; i < 65536; i++) {
            ext2_ino_t dir = directory(i / 128 + shifts[pass]);
            snprintf(name, sizeof(name), "%c%07u", 'a' + pass, i);
            CHECK(ext2fs_link(fs, dir, name, file_number(i), EXT2_FT_REG_FILE));
        }
    }
}

/* Exercise both inclusive target limits, the signed boundary and the last
   inode in the last (partial meta_bg) set. One name is outside the moved dir. */
static void high_inodes(ext2_filsys fs)
{
    const ext2_ino_t last = fs->super->s_inodes_count;
    const ext2_ino_t dir = last - 1;
    const ext2_ino_t small = fs->group_desc_count * 512;
    const ext2_ino_t large = fs->group_desc_count * 896;
    const ext2_ino_t numbers[] = {
        small, small + 1, large, large + 1, 0x7fffffff, 0x80000000,
        last - 2047, last
    };
    blk64_t next = 1;

    CHECK(ext2fs_mkdir(fs, EXT2_ROOT_INO, dir, "edge"));
    for (unsigned i = 0; i < sizeof(numbers) / sizeof(numbers[0]); i++) {
        char name[16], data[4096] = {0};
        ext2_ino_t ino = numbers[i];
        blk64_t block = regular(fs, ino, ino == last ? 2 : 1, &next);
        snprintf(name, sizeof(name), "n%u", ino);
        snprintf(data, sizeof(data), "original inode %u\n", ino);
        CHECK(io_channel_write_blk64(fs->io, block, 1, data));
        CHECK(ext2fs_link(fs, dir, name, ino, EXT2_FT_REG_FILE));
    }
    CHECK(ext2fs_link(fs, EXT2_ROOT_INO, "alias", last, EXT2_FT_REG_FILE));
}

int main(int argc, char **argv)
{
    int mixed = argc == 3 && !strcmp(argv[2], "mixed");
    int linked = mixed || (argc == 3 && !strcmp(argv[2], "linked"));
    if (argc != 2 && !linked)
        return 2;
    unsigned branches = atoi(argv[1]);
    int scatter = !strcmp(argv[1], "scattered");
    int high = argc == 2 && !strcmp(argv[1], "high");
    if (!high && (scatter ? linked : (!branches || branches > MAX_BRANCHES || branches % 2)))
        return 2;
    ext2_filsys fs;
    CHECK(ext2fs_open("/tmp/live.img", EXT2_FLAG_RW | EXT2_FLAG_64BITS,
                      0, 0, unix_io_manager, &fs));
    unsigned groups = high ? 2097151 : (scatter ? 512 : branches * 32 + 16);
    if (fs->blocksize != 4096 || fs->group_desc_count != groups ||
        fs->super->s_inodes_per_group != 2048 ||
        fs->super->s_inodes_count - fs->super->s_free_inodes_count != 11)
        return 1;
    if (mixed && (branches != 2 || fs->super->s_first_meta_bg != 1 ||
                  ext2fs_blocks_count(fs->super) != 122240))
        return 1;
    if (high) {
        if (fs->super->s_first_meta_bg != 15368 ||
            ext2fs_blocks_count(fs->super) != 68719443968ULL ||
            fs->super->s_inodes_count != 4294965248U)
            return 1;
        fs->default_bitmap_type = EXT2FS_BMAP64_RBTREE;
    }
    CHECK(ext2fs_read_bitmaps(fs));
    if (high) {
        high_inodes(fs);
        CHECK(ext2fs_close(fs));
        return 0;
    }
    if (scatter) {
        scattered(fs);
        CHECK(ext2fs_close(fs));
        return 0;
    }
    ext2_ino_t ino = 12;
    ext2_ino_t leaves[MAX_BRANCHES][128];
    blk64_t next = 1;
    for (unsigned i = 0; i < branches; i++) {
        if (i == branches / 2)
            ino = mixed ? 63489 : fs->group_desc_count * 512 + 1;
        char name[16];
        ext2_ino_t branch = ino++;
        snprintf(name, sizeof(name), "b%03u", i);
        CHECK(ext2fs_mkdir(fs, EXT2_ROOT_INO, branch, name));
        for (unsigned j = 0; j < 128; j++) {
            ext2_ino_t leaf = ino++;
            leaves[i][j] = leaf;
            snprintf(name, sizeof(name), "d%03u", j);
            CHECK(ext2fs_mkdir(fs, branch, leaf, name));
            for (unsigned k = 0; k < 127; k++) {
                if (mixed) {
                    /* Scatter payload across the disk. Leave the two control
                       pairs and room for the spare pool and both maps. */
                    if (next >= 24448 && next < 24450) next = 24450;
                    if (next >= 97792 && next < 97794) next = 97794;
                    if (next >= 110000 && next < 110256) next = 110256;
                    if (next >= 112000 && next < 112064) next = 112064;
                    if (next >= 113000 && next < 113064) next = 113064;
                    if (next >= 122240) next = 1;
                }
                blk64_t block = regular(fs, ino, linked && !k ? 2 : 1, &next);
                if (mixed) next += 3;
                /* The mixed layout releases an old descriptor block whose
                   previous contents can otherwise leak into a zero file. */
                if (mixed || (linked && k % 16 == 0)) {
                    char data[4096] = {0};
                    if (k % 16 == 0)
                        snprintf(data, sizeof(data), "b%03u/d%03u/f%03u", i, j, k);
                    CHECK(io_channel_write_blk64(fs->io, block, 1, data));
                }
                snprintf(name, sizeof(name), "f%03u", k);
                CHECK(ext2fs_link(fs, leaf, name, ino, EXT2_FT_REG_FILE));
                ino++;
            }
        }
    }
    /* The other half must be renumbered at 512 IPG. Alias f000 across
       that boundary in both directions, including the reverse lookup. */
    if (linked)
        for (unsigned i = 0; i < branches; i++)
            for (unsigned j = 0; j < 128; j++) {
                unsigned peer = (i + branches / 2) % branches;
                CHECK(ext2fs_link(fs, leaves[i][j], "alias", leaves[peer][j] + 1,
                                  EXT2_FT_REG_FILE));
            }
    CHECK(ext2fs_close(fs));
    return 0;
}
