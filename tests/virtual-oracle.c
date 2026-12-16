// SPDX-License-Identifier: GPL-2.0-only
// Test-only reference implementation. The handle is read-only and discarded
// with ext2fs_free. All target changes live only in library-owned memory.
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <ext2fs/ext2fs.h>

ext2_filsys oracle_open(const char *path)
{
    ext2_filsys fs = NULL;
    if (ext2fs_open(path, EXT2_FLAG_64BITS | EXT2_FLAG_SKIP_MMP, 0, 0,
                    unix_io_manager, &fs))
        return NULL;
    return fs;
}

int oracle_super(ext2_filsys fs, uint32_t group, uint32_t ipg,
                 uint32_t free_i, uint64_t free_b, uint32_t overhead, void *out)
{
    struct ext2_super_block sb = *fs->super;
    sb.s_inodes_count = ipg * fs->group_desc_count;
    sb.s_inodes_per_group = ipg;
    sb.s_free_inodes_count = free_i;
    ext2fs_free_blocks_count_set(&sb, free_b);
    sb.s_overhead_clusters = overhead;
    if (group)
        sb.s_state &= ~EXT2_VALID_FS;
    sb.s_block_group_nr = group > UINT16_MAX ? UINT16_MAX : group;
    if (ext2fs_superblock_csum_set(fs, &sb) || !ext2fs_superblock_csum_verify(fs, &sb))
        return 1;
    memcpy(out, &sb, sizeof(sb));
    return 0;
}

int oracle_inode(ext2_filsys fs, uint32_t old, uint32_t target, void *out)
{
    _Alignas(uint64_t) unsigned char record[256];
    if (EXT2_INODE_SIZE(fs->super) != sizeof(record) ||
        ext2fs_read_inode_full(fs, old, (struct ext2_inode *)record, sizeof(record)))
        return 1;
    if (old != target &&
        ext2fs_inode_csum_set(fs, target, (struct ext2_inode_large *)record))
        return 2;
    memcpy(out, record, sizeof(record));
    return 0;
}

int oracle_descriptor(ext2_filsys fs, uint32_t group, uint64_t table,
                      uint32_t ipg, char *imap, char *bmap, uint32_t free_i,
                      uint32_t free_b, uint32_t dirs, uint32_t unused, void *out)
{
    if (group >= fs->group_desc_count || EXT2_DESC_SIZE(fs->super) != 64)
        return 1;
    if (imap) {
        ext2fs_bg_flags_clear(fs, group, EXT2_BG_INODE_UNINIT);
        ext2fs_bg_flags_set(fs, group, EXT2_BG_INODE_ZEROED);
        ext2fs_inode_table_loc_set(fs, group, table);
        ext2fs_bg_free_inodes_count_set(fs, group, free_i);
        ext2fs_bg_used_dirs_count_set(fs, group, dirs);
        ext2fs_bg_itable_unused_set(fs, group, unused);
        if (ext2fs_inode_bitmap_csum_set(fs, group, imap, ipg / 8))
            return 2;
    }
    if (bmap) {
        ext2fs_bg_flags_clear(fs, group, EXT2_BG_BLOCK_UNINIT);
        ext2fs_bg_free_blocks_count_set(fs, group, free_b);
        if (ext2fs_block_bitmap_csum_set(fs, group, bmap,
                                        fs->super->s_blocks_per_group / 8))
            return 3;
    }
    ext2fs_group_desc_csum_set(fs, group);
    memcpy(out, ext2fs_group_desc(fs, fs->group_desc, group), 64);
    return 0;
}

// For target checksum routines, resolve the new number to the *source*
// record. Its generation need not match whatever formerly occupied target.
struct oracle_owner {
    struct ext2_inode inode;
    uint32_t target;
    unsigned reads;
};

static errcode_t read_owner(ext2_filsys fs, ext2_ino_t number,
                            struct ext2_inode *inode)
{
    struct oracle_owner *owner = fs->priv_data;
    if (number != owner->target)
        return -1;
    owner->reads++;
    *inode = owner->inode;
    return 0;
}

int oracle_link(ext2_filsys fs, uint32_t old, uint32_t target, int extent,
                void *block)
{
    _Alignas(uint64_t) unsigned char data[4096];
    struct oracle_owner owner = {.target = target};
    if (fs->read_inode || fs->priv_data ||
        ext2fs_read_inode(fs, old, &owner.inode))
        return 1;
    memcpy(data, block, sizeof(data));
    fs->priv_data = &owner;
    fs->read_inode = read_owner;
    int ok;
    if (extent) {
        struct ext3_extent_header *eh = (void *)data;
        ok = !ext2fs_extent_block_csum_set(fs, target, eh) &&
             ext2fs_extent_block_csum_verify(fs, target, eh);
    } else {
        struct ext2_dir_entry *de = (void *)data;
        ok = !ext2fs_dir_block_csum_set(fs, target, de) &&
             ext2fs_dir_block_csum_verify(fs, target, de);
    }
    fs->read_inode = NULL;
    fs->priv_data = NULL;
    if (!ok || !owner.reads)
        return ok ? 3 : 2;
    memcpy(block, data, sizeof(data));
    return 0;
}
