// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/statvfs.h>
#include <linux/fs.h>
#include <ext2fs/ext2fs.h>

long egr_peak_rss_kib(int children)
{
    struct rusage usage;
    if (getrusage(children ? RUSAGE_CHILDREN : RUSAGE_SELF, &usage))
        return -1;
    return usage.ru_maxrss;
}

int egr_device_geometry(int fd, uint64_t *bytes, uint64_t *seq, int *sector)
{
    if (ioctl(fd, BLKGETSIZE64, bytes) || ioctl(fd, BLKGETDISKSEQ, seq)
        || ioctl(fd, BLKSSZGET, sector))
        return -1;
    return 0;
}

int egr_index_dir(const char *path)
{
    return open(path, O_DIRECTORY | O_PATH | O_CLOEXEC);
}

int egr_available_bytes(int fd, uint64_t *bytes)
{
    struct statvfs info;
    if (fstatvfs(fd, &info))
        return -1;
    return __builtin_mul_overflow(info.f_bavail, info.f_frsize, bytes) ? -1 : 0;
}

int egr_tmpfile(int dirfd)
{
    return openat(dirfd, ".", O_RDWR | O_TMPFILE | O_EXCL | O_CLOEXEC, 0600);
}

/* Only this translation unit knows the libext2fs structures. */
struct group_info {
    uint64_t block_map, inode_map, table;
    uint32_t free_inodes, free_blocks, flags, unused, directories, prefix;
    uint32_t has_super, reserved_gdt;
};

long egr_open(int fd, uint64_t blocks, uint32_t groups, uint32_t ipg,
              ext2_filsys *out)
{
    char path[64];
    ext2_filsys fs = NULL;

    /* Refer to the live read-only file, never resolve the supplied path twice. */
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    errcode_t err = ext2fs_open(path, EXT2_FLAG_64BITS | EXT2_FLAG_SKIP_MMP,
                               0, 0, unix_io_manager, &fs);
    if (err)
        return err;
    if (fs->blocksize != 4096 || fs->group_desc_count != groups ||
        ext2fs_blocks_count(fs->super) != blocks ||
        fs->super->s_inodes_per_group != ipg ||
        !ext2fs_superblock_csum_verify(fs, fs->super)) {
        ext2fs_free(fs);
        return -1;
    }
    *out = fs;
    return 0;
}

void egr_free(ext2_filsys fs)
{
    ext2fs_free(fs);
}

int egr_read_stats(ext2_filsys fs, uint64_t *bytes)
{
    io_stats stats = NULL;
    if (!fs->io->manager->get_stats ||
        fs->io->manager->get_stats(fs->io, &stats) || !stats)
        return -1;
    *bytes = stats->bytes_read;
    return 0;
}

long egr_group(ext2_filsys fs, uint32_t g, struct group_info *v)
{
    if (g >= fs->group_desc_count || !ext2fs_group_desc_csum_verify(fs, g))
        return -1;
    v->block_map = ext2fs_block_bitmap_loc(fs, g);
    v->inode_map = ext2fs_inode_bitmap_loc(fs, g);
    v->table = ext2fs_inode_table_loc(fs, g);
    v->free_inodes = ext2fs_bg_free_inodes_count(fs, g);
    v->free_blocks = ext2fs_bg_free_blocks_count(fs, g);
    v->flags = ext2fs_bg_flags(fs, g);
    v->unused = ext2fs_bg_itable_unused(fs, g);
    v->directories = ext2fs_bg_used_dirs_count(fs, g);
    v->has_super = ext2fs_bg_has_super(fs, g) != 0;
    v->reserved_gdt = v->has_super ? fs->super->s_reserved_gdt_blocks : 0;
    return ext2fs_super_and_bgd_loc2(fs, g, NULL, NULL, NULL, &v->prefix);
}

/* Deliberately skip raw BLOCK_UNINIT bytes, even if they look plausible. */
int egr_block_bitmap(ext2_filsys fs, uint32_t g, unsigned char *dest)
{
    if (g >= fs->group_desc_count || fs->super->s_blocks_per_group > 32768)
        return -1;
    if (ext2fs_bg_flags_test(fs, g, EXT2_BG_BLOCK_UNINIT))
        return 0;
    blk64_t block = ext2fs_block_bitmap_loc(fs, g);
    if (block >= ext2fs_blocks_count(fs->super) ||
        io_channel_read_blk64(fs->io, block, 1, dest))
        return -1;
    if (!ext2fs_block_bitmap_csum_verify(fs, g, (char *)dest,
                                       fs->super->s_blocks_per_group / 8))
        return -2;
    return 1;
}

struct inode_info {
    uint64_t size, sectors, xattr;
    uint32_t mode, flags, links, fast_symlink, dind;
};

long egr_details(ext2_filsys fs, uint32_t ino, struct inode_info *v)
{
    struct ext2_inode i;
    errcode_t err = ext2fs_read_inode(fs, ino, &i);
    if (err)
        return err;
    v->size = EXT2_I_SIZE(&i);
    v->sectors = ext2fs_get_stat_i_blocks(fs, &i);
    v->xattr = ext2fs_file_acl_block(fs, &i);
    v->mode = i.i_mode;
    v->flags = i.i_flags;
    v->links = i.i_links_count;
    v->fast_symlink = ext2fs_is_fast_symlink(&i) != 0;
    v->dind = 0;
    if (ino == EXT2_RESIZE_INO) {
        for (int k = 0; k < EXT2_N_BLOCKS; k++)
            if (k != EXT2_DIND_BLOCK && i.i_block[k])
                return -1;
        v->dind = i.i_block[EXT2_DIND_BLOCK];
    }
    return 0;
}

long egr_xattr(ext2_filsys fs, uint32_t ino, uint64_t block, uint32_t *refs)
{
    _Alignas(uint64_t) unsigned char data[4096];
    if (!block || block >= ext2fs_blocks_count(fs->super))
        return -1;
    errcode_t err = ext2fs_read_ext_attr3(fs, block, data, ino);
    if (err)
        return err;
    struct ext2_ext_attr_header h;
    memcpy(&h, data, sizeof(h));
    if (h.h_magic != EXT2_EXT_ATTR_MAGIC || h.h_blocks != 1 ||
        !h.h_refcount || h.h_refcount > EXT2_EXT_ATTR_REFCOUNT_MAX)
        return -1;
    *refs = h.h_refcount;
    return 0;
}

long egr_pointers(ext2_filsys fs, uint64_t block, uint32_t *out)
{
    if (!block || block >= ext2fs_blocks_count(fs->super))
        return -1;
    return io_channel_read_blk64(fs->io, block, 1, out);
}

long egr_directory(ext2_filsys fs, uint32_t ino, uint64_t block,
                   unsigned char *dest)
{
    _Alignas(uint64_t) unsigned char data[4096];
    if (!block || block >= ext2fs_blocks_count(fs->super))
        return -1;
    errcode_t err = ext2fs_read_dir_block4(fs, block, data, 0, ino);
    if (err)
        return err;
    memcpy(dest, data, sizeof(data));
    return 0;
}

long egr_extent_open(ext2_filsys fs, uint32_t ino, ext2_extent_handle_t *out)
{
    return ext2fs_extent_open(fs, ino, out);
}

/* Return index blocks on descent only, without expanding data into blocks. */
long egr_extent_next(ext2_extent_handle_t handle, uint64_t *physical,
                     uint64_t *logical, uint32_t *len, uint32_t *flags)
{
    struct ext2fs_extent e;
    do {
        errcode_t err = ext2fs_extent_get(handle, EXT2_EXTENT_NEXT, &e);
        if (err == EXT2_ET_EXTENT_NO_NEXT)
            return -1;
        if (err)
            return err;
    } while (e.e_flags & EXT2_EXTENT_FLAGS_SECOND_VISIT);
    *physical = e.e_pblk;
    *logical = e.e_lblk;
    *len = e.e_len;
    *flags = e.e_flags;
    return 0;
}

void egr_extent_free(ext2_extent_handle_t handle)
{
    ext2fs_extent_free(handle);
}

/* 0 = INODE_UNINIT (do not interpret raw bytes), 1 = verified. */
int egr_bitmap(ext2_filsys fs, uint32_t g, unsigned char *dest)
{
    if (g >= fs->group_desc_count || fs->super->s_inodes_per_group > 32768)
        return -1;
    if (ext2fs_bg_flags_test(fs, g, EXT2_BG_INODE_UNINIT))
        return 0;
    blk64_t block = ext2fs_inode_bitmap_loc(fs, g);
    if (io_channel_read_blk64(fs->io, block, 1, dest))
        return -1;
    if (!ext2fs_inode_bitmap_csum_verify(fs, g, (char *)dest,
                                       fs->super->s_inodes_per_group / 8))
        return -2;
    return 1;
}

long egr_inode(ext2_filsys fs, uint32_t ino, uint64_t *size, uint32_t *mode,
               uint32_t *blocks)
{
    struct ext2_inode inode;
    errcode_t err = ext2fs_read_inode(fs, ino, &inode);
    if (!err) {
        *size = EXT2_I_SIZE(&inode);
        *mode = inode.i_mode;
        *blocks = inode.i_blocks;
    }
    return err;
}

long egr_read_mapped(ext2_filsys fs, uint32_t ino, uint64_t index,
                     uint64_t *physical, unsigned char *dest)
{
    blk64_t block = 0;
    int flags = 0;
    errcode_t err = ext2fs_bmap2(fs, ino, NULL, NULL, 0, index, &flags, &block);
    if (err)
        return err;
    if (!block || block >= ext2fs_blocks_count(fs->super) || flags)
        return -1;
    /* The library may interpret the orphan tail as an aligned C struct. */
    _Alignas(uint64_t) char data[4096];
    err = io_channel_read_blk64(fs->io, block, 1, data);
    if (err)
        return err;
    if (ino != EXT2_JOURNAL_INO &&
        !ext2fs_orphan_file_block_csum_verify(fs, ino, block, data))
        return -2;
    memcpy(dest, data, sizeof(data));
    *physical = block;
    return 0;
}
