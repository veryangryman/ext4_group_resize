// SPDX-License-Identifier: GPL-2.0-only
/* Test-only read-only libext2fs channel. No file names or file descriptors
 * are resolved here. Bytes are borrowed until the synchronous scan returns. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <ext2fs/ext2fs.h>

#define PAGE_BYTES 4096
typedef const uint8_t *(*lookup_fn)(const void *, uint64_t);

struct source {
    const void *context;
    lookup_fn lookup;
    uint64_t length;
    struct struct_io_stats stats;
};

/* libext2fs passes only a name to open(). Hand off the pending source
 * once, on this thread. Further reads use the channel's own copy. */
static _Thread_local const struct source *pending;
static struct struct_io_manager manager;

static errcode_t view_open(const char *name, int flags, io_channel *out)
{
    if (!pending || strcmp(name, "egr-snapshot") || (flags & IO_FLAG_RW))
        return EXT2_ET_INVALID_ARGUMENT;
    io_channel ch = calloc(1, sizeof(*ch) + sizeof(*pending));
    if (!ch)
        return EXT2_ET_NO_MEMORY;
    ch->name = strdup(name);
    if (!ch->name) {
        free(ch);
        return EXT2_ET_NO_MEMORY;
    }
    ch->magic = EXT2_ET_MAGIC_IO_CHANNEL;
    ch->manager = &manager;
    ch->refcount = 1;
    ch->block_size = 1024;
    ch->private_data = ch + 1;
    memcpy(ch->private_data, pending, sizeof(*pending));
    ((struct source *)ch->private_data)->stats.num_fields = 2;
    pending = NULL;
    *out = ch;
    return 0;
}

static errcode_t view_close(io_channel ch)
{
    if (--ch->refcount == 0) {
        free(ch->name);
        free(ch);
    }
    return 0;
}

static errcode_t view_size(io_channel ch, int size)
{
    if (size != 1024 && size != PAGE_BYTES)
        return EXT2_ET_INVALID_ARGUMENT;
    ch->block_size = size;
    return 0;
}

static errcode_t view_read64(io_channel ch, unsigned long long block,
                             int count, void *out)
{
    struct source *src = ch->private_data;
    uint64_t size = ch->block_size;
    if (block > src->length / size)
        return EXT2_ET_SHORT_READ;
    uint64_t pos = block * size;
    /* A negative count specifies bytes, including superblock reads. */
    uint64_t left = count < 0 ? (uint64_t)-(int64_t)count : size * count;
    if (left > src->length - pos)
        return EXT2_ET_SHORT_READ;
    uint8_t *dst = out;
    while (left) {
        const uint8_t *page = src->lookup(src->context, pos / PAGE_BYTES);
        if (!page)
            return EXT2_ET_SHORT_READ;
        size_t offset = pos % PAGE_BYTES;
        size_t n = PAGE_BYTES - offset;
        if (left < n)
            n = left;
        memcpy(dst, page + offset, n);
        src->stats.bytes_read += n;
        dst += n;
        pos += n;
        left -= n;
    }
    return 0;
}

static errcode_t view_read(io_channel ch, unsigned long block, int count, void *out)
{
    return view_read64(ch, block, count, out);
}

static errcode_t view_write(io_channel ch, unsigned long block, int count,
                            const void *data)
{
    (void)ch;
    (void)block;
    (void)count;
    (void)data;
    return EXT2_ET_RO_FILSYS;
}

static errcode_t view_write64(io_channel ch, unsigned long long block, int count,
                              const void *data)
{
    (void)block;
    return view_write(ch, 0, count, data);
}

static errcode_t view_flush(io_channel ch)
{
    (void)ch;
    return 0;
}

static errcode_t view_stats(io_channel ch, io_stats *out)
{
    if (!out)
        return EXT2_ET_INVALID_ARGUMENT;
    *out = &((struct source *)ch->private_data)->stats;
    return 0;
}

static struct struct_io_manager manager = {
    .magic = EXT2_ET_MAGIC_IO_MANAGER,
    .name = "egr-snapshot",
    .open = view_open,
    .close = view_close,
    .set_blksize = view_size,
    .read_blk = view_read,
    .read_blk64 = view_read64,
    .write_blk = view_write,
    .write_blk64 = view_write64,
    .write_byte = view_write,
    .flush = view_flush,
    .get_stats = view_stats,
};

long egr_view_open(const void *context, lookup_fn lookup, uint64_t blocks,
                   uint32_t groups, uint32_t ipg, ext2_filsys *out)
{
    if (pending || !blocks || blocks > UINT64_MAX / PAGE_BYTES)
        return EXT2_ET_INVALID_ARGUMENT;
    const struct source src = {context, lookup, blocks * PAGE_BYTES, {0}};
    pending = &src;
    ext2_filsys fs = NULL;
    errcode_t err = ext2fs_open("egr-snapshot", EXT2_FLAG_64BITS | EXT2_FLAG_SKIP_MMP,
                               0, 0, &manager, &fs);
    pending = NULL;
    if (err)
        return err;
    if (fs->blocksize != PAGE_BYTES || fs->group_desc_count != groups ||
        ext2fs_blocks_count(fs->super) != blocks ||
        fs->super->s_inodes_per_group != ipg ||
        !ext2fs_superblock_csum_verify(fs, fs->super)) {
        ext2fs_free(fs);
        return EXT2_ET_INVALID_ARGUMENT;
    }
    *out = fs;
    return 0;
}
