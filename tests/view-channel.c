// SPDX-License-Identifier: GPL-2.0-only
/* Exercise the actual manager entry points without a filesystem image. */
#include <assert.h>
#include <limits.h>
#include "../native/view.c"

static const uint8_t *page(const void *context, uint64_t index)
{
    const uint8_t *data = context;
    return index < 2 ? data + PAGE_BYTES * index : NULL;
}

int main(void)
{
    uint8_t src[2 * PAGE_BYTES], dst[sizeof(src)];
    for (size_t i = 0; i < sizeof(src); ++i)
        src[i] = (uint8_t)(i % 251);
    struct source image = {src, page, sizeof(src), {0}};
    io_channel ch = NULL;
    pending = &image;
    assert(manager.open(manager.name, IO_FLAG_RW, &ch) == EXT2_ET_INVALID_ARGUMENT);
    assert(!manager.open(manager.name, 0, &ch) && !pending);
    assert(manager.set_blksize(ch, 0) == EXT2_ET_INVALID_ARGUMENT);
    assert(!manager.read_blk(ch, 1, -1024, dst));
    assert(!memcmp(dst, src + 1024, 1024));
    assert(!manager.read_blk64(ch, 3, -1025, dst));
    assert(!memcmp(dst, src + 3072, 1025));
    assert(!manager.set_blksize(ch, PAGE_BYTES));
    assert(!manager.read_blk64(ch, 0, 2, dst));
    assert(!memcmp(src, dst, sizeof(src)));
    assert(manager.read_blk64(ch, 0, INT_MIN, dst) == EXT2_ET_SHORT_READ);
    assert(manager.read_blk64(ch, ULLONG_MAX, 1, dst) == EXT2_ET_SHORT_READ);
    assert(manager.read_blk(ch, 1, -4097, dst) == EXT2_ET_SHORT_READ);
    assert(manager.write_blk(ch, 0, 1, dst) == EXT2_ET_RO_FILSYS);
    assert(manager.write_blk64(ch, 0, 1, dst) == EXT2_ET_RO_FILSYS);
    assert(manager.write_byte(ch, 0, 1, dst) == EXT2_ET_RO_FILSYS);
    io_stats stats = NULL;
    assert(!manager.get_stats(ch, &stats));
    assert(stats && stats->num_fields == 2 && stats->bytes_written == 0);
    assert(stats->bytes_read == 1024 + 1025 + sizeof(src));
    assert(!manager.close(ch));
    puts("snapshot channel: sub-block reads, crossing, bounds and read-only access OK");
    return 0;
}
