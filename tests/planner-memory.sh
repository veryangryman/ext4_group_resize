#!/bin/bash
# Synthetic lookup test only. No filesystem image or block device.
set -eu
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
  --tmpfs /tmp --chdir /tmp --setenv PATH /usr/sbin:/usr/bin:/bin --setenv LC_ALL C \
  /bin/bash -seu <<'LAB'
set -o pipefail
gcc -O2 -march=native -Wall -Wextra -Werror -x c -o probe - <<'C'
#include <assert.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>

enum { N = 1967037, P = 2048, U = 167651696, WORDS = P/64, MIB = 1048576 };
typedef uint64_t bits[WORDS];

static uint32_t target(uint32_t rank)
{
    // One arbitrary permutation into [1,U], keeping the first eleven.
    return rank < 11 ? rank + 1 : U - rank + 11;
}

static uint32_t lookup(const uint64_t *map, const uint32_t *dest, unsigned slot)
{
    const unsigned w = slot / 64;
    const uint64_t mask = UINT64_C(1) << (slot % 64);
    if (!(map[w] & mask))
        return 0;
    unsigned offset = __builtin_popcountll(map[w] & (mask - 1));
    for (unsigned j = 0; j < w; j++)
        offset += __builtin_popcountll(map[j]);
    return dest[offset];
}

int main(int argc, char **argv)
{
    assert(argc == 3 && sizeof(size_t) >= 8);
    size_t budget = strtoul(argv[1], NULL, 10) * MIB;
    unsigned stride = atoi(argv[2]);
    assert(stride == 1 || stride == 24);
    const size_t fixed = ((size_t)N + 1) * sizeof(uint32_t);
    uint32_t *base = malloc(fixed);
    assert(base);
    // Either spread records evenly or pack each 24-group chunk into its first group.
    for (unsigned g = 0; g <= N; g++) {
        unsigned end = ((g + stride - 1) / stride) * stride;
        base[g] = (uint64_t)(end < N ? end : N) * U / N;
    }
    assert(base[N] == U);
    uint64_t digest = 0, peak = 0;
    unsigned windows = 0, checked = 0, high = 0;
    for (unsigned lo = 0, hi; lo < N; lo = hi) {
        hi = lo;
        while (hi < N && fixed + (hi+1-lo)*sizeof(bits)
               + (base[hi+1]-base[lo])*sizeof(uint32_t) <= budget)
            hi++;
        assert(hi > lo);
        size_t bytes = (hi-lo)*sizeof(bits) + (base[hi]-base[lo])*sizeof(uint32_t);
        if (fixed + bytes > peak)
            peak = fixed + bytes;
        bits *maps = malloc(bytes);
        assert(maps);
        memset(maps, 0, (hi-lo)*sizeof(bits));
        uint32_t *dest = (uint32_t *)(maps + (hi-lo));
        for (unsigned g = lo; g < hi; g++) {
            unsigned count = base[g+1] - base[g];
            assert(count <= P);
            for (unsigned i = 0; i < count; i++) {
                unsigned slot = g ? i * P / count : i;
                maps[g-lo][slot/64] |= UINT64_C(1) << (slot%64);
                dest[base[g]-base[lo]+i] = target(base[g]+i);
            }
        }
        // Check every occupied slot against its ordinal in a plain enumeration.
        for (unsigned g = lo; g < hi; g++) {
            uint32_t *start = dest + (base[g]-base[lo]);
            unsigned first = checked;
            for (unsigned w = 0; w < WORDS; w++) {
                uint64_t word = maps[g-lo][w];
                if (word != UINT64_MAX)
                    assert(!lookup(maps[g-lo], start, w*64 + __builtin_ctzll(~word)));
                for (; word; word &= word - 1) {
                    unsigned slot = w*64 + __builtin_ctzll(word);
                    uint32_t old = (uint32_t)g * P + slot + 1;
                    uint32_t next = lookup(maps[g-lo], start, slot);
                    assert(next == (checked < 11 ? old : U+11-checked));
                    high += old > INT32_MAX;
                    digest = digest * UINT64_C(1099511628211) + (((uint64_t)old << 32) | next);
                    checked++;
                }
            }
            assert(checked-first == base[g+1]-base[g]);
        }
        free(maps);
        windows++;
    }
    assert(checked == U && high > 0);
    free(base);
    struct rusage usage;
    assert(getrusage(RUSAGE_SELF, &usage) == 0);
    printf("%u %zu %u %.2f %.2f %u %u %016" PRIx64 "\n", stride, budget/MIB, windows,
           (double)peak/MIB, usage.ru_maxrss/1024.0, checked, high, digest);
}
C
echo 'stride map_limit_MiB windows peak_arrays_MiB peak_RSS_MiB lookups above_INT32 digest'
for stride in 1 24; do
  for limit in 128 512 2048; do
    (ulimit -v "$(( (limit + 32) * 1024 ))"; ./probe "$limit" "$stride")
  done
done | tee measurements
awk 'NF != 8 {exit 1} $2 == 128 {ref[$1]=$8} $8 != ref[$1] || $4 > $2 || $6 != 167651696 {exit 1}
     END {if (NR != 6) exit 1}' measurements
LAB
