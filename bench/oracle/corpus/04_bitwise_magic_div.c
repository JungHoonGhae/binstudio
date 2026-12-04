#include <stdint.h>

#ifdef ORACLE_FREESTANDING
int _fltused = 0;
#endif

#define NOINLINE __attribute__((noinline))

NOINLINE
int32_t cmp_signed_vs_unsigned(int32_t a, uint32_t b) {
    if (a < 0) {
        return -1;
    }
    if (b < 16u) {
        return 0;
    }
    if (b > 120u) {
        return 2;
    }
    if (a >= 10 && b >= 64u) {
        return 3;
    }
    return 1;
}

NOINLINE
int32_t cmp_u64_bounds(uint64_t x, uint64_t lo, uint64_t hi) {
    if (x < lo) {
        return -1;
    }
    if (x > hi) {
        return 1;
    }
    return 0;
}

NOINLINE
int32_t magic_div_signed_3_5(int32_t a, int32_t b) {
    int32_t q = a / 3;
    int32_t r = b % 5;
    return q + r;
}

NOINLINE
int32_t magic_div_signed_7_10(int32_t a, int32_t b) {
    int32_t q = a / 7;
    int32_t r = b % 10;
    return q - r;
}

NOINLINE
uint32_t magic_div_unsigned_7_11(uint32_t a, uint32_t b) {
    uint32_t q = a / 7u;
    uint32_t r = b % 11u;
    return q + r;
}

NOINLINE
uint32_t bitops_rotate_mask(uint32_t x, uint32_t n) {
    uint32_t shift = n & 31u;
    uint32_t rot = (shift == 0u) ? x : ((x << shift) | (x >> (32u - shift)));
    uint32_t masked = (rot & 0x0ff0u) ^ ((rot >> 12u) & 0xffu);
    return masked | 1u;
}

NOINLINE
int32_t popcount_kernighan(uint64_t x) {
    int32_t count = 0;
    while (x != 0u) {
        x &= (x - 1u);
        count += 1;
    }
    return count;
}

int main(void) {
    volatile int32_t seed = 31;
    uint32_t useed = (uint32_t)seed;
    int64_t total = 0;
    total += cmp_signed_vs_unsigned(seed - 40, useed + 40u);
    total += cmp_u64_bounds((uint64_t)useed * 10u, 50u, 500u);
    total += magic_div_signed_3_5(seed + 19, seed + 23);
    total += magic_div_signed_7_10(seed * 3, seed * 2 + 1);
    total += (int64_t)magic_div_unsigned_7_11(useed + 77u, useed + 99u);
    total += (int64_t)bitops_rotate_mask(useed * 0x9e37u, useed);
    total += popcount_kernighan(((uint64_t)useed << 20) | 0x55aau);
    return total == 0 ? 1 : 0;
}
