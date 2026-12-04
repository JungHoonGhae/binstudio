#include <stdint.h>

#ifdef ORACLE_FREESTANDING
int _fltused = 0;
#else
#include <stdlib.h>
#endif

#define NOINLINE __attribute__((noinline))
#define NORETURN __attribute__((noreturn))

static volatile int32_t g_sw_fatal_code = 0;

NOINLINE NORETURN
void sw_abort_helper(int32_t code) {
    g_sw_fatal_code = code;
#ifdef ORACLE_FREESTANDING
    __builtin_trap();
#else
    if (g_sw_fatal_code == 0) {
        abort();
    }
    abort();
#endif
}

NOINLINE
int32_t sw_dense_10(int32_t op, int32_t a, int32_t b) {
    switch (op) {
        case 0: return a + b;
        case 1: return a - b;
        case 2: return a * 3 + b;
        case 3: return (a ^ b) + 17;
        case 4: return (a << 2) - b;
        case 5: return (a >> 1) + (b * 5);
        case 6: return (a & 0xff) + b;
        case 7: return (a | 0x33) - b;
        case 8: return (a + 19) * 2;
        case 9: return (b * 7) - a;
        default: return -1;
    }
}

NOINLINE
int32_t sw_dense_14_side(int32_t op, int32_t x, volatile int32_t *sink) {
    switch (op) {
        case 0: *sink += 1; return x + 11;
        case 1: *sink ^= x; return x * 3 + 23;
        case 2: *sink -= 2; return (x >> 1) + 37;
        case 3: *sink += x * 5; return (x << 2) ^ 13;
        case 4: *sink |= 7; return (x - 9) * 3;
        case 5: *sink &= 0xff; return (x ^ 0x55) + 41;
        case 6: *sink += 11; return (x * 7) - 19;
        case 7: *sink ^= 0x33; return (x + 19) << 1;
        case 8: *sink -= x; return (x & 0x7f) + 29;
        case 9: *sink += 23; return (x * 11) + 53;
        case 10: *sink += 31; return (x * 13) - 7;
        case 11: *sink ^= 0x77; return (x + 3) * 5;
        case 12: *sink -= 17; return (x ^ 0x19) + 61;
        case 13: *sink += 43; return (x << 1) + 97;
        default: return -99;
    }
}

NOINLINE
int32_t sw_offset_100(int32_t code, int32_t x) {
    switch (code) {
        case 100: return x + 100;
        case 101: return x + 201;
        case 102: return x * 2 + 3;
        case 103: return x - 17;
        case 104: return (x ^ 0x1f) + 5;
        case 105: return x * 3 - 8;
        case 106: return (x >> 2) + 12;
        case 107: return (x << 1) + 44;
        case 108: return x + 808;
        case 109: return x * 5 + 1;
        case 110: return x - 110;
        case 111: return x + 999;
        default: return 0;
    }
}

NOINLINE
int32_t sw_sparse_tree(int32_t key, int32_t val) {
    switch (key) {
        case 2: return val + 20;
        case 7: return val * 2 + 7;
        case 15: return val - 15;
        case 23: return (val ^ 23) + 1;
        case 42: return val * 3 + 42;
        case 64: return (val >> 1) + 64;
        case 99: return val + 99;
        case 128: return val * 5;
        default: return -7;
    }
}

NOINLINE
int32_t sw_fallthrough_mix(int32_t cmd, int32_t acc) {
    int32_t res = acc;
    switch (cmd) {
        case 0:
            res += 10;
            /* fallthrough */
        case 1:
            res += 20;
            break;
        case 2:
        case 3:
            res *= 3;
            break;
        case 4:
            res -= 5;
            break;
        default:
            res ^= 0x55;
            break;
    }
    return res;
}

NOINLINE
int32_t sw_noreturn_default(int32_t kind, int32_t val) {
    switch (kind) {
        case 0: return val + 1;
        case 1: return val + 2;
        case 2: return val + 4;
        default:
            sw_abort_helper(kind);
    }
}

int main(void) {
    volatile int32_t seed = 5;
    volatile int32_t sink = seed;
    int32_t total = 0;
    total += sw_dense_10(seed, seed + 2, seed + 9);
    total += sw_dense_14_side(seed + 1, seed + 4, &sink);
    total += sw_offset_100(seed + 98, seed + 3);
    total += sw_sparse_tree(seed == 5 ? 42 : 7, seed + 10);
    total += sw_fallthrough_mix(seed - 5, seed + 8);
    total += sw_noreturn_default(seed & 1, seed + 6);
    return (total + sink) == 0 ? 1 : 0;
}
