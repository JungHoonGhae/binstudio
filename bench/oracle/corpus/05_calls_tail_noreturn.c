#include <stdint.h>

#ifdef ORACLE_FREESTANDING
int _fltused = 0;
#else
#include <stdlib.h>
#endif

#define NOINLINE __attribute__((noinline))
#define NORETURN __attribute__((noreturn))

NOINLINE
int32_t leaf_mul_add(int32_t a, int32_t b, int32_t c) {
    return (a * b) + c;
}

NOINLINE
int32_t chain_call_mid(int32_t x, int32_t y) {
    int32_t first = leaf_mul_add(x + 1, y + 2, 3);
    int32_t second = leaf_mul_add(first, x, -y);
    return second ^ 0x15;
}

NOINLINE
int32_t tail_sibling_dispatch(int32_t sel, int32_t a, int32_t b) {
    if ((sel & 1) == 0) {
        return leaf_mul_add(a, b, 99);
    }
    return chain_call_mid(a + 2, b - 3);
}

NOINLINE
void void_store_out(volatile int32_t *dst, int32_t x, int32_t y) {
    if (dst) {
        *dst = (x << 1) + y;
    }
}

NOINLINE
int32_t fib_rec(int32_t n) {
    if (n <= 1) {
        return n;
    }
    return fib_rec(n - 1) + fib_rec(n - 2);
}

NOINLINE int32_t odd_step(uint32_t n);

NOINLINE
int32_t even_step(uint32_t n) {
    if (n == 0u) {
        return 1;
    }
    return odd_step(n - 1u);
}

NOINLINE
int32_t odd_step(uint32_t n) {
    if (n == 0u) {
        return 0;
    }
    return even_step(n - 1u);
}

static volatile int32_t g_fatal_code = 0;

NOINLINE NORETURN
void oracle_fatal(int32_t code) {
    g_fatal_code = code;
#ifdef ORACLE_FREESTANDING
    __builtin_trap();
#else
    abort();
#endif
}

NOINLINE
int32_t guard_positive_or_die(int32_t x, volatile int32_t *out) {
    if (x <= 0) {
        oracle_fatal(x);
    }
    *out = x * 4;
    return *out + 1;
}

int main(void) {
    volatile int32_t seed = 6;
    volatile int32_t slot = 0;
    int32_t sum = 0;
    sum += leaf_mul_add(seed, seed + 1, seed + 2);
    sum += chain_call_mid(seed, seed + 3);
    sum += tail_sibling_dispatch(seed, seed + 4, seed + 5);
    void_store_out(&slot, seed, seed + 7);
    sum += fib_rec(seed);
    sum += even_step((uint32_t)seed);
    sum += guard_positive_or_die(seed, &slot);
    return (sum + slot) == 0 ? 1 : 0;
}
