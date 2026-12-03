#include <stdint.h>

#ifdef HEXVEIL_NO_LIBC_HEADERS
int printf(const char *fmt, ...);
void *malloc(size_t size);
void free(void *ptr);
#else
#include <stdio.h>
#include <stdlib.h>
#endif

#if defined(_MSC_VER)
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif

NOINLINE
int32_t classify_signed_unsigned(int32_t a, uint32_t b) {
    if (a < 0) {
        return -1;
    } else if (a > 10 && b > 100u) {
        return 2;
    } else if (b > 50u) {
        return 1;
    } else {
        return 0;
    }
}

NOINLINE
int32_t sum_array(const int32_t *arr, int32_t n) {
    int32_t acc = 0;
    for (int32_t i = 0; i < n; i++) {
        acc += arr[i];
    }
    return acc;
}

NOINLINE
uint32_t count_steps(uint32_t x) {
    uint32_t steps = 0;
    while (x > 1u) {
        if ((x & 1u) == 0u) {
            x = x >> 1;
        } else {
            x = x * 3u + 1u;
        }
        steps++;
    }
    return steps;
}

NOINLINE
int32_t local_array_and_call(int32_t seed) {
    int32_t buf[4];
    buf[0] = seed;
    buf[1] = seed + 1;
    buf[2] = seed + 2;
    buf[3] = seed + 3;
    int32_t total = sum_array(buf, 4);
    printf("total=%d\n", total);
    return total;
}

NOINLINE
int32_t alloc_helper(uint32_t n) {
    int32_t *p = (int32_t *)malloc((size_t)n * sizeof(int32_t));
    if (!p) {
        return -1;
    }
    for (uint32_t i = 0; i < n; i++) {
        p[i] = (int32_t)(i + 1u);
    }
    int32_t s = sum_array(p, (int32_t)n);
    free(p);
    return s;
}

int main(void) {
    int32_t c = classify_signed_unsigned(12, 200u);
    uint32_t steps = count_steps(7u);
    int32_t t = local_array_and_call(c + (int32_t)steps);
    int32_t h = alloc_helper(4u);
    printf("done=%d\n", t + h);
    return 0;
}
