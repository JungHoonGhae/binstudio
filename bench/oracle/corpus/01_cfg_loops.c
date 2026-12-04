#include <stdbool.h>
#include <stdint.h>

#define NOINLINE __attribute__((noinline))

#ifdef ORACLE_FREESTANDING
int _fltused = 0;
#endif

NOINLINE
int32_t nested_branch_score(int32_t a, int32_t b, int32_t c) {
    int32_t score = 0;
    if (a > 10) {
        if (b < 0) {
            score = a - b;
        } else if (c == 0) {
            score = a + b + 5;
        } else {
            score = (a * 2) - c;
        }
    } else if (a == 0) {
        score = b + c;
    } else {
        score = (b > c) ? (b - a) : (c - a);
    }
    return score;
}

NOINLINE
int32_t while_collatz_steps(uint32_t n) {
    int32_t steps = 0;
    if (n == 0u) {
        return 0;
    }
    while (n != 1u && steps < 256) {
        if ((n & 1u) != 0u) {
            n = (n * 3u) + 1u;
        } else {
            n = n >> 1u;
        }
        steps += 1;
    }
    return steps;
}

NOINLINE
int32_t dowhile_digit_sum(uint32_t n) {
    uint32_t sum = 0u;
    do {
        sum += n % 10u;
        n /= 10u;
    } while (n > 0u);
    return (int32_t)sum;
}

NOINLINE
int32_t for_stride_accum(const int32_t *arr, int32_t len, int32_t step) {
    int32_t acc = 0;
    if (!arr || len <= 0 || step <= 0) {
        return -1;
    }
    for (int32_t i = 0; i < len; i += step) {
        int32_t v = arr[i];
        if (v < 0) {
            continue;
        }
        if (v > 10000) {
            break;
        }
        acc += v;
    }
    return acc;
}

NOINLINE
int32_t short_circuit_guard(int32_t a, int32_t b, int32_t c) {
    if ((a > 0 && b > 0) || c == 42) {
        return a + b + 1;
    }
    if (a < -10 && (b == 0 || c < 0)) {
        return c - 7;
    }
    return 0;
}

NOINLINE
int32_t ternary_clamp_delta(int32_t x, int32_t lo, int32_t hi) {
    int32_t clamped = (x < lo) ? lo : ((x > hi) ? hi : x);
    return clamped - lo;
}

NOINLINE
int32_t double_loop_matrix(const int32_t *mat, int32_t rows, int32_t cols) {
    int32_t total = 0;
    for (int32_t r = 0; r < rows; r++) {
        for (int32_t c = 0; c < cols; c++) {
            int32_t cell = mat[(r * cols) + c];
            total += (r == c) ? (cell * 2) : cell;
        }
    }
    return total;
}

NOINLINE
int32_t intentional_cleanup_goto(int32_t a, int32_t b, volatile int32_t *out) {
    int32_t rc = -1;
    if (!out) {
        goto cleanup;
    }
    if (a < 0) {
        rc = -2;
        goto cleanup;
    }
    if (b <= 0) {
        rc = -3;
        goto cleanup;
    }
    *out = (a * 3) + b;
    rc = 0;
cleanup:
    return rc;
}

int main(void) {
    volatile int32_t seed = 7;
    int32_t arr[8];
    for (int32_t i = 0; i < 8; i++) {
        arr[i] = (i * seed) - 3;
    }
    volatile int32_t out = 0;
    int32_t acc = 0;
    acc += nested_branch_score(seed + 5, -seed, seed + 1);
    acc += while_collatz_steps((uint32_t)(seed + 12));
    acc += dowhile_digit_sum((uint32_t)(seed * 123 + 4));
    acc += for_stride_accum(arr, 8, 1);
    acc += short_circuit_guard(seed, seed + 2, seed * 6);
    acc += ternary_clamp_delta(seed * 3, 2, 15);
    acc += double_loop_matrix(arr, 2, 4);
    acc += intentional_cleanup_goto(seed, seed + 1, &out);
    return (acc + out) == 0 ? 1 : 0;
}
