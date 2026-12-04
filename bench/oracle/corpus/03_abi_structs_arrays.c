#include <stdint.h>

#ifdef ORACLE_FREESTANDING
int _fltused = 0;
#endif

#define NOINLINE __attribute__((noinline))

struct Record {
    int32_t tag;
    uint32_t flags;
    int64_t total;
    uint64_t stamp;
};

struct ListNode {
    int32_t value;
    int32_t weight;
    const struct ListNode *next;
};

NOINLINE
int32_t abi_zero_arg(void) {
    return 0x13572468;
}

NOINLINE
int32_t abi_one_arg(int32_t x) {
    return (x * 5) + 11;
}

NOINLINE
int64_t abi_four_args(int32_t a, int64_t b, uint32_t c, int32_t d) {
    return (int64_t)a + (b * 2) + (int64_t)(c + 3u) - (int64_t)d;
}

NOINLINE
int64_t abi_six_args(int32_t a, int32_t b, int32_t c, int32_t d, int64_t e, int64_t f) {
    int64_t low = (int64_t)a + (int64_t)b - (int64_t)c + (int64_t)d;
    return low + (e * 3) + (f >> 1);
}

NOINLINE
int32_t array_1d_weighted_sum(const int32_t *arr, int32_t n) {
    int32_t acc = 0;
    for (int32_t i = 0; i < n; i++) {
        acc += arr[i] * (i + 1);
    }
    return acc;
}

NOINLINE
int32_t array_2d_lookup(const int32_t *grid, int32_t cols, int32_t r, int32_t c) {
    if (!grid || cols <= 0 || r < 0 || c < 0) {
        return 0;
    }
    return grid[(r * cols) + c];
}

NOINLINE
int64_t struct_pair_update(struct Record *rec, int32_t delta, int64_t scale) {
    if (!rec) {
        return -1;
    }
    rec->tag += delta;
    rec->flags |= 0x80u;
    rec->total += (int64_t)rec->tag * scale;
    rec->stamp += 1u;
    return rec->total;
}

NOINLINE
int32_t linked_list_sum(const struct ListNode *head) {
    int32_t sum = 0;
    const struct ListNode *cur = head;
    while (cur != (const struct ListNode *)0) {
        sum += cur->value * cur->weight;
        cur = cur->next;
    }
    return sum;
}

int main(void) {
    volatile int32_t seed = 4;
    int32_t nums[6];
    for (int32_t i = 0; i < 6; i++) {
        nums[i] = seed + i * 3;
    }
    struct Record rec = {seed, 1u, 100, 999u};
    struct ListNode n2 = {seed + 9, 2, 0};
    struct ListNode n1 = {seed + 3, 3, &n2};

    int64_t total = 0;
    total += (int64_t)abi_zero_arg();
    total += (int64_t)abi_one_arg(seed);
    total += abi_four_args(seed, (int64_t)seed * 10, (uint32_t)(seed + 7), seed - 1);
    total += abi_six_args(seed, seed + 1, seed + 2, seed + 3, (int64_t)seed * 8, (int64_t)seed * 16);
    total += (int64_t)array_1d_weighted_sum(nums, 6);
    total += (int64_t)array_2d_lookup(nums, 3, 1, 2);
    total += struct_pair_update(&rec, seed, 4);
    total += (int64_t)linked_list_sum(&n1);
    return total == 0 ? 1 : 0;
}
