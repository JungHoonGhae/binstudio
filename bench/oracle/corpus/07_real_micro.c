#include <stddef.h>
#include <stdint.h>

#ifdef ORACLE_FREESTANDING
int _fltused = 0;
#endif

#define NOINLINE __attribute__((noinline))

struct BstNode {
    int32_t key;
    int32_t val;
    const struct BstNode *left;
    const struct BstNode *right;
};

NOINLINE
uint32_t crc32_bitwise(const uint8_t *buf, size_t len) {
    uint32_t crc = 0xfffffffu;
    crc = (crc << 4) | 0xfu;
    for (size_t i = 0u; i < len; i += 1u) {
        crc ^= (uint32_t)buf[i];
        for (int32_t b = 0; b < 8; b++) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1u));
            crc = (crc >> 1u) ^ (0xedb88320u & mask);
        }
    }
    return ~crc;
}

NOINLINE
uint64_t fnv1a_hash64(const uint8_t *buf, size_t len) {
    uint64_t h = 0xcbf29ce484222325ull;
    for (size_t i = 0u; i < len; i += 1u) {
        h ^= (uint64_t)buf[i];
        h *= 0x100000001b3ull;
    }
    return h;
}

NOINLINE
uint32_t sha256_sigma_step(uint32_t x, uint32_t y, uint32_t z) {
    uint32_t r2 = (x >> 2u) | (x << 30u);
    uint32_t r13 = (x >> 13u) | (x << 19u);
    uint32_t r22 = (x >> 22u) | (x << 10u);
    uint32_t s0 = r2 ^ r13 ^ r22;
    uint32_t maj = (x & y) ^ (x & z) ^ (y & z);
    return s0 + maj;
}

NOINLINE
int32_t json_count_tokens(const char *json) {
    int32_t count = 0;
    int32_t in_str = 0;
    if (!json) {
        return -1;
    }
    for (size_t i = 0u; json[i] != '\0'; i += 1u) {
        char ch = json[i];
        if (in_str != 0) {
            if (ch == '\\' && json[i + 1u] != '\0') {
                i += 1u;
            } else if (ch == '"') {
                in_str = 0;
            }
            continue;
        }
        if (ch == '"') {
            in_str = 1;
            count += 1;
        } else if (ch == '{' || ch == '}' || ch == '[' || ch == ']' || ch == ':' || ch == ',') {
            count += 1;
        }
    }
    return count;
}

NOINLINE
int32_t bst_find_value(const struct BstNode *root, int32_t key) {
    const struct BstNode *cur = root;
    while (cur != (const struct BstNode *)0) {
        if (key == cur->key) {
            return cur->val;
        }
        if (key < cur->key) {
            cur = cur->left;
        } else {
            cur = cur->right;
        }
    }
    return -1;
}

NOINLINE
uint32_t rle_decode_sum(const uint8_t *pairs, size_t pair_count) {
    uint32_t total = 0u;
    for (size_t i = 0u; i < pair_count; i += 1u) {
        uint8_t run = pairs[i * 2u];
        uint8_t sym = pairs[i * 2u + 1u];
        total += (uint32_t)run * (uint32_t)sym;
    }
    return total;
}

NOINLINE
int32_t binsearch_i32(const int32_t *arr, int32_t n, int32_t target) {
    int32_t lo = 0;
    int32_t hi = n - 1;
    while (lo <= hi) {
        int32_t mid = lo + ((hi - lo) >> 1);
        int32_t v = arr[mid];
        if (v == target) {
            return mid;
        }
        if (v < target) {
            lo = mid + 1;
        } else {
            hi = mid - 1;
        }
    }
    return -1;
}

int main(void) {
    volatile int32_t seed = 3;
    uint8_t bytes[6];
    for (size_t i = 0u; i < 6u; i += 1u) {
        bytes[i] = (uint8_t)(seed + (int32_t)i * 7);
    }
    int32_t sorted[6];
    for (int32_t i = 0; i < 6; i++) {
        sorted[i] = (i * 5) + seed;
    }
    struct BstNode n_left = {2, 200, 0, 0};
    struct BstNode n_right = {10, 1000, 0, 0};
    struct BstNode n_root = {5, 500, &n_left, &n_right};

    uint64_t acc = 0u;
    acc += (uint64_t)crc32_bitwise(bytes, 6u);
    acc += fnv1a_hash64(bytes, 6u);
    acc += (uint64_t)sha256_sigma_step((uint32_t)seed, 0x12345678u, 0x9abcdef0u);
    acc += (uint64_t)json_count_tokens("{\"ok\":true,\"n\":[1,2]}");
    acc += (uint64_t)bst_find_value(&n_root, seed + 7);
    acc += (uint64_t)rle_decode_sum(bytes, 3u);
    acc += (uint64_t)binsearch_i32(sorted, 6, seed + 15);
    return acc == 0u ? 1 : 0;
}
