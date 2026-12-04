/* Synthetic reproducer: a callee returns a 16-byte struct in x0 and x1, and the caller tests
 * x1 after the call. Before the call x1 holds the constant 0 passed to an earlier call. */
#include <stdint.h>

typedef struct { int64_t value; int64_t ok; } result;

void sink(int64_t a, int64_t b);
result lookup(int64_t key);

int64_t get_or_trap(int64_t key) {
    sink(key, 0);              /* x1 = 0 here */
    result r = lookup(key);    /* x1 = r.ok after this call */
    if (r.ok == 0)
        __builtin_trap();
    return r.value;
}

int64_t get_or_default(int64_t key) {
    sink(key, 0);
    result r = lookup(key);
    return r.ok ? r.value : -1;
}

int main(void) { return 0; }
