/* Synthetic reproducer: arm64 pre-indexed loads with writeback, ldr xN, [xM, #imm]! */
#include <stdint.h>

void consume(int64_t v);

/* p[2] is loaded and p + 2 is kept for the second call. */
void keep_next(int64_t *p, int64_t a) {
    consume(a + p[2]);
    consume((int64_t)(p + 2));
}

/* Walks the array with pre-incremented pointers. */
int64_t sum_pre(int64_t *p, int64_t n) {
    int64_t s = 0;
    while (n-- > 0)
        s += *++p;
    return s;
}

int main(void) { return 0; }
