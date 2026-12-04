/* Synthetic reproducer: a struct larger than 16 bytes is returned through memory. On arm64 the
 * caller passes the result address in x8 (the indirect result register), on x86_64 in rdi. */
#include <stdint.h>

typedef struct { int64_t a, b, c; } triple;

triple make_triple(int64_t x) {
    triple t = { x, x * 2, x * 3 };
    return t;
}

int main(void) { return 0; }
