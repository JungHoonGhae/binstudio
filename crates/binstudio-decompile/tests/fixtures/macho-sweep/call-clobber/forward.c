/* Synthetic reproducer: a 16-byte struct comes back in x0:x1 (rax:rdx), and the caller passes
 * its second half, or the whole struct, on to calls whose signature BinStudio does not know. */
#include <stdint.h>

typedef struct { int64_t lo, hi; } pair;

pair make(int64_t a);
void use(int64_t v);
void consume(pair p);

void pass_second(int64_t a) {
    pair p = make(a);
    use(p.hi);
    use(p.hi);
}

void pass_both(int64_t a) {
    pair p = make(a);
    consume(p);
    consume(p);
}

/* Passes Swift's self (x20 on arm64, r13 on x86_64), a register the C convention preserves, on
 * to the same calls. */
__attribute__((swiftcall)) void pass_self(void *self __attribute__((swift_context))) {
    use((int64_t)self);
    use((int64_t)self);
}

int main(void) { return 0; }
