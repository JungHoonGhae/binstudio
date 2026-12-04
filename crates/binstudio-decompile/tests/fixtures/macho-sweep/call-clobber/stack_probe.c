/* Synthetic reproducer: a frame larger than a page makes the prologue call the stack probe
 * ___chkstk_darwin, which preserves every register. The arguments are still in x0 to x2
 * (rdi, rsi, rdx) after it. */
#include <stdint.h>

void use(char *buf, int64_t a, int64_t b, int64_t c);

void big_frame(int64_t a, int64_t b, int64_t c) {
    char buf[20000];
    use(buf, a, b, c);
}

int main(void) { return 0; }
