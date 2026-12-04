/* Synthetic reproducer: a function whose symbol is a Swift mangled name (set with an asm label),
 * as in any Swift binary that keeps its symbols. */
#include <stdint.h>

__attribute__((noinline)) int64_t twice(int64_t x) __asm__("_$s4demo5twiceyS2iF");
int64_t twice(int64_t x) { return x * 2; }

int64_t call_twice(int64_t x) { return twice(x) + 1; }

int main(void) { return 0; }
