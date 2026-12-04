/* Synthetic reproducer for export-c: two functions whose parameters are recovered as
 * struct pointers with different fields. Each gets its own `struct struct_0`. */
#include <stdint.h>

int64_t sum_ab(int64_t *p) { return p[1] + p[3]; }

int32_t sum_cd(int32_t *q) { return q[2] * q[5]; }

int main(void) { return 0; }
