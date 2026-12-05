/* Synthetic reproducer: imported names used by value. release_with frees its argument and
 * returns free itself, so free is both called and used as a value; err_stream reads the
 * imported variable that stderr names on macOS (__stderrp). */
#include <stdio.h>
#include <stdlib.h>

void *release_with(void *p) {
    free(p);
    return (void *)free;
}

FILE *err_stream(void) { return stderr; }

int main(void) { return 0; }
