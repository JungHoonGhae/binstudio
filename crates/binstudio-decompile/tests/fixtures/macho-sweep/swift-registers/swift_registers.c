/* Synthetic reproducer: values passed in the Swift ABI's callee-saved parameter registers.
 * swift_context goes in x20 (Swift's self), swift_error_result in x21, and
 * swift_async_context in x22. All three are callee-saved in the standard arm64 ABI. */
#include <stdint.h>

#define SWIFTCALL __attribute__((swiftcall))

void consume(int64_t v);

/* Reads a field of the context: x20 + 16. */
SWIFTCALL int64_t ctx_field(void *ctx __attribute__((swift_context))) {
    return ((int64_t *)ctx)[2];
}

/* Passes x20 + 16 on to an ordinary call. */
SWIFTCALL void ctx_pass(int64_t a, void *ctx __attribute__((swift_context))) {
    consume(a + ((int64_t *)ctx)[2]);
    consume((int64_t)ctx + 16);
}

/* Writes the error register x21. */
SWIFTCALL int64_t may_fail(int64_t a, void *ctx __attribute__((swift_context)),
                           void **err __attribute__((swift_error_result))) {
    if (a < 0) {
        *err = ctx;
        return 0;
    }
    return a * 3;
}

/* The async context arrives in x22. */
__attribute__((swiftasynccall)) void async_step(void *actx __attribute__((swift_async_context))) {
    consume(((int64_t *)actx)[5]);
}

int main(void) { return 0; }
