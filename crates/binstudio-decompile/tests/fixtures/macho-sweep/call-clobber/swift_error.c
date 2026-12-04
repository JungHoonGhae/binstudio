/* Synthetic reproducer: a Swift-style throwing call. The callee reports an error in x21
 * (swift_error_result); the caller zeroes x21 before the call and tests it after. */
#include <stdint.h>

#define SWIFTCALL __attribute__((swiftcall))

SWIFTCALL int64_t parse(int64_t a, void *ctx __attribute__((swift_context)),
                        void **err __attribute__((swift_error_result)));

SWIFTCALL int64_t parse_or_minus_one(int64_t a, void *ctx __attribute__((swift_context))) {
    void *err = 0;
    int64_t r = parse(a, ctx, &err);
    if (err)
        return -1;
    return r;
}

int main(void) { return 0; }
