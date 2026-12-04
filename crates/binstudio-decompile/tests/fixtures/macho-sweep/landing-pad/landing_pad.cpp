// Synthetic reproducer: a catch block, reached only by unwinding through its landing pad.
#include <cstdint>

extern "C" int64_t may_throw(int64_t x);
extern "C" void log_error(int64_t code);

extern "C" int64_t guarded(int64_t x) {
    try {
        return may_throw(x) + 1;
    } catch (int e) {
        log_error(e);
        return -e;
    }
}

int main() { return 0; }
