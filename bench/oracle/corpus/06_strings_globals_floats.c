#include <stddef.h>
#include <stdint.h>

#ifdef ORACLE_FREESTANDING
int _fltused = 0;
#endif

#define NOINLINE __attribute__((noinline))

static const int32_t SCALE_LUT[4] = {3, 7, 11, 19};
static volatile int32_t G_COUNTER = 10;

NOINLINE
size_t cstr_length(const char *s) {
    size_t len = 0u;
    if (!s) {
        return 0u;
    }
    while (s[len] != '\0') {
        len += 1u;
    }
    return len;
}

NOINLINE
int32_t cstr_compare(const char *a, const char *b) {
    size_t i = 0u;
    if (!a || !b) {
        return (a == b) ? 0 : (a ? 1 : -1);
    }
    while (a[i] != '\0' && a[i] == b[i]) {
        i += 1u;
    }
    return (int32_t)(uint8_t)a[i] - (int32_t)(uint8_t)b[i];
}

NOINLINE
const char *pick_status_label(int32_t code) {
    if (code == 0) {
        return "STATUS_OK";
    }
    if (code == 1) {
        return "STATUS_WARN";
    }
    if (code == 2) {
        return "STATUS_ERR";
    }
    return "STATUS_UNKNOWN";
}

NOINLINE
int32_t global_counter_step(int32_t delta) {
    uint32_t idx = (uint32_t)delta & 3u;
    int32_t factor = SCALE_LUT[idx];
    G_COUNTER = G_COUNTER + (delta * factor);
    return G_COUNTER;
}

NOINLINE
float float_fma_scale(float a, float b, float c) {
    return (a * b) + c;
}

NOINLINE
double double_clamp(double x, double lo, double hi) {
    if (x < lo) {
        return lo;
    }
    if (x > hi) {
        return hi;
    }
    return x;
}

NOINLINE
double double_dot2(double x0, double y0, double x1, double y1) {
    return (x0 * x1) + (y0 * y1);
}

NOINLINE
double int_to_double_ratio(int32_t num, int32_t den) {
    if (den == 0) {
        return 0.0;
    }
    return (double)num / (double)den;
}

int main(void) {
    volatile int32_t seed = 2;
    const char *lbl = pick_status_label(seed);
    size_t len = cstr_length(lbl);
    int32_t cmp = cstr_compare(lbl, "STATUS_OK");
    int32_t g = global_counter_step(seed);

    float f = float_fma_scale((float)seed + 0.5f, 2.5f, 1.25f);
    double d1 = double_clamp((double)seed * 1.5, 0.5, 5.0);
    double d2 = double_dot2(d1, 2.0, 3.0, 4.0);
    double d3 = int_to_double_ratio(seed + 10, seed + 1);
    return ((int32_t)len + cmp + g + (int32_t)f + (int32_t)(d2 + d3)) == 0 ? 1 : 0;
}
