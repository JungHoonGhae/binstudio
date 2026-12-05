/* Synthesized reproducer for #86: a double zeroed with xorpd on one path and
 * computed on another, then stored through two pointers. */
void store_twice(double *p, double *q, int kind, double a, double b) {
    double v;
    if (kind)
        v = a - b;
    else
        v = 0.0;
    *p = v;
    *q = v;
}
