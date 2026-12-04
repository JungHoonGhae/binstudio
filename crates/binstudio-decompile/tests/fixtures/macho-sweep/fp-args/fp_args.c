/* Synthetic reproducer: double parameters and results that pass only through d registers, to or
 * from a call whose signature the decompiler does not know (scale is an import). */
double scale(double);

double second(double a, double b) { return scale(b); }

double twice(double a) { return scale(a) * 2.0; }

/* a and b stay live across the calls, in the callee-saved d8 and d9. */
double keep_two(double a, double b) {
    double x = scale(a);
    double y = scale(b);
    return x * a + y * b;
}

/* No call: this one is decompiled right. */
double add2(double a, double b) { return a + b; }

int main(void) { return 0; }
