/* Synthetic reproducer: a and b stay live across the call to take(), so clang saves the
 * callee-saved d8 and d9 in the prologue, right next to the local struct whose address escapes. */
struct pair { long a, b; };
void take(struct pair *);
double scale(double);

double fp_and_buf(double a, double b, long k) {
    struct pair p = { k, k + 1 };
    take(&p);
    return scale(a) + b;
}

int main(void) { return 0; }
