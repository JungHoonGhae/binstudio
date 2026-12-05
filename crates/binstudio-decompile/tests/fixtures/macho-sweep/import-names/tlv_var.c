/* Synthetic reproducer for #58 follow-up: a Mach-O TLV descriptor in writable `__thread_vars`
 * binds its thunk word to `_tlv_bootstrap`, so referencing the descriptor by address prints
 * `_tlv_bootstrap` and requires an `extern` declaration. */
static _Thread_local int tls_counter;

int bump_tls(int delta) {
    tls_counter += delta;
    return tls_counter;
}

int main(void) { return bump_tls(1); }
