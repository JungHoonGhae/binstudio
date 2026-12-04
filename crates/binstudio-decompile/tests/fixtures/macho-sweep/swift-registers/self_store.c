/* Synthetic reproducer: a Swift-convention function stores its context register (x20 on arm64,
 * r13 on x86_64; Swift's self) into a local struct whose address it passes on, the way a Swift
 * method builds an objc_super for a call to its superclass. */
struct sup { void *recv; void *cls; };
void send_super(struct sup *);

__attribute__((swiftcall))
void call_super(void *__attribute__((swift_context)) self, void *cls) {
    struct sup s = { self, cls };
    send_super(&s);
}

int main(void) { return 0; }
