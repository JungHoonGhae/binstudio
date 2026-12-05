/* Synthetic reproducer: a class message send that reads the class from __objc_classrefs.
 * Built for macOS 11, the class reference stays in the writable __DATA segment, as in
 * applications built by older toolchains (for newer targets ld turns it into a GOT slot).
 * Built without selector stubs, the class is passed to objc_msgSend itself (see #81). */
#import <Foundation/Foundation.h>

id make_list(void) { return [NSMutableArray arrayWithCapacity:4]; }

int main(void) { return 0; }
