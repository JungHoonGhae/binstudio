/* Synthetic reproducer: data symbols imported from a framework, used by value.
 * make_array reads the class reference of NSMutableArray (OBJC_CLASS_$_NSMutableArray),
 * greeting returns a constant string whose isa is __CFConstantStringClassReference, and
 * count_of sends a message through the __objc_stubs entry objc_msgSend$count. */
#import <Foundation/Foundation.h>

id make_array(void) { return [NSMutableArray new]; }

NSString *greeting(void) { return @"hello"; }

NSUInteger count_of(NSArray *a) { return [a count]; }

int main(void) { return 0; }
