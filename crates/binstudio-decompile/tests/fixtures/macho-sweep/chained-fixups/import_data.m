/* Synthetic reproducer: data symbols imported from a framework, used by value.
 * make_array reads the class reference of NSMutableArray (OBJC_CLASS_$_NSMutableArray),
 * greeting returns a constant string whose isa is __CFConstantStringClassReference. */
#import <Foundation/Foundation.h>

id make_array(void) { return [NSMutableArray new]; }

NSString *greeting(void) { return @"hello"; }

int main(void) { return 0; }
