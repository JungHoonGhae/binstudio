/* Synthetic reproducer: calls to arm64 Objective-C selector stubs (objc_msgSend$<selector>),
 * covering a plain call with result used, tail calls with 1 and 2 arguments, and a 1-char
 * selector name (#81). */
#import <Foundation/Foundation.h>

@interface TinySel : NSObject
- (int)x;
@end

@implementation TinySel
- (int)x { return 7; }
@end

NSUInteger count_plus_one(NSArray *a) { return [a count] + 1; }

id make_list(void) { return [NSMutableArray arrayWithCapacity:4]; }

id object_at(NSArray *a, NSUInteger i) { return [a objectAtIndex:i]; }

void set_kv(NSMutableDictionary *d, id v, id k) { [d setObject:v forKey:k]; }

int call_one_char(TinySel *t) { return [t x] + 1; }

int main(void) { return 0; }
