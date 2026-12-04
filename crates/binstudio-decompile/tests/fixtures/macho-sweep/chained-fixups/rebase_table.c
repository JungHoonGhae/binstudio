/* A constant pointer in __DATA_CONST,__const: the linker writes a chained-fixup rebase there. */
int answer(void) { return 42; }
const char *const greeting_ptr = "hello";
int (*const answer_ptr)(void) = answer;
