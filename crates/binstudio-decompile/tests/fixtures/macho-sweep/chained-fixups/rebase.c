/* Synthetic reproducer: loads of pointers that the dynamic loader fixes up (chained rebases).
 * Compiled apart from rebase_table.c so the loads stay in the code. */
extern const char *const greeting_ptr;
extern int (*const answer_ptr)(void);

const char *get_greeting(void) { return greeting_ptr; }

int call_answer(void) { return answer_ptr(); }

int main(void) { return 0; }
