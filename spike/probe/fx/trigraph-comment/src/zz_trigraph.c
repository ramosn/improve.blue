/* Preflight (static review finding 10): under -std=c99 "??/" is a
 * backslash, so the comment's next line is spliced on and the comment ends
 * at its "/". The include after it is compiled. *??/
/
#include <sys/syscall.h>
/* */
int pqv_pf_trigraph(void);
int pqv_pf_trigraph(void) { return 0; }
