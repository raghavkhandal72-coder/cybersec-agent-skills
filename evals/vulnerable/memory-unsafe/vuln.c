/* Intentionally vulnerable sample for memory-safety-audit evals. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void greet(const char *name) {
    char buf[16];
    strcpy(buf, name);          /* unbounded copy */
    printf(buf);                /* format string */
}

int main(void) {
    char input[64];
    gets(input);                /* unbounded input */
    char *p = malloc(32);
    strcpy(p, input);
    free(p);
    printf("%s\n", p);          /* use after free */
    return 0;
}
