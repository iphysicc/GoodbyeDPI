#include <stdio.h>
static int checks, failures;
#define CHECK(cond) do { \
    checks++; \
    if (!(cond)) { failures++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } \
} while (0)
#define DONE(name) (printf("%s: %d checks, %d failed\n", name, checks, failures), failures != 0)
