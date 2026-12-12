/* Spike only: error paths of the tools, to strace. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
int main(int argc, char **argv)
{
  const char *m = argc > 1 ? argv[1] : "";
  volatile int big = INT_MAX;
  char *p = malloc(16);
  if (strcmp(m, "oob") == 0) { volatile char c = p[20]; (void)c; }
  else if (strcmp(m, "null") == 0) { *(volatile int *)(size_t)(argc - 2) = 1; }
  else if (strcmp(m, "ubsan") == 0) { volatile int x = big + argc; (void)x; }
  else if (strcmp(m, "undef") == 0) { int u; if (p[3] == 1) puts("x"); (void)u; }
  puts("done");
  return 0;
}
