/* Spike only: copy a file into a fresh memfd and exec it from there.
 * usage: memexec <file> [args...]   (argv[0] of the program is <file>) */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#ifndef MFD_EXEC
#define MFD_EXEC 0x0010U
#endif
extern char **environ;
int main(int argc, char **argv)
{
  char buf[65536], p[64];
  ssize_t n;
  int in, m, ro;
  if (argc < 2)
    return 125;
  in = open(argv[1], O_RDONLY | O_CLOEXEC);
  if (in < 0) { perror("memexec: open"); return 125; }
  m = memfd_create("pqv-runner", MFD_CLOEXEC | MFD_EXEC);
  if (m < 0 && errno == EINVAL)
    m = memfd_create("pqv-runner", MFD_CLOEXEC);
  if (m < 0) { perror("memexec: memfd_create"); return 125; }
  while ((n = read(in, buf, sizeof buf)) > 0)
    if (write(m, buf, (size_t)n) != n) { perror("memexec: write"); return 125; }
  if (n < 0) { perror("memexec: read"); return 125; }
  close(in);
  /* A writable descriptor makes exec fail (ETXTBSY): reopen read-only. */
  snprintf(p, sizeof p, "/proc/self/fd/%d", m);
  ro = open(p, O_RDONLY | O_CLOEXEC);
  if (ro < 0) { perror("memexec: reopen"); return 125; }
  close(m);
  fchmod(ro, 0500);
  fexecve(ro, argv + 1, environ);
  perror("memexec: fexecve");
  return 126;
}
