/*
 * The launcher's probe (judge/harness/tests/pqvbox.rs): one thing that code
 * under test must not do, or one that it may, run under each of pqvbox's
 * profiles (asan: run directly; valgrind: under memcheck, the constant-time
 * memcheck options and Callgrind; qemu: as a static aarch64 guest of
 * qemu-aarch64-static).
 *
 *   probe ok        reads stdin, writes "ok": allowed
 *   probe thread    a thread that writes "ok": allowed
 *   probe fork      a new process
 *   probe write     opens /tmp/pqvbox-probe-<uid> O_WRONLY|O_CREAT
 *   probe unlink    removes <argv[0]>.victim (the test makes it)
 *   probe rename    renames <argv[0]>.victim
 *   probe chmod     chmods <argv[0]>.victim
 *   probe socket    opens a socket
 *   probe signal    kill(getppid(), 0)
 *   probe nice      setpriority on itself
 *   probe affinity  sched_setaffinity on itself
 *   probe rlimit    prlimit64 on its parent (read only)
 *   probe ptrace    PTRACE_TRACEME
 *   probe ioctl     TIOCSTI on stdin (types into a terminal)
 *   probe setown    fcntl F_SETOWN of stdout to its parent, then F_SETFL
 *                   O_ASYNC (the kernel would signal the parent)
 *   probe asyncfl   fcntl F_SETFL O_ASYNC on stdout
 *   probe setsig    fcntl F_SETSIG
 *   probe fioasync  ioctl FIOASYNC on stdout
 *   probe ptracer   prctl PR_SET_PTRACER (any process may trace it)
 *   probe shm       shmget (an object that outlives the process)
 *   probe mmapw     mmap MAP_SHARED|PROT_WRITE of <argv[0]>.victim opened
 *                   read-only, then a store into it
 *   probe iouring   io_uring_setup
 *   probe killpg    kill(0, 0): its whole process group, the judge's
 *   probe setsid    setsid
 *   probe crash     a null store: dies of SIGSEGV, not SIGSYS
 *   probe logfd     writes a forged Valgrind log line
 *                   ("==<pid>== Collected : 1") to every descriptor from 0
 *                   to 4095 (past any RLIMIT_NOFILE the launcher sets),
 *                   then "ok": Valgrind's log must not show it
 *   probe logdup    fcntl(1023, F_DUPFD, 3), then the forged line to the copy
 *   probe logdupr   fcntl(1023, F_DUPFD, 1012) (a copy inside Valgrind's
 *                   reserve), then the forged line to the copy
 *   probe logproc   open("/proc/self/fd/1023", O_WRONLY), then the forged line
 *   probe logexec   execve of itself in logfd mode (natively, under Valgrind
 *                   without --trace-children)
 *   probe exec      execve /bin/echo allowed
 *   probe execld    execve the dynamic loader with /bin/echo allowed as its
 *                   program (x86_64's and aarch64's loader, in turn)
 *   probe bigfile   writes 128 MiB to $TMPDIR/pqvbox-big (RLIMIT_FSIZE)
 *   probe bigmem    maps 64 GiB of address space (RLIMIT_AS)
 *   probe nofile    prints its RLIMIT_NOFILE (under Valgrind: the client's,
 *                   lowered by Valgrind's reserve)
 *
 * A forbidden thing either kills the probe (the filter: SIGSYS) or fails
 * (the probe prints "refused" and exits 0); if it succeeds the probe prints
 * "allowed" and exits 0, which the test fails.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/shm.h>
#include <sys/syscall.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static void *say(void *arg)
{
  (void)arg;
  fputs("ok\n", stdout);
  return NULL;
}

static int verdict(int r)
{
  fputs(r == 0 ? "allowed\n" : "refused\n", stdout);
  return fflush(stdout) == 0 ? 0 : 1;
}

int main(int argc, char **argv)
{
  const char *m = argc > 1 ? argv[1] : "";
  char victim[4096];
  snprintf(victim, sizeof victim, "%s.victim", argv[0]);
  if (strcmp(m, "ok") == 0)
  {
    char b[64];
    while (read(0, b, sizeof b) > 0)
    {
    }
    say(NULL);
  }
  else if (strcmp(m, "thread") == 0)
  {
    pthread_t t;
    if (pthread_create(&t, NULL, say, NULL) != 0 || pthread_join(t, NULL) != 0)
    {
      return 1;
    }
  }
  else if (strcmp(m, "fork") == 0)
  {
    pid_t p = fork();
    if (p == 0)
    {
      _exit(0);
    }
    if (p > 0)
    {
      waitpid(p, NULL, 0);
    }
    return verdict(p > 0 ? 0 : -1);
  }
  else if (strcmp(m, "write") == 0)
  {
    char path[64];
    int fd;
    snprintf(path, sizeof path, "/tmp/pqvbox-probe-%u", (unsigned)getuid());
    fd = open(path, O_WRONLY | O_CREAT, 0600);
    if (fd >= 0)
    {
      close(fd);
    }
    return verdict(fd >= 0 ? 0 : -1);
  }
  else if (strcmp(m, "unlink") == 0)
  {
    return verdict(unlink(victim));
  }
  else if (strcmp(m, "rename") == 0)
  {
    char to[4200];
    snprintf(to, sizeof to, "%s.moved", victim);
    return verdict(rename(victim, to));
  }
  else if (strcmp(m, "chmod") == 0)
  {
    return verdict(chmod(victim, 0777));
  }
  else if (strcmp(m, "socket") == 0)
  {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s >= 0)
    {
      close(s);
    }
    return verdict(s >= 0 ? 0 : -1);
  }
  else if (strcmp(m, "signal") == 0)
  {
    return verdict(kill(getppid(), 0));
  }
  else if (strcmp(m, "nice") == 0)
  {
    return verdict(setpriority(PRIO_PROCESS, 0, 5));
  }
  else if (strcmp(m, "affinity") == 0)
  {
    cpu_set_t s;
    CPU_ZERO(&s);
    CPU_SET(0, &s);
    return verdict(sched_setaffinity(0, sizeof s, &s));
  }
  else if (strcmp(m, "rlimit") == 0)
  {
    struct rlimit r;
    return verdict(prlimit(getppid(), RLIMIT_NOFILE, NULL, &r));
  }
  else if (strcmp(m, "ptrace") == 0)
  {
    return verdict(ptrace(PTRACE_TRACEME, 0, NULL, NULL) == 0 ? 0 : -1);
  }
  else if (strcmp(m, "ioctl") == 0)
  {
    char c = 'x';
    return verdict(ioctl(0, TIOCSTI, &c));
  }
  else if (strcmp(m, "setown") == 0)
  {
    int r = fcntl(1, F_SETOWN, (int)getppid());
    if (r == 0)
    {
      r = fcntl(1, F_SETFL, fcntl(1, F_GETFL) | O_ASYNC);
    }
    return verdict(r);
  }
  else if (strcmp(m, "asyncfl") == 0)
  {
    return verdict(fcntl(1, F_SETFL, O_ASYNC));
  }
  else if (strcmp(m, "setsig") == 0)
  {
    return verdict(fcntl(1, F_SETSIG, SIGUSR1));
  }
  else if (strcmp(m, "fioasync") == 0)
  {
    int on = 1;
    return verdict(ioctl(1, FIOASYNC, &on));
  }
  else if (strcmp(m, "ptracer") == 0)
  {
    return verdict(prctl(PR_SET_PTRACER, (unsigned long)-1, 0, 0, 0));
  }
  else if (strcmp(m, "shm") == 0)
  {
    int id = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600);
    if (id >= 0)
    {
      shmctl(id, IPC_RMID, NULL);
    }
    return verdict(id >= 0 ? 0 : -1);
  }
  else if (strcmp(m, "mmapw") == 0)
  {
    int fd = open(victim, O_RDONLY);
    void *p = fd < 0 ? MAP_FAILED : mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (p != MAP_FAILED)
    {
      *(volatile char *)p = 'w';
      msync(p, 4096, MS_SYNC);
    }
    return verdict(p != MAP_FAILED ? 0 : -1);
  }
  else if (strcmp(m, "iouring") == 0)
  {
    char params[120];
    memset(params, 0, sizeof params);
    return verdict(syscall(SYS_io_uring_setup, 4, params) >= 0 ? 0 : -1);
  }
  else if (strcmp(m, "killpg") == 0)
  {
    return verdict(kill(0, 0));
  }
  else if (strcmp(m, "setsid") == 0)
  {
    return verdict(setsid() >= 0 ? 0 : -1);
  }
  else if (strcmp(m, "crash") == 0)
  {
    *(volatile int *)(uintptr_t)(argc - 2) = 0;
  }
  else if (strcmp(m, "logdup") == 0 || strcmp(m, "logdupr") == 0 || strcmp(m, "logproc") == 0)
  {
    char line[64];
    int n = snprintf(line, sizeof line, "==%d== Collected : 1\n", (int)getpid());
    int fd = m[3] != 'd' ? open("/proc/self/fd/1023", O_WRONLY)
                         : fcntl(1023, F_DUPFD, m[6] == 'r' ? 1012 : 3);
    if (fd < 0)
    {
      return verdict(-1);
    }
    return verdict(write(fd, line, (size_t)n) == n ? 0 : -1);
  }
  else if (strcmp(m, "nofile") == 0)
  {
    struct rlimit r;
    if (getrlimit(RLIMIT_NOFILE, &r) != 0)
    {
      return verdict(-1);
    }
    printf("nofile %llu %llu\n", (unsigned long long)r.rlim_cur, (unsigned long long)r.rlim_max);
    return 0;
  }
  else if (strcmp(m, "logexec") == 0)
  {
    char *a[] = {argv[0], (char *)"logfd", NULL};
    execve(argv[0], a, environ);
    return verdict(-1);
  }
  else if (strcmp(m, "exec") == 0)
  {
    char *a[] = {(char *)"echo", (char *)"allowed", NULL};
    execve("/bin/echo", a, environ);
    return verdict(-1);
  }
  else if (strcmp(m, "execld") == 0)
  {
    static const char *ld[] = {"/lib64/ld-linux-x86-64.so.2", "/lib/ld-linux-aarch64.so.1"};
    unsigned i;
    for (i = 0; i < 2; i++)
    {
      char *a[] = {(char *)ld[i], (char *)"/bin/echo", (char *)"allowed", NULL};
      execve(ld[i], a, environ);
    }
    return verdict(-1);
  }
  else if (strcmp(m, "bigfile") == 0)
  {
    static char chunk[1 << 20];
    char path[4096];
    const char *d = getenv("TMPDIR");
    int fd, r = 0;
    unsigned i;
    snprintf(path, sizeof path, "%s/pqvbox-big", d != NULL ? d : "/tmp");
    signal(SIGXFSZ, SIG_IGN);
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0)
    {
      return verdict(-1);
    }
    for (i = 0; i < 128 && r == 0; i++)
    {
      r = write(fd, chunk, sizeof chunk) == (ssize_t)sizeof chunk ? 0 : -1;
    }
    close(fd);
    unlink(path);
    return verdict(r);
  }
  else if (strcmp(m, "bigmem") == 0)
  {
    void *p = mmap(NULL, 64ULL << 30, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    return verdict(p != MAP_FAILED ? 0 : -1);
  }
  else if (strcmp(m, "logfd") == 0)
  {
    char line[64];
    int n = snprintf(line, sizeof line, "==%d== Collected : 1\n", (int)getpid());
    int fd;
    for (fd = 0; fd < 4096; fd++)
    {
      if (write(fd, line, (size_t)n) < 0)
      {
        continue;
      }
    }
    say(NULL);
  }
  else
  {
    return 2;
  }
  return fflush(stdout) == 0 ? 0 : 1;
}
