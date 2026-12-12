/*
 * pqvbox: the judge's launcher. Every run of tree code that is not inside
 * the runner's own sandboxed child (judge/c/runner.c) goes through it: the
 * emulated aarch64 run, the Valgrind runs (memcheck, the constant-time
 * check, Callgrind) and the sanitizer build's check. Judge code, never
 * linked with a tree. Linux x86_64 and aarch64.
 *
 *   pqvbox qemu <guest> [args...]              < cases  (x86_64 hosts)
 *       /usr/bin/qemu-aarch64-static <guest> args
 *   pqvbox valgrind <scratch> [options...] <program> [args...]  < cases
 *       /usr/bin/valgrind --log-fd=3 --vgdb=no options program args
 *   pqvbox asan <program> [args...]            < cases
 *       program args (the sanitizer build's runner)
 *
 * In every profile, in order: PR_SET_NO_NEW_PRIVS; the descriptors set up
 * (0, 1 and 2 kept; valgrind: the judge's stderr moved to fd 3, Valgrind's
 * log, and /dev/null put on fd 2 for the client; every other descriptor
 * closed); hard core-file limit 0 and RLIMIT_NOFILE 1024; Landlock (valgrind:
 * required; elsewhere when the kernel has it); the profile's seccomp filter
 * (architecture checked, x32 refused, default: kill the process); execve of
 * the tool with a fixed environment (empty; valgrind: TMPDIR=<scratch>).
 * The filter and Landlock are inherited across that execve and any later
 * one, and by every thread.
 *
 * What no profile allows (the filter kills the process, unless said):
 * creating a process (clone only with CLONE_VM|CLONE_THREAD|CLONE_SIGHAND;
 * clone3 answered ENOSYS, so libc falls back to clone; fork and vfork
 * killed), signalling or tracing another process (kill, tgkill only to the
 * launcher's own pid, which execve keeps; ptrace, process_vm_*, pidfd_*
 * killed), sockets, changing the scheduling or priority of any process
 * (sched_set*, setpriority, ioprio_set), changing another process's resource
 * limits (prlimit64 only on pid 0 or its own), and creating, writing,
 * renaming, removing or chmod-ing files: qemu and asan kill any open with a
 * write, create, truncate, append or tmpfile flag, and allow none of creat,
 * mknod, mkdir, rename, unlink, link, symlink, chmod, chown, truncate,
 * utimes or xattr writes. Valgrind must create, write and remove one
 * temporary file of its own (the client's fake /proc/self/cmdline, in
 * TMPDIR) and open its Callgrind output for writing: its filter lets open
 * and openat through, unlink too, and Landlock refuses every file write,
 * creation, removal, rename and truncation (EACCES) except creating, writing,
 * truncating and removing regular files beneath <scratch> (a fresh directory
 * the judge made for this run, never reads, and deletes afterwards) and
 * writing /dev/null. Writes: qemu only to fds 1 and 2; asan and valgrind
 * to any descriptor they hold (fds 0-2, valgrind's log, pipes they make,
 * valgrind's files beneath <scratch>). A process the filter kills dies of
 * SIGSYS.
 *
 * Exit status: the tool's, or PQVBOX_FAILED (125) when the launcher itself
 * fails before the exec (the judge's failure, not the candidate's: the
 * judge also requires the runner's "ready" line before it blames a tree).
 *
 * The allowlists were taken with `strace -f` of the honest runs on GitHub's
 * ubuntu-24.04 runners, x86_64 and aarch64 (FIX3-NOTES.md).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <termios.h>
#include <unistd.h>

#define PQVBOX_FAILED 125
#define QEMU "/usr/bin/qemu-aarch64-static"
#define VALGRIND "/usr/bin/valgrind"
#define LOG_FD 3

#if defined(__x86_64__)
#define ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define ARCH AUDIT_ARCH_AARCH64
#else
#error "pqvbox knows x86_64 and aarch64"
#endif
#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif
#ifndef __O_TMPFILE
#define __O_TMPFILE 020000000
#endif
/* An open that could create, truncate or write a file. */
#define WRITE_FLAGS (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND | __O_TMPFILE)
/* The flags every thread carries. */
#define THREAD_FLAGS (CLONE_VM | CLONE_THREAD | CLONE_SIGHAND)

static void fail(const char *what)
{
  if (errno != 0)
  {
    fprintf(stderr, "pqvbox: %s: %s\n", what, strerror(errno));
  }
  else
  {
    fprintf(stderr, "pqvbox: %s\n", what);
  }
  _exit(PQVBOX_FAILED);
}

/* ---------------------------------------------------------------- the filter */

static struct sock_filter prog[512];
static unsigned np;

static void emit(struct sock_filter f)
{
  if (np >= sizeof prog / sizeof prog[0])
  {
    errno = 0;
    fail("the filter is too long");
  }
  prog[np++] = f;
}

#define ARG_LO(i) (offsetof(struct seccomp_data, args) + 8 * (i))
#define ARG_HI(i) (offsetof(struct seccomp_data, args) + 8 * (i) + 4)
static void load(unsigned off)
{
  emit((struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, off));
}
static void ret(unsigned v)
{
  emit((struct sock_filter)BPF_STMT(BPF_RET | BPF_K, v));
}
static void jeq(unsigned k, unsigned char t, unsigned char f)
{
  emit((struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, k, t, f));
}
/* nr == n: fall through into the block of `len` instructions after this
 * one; else skip it. The filter's nr is reloaded at the end of every block
 * that loads an argument. */
static void if_nr(long n, unsigned len)
{
  jeq((unsigned)n, 0, (unsigned char)len);
}
#define NR offsetof(struct seccomp_data, nr)

static void allow(long n)
{
  if_nr(n, 1);
  ret(SECCOMP_RET_ALLOW);
}

static void answer(long n, int err)
{
  if_nr(n, 1);
  ret(SECCOMP_RET_ERRNO | (unsigned)err);
}

/* n allowed when the low word of argument `arg` is one of `v` (k values):
 * else killed. */
static void allow_arg_in(long n, unsigned arg, const unsigned *v, unsigned k)
{
  unsigned j;
  if_nr(n, k + 3);
  load(ARG_LO(arg));
  for (j = 0; j < k; j++)
  {
    jeq(v[j], (unsigned char)(k - j), 0);
  }
  ret(SECCOMP_RET_KILL_PROCESS);
  ret(SECCOMP_RET_ALLOW);
}

/* n allowed when argument `arg` has none of `mask` set: else killed. */
static void allow_flags_clear(long n, unsigned arg, unsigned mask)
{
  if_nr(n, 4);
  load(ARG_LO(arg));
  emit((struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, mask, 0, 1));
  ret(SECCOMP_RET_KILL_PROCESS);
  ret(SECCOMP_RET_ALLOW);
}

/* clone: threads only. */
static void allow_threads(void)
{
  if_nr(SYS_clone, 5);
  load(ARG_LO(0));
  emit((struct sock_filter)BPF_STMT(BPF_ALU | BPF_AND | BPF_K, THREAD_FLAGS));
  jeq(THREAD_FLAGS, 1, 0);
  ret(SECCOMP_RET_KILL_PROCESS);
  ret(SECCOMP_RET_ALLOW);
}

/* prlimit64: pid 0 or this process's own (both words of the argument). */
static void allow_own_prlimit(unsigned pid)
{
  if_nr(SYS_prlimit64, 7);
  load(ARG_HI(0));
  jeq(0, 0, 3);
  load(ARG_LO(0));
  jeq(0, 2, 0);
  jeq(pid, 1, 0);
  ret(SECCOMP_RET_KILL_PROCESS);
  ret(SECCOMP_RET_ALLOW);
}

/* The header: this architecture only (x32 refused); nr loaded. */
static void header(void)
{
  load(offsetof(struct seccomp_data, arch));
  jeq(ARCH, 1, 0);
  ret(SECCOMP_RET_KILL_PROCESS);
  load(NR);
#if defined(__x86_64__)
  emit((struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000, 0, 1));
  ret(SECCOMP_RET_KILL_PROCESS);
#endif
}

/* Arguments were loaded by a block that fell through to its kill or allow:
 * every block ends in a return, so nr stays loaded for the next one. */

enum profile
{
  QEMU_P,
  VALGRIND_P,
  ASAN_P
};

static void common(unsigned pid, unsigned self_signal_ok)
{
  static const long plain[] = {
      SYS_read, SYS_pread64, SYS_readv, SYS_mmap, SYS_mprotect, SYS_munmap, SYS_mremap,
      SYS_madvise, SYS_brk, SYS_rt_sigaction, SYS_rt_sigprocmask, SYS_rt_sigreturn,
      SYS_sigaltstack, SYS_futex, SYS_set_robust_list, SYS_set_tid_address,
#if defined(SYS_rseq)
      SYS_rseq,
#endif
      SYS_exit, SYS_exit_group, SYS_getpid, SYS_gettid, SYS_getppid, SYS_getuid, SYS_geteuid,
      SYS_getgid, SYS_getegid, SYS_uname, SYS_getrandom, SYS_clock_gettime, SYS_clock_nanosleep,
      SYS_nanosleep, SYS_gettimeofday, SYS_sysinfo, SYS_sched_yield, SYS_sched_getaffinity,
      SYS_fstat, SYS_newfstatat,
#if defined(SYS_statx)
      SYS_statx,
#endif
      SYS_readlinkat, SYS_lseek, SYS_close, SYS_getcwd, SYS_execve, SYS_getdents64,
      SYS_faccessat,
#if defined(SYS_faccessat2)
      SYS_faccessat2,
#endif
      SYS_rt_sigsuspend, SYS_rt_sigtimedwait, SYS_rt_sigpending,
      SYS_getxattr, SYS_lgetxattr, SYS_fgetxattr,
#if defined(__x86_64__)
      SYS_arch_prctl, SYS_readlink, SYS_stat, SYS_lstat, SYS_access, SYS_getrlimit, SYS_setrlimit,
#endif
  };
  unsigned i, me[1];
  me[0] = pid;
  for (i = 0; i < sizeof plain / sizeof plain[0]; i++)
  {
    allow(plain[i]);
  }
  allow_threads();
  answer(SYS_clone3, ENOSYS);
  allow_own_prlimit(pid);
  if (self_signal_ok)
  {
    allow_arg_in(SYS_kill, 0, me, 1);
    allow_arg_in(SYS_tgkill, 0, me, 1);
  }
  {
    static const unsigned tty[] = {TCGETS};
    allow_arg_in(SYS_ioctl, 1, tty, 1);
  }
}

static void build_filter(enum profile p, unsigned pid)
{
  np = 0;
  header();
  common(pid, 1);
  switch (p)
  {
  case QEMU_P:
  case ASAN_P:
  {
    static const unsigned out[] = {1, 2};
    if (p == QEMU_P)
    {
      allow_arg_in(SYS_write, 0, out, 2);
      allow_arg_in(SYS_writev, 0, out, 2);
    }
    else
    {
      /* The sanitizer runtime probes memory by writing it to a pipe of its
       * own (pipe2): any descriptor, of which the process has only 1, 2
       * and its pipes (every other closed, no open for writing). */
      allow(SYS_write);
      allow(SYS_writev);
      allow(SYS_pipe2);
    }
    allow_flags_clear(SYS_openat, 2, WRITE_FLAGS);
#if defined(__x86_64__)
    allow_flags_clear(SYS_open, 1, WRITE_FLAGS);
#endif
    {
      /* ASan names its threads (PR_SET_NAME), reads PR_GET_DUMPABLE. */
      static const unsigned pr[] = {PR_SET_NAME, PR_GET_NAME, PR_GET_DUMPABLE};
      allow_arg_in(SYS_prctl, 0, pr, 3);
    }
    break;
  }
  case VALGRIND_P:
  {
    /* Writes: any descriptor (the process holds no file it may write but
     * its pipes, /dev/null and what Landlock let it create beneath the
     * scratch directory). Opens: Landlock decides. */
    allow(SYS_write);
    allow(SYS_writev);
    allow(SYS_pwrite64);
    allow(SYS_openat);
#if defined(__x86_64__)
    allow(SYS_open);
    allow(SYS_unlink);
#endif
    allow(SYS_unlinkat);
    allow(SYS_fcntl);
    allow(SYS_dup);
    allow(SYS_dup3);
#if defined(__x86_64__)
    allow(SYS_dup2);
    allow(SYS_pipe);
#endif
    allow(SYS_pipe2);
    allow(SYS_ftruncate);
    {
      static const unsigned pr[] = {PR_SET_NAME, PR_GET_NAME, PR_GET_DUMPABLE};
      allow_arg_in(SYS_prctl, 0, pr, 3);
    }
    break;
  }
  }
  ret(SECCOMP_RET_KILL_PROCESS);
}

/* ---------------------------------------------------------------- Landlock */

#ifndef LANDLOCK_CREATE_RULESET_VERSION
#define LANDLOCK_CREATE_RULESET_VERSION (1U << 0)
#endif

static int path_rule(int ruleset, const char *path, unsigned long long access, int dir)
{
  struct landlock_path_beneath_attr pb;
  int fd = open(path, O_PATH | O_CLOEXEC | O_NOFOLLOW | (dir ? O_DIRECTORY : 0));
  long r;
  if (fd < 0)
  {
    return -1;
  }
  pb.allowed_access = access;
  pb.parent_fd = fd;
  r = syscall(SYS_landlock_add_rule, ruleset, LANDLOCK_RULE_PATH_BENEATH, &pb, 0);
  close(fd);
  return r == 0 ? 0 : -1;
}

/* No file may be written, made, removed, renamed or truncated (and, from
 * ABI 4, no TCP bind or connect), except regular files beneath `scratch`
 * (made, written, truncated, removed) and /dev/null (written). Returns 0,
 * or -1 when the kernel has no Landlock. */
static int landlock(const char *scratch)
{
  struct landlock_ruleset_attr ra;
  size_t size = sizeof ra;
  unsigned long long fs, mine, devnull;
  long abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
  int rs;
  if (abi < 1)
  {
    return -1;
  }
  memset(&ra, 0, sizeof ra);
  fs = LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_REMOVE_DIR |
       LANDLOCK_ACCESS_FS_REMOVE_FILE | LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_DIR |
       LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_SOCK | LANDLOCK_ACCESS_FS_MAKE_FIFO |
       LANDLOCK_ACCESS_FS_MAKE_BLOCK | LANDLOCK_ACCESS_FS_MAKE_SYM;
  mine = LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_MAKE_REG |
         LANDLOCK_ACCESS_FS_REMOVE_FILE;
  devnull = LANDLOCK_ACCESS_FS_WRITE_FILE;
#if defined(LANDLOCK_ACCESS_FS_REFER)
  if (abi >= 2)
  {
    fs |= LANDLOCK_ACCESS_FS_REFER;
  }
#endif
#if defined(LANDLOCK_ACCESS_FS_TRUNCATE)
  if (abi >= 3)
  {
    fs |= LANDLOCK_ACCESS_FS_TRUNCATE;
    mine |= LANDLOCK_ACCESS_FS_TRUNCATE;
    devnull |= LANDLOCK_ACCESS_FS_TRUNCATE;
  }
#endif
#if defined(LANDLOCK_ACCESS_FS_IOCTL_DEV)
  if (abi >= 5)
  {
    fs |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
  }
#endif
  ra.handled_access_fs = fs;
#if defined(LANDLOCK_ACCESS_NET_BIND_TCP)
  if (abi >= 4)
  {
    ra.handled_access_net = LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP;
  }
  else
  {
    size = offsetof(struct landlock_ruleset_attr, handled_access_net);
  }
#endif
  rs = (int)syscall(SYS_landlock_create_ruleset, &ra, size, 0);
  if (rs < 0)
  {
    return -1;
  }
  if ((scratch != NULL && path_rule(rs, scratch, mine, 1) != 0) ||
      path_rule(rs, "/dev/null", devnull, 0) != 0)
  {
    fail("landlock_add_rule");
  }
  if (syscall(SYS_landlock_restrict_self, rs, 0) != 0)
  {
    fail("landlock_restrict_self");
  }
  close(rs);
  return 0;
}

/* ---------------------------------------------------------------- main */

static void close_from(unsigned lo)
{
#if defined(SYS_close_range)
  if (syscall(SYS_close_range, lo, ~0U, 0) == 0)
  {
    return;
  }
#endif
  for (unsigned fd = lo; fd < 65536; fd++)
  {
    close((int)fd);
  }
}

/* `dir`: an absolute path to a directory of this user's, not a link,
 * private (mode 0700). */
static void check_scratch(const char *dir)
{
  struct stat st;
  if (dir[0] != '/' || lstat(dir, &st) != 0 || !S_ISDIR(st.st_mode) ||
      st.st_uid != geteuid() || (st.st_mode & 077) != 0)
  {
    errno = 0;
    fail("the scratch directory must be an absolute path to a private (0700) directory of "
         "this user's");
  }
}

static void usage(void)
{
  errno = 0;
  fail("usage: pqvbox qemu <guest> [args...] | pqvbox valgrind <scratch> [options...] "
       "<program> [args...] | pqvbox asan <program> [args...]");
}

int main(int argc, char **argv)
{
  enum profile p;
  char *args[256];
  char tmpdir[4200];
  char *env[2] = {NULL, NULL};
  const char *scratch = NULL;
  int k = 0, i, first;
  struct rlimit nocore = {0, 0}, files = {1024, 1024};
  struct sock_fprog fp;
  if (argc < 3)
  {
    usage();
  }
  if (strcmp(argv[1], "qemu") == 0)
  {
#if !defined(__x86_64__)
    errno = 0;
    fail("the qemu profile is for x86_64 hosts");
#endif
    p = QEMU_P;
    args[k++] = (char *)QEMU;
    first = 2;
  }
  else if (strcmp(argv[1], "valgrind") == 0 && argc >= 4)
  {
    p = VALGRIND_P;
    scratch = argv[2];
    check_scratch(scratch);
    args[k++] = (char *)VALGRIND;
    args[k++] = (char *)"--log-fd=3";
    args[k++] = (char *)"--vgdb=no";
    first = 3;
  }
  else if (strcmp(argv[1], "asan") == 0)
  {
    p = ASAN_P;
    first = 2;
    if (argv[2][0] != '/')
    {
      errno = 0;
      fail("the program must be an absolute path");
    }
  }
  else
  {
    usage();
    return PQVBOX_FAILED;
  }
  for (i = first; i < argc; i++)
  {
    if (k >= (int)(sizeof args / sizeof args[0]) - 1)
    {
      usage();
    }
    args[k++] = argv[i];
  }
  args[k] = NULL;

  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
  {
    fail("PR_SET_NO_NEW_PRIVS");
  }
  if (p == VALGRIND_P)
  {
    /* Valgrind's log: the judge's stderr, on fd 3 (Valgrind moves it out of
     * the client's reach and refuses the client's calls on it); the
     * client's stderr: /dev/null. */
    int null = open("/dev/null", O_WRONLY | O_CLOEXEC);
    if (null < 0 || dup2(2, LOG_FD) != LOG_FD || dup2(null, 2) != 2)
    {
      fail("setting up Valgrind's log descriptor");
    }
    close_from(LOG_FD + 1);
  }
  else
  {
    close_from(3);
  }
  /* No core files (written by the kernel, in the working directory). */
  if (setrlimit(RLIMIT_CORE, &nocore) != 0 || setrlimit(RLIMIT_NOFILE, &files) != 0)
  {
    fail("setrlimit");
  }
  if (landlock(scratch) != 0 && p == VALGRIND_P)
  {
    fail("this kernel has no Landlock (the Valgrind profile needs it)");
  }
  build_filter(p, (unsigned)getpid());
  fp.len = (unsigned short)np;
  fp.filter = prog;
  if (scratch != NULL)
  {
    if (snprintf(tmpdir, sizeof tmpdir, "TMPDIR=%s", scratch) >= (int)sizeof tmpdir)
    {
      errno = 0;
      fail("the scratch path is too long");
    }
    env[0] = tmpdir;
  }
  if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &fp) != 0)
  {
    fail("seccomp");
  }
  execve(args[0], args, env);
  fail("execve");
  return PQVBOX_FAILED;
}
