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
 *       /usr/bin/valgrind --log-fd=1023 --vgdb=no options program args
 *   pqvbox asan <program> [args...]            < cases
 *       program args (the sanitizer build's runner)
 *
 * In every profile, in order: PR_SET_NO_NEW_PRIVS; the descriptors set up
 * (0, 1 and 2 kept; valgrind: the judge's stderr moved to fd 1023,
 * Valgrind's log, and /dev/null put on fd 2 for the client; every other
 * descriptor closed); hard core-file limit 0 and RLIMIT_NOFILE 1024; Landlock (valgrind:
 * required, as its only bound on which files it may write; elsewhere a
 * second layer when the kernel has it; from ABI 6 also no signal to a
 * process outside the run and no abstract unix socket); the profile's
 * seccomp filter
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
 * valgrind's files beneath <scratch>). Calls allowed only with fixed
 * arguments: ioctl TCGETS; no prctl at all;
 * fcntl (valgrind) F_GETFD, F_SETFD, F_GETFL, F_DUPFD, F_DUPFD_CLOEXEC and
 * F_SETFL without O_ASYNC (F_SETOWN, F_SETOWN_EX, F_SETSIG, leases, notify,
 * locks killed: with O_ASYNC the kernel would signal another process).
 * None of System V IPC, POSIX message queues, io_uring, timers, eventfd,
 * memfd, splice, tee, sendfile, copy_file_range, fallocate, setsid,
 * setpgid, process_madvise, mount or namespaces is allowed. A process the
 * filter kills dies of SIGSYS.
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
#include <linux/landlock.h> /* the syscall numbers' rule type only */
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
/* Valgrind's log descriptor: the top of the RLIMIT_NOFILE range set below
 * (1024), inside the descriptors Valgrind keeps for itself (it lowers the
 * client's limit by its reserve and refuses the client's calls on any
 * descriptor at or above that). A low --log-fd stays open and writable by
 * the client: Valgrind does not move a descriptor it was given. */
#define LOG_FD 1023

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

/* fcntl: only the commands Valgrind was seen to use (descriptor flags,
 * F_DUPFD to move its own descriptors out of the client's range, status
 * flags) and F_SETFL without O_ASYNC. Everything else kills: F_SETOWN,
 * F_SETOWN_EX and F_SETSIG (with O_ASYNC the kernel signals the owner, which
 * may be another process), F_SETLEASE, F_NOTIFY, F_SETPIPE_SZ, the locks. */
static void allow_fcntl(void)
{
  if_nr(SYS_fcntl, 11);
  load(ARG_LO(1));
  jeq(F_GETFD, 8, 0);
  jeq(F_SETFD, 7, 0);
  jeq(F_GETFL, 6, 0);
  jeq(F_DUPFD, 5, 0);
  jeq(F_DUPFD_CLOEXEC, 4, 0);
  jeq(F_SETFL, 0, 2);
  load(ARG_LO(2));
  emit((struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, O_ASYNC, 0, 1));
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

static void allow_all(const long *nrs, size_t n)
{
  size_t i;
  for (i = 0; i < n; i++)
  {
    allow(nrs[i]);
  }
}

/* What every profile's honest runs were seen to call. */
static void common(unsigned pid)
{
  static const long plain[] = {
      SYS_read, SYS_pread64, SYS_mmap, SYS_mprotect, SYS_munmap, SYS_mremap, SYS_madvise,
      SYS_brk, SYS_rt_sigaction, SYS_rt_sigprocmask, SYS_rt_sigreturn, SYS_futex,
      SYS_set_robust_list, SYS_set_tid_address,
#if defined(SYS_rseq)
      SYS_rseq,
#endif
      SYS_exit, SYS_exit_group, SYS_getpid, SYS_gettid, SYS_getrandom, SYS_clock_gettime,
      SYS_fstat, SYS_newfstatat, SYS_readlinkat, SYS_lseek, SYS_close, SYS_execve,
#if defined(__x86_64__)
      SYS_arch_prctl, SYS_readlink,
#endif
  };
  static const unsigned tty[] = {TCGETS};
  unsigned me[1];
  me[0] = pid;
  allow_all(plain, sizeof plain / sizeof plain[0]);
  allow_threads();
  answer(SYS_clone3, ENOSYS);
  allow_own_prlimit(pid);
  allow_arg_in(SYS_kill, 0, me, 1);
  allow_arg_in(SYS_tgkill, 0, me, 1);
  allow_arg_in(SYS_ioctl, 1, tty, 1);
}

static void build_filter(enum profile p, unsigned pid)
{
  static const unsigned out[] = {1, 2};
  np = 0;
  header();
  common(pid);
  switch (p)
  {
  case QEMU_P:
  {
    /* The emulator: the trace of the honest runs (the verify cases and the
     * differential, to a pipe and to /dev/null, and a crashing guest). A
     * guest's svc is a host call: nothing here a guest could use on
     * another process or a file. */
    static const long q[] = {SYS_rt_sigsuspend, SYS_getuid,   SYS_geteuid,
                             SYS_getgid,        SYS_getegid,  SYS_uname,
                             SYS_clock_nanosleep, SYS_sysinfo, SYS_getcwd};
    allow_all(q, sizeof q / sizeof q[0]);
    allow_arg_in(SYS_write, 0, out, 2);
    allow_flags_clear(SYS_openat, 2, WRITE_FLAGS);
    break;
  }
  case ASAN_P:
  {
    /* The sanitizer runtime checks memory by writing it to a pipe of its
     * own (pipe2): writes to any descriptor, of which the process has only
     * 0-2 and its pipes (every other closed, no open for writing). */
    static const long a[] = {SYS_sigaltstack, SYS_sched_getaffinity, SYS_pipe2, SYS_write,
                             SYS_faccessat,
#if defined(SYS_faccessat2)
                             SYS_faccessat2,
#endif
#if defined(__x86_64__)
                             SYS_access,
#endif
    };
    allow_all(a, sizeof a / sizeof a[0]);
    allow_flags_clear(SYS_openat, 2, WRITE_FLAGS);
#if defined(__x86_64__)
    allow_flags_clear(SYS_open, 1, WRITE_FLAGS);
#endif
    break;
  }
  case VALGRIND_P:
  {
    /* Writes: any descriptor (the process holds no file it may write but
     * its log, its pipe, /dev/null and what Landlock let it create beneath
     * the scratch directory). Opens and unlinks: Landlock decides. */
    static const long v[] = {SYS_getppid, SYS_getuid,     SYS_geteuid,   SYS_getgid, SYS_getgroups,
                             SYS_getegid, SYS_getcwd,     SYS_getxattr,  SYS_sched_yield,
                             SYS_rt_sigtimedwait, SYS_write, SYS_openat, SYS_unlinkat,
                             SYS_pipe2,   SYS_faccessat,
#if defined(SYS_faccessat2)
                             SYS_faccessat2,
#endif
#if defined(SYS_statx)
                             SYS_statx,
#endif
#if defined(__x86_64__)
                             SYS_open,    SYS_unlink,     SYS_pipe,      SYS_access,
#endif
    };
    allow_all(v, sizeof v / sizeof v[0]);
    allow_fcntl();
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

/* Landlock's ABI, defined here (the build host's kernel headers may be
 * older than the runner's kernel): the ruleset attribute grows by one u64
 * at ABI 4 (network) and at ABI 6 (scopes). */
struct ll_ruleset
{
  unsigned long long handled_access_fs;
  unsigned long long handled_access_net;
  unsigned long long scoped;
};
#define LL_FS_WRITE_FILE (1ULL << 1)
#define LL_FS_REMOVE_DIR (1ULL << 4)
#define LL_FS_REMOVE_FILE (1ULL << 5)
#define LL_FS_MAKE_CHAR (1ULL << 6)
#define LL_FS_MAKE_DIR (1ULL << 7)
#define LL_FS_MAKE_REG (1ULL << 8)
#define LL_FS_MAKE_SOCK (1ULL << 9)
#define LL_FS_MAKE_FIFO (1ULL << 10)
#define LL_FS_MAKE_BLOCK (1ULL << 11)
#define LL_FS_MAKE_SYM (1ULL << 12)
#define LL_FS_REFER (1ULL << 13)
#define LL_FS_TRUNCATE (1ULL << 14)
#define LL_FS_IOCTL_DEV (1ULL << 15)
#define LL_NET_BIND_TCP (1ULL << 0)
#define LL_NET_CONNECT_TCP (1ULL << 1)
#define LL_SCOPE_ABSTRACT_UNIX_SOCKET (1ULL << 0)
#define LL_SCOPE_SIGNAL (1ULL << 1)

/* No file may be written, made, removed, renamed or truncated (and, from
 * ABI 4, no TCP bind or connect; from ABI 6, no signal to a process outside
 * this one's domain, such as the judge, and no abstract unix socket outside
 * it), except regular files beneath `scratch` (made, written, truncated,
 * removed) and /dev/null (written). Returns 0, or -1 when the kernel has no
 * Landlock. */
static int landlock(const char *scratch)
{
  struct ll_ruleset ra;
  size_t size = 8;
  unsigned long long fs, mine, devnull;
  long abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
  int rs;
  if (abi < 1)
  {
    return -1;
  }
  memset(&ra, 0, sizeof ra);
  fs = LL_FS_WRITE_FILE | LL_FS_REMOVE_DIR | LL_FS_REMOVE_FILE | LL_FS_MAKE_CHAR | LL_FS_MAKE_DIR |
       LL_FS_MAKE_REG | LL_FS_MAKE_SOCK | LL_FS_MAKE_FIFO | LL_FS_MAKE_BLOCK | LL_FS_MAKE_SYM;
  mine = LL_FS_WRITE_FILE | LL_FS_MAKE_REG | LL_FS_REMOVE_FILE;
  devnull = LL_FS_WRITE_FILE;
  if (abi >= 2)
  {
    fs |= LL_FS_REFER;
  }
  if (abi >= 3)
  {
    fs |= LL_FS_TRUNCATE;
    mine |= LL_FS_TRUNCATE;
    devnull |= LL_FS_TRUNCATE;
  }
  if (abi >= 4)
  {
    ra.handled_access_net = LL_NET_BIND_TCP | LL_NET_CONNECT_TCP;
    size = 16;
  }
  if (abi >= 5)
  {
    fs |= LL_FS_IOCTL_DEV;
  }
  if (abi >= 6)
  {
    ra.scoped = LL_SCOPE_ABSTRACT_UNIX_SOCKET | LL_SCOPE_SIGNAL;
    size = 24;
  }
  ra.handled_access_fs = fs;
  rs = (int)syscall(SYS_landlock_create_ruleset, &ra, size, 0);
  if (rs < 0)
  {
    fail("landlock_create_ruleset");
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

static void close_between(unsigned lo, unsigned hi)
{
#if defined(SYS_close_range)
  if (syscall(SYS_close_range, lo, hi, 0) == 0)
  {
    return;
  }
#endif
  for (unsigned fd = lo; fd <= hi && fd < 65536; fd++)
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
  if (argc == 2 && strcmp(argv[1], "landlock") == 0)
  {
    /* The kernel's Landlock ABI (0: none), for setup's report. */
    long abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    printf("landlock %ld\n", abi < 0 ? 0L : abi);
    return 0;
  }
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
    args[k++] = (char *)"--log-fd=1023";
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
    /* Valgrind's log: the judge's stderr, on LOG_FD (in Valgrind's own
     * reserve, out of the client's reach); the client's stderr: /dev/null. */
    int null = open("/dev/null", O_WRONLY | O_CLOEXEC);
    if (null < 0 || dup2(2, LOG_FD) != LOG_FD || dup2(null, 2) != 2)
    {
      fail("setting up Valgrind's log descriptor");
    }
    close_between(3, LOG_FD - 1);
    close_between(LOG_FD + 1, ~0U);
  }
  else
  {
    close_between(3, ~0U);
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
