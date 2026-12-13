/*
 * The C verify kit's frozen driver: linked with the candidate's objects (or
 * the reference's), it calls the verify entry on cases read from stdin.
 * It is judge code: the include rule binds the candidate's src/, not this,
 * and it is compiled without the candidate's ISA flags.
 *
 *   run entries                    "native <symbol>" or "native none"
 *   run <path> check       < cases "sandbox" (natively) or "ready" (under
 *                                  Valgrind, or the sanitizer build), then one
 *                                  line per case: the answer; then
 *                                  "stack <bytes>": the deepest stack use
 *   run <path> check-plain < cases the same in one process, never sandboxed
 *                                  ("ready" first): for emulated runs only,
 *                                  never for a verdict that counts
 *   run <path> time <children> <cpu> < cases
 *                                  "sandbox", then per child (one after
 *                                  another, each a fresh sandboxed process,
 *                                  it and the supervisor pinned to CPU <cpu>,
 *                                  each calling every case exactly once, in
 *                                  order) one line:
 *                                  "run <cpu_ns> <wall_ns> <answer>..."
 *
 * <path> is "portable" (mldsa44_verify), "native" (the host's native entry,
 * mldsa44_verify_x86_64 or mldsa44_verify_aarch64, when the object defines
 * it, a weak reference the build keeps global, and the CPU has its ISA:
 * x86_64 AVX2, POPCNT, BMI1, BMI2 and ADX by cpuid and xgetbv; aarch64
 * nothing to check; without a native entry, the portable path), or "empty":
 * a judge-owned function that returns 0 at once, through the same call and
 * the same protocol (bench's calibration of the per-case cost of the
 * protocol). A CPU without the ISA is the runner's own failure.
 *
 * An answer is 0 or 1, what the entry returned; 2 stands for any other
 * return value.
 *
 * A case on stdin: pk[1312] || sig[2420] || msg[32], 3,764 bytes, no
 * length prefix. stdin is read with read(2) straight into the store (no
 * stdio buffer holds a case).
 *
 * One case at a time. When the entry is called, the only case in the
 * calling process's address space is that call's, and its answer is final
 * before the next case is there. Each call reads its case from the slot: pk,
 * sig and msg each on its own page, ending exactly where an inaccessible page
 * begins, the slot read-only while the tree's code runs (a write faults; so
 * does a read one byte past a field's end). The rest of the slot is
 * unaddressable for memcheck and the sanitizers.
 *
 * The sandbox (natively, `check` and `time`). The process that reads the
 * cases, the supervisor, never calls the tree's code. It keeps the cases in
 * a memfd it never maps; the buffer it read them into is MADV_DONTFORK and
 * unmapped before any child exists, and it copies a case into the slot with
 * preadv (a kernel copy: no case byte passes through its registers or
 * memory). It runs under a light seccomp filter of its own (no signal to
 * another process, no ptrace, no socket, no execve, no file written,
 * created, renamed or removed), which every child inherits.
 *
 * For each run it creates a fresh slot (a sealed memfd: no new writable
 * mapping of it is possible) and two pipes and starts a child that holds
 * nothing of the supervisor: the child (parent-death signal, no core file)
 * keeps only the token pipe on fd 3, the answer pipe on fd 4 and the slot
 * on fd 5, and execs the runner's own file (opened by the supervisor before
 * anything else) with the fixed argv {"pqv-child"} and the fixed
 * environment {"GLIBC_TUNABLES=glibc.pthread.rseq=0"} (no rseq area: the
 * kernel writes no CPU number into the child's memory). So the child has no
 * memory of the supervisor (no argv, environment, heap, stdio buffer, earlier
 * child's answers or slot), and a `check` child and a `time` child are
 * started the same way. The fresh child reads one setup byte (which entry to
 * call), maps the slot read-only, paints its verify thread's stack, unmaps
 * the vDSO and vvar pages, makes the time stamp counter fault (x86_64,
 * PR_SET_TSC) and, where the CPU can, CPUID fault (ARCH_SET_CPUID); then it
 * starts its verify thread on that stack with the stack guard, locks its
 * waiting main thread (futex, exit_group, exit, rt_sigreturn,
 * restart_syscall) and then the verify thread: read on fd 3, write on fd 4,
 * exit_group, exit and rt_sigreturn only (the descriptor checked by the
 * filter); any other system call, or another syscall ABI, kills the child.
 * The verify thread then writes 'L'. From there, per case i: the supervisor
 * writes case i into the slot and one token byte (i mod 8); the verify thread
 * reads it, calls the entry, writes one answer byte ((i mod 8) << 4 | answer);
 * the supervisor reads it, checks it, and only then writes case i + 1. After
 * the last case: in `check` the supervisor writes 'S' and the verify thread
 * writes its stack use (8 bytes) and exits; in `time` the supervisor only
 * closes the token pipe and the verify thread exits at once (no stack scan
 * is charged to a timed child; the guard page still enforces the limit).
 * Either way the request comes after the tree's last call has returned.
 * Supervisor and child are pinned to one CPU (`time`: <cpu>; `check`: the
 * CPU the supervisor starts on), so the two strictly alternate. The run's
 * CPU time (`time`) is the child's from 'L' to its end: ru_utime + ru_stime
 * from wait4, less the CPU time its threads had used when 'L' arrived
 * (the first field of /proc/<pid>/task/<tid>/schedstat, read when 'L'
 * arrives), so the exec and the child's set-up are not counted; the wall
 * time is from 'L' to the reap. The supervisor prints everything itself; the child
 * prints nothing.
 *
 * Who failed: until the supervisor writes the first token the tree's code
 * cannot have run, so a child that fails before it is the runner's own
 * failure (RUNNER_FAILED). After it, a child that dies by a signal (SIGSYS:
 * the filter), exits non-zero, stops answering, or writes a byte the
 * protocol does not allow (a malformed or out-of-order answer, more bytes
 * than the protocol's) is the candidate's (CHILD_FAILED, or STACK_OVER for
 * the guard); a hung child meets the judge's time limit. The supervisor then
 * prints one line on stderr: "runner: case <i>: <what>".
 *
 * In one process (under Valgrind: memcheck, the constant-time check,
 * Callgrind; in `check-plain`; in the sanitizer build, whose runtime needs
 * system calls to report) the calls run in this process, on the same
 * thread and stack. The store is then mapped, one case per page-aligned
 * stride, PROT_NONE and unaddressable for memcheck and ASan except while the
 * judge copies case i into the slot (mprotect, Valgrind client requests,
 * ASan poisoning), so a read of any other case faults, and is a memcheck or
 * sanitizer error. "ready" is printed and flushed before the first call, and
 * each answer is written (write(2), one line) right after its call, so the
 * number of answers says which case was running when a run failed; an exit
 * RUNNER_FAILED after "ready" is the candidate's doing. The judge runs these
 * modes inside its launcher (judge/c/pqvbox.c), never bare.
 *
 * The stack: every call runs on a thread whose 1 MiB stack is painted
 * with a pattern before the first call; the distance from a local of the
 * calling frame down to the deepest byte that no longer holds the pattern is
 * the stack use (an upper bound on the verify's own: the two judge frames
 * below it, pqv_measured and the call, are included). The stack below the
 * call keeps whatever the code leaves there between calls: with no other
 * case in reach, that cannot help it.
 *
 * Built with -DPQV_STACK_LIMIT=<bytes> (the scored gcc builds): the limit is
 * also enforced, not only measured. Every page of the thread's stack wholly
 * more than PQV_STACK_LIMIT bytes below that local is made inaccessible
 * before the first call, so a frame that reaches below the limit without
 * writing there (a large array touched only at its top, which stack-clash
 * probes such as x86_64's `orq $0,(%rsp)` step through without changing a
 * painted byte) faults on the guard; the run then fails with "stack over
 * <limit> bytes", exit STACK_OVER. The painted figure is still the one
 * reported.
 *
 * Exit codes: 0 done; RUNNER_FAILED (70) the runner itself failed (memory,
 * stdin or stdout, usage, the CPU lacks the native ISA, pinning, fork, a
 * sandbox that could not be set up), which the judge counts as its own
 * failure; STACK_OVER (3) the guard was hit; CHILD_FAILED (4) a sandboxed
 * child failed. In one process also INPUT_WRITE (72) a write to the slot,
 * PAST_END (73) an access past a field's end, OTHER_CASE (74) an access to
 * another case in the store.
 *
 * Built with -DPQV_CT (the constant-time build): before each call the inputs
 * are marked undefined for Valgrind memcheck, and the return value is marked
 * defined after it, so any other branch or index on input contents is a
 * memcheck error unless the candidate declassified it (PQV_DECLASSIFY).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE /* MAP_ANONYMOUS */
#define _GNU_SOURCE     /* sched_setaffinity, syscall, memfd_create, preadv, mremap */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/futex.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "pqverify.h"
#if defined(__x86_64__)
#include <cpuid.h>
#endif

/* Valgrind's client requests: no-ops natively, in every build. */
#include <valgrind/memcheck.h>

#if defined(__SANITIZE_ADDRESS__)
#include <sanitizer/asan_interface.h>
#define POISON(p, n) ASAN_POISON_MEMORY_REGION((p), (n))
#define UNPOISON(p, n) ASAN_UNPOISON_MEMORY_REGION((p), (n))
#else
#define POISON(p, n) ((void)(p), (void)(n))
#define UNPOISON(p, n) ((void)(p), (void)(n))
#endif

#if defined(PQV_CT)
void pqv_declassify(const void *ptr, size_t len)
{
  (void)VALGRIND_MAKE_MEM_DEFINED(ptr, len);
}
#endif

#if defined(__SANITIZE_ADDRESS__)
/* The sanitizer build: no leak check (the tree cannot allocate: the object
 * checks refuse any call but memcpy, memset, memmove and memcmp; LeakSanitizer
 * also needs ptrace). No symbolizer: the judge's launcher allows no new
 * process, and the judge reads a report's module offset itself. */
const char *__asan_default_options(void);
const char *__asan_default_options(void)
{
  return "detect_leaks=0:symbolize=0";
}
#endif

#if defined(__x86_64__)
#define PQV_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define PQV_AUDIT_ARCH AUDIT_ARCH_AARCH64
#else
#error "the driver's sandbox knows x86_64 and aarch64"
#endif
#if !defined(SECCOMP_RET_KILL_PROCESS)
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif
/* Kernel interfaces newer than some build hosts' headers. */
#if !defined(CLONE_PIDFD)
#define CLONE_PIDFD 0x00001000
#endif
#if !defined(SYS_pidfd_send_signal)
#define SYS_pidfd_send_signal 424
#endif
#if !defined(SYS_execveat)
#if defined(__x86_64__)
#define SYS_execveat 322
#else
#define SYS_execveat 281
#endif
#endif
#if !defined(AT_EMPTY_PATH)
#define AT_EMPTY_PATH 0x1000
#endif
#if !defined(MFD_ALLOW_SEALING)
#define MFD_ALLOW_SEALING 0x0002U
#endif
#if !defined(F_ADD_SEALS)
#define F_ADD_SEALS 1033
#endif
#if !defined(F_SEAL_SEAL)
#define F_SEAL_SEAL 0x0001
#define F_SEAL_SHRINK 0x0002
#define F_SEAL_GROW 0x0004
#endif
#if !defined(F_SEAL_FUTURE_WRITE)
#define F_SEAL_FUTURE_WRITE 0x0010
#endif
#if !defined(PR_SET_TSC)
#define PR_SET_TSC 26
#endif
#if !defined(PR_TSC_SIGSEGV)
#define PR_TSC_SIGSEGV 2
#endif
#if !defined(ARCH_SET_CPUID)
#define ARCH_SET_CPUID 0x1012
#endif

#define PK_LEN 1312
#define SIG_LEN 2420
#define MSG_LEN 32
#define CASE_LEN (PK_LEN + SIG_LEN + MSG_LEN)
#define STACK_SIZE (1u << 20)
#define ALT_STACK_SIZE (64u * 1024u)
#define PAINT 0xA5
#define RUNNER_FAILED 70
#define STACK_OVER 3
#define CHILD_FAILED 4
/* The child's own exit code, before the tree's code can have run. */
#define CHILD_SETUP 71
/* From the SIGSEGV handler: a write to the slot, an access past a field's
 * end (a guard page of the slot), an access to another case (the store, in
 * one process). */
#define INPUT_WRITE 72
#define PAST_END 73
#define OTHER_CASE 74
/* The child's driver saw the protocol broken (a failed read or write). */
#define PROTOCOL 75
#define MAX_CHILDREN 100
/* The sandboxed child's fixed image: argv, environment and descriptors. */
#define CHILD_ARGV0 "pqv-child"
#define CHILD_ENV "GLIBC_TUNABLES=glibc.pthread.rseq=0"
#define CHILD_TOK 3
#define CHILD_ANS 4
#define CHILD_SLOT 5
#define CHILD_EXE 6
/* The setup byte: which entry the child calls. */
#define PATH_PORTABLE 'p'
#define PATH_NATIVE 'n'
#define PATH_EMPTY 'e'
/* After the last case, `check` only: send the stack figure. */
#define ASK_STACK 'S'
#define STR_(x) #x
#define STR(x) STR_(x)

struct pqv_case
{
  const uint8_t *pk;
  const uint8_t *sig;
  const uint8_t *msg;
};

typedef int (*pqv_entry_fn)(const uint8_t *, const uint8_t *, const uint8_t *);

/* The host's native entry: a weak reference, null when the object does not
 * define it. */
#if defined(__x86_64__)
#pragma weak mldsa44_verify_x86_64
#define PQV_NATIVE mldsa44_verify_x86_64
#define PQV_NATIVE_NAME "mldsa44_verify_x86_64"
#elif defined(__aarch64__)
#pragma weak mldsa44_verify_aarch64
#define PQV_NATIVE mldsa44_verify_aarch64
#define PQV_NATIVE_NAME "mldsa44_verify_aarch64"
#endif

/* The runner's own failure (not the candidate's): RUNNER_FAILED. */
static void die(const char *what)
{
  if (errno != 0)
  {
    fprintf(stderr, "runner: %s (%s)\n", what, strerror(errno));
  }
  else
  {
    fprintf(stderr, "runner: %s\n", what);
  }
  exit(RUNNER_FAILED);
}

static size_t page_size(void)
{
  long p = sysconf(_SC_PAGESIZE);
  if (p < 4096 || (p & (p - 1)) != 0)
  {
    errno = 0;
    die("odd page size");
  }
  return (size_t)p;
}

/* ---------------------------------------------------------------- the store */

/* The cases as read: case i at store + i * stride, stride a whole number of
 * pages. In the sandbox this buffer only passes the cases to the memfd and is
 * unmapped before any fork (MADV_DONTFORK meanwhile); in one process it is
 * the store, PROT_NONE but for the case being copied. */
static uint8_t *store;
static size_t store_len, stride, n_cases;

static void read_cases(void)
{
  size_t cap, n = 0, p = page_size();
  stride = (CASE_LEN + p - 1) & ~(p - 1);
  cap = 64 * stride;
  store = mmap(NULL, cap, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (store == MAP_FAILED)
  {
    die("out of memory");
  }
  if (madvise(store, cap, MADV_DONTFORK) != 0)
  {
    die("madvise(MADV_DONTFORK)");
  }
  for (;;)
  {
    size_t got = 0;
    if ((n + 1) * stride > cap)
    {
      uint8_t *b = mremap(store, cap, cap * 2, MREMAP_MAYMOVE);
      if (b == MAP_FAILED)
      {
        die("out of memory");
      }
      store = b;
      cap *= 2;
    }
    while (got < CASE_LEN)
    {
      ssize_t g = read(0, store + n * stride + got, CASE_LEN - got);
      if (g < 0 && errno == EINTR)
      {
        continue;
      }
      if (g < 0)
      {
        die("cannot read stdin");
      }
      if (g == 0)
      {
        break;
      }
      got += (size_t)g;
    }
    if (got == 0)
    {
      break;
    }
    if (got != CASE_LEN)
    {
      errno = 0;
      die("truncated case (a case is pk[1312] || sig[2420] || msg[32])");
    }
    n++;
  }
  store_len = cap;
  n_cases = n;
}

/* The sandbox's store: a memfd holding the cases back to back, never mapped
 * by this process. The read buffer is unmapped. */
static int store_fd = -1;

static void store_to_memfd(void)
{
  size_t i;
  store_fd = memfd_create("pqv-cases", MFD_CLOEXEC);
  if (store_fd < 0)
  {
    die("memfd_create");
  }
  for (i = 0; i < n_cases; i++)
  {
    size_t done = 0;
    while (done < CASE_LEN)
    {
      ssize_t w = write(store_fd, store + i * stride + done, CASE_LEN - done);
      if (w < 0 && errno == EINTR)
      {
        continue;
      }
      if (w <= 0)
      {
        die("cannot write the cases' memfd");
      }
      done += (size_t)w;
    }
  }
  if (munmap(store, store_len) != 0)
  {
    die("munmap");
  }
  store = NULL;
  store_len = 0;
}

/* One process: the store PROT_NONE and unaddressable. */
static void store_lock(void)
{
  if (mprotect(store, store_len, PROT_NONE) != 0)
  {
    die("cannot protect the cases");
  }
  (void)VALGRIND_MAKE_MEM_NOACCESS(store, store_len);
  POISON(store, store_len);
}

/* ---------------------------------------------------------------- the slot */

/* Six pages: pk ends page 0, sig ends page 2, msg ends page 4; pages 1, 3
 * and 5 are PROT_NONE. */
struct slot
{
  uint8_t *base;
  size_t page;
  struct pqv_case c;
};

static struct slot slot;
/* The sandbox's slot: a memfd, mapped shared by the supervisor (to fill it)
 * and read-only by the child. */
static int slot_fd = -1;

/* The slot at `b`: guard pages, the fields' addresses. 0, or -1. */
static int slot_set(uint8_t *b, size_t p)
{
  if (mprotect(b + p, p, PROT_NONE) != 0 || mprotect(b + 3 * p, p, PROT_NONE) != 0 ||
      mprotect(b + 5 * p, p, PROT_NONE) != 0)
  {
    return -1;
  }
  slot.base = b;
  slot.page = p;
  slot.c.pk = b + p - PK_LEN;
  slot.c.sig = b + 3 * p - SIG_LEN;
  slot.c.msg = b + 5 * p - MSG_LEN;
  return 0;
}

/* The supervisor, per run: a fresh memfd slot, mapped shared, then sealed
 * (no new writable mapping, no write(2), no size change: the child can map
 * it only read-only, and mprotect cannot make that writable). */
static void slot_make_memfd(void)
{
  size_t p = page_size();
  uint8_t *b;
  slot_fd = memfd_create("pqv-slot", MFD_CLOEXEC | MFD_ALLOW_SEALING);
  if (slot_fd < 0 || ftruncate(slot_fd, (off_t)(6 * p)) != 0)
  {
    die("cannot make the slot");
  }
  b = mmap(NULL, 6 * p, PROT_READ | PROT_WRITE, MAP_SHARED, slot_fd, 0);
  if (b == MAP_FAILED || slot_set(b, p) != 0)
  {
    die("cannot map the slot");
  }
  if (fcntl(slot_fd, F_ADD_SEALS,
            F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_FUTURE_WRITE | F_SEAL_SEAL) != 0)
  {
    die("cannot seal the slot");
  }
}

/* One process: a private slot, only the fields addressable. */
static void slot_make_private(void)
{
  size_t p = page_size();
  uint8_t *b = mmap(NULL, 6 * p, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (b == MAP_FAILED)
  {
    die("out of memory");
  }
  if (slot_set(b, p) != 0)
  {
    die("cannot make the slot's guard pages");
  }
  /* Only the fields are addressable for memcheck and ASan. */
  (void)VALGRIND_MAKE_MEM_NOACCESS(b, 6 * p);
  POISON(b, 6 * p);
  (void)VALGRIND_MAKE_MEM_DEFINED(slot.c.pk, PK_LEN);
  (void)VALGRIND_MAKE_MEM_DEFINED(slot.c.sig, SIG_LEN);
  (void)VALGRIND_MAKE_MEM_DEFINED(slot.c.msg, MSG_LEN);
  UNPOISON(slot.c.pk, PK_LEN);
  UNPOISON(slot.c.sig, SIG_LEN);
  UNPOISON(slot.c.msg, MSG_LEN);
}

static int slot_fields(int prot)
{
  size_t p = slot.page;
  return mprotect(slot.base, p, prot) | mprotect(slot.base + 2 * p, p, prot) |
         mprotect(slot.base + 4 * p, p, prot);
}

static void slot_free(void)
{
  munmap(slot.base, 6 * slot.page);
  slot.base = NULL;
  if (slot_fd >= 0)
  {
    close(slot_fd);
    slot_fd = -1;
  }
}

/* The supervisor: case i into the (shared) slot, by the kernel. */
static int slot_load_fd(size_t i)
{
  struct iovec v[3];
  v[0].iov_base = (void *)(uintptr_t)slot.c.pk;
  v[0].iov_len = PK_LEN;
  v[1].iov_base = (void *)(uintptr_t)slot.c.sig;
  v[1].iov_len = SIG_LEN;
  v[2].iov_base = (void *)(uintptr_t)slot.c.msg;
  v[2].iov_len = MSG_LEN;
  return preadv(store_fd, v, 3, (off_t)(i * CASE_LEN)) == CASE_LEN ? 0 : -1;
}

/* One process: case i into the slot, the store readable only meanwhile. */
static void slot_load_mem(size_t i)
{
  uint8_t *c = store + i * stride;
  if (mprotect(c, stride, PROT_READ) != 0 || slot_fields(PROT_READ | PROT_WRITE) != 0)
  {
    die("mprotect");
  }
  (void)VALGRIND_MAKE_MEM_DEFINED(c, CASE_LEN);
  UNPOISON(c, CASE_LEN);
  memcpy((void *)(uintptr_t)slot.c.pk, c, PK_LEN);
  memcpy((void *)(uintptr_t)slot.c.sig, c + PK_LEN, SIG_LEN);
  memcpy((void *)(uintptr_t)slot.c.msg, c + PK_LEN + SIG_LEN, MSG_LEN);
  (void)VALGRIND_MAKE_MEM_NOACCESS(c, CASE_LEN);
  POISON(c, CASE_LEN);
  if (mprotect(c, stride, PROT_NONE) != 0 || slot_fields(PROT_READ) != 0)
  {
    die("mprotect");
  }
}

/* ---------------------------------------------------------------- paths */

#if defined(__x86_64__)
/* The native path's ISA on x86_64 (the Contract): AVX2 with the OS saving
 * the YMM state, POPCNT, BMI1, BMI2, ADX. Under Valgrind ADX is not
 * required: Valgrind 3.22's synthetic CPU does not advertise it (cpuid leaf
 * 7 EBX is 0x27aa, guest_amd64_helpers.c) though it executes ADCX and ADOX
 * (guest_amd64_toIR.c), and the native run before it has checked the real
 * CPU. Returns the missing features, or NULL. */
static const char *isa_missing(void)
{
  unsigned a, b, c, d, lo, hi, need7;
  static char missing[128];
  missing[0] = 0;
  if (!__get_cpuid(1, &a, &b, &c, &d))
  {
    return "cpuid";
  }
  if (!(c & bit_POPCNT))
  {
    strcat(missing, " POPCNT");
  }
  if (!(c & bit_OSXSAVE) || !(c & bit_AVX))
  {
    strcat(missing, " AVX");
  }
  else
  {
    __asm__ volatile("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
    (void)hi;
    if ((lo & 6) != 6)
    {
      strcat(missing, " YMM-state");
    }
  }
  if (__get_cpuid_max(0, NULL) < 7)
  {
    strcat(missing, " leaf-7");
    return missing;
  }
  __cpuid_count(7, 0, a, b, c, d);
  need7 = bit_AVX2 | bit_BMI | bit_BMI2 | (RUNNING_ON_VALGRIND ? 0u : (unsigned)bit_ADX);
  if (!(b & bit_AVX2))
  {
    strcat(missing, " AVX2");
  }
  if (!(b & bit_BMI))
  {
    strcat(missing, " BMI1");
  }
  if (!(b & bit_BMI2))
  {
    strcat(missing, " BMI2");
  }
  if ((need7 & bit_ADX) && !(b & bit_ADX))
  {
    strcat(missing, " ADX");
  }
  return missing[0] ? missing : NULL;
}
#endif

#if defined(__clang__)
#define PQV_MEASURED_ATTR __attribute__((noinline))
#else
#define PQV_MEASURED_ATTR __attribute__((noinline, noipa))
#endif

/* The calibration's entry ("empty"): judge code, returns at once. */
PQV_MEASURED_ATTR int pqv_empty(const uint8_t *pk, const uint8_t *msg, const uint8_t *sig);
PQV_MEASURED_ATTR int pqv_empty(const uint8_t *pk, const uint8_t *msg, const uint8_t *sig)
{
  (void)pk;
  (void)msg;
  (void)sig;
  return 0;
}

/* The entry `path` names (see the header comment). */
static pqv_entry_fn entry_for(const char *path)
{
  if (strcmp(path, "portable") == 0)
  {
    return mldsa44_verify;
  }
  if (strcmp(path, "empty") == 0)
  {
    return pqv_empty;
  }
  if (strcmp(path, "native") != 0)
  {
    errno = EINVAL;
    die("usage: the path is portable, native or empty");
  }
#if defined(PQV_NATIVE)
  if (PQV_NATIVE != NULL)
  {
#if defined(__x86_64__)
    const char *m = isa_missing();
    if (m != NULL)
    {
      fprintf(stderr, "runner: this CPU lacks the native path's ISA:%s\n", m);
      exit(RUNNER_FAILED);
    }
#endif
    return PQV_NATIVE;
  }
#endif
  return mldsa44_verify;
}

/* The setup byte a sandboxed child gets for entry `f` (the supervisor has
 * chosen it, ISA check included). */
static char path_code(pqv_entry_fn f)
{
  if (f == pqv_empty)
  {
    return PATH_EMPTY;
  }
  return f == mldsa44_verify ? PATH_PORTABLE : PATH_NATIVE;
}

/* The child: the entry of a setup byte, or NULL. No cpuid here (CPUID may
 * fault in the child). */
static pqv_entry_fn entry_by_code(uint8_t c)
{
  switch (c)
  {
  case PATH_PORTABLE:
    return mldsa44_verify;
  case PATH_EMPTY:
    return pqv_empty;
#if defined(PQV_NATIVE)
  case PATH_NATIVE:
    return PQV_NATIVE != NULL ? PQV_NATIVE : NULL;
#endif
  default:
    return NULL;
  }
}

static pqv_entry_fn pqv_entry;

/* The one frame Callgrind measures (bench: --toggle-collect=pqv_measured;
 * the total it collected over the run, divided by the cases): a judge
 * symbol, so nothing the candidate does inside mldsa44_verify (calling it
 * again, say) can switch collection off. noipa (gcc): no inlining, cloning
 * or other interprocedural change, so the symbol keeps exactly this name
 * (cbuild checks the scored runner's). */
PQV_MEASURED_ATTR int pqv_measured(const struct pqv_case *c);
PQV_MEASURED_ATTR int pqv_measured(const struct pqv_case *c)
{
  return pqv_entry(c->pk, c->msg, c->sig);
}

static uint8_t answer_code(int r)
{
  return r == 0 ? 0 : r == 1 ? 1 : 2;
}

/* ---------------------------------------------------------------- the verify thread */

/* Set in the child before its thread starts: the sandbox is armed (no stderr). */
static int sandboxed;
/* The child's pipe ends: tokens in, answers out. */
static int tok_fd = -1, ans_fd = -1;
/* The worker waits for this before locking itself down. */
static uint32_t go;

static uint8_t *thread_stack;
static uint8_t *alt_stack;
/* The address of a local of the verify thread's start: the stack depth is
 * measured from here, so the thread's own start-up (glibc keeps its thread
 * control block at the top of a user-supplied stack) is not counted. */
static uintptr_t frame_top;
/* The guard: [guard_lo, guard_hi) of the verify thread's stack,
 * inaccessible while the cases run (guard_hi == guard_lo: no guard). */
static uintptr_t guard_lo, guard_hi;

static void say(const char *m, size_t len)
{
  if (!sandboxed)
  {
    ssize_t w = write(2, m, len);
    (void)w;
  }
}
#define SAY(m) say((m), sizeof(m) - 1)

static void on_segv(int sig, siginfo_t *si, void *ctx)
{
  uintptr_t a = (uintptr_t)si->si_addr, s = (uintptr_t)slot.base;
  (void)sig;
  (void)ctx;
  if (a >= guard_lo && a < guard_hi)
  {
    SAY("runner: stack over " STR(PQV_STACK_LIMIT) " bytes: the verify reached the guard "
        "below the limit\n");
    _exit(STACK_OVER);
  }
  if (s != 0 && a >= s && a < s + 6 * slot.page && si->si_code == SEGV_ACCERR)
  {
    if (((a - s) / slot.page) % 2 == 0)
    {
      SAY("runner: the verify wrote to its read-only inputs\n");
      _exit(INPUT_WRITE);
    }
    SAY("runner: the verify read or wrote past the end of an input\n");
    _exit(PAST_END);
  }
  if (store_len > 0 && a >= (uintptr_t)store && a < (uintptr_t)store + store_len)
  {
    SAY("runner: the verify touched another case's input\n");
    _exit(OTHER_CASE);
  }
  /* Any other fault: SA_RESETHAND restored the default action, so the
   * faulting instruction faults again and the signal kills the runner. */
}

/* On the verify thread, before the first call: the fault handler on its
 * own stack, and (with PQV_STACK_LIMIT) from `top` (frame_top), every whole
 * page more than PQV_STACK_LIMIT bytes below it inaccessible. Returns 0, or
 * -1 when it cannot. */
static int arm_guard(uintptr_t top, uintptr_t stack_lo)
{
  struct sigaction sa;
  stack_t ss;
  guard_lo = guard_hi = stack_lo;
#if defined(PQV_STACK_LIMIT)
  {
    uintptr_t page = (uintptr_t)sysconf(_SC_PAGESIZE);
    guard_hi = (top - (uintptr_t)PQV_STACK_LIMIT) & ~(page - 1);
    if (guard_hi <= guard_lo + page)
    {
      return -1;
    }
  }
#else
  (void)top;
#endif
  ss.ss_sp = alt_stack;
  ss.ss_size = ALT_STACK_SIZE;
  ss.ss_flags = 0;
  memset(&sa, 0, sizeof sa);
  sa.sa_sigaction = on_segv;
  sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESETHAND;
  sigemptyset(&sa.sa_mask);
  if (sigaltstack(&ss, NULL) != 0 || sigaction(SIGSEGV, &sa, NULL) != 0)
  {
    return -1;
  }
  if (guard_hi > guard_lo &&
      mprotect((void *)guard_lo, guard_hi - guard_lo, PROT_NONE) != 0)
  {
    return -1;
  }
  return 0;
}

/* The stack use: from the lowest accessible byte up to the first that no
 * longer holds the pattern, measured from frame_top. */
static uint64_t stack_used(void)
{
  uintptr_t p = guard_hi, end = (uintptr_t)thread_stack + STACK_SIZE;
  while (p < end && *(const uint8_t *)p == PAINT)
  {
    p++;
  }
  return frame_top > p ? (uint64_t)(frame_top - p) : 0;
}

/* Seccomp filters for the calling thread (and threads it creates later):
 * this architecture's ABI only; anything not allowed kills the process. */
#define F_LOAD(off) (struct sock_filter) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (off))
#define F_RET(v) (struct sock_filter) BPF_STMT(BPF_RET | BPF_K, (v))
#define F_JEQ(k, t, f) (struct sock_filter) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (k), (t), (f))
#define NR_OFF offsetof(struct seccomp_data, nr)
#define ARG0_LO offsetof(struct seccomp_data, args)

static int install(struct sock_filter *f, size_t len)
{
  struct sock_fprog prog;
  prog.len = (unsigned short)len;
  prog.filter = f;
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
  {
    return -1;
  }
  return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog);
}

/* The waiting main thread: the system calls in `allowed`. */
static int lock_thread(const long *allowed, size_t k)
{
  struct sock_filter f[16];
  size_t i = 0, a;
  f[i++] = F_LOAD(offsetof(struct seccomp_data, arch));
  f[i++] = F_JEQ(PQV_AUDIT_ARCH, 1, 0);
  f[i++] = F_RET(SECCOMP_RET_KILL_PROCESS);
  f[i++] = F_LOAD(NR_OFF);
  for (a = 0; a < k; a++)
  {
    /* Equal: past the remaining tests and the kill, to the allow. */
    f[i++] = F_JEQ((uint32_t)allowed[a], (uint8_t)(k - a), 0);
  }
  f[i++] = F_RET(SECCOMP_RET_KILL_PROCESS);
  f[i++] = F_RET(SECCOMP_RET_ALLOW);
  return install(f, i);
}

static const long waiting_calls[] = {SYS_futex, SYS_exit_group, SYS_exit, SYS_rt_sigreturn,
                                     SYS_restart_syscall};

/* The verify thread: read on `tok` and write on `ans` (the descriptor is
 * the first argument; the kernel takes it as an unsigned int, so its low 32
 * bits are the whole of it), exit_group, exit, rt_sigreturn. */
static int lock_verify_thread(int tok, int ans)
{
  struct sock_filter f[] = {
      /* 0 */ F_LOAD(offsetof(struct seccomp_data, arch)),
      /* 1 */ F_JEQ(PQV_AUDIT_ARCH, 1, 0),
      /* 2 */ F_RET(SECCOMP_RET_KILL_PROCESS),
      /* 3 */ F_LOAD(NR_OFF),
      /* 4 */ F_JEQ(SYS_exit_group, 9, 0),
      /* 5 */ F_JEQ(SYS_exit, 8, 0),
      /* 6 */ F_JEQ(SYS_rt_sigreturn, 7, 0),
      /* 7 */ F_JEQ(SYS_read, 1, 0),
      /* 8 */ F_JEQ(SYS_write, 2, 4),
      /* 9: read */ F_LOAD(ARG0_LO),
      /* 10 */ F_JEQ((uint32_t)tok, 3, 2),
      /* 11: write */ F_LOAD(ARG0_LO),
      /* 12 */ F_JEQ((uint32_t)ans, 1, 0),
      /* 13 */ F_RET(SECCOMP_RET_KILL_PROCESS),
      /* 14 */ F_RET(SECCOMP_RET_ALLOW),
  };
  return install(f, sizeof f / sizeof f[0]);
}

static long sys_read(int fd, void *b, size_t n)
{
  return syscall(SYS_read, fd, b, n);
}

static long sys_write(int fd, const void *b, size_t n)
{
  return syscall(SYS_write, fd, b, n);
}

/* The calling thread (and threads it starts): on x86_64 RDTSC and RDTSCP
 * fault (PR_SET_TSC; the SIGSEGV kills the child), and CPUID faults where
 * the CPU and kernel support CPUID faulting (best effort: ARCH_SET_CPUID
 * fails with ENODEV elsewhere). aarch64 has neither: CNTVCT_EL0 stays
 * readable from user space, and ID register reads are the kernel's
 * emulation. 0, or -1. */
static int hide_counters(void)
{
#if defined(__x86_64__)
  if (prctl(PR_SET_TSC, PR_TSC_SIGSEGV, 0, 0, 0) != 0)
  {
    return -1;
  }
  (void)syscall(SYS_arch_prctl, ARCH_SET_CPUID, 0);
#endif
  return 0;
}

/* The sandboxed verify thread: the protocol (see the header comment). */
static void *verify_sandboxed(void *arg)
{
  volatile unsigned char marker = 0;
  uint8_t t, a;
  uint64_t s;
  (void)arg;
  frame_top = (uintptr_t)&marker;
  if (arm_guard(frame_top, (uintptr_t)thread_stack) != 0 || hide_counters() != 0)
  {
    _exit(CHILD_SETUP);
  }
  /* The main thread locks itself down first: from the first call into the
   * tree's code on, no thread of this process may make more than its
   * filter allows. */
  while (__atomic_load_n(&go, __ATOMIC_ACQUIRE) == 0)
  {
    syscall(SYS_futex, &go, FUTEX_WAIT_PRIVATE, 0, NULL, NULL, 0);
  }
  if (lock_verify_thread(tok_fd, ans_fd) != 0)
  {
    _exit(CHILD_SETUP);
  }
  a = 'L';
  if (sys_write(ans_fd, &a, 1) != 1)
  {
    _exit(CHILD_SETUP);
  }
  for (;;)
  {
    long g = sys_read(tok_fd, &t, 1);
    int r;
    if (g == 0)
    {
      /* `time`: the token pipe closed after the last case, no stack scan. */
      _exit(0);
    }
    if (g != 1)
    {
      _exit(PROTOCOL);
    }
    if (t == ASK_STACK)
    {
      /* `check`, after the last case: the stack figure. */
      break;
    }
    if (t > 7)
    {
      _exit(PROTOCOL);
    }
    r = pqv_measured(&slot.c);
    a = (uint8_t)(((t & 7u) << 4) | answer_code(r));
    if (sys_write(ans_fd, &a, 1) != 1)
    {
      _exit(PROTOCOL);
    }
  }
  s = stack_used();
  if (sys_write(ans_fd, &s, sizeof s) != (long)sizeof s)
  {
    _exit(PROTOCOL);
  }
  _exit(0);
  return NULL;
}

/* One process: every case, its answer written right after its call. */
static void *verify_in_process(void *arg)
{
  volatile unsigned char marker = 0;
  size_t i;
  (void)arg;
  frame_top = (uintptr_t)&marker;
  if (arm_guard(frame_top, (uintptr_t)thread_stack) != 0)
  {
    die("cannot set up the stack guard");
  }
  for (i = 0; i < n_cases; i++)
  {
    int r;
    char line[2];
    slot_load_mem(i);
#if defined(PQV_CT)
    (void)VALGRIND_MAKE_MEM_UNDEFINED(slot.c.pk, PK_LEN);
    (void)VALGRIND_MAKE_MEM_UNDEFINED(slot.c.sig, SIG_LEN);
    (void)VALGRIND_MAKE_MEM_UNDEFINED(slot.c.msg, MSG_LEN);
#endif
    r = pqv_measured(&slot.c);
#if defined(PQV_CT)
    /* Exemption (1): the verdict itself is public. */
    (void)VALGRIND_MAKE_MEM_DEFINED(&r, sizeof r);
#endif
    line[0] = (char)('0' + answer_code(r));
    line[1] = '\n';
    if (write(1, line, 2) != 2)
    {
      die("cannot write stdout");
    }
  }
  return NULL;
}

static void start_thread(pthread_t *t, void *(*fn)(void *))
{
  pthread_attr_t attr;
  int err;
  if (pthread_attr_init(&attr) != 0 ||
      pthread_attr_setstack(&attr, thread_stack, STACK_SIZE) != 0)
  {
    if (sandboxed)
    {
      _exit(CHILD_SETUP);
    }
    die("cannot set the thread's stack");
  }
  err = pthread_create(t, &attr, fn, NULL);
  if (err != 0)
  {
    if (sandboxed)
    {
      _exit(CHILD_SETUP);
    }
    errno = err;
    die("cannot start the verify thread");
  }
}

/* The verify thread's stack (painted) and its signal stack, made once by
 * the supervisor: a child changes only its own copy-on-write pages. */
static void make_stacks(void)
{
  thread_stack = mmap(NULL, STACK_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  alt_stack = mmap(NULL, ALT_STACK_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (thread_stack == MAP_FAILED || alt_stack == MAP_FAILED)
  {
    die("out of memory");
  }
  memset(thread_stack, PAINT, STACK_SIZE);
}

/* ---------------------------------------------------------------- the sandbox */

static void close_range_or_loop(unsigned lo, unsigned hi)
{
  if (lo > hi)
  {
    return;
  }
#if defined(SYS_close_range)
  if (syscall(SYS_close_range, lo, hi, 0) == 0)
  {
    return;
  }
#endif
  {
    unsigned fd;
    for (fd = lo; fd <= hi && fd < 65536; fd++)
    {
      close((int)fd);
    }
  }
}

static size_t read_full(int fd, void *b, size_t len);

/* The runner's own file, opened before anything else in the sandboxed
 * modes: every child execs exactly these bytes. */
static int exe_fd = -1;

/* The forked child, before its exec: never returns. Only system calls (and
 * thin libc wrappers of them) run here. */
static void child_exec(pid_t parent, int tok_r, int ans_w)
{
  static char *const argv[] = {(char *)CHILD_ARGV0, NULL};
  static char *const envp[] = {(char *)CHILD_ENV, NULL};
  struct rlimit no_core = {0, 0};
  int t, a, s, e;
  if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0 || getppid() != parent ||
      setrlimit(RLIMIT_CORE, &no_core) != 0)
  {
    _exit(CHILD_SETUP);
  }
  /* Above the fixed numbers first, so no dup2 below closes another. */
  t = fcntl(tok_r, F_DUPFD, 10);
  a = fcntl(ans_w, F_DUPFD, 10);
  s = fcntl(slot_fd, F_DUPFD, 10);
  e = fcntl(exe_fd, F_DUPFD, 10);
  if (t < 0 || a < 0 || s < 0 || e < 0 || dup2(t, CHILD_TOK) != CHILD_TOK ||
      dup2(a, CHILD_ANS) != CHILD_ANS || dup2(s, CHILD_SLOT) != CHILD_SLOT ||
      dup2(e, CHILD_EXE) != CHILD_EXE || fcntl(CHILD_EXE, F_SETFD, FD_CLOEXEC) != 0)
  {
    _exit(CHILD_SETUP);
  }
  close_range_or_loop(0, CHILD_TOK - 1);
  close_range_or_loop(CHILD_EXE + 1, ~0U);
  syscall(SYS_execveat, CHILD_EXE, "", argv, envp, AT_EMPTY_PATH);
  _exit(CHILD_SETUP);
}

/* The fresh child: unmaps the vDSO and the vvar pages (the clock data and
 * the clock code a plain load or call could reach), after reading where they
 * are from /proc/self/maps. From here on the child calls no libc function
 * that uses the vDSO: only raw system calls (glibc's syscall()) and _exit.
 * On x86_64 the signal return path is glibc's own restorer; on aarch64 it is
 * the vDSO's, so a signal handler that returns faults again (the child's
 * only handler, on_segv, either exits or returns into the default action:
 * the child dies of SIGSEGV either way). 0, or -1. */
static int unmap_vdso(void)
{
  static char buf[32768];
  uintptr_t lo[8], hi[8];
  size_t len = 0, n = 0, i;
  char *l;
  int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
  if (fd < 0)
  {
    return -1;
  }
  for (;;)
  {
    ssize_t g = read(fd, buf + len, sizeof buf - 1 - len);
    if (g < 0 && errno == EINTR)
    {
      continue;
    }
    if (g <= 0)
    {
      break;
    }
    len += (size_t)g;
    if (len >= sizeof buf - 1)
    {
      close(fd);
      return -1;
    }
  }
  close(fd);
  buf[len] = 0;
  for (l = buf; *l != 0;)
  {
    char *end = strchr(l, '\n'), *name;
    if (end != NULL)
    {
      *end = 0;
    }
    name = strrchr(l, ' ');
    if (name != NULL && (strcmp(name + 1, "[vdso]") == 0 || strncmp(name + 1, "[vvar", 5) == 0))
    {
      char *dash;
      if (n == sizeof lo / sizeof lo[0])
      {
        return -1;
      }
      lo[n] = (uintptr_t)strtoull(l, &dash, 16);
      if (*dash != '-')
      {
        return -1;
      }
      hi[n] = (uintptr_t)strtoull(dash + 1, NULL, 16);
      n++;
    }
    if (end == NULL)
    {
      break;
    }
    l = end + 1;
  }
  memset(buf, 0, sizeof buf);
  for (i = 0; i < n; i++)
  {
    if (hi[i] <= lo[i] || munmap((void *)lo[i], hi[i] - lo[i]) != 0)
    {
      return -1;
    }
  }
  return 0;
}

/* The sandboxed child after its exec (argv {"pqv-child"}): never returns.
 * Any failure here is before 'L', so the supervisor counts it as its own. */
static void child_main(void)
{
  static uint32_t never;
  uint8_t code;
  size_t p;
  uint8_t *b;
  pthread_t t;
  sandboxed = 1;
  tok_fd = CHILD_TOK;
  ans_fd = CHILD_ANS;
  if (read_full(CHILD_TOK, &code, 1) != 1 || (pqv_entry = entry_by_code(code)) == NULL)
  {
    _exit(CHILD_SETUP);
  }
  /* The slot: read-only (the memfd is sealed against writable mappings). */
  p = (size_t)sysconf(_SC_PAGESIZE);
  b = mmap(NULL, 6 * p, PROT_READ, MAP_SHARED, CHILD_SLOT, 0);
  if (b == MAP_FAILED || slot_set(b, p) != 0 || close(CHILD_SLOT) != 0)
  {
    _exit(CHILD_SETUP);
  }
  thread_stack = mmap(NULL, STACK_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  alt_stack = mmap(NULL, ALT_STACK_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (thread_stack == MAP_FAILED || alt_stack == MAP_FAILED)
  {
    _exit(CHILD_SETUP);
  }
  memset(thread_stack, PAINT, STACK_SIZE);
  if (unmap_vdso() != 0 || hide_counters() != 0)
  {
    _exit(CHILD_SETUP);
  }
  start_thread(&t, verify_sandboxed);
  if (lock_thread(waiting_calls, sizeof waiting_calls / sizeof waiting_calls[0]) != 0)
  {
    _exit(CHILD_SETUP);
  }
  __atomic_store_n(&go, 1, __ATOMIC_RELEASE);
  syscall(SYS_futex, &go, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
  /* The verify thread ends the process (exit_group). */
  for (;;)
  {
    syscall(SYS_futex, &never, FUTEX_WAIT_PRIVATE, 0, NULL, NULL, 0);
  }
}

static uint64_t now_ns(void)
{
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

static const char *signal_note(int sig)
{
  switch (sig)
  {
  case SIGSYS:
    return " (SIGSYS: a system call the sandbox forbids)";
  case SIGSEGV:
    return " (SIGSEGV)";
  case SIGBUS:
    return " (SIGBUS)";
  case SIGILL:
    return " (SIGILL)";
  case SIGKILL:
    return " (SIGKILL)";
  default:
    return "";
  }
}

/* The candidate's failure at case `i` (i == n: after the last case): one
 * line on stderr, exit `code`. */
static void child_failed(int code, size_t i, size_t n, const char *what)
{
  if (i < n)
  {
    fprintf(stderr, "runner: case %zu: %s\n", i, what);
  }
  else
  {
    fprintf(stderr, "runner: after the last case: %s\n", what);
  }
  exit(code);
}

/* read(2) of exactly `len` bytes; returns what it got (short: end of file). */
static size_t read_full(int fd, void *b, size_t len)
{
  size_t got = 0;
  while (got < len)
  {
    ssize_t g = read(fd, (uint8_t *)b + got, len - got);
    if (g < 0 && errno == EINTR)
    {
      continue;
    }
    if (g <= 0)
    {
      break;
    }
    got += (size_t)g;
  }
  return got;
}

enum broke
{
  OK,
  GONE,      /* the child stopped reading or answering */
  MALFORMED, /* an answer byte out of order or out of range */
  NO_STACK,  /* no stack figure after the last answer */
  EXTRA      /* more bytes than the protocol's */
};

/* The supervisor's light filter (defence in depth: no tree code is meant to
 * run in this process, and the object checks refuse constructors, init
 * arrays and ifuncs). Every child inherits it under its own. It kills a
 * signal to any process but this one (kill, tgkill; the supervisor stops a
 * child through its pidfd, which pidfd_send_signal takes), tkill, ptrace,
 * process_vm_*, pidfd_open, pidfd_getfd, sockets, execve (the children are
 * started with execveat), an open that could write, create or truncate a
 * file, and every call that creates, removes, renames, links or changes
 * the mode or owner of a file; anything else is allowed. read and write
 * are tested first: they are the protocol's per-case calls. */
static struct sock_filter sup[128];
static size_t nsup;

static void sup_emit(struct sock_filter f)
{
  if (nsup >= sizeof sup / sizeof sup[0])
  {
    errno = 0;
    die("the supervisor's filter is too long");
  }
  sup[nsup++] = f;
}

static void sup_deny(long nr)
{
  sup_emit(F_JEQ((uint32_t)nr, 0, 1));
  sup_emit(F_RET(SECCOMP_RET_KILL_PROCESS));
}

/* nr allowed when the low word of argument `arg` equals `v`, else killed. */
static void sup_only_arg(long nr, unsigned arg, uint32_t v)
{
  sup_emit(F_JEQ((uint32_t)nr, 0, 4));
  sup_emit(F_LOAD(ARG0_LO + 8 * arg));
  sup_emit(F_JEQ(v, 1, 0));
  sup_emit(F_RET(SECCOMP_RET_KILL_PROCESS));
  sup_emit(F_RET(SECCOMP_RET_ALLOW));
}

/* nr allowed when argument `arg` has none of `mask`, else killed. */
static void sup_flags_clear(long nr, unsigned arg, uint32_t mask)
{
  sup_emit(F_JEQ((uint32_t)nr, 0, 4));
  sup_emit(F_LOAD(ARG0_LO + 8 * arg));
  sup_emit((struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, mask, 0, 1));
  sup_emit(F_RET(SECCOMP_RET_KILL_PROCESS));
  sup_emit(F_RET(SECCOMP_RET_ALLOW));
}

#if !defined(__O_TMPFILE)
#define __O_TMPFILE 020000000
#endif
#define WRITE_OPEN (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND | __O_TMPFILE)

static void lock_supervisor(void)
{
  static const long deny[] = {
    SYS_ptrace, SYS_process_vm_readv, SYS_process_vm_writev, SYS_socket, SYS_socketpair,
    SYS_execve, SYS_tkill, SYS_unlinkat, SYS_linkat, SYS_symlinkat, SYS_mkdirat, SYS_mknodat,
    SYS_fchmodat, SYS_fchownat, SYS_fchmod, SYS_fchown, SYS_truncate,
#if defined(SYS_renameat)
    SYS_renameat,
#endif
#if defined(SYS_renameat2)
    SYS_renameat2,
#endif
#if defined(SYS_pidfd_open)
    SYS_pidfd_open,
#endif
#if defined(SYS_pidfd_getfd)
    SYS_pidfd_getfd,
#endif
#if defined(__x86_64__)
    SYS_unlink, SYS_rmdir, SYS_rename, SYS_link, SYS_symlink, SYS_mkdir, SYS_mknod, SYS_chmod,
    SYS_chown, SYS_lchown, SYS_creat,
#endif
  };
  size_t i;
  struct sock_fprog prog;
  nsup = 0;
  sup_emit(F_LOAD(offsetof(struct seccomp_data, arch)));
  sup_emit(F_JEQ(PQV_AUDIT_ARCH, 1, 0));
  sup_emit(F_RET(SECCOMP_RET_KILL_PROCESS));
  sup_emit(F_LOAD(NR_OFF));
#if defined(__x86_64__)
  sup_emit((struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000, 0, 1));
  sup_emit(F_RET(SECCOMP_RET_KILL_PROCESS));
#endif
  sup_emit(F_JEQ(SYS_read, 1, 0));
  sup_emit(F_JEQ(SYS_write, 0, 1));
  sup_emit(F_RET(SECCOMP_RET_ALLOW));
  for (i = 0; i < sizeof deny / sizeof deny[0]; i++)
  {
    sup_deny(deny[i]);
  }
  sup_only_arg(SYS_kill, 0, (uint32_t)getpid());
  sup_only_arg(SYS_tgkill, 0, (uint32_t)getpid());
  sup_flags_clear(SYS_openat, 2, WRITE_OPEN);
#if defined(__x86_64__)
  sup_flags_clear(SYS_open, 1, WRITE_OPEN);
#endif
  sup_emit(F_RET(SECCOMP_RET_ALLOW));
  prog.len = (unsigned short)nsup;
  prog.filter = sup;
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
      syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) != 0)
  {
    die("cannot install the supervisor's filter");
  }
}

/* Stops a child through its pidfd. */
static void kill_child(int pidfd)
{
  (void)syscall(SYS_pidfd_send_signal, pidfd, SIGKILL, NULL, 0);
}

/* A child, by clone with a pidfd (so the supervisor's filter can refuse
 * kill of other processes): it goes straight to child_exec. */
static pid_t spawn_child(int tok_r, int ans_w, int *pidfd)
{
  pid_t parent = getpid();
  int pfd = -1;
  long r = syscall(SYS_clone, (unsigned long)(CLONE_PIDFD | SIGCHLD), NULL, &pfd, NULL, NULL);
  if (r < 0)
  {
    die("cannot start a child (clone)");
  }
  if (r == 0)
  {
    child_exec(parent, tok_r, ans_w);
  }
  if (pfd < 0)
  {
    die("no pidfd for the child");
  }
  *pidfd = pfd;
  return (pid_t)r;
}

/* The CPU time the child's threads have used so far (ns), from
 * /proc/<pid>/task/<tid>/schedstat (its first field, sum_exec_runtime), when
 * it has exactly the two threads it has at 'L'; 0 when it cannot tell. */
static uint64_t child_cpu(pid_t pid)
{
  char path[96], line[128];
  DIR *d;
  struct dirent *de;
  uint64_t sum = 0;
  int threads = 0, bad = 0;
  snprintf(path, sizeof path, "/proc/%d/task", (int)pid);
  d = opendir(path);
  if (d == NULL)
  {
    return 0;
  }
  while ((de = readdir(d)) != NULL)
  {
    ssize_t g;
    int fd;
    char *end;
    unsigned long long v;
    if (de->d_name[0] < '0' || de->d_name[0] > '9')
    {
      continue;
    }
    snprintf(path, sizeof path, "/proc/%d/task/%.20s/schedstat", (int)pid, de->d_name);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    g = fd < 0 ? -1 : read(fd, line, sizeof line - 1);
    if (fd >= 0)
    {
      close(fd);
    }
    if (g <= 0)
    {
      bad = 1;
      break;
    }
    line[g] = 0;
    v = strtoull(line, &end, 10);
    if (end == line || *end != ' ')
    {
      bad = 1;
      break;
    }
    sum += (uint64_t)v;
    threads++;
  }
  closedir(d);
  return bad || threads != 2 ? 0 : sum;
}

/* One sandboxed run over the cases, its child running entry `code`: the
 * answers (one byte each, 0/1/2), the stack use (`want_stack`: `check`;
 * else no stack figure is asked for), its CPU and wall time from 'L'. Every
 * failure exits: the child's after the first token with CHILD_FAILED or
 * STACK_OVER, any other with RUNNER_FAILED. */
static void sandboxed_run(char code, int want_stack, uint8_t *answers, uint64_t *stack,
                          uint64_t *cpu_ns, uint64_t *wall_ns)
{
  size_t n = n_cases, i = 0;
  struct rusage ru;
  int tok[2], ans[2], st = 0, pidfd = -1;
  enum broke broke = OK;
  uint8_t b;
  pid_t pid, w;
  uint64_t t0, at_l, total;
  char what[160];
  slot_make_memfd();
  if (pipe2(tok, O_CLOEXEC) != 0 || pipe2(ans, O_CLOEXEC) != 0)
  {
    die("cannot make a pipe");
  }
  if (fflush(stdout) != 0 || fflush(stderr) != 0)
  {
    die("cannot write stdout");
  }
  pid = spawn_child(tok[0], ans[1], &pidfd);
  close(tok[0]);
  close(ans[1]);
  /* Set-up: the entry's byte; 'L' once the child has locked itself down.
   * Before the first token, nothing of the tree's code can have run. */
  if (write(tok[1], &code, 1) != 1 || read_full(ans[0], &b, 1) != 1 || b != 'L' ||
      (at_l = child_cpu(pid)) == 0)
  {
    kill_child(pidfd);
    do
    {
      w = waitpid(pid, &st, 0);
    } while (w < 0 && errno == EINTR);
    errno = 0;
    snprintf(what, sizeof what,
             "the sandbox could not be set up (child %s %d, or its CPU time unreadable)",
             WIFSIGNALED(st) ? "signal" : "exit",
             WIFSIGNALED(st) ? WTERMSIG(st) : WEXITSTATUS(st));
    die(what);
  }
  t0 = now_ns();
  for (i = 0; i < n; i++)
  {
    uint8_t t = (uint8_t)(i & 7u);
    if (slot_load_fd(i) != 0)
    {
      kill_child(pidfd);
      die("cannot copy a case into the slot");
    }
    if (write(tok[1], &t, 1) != 1 || read_full(ans[0], &b, 1) != 1)
    {
      broke = GONE;
      break;
    }
    if ((b >> 4) != t || (b & 15u) > 2)
    {
      broke = MALFORMED;
      break;
    }
    answers[i] = (uint8_t)(b & 15u);
  }
  if (broke == OK && want_stack)
  {
    b = ASK_STACK;
    if (write(tok[1], &b, 1) != 1)
    {
      broke = NO_STACK;
    }
  }
  close(tok[1]);
  if (broke == OK)
  {
    if (want_stack && read_full(ans[0], stack, sizeof *stack) != sizeof *stack)
    {
      broke = NO_STACK;
    }
    else if (read_full(ans[0], &b, 1) != 0)
    {
      broke = EXTRA;
    }
  }
  if (broke == MALFORMED || broke == EXTRA)
  {
    kill_child(pidfd);
  }
  do
  {
    w = wait4(pid, &st, 0, &ru);
  } while (w < 0 && errno == EINTR);
  *wall_ns = now_ns() - t0;
  if (w != pid)
  {
    die("cannot wait for the child");
  }
  close(pidfd);
  close(ans[0]);
  slot_free();
  total = ((uint64_t)ru.ru_utime.tv_sec + (uint64_t)ru.ru_stime.tv_sec) * 1000000000u +
          ((uint64_t)ru.ru_utime.tv_usec + (uint64_t)ru.ru_stime.tv_usec) * 1000u;
  /* wait4's total has microsecond steps: never below 1 ns. */
  *cpu_ns = total > at_l ? total - at_l : 1;
  if (broke == MALFORMED)
  {
    child_failed(CHILD_FAILED, i, n,
                 "the verify's process wrote an answer byte the protocol does not allow (out of "
                 "order or out of range)");
  }
  if (broke == EXTRA)
  {
    child_failed(CHILD_FAILED, n, n,
                 "the verify's process wrote more bytes than the protocol's answers");
  }
  if (WIFSIGNALED(st))
  {
    snprintf(what, sizeof what, "the verify was killed by signal %d%s", WTERMSIG(st),
             signal_note(WTERMSIG(st)));
    child_failed(CHILD_FAILED, i, n, what);
  }
  if (!WIFEXITED(st))
  {
    child_failed(CHILD_FAILED, i, n, "the verify's process ended oddly");
  }
  switch (WEXITSTATUS(st))
  {
  case 0:
    break;
  case STACK_OVER:
    child_failed(STACK_OVER, i, n,
                 "stack over " STR(PQV_STACK_LIMIT) " bytes: the verify reached the guard below "
                                                    "the limit");
    break;
  case INPUT_WRITE:
    child_failed(CHILD_FAILED, i, n, "the verify wrote to its read-only inputs (SIGSEGV)");
    break;
  case PAST_END:
    child_failed(CHILD_FAILED, i, n, "the verify read or wrote past the end of an input (SIGSEGV)");
    break;
  default:
    snprintf(what, sizeof what, "the verify's process exited %d", WEXITSTATUS(st));
    child_failed(CHILD_FAILED, i, n, what);
  }
  if (broke != OK)
  {
    child_failed(CHILD_FAILED, i, n, "the verify's process exited before every answer was written");
  }
}

/* Supervisor and children on one CPU. */
static void pin(int cpu)
{
  cpu_set_t set;
  if (cpu < 0 || cpu >= CPU_SETSIZE)
  {
    die("cannot tell which CPU this is");
  }
  CPU_ZERO(&set);
  CPU_SET(cpu, &set);
  if (sched_setaffinity(0, sizeof set, &set) != 0)
  {
    die("cannot pin to the CPU");
  }
}

/* The sandboxed modes' start: the runner's own file opened first, the
 * supervisor's filter, the cases into the memfd. */
static void sandbox_setup(void)
{
  exe_fd = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
  if (exe_fd < 0)
  {
    die("cannot open /proc/self/exe");
  }
  lock_supervisor();
  read_cases();
  store_to_memfd();
  /* A child that is gone makes a write to its pipe fail (EPIPE) instead of
   * killing the supervisor. */
  signal(SIGPIPE, SIG_IGN);
}

/* ---------------------------------------------------------------- modes */

/* In this process (Valgrind, check-plain, the sanitizer build). */
static int check_plain(void)
{
  pthread_t t;
  uint64_t stack;
  read_cases();
  store_lock();
  slot_make_private();
  if (slot_fields(PROT_READ) != 0)
  {
    die("mprotect");
  }
  make_stacks();
  printf("ready\n");
  if (fflush(stdout) != 0)
  {
    die("cannot write stdout");
  }
  /* From here on, the tree's code runs in this process. */
  start_thread(&t, verify_in_process);
  if (pthread_join(t, NULL) != 0)
  {
    die("cannot join the verify thread");
  }
  if (guard_hi > guard_lo &&
      mprotect((void *)guard_lo, guard_hi - guard_lo, PROT_READ | PROT_WRITE) != 0)
  {
    die("cannot lift the stack guard");
  }
  /* Under memcheck the dead thread's stack is no longer addressable (and
   * what lies below its deepest frame is undefined): the scan reads it as
   * plain bytes. Natively this does nothing. */
  (void)VALGRIND_MAKE_MEM_DEFINED(thread_stack, STACK_SIZE);
  guard_hi = (uintptr_t)thread_stack;
  stack = stack_used();
  printf("stack %llu\n", (unsigned long long)stack);
  if (fflush(stdout) != 0)
  {
    die("cannot write stdout");
  }
  return 0;
}

static int check_sandboxed(void)
{
  uint8_t *answers;
  uint64_t cpu, wall, stack = 0;
  size_t i;
  sandbox_setup();
  pin(sched_getcpu());
  answers = calloc(n_cases ? n_cases : 1, 1);
  if (answers == NULL)
  {
    die("out of memory");
  }
  printf("sandbox\n");
  sandboxed_run(path_code(pqv_entry), 1, answers, &stack, &cpu, &wall);
  for (i = 0; i < n_cases; i++)
  {
    printf("%d\n", (int)answers[i]);
  }
  printf("stack %llu\n", (unsigned long long)stack);
  if (fflush(stdout) != 0)
  {
    die("cannot write stdout");
  }
  return 0;
}

/* Pinned to `cpu`: `children` sandboxed runs, one after another. */
static int timing(long children, long cpu)
{
  uint8_t *answers;
  size_t i;
  long k;
  sandbox_setup();
  pin((int)cpu);
  answers = calloc(n_cases ? n_cases : 1, 1);
  if (answers == NULL)
  {
    die("out of memory");
  }
  printf("sandbox\n");
  for (k = 0; k < children; k++)
  {
    uint64_t cpu_ns, wall_ns, stack = 0;
    sandboxed_run(path_code(pqv_entry), 0, answers, &stack, &cpu_ns, &wall_ns);
    printf("run %llu %llu", (unsigned long long)cpu_ns, (unsigned long long)wall_ns);
    for (i = 0; i < n_cases; i++)
    {
      printf(" %d", (int)answers[i]);
    }
    printf("\n");
  }
  if (fflush(stdout) != 0)
  {
    die("cannot write stdout");
  }
  return 0;
}

static long number(const char *s, long lo, long hi)
{
  char *end;
  long v = strtol(s, &end, 10);
  if (*s == 0 || *end != 0 || v < lo || v > hi)
  {
    errno = EINVAL;
    die("usage: a number out of range");
  }
  return v;
}

int main(int argc, char **argv)
{
  if (argc == 1 && strcmp(argv[0], CHILD_ARGV0) == 0)
  {
    /* A sandboxed child, exec'd by its supervisor. */
    child_main();
  }
  if (argc == 2 && strcmp(argv[1], "entries") == 0)
  {
#if defined(PQV_NATIVE)
    printf("native %s\n", PQV_NATIVE != NULL ? PQV_NATIVE_NAME : "none");
#else
    printf("native none\n");
#endif
    return fflush(stdout) == 0 ? 0 : RUNNER_FAILED;
  }
  if (argc >= 3)
  {
    pqv_entry = entry_for(argv[1]);
    if (argc == 3 && strcmp(argv[2], "check-plain") == 0)
    {
      return check_plain();
    }
    if (argc == 3 && strcmp(argv[2], "check") == 0)
    {
#if defined(__SANITIZE_ADDRESS__)
      return check_plain();
#else
      return RUNNING_ON_VALGRIND ? check_plain() : check_sandboxed();
#endif
    }
    if (argc == 5 && strcmp(argv[2], "time") == 0 && !RUNNING_ON_VALGRIND)
    {
      return timing(number(argv[3], 1, MAX_CHILDREN), number(argv[4], 0, CPU_SETSIZE - 1));
    }
  }
  errno = EINVAL;
  die("usage: run entries | run <portable|native|empty> check | run <portable|native|empty> "
      "check-plain | run <portable|native|empty> time <children> <cpu>  (cases on stdin; time "
      "never under Valgrind)");
  return RUNNER_FAILED;
}
