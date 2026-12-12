#!/usr/bin/env python3
# Spike only (as root): guest page frames of each file's page-cache pages.
# Prints per file: pages, runs of physically contiguous frames, longest run.
import mmap, os, struct, sys
for p in sys.argv[1:]:
    fd = os.open(p, os.O_RDONLY); n = os.fstat(fd).st_size; pages = (n + 4095) // 4096
    m = mmap.mmap(fd, n, prot=mmap.PROT_READ)
    for i in range(pages): m[i * 4096]
    # find the mapping's address via /proc/self/maps
    base = None
    for l in open("/proc/self/maps"):
        if l.rstrip().endswith(os.path.realpath(p)):
            base = int(l.split("-")[0], 16); break
    pm = open("/proc/self/pagemap", "rb"); pf = []
    for i in range(pages):
        pm.seek(((base + i * 4096) // 4096) * 8); e = struct.unpack("<Q", pm.read(8))[0]
        pf.append(e & ((1 << 55) - 1) if e >> 63 else None)
    runs, longest, cur = 0, 0, 0
    for i, f in enumerate(pf):
        if i and f is not None and pf[i - 1] is not None and f == pf[i - 1] + 1: cur += 1
        else: runs += 1; cur = 1
        longest = max(longest, cur)
    print(f"PFN {p}: {pages} pages, {runs} contiguous runs, longest {longest}, first frame {pf[0]:#x}" if pf[0] else f"PFN {p}: {pages} pages, {runs} runs, longest {longest}")
