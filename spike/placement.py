#!/usr/bin/env python3
# Spike only: does a runner's time depend on which file (which page-cache
# pages) it is executed from?
#
# usage: placement.py <workspace> <rounds> <cpu> <cases-file> <memexec>
#
# Arms (every one byte-identical to judge/bin/ref/gcc unless named):
#   c0..c7   eight copies in distinct files (new inodes, new page-cache pages)
#   h1..h3   hard links to c0 (same inode, same pages; paths of 2 to ~180 chars)
#   ref, cand          judge/bin/ref/gcc and .bin/gcc (the A/A pair of phase 0)
#   ref48, cand48      judge/bin/ref/gcc-48 and .bin/gcc-48 (phase 3's pair)
#   g0..g3   four copies written 4 KiB at a time, each page alternating with
#            a 4 KiB write to a junk file (physically scattered pages)
#   fkeep    per round a fresh one-write copy, kept to the end
#   gkeep    per round a fresh scattered copy, kept to the end
#   (fdel, mem: run g4a only)
# Each run: `<exe> native time 5 <cpu> < cases`; value = least child CPU ns
# per case, minus the `empty` calibration (net, as the bench does).
# Order per round: rotated by the round, reversed on odd rounds.
import math, os, random, shutil, statistics as st, subprocess, sys, time

ws, R, cpu, cases, memexec = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
D = "/tmp/pl"
shutil.rmtree(D, ignore_errors=True)
os.makedirs(D + "/c"); os.makedirs(D + "/f"); os.makedirs(D + "/x")
src = os.path.join(ws, "judge/bin/ref/gcc")
blob = open(src, "rb").read()
print(f"PL runner size {len(blob)} bytes")

def write_copy(p):
    with open(p, "wb") as f:
        f.write(blob)
    os.chmod(p, 0o755)

junk = open(D + "/junk", "wb")
def write_scattered(p):
    with open(p, "wb") as f:
        for i in range(0, len(blob), 4096):
            f.write(blob[i:i + 4096]); f.flush()
            junk.write(b"j" * 4096); junk.flush()
    os.chmod(p, 0o755)

for k in range(4):
    write_copy(f"{D}/c/c{k}")
    write_scattered(f"{D}/c/g{k}")
long = D + "/" + "l" * 60 + "/" + "m" * 60 + "/" + "n" * 40
os.makedirs(long)
links = {"h1": D + "/h", "h3": long + "/h3"}
for p in links.values():
    os.link(f"{D}/c/c0", p)
fixed = {f"c{k}": f"{D}/c/c{k}" for k in range(4)}
fixed.update({f"g{k}": f"{D}/c/g{k}" for k in range(4)})
fixed.update(links)
fixed["ref"] = os.path.join(ws, "judge/bin/ref/gcc")
fixed["cand"] = os.path.join(ws, ".bin/gcc")
fixed["ref48"] = os.path.join(ws, "judge/bin/ref/gcc-48")
fixed["cand48"] = os.path.join(ws, ".bin/gcc-48")
same = [a for a in fixed if a not in ("ref48", "cand48")]
plain = [a for a in same if not a.startswith("g")]  # identical to ref/gcc
inp = open(cases, "rb").read()

def run(argv, word="native"):
    for attempt in range(5):
        o = subprocess.run(argv + [word, "time", "5", cpu], input=inp, capture_output=True)
        if o.returncode == 0:
            break
        time.sleep(0.05)
    else:
        sys.exit(f"PL run failed: {argv} {o.returncode} {o.stderr[-300:]}")
    v = [int(l.split()[1]) for l in o.stdout.decode().splitlines() if l.startswith("run ")]
    return min(v) / 1024.0

empty = min(run([fixed["c0"]], "empty") for _ in range(5))
print(f"PL empty {empty:.1f} ns/case")
arms = list(fixed) + ["fkeep", "gkeep"]
data = {a: [] for a in arms}
t0 = time.time()
for r in range(R):
    order = arms[r % len(arms):] + arms[:r % len(arms)]
    if r % 2:
        order.reverse()
    for a in order:
        if a in fixed:
            v = run([fixed[a]])
        elif a == "fkeep":
            p = f"{D}/f/k{r}"; write_copy(p); v = run([p])
        else:
            p = f"{D}/f/g{r}"; write_scattered(p); v = run([p])
        data[a].append(v - empty)
        print(f"PL {r} {a} {v - empty:.2f}")
print(f"PL {R} rounds in {time.time() - t0:.0f} s")

# Round-normalised logs: minus the round's mean over the arms identical to ref/gcc.
L = {a: [math.log(x) for x in data[a]] for a in arms}
norm = [st.mean(L[a][r] for a in plain) for r in range(R)]
N = {a: [L[a][r] - norm[r] for r in range(R)] for a in arms}
bip = lambda x: (math.exp(x) - 1) * 1e4
within = math.sqrt(st.mean(st.variance(N[a]) for a in same))
se = within / math.sqrt(R)
m = {a: st.mean(N[a]) for a in arms}
print(f"SUM within-file sd of one run {within*1e4:.1f} bips; SE of an arm's mean {se*1e4:.1f} bips ({R} rounds)")
print("SUM arm means vs c0 (bips): " + " ".join(f"{a} {bip(m[a]-m['c0']):+.1f}" for a in arms))
def spread(group):
    ms = [m[a] for a in group]
    return st.stdev(ms) * 1e4, (max(ms) - min(ms)) * 1e4
def anova(group):
    k, n = len(group), R
    gm = st.mean(m[a] for a in group)
    msb = n * sum((m[a] - gm) ** 2 for a in group) / (k - 1)
    msw = st.mean(st.variance(N[a]) for a in group)
    return msb / msw
cg = [f"c{k}" for k in range(4)]
gg = [f"g{k}" for k in range(4)]
hg = ["c0", "h1", "h3"]
for name, g in [("copies c0..c3", cg), ("scattered g0..g3", gg), ("links c0,h1,h3", hg)]:
    s, rg = spread(g)
    print(f"SUM {name}: sd of means {s:.1f} bips (noise alone ~{se*1e4:.1f}), range {rg:.1f} bips, F({len(g)-1},{len(g)*(R-1)}) = {anova(g):.1f}")
print(f"SUM A/A pairs: cand vs ref (phase 0) {bip(m['cand']-m['ref']):+.1f} bips, cand48 vs ref48 (phase 3) {bip(m['cand48']-m['ref48']):+.1f} bips (SE of a difference {se*1.414e4:.1f})")
d = st.mean(m[a] for a in gg) - st.mean(m[a] for a in cg)
print(f"SUM scattered minus one-write copies: {bip(d):+.1f} bips (SE {se*1e4/math.sqrt(2):.1f}); fresh: gkeep minus fkeep {bip(m['gkeep']-m['fkeep']):+.1f} (SE {se*1.414e4:.1f})")
for a in ["fkeep", "gkeep"]:
    sd = st.stdev(N[a])
    extra = math.sqrt(max(sd ** 2 - within ** 2, 0))
    print(f"SUM {a}: sd over rounds {sd*1e4:.1f} bips vs within-file {within*1e4:.1f}: implied between-placement sd {extra*1e4:.1f}; mean vs c0 {bip(m[a]-m['c0']):+.1f}")
bs = math.sqrt(max(st.variance([m[a] for a in cg]) - se ** 2, 0))
print(f"SUM implied between-copy sd (copies, noise removed) {bs*1e4:.1f} bips")
