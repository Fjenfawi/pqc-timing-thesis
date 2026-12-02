"""
scan_binaries.py - static scan of the compiled Kyber programs (Step 8)

Usage:  python analysis/scan_binaries.py            (run from ~/thesis)

For every program in builds/ named <version>_k3_<compiler>_<level> it reads the
machine code (objdump) of the sensitive functions and counts:
  DIV  - integer division instructions (div / idiv): KyberSlash-type risk
  BR   - conditional jumps placed directly after a bit test (bt / test), and
         sign-bit jumps (js / jns): the clangover pattern, a branch that
         depends on one data bit
         (instructions that do not change the flags, such as mov, are skipped
         when looking back for the bit test). Loop jumps follow a compare
         (cmp) and are therefore not counted.
Result: table on screen and data/processed/scan_x86.csv
"""
import csv, glob, os, re, subprocess

FUNCS = ["poly_tomsg", "poly_frommsg", "poly_compress", "polyvec_compress"]
NAME = re.compile(r"^(?P<ver>.+)_k3_(?P<cc>[a-z]+-\d+)_(?P<opt>O[0-3s])$")
DIV = re.compile(r"^i?div[bwlq]?$")
NOFLAGS = ("mov", "lea", "nop", "push", "pop", "cmov", "set", "data16", "cs", "endbr")

def scan(path):
    """return {function: (div_count, bit_branch_count)}"""
    asm = subprocess.run(["objdump", "-d", "--no-show-raw-insn", path],
                         capture_output=True, text=True).stdout
    res, cur, prev = {}, None, ""
    for line in asm.splitlines():
        m = re.match(r"^[0-9a-f]+ <(.+)>:$", line)
        if m:                                   # start of a new function
            name = m.group(1)
            cur = next((f for f in FUNCS if name.endswith("_" + f)), None)
            if cur: res[cur] = [0, 0]
            prev = ""
            continue
        if cur is None or "\t" not in line:
            continue
        mnem = line.split("\t")[1].split()[0] if line.split("\t")[1].split() else ""
        if DIV.match(mnem):
            res[cur][0] += 1
        if mnem in ("js", "jns") or (mnem.startswith("j") and mnem != "jmp" and prev.startswith(("bt", "test"))):
            res[cur][1] += 1
        if not mnem.startswith(NOFLAGS):        # remember the last flag-setting instruction
            prev = mnem
    return res

rows = []
for path in sorted(glob.glob("builds/*")):
    m = NAME.match(os.path.basename(path))
    if not m:
        continue
    r = scan(path)
    for f in FUNCS:
        d, b = r.get(f, [0, 0])
        rows.append([m["ver"], m["cc"], m["opt"], f, d, b])

os.makedirs("data/processed", exist_ok=True)
with open("data/processed/scan_x86.csv", "w", newline="") as fh:
    w = csv.writer(fh)
    w.writerow(["version", "compiler", "level", "function", "div", "bit_branches"])
    w.writerows(rows)

# screen table: one line per program, "DIV n" / "BR n" where something was found
short = {"poly_tomsg": "tomsg", "poly_frommsg": "frommsg",
         "poly_compress": "compress", "polyvec_compress": "pv_compress"}
print(f"{'program':<38}" + "".join(f"{short[f]:>13}" for f in FUNCS))
progs = sorted({(r[0], r[1], r[2]) for r in rows})
flagged = 0
for p in progs:
    cells = []
    for f in FUNCS:
        d, b = next((r[4], r[5]) for r in rows if (r[0], r[1], r[2]) == p and r[3] == f)
        txt = " ".join(t for t in (f"DIV {d}" if d else "", f"BR {b}" if b else "") if t) or "."
        cells.append(txt)
    if any(c != "." for c in cells):
        flagged += 1
    print(f"{p[0] + '_' + p[1] + '_' + p[2]:<38}" + "".join(f"{c:>13}" for c in cells))
print(f"\n{len(progs)} programs scanned, {flagged} with findings  ->  data/processed/scan_x86.csv")
