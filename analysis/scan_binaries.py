"""
scan_binaries.py - static scan of the compiled programs (Step 8)

Usage:  python analysis/scan_binaries.py            (run from ~/thesis)

Reads the machine code (objdump) of the sensitive functions in every program in
builds/ and counts dangerous patterns.

ML-KEM programs  <version>_k3_<compiler>_<level>   ->  data/processed/scan_x86.csv
  functions: poly_tomsg, poly_frommsg, poly_compress, polyvec_compress
  DIV  - integer division instructions (div / idiv): KyberSlash-type risk
  BR   - conditional jumps placed directly after a bit test (bt / test), and
         sign-bit jumps (js / jns): the clangover pattern, a branch that
         depends on one data bit
         (instructions that do not change the flags, such as mov, are skipped
         when looking back for the bit test). Loop jumps follow a compare
         (cmp) and are therefore not counted.

ML-DSA programs  <version>_m3_<compiler>_<level>   ->  data/processed/scan_x86_mldsa.csv
  functions: decompose, make_hint, power2round, montgomery_reduce
  DIV  - integer division instructions
  JCC  - all conditional jumps. These four functions contain no loops, so every
         conditional jump is a branch on the (secret-dependent) input value.
"""
import csv, glob, os, re, subprocess

ALGS = {
    "ML-KEM": dict(
        name=re.compile(r"^(?P<ver>.+)_k3_(?P<cc>[a-z]+-\d+)_(?P<opt>O[0-3s])$"),
        funcs=["poly_tomsg", "poly_frommsg", "poly_compress", "polyvec_compress"],
        short=["tomsg", "frommsg", "compress", "pv_compress"],
        out="data/processed/scan_x86.csv", second="BR"),
    "ML-DSA": dict(
        name=re.compile(r"^(?P<ver>.+)_m3_(?P<cc>[a-z]+-\d+)_(?P<opt>O[0-3s])$"),
        funcs=["decompose", "make_hint", "power2round", "montgomery_reduce"],
        short=["decompose", "make_hint", "power2round", "mont_reduce"],
        out="data/processed/scan_x86_mldsa.csv", second="JCC"),
}
DIV = re.compile(r"^i?div[bwlq]?$")
NOFLAGS = ("mov", "lea", "nop", "push", "pop", "cmov", "set", "data16", "cs", "endbr")
LIBNAME = re.compile(r"^pqcrystals_\w+?_ref_(.+)$")   # library function -> its plain name

def scan(path, funcs):
    """return {function: [div, br, jcc]}"""
    asm = subprocess.run(["objdump", "-d", "--no-show-raw-insn", path],
                         capture_output=True, text=True).stdout
    res, cur, prev = {}, None, ""
    for line in asm.splitlines():
        m = re.match(r"^[0-9a-f]+ <(.+)>:$", line)
        if m:                                   # start of a new function
            lm = LIBNAME.match(m.group(1))
            cur = lm.group(1) if lm and lm.group(1) in funcs else None
            if cur: res[cur] = [0, 0, 0]
            prev = ""
            continue
        if "\t" not in line:
            continue
        parts = line.split("\t")[1].split()
        mnem = parts[0] if parts else ""
        if cur is None:
            continue
        cond = mnem.startswith("j") and mnem != "jmp"
        if DIV.match(mnem):
            res[cur][0] += 1
        if mnem in ("js", "jns") or (cond and prev.startswith(("bt", "test"))):
            res[cur][1] += 1
        if cond:
            res[cur][2] += 1
        if not mnem.startswith(NOFLAGS):        # remember the last flag-setting instruction
            prev = mnem
    return res

os.makedirs("data/processed", exist_ok=True)
for alg, cfg in ALGS.items():
    rows = []
    for path in sorted(glob.glob("builds/*")):
        m = cfg["name"].match(os.path.basename(path))
        if not m:
            continue
        r = scan(path, cfg["funcs"])
        for f in cfg["funcs"]:
            d, b, j = r.get(f, [0, 0, 0])
            rows.append([m["ver"], m["cc"], m["opt"], f, d, b if cfg["second"] == "BR" else j])
    if not rows:
        continue
    with open(cfg["out"], "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["version", "compiler", "level", "function", "div",
                    "bit_branches" if cfg["second"] == "BR" else "cond_jumps"])
        w.writerows(rows)

    # screen table: one line per program, "DIV n" / "BR n" / "JCC n" where something was found
    print(f"\n{alg}")
    print(f"{'program':<38}" + "".join(f"{s:>13}" for s in cfg["short"]))
    progs = sorted({(r[0], r[1], r[2]) for r in rows})
    flagged = 0
    for p in progs:
        cells = []
        for f in cfg["funcs"]:
            d, s = next((r[4], r[5]) for r in rows if (r[0], r[1], r[2]) == p and r[3] == f)
            txt = " ".join(t for t in (f"DIV {d}" if d else "", f"{cfg['second']} {s}" if s else "") if t) or "."
            cells.append(txt)
        if any(c != "." for c in cells):
            flagged += 1
        print(f"{p[0] + '_' + p[1] + '_' + p[2]:<38}" + "".join(f"{c:>13}" for c in cells))
    print(f"{len(progs)} programs scanned, {flagged} with findings  ->  {cfg['out']}")
