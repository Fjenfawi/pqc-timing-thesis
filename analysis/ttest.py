"""
ttest.py - fixed-vs-random leakage test (TVLA / dudect style)

Usage:  python analysis/ttest.py [--csv results.csv] data/raw/<file>.csv [more files ...]

For each CSV (columns: class,cycles) it:
  1. removes measurements above the 95th percentile (same cut for both classes,
     removes interrupts and other outliers),
  2. runs Welch's t-test between class 0 (fixed) and class 1 (random),
  3. reports LEAK if |t| > 4.5, otherwise "no evidence of leakage".
With --csv, one summary row per file is also written to results.csv
(file names follow <program>_<target>[_aa]_<runs>.csv).
"""
import csv
import os
import re
import sys
import pandas as pd
from scipy import stats

THRESHOLD = 4.5
CROP = 0.95

def split_name(path):
    """kyber_k3_gcc-13_Os_tomsg_aa_1M.csv -> (kyber_k3_gcc-13_Os, tomsg, aa)"""
    name = re.sub(r"_(\d+M|\d+)$", "", os.path.basename(path)[:-4])
    mode = ""
    if name.endswith("_aa"):
        name, mode = name[:-3], "aa"
    m = re.match(r"^(.+_O[0-3s])_(.+)$", name)
    program, target = (m.group(1), m.group(2)) if m else name.rpartition("_")[::2]
    return program, target, mode

def analyse(path):
    d = pd.read_csv(path)
    cut = d["cycles"].quantile(CROP)
    d = d[d["cycles"] <= cut]
    fixed = d.loc[d["class"] == 0, "cycles"]
    rand = d.loc[d["class"] == 1, "cycles"]
    t, _ = stats.ttest_ind(fixed, rand, equal_var=False)
    verdict = "LEAK" if abs(t) > THRESHOLD else "no evidence of leakage"
    print(f"{path}")
    print(f"  samples  fixed={len(fixed):,}  random={len(rand):,}")
    print(f"  median   fixed={fixed.median():.0f}  random={rand.median():.0f}  ticks")
    print(f"  mean     fixed={fixed.mean():.1f}  random={rand.mean():.1f}  ticks")
    print(f"  |t| = {abs(t):.2f}  ->  {verdict}\n")
    program, target, mode = split_name(path)
    return [program, target, mode, len(fixed), len(rand),
            round(fixed.median()), round(rand.median()),
            round(fixed.mean(), 1), round(rand.mean(), 1),
            round(abs(t), 2), "LEAK" if abs(t) > THRESHOLD else "no leak"]

if __name__ == "__main__":
    args = sys.argv[1:]
    out_csv = None
    if args[:1] == ["--csv"] and len(args) >= 2:
        out_csv, args = args[1], args[2:]
    if not args:
        print(__doc__)
        sys.exit(1)
    rows = [analyse(p) for p in args]
    if out_csv:
        with open(out_csv, "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["program", "target", "mode", "n_fixed", "n_random",
                        "median_fixed", "median_random", "mean_fixed", "mean_random",
                        "abs_t", "verdict"])
            w.writerows(rows)
        print(f"summary written to {out_csv}")
