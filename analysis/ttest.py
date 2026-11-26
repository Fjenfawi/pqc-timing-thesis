"""
ttest.py - fixed-vs-random leakage test (TVLA / dudect style)

Usage:  python analysis/ttest.py data/raw/<file>.csv [more files ...]

For each CSV (columns: class,cycles) it:
  1. removes measurements above the 95th percentile (same cut for both classes,
     removes interrupts and other outliers),
  2. runs Welch's t-test between class 0 (fixed) and class 1 (random),
  3. reports LEAK if |t| > 4.5, otherwise "no evidence of leakage".
"""
import sys
import pandas as pd
from scipy import stats

THRESHOLD = 4.5
CROP = 0.95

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

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    for p in sys.argv[1:]:
        analyse(p)
