"""TRACED point 7a: compute time of the 5 task kinds vs size, at the CPU clock
of each class (strong div 2, medium div 4, weak div 8), on one board.
Results are checked against pc/reference.py. Sizes go up to the firmware input
buffer limit (WK_MAX_INPUT_BYTES = 256 KB).

usage: env/bin/python pc/sweep_classes.py <T>
output: measurements/<date>_sweep_classes<T>/compute.csv
"""
import csv, datetime, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import reference as Ref
from measure_pair import Board
from baseline import compute
from explore_hw import info, set_hw

CLASSES = [("strong", 2), ("medium", 4), ("weak", 8)]
SIZES = {
    Ref.HASH:     [1024, 4096, 16384, 65536, 131072, 262144],
    Ref.SORT:     [1024, 4096, 16384, 32768, 65536],
    Ref.MATVEC:   [32, 64, 128, 180, 250],
    Ref.RANGE:    [1024, 4096, 16384, 65536],
    Ref.SEQUENCE: [1000, 10000, 50000, 100000, 200000],
}
NBYTES = lambda k, s: {Ref.HASH: s, Ref.SORT: 4 * s, Ref.RANGE: 4 * s + 8,
                       Ref.MATVEC: 4 * (s * s + s), Ref.SEQUENCE: 12}[k]


def main():
    t = Board(int(sys.argv[1]))
    out = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "measurements",
                       "%s_sweep_classes%d" % (datetime.datetime.now().strftime("%Y%m%d_%H%M%S"), t.n))
    os.makedirs(out)
    with open(os.path.join(out, "compute.csv"), "w") as f:
        w = csv.writer(f)
        w.writerow(["class", "cpu_mhz", "kind", "size", "input_bytes", "min_ms", "mean_ms", "result"])
        for name, div in CLASSES:
            i, _ = set_hw(t, div, 0, 20)
            cps = i["cps"]
            for k in sorted(SIZES):
                for s in SIZES[k]:
                    mn, mean, ok = compute(t, k, s, cps)
                    row = [name, "%.1f" % (i["cpu_hz"] / 1e6), Ref.NAMES[k], s, NBYTES(k, s),
                           "%.3f" % (mn / 1000), "%.3f" % (mean / 1000), "OK" if ok else "WRONG"]
                    w.writerow(row); f.flush(); print(" ".join(str(x) for x in row)); sys.stdout.flush()
        set_hw(t, 2, 0, 20)
    print("saved in", out)


if __name__ == "__main__":
    main()
