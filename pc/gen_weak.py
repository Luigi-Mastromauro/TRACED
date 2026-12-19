"""TRACED point 7a: input generation time (from the seed) + compute time, per
kind and size, at the weak-class CPU clock. In the protocol the worker must
generate the input from the seed before computing, and the verifier does both
again to check the result.

usage: env/bin/python pc/gen_weak.py <T>
output: measurements/<date>_gen_weak<T>/gen_compute.csv
"""
import csv, datetime, os, struct, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import reference as Ref
from measure_pair import Board
from explore_hw import info, set_hw
from sweep_classes import SIZES, NBYTES

CMD_COMPUTE = 2


def main():
    t = Board(int(sys.argv[1]))
    out = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "measurements",
                       "%s_gen_weak%d" % (datetime.datetime.now().strftime("%Y%m%d_%H%M%S"), t.n))
    os.makedirs(out)
    i, _ = set_hw(t, 8, 0, 20)
    cps = i["cps"]
    with open(os.path.join(out, "gen_compute.csv"), "w") as f:
        w = csv.writer(f)
        w.writerow(["cpu_mhz", "kind", "size", "input_bytes", "gen_min_ms", "compute_min_ms", "total_ms", "result"])
        for k in sorted(SIZES):
            for s in SIZES[k]:
                seed = 1000 + s
                body = t.call(CMD_COMPUTE, struct.pack(">BIQH", k, s, seed, 5), timeout=120)
                r, = struct.unpack_from(">H", body, 0)
                gen, = struct.unpack_from(">Q", body, 2)
                first, mn, mx, sm = struct.unpack_from(">QQQQ", body, 10)
                rlen = body[42]; ok = body[43:43 + rlen] == Ref.compute(k, s, seed)
                g, c = gen * 1e3 / cps, mn * 1e3 / cps
                row = ["%.1f" % (i["cpu_hz"] / 1e6), Ref.NAMES[k], s, NBYTES(k, s), "%.3f" % g, "%.3f" % c,
                       "%.3f" % (g + c), "OK" if ok else "WRONG"]
                w.writerow(row); f.flush(); print(" ".join(str(x) for x in row)); sys.stdout.flush()
    set_hw(t, 2, 0, 20)
    print("saved in", out)


if __name__ == "__main__":
    main()
