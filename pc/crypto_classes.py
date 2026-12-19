"""TRACED point 6: cost of signing/verifying on the three board classes.
Board T is set to each class CPU clock (SET_HW, Ethernet left as is: crypto
does not depend on it); times are converted with T's current counts_per_second.
board_ok is the board's own check (verify of its own signature, HMAC computed).
The outputs were checked on the PC with PyNaCl at 666 MHz in measurements/20261209_190621_board13;
the code is the same, only the clock changes.

usage: env/bin/python pc/crypto_classes.py <T>
output: measurements/<date>_crypto_classes<T>/crypto.csv
"""
import csv, datetime, os, struct, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from measure_pair import Board
from explore_hw import info, set_hw

CMD_CRYPTO = 3
ALGS = {1: "ed25519_sign", 2: "ed25519_verify", 5: "hmac_sha256"}
CLASSES = [("strong", 2), ("medium", 4), ("weak", 8)]
LENS = [64, 256, 1024, 1400]


def main():
    t = Board(int(sys.argv[1]))
    out = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "measurements",
                       "%s_crypto_classes%d" % (datetime.datetime.now().strftime("%Y%m%d_%H%M%S"), t.n))
    os.makedirs(out)
    with open(os.path.join(out, "crypto.csv"), "w") as f:
        w = csv.writer(f)
        w.writerow(["class", "cpu_mhz", "alg", "msg_bytes", "reps", "min_us", "mean_us", "max_us", "board_ok"])
        for name, div in CLASSES:
            i, _ = set_hw(t, div, 0, 20)
            assert i["div"] == div
            cps = i["cps"]
            for alg in sorted(ALGS):
                for ml in LENS:
                    body = t.call(CMD_CRYPTO, struct.pack(">BHQH", alg, ml, 500 + ml, 10), timeout=120)
                    okb = body[0]
                    r, = struct.unpack_from(">H", body, 1)
                    first, mn, mx, sm = struct.unpack_from(">QQQQ", body, 3)
                    row = [name, "%.1f" % (i["cpu_hz"] / 1e6), ALGS[alg], ml, r, "%.1f" % (mn * 1e6 / cps),
                           "%.1f" % (sm * 1e6 / cps / r), "%.1f" % (mx * 1e6 / cps), okb]
                    w.writerow(row); f.flush(); print(row); sys.stdout.flush()
        set_hw(t, 2, 0, 20)
    print("saved in", out)


if __name__ == "__main__":
    main()
