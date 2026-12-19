"""TRACED point 5c: check the three decided classes on one board, with CPU
and Ethernet set TOGETHER (SET_HW), and compute the capability with the
formula of the specification (sec. 7) from the measured values.

usage: env/bin/python pc/classes_check.py <R> <T>
output: measurements/<date>_classes<T>/classes.csv
"""
import csv, datetime, os, struct, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import reference as Ref
from measure_pair import Board, warm_up, ip_u32, BLAST, SINK
from baseline import compute, sign, rtt
from explore_hw import info, set_hw

# (name, cpu_div, eth, packets, gap_us for the paced transfer)
CLASSES = [("strong", 2, 1000, 5000, 0), ("medium", 4, 100, 2000, 120), ("weak", 8, 10, 300, 1200)]


def transfer(src, dst, n, gap_us, src_cps, dst_cps):
    warm_up(src, dst)
    dst.call(SINK, b"\x00", timeout=3, retries=3)
    sent, errs, t0, t1 = struct.unpack(">IIQQ", src.call(
        BLAST, struct.pack(">IIHI", ip_u32(dst.n), n, 1400, int(src_cps * gap_us / 1e6)), timeout=120))
    time.sleep(1.0)
    rc, by, tf, tl, mx = struct.unpack(">IQQQI", dst.call(SINK, b"\x01", timeout=3, retries=3))
    return (by * 8 / ((tl - tf) / float(dst_cps)) / 1e6 if rc > 1 else 0.0), sent - rc


def main():
    r, t = Board(int(sys.argv[1])), Board(int(sys.argv[2]))
    out = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "measurements",
                       "%s_classes%d" % (datetime.datetime.now().strftime("%Y%m%d_%H%M%S"), t.n))
    os.makedirs(out)
    rcps = info(r)["cps"]
    rows = []
    for name, div, eth, n, gap in CLASSES:
        i, secs = set_hw(t, div, eth, 40)
        time.sleep(2)
        i = info(t)
        assert i["div"] == div and i["eth"] == eth, i
        cps = i["cps"]
        hmin, _, ok1 = compute(t, Ref.HASH, 65536, cps)
        smin, _ = sign(t, cps)
        warm_up(r, t)
        r16 = rtt(r, t, 16, rcps)[0]; r14 = rtt(r, t, 1400, rcps)[0]
        bw_in, l_in = transfer(r, t, n, gap, rcps, cps)
        bw_out, l_out = transfer(t, r, n, gap, cps, rcps)
        rows.append(dict(cls=name, cpu_div=div, cpu_mhz="%.1f" % (i["cpu_hz"] / 1e6), eth=eth,
                         seconds_to_answer="%.1f" % secs, hash65536_min_us="%.1f" % hmin, result_ok=ok1,
                         ed25519_sign_min_us="%.1f" % smin, rtt16_med_us="%.1f" % r16, rtt1400_med_us="%.1f" % r14,
                         gap_us=gap, packets=n, bw_in_mbit="%.2f" % bw_in, loss_in=l_in,
                         bw_out_mbit="%.2f" % bw_out, loss_out=l_out))
        print(rows[-1]); sys.stdout.flush()
    set_hw(t, 2, 1000, 40)
    hmin = min(float(x["hash65536_min_us"]) for x in rows)
    bmax = max(float(x["bw_in_mbit"]) for x in rows)
    for x in rows:
        cpu_n = hmin / float(x["hash65536_min_us"]); bw_n = float(x["bw_in_mbit"]) / bmax
        x["cpu_norm"] = "%.3f" % cpu_n; x["bw_norm"] = "%.3f" % bw_n
        x["capability"] = "%.3f" % (0.5 * cpu_n + 0.5 * bw_n)
    with open(os.path.join(out, "classes.csv"), "w") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)
    for x in rows:
        print(x["cls"], "cpu_norm", x["cpu_norm"], "bw_norm", x["bw_norm"], "capability", x["capability"])
    print("saved in", out)


if __name__ == "__main__":
    main()
