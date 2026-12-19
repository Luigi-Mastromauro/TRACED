"""TRACED point 5a: baseline of all boards at the SAME configuration
(full CPU clock, Ethernet autonegotiated), to see whether boards already
differ before any class is configured. Everything is timed on the boards.

For each board B (reference board R = first argument):
  - INFO: counts_per_second, cpu_hz, DIP switch
  - COMPUTE on B: HASH 65536 B, SORT 4096, MATVEC 64, SEQUENCE 10000 (20 reps, min/mean),
    result checked against pc/reference.py
  - CRYPTO on B: Monocypher Ed25519 sign 64 B (10 reps)
  - RTT R->B: 200 probes 16 B and 1400 B (timed on R)
  - BLAST R->B and B->R: 5000 x 1400 B, as fast as possible (sink counts)
  - HB R->B: 300 x 100 ms -> clock drift of B vs R (ppm) and arrival jitter after drift removal

usage: env/bin/python pc/baseline.py <R> <B1> [B2 ...]
output: measurements/<date>_baseline/{boards.csv, hb_raw_<B>.csv}
"""
import csv, datetime, os, statistics, struct, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import reference as Ref
from measure_pair import Board, warm_up, ip_u32, CMD_INFO, PEER_RTT, BLAST, SINK, HB_SEND, HB_READ

CMD_COMPUTE, CMD_CRYPTO = 2, 3
TASKS = [(Ref.HASH, 65536), (Ref.SORT, 4096), (Ref.MATVEC, 64), (Ref.SEQUENCE, 10000)]


def info(x):
    cps, cpu, sw, sctlr, refills = struct.unpack_from(">QIIII", x.call(CMD_INFO, timeout=3, retries=3))
    return cps, cpu, sw


def compute(x, kind, size, cps):
    seed = 1000 + size
    body = x.call(CMD_COMPUTE, struct.pack(">BIQH", kind, size, seed, 20), timeout=60)
    r, = struct.unpack_from(">H", body, 0)
    first, mn, mx, sm = struct.unpack_from(">QQQQ", body, 10)
    rlen = body[42]; res = body[43:43 + rlen]
    ok = res == Ref.compute(kind, size, seed)
    return mn * 1e6 / cps, sm * 1e6 / cps / r, ok


def sign(x, cps):
    body = x.call(CMD_CRYPTO, struct.pack(">BHQH", 1, 64, 141, 10), timeout=60)
    r, = struct.unpack_from(">H", body, 1)
    first, mn, mx, sm = struct.unpack_from(">QQQQ", body, 3)
    return mn * 1e6 / cps, sm * 1e6 / cps / r


def rtt(src, dst, ln, cps):
    body = src.call(PEER_RTT, struct.pack(">IHHH", ip_u32(dst.n), 200, ln, 100), timeout=60)
    cnt, lost = struct.unpack_from(">HH", body, 0)
    v = sorted(t * 1e6 / cps for t in struct.unpack_from(">%dI" % cnt, body, 4) if t != 0xFFFFFFFF)
    return statistics.median(v), v[int(0.99 * len(v)) - 1], lost


def blast(src, dst, dst_cps):
    """rate from the sink timestamps, which are in dst's ticks"""
    warm_up(src, dst)
    dst.call(SINK, b"\x00", timeout=3, retries=3)
    sent, errs, t0, t1 = struct.unpack(">IIQQ", src.call(BLAST, struct.pack(">IIHI", ip_u32(dst.n), 5000, 1400, 0), timeout=60))
    time.sleep(0.5)
    rc, rbytes, tf, tl, mx = struct.unpack(">IQQQI", dst.call(SINK, b"\x01", timeout=3, retries=3))
    rate = rbytes * 8 / ((tl - tf) / float(dst_cps)) / 1e6 if rc > 1 else 0.0
    return rate, sent - rc


def hb(src, dst, cps, out):
    warm_up(src, dst)
    dst.call(HB_READ, struct.pack(">BI", 0, 0), timeout=3, retries=3)
    n, ms = 300, 100
    src.call(HB_SEND, struct.pack(">IIIH", ip_u32(dst.n), n, int(cps * ms / 1000), 64), timeout=n * ms / 1000.0 + 30)
    recs, off = [], 0
    while True:
        body = dst.call(HB_READ, struct.pack(">BI", 1, off), timeout=3, retries=3)
        total, _, k = struct.unpack_from(">IIB", body, 0)
        recs += [struct.unpack_from(">IQQ", body, 9 + 20 * i) for i in range(k)]
        off += k
        if k == 0 or off >= total:
            break
    with open(os.path.join(out, "hb_raw_%d.csv" % dst.n), "w") as g:
        w = csv.writer(g); w.writerow(["seq", "tA_ticks", "tB_ticks"]); w.writerows(recs)
    recs.sort()
    xa = [(r[1] - recs[0][1]) / float(cps) for r in recs]
    yb = [(r[2] - recs[0][2]) / float(cps) for r in recs]
    mx_, my_ = sum(xa) / len(xa), sum(yb) / len(yb)
    beta = sum((x - mx_) * (y - my_) for x, y in zip(xa, yb)) / sum((x - mx_) ** 2 for x in xa)
    ia = sorted(abs((yb[i + 1] - yb[i]) / beta - (xa[i + 1] - xa[i])) * 1e6 for i in range(len(recs) - 1))
    return (beta - 1) * 1e6, statistics.median(ia), ia[int(0.99 * len(ia)) - 1], n - len(recs)


def main():
    ref = Board(int(sys.argv[1]))
    others = [Board(int(a)) for a in sys.argv[2:]]
    out = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "measurements",
                       "%s_baseline" % datetime.datetime.now().strftime("%Y%m%d_%H%M%S"))
    os.makedirs(out)
    cols = ["board", "dip", "counts_per_second", "cpu_hz"]
    for k, s in TASKS:
        cols += ["%s_%d_min_us" % (Ref.NAMES[k], s), "%s_%d_mean_us" % (Ref.NAMES[k], s)]
    cols += ["results_ok", "ed25519_sign64_min_us", "ed25519_sign64_mean_us",
             "rtt16_med_us", "rtt16_p99_us", "rtt1400_med_us", "rtt1400_p99_us", "rtt_lost",
             "bw_ref_to_b_mbit", "loss_ref_to_b", "bw_b_to_ref_mbit", "loss_b_to_ref",
             "drift_ppm_vs_ref", "hb_jitter_med_us", "hb_jitter_p99_us", "hb_lost"]
    f = open(os.path.join(out, "boards.csv"), "w"); w = csv.writer(f); w.writerow(cols)
    rcps = info(ref)[0]
    for b in [ref] + others:
        cps, cpu, sw = info(b)
        row = [b.n, sw, cps, cpu]
        allok = True
        for k, s in TASKS:
            mn, mean, ok = compute(b, k, s, cps)
            row += ["%.2f" % mn, "%.2f" % mean]; allok &= ok
        row.append("OK" if allok else "WRONG")
        row += ["%.1f" % v for v in sign(b, cps)]
        if b is ref:
            row += [""] * 15
        else:
            warm_up(ref, b)
            m16, p16, l16 = rtt(ref, b, 16, rcps)
            m14, p14, l14 = rtt(ref, b, 1400, rcps)
            bw1, lost1 = blast(ref, b, cps)
            bw2, lost2 = blast(b, ref, rcps)
            d, jm, jp, hl = hb(ref, b, rcps, out)
            row += ["%.1f" % m16, "%.1f" % p16, "%.1f" % m14, "%.1f" % p14, l16 + l14,
                    "%.1f" % bw1, lost1, "%.1f" % bw2, lost2, "%.3f" % d, "%.2f" % jm, "%.2f" % jp, hl]
        w.writerow(row); f.flush()
        print(" ".join(str(x) for x in row)); sys.stdout.flush()
    print("saved in", out)


if __name__ == "__main__":
    main()
