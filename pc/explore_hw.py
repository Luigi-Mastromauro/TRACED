"""TRACED point 5b: which CPU clocks and Ethernet speeds work on a Zedboard,
and what they cost. Board T is reconfigured at runtime (SET_HW); board R stays
at the reset configuration and is the network peer. Times measured on T are
converted with T's CURRENT counts_per_second (the global timer runs at CPU/2).

usage: env/bin/python pc/explore_hw.py <R> <T>
output: measurements/<date>_hw<T>/{cpu.csv, eth.csv}
"""
import csv, datetime, os, statistics, struct, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import reference as Ref
from measure_pair import Board, warm_up, ip_u32, PEER_RTT, CMD_INFO
from baseline import compute, sign, rtt, blast

SET_HW = 10
CPU_DIVS = [2, 3, 4, 5, 6, 8, 10, 12, 16]
ETH = [1000, 100, 10]


def info(x):
    v = struct.unpack_from(">QIIIIIIiI", x.call(CMD_INFO, timeout=2, retries=5))
    return dict(cps=v[0], cpu_hz=v[1], sw=v[2], div=v[5], eth=v[6], eth_result=v[7], phy17=v[8])


def set_hw(x, div, eth, wait_s):
    x.call(SET_HW, struct.pack(">BH", div, eth), timeout=2, retries=3)
    t0 = time.time()
    time.sleep(0.2)
    while time.time() - t0 < wait_s:
        try:
            return info(x), time.time() - t0
        except Exception:
            time.sleep(0.5)
    raise RuntimeError("board %d does not answer after SET_HW" % x.n)


def main():
    r, t = Board(int(sys.argv[1])), Board(int(sys.argv[2]))
    out = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "measurements",
                       "%s_hw%d" % (datetime.datetime.now().strftime("%Y%m%d_%H%M%S"), t.n))
    os.makedirs(out)
    rcps = info(r)["cps"]

    with open(os.path.join(out, "cpu.csv"), "w") as f:
        w = csv.writer(f)
        w.writerow(["cpu_div", "cpu_mhz", "counts_per_second", "HASH_65536_min_us", "SORT_4096_min_us",
                    "MATVEC_64_min_us", "SEQUENCE_10000_min_us", "results_ok", "ed25519_sign64_min_us",
                    "rtt16_med_us_from_R", "rtt1400_med_us_from_R", "bw_R_to_T_mbit", "loss_R_to_T",
                    "bw_T_to_R_mbit", "loss_T_to_R"])
        for div in CPU_DIVS:
            i, _ = set_hw(t, div, 0, 10)
            assert i["div"] == div, i
            cps = i["cps"]
            row = [div, "%.1f" % (i["cpu_hz"] / 1e6), cps]
            ok = True
            for k, s in [(Ref.HASH, 65536), (Ref.SORT, 4096), (Ref.MATVEC, 64), (Ref.SEQUENCE, 10000)]:
                mn, mean, good = compute(t, k, s, cps); row.append("%.2f" % mn); ok &= good
            row.append("OK" if ok else "WRONG")
            row.append("%.1f" % sign(t, cps)[0])
            warm_up(r, t)
            row += ["%.1f" % rtt(r, t, 16, rcps)[0], "%.1f" % rtt(r, t, 1400, rcps)[0]]
            bw1, l1 = blast(r, t, cps); bw2, l2 = blast(t, r, rcps)
            row += ["%.1f" % bw1, l1, "%.1f" % bw2, l2]
            w.writerow(row); f.flush(); print("CPU", row); sys.stdout.flush()
        set_hw(t, 2, 0, 10)

    with open(os.path.join(out, "eth.csv"), "w") as f:
        w = csv.writer(f)
        w.writerow(["eth_asked", "eth_result", "gem_speed", "phy_reg17", "seconds_to_answer",
                    "rtt16_med_us", "rtt16_p99_us", "rtt1400_med_us", "rtt1400_p99_us",
                    "bw_R_to_T_mbit", "loss_R_to_T", "bw_T_to_R_mbit", "loss_T_to_R"])
        for eth in ETH + [1000]:
            i, secs = set_hw(t, 0, eth, 30)
            time.sleep(2)
            cps = i["cps"]
            warm_up(r, t)
            m16, p16, _ = rtt(r, t, 16, rcps); m14, p14, _ = rtt(r, t, 1400, rcps)
            bw1, l1 = blast(r, t, cps); bw2, l2 = blast(t, r, rcps)
            row = [eth, i["eth_result"], i["eth"], "0x%04x" % i["phy17"], "%.1f" % secs,
                   "%.1f" % m16, "%.1f" % p16, "%.1f" % m14, "%.1f" % p14, "%.1f" % bw1, l1, "%.1f" % bw2, l2]
            w.writerow(row); f.flush(); print("ETH", row); sys.stdout.flush()
    print("saved in", out)


if __name__ == "__main__":
    main()
