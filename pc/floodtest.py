"""TRACED: Rx path of a board under a flood (robustness, 2026-12-11).
Sender S blasts frames at full rate to receiver R; then the PC measures how
long R takes to answer again, and reads R's Ethernet counters (frames,
resource errors, overrun) and how many Rx resets the hang watch made
(firmware/src/traced_net.c).

usage: env/bin/python pc/floodtest.py <S> <R>
output: measurements/<date>_flood<S>-<R>/flood.csv
"""
import csv, datetime, os, struct, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from measure_pair import Board, BLAST, SINK, warm_up, ip_u32, CMD_INFO
from explore_hw import set_hw, info
from loadtest import load_stats

CASES = [(2, 200000, 64)] * 3 + [(8, 200000, 64)] * 2   # receiver cpu div, count, size


def main():
    s, r = Board(int(sys.argv[1])), Board(int(sys.argv[2]))
    out = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "measurements",
                       "%s_flood%d-%d" % (datetime.datetime.now().strftime("%Y%m%d_%H%M%S"), s.n, r.n))
    os.makedirs(out)
    f = open(os.path.join(out, "flood.csv"), "w"); w = csv.writer(f)
    w.writerow(["receiver_cpu_mhz", "count", "size", "sent", "kpps", "received", "lost", "gem_frames",
                "gem_resource_err", "gem_overrun", "rx_resets", "answers_again_after_s"])
    cps_s = info(s)["cps"]
    for div, n, ln in CASES:
        i, _ = set_hw(r, div, 0, 10)
        warm_up(s, r)
        r.call(SINK, b"\x00", timeout=3, retries=3); load_stats(r, 0)
        sent, errs, t0, t1 = struct.unpack(">IIQQ", s.call(BLAST, struct.pack(">IIHI", ip_u32(r.n), n, ln, 0), timeout=120))
        t_end = time.time()
        while True:                                   # how long until the receiver answers again
            try:
                r.call(CMD_INFO, timeout=0.2, retries=1); break
            except Exception:
                if time.time() - t_end > 400: break
        back = time.time() - t_end
        cnt = struct.unpack(">IQQQI", r.call(SINK, b"\x01", timeout=3, retries=3))[0]
        l = load_stats(r, 1)
        row = ["%.1f" % (i["cpu_hz"] / 1e6), n, ln, sent, "%.0f" % (sent / ((t1 - t0) / cps_s) / 1e3), cnt, sent - cnt,
               l["frames"], l["reserr"], l["overrun"], l["rx_resets"], "%.2f" % back]
        w.writerow(row); f.flush(); print(row); sys.stdout.flush()
    set_hw(r, 2, 0, 10)
    print("saved in", out)


if __name__ == "__main__":
    main()
