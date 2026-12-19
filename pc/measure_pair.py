"""TRACED step 4b, board-to-board measurements between two boards A and B
(both running the measurement firmware). All times are taken ON THE BOARDS
(global timer); the head node only sends commands and stores the results.

usage: env/bin/python pc/measure_pair.py <A> <B>
output: measurements/<date>_pair<A>-<B>/{info.json,rtt.csv,bandwidth.csv,hb.csv,hb_raw_<interval>.csv}
"""
import csv, datetime, json, os, socket, statistics, struct, sys, time

PORT = 41000
MAGIC = b"TPM1"
CMD_INFO, PEER_RTT, BLAST, SINK, HB_SEND, HB_READ = 1, 5, 6, 7, 8, 9

RTT_LENS = [16, 256, 1024, 1400]
# (payload bytes, packets, gap between sends in us; 0 = as fast as possible)
BLAST_RUNS = [(64, 5000, 0), (512, 5000, 0), (1400, 5000, 0),
              (64, 5000, 20), (1400, 5000, 20), (1400, 5000, 50), (1400, 5000, 100)]
HB = [(100, 300), (500, 60), (1000, 120)]                  # (interval ms, packets): 30 s, 30 s, 120 s


class Board(object):
    req = 0

    def __init__(self, n):
        self.n = n
        self.addr = ("10.0.0.%d" % n, PORT)
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    def call(self, cmd, body=b"", timeout=10.0, retries=1):
        """Send a command and wait for its reply. Only idempotent commands
        (INFO, SINK, HB_READ) are retried: a lost UDP packet is resent."""
        Board.req += 1
        for attempt in range(retries):
            self.s.settimeout(timeout)
            self.s.sendto(MAGIC + struct.pack(">BI", cmd, Board.req) + body, self.addr)
            try:
                while True:
                    data, _ = self.s.recvfrom(4096)
                    if data[:4] == MAGIC and struct.unpack(">BI", data[4:9]) == (cmd, Board.req):
                        if data[9] != 0:
                            raise RuntimeError("board %d cmd %d status %d" % (self.n, cmd, data[9]))
                        return data[10:]
            except socket.timeout:
                if attempt == retries - 1:
                    raise
                print("  (board %d cmd %d: no reply, resending)" % (self.n, cmd))


def warm_up(src, dst):
    """3 RTT probes so that src has dst in its ARP table before a timed run
    (lwIP keeps only one packet queued while ARP is pending; entries expire
    after 300 s)."""
    src.call(PEER_RTT, struct.pack(">IHHH", ip_u32(dst.n), 3, 16, 100), timeout=10)


def ip_u32(n):
    return (10 << 24) | n


def pct(v, q):
    v = sorted(v)
    return v[min(len(v) - 1, int(q * len(v)))]


def main():
    a, b = Board(int(sys.argv[1])), Board(int(sys.argv[2]))
    out = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "measurements",
                       "%s_pair%d-%d" % (datetime.datetime.now().strftime("%Y%m%d_%H%M%S"), a.n, b.n))
    os.makedirs(out)
    info = {}
    for x in (a, b):
        cps, cpu, sw, sctlr, refills = struct.unpack_from(">QIIII", x.call(CMD_INFO))
        info["board%d" % x.n] = {"counts_per_second": cps, "cpu_hz_from_bsp": cpu, "dip_switch": sw}
    cps = info["board%d" % a.n]["counts_per_second"]
    info["date"] = datetime.datetime.now().isoformat()
    json.dump(info, open(os.path.join(out, "info.json"), "w"), indent=2)
    print(json.dumps(info))
    us = lambda t: t * 1e6 / cps

    # ---- RTT board <-> board ------------------------------------------
    with open(os.path.join(out, "rtt.csv"), "w") as f:
        w = csv.writer(f)
        w.writerow(["from", "to", "payload_bytes", "n", "lost", "min_us", "median_us", "p99_us", "max_us"])
        for (src, dst) in ((a, b), (b, a)):
            for ln in RTT_LENS:
                n = 300
                body = src.call(PEER_RTT, struct.pack(">IHHH", ip_u32(dst.n), n, ln, 100), timeout=120)
                cnt, lost = struct.unpack_from(">HH", body, 0)
                vals = [us(v) for v in struct.unpack_from(">%dI" % cnt, body, 4) if v != 0xFFFFFFFF]
                row = [src.n, dst.n, ln, cnt, lost, "%.1f" % min(vals), "%.1f" % statistics.median(vals),
                       "%.1f" % pct(vals, 0.99), "%.1f" % max(vals)]
                w.writerow(row); print("RTT", row)

    # ---- bandwidth A -> B ----------------------------------------------
    with open(os.path.join(out, "bandwidth.csv"), "w") as f:
        w = csv.writer(f)
        w.writerow(["from", "to", "payload_bytes", "gap_us", "packets_asked", "sent_ok", "send_errors", "received",
                    "send_rate_mbit_s", "recv_rate_mbit_s", "loss_pct"])
        for ln, count, gap_us in BLAST_RUNS:
            warm_up(a, b)
            b.call(SINK, b"\x00", timeout=3, retries=3)
            sent, errs, t0, t1 = struct.unpack(">IIQQ", a.call(BLAST, struct.pack(">IIHI", ip_u32(b.n), count, ln, int(cps * gap_us / 1e6)), timeout=60))
            time.sleep(0.5)
            rc, rbytes, tf, tl, mx = struct.unpack(">IQQQI", b.call(SINK, b"\x01", timeout=3, retries=3))
            send_rate = sent * ln * 8 / ((t1 - t0) / float(cps)) / 1e6
            recv_rate = (rbytes * 8 / ((tl - tf) / float(cps)) / 1e6) if rc > 1 and tl > tf else float("nan")
            row = [a.n, b.n, ln, gap_us, count, sent, errs, rc, "%.1f" % send_rate, "%.1f" % recv_rate,
                   "%.2f" % (100.0 * (sent - rc) / sent if sent else 0)]
            w.writerow(row); print("BW", row)

    # ---- heartbeat regularity + timer drift ------------------------------
    with open(os.path.join(out, "hb.csv"), "w") as f:
        w = csv.writer(f)
        w.writerow(["interval_ms", "sent", "received", "lost", "send_late_min_us", "send_late_mean_us",
                    "send_late_max_us", "arrival_dev_min_us", "arrival_dev_median_us", "arrival_dev_p99_us",
                    "arrival_dev_max_us", "drift_ppm_B_vs_A", "duration_s"])
        for ms, n in HB:
            warm_up(a, b)
            b.call(HB_READ, struct.pack(">BI", 0, 0), timeout=3, retries=3)
            interval = int(cps * ms / 1000)
            body = a.call(HB_SEND, struct.pack(">IIIH", ip_u32(b.n), n, interval, 64), timeout=n * ms / 1000.0 + 30)
            sent, lmin, lmax, lsum = struct.unpack(">IQQQ", body)
            recs, off = [], 0
            while True:
                body = b.call(HB_READ, struct.pack(">BI", 1, off), timeout=3, retries=3)
                total, _, k = struct.unpack_from(">IIB", body, 0)
                for i in range(k):
                    recs.append(struct.unpack_from(">IQQ", body, 9 + 20 * i))
                off += k
                if k == 0 or off >= total:
                    break
            with open(os.path.join(out, "hb_raw_%dms.csv" % ms), "w") as g:
                gw = csv.writer(g); gw.writerow(["seq", "tA_ticks", "tB_ticks"]); gw.writerows(recs)
            recs.sort()
            dev = []
            for (s1, a1, b1), (s2, a2, b2) in zip(recs, recs[1:]):
                if s2 == s1 + 1:
                    dev.append(abs(us(b2 - b1) - ms * 1000.0))
            # drift: least-squares slope of (tB - tA) against tA, both in ticks
            xs = [r[1] - recs[0][1] for r in recs]
            ys = [(r[2] - recs[0][2]) - (r[1] - recs[0][1]) for r in recs]
            mx_, my_ = sum(xs) / len(xs), sum(ys) / len(ys)
            slope = sum((x - mx_) * (y - my_) for x, y in zip(xs, ys)) / sum((x - mx_) ** 2 for x in xs)
            row = [ms, sent, len(recs), sent - len(recs), "%.2f" % us(lmin), "%.2f" % us(lsum / float(sent)),
                   "%.2f" % us(lmax), "%.2f" % min(dev), "%.2f" % statistics.median(dev), "%.2f" % pct(dev, 0.99),
                   "%.2f" % max(dev), "%.3f" % (slope * 1e6), "%.1f" % (xs[-1] / float(cps))]
            w.writerow(row); print("HB", row)
    print("saved in", out)


if __name__ == "__main__":
    main()
