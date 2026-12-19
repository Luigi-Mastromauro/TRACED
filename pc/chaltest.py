"""TRACED point 7: end-to-end signed challenges between two boards, with the
task sizes of decision 7a. Challenger A sends signed challenges (seed per
decision 7j); B verifies, generates, computes, signs the answer; A verifies
the answer and recomputes the result. A measures send -> answer on its timer.

Runs (B in the given class, A strong):
  per_kind   10 challenges of each kind, one every 300 ms
  burst19    19 challenges sent at once (no slots)
  slots19    19 challenges, one per 200 ms slot (decision 7h)
  both_*     A->B and B->A at the same time (as in rounds 1-5), burst and slots
and the 64 KB capability test transfer (decision 7f) towards B.

usage: env/bin/python pc/chaltest.py <A> <B> <weak|medium|strong>
output: measurements/<date>_chaltest<A>-<B>_<class>/{challenges.csv, summary.csv, transfer.csv}
"""
import csv, datetime, os, statistics, struct, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import reference as Ref
from measure_pair import Board, warm_up, ip_u32, BLAST, SINK
from explore_hw import info, set_hw

CHAL_RUN, CHAL_READ = 14, 15
SIZES = [(Ref.HASH, 131072), (Ref.SORT, 16384), (Ref.MATVEC, 250), (Ref.RANGE, 65536), (Ref.SEQUENCE, 10000)]
CLASS = {"strong": (2, 1000), "medium": (4, 100), "weak": (8, 10)}
TIMEOUT_MS = 500.0
STATUS = {0: "NO_ANSWER", 1: "VALID", 2: "WRONG", 3: "BAD_SIG"}


def start(src, dst, n, slot_ms, table, cps):
    body = struct.pack(">IHHI", ip_u32(dst.n), dst.n, n, int(cps * slot_ms / 1000))
    for k, s in table:
        body += struct.pack(">BI", k, s)
    src.call(CHAL_RUN, body, timeout=3, retries=1)


def read(src):
    b = src.call(CHAL_READ, timeout=3, retries=3)
    n, sent, ans = struct.unpack_from(">HHH", b, 0)
    recs = [struct.unpack_from(">BBIII", b, 6 + 14 * i) for i in range(n)]
    return n, sent, ans, recs


def wait(src, limit_s):
    t0 = time.time()
    while time.time() - t0 < limit_s:
        n, sent, ans, recs = read(src)
        if ans >= n:
            return n, sent, ans, recs
        time.sleep(0.3)
    return read(src)


def main():
    a, b, cls = Board(int(sys.argv[1])), Board(int(sys.argv[2])), sys.argv[3]
    out = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "measurements",
                       "%s_chaltest%d-%d_%s" % (datetime.datetime.now().strftime("%Y%m%d_%H%M%S"), a.n, b.n, cls))
    os.makedirs(out)
    div, eth = CLASS[cls]
    set_hw(b, div, eth, 40); time.sleep(2)
    ia, ib = info(a), info(b)
    cps = {a.n: ia["cps"], b.n: ib["cps"]}
    print("A", a.n, ia["cpu_hz"] / 1e6, ia["eth"], "| B", b.n, ib["cpu_hz"] / 1e6, ib["eth"])
    rot = SIZES
    runs = [("per_kind_" + Ref.NAMES[k], [(a, b)], 10, 300, [(k, s)] * 5) for k, s in SIZES]
    runs += [("burst19", [(a, b)], 19, 0, rot), ("slots19", [(a, b)], 19, 200, rot),
             ("both_burst19", [(a, b), (b, a)], 19, 0, rot), ("both_slots19", [(a, b), (b, a)], 19, 200, rot)]
    fc = open(os.path.join(out, "challenges.csv"), "w"); wc = csv.writer(fc)
    wc.writerow(["run", "challenger", "responder", "index", "kind", "status", "send_to_answer_ms",
                 "responder_processing_ms", "challenger_check_ms", "within_500ms"])
    fs = open(os.path.join(out, "summary.csv"), "w"); ws = csv.writer(fs)
    ws.writerow(["run", "challenger", "responder", "n", "answered", "valid", "within_500ms",
                 "min_ms", "median_ms", "max_ms"])
    for name, pairs, n, slot, table in runs:
        for x, y in pairs:
            warm_up(x, y)
        for x, y in pairs:
            start(x, y, n, slot, table, cps[x.n])
        for x, y in pairs:
            n_, sent, ans, recs = wait(x, n * max(slot, 100) / 1000.0 + 10)
            ms = []
            for i, (st, k, rtt, proc, chk) in enumerate(recs):
                rt = rtt * 1e3 / cps[x.n]
                ok = st == 1 and rt <= TIMEOUT_MS
                if st != 0:
                    ms.append(rt)
                wc.writerow([name, x.n, y.n, i, Ref.NAMES.get(k, k), STATUS[st], "%.2f" % rt if st else "",
                             "%.2f" % (proc * 1e3 / cps[y.n]) if st else "", "%.2f" % (chk * 1e3 / cps[x.n]) if st == 1 else "",
                             ok])
            valid = sum(1 for r in recs if r[0] == 1)
            within = sum(1 for r in recs if r[0] == 1 and r[2] * 1e3 / cps[x.n] <= TIMEOUT_MS)
            row = [name, x.n, y.n, n_, ans, valid, within,
                   "%.1f" % min(ms) if ms else "", "%.1f" % statistics.median(ms) if ms else "", "%.1f" % max(ms) if ms else ""]
            ws.writerow(row); fs.flush(); fc.flush(); print(row); sys.stdout.flush()
        time.sleep(1)

    # 64 KB capability test transfer towards B (47 x 1400 B), unpaced and paced at B's link
    with open(os.path.join(out, "transfer.csv"), "w") as f:
        w = csv.writer(f)
        w.writerow(["from", "to", "to_link", "gap_us", "packets", "received", "transfer_ms_on_receiver", "mbit_s"])
        gap_link = {1000: 0, 100: 120, 10: 1200}[ib["eth"]]
        for gap in sorted(set([0, gap_link])):
            for rep in range(5):
                warm_up(a, b)
                b.call(SINK, b"\x00", timeout=3, retries=3)
                a.call(BLAST, struct.pack(">IIHI", ip_u32(b.n), 47, 1400, int(cps[a.n] * gap / 1e6)), timeout=30)
                time.sleep(0.5)
                rc, by, tf, tl, mx = struct.unpack(">IQQQI", b.call(SINK, b"\x01", timeout=3, retries=3))
                dt = (tl - tf) * 1e3 / cps[b.n] if rc > 1 else 0
                row = [a.n, b.n, ib["eth"], gap, 47, rc, "%.3f" % dt, "%.2f" % (by * 8 / (dt / 1e3) / 1e6) if dt else ""]
                w.writerow(row); print("TRANSFER", row); sys.stdout.flush()
    set_hw(b, 2, 1000, 40)
    print("saved in", out)


if __name__ == "__main__":
    main()
