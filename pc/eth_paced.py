import os, sys, time, struct, traceback
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from explore_hw import info, set_hw
from measure_pair import Board, warm_up, ip_u32, BLAST, SINK
r, t = Board(13), Board(36)
rcps = info(r)["cps"]
def pblast(src, dst, dst_cps, n, gap_us, src_cps):
    warm_up(src, dst)
    dst.call(SINK, b"\x00", timeout=3, retries=3)
    sent, errs, t0, t1 = struct.unpack(">IIQQ", src.call(BLAST, struct.pack(">IIHI", ip_u32(dst.n), n, 1400, int(src_cps*gap_us/1e6)), timeout=120))
    time.sleep(1.0)
    rc, by, tf, tl, mx = struct.unpack(">IQQQI", dst.call(SINK, b"\x01", timeout=3, retries=3))
    rate = by*8/((tl-tf)/float(dst_cps))/1e6 if rc > 1 else 0
    return "sent %d err %d recv %d rate %.2f Mbit/s" % (sent, errs, rc, rate)
for eth, runs in ((100, [(2000, 0), (2000, 125), (2000, 120)]), (10, [(300, 0), (300, 1250), (300, 1200)])):
    i, secs = set_hw(t, 0, eth, 40); time.sleep(2)
    print("ETH", eth, "set:", i["eth"]); sys.stdout.flush()
    for n, gap in runs:
        try:
            print("  R->T n %d gap %d: %s" % (n, gap, pblast(r, t, i["cps"], n, gap, rcps)))
            print("  T->R n %d gap %d: %s" % (n, gap, pblast(t, r, rcps, n, gap, i["cps"])))
        except Exception as e:
            print("  ERROR n %d gap %d: %r" % (n, gap, e))
        sys.stdout.flush()
i, secs = set_hw(t, 0, 1000, 40); print("restored", i["eth"])
