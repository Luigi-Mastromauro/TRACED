import os, sys, time, traceback
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from explore_hw import info, set_hw
from measure_pair import Board, warm_up
from baseline import rtt, blast
r, t = Board(13), Board(36)
rcps = info(r)["cps"]
for eth in [100, 10, 1000]:
    try:
        i, secs = set_hw(t, 0, eth, 40)
        print("SET", eth, "->", i, "after %.1fs" % secs); sys.stdout.flush()
        time.sleep(2)
        warm_up(r, t)
        print("  rtt16", rtt(r, t, 16, rcps), "rtt1400", rtt(r, t, 1400, rcps))
        print("  R->T", blast(r, t, i["cps"]), "T->R", blast(t, r, rcps)); sys.stdout.flush()
    except Exception:
        traceback.print_exc()
        for k in range(10):
            try: print("  info:", info(t)); break
            except Exception as e: time.sleep(2)
