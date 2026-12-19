"""TRACED load test with all protocol boards (before the real protocol):
the admission peak. Every board sends n signed messages "to all" (one
signature, one unicast copy to each of the other 19, decision 8i); every
board parses and verifies everything it receives. Classes from PARAMS
(development assignment of pc/params.json).

Scenarios (n = 20 messages per board: about 10 challenges sent + 10 answers,
as in the admission; 19 x 20 = 380 messages to verify per board):
  burst      all at once
  spread_4s  one message every 200 ms (slots, decision 7h)
  spread_10s one message every 500 ms

Per board: messages expected / accepted, parser drops, frames dropped by the
Ethernet controller (no free Rx descriptor: resource errors; overrun), time
from its own start of sending to its last accepted message.

usage: env/bin/python pc/loadtest.py [repeats]
output: measurements/<date>_loadtest20/{boards.csv, summary.csv}
"""
import csv, datetime, os, struct, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import msg as M
import params as PR
from measure_pair import Board
from msgtest import setup, stats, SEND
from explore_hw import info

LOAD_STATS = 21
N = 20
SCENARIOS = [("burst", 0), ("spread_4s", 200), ("spread_10s", 500)]


def load_stats(x, op):
    b = x.call(LOAD_STATS, bytes([op]), timeout=3, retries=5)
    v = struct.unpack(">IIIIQQBHIIQQIQI", b)
    keys = ["frames", "reserr", "overrun", "refills", "t_first_ok", "t_last_ok", "active", "built", "sent", "err",
            "t_send_start", "t_send_end", "sign_max", "now", "rx_resets"]
    return dict(zip(keys, v))


def main():
    reps = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    boards = PR.CFG["boards"]["protocol"]
    cls = {b: c for c in PR.CLASSES for b in PR.CFG["boards"]["class_of"][c]}
    out = os.path.join(PR.ROOT, "measurements", "%s_loadtest%d" % (datetime.datetime.now().strftime("%Y%m%d_%H%M%S"), len(boards)))
    os.makedirs(out)
    B = {b: Board(b) for b in boards}

    run_id = int(time.time()) & 0x7FFFFFFF
    d = os.path.join(PR.ROOT, "runs", "%08x" % run_id); os.makedirs(d)
    pkt, sends = PR.send_checked(M.T["PARAMS"], run_id, PR.payload(), boards,
                                 lambda st: st["status"] == "OK" and st["run_id"] == run_id)
    open(os.path.join(d, "params.bin"), "wb").write(pkt)
    print("PARAMS run %08x, sends %s" % (run_id, sends))
    cps = {}
    for b in boards:
        i = info(B[b]); cps[b] = i["cps"]
        print("board %d: %s, %.1f MHz, %d Mbit/s" % (b, cls[b], i["cpu_hz"] / 1e6, i["eth"]))

    fb = open(os.path.join(out, "boards.csv"), "w"); wb = csv.writer(fb)
    wb.writerow(["scenario", "rep", "board", "class", "expected", "accepted", "parser_drops", "rx_frames",
                 "rx_resource_err", "rx_overrun", "send_s", "done_s", "sign_max_ms"])
    fs = open(os.path.join(out, "summary.csv"), "w"); ws = csv.writer(fs)
    ws.writerow(["scenario", "rep", "class", "boards", "expected", "accepted_min", "accepted_total", "lost_total",
                 "rx_resource_err_total", "done_s_max"])
    for name, gap_ms in SCENARIOS:
        for rep in range(reps):
            for b in boards:
                setup(B[b], b, 1, started=1, rnd=0)
                load_stats(B[b], 0)
            for b in boards:                        # trigger, one board after the other (a few ms)
                tl = [t for t in boards if t != b]
                body = struct.pack(">BHIHBIHB", M.T["TEST"], M.DEST_ALL, 0, N, 1, 0, 64, len(tl)) + \
                    b"".join(struct.pack(">H", t) for t in tl) + struct.pack(">I", int(cps[b] * gap_ms / 1000))
                B[b].call(SEND, body, timeout=3, retries=3)
            time.sleep(N * gap_ms / 1000.0 + 2)
            prev, stable = None, 0
            for _ in range(60):                      # wait until nothing moves any more
                acc = tuple(stats(B[b])["accepted"] for b in boards)
                stable = stable + 1 if acc == prev else 0
                prev = acc
                if stable >= 2:
                    break
                time.sleep(1)
            rows = []
            for b in boards:
                s, l = stats(B[b]), load_stats(B[b], 1)
                exp = N * (len(boards) - 1)
                done = (l["t_last_ok"] - l["t_send_start"]) / cps[b] if l["t_last_ok"] else 0
                row = [name, rep, b, cls[b], exp, s["accepted"], sum(s["drops"].values()), l["frames"], l["reserr"],
                       l["overrun"], "%.2f" % ((l["t_send_end"] - l["t_send_start"]) / cps[b]), "%.2f" % done,
                       "%.2f" % (l["sign_max"] * 1e3 / cps[b])]
                rows.append(row); wb.writerow(row)
            fb.flush()
            for c in PR.CLASSES:
                rc = [r for r in rows if r[3] == c]
                srow = [name, rep, c, len(rc), rc[0][4] * len(rc), min(r[5] for r in rc), sum(r[5] for r in rc),
                        sum(r[4] - r[5] for r in rc), sum(r[8] for r in rc), max(float(r[11]) for r in rc)]
                ws.writerow(srow); print(srow)
            fs.flush()
            for r in rows:
                if r[5] != r[4] or r[6] or r[8] or r[9]:
                    print("   board", r[2], r[3], "accepted %d/%d, parser drops %d, rx resource err %d, overrun %d" % (r[5], r[4], r[6], r[8], r[9]))
    print("saved in", out)


if __name__ == "__main__":
    main()
