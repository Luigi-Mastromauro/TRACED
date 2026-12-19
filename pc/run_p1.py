"""TRACED block P1 on the boards: round 0 (ANNOUNCE + public admission).

The PC sends PARAMS (development classes of pc/params.json) and START, then
collects the signed LOG line of every board (logrx.py) and checks:
  - every board has the same participant list (list hash) and the same verdicts;
  - honest boards: admitted, 10/10 valid; test hooks (option --attack):
      <board>:1  wrong answers to its admission challenges  -> must be REJECTED
      <board>:2  declares 666.7 MHz whatever its clock     -> TIMESTAMP and SELF-REPORT invalid
  - times: send -> answer of every admission challenge seen by every observer,
    per class of the challenged board; own processing time; when each board
    finished recomputing and sent its JUDGEMENT.

usage: env/bin/python pc/run_p1.py [--attack B:code ...]
output: measurements/<date>_p1/{verdicts.csv, boards.csv, times.csv, summary.txt}, runs/<run_id>/
"""
import csv, datetime, hashlib, json, os, statistics, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import msg as M
import params as PR
import logrx

KINDS = ["HASH", "SEQUENCE", "RANGE", "MATVEC", "ECHO", "TIMESTAMP", "SELF-REPORT"]
WK = {1: "HASH", 2: "SORT", 3: "MATVEC", 4: "RANGE", 5: "SEQUENCE", 100: "ECHO", 101: "TIMESTAMP", 102: "SELF-REPORT"}


def kinds_of(x):
    """same rule as firmware close_list(): decision 7k, rotated by X"""
    compute = [1, 5, 4, 3]
    K = [1, 5, 4, 3, 100, 101, 102, compute[x % 4], compute[(x + 1) % 4], compute[(x + 2) % 4]]
    return [K[(s + x) % 10] for s in range(10)]


def main():
    attacks = {}
    a = sys.argv[1:]
    while a:
        if a[0] == "--attack":
            b, c = a[1].split(":"); attacks[b] = [int(c), 0]; a = a[2:]
        else:
            sys.exit(__doc__)
    boards = PR.CFG["boards"]["protocol"]
    PR.CFG["boards"]["attack_of"] = attacks
    cls = {b: c for c in PR.CLASSES for b in PR.CFG["boards"]["class_of"][c]}
    out = os.path.join(PR.ROOT, "measurements", "%s_p1%s" % (datetime.datetime.now().strftime("%Y%m%d_%H%M%S"),
                                                             "_attack" if attacks else ""))
    os.makedirs(out)
    run_id = int(time.time()) & 0x7FFFFFFF
    d = os.path.join(PR.ROOT, "runs", "%08x" % run_id); os.makedirs(d)
    pl = PR.payload()
    pkt, sends = PR.send_checked(M.T["PARAMS"], run_id, pl, boards, lambda st: st["status"] == "OK" and st["run_id"] == run_id)
    open(os.path.join(d, "params.bin"), "wb").write(pkt)
    json.dump(PR.CFG, open(os.path.join(d, "params.json"), "w"), indent=1)
    phash = hashlib.sha256(pl).hexdigest()
    print("PARAMS run %08x (attacks %s), sends %s" % (run_id, attacks or "none", sends))
    PR.send_checked(M.T["START"], run_id, b"", boards, lambda st: st["started"] == 1)
    t_start = time.time()
    P = PR.CFG["params"]
    wait = (P["announce_ms"]["v"] + P["admission_ms"]["v"]) / 1000.0 + 15
    logs, bad = logrx.collect(PR.CFG["run"]["log_port"], len(boards), wait)
    print("LOG lines: %d of %d (%d rejected), %.1f s after START" % (len(logs), len(boards), bad, time.time() - t_start))

    lines = []
    say = lambda s: (lines.append(s), print(s))
    missing = [b for b in boards if b not in logs]
    if missing:
        say("NO LOG from %s" % missing)
    hashes = {l["list_hash"] for l in logs.values()}
    say("participant list hash: %s (%d different)" % (", ".join(sorted(hashes)), len(hashes)))
    say("params hash in LOG = PC: %s" % all(l["params_hash"] == phash for l in logs.values()))
    # verdicts: the same on every board?
    verdict = {}
    for b, l in logs.items():
        for r in l["rows"]:
            verdict.setdefault(r["id"], set()).add((r["status"], r["median"]))
    with open(os.path.join(out, "verdicts.csv"), "w") as f:
        w = csv.writer(f); w.writerow(["board", "class", "attack", "verdicts (status, median) as seen by the boards", "same on all"])
        for x in sorted(verdict):
            v = verdict[x]
            w.writerow([x, cls.get(x), attacks.get(str(x), [0])[0], sorted(v), len(v) == 1])
            say("board %d %-6s attack %d: %s%s" % (x, cls.get(x), attacks.get(str(x), [0])[0], sorted(v), "" if len(v) == 1 else "  <-- DIFFERENT"))
    # per-board figures
    with open(os.path.join(out, "boards.csv"), "w") as f:
        w = csv.writer(f)
        cols = ["t_list_ms", "t_backlog_ms", "t_judgement_ms", "n_recomputed", "own_answers", "own_proc_max_us",
                "bad_challenger", "rq_drops", "unjudged", "judgements", "tx_retried", "tx_fail", "tx_wait_max_us", "tx_ok", "drv_err_alloc", "drv_err_slot", "drv_err_tohw"]
        w.writerow(["board", "class"] + cols + ["parser_drops"])
        for b in sorted(logs):
            l = logs[b]
            w.writerow([b, cls[b]] + [l.get(c) for c in cols] + [sum(l["drops"].values())])
        for c in PR.CLASSES:
            ls = [logs[b] for b in logs if cls[b] == c]
            if ls:
                say("%-6s: backlog done %d-%d ms, JUDGEMENT at %d-%d ms, own answer processing max %.1f ms, unjudged %d, bad challenger %d, queue drops %d" % (
                    c, min(l["t_backlog_ms"] for l in ls), max(l["t_backlog_ms"] for l in ls),
                    min(l["t_judgement_ms"] for l in ls), max(l["t_judgement_ms"] for l in ls),
                    max(l["own_proc_max_us"] for l in ls) / 1000.0, sum(l["unjudged"] for l in ls),
                    sum(l["bad_challenger"] for l in ls), sum(l["rq_drops"] for l in ls)))
    say("sends that found the Tx ring full: %s; failed after 50 ms: %d; longest wait %.1f ms" % (
        {b: logs[b].get("tx_retried") for b in sorted(logs) if logs[b].get("tx_retried")},
        sum(l.get("tx_fail", 0) for l in logs.values()), max(l.get("tx_wait_max_us", 0) for l in logs.values()) / 1000.0))
    say("driver Tx errors (BD alloc / pbuf slot busy / to hw): %s" % {b: (logs[b].get("drv_err_alloc"), logs[b].get("drv_err_slot"), logs[b].get("drv_err_tohw")) for b in sorted(logs) if any(logs[b].get(k) for k in ("drv_err_alloc", "drv_err_slot", "drv_err_tohw"))})
    # times: send -> answer per kind and class of the challenged board
    with open(os.path.join(out, "times.csv"), "w") as f:
        w = csv.writer(f); w.writerow(["observer", "challenged", "class", "slot", "kind", "time_ms"])
        per = {}
        for b, l in logs.items():
            for x, ts in l["times"].items():
                if x == b:
                    continue
                for s, t in enumerate(ts):
                    k = WK[kinds_of(x)[s]]
                    w.writerow([b, x, cls.get(x), s, k, t])
                    if t is not None:
                        per.setdefault((cls.get(x), k), []).append(t)
        for c in PR.CLASSES:
            say("%-6s answers (ms, median / max): %s" % (c, ", ".join(
                "%s %.1f/%.1f" % (k, statistics.median(per[(c, k)]), max(per[(c, k)])) for k in KINDS if (c, k) in per)))
    # TIMESTAMP and SELF-REPORT figures
    for x in sorted(verdict):
        ts = [r["ts_err_ppm"] for l in logs.values() for r in l["rows"] if r["id"] == x and l["sender"] != x]
        sr = [r["sr_ratio"] for l in logs.values() for r in l["rows"] if r["id"] == x and l["sender"] != x]
        say("board %d: TIMESTAMP rate error %d..%d ppm, SELF-REPORT measured/expected %.2f..%.2f" % (x, min(ts), max(ts), min(sr), max(sr)))
    open(os.path.join(out, "summary.txt"), "w").write("run %08x\n" % run_id + "\n".join(lines) + "\n")
    json.dump({str(b): l for b, l in logs.items()}, open(os.path.join(out, "logs.json"), "w"), indent=1, default=str)
    print("saved in", out)


if __name__ == "__main__":
    main()
