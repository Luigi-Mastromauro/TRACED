"""TRACED block P4 report (work rounds, from round boot_rounds + 1).

Called by run_p2.py (which runs admission, rounds 1-5, the election and the work rounds
in one run). Checks on the LOG lines of the work rounds:
  - every board logged every work round; coordinators and workers as the election said;
  - pairs: the PC redoes the public hash rule (decision P4b) from the coordinator's
    workers and quotas and compares it with the pairs the coordinator logged;
  - per worker and round: items, valid / negative tasks, hidden challenge, outcomes,
    b_challenge, b_task, trust, bad rounds, status (exclusion), heartbeats;
  - response times per class, third workers, tasks the coordinator computed itself;
  - CHECKs (P4-2a): kind per round, ok / failed (why) / missing, round trip, TIMESTAMP
    rate error; refusals (P4-2b..d): refused items, window, quota, rounds over 20%.
output: op.csv in the run folder.
"""
import csv, hashlib, itertools, os, struct


def pairs_rule(workers, quotas, rnd, coord):
    """decision P4b: candidate pairs (ID order) that do not lower the tasks still possible; SHA-256 picks"""
    q = dict(zip(workers, quotas)); out = []; n = 0
    pairable = lambda q: min(sum(q.values()) // 2, sum(q.values()) - max(q.values(), default=0))
    while True:
        cands = []; can = pairable(q)
        for a, b in itertools.combinations(workers, 2):
            if q[a] <= 0 or q[b] <= 0:
                continue
            q[a] -= 1; q[b] -= 1
            if pairable(q) == can - 1:
                cands.append((a, b))
            q[a] += 1; q[b] += 1
        if not cands:
            return out
        n += 1
        h = int.from_bytes(hashlib.sha256(struct.pack(">IHI", rnd, coord, n)).digest()[:8], "big")
        a, b = cands[h % len(cands)]
        q[a] -= 1; q[b] -= 1
        out.append((a, b))


def report(oplogs, p3logs, boards, cls, att, say, out, P):
    first = P["boot_rounds"] + 1
    rounds = list(range(first, first + P["op_rounds"]))
    miss = [(b, r) for r in rounds for b in boards if (b, r) not in oplogs]
    say("P4: work-round LOG lines %d of %d%s" % (len(oplogs), len(rounds) * len(boards), "" if not miss else ", missing %s" % miss[:20]))
    if not oplogs:
        return
    el = next((l["adopted"] for l in p3logs.values() if l.get("adopted")), None)
    coords = el["coordinators"] if el else []
    rows = []
    pair_bad = []
    ncr = 0
    for r in rounds:
        # coordinators of round r as the boards logged them (they change after a demotion, P4-3e)
        for c in sorted(b for (b, rr), l in oplogs.items() if rr == r and l["op_role"] == "coordinator"):
            l = oplogs[(c, r)]
            ncr += 1
            ws = [w["id"] for w in l["workers"]]
            want = pairs_rule(ws, [w["quota"] for w in l["workers"]], r, c)
            got = [(t["a"], t["b"]) for t in l.get("tasks", [])]
            if want != got:
                pair_bad.append((r, c, want, got))
            for w in l["workers"]:
                rows.append(dict(round=r, coordinator=c, **w))
    say("P4: pairs as the public hash rule (P4b), redone on the PC: %s" % ("all %d coordinator-rounds match" % ncr if not pair_bad else "MISMATCH %s" % pair_bad[:3]))
    # trust per worker over the work rounds
    say("P4: per worker (its coordinator's view): trust per round (task/challenge outcome +/-/=), excluded at round")
    ids = sorted({w["id"] for w in rows})
    sym = {"positive": "+", "negative": "-", "unchanged": "="}
    for x in ids:
        cells = []
        excl = None
        for r in rounds:
            w = next((w for w in rows if w["id"] == x and w["round"] == r), None)
            if not w:
                cells.append("   -   ")
                continue
            cells.append("%s%s%.3f" % (sym.get(w["outcome_task"], "?"), sym.get(w["outcome_challenge"], "?"), w["trust"]))
            if w["status"] == "DEACTIVATED" and excl is None:
                excl = r
        say("  %d %-6s att %d: %s%s" % (x, cls.get(x), att(x), " ".join(cells), "  EXCLUDED at round %d" % excl if excl else ""))
    # quotas and work per class
    for c in ("strong", "medium", "weak"):
        v = [w for w in rows if cls.get(w["id"]) == c and not att(w["id"])]
        if v:
            say("P4: %-6s honest workers: quota %s, items per round %d-%d, tasks valid %d negative %d, challenges %s, response max %.1f ms" % (
                c, sorted({w["quota"] for w in v}), min(w["items"] for w in v), max(w["items"] for w in v),
                sum(w["tasks_valid"] for w in v), sum(w["tasks_negative"] for w in v),
                {k: sum(1 for w in v if w["challenge"] == k) for k in sorted({w["challenge"] for w in v})},
                max(w["resp_max_us"] for w in v) / 1000))
    cl = [l for (b, r), l in oplogs.items() if l["op_role"] == "coordinator"]
    say("P4: tasks %d, third workers %d, computed by the coordinator %d, anomalies %d, unresolved %d; assignment time max %.1f ms" % (
        sum(len(l.get("tasks", [])) for l in cl), sum(l.get("thirds", 0) for l in cl), sum(l.get("self_computed", 0) for l in cl),
        sum(l.get("anomalies", 0) for l in cl), sum(l.get("unresolved", 0) for l in cl), max([l.get("t_assign_us", 0) for l in cl] or [0]) / 1000))
    excluded = {w["id"] for w in rows if w["status"] == "DEACTIVATED"}
    wl = [l for (b, r), l in oplogs.items() if l["op_role"] == "worker" and b not in excluded]   # an excluded worker gets no more HB
    say("P4: workers: items received %d, computed %d, WORK from a wrong sender %d, longest computation %.1f ms" % (
        sum(l["items_rx"] for l in wl if l["round"] == rounds[-1]), sum(l["items_done"] for l in wl if l["round"] == rounds[-1]),
        sum(l["work_bad"] for l in wl if l["round"] == rounds[-1]), max(l["proc_max_us"] for l in wl) / 1000 if wl else 0))
    say("P4: heartbeats per round: worker -> coordinator min %d max %d, coordinator -> worker min %d max %d; missed in a row max %d / %d" % (
        min(w["hb_rx"] for w in rows), max(w["hb_rx"] for w in rows),
        min(l["coord_hb_rx"] for l in wl), max(l["coord_hb_rx"] for l in wl),
        max(w["hb_missed"] for w in rows), max(l["coord_hb_missed"] for l in wl)))
    if rows and "check" in rows[0]:
        # CHECKs (P4-2a)
        for kind in ("ECHO", "TIMESTAMP", "SELF-REPORT"):
            v = [w for w in rows if w["check"] == kind]
            if not v:
                continue
            hon = [w for w in v if not att(w["id"])]
            st = lambda l: {k: sum(1 for w in l if w["check_state"] == k) for k in sorted({w["check_state"] for w in l})}
            extra = ""
            if kind == "TIMESTAMP" and hon:
                extra = ", honest rate error max %d ppm" % max(abs(w["check_val"]) for w in hon if w["check_state"] == "ok") if any(w["check_state"] == "ok" for w in hon) else ""
            rtt = {c: max((w["check_rtt_us"] for w in hon if cls.get(w["id"]) == c and w["check_state"] == "ok"), default=0) / 1000 for c in ("strong", "medium", "weak")}
            say("P4: CHECK %-11s rounds %s: honest workers %s, attackers %s; round trip max strong %.1f / medium %.1f / weak %.1f ms%s" % (
                kind, sorted({w["round"] for w in v}), st(hon), st([w for w in v if att(w["id"])]), rtt["strong"], rtt["medium"], rtt["weak"], extra))
        bad = [w for w in rows if w["check_state"] in ("failed", "missing")]
        for x in sorted({w["id"] for w in bad}):
            say("  CHECK not ok, worker %d att %d: %s" % (x, att(x), ", ".join(
                "r%d %s %s%s" % (w["round"], w["check"], w["check_state"], " (%s, %d)" % (w["check_why"], w["check_val"]) if w["check_state"] == "failed" else "")
                for w in bad if w["id"] == x)))
        # refusals (P4-2b..d)
        last = {b: l for (b, r), l in oplogs.items() if r == rounds[-1] and l["op_role"] == "worker"}
        say("P4: refusals: workers that refused %s; refused by the overload estimate (P4-2b), all workers: %d" % (
            {b: l["refused_n"] for b, l in sorted(last.items()) if l["refused_n"]} or "none", sum(l["refused_est"] for l in last.values())))
        for x in sorted({w["id"] for w in rows if w["refused"]}):
            say("  refusals of %d att %d (round: quota, items, refused, window refused/items, over 20%%): %s" % (x, att(x), "  ".join(
                "r%d %d,%d,%d,%d/%d%s" % (w["round"], w["quota"], w["items"], w["refused"], w["win_refused"], w["win_items"], ",OVER" if w["refusals_over_20"] else "")
                for w in rows if w["id"] == x)))
        say("P4: CHECKs answered by the workers (sum over the run, last round's counter): %d" % sum(l["ck_answered"] for l in last.values()))
    peer_report(oplogs, rounds, boards, cls, att, say, out, P, coords)
    p5_report(oplogs, rounds, boards, cls, att, say)
    with open(os.path.join(out, "op.csv"), "w") as f:
        keys = ["round", "coordinator", "id", "quota", "items", "tasks_valid", "tasks_negative", "challenge", "refused", "outcome_task",
                "outcome_challenge", "b_challenge", "b_task", "trust", "bad_rounds", "high_rounds", "status", "hb_rx", "hb_missed", "resp_max_us"]
        if rows and "check" in rows[0]:
            keys += ["check", "check_state", "check_why", "check_val", "check_rtt_us", "win_items", "win_refused", "refusals_over_20"]
        w = csv.writer(f)
        w.writerow(keys + ["class", "attack"])
        for row in rows:
            w.writerow([row[k] for k in keys] + [cls.get(row["id"]), att(row["id"])])


def peer_report(oplogs, rounds, boards, cls, att, say, out, P, coords0):
    """block P4-3: coordinators judging each other, SYNC checks, candidate list, changes of coordinator"""
    cl = {(b, r): l for (b, r), l in oplogs.items() if l["op_role"] == "coordinator" and "peers" in l}
    if not cl:
        return
    per_round = {r: sorted(b for (b, rr) in cl if rr == r) for r in rounds}
    say("P4-3: coordinators per round: %s" % "  ".join("r%d %s" % (r, per_round[r]) for r in rounds))
    # median trust of each coordinator, per round, as each other coordinator computed it
    allc = sorted({p["id"] for l in cl.values() for p in l["peers"]})
    say("P4-3: coordinator trust = median of its judges (P4-3b), per round, as computed by the other coordinators (min-max); judge outcomes +/- (all judges)")
    for y in allc:
        cells = []
        for r in rounds:
            v = [p["median_trust"] for (b, rr), l in cl.items() if rr == r and b != y for p in l["peers"] if p["id"] == y and p["judges"]]
            o = [p["judge_outcome"] for (b, rr), l in cl.items() if rr == r and b != y for p in l["peers"] if p["id"] == y]
            sym = "".join({"positive": "+", "negative": "-"}.get(x, "=") for x in o)
            cells.append("%-4s%s" % (sym, ("%.3f" % min(v) if min(v) == max(v) else "%.3f-%.3f" % (min(v), max(v))) if v else "  -  "))
        say("  %d %-6s att %2d: %s" % (y, cls.get(y), att(y), " ".join(cells)))
    pcs = [p for l in cl.values() for p in l["peers"] if p["peer_challenge"] != "none"]
    hon = [p for p in pcs if not att(p["id"])]
    say("P4-3: PEER_CHALLENGE honest targets %s, round trip max %.1f ms; attacking targets %s" % (
        {k: sum(1 for p in hon if p["peer_challenge"] == k) for k in sorted({p["peer_challenge"] for p in hon})},
        max((p["pc_rtt_us"] for p in hon if p["peer_challenge"] == "ok"), default=0) / 1000,
        {k: sum(1 for p in pcs if att(p["id"]) and p["peer_challenge"] == k) for k in sorted({p["peer_challenge"] for p in pcs if att(p["id"])})}))
    sy = [(b, r, p) for (b, r), l in cl.items() for p in l["peers"] if p["sync"] != "none"]
    say("P4-3: SYNC checks: %s" % {k: sum(1 for _, _, p in sy if p["sync"] == k) for k in sorted({p["sync"] for _, _, p in sy})})
    for b, r, p in sorted(sy, key=lambda t: (t[1], t[0])):
        if p["sync"] in ("failed", "missing"):
            say("  round %d: %d judged the SYNC of %d (att %d) %s %s" % (r, b, p["id"], att(p["id"]), p["sync"], p["sync_why"]))
    hb = [p for l in cl.values() for p in l["peers"] if p["id"] != 0]
    say("P4-3: PEER_HB per round min %d max %d, missed in a row max %d" % (
        min((p["peer_hb_rx"] for (b, r), l in cl.items() for p in l["peers"] if p["id"] != b), default=0),
        max((p["peer_hb_rx"] for p in hb), default=0), max((p["peer_hb_missed"] for p in hb), default=0)))
    # candidate list (P4-3d)
    for r in rounds:
        ls = {b: (l["cand_n"], tuple(l["cand_first"]), l["cand_hash"]) for (b, rr), l in cl.items() if rr == r and l["cand_n"] is not None}
        if len(set(ls.values())) > 1:
            say("P4-3: round %d candidate lists differ: %s" % (r, ls))
    last = {b: l for (b, r), l in cl.items() if r == rounds[-1]}
    say("P4-3: candidate list (P4-3d) at the last round: %s; hash compared in SYNCs %d, mismatches %d; SYNC late %d, unchecked (after a promotion) %d" % (
        {b: (l["cand_n"], l["cand_first"]) for b, l in sorted(last.items())},
        sum(l["cand_compared"] for l in last.values()), sum(l["cand_mismatch"] for l in last.values()),
        sum(l["sync_late"] for l in last.values()), sum(l["sync_unchecked"] for l in last.values())))
    for r in rounds:
        c = {b: l["cand_first"] for (b, rr), l in cl.items() if rr == r and l["cand_n"] is not None}
        say("  r%d candidates (first 4) %s" % (r, sorted(set(tuple(v) for v in c.values()))))
    # changes of coordinator (P4-3e)
    lastall = {b: l for (b, r), l in oplogs.items() if r == rounds[-1]}
    ch = {b: tuple((c["round"], c["cluster"], c["old"], c["new"]) for c in l.get("changes", [])) for b, l in lastall.items()}
    say("P4-3: changes applied (round, cluster, old, new): %s; boards that applied them %d of %d; announcements sent %d, rejected %d; promoted waited for the last SYNC %s ms" % (
        sorted(set(ch.values())), sum(1 for v in ch.values() if v), len(ch),
        sum(l["announced"] for l in last.values()), sum(l["change_bad"] for l in last.values()),
        sorted({round(l["promoted_wait_us"] / 1000, 1) for l in oplogs.values() if l.get("promoted_wait_us")})))
    # roles after the changes: every worker's coordinator matches the coordinator's worker list
    bad = []
    for r in rounds:
        for (b, rr), l in oplogs.items():
            if rr != r or l["op_role"] != "coordinator":
                continue
            ws = {w["id"] for w in l["workers"]}
            for x in ws:
                wl = oplogs.get((x, r))
                if wl and (wl["op_role"] != "worker" or wl["op_cluster"] != l["op_cluster"]):
                    bad.append((r, b, x, wl["op_role"], wl["op_cluster"]))
    say("P4-3: worker lists vs the workers' own role and cluster: %s" % ("all consistent" if not bad else "MISMATCH %s" % bad[:5]))
    with open(os.path.join(out, "peers.csv"), "w") as f:
        w = csv.writer(f)
        keys = ["id", "peer_challenge", "pc_rtt_us", "sync", "sync_why", "judge_outcome", "judge_b", "judge_trust", "median_trust", "judges", "peer_hb_rx", "peer_hb_missed"]
        w.writerow(["round", "judge"] + keys + ["attack"])
        for (b, r), l in sorted(cl.items(), key=lambda t: (t[0][1], t[0][0])):
            for p in l["peers"]:
                w.writerow([r, b] + [p[k] for k in keys] + [att(p["id"])])


def p5_report(oplogs, rounds, boards, cls, att, say):
    """block P5 (P5e, P5f): workers declared FAILED, admissions, join state of each board, LOG gaps"""
    if not any("n_failed" in l for l in oplogs.values()):
        return
    gaps = {b: [r for r in rounds if (b, r) not in oplogs] for b in boards}
    gaps = {b: v for b, v in gaps.items() if v}
    say("P5: LOG gaps (rounds with no LOG line): %s" % ({b: "%d-%d" % (v[0], v[-1]) if v == list(range(v[0], v[-1] + 1)) else v
                                                      for b, v in gaps.items()} or "none"))
    fail = []
    for (b, r), l in sorted(oplogs.items(), key=lambda t: (t[0][1], t[0][0])):
        for w in l.get("workers", []):
            if w["status"] == "FAILED":
                fail.append((r, b, w["id"], w["trust"], w["hb_missed"]))
    first_fail = {}
    for r, b, x, tr, hm in fail:
        first_fail.setdefault(x, (r, b, tr, hm))
    say("P5: workers FAILED (first round, by coordinator, trust after the penalty, HB missed in a row): %s" % (
        {x: v for x, v in first_fail.items()} or "none"))
    seen = {}
    for (b, r), l in sorted(oplogs.items(), key=lambda t: (t[0][1], t[0][0])):
        for a in l.get("admissions", []):
            seen.setdefault((a["id"], a["resp"], a["valid"], a["passed"]), []).append((r, b, a["mine"]))
    for (x, resp, v, ps), obs in seen.items():
        say("P5: admission of %d (att %d) by %d: %d of 10 valid, %s; logged by %s" % (
            x, att(x), resp, v, "PASSED" if ps else "REFUSED", ", ".join("%d in r%d (own count %s)" % (b, r, m) for r, b, m in obs)))
    for b in boards:
        js = [(r, oplogs[(b, r)].get("join_state"), oplogs[(b, r)].get("join_eff"), oplogs[(b, r)].get("join_reqs"),
               oplogs[(b, r)].get("op_role")) for r in rounds if (b, r) in oplogs and oplogs[(b, r)].get("join_state") not in (None, "none")]
        if js or b in gaps:
            say("P5: board %d: join state per round %s; role per round %s" % (b, js or "-", " ".join(
                "r%d:%s" % (r, (oplogs[(b, r)]["op_role"] or "-")[:5]) for r in rounds if (b, r) in oplogs)))
    al = [(r, b, l["align_n"], l["align_us"] / 1000) for (b, r), l in sorted(oplogs.items(), key=lambda t: (t[0][1], t[0][0])) if l.get("align_n")]
    say("P5: rounds closed early (P5h; round, board, times, ms): %s" % (al or "none"))
    ig = {b: l.get("ahead_ignored") for (b, r), l in oplogs.items() if r == rounds[-1] and l.get("ahead_ignored")}
    say("P5: a single coordinator ahead, ignored (count per coordinator at the last round): %s" % (ig or "none"))
    dd = [(r, b) for (b, r), l in sorted(oplogs.items(), key=lambda t: (t[0][1], t[0][0])) if l.get("dead_seen")]
    say("P5: coordinator deaths seen at the deadline (round, by): %s" % (dd or "none"))
    lv = {}
    for (b, r), l in oplogs.items():
        if l.get("late"):
            lv.setdefault(tuple(sorted(l["late"].items())), []).append(b)
    for k, bs in lv.items():
        say("P5: late board measured (P5i): %s; known by %d boards%s" % (dict(k), len(set(bs)), "" if len(lv) == 1 else " <-- boards DISAGREE"))
    if any("bans" in l for l in oplogs.values()):
        last = {b: l for (b, r), l in oplogs.items() if r == rounds[-1]}
        bv = {}
        for b, l in last.items():
            for e in l["bans"]:
                bv.setdefault((e["requested"], e["bound"], e["round"], e["by_ip"], e["by_mac"]), []).append(b)
        for (rq_, bd, rr, bi, bm), bs in bv.items():
            say("P5: source banned (P5j): ID %d asked from the source of %d (round %d, matched by IP %d, MAC %d); seen by %d boards %s; status of %d at the last round: %s" % (
                rq_, bd, rr, bi, bm, len(bs), sorted(bs), bd, sorted({w["status"] for l in last.values() for w in l.get("workers", []) if w["id"] == bd}) or "not a worker"))
        say("P5: bans: none" if not bv else "P5: messages dropped from banned sources (sum, last round) %d" % sum(l["ban_drops"] for l in last.values()))
        say("P5: messages whose source IP/MAC differs from the sender's PARAMS entry (sum over boards, must be 0): %d" % sum(l["src_mismatch"] for l in last.values()))
    lm = {(b, r): (l.get("late_cpu_mine"), l.get("late_refused")) for (b, r), l in oplogs.items() if l.get("late_cpu_mine")}
    if lm:
        last = {}
        for (b, r), v in sorted(lm.items(), key=lambda t: t[0][1]):
            last[b] = v
        say("P5: late board CPU_norm measured by each coordinator itself (dev choice 3; board: (own, refused)): %s" % last)
    jl = {}                                           # join_rx / join_ignored are run totals: the last LOG of each board
    for (b, r), l in sorted(oplogs.items(), key=lambda t: t[0][1]):
        jl[b] = l
    say("P5: JOIN_REQ received by the coordinators %d, ignored %d (sum of the run totals; per board %s)" % (
        sum(l.get("join_rx", 0) for l in jl.values()), sum(l.get("join_ignored", 0) for l in jl.values()),
        {b: l.get("join_rx", 0) for b, l in sorted(jl.items()) if l.get("join_rx", 0)}))
