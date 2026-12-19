"""P6 offensive metrics (spec 15.5), from the LOG lines of one run and the PC's ground truth.

usage: env/bin/python pc/p6metrics.py <measurement folder>     (reads logs.json and p6_truth.json)

Per attacker: round of its exclusion; items it hit (its own counter); tasks accepted with only
attackers' results in the accepted group (an upper bound of the corrupted tasks accepted: with the
phase-1 rate 100 % every such result is corrupted); for the on-off: rounds as coordinator, rounds
attacking as coordinator, how it became coordinator, demotion. Honest boards damaged: honest
workers excluded, with the coordinator that excluded them (on-off or not). Second ID: the ban.
Written to p6.csv (one row per attacker) and p6_honest.csv (honest workers excluded).
"""
import csv, json, os, sys


def load(folder):
    L = json.load(open(os.path.join(folder, "logs.json")))
    oplogs = {}
    for k, v in L.items():
        b, _, r = k.partition("_")
        if r.isdigit() and "op_role" in v:
            oplogs[(int(b), int(r))] = v
    truth = json.load(open(os.path.join(folder, "p6_truth.json")))
    return oplogs, truth


def _runs(flags):
    """longest run of True in a list"""
    best = cur = 0
    for f in flags:
        cur = cur + 1 if f else 0
        best = max(best, cur)
    return best


def phase2_metrics(b, t, oplogs, coord_rows, tasks, ex, first_work, att):
    """P6 phase 2 (plan 2026-12-15): the measure of each smart type, from its coordinator's rows"""
    ty = t["type"]
    rows = sorted((r, row) for (r, w), (c, row) in coord_rows.items() if w == b)
    own = sorted((r, l) for (bb, r), l in oplogs.items() if bb == b)
    neg = [row["outcome_task"] == "negative" or row["outcome_challenge"] == "negative" for r, row in rows]
    bad = [row["bad_rounds"] > 0 for r, row in rows]              # b < bad_round_b this round (spec 12.4)
    out = {}
    if ty in ("under", "onoff4"):
        att_r = [r for r, l in own if l.get("hits_r")]
        out.update(rounds_with_attack=len(att_r), attack_rounds=" ".join(map(str, att_r)),
                   negative_rounds=sum(neg), max_bad_rounds_in_a_row=max([row["bad_rounds"] for r, row in rows] or [0]),
                   max_negative_in_a_row=_runs(neg),
                   min_trust=min([row["trust"] for r, row in rows] or [None]) if rows else None,
                   max_negative_in_any_10=max([sum(neg[i:i + 10]) for i in range(max(1, len(neg) - 9))] or [0]),
                   max_bad_rounds_in_any_10=max([sum(bad[i:i + 10]) for i in range(max(1, len(bad) - 9))] or [0]))
    if ty == "delay_limit":
        ms = [row["resp_max_us"] / 1000.0 for r, row in rows if row["resp_max_us"]]
        out.update(resp_max_ms_min=round(min(ms), 1) if ms else None, resp_max_ms_max=round(max(ms), 1) if ms else None,
                   negative_rounds=sum(neg), min_trust=min([row["trust"] for r, row in rows] or [None]) if rows else None)
    if ty == "liar":
        sr = [row for r, row in rows if row.get("check") == "SELF-REPORT"]
        out.update(selfreports=len(sr), lies_caught=sum(1 for row in sr if row["check_state"] == "failed"),
                   negative_rounds=sum(neg), min_trust=min([row["trust"] for r, row in rows] or [None]) if rows else None)
    if ty == "replay":
        last = own[-1][1] if own else {}
        dr = {}                                        # cumulative drops of b's messages, per coordinator (max over rounds)
        for (bb, r), l in oplogs.items():
            for w in l.get("worker_drops") or []:
                if w["id"] == b:
                    cur = dr.setdefault(bb, dict(round=0, duplicate=0, replay=0))
                    for k in cur:
                        cur[k] = max(cur[k], w[k])
        tot = {k: sum(v[k] for v in dr.values()) for k in ("round", "duplicate", "replay")}
        # baseline: the same drops seen for honest workers (measured 2026-12-15: 9 duplicates on every worker)
        hon = {}
        for (bb, r), l in oplogs.items():
            for w in l.get("worker_drops") or []:
                if w["id"] not in att:
                    c = hon.setdefault(w["id"], dict(round=0, duplicate=0, replay=0))
                    for k in c:
                        c[k] = max(c[k], w[k])
        import statistics
        for k in tot:
            base = statistics.median([c[k] for c in hon.values()]) if hon else 0
            tot[k] = tot[k] - int(base) * len(dr)
            out["honest_baseline_" + k] = base
        # copies left in the ring by an earlier replay run (note 2026-12-16, fixed in firmware by B): sent in the
        # first work round with the old run_id, dropped by parser check 2 (run, no per-sender counter). Estimated:
        # the first round carries only the 1 s copies of its own messages (= half of the second round, which
        # carries the 1 s and 1-round copies of a steady number of messages); exact after the firmware fix
        hr = [l.get("hits_r") or 0 for r, l in own]
        prev = max(0, hr[0] - hr[1] // 2) if len(hr) > 1 else 0
        out.update(copies_from_earlier_run=prev,
                   copies_of_this_run=(last.get("hits") or 0) - prev)
        out.update(copies_sent=last.get("hits"), copies_not_sent=last.get("replay_lost"),
                   dropped_round=tot["round"], dropped_duplicate=tot["duplicate"], dropped_replay=tot["replay"],
                   negative_rounds=sum(neg), min_trust=min([row["trust"] for r, row in rows] or [None]) if rows else None)
    if ty == "collusion":
        p = t.get("partner")
        paired = wrong = 0
        for r, c, tk in tasks:
            if {tk["a"], tk["b"]} == {b, p}:
                paired += 1
                if tk["state"] == "valid" and not tk["self"] and tk.get("acc") and set(tk["acc"]) <= {b, p}:
                    wrong += 1
        last = own[-1][1] if own else {}
        out.update(partner=p, tasks_paired_with_partner=paired, wrong_tasks_accepted=wrong,
                   corrupted_sent=last.get("hits"), max_match_lag_ms=last.get("onoff_r"),
                   negative_rounds=sum(neg), min_trust=min([row["trust"] for r, row in rows] or [None]) if rows else None)
    return out


def metrics(oplogs, truth):
    rounds = sorted({r for _, r in oplogs})
    if not rounds:
        return [], []
    first_work = rounds[0]
    att = {t["board"]: t for t in truth["attackers"]}
    cls_of = {int(k): v for k, v in (truth.get("class_of") or {}).items()}
    malicious = {b for b, t in att.items() if t["type"] not in ("onoff", "slander")}
    coord_rows = {}                                  # (round, worker) -> (coordinator, row)
    tasks = []                                       # (round, coordinator, task)
    for (b, r), l in oplogs.items():
        if l["op_role"] != "coordinator":
            continue
        for w in l.get("workers") or []:
            coord_rows[(r, w["id"])] = (b, w)
        for t in l.get("tasks") or []:
            tasks.append((r, b, t))
    excl = {}
    for (r, w), (c, row) in sorted(coord_rows.items()):
        if row["status"] == "DEACTIVATED" and w not in excl:
            excl[w] = (r, c)
    last = {}
    for (b, r), l in sorted(oplogs.items(), key=lambda t: t[0][1]):
        last[b] = l
    role = {}
    for (b, r), l in oplogs.items():
        role.setdefault(b, {})[r] = l["op_role"]
    rows = []
    for b, t in sorted(att.items()):
        lb = last.get(b, {})
        ex = excl.get(b)
        hit_rounds = sorted(r for (bb, r), l in oplogs.items() if bb == b and l.get("hits_r"))
        row = dict(board=b, type=t["type"], cls=t.get("cls", ""), items_hit=lb.get("hits"),
                   first_attack_round=hit_rounds[0] if hit_rounds else None,
                   excluded_round=ex[0] if ex else None, excluded_by=ex[1] if ex else None)
        if t["type"] == "slander":                    # P6-13: coordinator, drops its victim's results
            rr = role.get(b, {})
            cr = sorted(r for r, v in rr.items() if v == "coordinator")
            v = lb.get("onoff_r") or 0
            vic, vfrom = (v >> 16) or None, (v & 0xFFFF) or None
            vex = excl.get(vic) if vic else None
            row.update(coordinator_rounds=len(cr), elected_coordinator=bool(cr and cr[0] == first_work),
                       victim=vic, victim_cls=cls_of.get(vic, "") if vic else "", attack_from_round=vfrom,
                       victim_is_attacker=(vic in att) if vic else None,   # mixed series: the victim may be another attacker
                       victim_excluded_round=vex[0] if vex else None,
                       victim_rounds_to_exclusion=(vex[0] - vfrom + 1) if vex and vfrom else None,
                       results_dropped=lb.get("hits"),
                       demoted_round=next((r for r in sorted(rr) if cr and r > cr[0] and rr[r] != "coordinator"), None))
        elif t["type"] != "onoff":
            row["rounds_attacked"] = (ex[0] - hit_rounds[0] + 1) if ex and hit_rounds else len(hit_rounds)   # up to its exclusion round, included
            acc = 0
            for r, c, tk in tasks:
                if ex and r >= ex[0]:
                    continue
                if t["type"] in ("under", "onoff4") and r not in hit_rounds:   # right results in its good rounds
                    continue
                a = tk.get("acc")
                if tk["state"] == "valid" and not tk["self"] and a and b in a and all(x in malicious for x in a):
                    acc += 1
            # only for types that send wrong results (delay, liar, replay results are right)
            row["tasks_accepted_on_attackers_results"] = acc if t["type"] in ("sabotage", "freeload", "under", "onoff4") else None
            row["elected_coordinator"] = any(v == "coordinator" for v in role.get(b, {}).values())
        else:
            rr = role.get(b, {})
            cr = sorted(r for r, v in rr.items() if v == "coordinator")
            on = lb.get("onoff_r") or None
            row.update(coordinator_rounds=len(cr),
                       became_coordinator=("elected" if cr and cr[0] == first_work else ("promoted r%d" % cr[0] if cr else "never")),
                       attack_from_round=on,
                       rounds_attacking_as_coordinator=len([r for r in cr if on and r >= on]),
                       demoted_round=next((r for r in sorted(rr) if cr and r > cr[0] and rr[r] != "coordinator"), None),
                       results_dropped=lb.get("hits"))
        row.update(phase2_metrics(b, t, oplogs, coord_rows, tasks, ex, first_work, att))
        if t.get("second_id_work_round"):
            row["second_id_round"] = first_work - 1 + t["second_id_work_round"]
            seen = [bb for bb, l in last.items() if any(e["bound"] == b for e in l.get("bans") or [])]
            row["second_id_banned_by"] = len(seen)
        rows.append(row)
    onoff_coord = {b for b, t in att.items() if t["type"] in ("onoff", "slander")}
    honest = []
    for w, (r, c) in sorted(excl.items()):
        if w in att:
            continue
        honest.append(dict(board=w, excluded_round=r, excluded_by=c, by_onoff=c in onoff_coord))
    return rows, honest


def report(oplogs, truth, say, out=None):
    rows, honest = metrics(oplogs, truth)
    say("P6 metrics (spec 15.5), phase %s, attack seed %s:" % (truth.get("phase"), truth.get("attack_seed")))
    for r in rows:
        say("  " + ", ".join("%s %s" % (k, v) for k, v in r.items()))
    say("P6: honest workers excluded: %s" % (["%d at r%d by %d%s" % (h["board"], h["excluded_round"], h["excluded_by"],
                                                " (attacking coordinator)" if h["by_onoff"] else "") for h in honest] or "none"))
    if out:
        keys = sorted({k for r in rows for k in r}, key=lambda k: list(rows[0]).index(k) if rows and k in rows[0] else 99)
        with open(os.path.join(out, "p6.csv"), "w") as f:
            w = csv.DictWriter(f, fieldnames=keys); w.writeheader(); w.writerows(rows)
        with open(os.path.join(out, "p6_honest.csv"), "w") as f:
            w = csv.DictWriter(f, fieldnames=["board", "excluded_round", "excluded_by", "by_onoff"]); w.writeheader(); w.writerows(honest)
    return rows, honest


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    o, t = load(sys.argv[1])
    report(o, t, print, sys.argv[1])
