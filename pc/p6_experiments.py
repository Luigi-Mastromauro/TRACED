"""P6 experiment script (decision P6-5): honest runs + phase runs, one after the other, then the tables.

usage: env/bin/python pc/p6_experiments.py <phase> [--honest N] [--runs N] [--first-seed S] [--op-rounds R]
                                                  [--types t1,t2,...]
  defaults (P6-5, user): 5 honest runs, 10 runs of the phase, seeds S.. (draw seed = attack seed = S + i),
  30 work rounds. Phase 2 (P6-10 C, P6-18 A): one series per type, --runs per type (default 5), 2 honest
  control runs, types = all 7 (under, onoff4, slander, collusion, delay_limit, liar, replay) or --types.
  Mixed series (P6-10 C): --types mixed = 10 runs, 0 honest, 6 attackers per run (run_p2 p6_draw_mixed). Before each run every board must answer; a silent board (measured 2026-12-14: some
  boards restart by themselves after a power-on reset) is deployed again, once, and the run started.
  A run that fails to start is repeated once with the same seeds.
output: measurements/<date>_p6_phase<k>/{runs.csv, attackers.csv, honest_excluded.csv, summary.txt}
        and the usual folder of every run (named in runs.csv)
"""
import csv, datetime, json, os, re, statistics, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import params as PR
import p6metrics

ROOT = PR.ROOT
PY = sys.executable
FW = os.path.join(ROOT, "firmware")


def alive(b):
    from measure_pair import Board
    try:
        Board(b).call(PR.PARAMS_STATUS, timeout=0.5, retries=2)
        return True
    except Exception:
        return False


def check_boards(log):
    boards = PR.CFG["boards"]["protocol"]
    silent = [b for b in boards if not alive(b)]
    if silent:
        log("silent before the run: %s -> deployed again" % silent)
        r = subprocess.run([os.path.join(FW, "deploy.sh"), os.path.join(FW, "ws/traced_node/Release/traced_node.elf")] + [str(b) for b in silent],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
        log("  " + " | ".join(r.stdout.strip().splitlines()[-len(silent):]))
        time.sleep(15)
        still = [b for b in silent if not alive(b)]
        if still:
            raise RuntimeError("boards still silent: %s" % still)
    return silent


def one_run(args, log):
    for attempt in (1, 2):
        p = subprocess.run([PY, "-u", os.path.join(ROOT, "pc", "run_p2.py")] + args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           universal_newlines=True)
        m = re.search(r"saved in (\S+)", p.stdout)
        if p.returncode == 0 and m:
            return m.group(1), p.stdout
        log("run %s failed (attempt %d): %s" % (" ".join(args), attempt, p.stdout.strip().splitlines()[-1:] if p.stdout else ""))
        bad = re.findall(r"measurements/\S+", p.stdout)
        for d in set(bad):
            if os.path.isdir(os.path.join(ROOT, d)):
                open(os.path.join(ROOT, d, "NOT_VALID.txt"), "w").write("run did not complete (p6_experiments, attempt %d)\n" % attempt)
        check_boards(log)
    raise RuntimeError("run failed twice: %s" % args)


def _vals(rs, k):
    return [r.get(k) for r in rs if r.get(k) is not None]


def _mm(v):
    return "%s..%s" % (min(v), max(v)) if v else "-"


def phase2_summary(t, rs, log):
    """P6 phase 2: one line per type with its own measure (plan 2026-12-15)"""
    ex = sum(1 for r in rs if r.get("excluded_round"))
    if t in ("under", "onoff4"):
        log("%s: %d attackers, excluded %d; rounds with attack %s; negatives in a row max %s; bad rounds in a row max %s; "
            "negatives in any 10 max %s; bad rounds in any 10 max %s; min trust %s; wrong tasks accepted %d" % (
                t, len(rs), ex, _mm(_vals(rs, "rounds_with_attack")), _mm(_vals(rs, "max_negative_in_a_row")),
                _mm(_vals(rs, "max_bad_rounds_in_a_row")), _mm(_vals(rs, "max_negative_in_any_10")),
                _mm(_vals(rs, "max_bad_rounds_in_any_10")), _mm(_vals(rs, "min_trust")),
                sum(_vals(rs, "tasks_accepted_on_attackers_results"))))
    elif t == "delay_limit":
        log("delay_limit: %d attackers, excluded %d; slowest answer per round %s ms; negative rounds %s; min trust %s" % (
            len(rs), ex, _mm(_vals(rs, "resp_max_ms_min") + _vals(rs, "resp_max_ms_max")), sum(_vals(rs, "negative_rounds")),
            _mm(_vals(rs, "min_trust"))))
    elif t == "liar":
        log("liar: %d attackers, excluded %d; SELF-REPORTs %d, lies caught %d; min trust %s" % (
            len(rs), ex, sum(_vals(rs, "selfreports")), sum(_vals(rs, "lies_caught")), _mm(_vals(rs, "min_trust"))))
    elif t == "replay":
        log("replay: %d attackers, excluded %d; copies sent %d (of this run %d, left from an earlier run %d, dropped by the "
            "run check), not sent %d; dropped by round window %d, duplicate %d, "
            "anti-replay window %d; negative rounds %d; min trust %s" % (
                len(rs), ex, sum(_vals(rs, "copies_sent")), sum(_vals(rs, "copies_of_this_run")),
                sum(_vals(rs, "copies_from_earlier_run")), sum(_vals(rs, "copies_not_sent")), sum(_vals(rs, "dropped_round")),
                sum(_vals(rs, "dropped_duplicate")), sum(_vals(rs, "dropped_replay")), sum(_vals(rs, "negative_rounds")),
                _mm(_vals(rs, "min_trust"))))
    elif t == "slander":
        log("slander: %d runs, elected %d; victims %s; victim excluded %d, rounds to exclusion %s; demoted %d" % (
            len(rs), sum(1 for r in rs if r.get("elected_coordinator")),
            ["%s(%s)" % (r.get("victim"), r.get("victim_cls")) for r in rs], sum(1 for r in rs if r.get("victim_excluded_round")),
            _mm(_vals(rs, "victim_rounds_to_exclusion")), sum(1 for r in rs if r.get("demoted_round"))) +
            ("; victim was an attacker %d" % sum(1 for r in rs if r.get("victim_is_attacker")) if any(r.get("victim_is_attacker") for r in rs) else ""))
    elif t == "collusion":
        log("collusion: %d attackers (%d pairs), excluded %d; tasks paired with the partner %d, wrong tasks accepted %d; "
            "match lag max %s ms; negative rounds %d" % (
                len(rs), len(rs) // 2, ex, sum(_vals(rs, "tasks_paired_with_partner")) // 2,
                sum(_vals(rs, "wrong_tasks_accepted")) // 2, _mm(_vals(rs, "max_match_lag_ms")), sum(_vals(rs, "negative_rounds"))))
    else:
        return False
    return True


def main():
    a = sys.argv[1:]
    if not a or not a[0].isdigit():
        sys.exit(__doc__)
    phase, n_honest, n_runs, s0, opr = int(a[0]), 5, 10, 1, 30
    types = None
    if phase == 2:
        import run_p2
        n_honest, n_runs, types = 2, 5, list(run_p2.P6_PHASE2_TYPES)
    params = []
    a = a[1:]
    while a:
        k, v = a[0], a[1]; a = a[2:]
        if k == "--param":                            # P6-20: passed to every run of the series
            params.append(v); continue
        if k == "--types":
            types = v.split(",")
            if types == ["mixed"]:                    # P6-10 C: mixed series, 10 runs, phase-2 honest controls already done
                n_runs, n_honest = 10, 0
            continue
        v = int(v)
        if k == "--honest": n_honest = v
        elif k == "--runs": n_runs = v
        elif k == "--first-seed": s0 = v
        elif k == "--op-rounds": opr = v
        else: sys.exit(__doc__)
    out = os.path.join(ROOT, "measurements", "%s_p6_phase%d" % (datetime.datetime.now().strftime("%Y%m%d_%H%M%S"), phase))
    os.makedirs(out)
    lines = []
    def log(s):
        line = "%s %s" % (datetime.datetime.now().strftime("%H:%M:%S"), s)
        print(line, flush=True); lines.append(line)
        open(os.path.join(out, "summary.txt"), "w").write("\n".join(lines) + "\n")
    plan = [("honest", s0 + i) for i in range(n_honest)]
    if types:
        plan += [("phase%d:%s" % (phase, t), s0 + i) for t in types for i in range(n_runs)]
    else:
        plan += [("phase%d" % phase, s0 + i) for i in range(n_runs)]
    if params:
        log("parameters for every run: %s" % ", ".join(params))
    log("plan: %d honest + %d phase-%d runs%s, seeds from %d, %d work rounds" % (
        n_honest, len(plan) - n_honest, phase, " (%d per type: %s)" % (n_runs, ", ".join(types)) if types else "", s0, opr))
    runs, att_rows, hon_rows = [], [], []
    for kind, seed in plan:
        check_boards(log)
        args = ["--draw-seed", str(seed), "--attack-seed", str(seed), "--op-rounds", str(opr)]
        for pv in params:
            args += ["--param", pv]
        if kind != "honest":
            args += ["--p6", str(phase)]
            if ":" in kind:
                args += ["--p6-type", kind.split(":")[1]]
        t0 = time.time()
        folder, text = one_run(args, log)
        oplogs, truth = p6metrics.load(folder)
        rows, honest = p6metrics.metrics(oplogs, truth)
        coords = re.search(r"P3: coordinators \[([^\]]*)\]", text)
        sync = re.search(r"P4-3: SYNC checks: (\{[^}]*\})", text)
        logl = re.search(r"LOG lines: (\d+) of (\d+)", text)
        runs.append(dict(kind=kind, seed=seed, folder=os.path.relpath(folder, ROOT), minutes=round((time.time() - t0) / 60, 1),
                         coordinators=coords.group(1) if coords else "", sync=sync.group(1) if sync else "",
                         log_lines="%s/%s" % logl.groups() if logl else "", honest_excluded=len(honest)))
        for r in rows:
            att_rows.append(dict(kind=kind, seed=seed, **r))
        for h in honest:
            hon_rows.append(dict(kind=kind, seed=seed, **h))
        log("%s seed %d: %s, coordinators [%s], honest excluded %s, attackers %s" % (
            kind, seed, runs[-1]["folder"], runs[-1]["coordinators"], [(h["board"], h["excluded_round"], h["excluded_by"]) for h in honest] or "none",
            [(r["board"], r["type"], r.get("excluded_round")) for r in rows] or "none"))
        for name, data in (("runs.csv", runs), ("attackers.csv", att_rows), ("honest_excluded.csv", hon_rows)):
            if data:
                keys = []
                for d in data:
                    keys += [k for k in d if k not in keys]
                with open(os.path.join(out, name), "w") as f:
                    w = csv.DictWriter(f, fieldnames=keys); w.writeheader(); w.writerows(data)
    # tables
    log("SUMMARY")
    hr = [r for r in runs if r["kind"] == "honest"]
    log("honest runs %d: honest workers excluded (false positives) %d" % (len(hr), sum(r["honest_excluded"] for r in hr)))
    for t in sorted({r["type"] for r in att_rows}):
        rs = [r for r in att_rows if r["type"] == t]
        if phase2_summary(t, rs, log):
            continue
        if t == "onoff":
            log("on-off: %d draws; became coordinator %s; rounds attacking as coordinator %s; demoted %d of %d that attacked" % (
                len(rs), {k: sum(1 for r in rs if (r["became_coordinator"].split()[0]) == k) for k in ("elected", "promoted", "never")},
                [r["rounds_attacking_as_coordinator"] for r in rs if r["rounds_attacking_as_coordinator"]],
                sum(1 for r in rs if r["demoted_round"]), sum(1 for r in rs if r["rounds_attacking_as_coordinator"])))
            continue
        ex = [r["rounds_attacked"] for r in rs if r["excluded_round"]]
        log("%s: %d draws, excluded %d, rounds attacked until the exclusion %s (mean %s), tasks accepted on attackers' results %d, elected coordinator %d" % (
            t, len(rs), len(ex), sorted(ex), round(statistics.mean(ex), 2) if ex else "-",
            sum(r.get("tasks_accepted_on_attackers_results") or 0 for r in rs), sum(1 for r in rs if r.get("elected_coordinator"))))
    pr = [h for h in hon_rows if h["kind"] != "honest"]
    log("phase runs: honest workers excluded %d (by an attacking coordinator, on-off or slanderer, %d, otherwise %d)" % (
        len(pr), sum(1 for h in pr if h["by_onoff"]), sum(1 for h in pr if not h["by_onoff"])))
    sid = [r for r in att_rows if r.get("second_id_round")]
    if phase == 1:
        log("second ID: %d asks, banned by %s boards" % (len(sid), [r["second_id_banned_by"] for r in sid]))
    log("saved in %s" % out)


if __name__ == "__main__":
    main()
