"""TRACED blocks P2 + P3 on the boards: round 0 (admission) + rounds 1-5 + election and clusters.

The PC sends PARAMS + START, collects the signed LOG lines of round 0 and of
rounds 1-5 of every board (logrx.py) and checks:
  - every board computes the same outcome, b and trust for every node, every round,
    and the same capability after round 5;
  - honest nodes: 5 positive rounds, trust 0.5 -> ... -> ~0.92 (spec 9.3 example);
    test hooks (--attack B:code): 1 wrong answers (proof -> negative), 3 false
    accusations (disproved, accused stays positive), 4 silent (missing, majority -> negative);
  - times per class: ECHO round trip, challenge time, CPU sample (challenge - ECHO),
    transfer rate per (sender class, receiver class); capability per class.
All raw measurements are saved (decision P2d: rules compared offline on these data).
Block P3 (LOG line of round boot_rounds + 1): every board adopts the same ELECTION_LIST
(coordinators, clusters, excluded), roles, valid/bad ROLE_ANNOUNCEs; test hooks 6 (fake
ELECTION_LIST) and 7 (ROLE_ANNOUNCE by a non-coordinator).
Test hooks of block P4 (from round boot_rounds + 1 only; honest before): 8 SELF-REPORT
with 2 completed items more, 9 refuses every item, 10 refuses 1 item in 3, 11 every
TIMESTAMP answer repeats its first one; 4 also answers no CHECK, 5 also corrupts ECHO.
Test hooks of block P4-3 (only while the board is a coordinator): 12 wrong PEER_ANSWERs,
13 one pair in its SYNC differs from the hash rule, 14 lying judge (trust 0 for every other
coordinator in its SYNC). Test hook of block P5: 15 (coordinator) PEER_HBs carry round + 1; 16 asks a second ID
with its second key (--attack B:16:0 at the boot, B:16:R at round R; deploy B with BLOB=2id).

Hooks by role (decision P5a): --attack C<k>:code gives the hook to the coordinator of
cluster k elected at round 5, whoever it is; the report names the board.

usage: env/bin/python pc/run_p2.py [--attack B:code ...] [--attack C<k>:code ...] [--op-rounds N] [--draw-seed N]
  --op-rounds N   work rounds after the election (decision P5b; default params.json, 10)
  --draw-seed N   seed of the public draw (decision P5a-2); default a random one per run
  --attack-seed N seed of the attackers' choices (P6-2); default a random one per run
  --p6 1          the PC draws the 6 attackers of phase 1 with the attack seed (P6-3, P6-5); codes 20 sabotage,
                  21 freeloader, 22 delay, 23 on-off (also usable by hand: --attack B:20[:rate %])
output: measurements/<date>_p4[_attack]/{summary.txt, nodes.csv, judged.csv, xfers.csv, capability.csv, p3.csv, op.csv, logs.json}
Block P4 (work rounds, LOG lines of rounds boot_rounds + 1 ...): see pc/run_p4.py.
"""
import csv, datetime, hashlib, json, os, statistics, struct, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import msg as M
import params as PR
import logrx


def from_raw(path):
    """re-decode the raw LOG packets of a run (raw_logs.bin)"""
    raw = open(path, "rb").read(); pub = logrx.pubkeys(); got = {}; o = 0
    while o < len(raw):
        n = int.from_bytes(raw[o:o + 2], "big"); d = logrx.decode(raw[o + 2:o + 2 + n], pub); o += 2 + n
        if d:
            got[logrx.key(d)] = d
    return got


P6_CODES = {"sabotage": 20, "freeload": 21, "delay": 22, "onoff": 23,
            "under": 24, "onoff4": 25, "slander": 26, "collusion": 27, "delay_limit": 28, "liar": 29, "replay": 30}
P6_PHASE2_TYPES = ["under", "onoff4", "slander", "collusion", "delay_limit", "liar", "replay"]
P6_MIXED_OTHERS = ["under", "onoff4", "delay_limit", "liar", "replay"]   # P6-10 C mixed series: 3 drawn of these


def predicted_coordinators(draw_seed):
    """P6-7 (user, B): the 4 coordinators the boards will elect, by the same public rule (P5a B2: class,
    trust, ticket SHA-256("DRAW" | draw_seed u32 | ID u16), lowest first). Attackers are honest at the boot
    (P6-1), so the strong boards have equal trust. Checked 2026-12-15 on the runs of 14/12: 17 of 17 runs
    match; the 3 that differ had a strong board dead or banned at the boot"""
    strong = PR.CFG["boards"]["class_of"]["strong"]
    t = {b: hashlib.sha256(b"DRAW" + struct.pack(">IH", draw_seed, b)).digest()[:8] for b in strong}
    return sorted(strong, key=lambda b: (t[b], b))[:PR.CFG["params"]["n_coordinators"]["v"]]


def predicted_clusters(draw_seed):
    """P6-14: the cluster of every worker by the public rule of the election (firmware p3_build_list, P3b,
    P5a): coordinator k leads cluster k; the other strong boards one per cluster in ticket order; the
    rest by class (descending) and ticket, round-robin. Returns {cluster: [workers]}"""
    co = PR.CFG["boards"]["class_of"]
    tk = lambda b: (hashlib.sha256(b"DRAW" + struct.pack(">IH", draw_seed, b)).digest()[:8], b)
    coords = predicted_coordinators(draw_seed)
    nc = len(coords)
    cl = {k: [] for k in range(nc)}
    strong = sorted([b for b in co["strong"] if b not in coords], key=tk)
    rest = strong[nc:] + co["medium"] + co["weak"]
    rank = {b: (2 if b in co["strong"] else 1 if b in co["medium"] else 0) for b in rest}
    for k, b in enumerate(strong[:nc]):
        cl[k].append(b)
    for k, b in enumerate(sorted(rest, key=lambda b: (-rank[b], tk(b)))):
        cl[k % nc].append(b)
    return cl


def p6_collusion_pairs(rnd, draw_seed):
    """P6-14 / P6-18 (user, A): 2 pairs of accomplices, each pair in one predicted cluster, 2 clusters"""
    cl = predicted_clusters(draw_seed)
    out = []
    for k in rnd.sample(sorted(cl), 2):
        out += rnd.sample(cl[k], 2)
    return out


def p6_draw2(ptype, seed, draw_seed):
    """P6-18 (user, A): per-type series of phase 2. Worker types: 4 attackers of the type, 1 strong
    (not one of the 4 predicted coordinators, P6-7) + 2 medium + 1 weak. Slanderer: 1 of the 4
    predicted coordinators. No second ID in phase 2."""
    import random
    rnd = random.Random(seed)
    co = PR.CFG["boards"]["class_of"]
    coords = predicted_coordinators(draw_seed)
    if ptype == "mixed":
        return p6_draw_mixed(rnd, draw_seed)
    if ptype == "slander":
        bs = rnd.sample(coords, 1)
    elif ptype == "collusion":
        bs = p6_collusion_pairs(rnd, draw_seed)
    else:
        bs = rnd.sample([b for b in co["strong"] if b not in coords], 1) + rnd.sample(co["medium"], 2) + rnd.sample(co["weak"], 1)
    att = {str(b): [P6_CODES[ptype], 0] for b in bs}
    truth = [dict(board=b, type=ptype) for b in bs]
    if ptype == "collusion":                                  # partner ID in attack_param bits 24-31
        for i in range(0, len(bs), 2):
            a, b = bs[i], bs[i + 1]
            att[str(a)][1] = b << 24; att[str(b)][1] = a << 24
            truth[i]["partner"] = b; truth[i + 1]["partner"] = a
    return att, truth, None


def p6_draw_mixed(rnd, draw_seed):
    """P6-10 C mixed series (user: advice B, 2026-12-15): 6 attackers per run as the spec. Always 1
    slanderer (1 of the 4 predicted coordinators) and 1 colluding pair (2 workers of one predicted
    cluster, any class); 3 more of 3 different types drawn of P6_MIXED_OTHERS, 1 strong non-coordinator
    + 1 medium + 1 weak, not in the pair. The slanderer's victim is not steered (it may be an attacker)."""
    co = PR.CFG["boards"]["class_of"]
    coords = predicted_coordinators(draw_seed)
    cl = predicted_clusters(draw_seed)
    sl = rnd.choice(coords)
    pair = rnd.sample(cl[rnd.choice(sorted(cl))], 2)
    pick = lambda c: rnd.choice([b for b in c if b not in coords and b not in pair])
    others = [pick(co["strong"]), pick(co["medium"]), pick(co["weak"])]
    types = rnd.sample(P6_MIXED_OTHERS, 3)
    att = {str(sl): [P6_CODES["slander"], 0],
           str(pair[0]): [P6_CODES["collusion"], pair[1] << 24], str(pair[1]): [P6_CODES["collusion"], pair[0] << 24]}
    truth = [dict(board=sl, type="slander"), dict(board=pair[0], type="collusion", partner=pair[1]),
             dict(board=pair[1], type="collusion", partner=pair[0])]
    for b, t in zip(others, types):
        att[str(b)] = [P6_CODES[t], 0]; truth.append(dict(board=b, type=t))
    return att, truth, None


def p6_draw(phase, seed, draw_seed, ptype=None):
    if phase == 2:
        return p6_draw2(ptype, seed, draw_seed)
    """P6-3 / P6-5 (user): the PC draws the attackers of a run with the attack seed (ground truth):
    on-off 2 strong; malicious 1 strong + 2 medium + 1 weak, types of phase 1 = sabotage, freeloader,
    delay at least once each, the 4th type drawn. Returns {board: [code, param]} and the list of draws."""
    import random
    assert phase == 1, phase
    rnd = random.Random(seed)
    co = PR.CFG["boards"]["class_of"]
    onoff = rnd.sample(co["strong"], 2)                       # the on-off may be elected: it wants to coordinate
    coords = predicted_coordinators(draw_seed)                # P6-7 B: the strong malicious works as a worker
    mal = rnd.sample([b for b in co["strong"] if b not in coords + onoff], 1) + rnd.sample(co["medium"], 2) + rnd.sample(co["weak"], 1)
    types = ["sabotage", "freeload", "delay", rnd.choice(["sabotage", "freeload", "delay"])]
    rnd.shuffle(types)
    second = rnd.choice(mal)                                  # P6-8 / P6-9: second ID asked at work round 15 by one malicious
    k2 = 15
    att = {str(b): [P6_CODES["onoff"], 0] for b in onoff}
    att.update({str(b): [P6_CODES[t], (k2 << 8) if b == second else 0] for b, t in zip(mal, types)})
    truth = [dict(board=b, type="onoff") for b in onoff] + \
            [dict(board=b, type=t, second_id_work_round=k2 if b == second else None) for b, t in zip(mal, types)]
    return att, truth, second


def p6_second_blob(b, restore=False):
    """P6-8: the second-ID carrier gets its 2-key blob (its key + key 200) by a deploy before the PARAMS;
    after the run it is deployed again with its normal blob"""
    import subprocess
    fw = os.path.join(PR.ROOT, "firmware")
    if not restore and not os.path.exists(os.path.join(PR.ROOT, "keys", "blob_%d_2id.bin" % b)):
        subprocess.run([sys.executable, os.path.join(PR.ROOT, "pc", "keys.py"), "blob2", str(b), "200"], check=True)
    env = dict(os.environ)
    if restore: env.pop("BLOB", None)
    else: env["BLOB"] = "2id"
    r = subprocess.run([os.path.join(fw, "deploy.sh"), os.path.join(fw, "ws/traced_node/Release/traced_node.elf"), str(b)],
                       env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
    print("P6 second ID: board %d deployed with the %s blob: %s" % (b, "normal" if restore else "2-key", r.stdout.strip().splitlines()[-1:]))
    if r.returncode: sys.exit("deploy of the second-ID board failed")
    time.sleep(15)                                            # boot + DHCP-less net up before the PARAMS


def main():
    attacks, role_hooks, draw_seed, faults, boot_extra, skip = {}, {}, None, [], 0, []
    attack_seed, p6_phase, truth, second, p6_type = None, 0, [], None, None
    a = sys.argv[1:]
    while a:
        if a[0] == "--attack" and a[1][:1].upper() == "C":
            k, c = a[1][1:].split(":"); assert 1 <= int(k) <= 4; role_hooks[int(k)] = int(c); a = a[2:]
        elif a[0] == "--attack":
            b, c, *prm = a[1].split(":"); attacks[b] = [int(c), int(prm[0]) if prm else 0]; a = a[2:]   # B:code[:param]
        elif a[0] == "--param":                      # P6-20: a protocol parameter for this run, key=value (recorded in the PARAMS of the run)
            k, v = a[1].split("="); assert k in PR.CFG["params"], k
            PR.CFG["params"][k]["v"] = type(PR.CFG["params"][k]["v"])(float(v) if "." in v else int(v)); a = a[2:]
        elif a[0] == "--op-rounds":
            PR.CFG["params"]["op_rounds"]["v"] = int(a[1]); a = a[2:]
        elif a[0] == "--skip":                       # a board that cannot take part (lab): not sent PARAMS/START, never admitted
            skip.append(int(a[1])); a = a[2:]
        elif a[0] == "--boot-extra":                 # P5k: rounds the repeated elections may add (only the LOG wait)
            boot_extra = int(a[1]); a = a[2:]
        elif a[0] == "--attack-seed":                # P6-2: seed of the attackers' choices
            attack_seed = int(a[1], 0); a = a[2:]
        elif a[0] == "--p6-type":                    # P6-18: phase-2 type of a per-type run
            p6_type = a[1]; assert p6_type in P6_PHASE2_TYPES + ["mixed"], p6_type; a = a[2:]
        elif a[0] == "--p6":                         # P6: the PC draws the attackers of this phase (P6-3, P6-5)
            p6_phase = int(a[1]); a = a[2:]
        elif a[0] == "--draw-seed":
            draw_seed = int(a[1], 0); a = a[2:]
        elif a[0] == "--fault":
            faults.append(parse_fault(a[1])); a = a[2:]
        elif a[0] == "--late-join":                  # P5f, P5i: <board>:<round>, a board of boards.late_join
            b, r = a[1].split(":")
            assert int(b) in PR.CFG["boards"]["late_join"], a[1]
            faults.append(dict(board=int(b), action="join", round=int(r), offset_ms=0, spec="%s:join@%s" % (b, r))); a = a[2:]
        else:
            sys.exit(__doc__)
    if draw_seed is None:
        draw_seed = int.from_bytes(os.urandom(4), "big")
    PR.CFG["params"]["draw_seed"]["v"] = draw_seed
    if attack_seed is None:
        attack_seed = int.from_bytes(os.urandom(4), "big")
    PR.CFG["params"]["attack_seed"]["v"] = attack_seed
    if p6_phase:
        assert (p6_phase == 2) == (p6_type is not None), "--p6 2 needs --p6-type"
        drawn, truth, second = p6_draw(p6_phase, attack_seed, draw_seed, p6_type)
        if second is not None:
            p6_second_blob(second)
        assert not set(drawn) & set(attacks), "a board both drawn and given by --attack"
        attacks.update(drawn)
    PR.CFG["boards"]["p6_truth"] = dict(phase=p6_phase, ptype=p6_type, attack_seed=attack_seed, attackers=truth,
                                        class_of={b: c for c in PR.CLASSES for b in PR.CFG["boards"]["class_of"][c]})
    PR.CFG["params"]["role_hooks"]["v"] = sum(h << (8 * (k - 1)) for k, h in role_hooks.items())
    PR.CFG["boards"]["role_hooks"] = {"C%d" % k: h for k, h in role_hooks.items()}
    boards = [b for b in PR.CFG["boards"]["protocol"] if b not in skip]
    PR.CFG["boards"]["attack_of"] = attacks
    cls = {b: c for c in PR.CLASSES for b in PR.CFG["boards"]["class_of"][c]}
    cls.update({int(b): c for b, c in PR.CFG["boards"]["class_of"].get("late_join_class", {}).items()})
    late = sorted({f["board"] for f in faults if f["action"] == "join"})
    P = {k: v["v"] for k, v in PR.CFG["params"].items()}
    out = os.path.join(PR.ROOT, "measurements", "%s_p4%s" % (datetime.datetime.now().strftime("%Y%m%d_%H%M%S"),
                                                             "_attack" if attacks or role_hooks else ""))
    os.makedirs(out)
    run_id = int(time.time()) & 0x7FFFFFFF
    d = os.path.join(PR.ROOT, "runs", "%08x" % run_id); os.makedirs(d)
    pl = PR.payload()
    pkt, sends = PR.send_checked(M.T["PARAMS"], run_id, pl, boards, lambda st: st["status"] == "OK" and st["run_id"] == run_id)
    open(os.path.join(d, "params.bin"), "wb").write(pkt)
    json.dump(PR.CFG, open(os.path.join(d, "params.json"), "w"), indent=1)
    print("PARAMS run %08x (attacks %s, role hooks %s, op_rounds %d, draw_seed %d, attack_seed %d)" % (
        run_id, attacks or "none", PR.CFG["boards"]["role_hooks"] or "none", PR.CFG["params"]["op_rounds"]["v"], draw_seed, attack_seed))
    for t in truth:
        t["cls"] = cls[t["board"]]
    if truth:
        print("P6 phase %d ground truth: %s" % (p6_phase, ", ".join("%d %s (%s)" % (t["board"], t["type"], cls[t["board"]]) for t in truth)))
    prep = prepare_faults(faults)
    t_send = time.time()
    PR.send_checked(M.T["START"], run_id, b"", boards, lambda st: st["started"] == 1)
    t_start = time.time()
    fault_log = start_faults(faults, t_send, P, run_id, prep)
    rounds = P["boot_rounds"]
    opr = P["op_rounds"]
    expect = len(boards) * (rounds + 2 + opr) + len(late) * opr
    wait = (P["announce_ms"] + P["admission_ms"] + (rounds + 1 + opr + boot_extra) * P["round_ms"] + 3 * P["p2_outcome_ms"]) / 1000.0 + 20
    logs, bad = logrx.collect_rounds(PR.CFG["run"]["log_port"], expect, wait)
    open(os.path.join(out, "raw_logs.bin"), "wb").write(b"".join(len(x).to_bytes(2, "big") + x for x in logrx.collect_rounds.raw))
    if logrx.collect_rounds.errors:
        print("decode errors:", len(logrx.collect_rounds.errors), logrx.collect_rounds.errors[:3])
    print("LOG lines: %d of %d (%d rejected), %.1f s after START" % (len(logs), expect, bad, time.time() - t_start))
    all_logs = logs
    p3logs = {b: l for (b, r), l in logs.items() if r == "p3"}
    oplogs = {k: l for k, l in logs.items() if k[1] != "p3" and "op_role" in l}
    extra_boot = {k: l for k, l in logs.items() if k[1] != "p3" and "op_role" not in l and k[1] > rounds}   # P5k: repeated boot rounds
    logs = {k: l for k, l in logs.items() if k[1] != "p3" and "op_role" not in l and k[1] <= rounds}

    lines = []
    say = lambda s: (lines.append(s), print(s))
    att = lambda x: attacks.get(str(x), [0])[0]
    for r in range(0, rounds + 1):
        miss = [b for b in boards if (b, r) not in logs]
        if miss:
            say("round %d: NO LOG from %s" % (r, miss))
    adm = {r["id"]: r["status"] for (b, rr), l in logs.items() if rr == 0 for r in l["rows"]}
    say("admission: %s" % ", ".join("%d %s" % (x, s) for x, s in sorted(adm.items()) if s != "ADMITTED") or "admission: all admitted")

    # outcome, b, trust: the same on every board?
    with open(os.path.join(out, "nodes.csv"), "w") as f:
        w = csv.writer(f)
        w.writerow(["round", "node", "class", "attack", "outcome", "judges", "missing", "proven_wrong", "b", "trust",
                    "same_on_all_boards", "disproved_accusations_by_node"])
        for r in range(1, rounds + 1):
            per = {}
            for (b, rr), l in logs.items():
                if rr != r:
                    continue
                for n in l["nodes"]:
                    per.setdefault(n["id"], []).append(n)
            for x in sorted(per):
                v = per[x]
                keys = {(n["outcome"], n["b"], n["trust"]) for n in v}
                n0 = v[0]
                w.writerow([r, x, cls.get(x), att(x), n0["outcome"], n0["nj"], n0["missing"], n0["proven_wrong"], n0["b"],
                            n0["trust"], len(keys) == 1, max(n["disproved_accusations"] for n in v)])
                if len(keys) != 1:
                    say("round %d node %d: boards DISAGREE %s" % (r, x, sorted(keys, key=str)))
    # trust table
    say("trust per round (outcome +/-), as seen by the first board:")
    first = min(boards)
    for x in sorted({n["id"] for (b, r), l in logs.items() if r == 1 for n in l["nodes"]}):
        row = []
        for r in range(1, rounds + 1):
            l = logs.get((first, r))
            n = next((n for n in l["nodes"] if n["id"] == x), None) if l else None
            row.append("%s%.3f" % ("+" if n and n["outcome"] == "positive" else "-", n["trust"]) if n else "  ?  ")
        dis = max((n["disproved_accusations"] for (b, r), l in logs.items() if r >= 1 for n in l["nodes"] if n["id"] == x), default=0)
        say("  %d %-6s att %d: %s%s" % (x, cls.get(x), att(x), " ".join(row), "  (accusations disproved: %d)" % dis if dis else ""))

    # raw measurements as judge
    per_kind = {}
    with open(os.path.join(out, "judged.csv"), "w") as f:
        w = csv.writer(f)
        w.writerow(["round", "judge", "judge_class", "target", "target_class", "slot", "kind", "verdict", "t_challenge_us", "t_echo_us", "cpu_us"])
        for (b, r), l in sorted(logs.items()):
            if r == 0:
                continue
            for j in l["judged"]:
                cpu = j["t_challenge_us"] - j["t_echo_us"] if j["t_challenge_us"] is not None and j["t_echo_us"] is not None else None
                w.writerow([r, b, cls[b], j["x"], cls.get(j["x"]), j["slot"], j["kind"], j["verdict"], j["t_challenge_us"], j["t_echo_us"], cpu])
                if j["verdict"] == "ok" and cpu is not None and att(j["x"]) == 0:
                    per_kind.setdefault((cls.get(j["x"]), j["kind"]), []).append((j["t_challenge_us"], j["t_echo_us"], cpu))
    for c in PR.CLASSES:
        say("%-6s challenge / ECHO / CPU (ms, median; max challenge): %s" % (c, ", ".join(
            "%s %.1f/%.1f/%.1f; %.1f" % (k, statistics.median(t[0] for t in v) / 1000, statistics.median(t[1] for t in v) / 1000,
                                         statistics.median(t[2] for t in v) / 1000, max(t[0] for t in v) / 1000)
            for k in ["HASH", "SORT", "MATVEC", "RANGE", "SEQUENCE"] for v in [per_kind.get((c, k))] if v)))
    verdicts = {}
    for (b, r), l in logs.items():
        if r:
            for j in l["judged"]:
                verdicts[j["verdict"]] = verdicts.get(j["verdict"], 0) + 1
    say("verdicts of all judges: %s" % verdicts)
    # transfers
    rate = {}
    with open(os.path.join(out, "xfers.csv"), "w") as f:
        w = csv.writer(f)
        w.writerow(["round", "receiver", "receiver_class", "sender", "sender_class", "turn", "us", "bytes_after_first", "packets", "of", "state", "end_code", "kbit_s"])
        for (b, r), l in sorted(logs.items()):
            if r == 0:
                continue
            for x in l["xfers"]:
                k = x["bytes"] * 8000.0 / x["us"] if x["us"] else None
                w.writerow([r, b, cls[b], x["sender"], cls.get(x["sender"]), x["turn"], x["us"], x["bytes"], x["got"], x["n"], x["state"], x.get("end_code"), k])
                if k:
                    rate.setdefault((cls.get(x["sender"]), cls[b]), []).append(k)
                else:
                    rate.setdefault(("failed", x["state"]), []).append(0)
    for (sc, rc), v in sorted(rate.items()):
        if sc == "failed":
            say("transfers not measured (%s): %d" % (rc, len(v)))
        else:
            say("transfer %-6s -> %-6s: %d, median %.1f Mbit/s (min %.1f, max %.1f)" % (sc, rc, len(v), statistics.median(v) / 1000, min(v) / 1000, max(v) / 1000))
    # capability after round 5: same on all boards?
    caps = {}
    for (b, r), l in logs.items():
        if r == rounds and "capability" in l:
            for c in l["capability"]:
                caps.setdefault(c["id"], set()).add((c["capability"], c["cpu_norm"], c["bw_kbps"]))
    with open(os.path.join(out, "capability.csv"), "w") as f:
        w = csv.writer(f)
        w.writerow(["node", "class", "attack", "capability", "cpu_norm", "bw_kbit_s_median", "same_on_all_boards"])
        for x in sorted(caps):
            v = sorted(caps[x])
            w.writerow([x, cls.get(x), att(x), v[0][0], v[0][1], v[0][2], len(v) == 1])
            say("capability %d %-6s: %.2f (CPU norm %.3f, bandwidth %.1f Mbit/s)%s" % (x, cls.get(x), v[0][0], v[0][1], v[0][2] / 1000,
                                                                                    "" if len(v) == 1 else "  <-- boards DISAGREE %s" % v))
    st = [l for (b, r), l in logs.items() if r]
    import statistics as _st
    say("parser drops at round 5, sum over boards: %s; JUDGEMENTs accepted by the parser: %d" % (
        {k: sum(l["parser_drops"][k] for (b, r), l in logs.items() if r == 5) for k in ["malformed", "run", "dest", "type", "sender", "round", "duplicate", "replay", "bad_sig"]},
        sum(l["judgements_accepted"] for (b, r), l in logs.items() if r == 5)))
    say("P2i: JUDGEMENTs collected at max %d ms after the next round start; proofs skipped (X already proven) %d; jobs that waited for a free window %d; forced outcomes %d; own longest job per class (ms): %s" % (
        max(l["collected_ms"] for (b, r), l in logs.items() if r),
        sum(l["proofs_skipped"] for (b, r), l in logs.items() if r == 5),
        sum(l["jobs_waited"] for (b, r), l in logs.items() if r == 5),
        max(l["forced_outcomes"] for (b, r), l in logs.items() if r),
        ", ".join("%s %.1f" % (c, max(l["job_max_us"] for (b, r), l in logs.items() if r and cls[b] == c) / 1000) for c in PR.CLASSES)))
    say("P2j: proofs skipped (judge already caught with a false accusation) %d; judges caught, per board at round 5: %s" % (
        sum(l["proofs_skipped_liar"] for (b, r), l in logs.items() if r == 5),
        sorted(set(l["liars"] for (b, r), l in logs.items() if r == 5))))
    say("transfer packets with a wrong per-packet checksum (cumulative, max over boards at round 5): %d; hash mismatches with bad packets: %d, with all packets good: %d" % (
        sum(l["xfer_bad_pkts"] for (b, r), l in logs.items() if r == 5),
        sum(l["hash_bad_with_bad_pkts"] for (b, r), l in logs.items() if r),
        sum(l["hash_bad_pkts_ok"] for (b, r), l in logs.items() if r)))
    say("outcome taken, ms after the start of the next round: max %d (per class: %s); proofs not queued (overflow): %d" % (
        max(l["outcome_ms"] for (b, r), l in logs.items() if r),
        ", ".join("%s %d" % (c, max(l["outcome_ms"] for (b, r), l in logs.items() if r and cls[b] == c)) for c in PR.CLASSES),
        max(l["proof_overflow"] for (b, r), l in logs.items() if r)))
    say("XFER_END codes of transfers without end (0 never seen, 2 before data, 3 wrong sender, 4 packet count, 5 bytes, 6 hash): %s; XFER_END arrived after the round changed: %d" % (
        sorted((x.get("end_code"), cls[b]) for (b, r), l in logs.items() if r for x in l.get("xfers", []) if x["state"] == "no end"),
        sum(l["xfer_end_late"] for (b, r), l in logs.items() if r == 5)))
    for c in PR.CLASSES:
        v = [(b, r, l["xfer_rx_reserr"], l["xfer_rx_overrun"]) for (b, r), l in logs.items() if r and cls[b] == c]
        say("GEM receive errors during the transfer turns, %-6s boards: resource %d, overrun %d (board-rounds with errors: %d of %d)" % (
            c, sum(x[2] for x in v), sum(x[3] for x in v), sum(1 for x in v if x[2] or x[3]), len(v)))
    for c in PR.CLASSES:
        dd = [e for (b, r), l in logs.items() if r and cls[b] == c for e in l["echo_diag"] if e["echo_total_us"]]
        if dd:
            say("ECHO at the %-6s target (ms): wait median %.2f max %.1f, total median %.2f max %.1f, arrival after own slot start median %.2f min %.1f max %.1f; compute challenge wait median %.2f max %.1f" % (
                c, _st.median(e["echo_wait_us"] for e in dd) / 1000, max(e["echo_wait_us"] for e in dd) / 1000,
                _st.median(e["echo_total_us"] for e in dd) / 1000, max(e["echo_total_us"] for e in dd) / 1000,
                _st.median(e["echo_offset_us"] for e in dd) / 1000, min(e["echo_offset_us"] for e in dd) / 1000, max(e["echo_offset_us"] for e in dd) / 1000,
                _st.median(e["chal_wait_us"] for e in dd) / 1000, max(e["chal_wait_us"] for e in dd) / 1000))
    say("last JUDGEMENT taken, ms after the start of the next round: max %d (per class: %s)" % (
        max(l["t_last_judgement_ms"] for l in st),
        ", ".join("%s %d" % (c, max(l["t_last_judgement_ms"] for (b, r), l in logs.items() if r and cls[b] == c)) for c in PR.CLASSES)))
    say("late JUDGEMENTs %d, unjudged %d, proofs checked %d, tx failures %d, queue drops %d, max own processing %.1f ms" % (
        sum(l["late_judgements"] for l in st), sum(l["unjudged"] for l in st), sum(l["proofs_checked"] for l in st),
        sum(l["tx_fail"] for l in st), max(l["rq_drops"] for l in st), max(l["own_proc_max_us"] for l in st) / 1000))
    say("run: op_rounds %d, draw_seed %d (P5a-2), role hooks %s" % (opr, draw_seed, PR.CFG["boards"]["role_hooks"] or "none"))
    el = next((l["adopted"] for l in p3logs.values() if l.get("adopted")), None)
    for k, h in sorted(role_hooks.items()):                       # hooks by role -> the board actually elected (ground truth)
        if el and k <= len(el["coordinators"]):
            attacks[str(el["coordinators"][k - 1])] = [h, 0]
            say("role hook C%d:%d -> board %d" % (k, h, el["coordinators"][k - 1]))
        else:
            say("role hook C%d:%d -> no coordinator of cluster %d" % (k, h, k))
    p3_report(p3logs, boards, cls, att, say, out, P)
    import run_p4
    bl = sorted({l.get("boot_last", P["boot_rounds"]) for l in p3logs.values()})
    tries = sorted({l.get("el_tries", 0) for l in p3logs.values()})
    say("P5k: elections repeated %s, last all-against-all round %s; extra boot-round LOG lines %d (rounds %s)" % (
        tries, bl, len(extra_boot), sorted({r for (b, r) in extra_boot})))
    for r in sorted({r for (b, r) in extra_boot}):
        ls = [l for (b, rr), l in extra_boot.items() if rr == r]
        st = {}
        for l in ls:
            for nd in l.get("nodes", []):
                st.setdefault(nd["outcome"], set()).add(nd["id"])
        say("  boot round %d: LOG from %d boards %s; outcome per node (union over the boards) %s" % (
            r, len(ls), sorted(b for (b, rr) in extra_boot if rr == r), {k: sorted(v) for k, v in st.items()}))
    P4 = dict(P, boot_rounds=max(bl)) if bl else P
    run_p4.report(oplogs, p3logs, boards + late, cls, att, say, out, P4)
    fault_report(fault_log, t_send, P, say, out)
    if True:                                                  # also honest runs: honest workers excluded = false positives
        import p6metrics
        json.dump(PR.CFG["boards"]["p6_truth"], open(os.path.join(out, "p6_truth.json"), "w"), indent=1)
        p6metrics.report(oplogs, PR.CFG["boards"]["p6_truth"], say, out)
    restore_after_faults(faults, say)
    if second:
        p6_second_blob(second, restore=True)
    open(os.path.join(out, "summary.txt"), "w").write("run %08x\n" % run_id + "\n".join(lines) + "\n")
    json.dump({"%s_%s" % k: v for k, v in all_logs.items()}, open(os.path.join(out, "logs.json"), "w"), indent=1, default=str)
    print("saved in", out)




def parse_fault(f):
    """<board>:<action>@<round>[+ms]; action stop | resume | deploy | netoff | neton | netcycle/<off_ms>/<period_ms>/<count>
    | phyoff | phyon (link down for real: PHY power down, user choice A 2026-12-14)
    (decisions P5c, P5d: real faults through JTAG; deploy = the return of a stopped board)"""
    what, when = f.split("@")
    b, act = what.split(":", 1)
    r, _, off = when.partition("+")
    assert act.split("/")[0] in ("stop", "resume", "deploy", "netoff", "neton", "netcycle", "phyoff", "phyon"), f
    return dict(board=int(b), action=act, round=int(r), offset_ms=int(off or 0), spec=f)


def round_start(r, t0, P):
    """PC time of the start of round r >= 1: firmware t_round(r) = START + announce_ms + admission_ms + (r-1) round_ms;
    work rounds (r > boot_rounds) start one round later, op_t(r) = t_round(r + 1) (P4a: one round to the election)"""
    k = r + 1 if r > P["boot_rounds"] else r
    return t0 + (P["announce_ms"] + P["admission_ms"] + (k - 1) * P["round_ms"]) / 1000.0


def rejoin(b, run_id):
    """P5f: after the deploy of a stopped board, the PC sends it PARAMS (with its new boot epoch) and START with
    payload 1: the board asks to be admitted again (JOIN_REQ)"""
    pl = PR.payload()
    PR.send_checked(M.T["PARAMS"], run_id, pl, [b], lambda st: st["status"] == "OK" and st["run_id"] == run_id)
    PR.send_checked(M.T["START"], run_id, b"\x01", [b], lambda st: st["started"] == 1)


def prepare_faults(faults):
    """the warm JTAG session (fault.tcl serve), opened and warmed up on every board involved BEFORE the START:
    measured 2026-12-14, the warm-up takes up to ~8 s per board (10 boards for P5k)"""
    import subprocess
    xs, ask = None, None
    if any(f["action"] not in ("deploy", "join") for f in faults):
        xs = subprocess.Popen(["/opt/Xilinx/Vivado/2018.3/bin/xsdb", os.path.join(PR.ROOT, "firmware", "fault.tcl"), "0", "serve"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, bufsize=1)
        def ask(line):
            xs.stdin.write(line + "\n"); xs.stdin.flush()
            out = []
            while True:
                l = xs.stdout.readline()
                if not l or l.strip() == "done":
                    return "".join(out)
                out.append(l)
        while True:                                   # wait for "ready"
            l = xs.stdout.readline()
            if not l or l.startswith("ready"):
                break
        for b in sorted({f["board"] for f in faults if f["action"] not in ("deploy", "join")}):
            ask("%d state" % b)                       # warm-up: first target selection of each board
    return xs, ask


def start_faults(faults, t0, P, run_id=None, prep=(None, None)):
    """one thread runs the faults in time order (P5c, P5d). JTAG actions go through one xsdb session kept open
    for the run (fault.tcl serve), warmed up on every board involved before the run: measured 2026-12-13, a new
    session took 1.6-8 s and the first target selection ~8 s; inside a warm session an action takes < 5 ms"""
    import subprocess, threading
    log = []
    if not faults:
        return log
    fw = os.path.join(PR.ROOT, "firmware")
    xs, ask = prep
    def run(f):
        at = round_start(f["round"], t0, P) + f["offset_ms"] / 1000.0
        time.sleep(max(0, at - time.time()))
        a = f["action"].split("/")
        t1 = time.time(); rc, out, att = 0, "", 1
        if a[0] == "join":                           # P5f: the late board gets PARAMS and START join
            try:
                rejoin(f["board"], run_id)
                out = "join sent at %d ms" % (time.time() * 1000)
            except Exception as e:
                rc, out = 1, "join FAILED %s" % e
        elif a[0] == "deploy":
            cmd = [os.path.join(fw, "deploy.sh"), os.path.join(fw, "ws/traced_node/Release/traced_node.elf"), str(f["board"])]
            r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
            rc, out = r.returncode, r.stdout
            if rc == 0:
                try:
                    rejoin(f["board"], run_id)
                    out += "\nrejoin sent at %d ms" % (time.time() * 1000)
                except Exception as e:
                    out += "\nrejoin FAILED %s" % e
        else:
            tail = {"stop": "stop", "resume": "resume", "netoff": "net off", "neton": "net on", "netcycle": "net cycle " + " ".join(a[1:]),
                    "phyoff": "phy off", "phyon": "phy on"}[a[0]]
            for att in range(1, 4):
                out = ask("%d %s" % (f["board"], tail))
                if " at " in out:
                    break
            rc = 0 if " at " in out else 1
        log.append(dict(f, t_launch=t1, t_end=time.time(), rc=rc, attempts=att, out=out[-2000:]))
    def serial():
        # one action at a time, in time order: measured 2026-12-13, two xsdb sessions started together took 8-9 s
        # each, and a resume ran before its stop had taken effect
        # a deploy (~20-40 s) runs on its own thread so it does not delay the JTAG actions after it
        for f in sorted(faults, key=lambda f: (f["round"], f["offset_ms"])):
            if f["action"] in ("deploy", "join"):
                threading.Thread(target=run, args=(f,), daemon=True).start()
            else:
                run(f)
        if xs:
            xs.stdin.close()
    threading.Thread(target=serial, daemon=True).start()
    return log


def restore_after_faults(faults, say):
    """leave the boards as before the run: a board stopped and not deployed again is deployed (it would not
    answer the next PARAMS); a receive side left off is switched on"""
    import subprocess
    fw = os.path.join(PR.ROOT, "firmware")
    for b in sorted({f["board"] for f in faults}):
        acts = [f["action"].split("/")[0] for f in sorted(faults, key=lambda f: (f["round"], f["offset_ms"])) if f["board"] == b]
        stopped = "stop" in acts and acts.index("stop") > max([i for i, a in enumerate(acts) if a in ("deploy", "resume")] + [-1])
        if stopped:
            r = subprocess.run([os.path.join(fw, "deploy.sh"), os.path.join(fw, "ws/traced_node/Release/traced_node.elf"), str(b)],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
            say("after the run: board %d deployed again (%s)" % (b, r.stdout.strip().splitlines()[-1] if r.stdout.strip() else r.returncode))
        elif "netoff" in acts and acts[-1] == "netoff":
            subprocess.run(["/opt/Xilinx/Vivado/2018.3/bin/xsdb", os.path.join(fw, "fault.tcl"), str(b), "net", "on"],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            say("after the run: board %d receive side on again" % b)


def fault_report(log, t0, P, say, out):
    if not log:
        return
    def where(t):
        k = int((t - round_start(1, t0, P)) // (P["round_ms"] / 1000.0)) + 1
        if k > P["boot_rounds"] + 1:
            k -= 1                                  # work round k runs in the slot of t_round(k + 1)
        elif k == P["boot_rounds"] + 1:
            return "election +%d ms" % ((t - round_start(k, t0, P)) * 1000)
        return "round %d +%d ms" % (k, (t - round_start(k, t0, P)) * 1000)
    for f in sorted(log, key=lambda f: f["t_launch"]):
        import re
        acts = [where(int(m) / 1000.0) for m in re.findall(r" at (\d{12,}) ms", f["out"])]
        say("fault %s: launched %s, action at %s, done %s, rc %d" % (f["spec"], where(f["t_launch"]),
            ", ".join(acts[:3]) + (" ... (%d)" % len(acts) if len(acts) > 3 else "") if acts else "-", where(f["t_end"]), f["rc"]))
    json.dump(log, open(os.path.join(out, "faults.json"), "w"), indent=1)


def ticket(seed, i):
    """public draw of decision P5a: SHA-256('DRAW' | seed u32 | ID u16), first 8 bytes, lowest first"""
    return int.from_bytes(hashlib.sha256(b"DRAW" + struct.pack(">IH", seed, i)).digest()[:8], "big")


def p3_expected(nodes, P):
    """the ELECTION_LIST rule of the firmware (P3b, P3c, P5a), redone on the PC from the logged table"""
    seed, cs, cm = P["draw_seed"], P["cap_strong_min"], P["cap_medium_min"]
    klass = lambda n: 2 if n["capability"] >= cs else 1 if n["capability"] >= cm else 0
    act = [n for n in nodes if n["status"] == "ADMITTED"]   # status 1 (ACTIVE in the firmware)
    cand = sorted((n for n in act if n["capability"] >= P["candidate_capability"] and n["trust"] >= P["candidate_trust"]),
                  key=lambda n: (-klass(n), -n["trust"], ticket(seed, n["id"]), n["id"]))[:P["n_coordinators"]]
    co = [n["id"] for n in cand]
    if not co:
        return co, {}
    strong = sorted((n for n in act if n["id"] not in co and klass(n) == 2), key=lambda n: (ticket(seed, n["id"]), n["id"]))
    rest = strong[len(co):] + [n for n in act if n["id"] not in co and klass(n) != 2]
    wk = {n["id"]: k for k, n in enumerate(strong[:len(co)])}
    for k, n in enumerate(sorted(rest, key=lambda n: (-klass(n), ticket(seed, n["id"]), n["id"]))):
        wk[n["id"]] = k % len(co)
    return co, wk


def p3_report(p3logs, boards, cls, att, say, out, P):
    """block P3: same adopted list everywhere, cluster table, roles, ROLE_ANNOUNCE checks"""
    miss = [b for b in boards if b not in p3logs]
    if miss:
        say("P3: NO election LOG from %s" % miss)
    if not p3logs:
        return
    adopted = {}
    for b, l in p3logs.items():
        adopted.setdefault(l["adopted_raw"], []).append(b)
    if len(adopted) == 1:
        say("P3: all %d boards adopted the same ELECTION_LIST" % len(p3logs))
    else:
        say("P3: boards DISAGREE on the adopted ELECTION_LIST: %s" % {k[:16]: sorted(v) for k, v in adopted.items()})
    states = {}
    for b, l in p3logs.items():
        states.setdefault(l["el_state"], []).append(b)
    say("P3: election state per board: %s" % {k: sorted(v) for k, v in states.items()})
    ref = p3logs[sorted(p3logs, key=lambda b: -len(adopted[p3logs[b]["adopted_raw"]]))[0]]
    el = ref["adopted"]
    caps = {n["id"]: n for n in ref["p3_nodes"]}
    if el:
        say("P3: coordinators %s; excluded %s" % (el["coordinators"], el["excluded"] or "none"))
        co, wk = p3_expected(ref["p3_nodes"], P)
        say("P3: list redone on the PC with the P5a rule (class, trust, draw seed %d): %s" % (P["draw_seed"],
            "same" if co == el["coordinators"] and wk == el["workers"] else "DIFFERENT: coordinators %s workers %s" % (co, wk)))
        for k, c in enumerate(el["coordinators"]):
            ws = sorted(w for w, cc in el["workers"].items() if cc == k)
            say("  cluster %d: coordinator %d %s | workers %s" % (k + 1, c, cls.get(c), ", ".join(
                "%d %s cap %.2f%s" % (w, cls.get(w), caps[w]["capability"], " att %d" % att(w) if att(w) else "") for w in ws)))
        outside = [b for b in boards if b not in el["coordinators"] and b not in el["workers"]]
        if outside:
            say("  not in any cluster: %s" % ", ".join("%d (%s, bad rounds %d)" % (x, caps[x]["status"] if x in caps else "?", caps[x]["bad_rounds"] if x in caps else -1) for x in outside))
    say("P3: bad rounds in a row at the election: %s" % (", ".join("%d:%d" % (i, n["bad_rounds"]) for i, n in sorted(caps.items()) if n["bad_rounds"]) or "none"))
    say("P3: lists: received max %d / active %d, votes for the adopted list min %d, boards that adopted another list than their own %s, late lists %d" % (
        max(l["el_lists"] for l in p3logs.values()), ref["el_active"], min(l["el_votes"] for l in p3logs.values()),
        sorted(b for b, l in p3logs.items() if l["el_adopted_other"]) or "none", sum(l["el_late"] for l in p3logs.values())))
    say("P3: ROLE_ANNOUNCE valid %d, bad %d (sum over boards); boards that checked all coordinators: %d of %d" % (
        sum(l["ra_ok"] for l in p3logs.values()), sum(l["ra_bad"] for l in p3logs.values()),
        sum(1 for l in p3logs.values() if el and l["ra_coords_ok"] >= len(el["coordinators"])), len(p3logs)))
    say("P3: list sent max %d ms, adopted max %d ms, LOG max %d ms after the start of round %d" % (
        max(l["t_list_sent_ms"] for l in p3logs.values()), max(l["t_list_done_ms"] for l in p3logs.values()),
        max(l["t_log_ms"] for l in p3logs.values()), ref["round"]))
    wrong_role = []
    for b, l in p3logs.items():
        want = "coordinator" if el and b in el["coordinators"] else "worker" if el and b in el["workers"] else "none"
        if l["my_role"] != want:
            wrong_role.append((b, l["my_role"], want))
    say("P3: own role as the adopted list says: %s" % ("all boards" if not wrong_role else "MISMATCH %s" % wrong_role))
    with open(os.path.join(out, "p3.csv"), "w") as f:
        w = csv.writer(f)
        w.writerow(["board", "class", "attack", "el_state", "lists", "votes", "adopted_other", "role", "cluster", "ra_ok", "ra_bad",
                    "ra_coords_ok", "t_list_sent_ms", "t_list_done_ms", "t_log_ms"])
        for b in sorted(p3logs):
            l = p3logs[b]
            w.writerow([b, cls.get(b), att(b), l["el_state"], l["el_lists"], l["el_votes"], l["el_adopted_other"], l["my_role"],
                        l["my_cluster"], l["ra_ok"], l["ra_bad"], l["ra_coords_ok"], l["t_list_sent_ms"], l["t_list_done_ms"], l["t_log_ms"]])


if __name__ == "__main__":
    main()
