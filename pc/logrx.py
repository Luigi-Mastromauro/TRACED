"""TRACED LOG lines (decision 8l): receive, verify the signature, decode.

Base payload (firmware/src/traced_params.c):
  params_hash 32 | fw_build 20 | round u32 | role u8 | t_local u64 | boot_epoch u16
  | accepted u32 | n_drops u8 | dropped u32[n_drops] | extension
Round-0 extension (firmware/src/traced_proto.c, decide_and_log):
  n u8 | n x (id u16 | status u8 | median_x10 u8 | my_valid u8 | b_milli u16 | selfreport_ratio_milli u16 | ts_err_ppm i32)
  | list_hash 8 | t_list_ms u32 | t_judgement_ms u32 | t_backlog_ms u32 | n_recomputed u16
  | own_proc_max_us u32 | own_proc_sum_us u32 | own_answers u8 | bad_challenger u16 | rq_drops u16
  | unjudged u16 | judgements u8 | attack u8 | n x 10 x time u16 (0.1 ms, 0xFFFF none)
  | tx_retried u32 | tx_fail u32 | tx_wait_max_us u32  (sends that found the Tx ring full)
"""
import json, os, socket, struct, time

import msg as M
from nacl.signing import VerifyKey

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
JS = {0: "none", 1: "requesting", 2: "challenged", 3: "admitted", 4: "refused"}
STATUS = {0: "none", 1: "ADMITTED", 2: "REJECTED", 3: "DEACTIVATED", 4: "FAILED"}
ROLE = {0: "none", 1: "worker", 2: "coordinator"}
EL_STATE = {0: "none", 1: "collecting", 2: "adopted", 3: "no majority"}


def parse_election_list(b):
    """ELECTION_LIST payload (firmware traced_proto.c p3_build_list) -> dict"""
    if len(b) < 5 or b[0] != 1:
        return None
    nc = b[2]; o = 3
    coords = list(struct.unpack_from(">%dH" % nc, b, o)); o += 2 * nc
    nw = b[o]; o += 1
    workers = {}
    for _ in range(nw):
        i, c = struct.unpack_from(">HB", b, o); o += 3
        workers[i] = c
    nx = b[o]; o += 1
    excluded = list(struct.unpack_from(">%dH" % nx, b, o))
    return dict(round=b[1], coordinators=coords, workers=workers, excluded=excluded)


def key(d):
    """(sender, round) for the boot and work rounds, (sender, "p3") for the election line"""
    return (d["sender"], "p3") if "el_state" in d else (d["sender"], d["round"])


CH = {0: "none", 1: "ok", 2: "wrong", 3: "missing", 4: "refused"}
OUT = {0: "unchanged", 1: "positive", 2: "negative"}
TK = {0: "open", 1: "valid", 2: "anomaly", 3: "unresolved"}


CK_KIND = {0: None, 100: "ECHO", 101: "TIMESTAMP", 102: "SELF-REPORT"}
CK_ST = {0: "none", 1: "sent", 2: "ok", 3: "failed", 4: "missing"}
CK_WHY = [(1, "data"), (2, "done"), (4, "refused"), (8, "hb"), (16, "not increasing"), (32, "rate")]
PC_ST = {0: "none", 1: "sent", 2: "ok", 3: "wrong", 4: "missing"}
SY_ST = {0: "none", 1: "ok", 2: "failed", 3: "missing", 4: "unchecked"}
SY_WHY = [(1, "form"), (2, "pairs"), (4, "quota"), (8, "row"), (16, "status"), (32, "workers")]
PEER = ">HBIBBBHHHBBB"


def decode_op(d, p, o):
    """work round LOG line (firmware traced_proto.c op_end_round, ver 4; ver 5 adds CHECKs and refusals)"""
    ver = p[o]
    o += 1
    d["op_role"] = ROLE.get(p[o], p[o]); d["op_cluster"] = None if p[o + 1] == 0xFF else p[o + 1]; o += 2
    d["items_rx"], d["items_done"], d["work_bad"], d["hb_tx"] = struct.unpack_from(">IIII", p, o); o += 16
    d["coord_hb_rx"], d["coord_hb_missed"], d["proc_max_us"] = struct.unpack_from(">HBI", p, o); o += 7
    if ver >= 5:
        d["refused_n"], d["refused_est"], d["ck_answered"] = struct.unpack_from(">IIH", p, o); o += 10
    nw = p[o]; o += 1
    d["workers"] = []
    for _ in range(nw):
        (i, q, items, tv, tn, ch, ref, ot, oc, bc, bt, tr, nb, hi, st, hbrx, hbm, rmax) = struct.unpack_from(">HBBBBBBBBHHHBBBHBI", p, o); o += struct.calcsize(">HBBBBBBBBHHHBBBHBI")
        d["workers"].append(dict(id=i, quota=q, items=items, tasks_valid=tv, tasks_negative=tn, challenge=CH.get(ch, ch), refused=ref,
                                 outcome_task=OUT.get(ot, ot), outcome_challenge=OUT.get(oc, oc), b_challenge=bc / 1000.0,
                                 b_task=bt / 1000.0, trust=tr / 1000.0, bad_rounds=nb, high_rounds=hi, status=STATUS.get(st, st),
                                 hb_rx=hbrx, hb_missed=hbm, resp_max_us=rmax))
        if ver >= 5:
            kind, cst, why, val, rtt, wi, wr, over = struct.unpack_from(">BBBiIHHB", p, o); o += struct.calcsize(">BBBiIHHB")
            d["workers"][-1].update(check=CK_KIND.get(kind, kind), check_state=CK_ST.get(cst, cst),
                                    check_why="+".join(n for b, n in CK_WHY if why & b), check_val=val, check_rtt_us=rtt,
                                    win_items=wi, win_refused=wr, refusals_over_20=over)
    if nw or (ver >= 6 and d["op_role"] == "coordinator"):
        nt = p[o]; o += 1
        d["tasks"] = []
        for _ in range(nt):
            a, b, c, st, sf = struct.unpack_from(">HHHBB", p, o); o += 8
            d["tasks"].append(dict(a=a, b=b, third=c or None, state=TK.get(st, st), self=sf & 1,
                                   acc=[w for i, w in enumerate((a, b, c)) if sf >> (i + 1) & 1] if ver >= 12 else None))   # P6: whose result was accepted
        d["thirds"], d["self_computed"], d["anomalies"], d["unresolved"] = struct.unpack_from(">BBBB", p, o); o += 4
        d["t_assign_us"], = struct.unpack_from(">I", p, o); o += 4
    if ver >= 6:
        if d["op_role"] == "coordinator":
            n = p[o]; o += 1
            d["peers"] = []
            for _ in range(n):
                i, pc, rtt, sy, why, jo, jb, jt, med, mn, prx, pm = struct.unpack_from(PEER, p, o); o += struct.calcsize(PEER)
                d["peers"].append(dict(id=i, peer_challenge=PC_ST.get(pc, pc), pc_rtt_us=rtt, sync=SY_ST.get(sy, sy),
                                       sync_why="+".join(nm for b, nm in SY_WHY if why & b), judge_outcome=OUT.get(jo, jo),
                                       judge_b=jb / 1000.0, judge_trust=jt / 1000.0, median_trust=med / 1000.0, judges=mn,
                                       peer_hb_rx=prx, peer_hb_missed=pm))
            nc = p[o]; o += 1
            d["cand_n"] = None if nc == 0xFF else nc
            d["cand_first"] = [x for x in struct.unpack_from(">4H", p, o) if x]; o += 8
            d["cand_hash"] = p[o:o + 8].hex(); o += 8
            (d["cand_compared"], d["cand_mismatch"], d["announced"], d["sync_unchecked"], d["sync_late"],
             d["change_bad"]) = struct.unpack_from(">HHBHHH", p, o); o += struct.calcsize(">HHBHHH")
        d["promoted_wait_us"], = struct.unpack_from(">I", p, o); o += 4
        n = p[o]; o += 1
        d["changes_applied"] = n
        d["changes"] = []
        for _ in range(min(n, 4)):
            r, c, old, new_ = struct.unpack_from(">HBHH", p, o); o += 7
            d["changes"].append(dict(round=r, cluster=c, old=old, new=new_))
    if ver >= 7:                      # P5e / P5f: FAILED this round, admissions, join state of this board
        d["n_failed"], d["join_rx"], d["join_ignored"], n = struct.unpack_from(">BHHB", p, o); o += 6
        d["admissions"] = []
        for _ in range(n):
            i, resp, v, ps, mine = struct.unpack_from(">HHBBB", p, o); o += 7
            d["admissions"].append(dict(id=i, resp=resp, valid=v, passed=ps, mine=None if mine == 0xFF else mine))
        js, d["join_resp"], d["join_eff"], d["join_valid"], d["join_reqs"] = struct.unpack_from(">BHHBH", p, o); o += 8
        d["join_state"] = JS.get(js, js)
    if ver >= 8:                      # P5h, 14.1
        d["align_n"], d["align_us"], d["ahead_ignored"], d["dead_seen"] = struct.unpack_from(">BIHB", p, o); o += 8
    if ver >= 9:                      # P5i
        lid, cap, cpu, bw, nc, nb = struct.unpack_from(">HBHIBB", p, o); o += 11
        d["late"] = dict(id=lid, cap=cap / 100, cpu_norm=cpu / 1000, bw_kbit_s=bw, cpu_samples=nc, transfers=nb) if lid else None
    if ver >= 11:                     # dev choice 3: own CPU_norm of the late board, admissions refused
        mine, d["late_refused"] = struct.unpack_from(">HB", p, o); o += 3
        d["late_cpu_mine"] = mine / 1000 if mine else None
    if ver >= 10:                     # P5j
        nb = p[o]; o += 1; d["bans"] = []
        for _ in range(nb):
            req, bound, rr, bi, bm = struct.unpack_from(">HHIBB", p, o); o += 10
            d["bans"].append(dict(requested=req, bound=bound, round=rr, by_ip=bi, by_mac=bm))
        d["ban_drops"], d["src_mismatch"] = struct.unpack_from(">II", p, o); o += 8
    if ver >= 12:                     # P6: own attack code, items hit this round / since the work start, on-off first attack round
        d["attack_code"], d["hits_r"], d["hits"], d["onoff_r"] = struct.unpack_from(">BHII", p, o); o += 11
    if ver >= 13:                     # P6-17: drops of each worker's messages (coordinator), replay copies not sent
        n = p[o]; o += 1
        d["worker_drops"] = []
        for _ in range(n):
            w, dr, dd, dp = struct.unpack_from(">HIII", p, o); o += 14
            d["worker_drops"].append(dict(id=w, round=dr, duplicate=dd, replay=dp))
        d["replay_lost"], = struct.unpack_from(">I", p, o); o += 4
    if ver >= 14:                     # P6-20: window in use, each worker's bad-round history (bit 0 = this round)
        d["bad_window"], n = p[o], p[o + 1]; o += 2
        d["bad_history"] = {}
        for _ in range(n):
            w, h = struct.unpack_from(">HH", p, o); o += 4
            d["bad_history"][w] = h
    if ver >= 15:                     # P6-21: negative-outcome window (exclude, rounds), each worker's history (bit 0 = this round)
        d["neg_exclude"], d["neg_window"], n = p[o], p[o + 1], p[o + 2]; o += 3
        d["neg_history"] = {}
        for _ in range(n):
            w, h = struct.unpack_from(">HH", p, o); o += 4
            d["neg_history"][w] = h
    if ver >= 16:                     # P6-23: cross-cluster audit
        d["audit"], n = p[o], p[o + 1]; o += 2
        d["audit_req"] = []           # requests sent as the accuser
        for _ in range(n):
            w, a, np_ = struct.unpack_from(">HHB", p, o); o += 5
            d["audit_req"].append(dict(worker=w, auditor=a, proofs=np_))
        n = p[o]; o += 1
        d["audit_verdict"] = []       # verdicts given as the auditor
        for _ in range(n):
            w, a, r, ps, nv, nok, ns = struct.unpack_from(">HHIBBBB", p, o); o += 12
            v = dict(worker=w, accuser=a, round=r, passed=ps, valid_proofs=nv, correct=nok, sent=ns)
            if ver >= 17:             # P6-23 bis: audit SELF-REPORT, 0 not asked, 1 no reply, 2 equal, 3 different
                v["selfreport"] = p[o]; o += 1
            if ver >= 19:             # P6-25: direct test, ms to the last answer and the limit (0 none)
                v["test_ms"], v["limit_ms"] = struct.unpack_from(">HH", p, o); o += 4
            d["audit_verdict"].append(v)
        n = p[o]; o += 1
        d["audit_decision"] = {}      # decisions applied to my rows: 1 cancelled, 3 excluded
        for _ in range(n):
            w, res = struct.unpack_from(">HB", p, o); o += 3
            d["audit_decision"][w] = res
        d["audit_refused"] = struct.unpack_from(">H", p, o)[0]; o += 2
    if ver >= 18:                     # P6-24: paired challenges this round (coordinator), pairs caught
        d["pair_ch"], d["pair_ch_caught"] = p[o], p[o + 1]; o += 2
    if ver >= 19:                     # P6-25: workers slow this round (coordinator)
        n = p[o]; o += 1
        d["slow"] = list(struct.unpack_from(">%dH" % n, p, o)); o += 2 * n
    return d


def decode_p3(d, p, o):
    """election LOG line, round boot_rounds + 1 (firmware traced_proto.c p3_log, ver 3)"""
    o += 1
    st, na, nl, votes, other = struct.unpack_from(">BBBBB", p, o); o += 5
    d["el_state"] = EL_STATE.get(st, st); d["el_active"] = na; d["el_lists"] = nl; d["el_votes"] = votes; d["el_adopted_other"] = other
    d["el_late"], d["ra_ok"], d["ra_bad"], d["ra_coords_ok"] = struct.unpack_from(">IIIB", p, o); o += 13
    d["t_list_sent_ms"], d["t_list_done_ms"], d["t_log_ms"] = struct.unpack_from(">iii", p, o); o += 12
    d["my_role"] = ROLE.get(p[o], p[o]); d["my_cluster"] = None if p[o + 1] == 0xFF else p[o + 1]; o += 2
    ln, = struct.unpack_from(">H", p, o); o += 2
    d["adopted_raw"] = p[o:o + ln].hex(); d["adopted"] = parse_election_list(p[o:o + ln]); o += ln
    n = p[o]; o += 1
    d["p3_nodes"] = []
    for _ in range(n):
        i, s, nb, cap, tr = struct.unpack_from(">HBBBH", p, o); o += 7
        d["p3_nodes"].append(dict(id=i, status=STATUS.get(s, s), bad_rounds=nb, capability=cap / 100.0, trust=tr / 1000.0))
    if o + 2 <= len(p):                                  # P5k
        d["el_tries"], d["boot_last"] = p[o], p[o + 1]; o += 2
    return d


def pubkeys():
    return {int(k): VerifyKey(bytes.fromhex(v)) for k, v in json.load(open(os.path.join(ROOT, "keys", "public.json"))).items()}


def decode(data, pub):
    """-> dict, or None if not a valid signed LOG"""
    if len(data) < M.HDR + M.SIG or data[:2] != b"T+" or data[3] != M.T["LOG"]:
        return None
    ln = struct.unpack_from(">H", data, 4)[0]
    run_id, sender, dest, rnd, nonce = struct.unpack_from(">IHHIQ", data, 6)
    body, sig = data[:M.HDR + ln], data[M.HDR + ln:]
    try:
        pub[sender].verify(body, sig)
    except Exception:
        return None
    p = data[M.HDR:M.HDR + ln]
    d = dict(sender=sender, run_id=run_id, round=rnd, params_hash=p[:32].hex(), build=p[32:52].rstrip(b"\0").decode())
    o = 52
    d["role"] = p[o + 4]; d["t_local"], = struct.unpack_from(">Q", p, o + 5); o += 13
    d["epoch"], d["accepted"] = struct.unpack_from(">HI", p, o); o += 6
    nd = p[o]; o += 1
    d["drops"] = dict(zip(M.DROPS, struct.unpack_from(">%dI" % nd, p, o))); o += 4 * nd
    if rnd > 0:
        if p[o] == 3:
            return decode_p3(d, p, o)
        if p[o] in (4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19):
            return decode_op(d, p, o)
        return decode_boot(d, p, o, rnd)
    n = p[o]; o += 1
    rows = []
    for _ in range(n):
        i, st, med, mv, b, sr, ts = struct.unpack_from(">HBBBHHi", p, o); o += 13
        rows.append(dict(id=i, status=STATUS.get(st, st), median=med / 10.0, my_valid=None if mv == 0xFF else mv,
                         b=b / 1000.0, sr_ratio=sr / 1000.0, ts_err_ppm=ts))
    d["rows"] = rows
    if n == 0:
        return d
    d["list_hash"] = p[o:o + 8].hex(); o += 8
    (d["t_list_ms"], d["t_judgement_ms"], d["t_backlog_ms"], d["n_recomputed"], d["own_proc_max_us"], d["own_proc_sum_us"],
     d["own_answers"], d["bad_challenger"], d["rq_drops"], d["unjudged"], d["judgements"], d["attack"]) = \
        struct.unpack_from(">IIIHIIBHHHBB", p, o)
    o += 4 * 3 + 2 + 4 + 4 + 1 + 2 + 2 + 2 + 1 + 1
    d["times"] = {}
    for r in rows:
        t = struct.unpack_from(">10H", p, o); o += 20
        d["times"][r["id"]] = [None if v >= 0xFFFB else v / 10.0 for v in t]
        d.setdefault("codes", {})[r["id"]] = [{0xFFFF: "none", 0xFFFD: "no_answer", 0xFFFC: "no_challenge", 0xFFFB: "answer_first"}.get(v, "ok") for v in t]
    if len(p) >= o + 12:
        d["tx_retried"], d["tx_fail"], d["tx_wait_max_us"] = struct.unpack_from(">III", p, o)
    if len(p) >= o + 16:
        d["tx_ok"], = struct.unpack_from(">I", p, o + 12)
    if len(p) >= o + 28:
        d["drv_err_alloc"], d["drv_err_slot"], d["drv_err_tohw"] = struct.unpack_from(">III", p, o + 16)
    return d


V = {0: "ok", 1: "wrong", 2: "missing", 3: "unjudged"}
KIND = {1: "HASH", 2: "SORT", 3: "MATVEC", 4: "RANGE", 5: "SEQUENCE"}


def decode_boot(d, p, o, rnd):
    """round 1-5 extension (firmware traced_proto.c p2_outcome, ver 2)"""
    ver, na = p[o], p[o + 1]; o += 2
    d["nodes"] = []
    for _ in range(na):
        i, oc, nj, miss, proven, disp, b, t = struct.unpack_from(">HBBBBBHH", p, o); o += 11
        d["nodes"].append(dict(id=i, outcome={1: "positive", 2: "negative"}.get(oc, oc), nj=nj, missing=miss,
                               proven_wrong=proven, disproved_accusations=disp, b=b / 1000.0, trust=t / 1000.0))
    nc = p[o]; o += 1
    d["judged"] = []
    for _ in range(nc):
        x, s, k, v, tc, te = struct.unpack_from(">HBBBII", p, o); o += 13
        d["judged"].append(dict(x=x, slot=s, kind=KIND.get(k, k), verdict=V.get(v, v),
                                t_challenge_us=None if tc == 0xFFFFFFFF else tc, t_echo_us=None if te == 0xFFFFFFFF else te))
    nx = p[o]; o += 1
    d["xfers"] = []
    for _ in range(nx):
        f, k, us, by, got, n, st = struct.unpack_from(">HBIIBBB", p, o); o += 14
        d["xfers"].append(dict(sender=f, turn=k, us=None if us == 0xFFFFFFFF else us, bytes=by, got=got, n=n,
                               state={0: "no end", 1: "ok", 2: "broken"}.get(st & 15, st & 15), end_code=st >> 4))
    (d["judgements_rx"], d["late_judgements"], d["unjudged"], d["proofs_checked"], d["own_answers"], d["own_proc_max_us"],
     d["tx_fail"], d["tx_ok"], d["rq_drops"], d["attack"]) = struct.unpack_from(">BHHHBIIIHB", p, o)
    o += 1 + 2 + 2 + 2 + 1 + 4 + 4 + 4 + 2 + 1
    d["t_last_judgement_ms"], = struct.unpack_from(">i", p, o); o += 4
    d["xfer_rx_reserr"], d["xfer_rx_overrun"], d["xfer_end_late"] = struct.unpack_from(">III", p, o); o += 12
    d["proof_overflow"], d["outcome_ms"] = struct.unpack_from(">II", p, o); o += 8
    d["xfer_bad_pkts"], d["hash_bad_with_bad_pkts"], d["hash_bad_pkts_ok"] = struct.unpack_from(">IBB", p, o); o += 6
    d["collected_ms"], d["proofs_skipped"], d["jobs_waited"], d["forced_outcomes"], d["job_max_us"] = struct.unpack_from(">IIIHI", p, o); o += 18
    v = struct.unpack_from(">10I", p, o); o += 40
    d["parser_drops"] = dict(zip(["malformed", "run", "dest", "type", "sender", "round", "duplicate", "replay", "bad_sig"], v[:9]))
    d["judgements_accepted"] = v[9]
    d["proofs_skipped_liar"], d["liars"] = struct.unpack_from(">IB", p, o); o += 5
    d["echo_diag"] = []
    for _ in range(19):
        ew, et, cw, eo = struct.unpack_from(">HHHh", p, o); o += 8
        d["echo_diag"].append({"echo_wait_us": ew * 10, "echo_total_us": et * 10, "chal_wait_us": cw * 10, "echo_offset_us": eo * 100})
    if len(p) >= o + 13 * na and rnd == 5:
        d["capability"] = []
        for _ in range(na):
            i, ncpu, cpu, nbw, bw, cap = struct.unpack_from(">HBIBIB", p, o); o += 13
            d["capability"].append(dict(id=i, n_cpu=ncpu, cpu_norm=cpu / 1000.0, n_bw=nbw, bw_kbps=bw, capability=cap / 100.0))
    return d


def collect_rounds(port, expect, seconds):
    """-> ({(sender, round): decoded}, rejected packets); stops when `expect` lines arrived"""
    pub = pubkeys()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port)); s.settimeout(0.5)
    got, bad, t_end = {}, 0, time.time() + seconds
    raw, errors = [], []
    while time.time() < t_end and len(got) < expect:
        try:
            data, _ = s.recvfrom(4096)
        except socket.timeout:
            continue
        raw.append(data)
        try:
            d = decode(data, pub)
        except Exception as e:               # keep the raw packet, decode it later
            d = None
            errors.append(repr(e))
        if d is None:
            bad += 1
        else:
            got[key(d)] = d
    s.close()
    collect_rounds.raw, collect_rounds.errors = raw, errors
    return got, bad


def collect(port, expect, seconds):
    """listen on the LOG port; -> ({sender: decoded}, number of packets that failed)"""
    pub = pubkeys()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port)); s.settimeout(0.5)
    got, bad, t_end = {}, 0, time.time() + seconds
    while time.time() < t_end and len(got) < expect:
        try:
            data, _ = s.recvfrom(4096)
        except socket.timeout:
            continue
        d = decode(data, pub)
        if d is None:
            bad += 1
        else:
            got[d["sender"]] = d
    s.close()
    return got, bad
