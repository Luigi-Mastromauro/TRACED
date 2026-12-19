"""Run parameters (spec section 10). The PC logger sends them with PARAMS
before every run; values marked "to measure" are fixed on the Zedboards."""

import json

DEFAULTS = {
    "n_nodes": 20,
    "round_s": 5.0,
    "adm_challenges": 10,
    "adm_min_valid": 8,
    "response_timeout_s": 0.5,       # from the paper; to verify on the boards
    "hb_interval_s": None,           # TO MEASURE on the Zedboards
    "hb_missed_failed": 3,
    "hb_failed_penalty": 0.5,
    "tasks_per_round": {"strong": 8, "medium": 5, "weak": 2},
    "hidden_challenges_per_round": 1,
    "pos_base": 0.10, "pos_step": 0.01, "pos_max": 0.20,
    "neg": 0.20,
    "ema_alpha": 0.3,
    "bad_round_b": 0.5,
    "bad_rounds_exclude": 5,
    "promote_trust": 0.9, "promote_rounds": 2, "promote_capability": 0.75,
    "demote_trust": 0.5,
    "refusal_quota": 0.20, "refusal_window": 10,
    "max_data_age_rounds": 2,
    "min_coordinators": 4,
    "bootstrap_rounds": 5,
    "ts_max_drift_s": None,          # TO MEASURE on the Zedboards
    "capability_w_cpu": 0.5, "capability_w_bw": 0.5,
    # data sizes (to measure on the weak board); payloads stay <= max_payload
    # so the same messages fit one Ethernet frame on lwIP
    "max_payload": None,             # TO MEASURE (lwIP frame limit on the boards)
    "size": {"HASH": None, "SORT": None, "MATVEC": None, "RANGE": None, "SEQUENCE": None},  # TO MEASURE on the weak board
    "seed": 1,
}


def merged(overrides=None):
    p = json.loads(json.dumps(DEFAULTS))
    for k, v in (overrides or {}).items():
        if isinstance(v, dict) and isinstance(p.get(k), dict):
            p[k].update(v)
        else:
            p[k] = v
    return p


def encode(p):
    return json.dumps(p, sort_keys=True, separators=(",", ":")).encode()


def decode(b):
    return merged(json.loads(b.decode()))
