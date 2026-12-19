"""Behaviour scores and trust (spec sections 3 and 7).

One NodeRecord per node, written only by the node's coordinator.
"""

ACTIVE, FAILED, DEACTIVATED = "ACTIVE", "FAILED", "DEACTIVATED"


class Score(object):
    """A behaviour score in [0, 1] with the positive-streak rule:
    +pos_base, then +pos_step per consecutive positive (max pos_max);
    a negative outcome subtracts `neg` and resets the streak."""

    def __init__(self, value, p):
        self.value = value
        self.streak = 0
        self.p = p

    def positive(self):
        p = self.p
        inc = min(p["pos_base"] + p["pos_step"] * self.streak, p["pos_max"])
        self.streak += 1
        self.value = min(1.0, self.value + inc)

    def negative(self):
        self.streak = 0
        self.value = max(0.0, self.value - self.p["neg"])


class NodeRecord(object):
    def __init__(self, node_id, p, source=None, coordinator_id=None,
                 capability=0.0, adm_valid=None):
        self.p = p
        self.node_id = node_id
        self.source = source
        self.coordinator_id = coordinator_id
        self.capability = capability
        init = (adm_valid / float(p["adm_challenges"])) if adm_valid is not None else 0.0
        self.b_challenge = Score(init, p)
        self.b_task = Score(init, p)
        self.trust = 0.5
        self.bad_rounds = 0
        self.missed_hb = 0
        self.failed_penalized = False
        self.refusal_hist = []      # per round: (refused, sent)
        self._ref_now = [0, 0]
        self.high_trust_rounds = 0
        self.status = ACTIVE
        self.round = 0

    @property
    def b(self):
        return min(self.b_challenge.value, self.b_task.value)

    # ---- events during a round -------------------------------------
    def challenge_ok(self, ok):
        (self.b_challenge.positive if ok else self.b_challenge.negative)()

    def task_ok(self, ok):
        (self.b_task.positive if ok else self.b_task.negative)()

    def task_sent(self, refused=False):
        self._ref_now[1] += 1
        if refused:
            self._ref_now[0] += 1

    def hb_received(self):
        self.missed_hb = 0
        if self.status == FAILED:
            self.status = ACTIVE   # comes back; re-admission handled by caller

    def hb_missed(self):
        """Returns True the moment the node becomes FAILED."""
        self.missed_hb += 1
        if self.status == ACTIVE and self.missed_hb >= self.p["hb_missed_failed"]:
            self.status = FAILED
            if not self.failed_penalized:
                self.trust = max(0.0, self.trust - self.p["hb_failed_penalty"])
                self.failed_penalized = True
            return True
        return False

    # ---- end of round ----------------------------------------------
    def refusal_rate(self):
        refused = sum(r for r, _ in self.refusal_hist)
        sent = sum(s for _, s in self.refusal_hist)
        return refused / float(sent) if sent else 0.0

    def end_round(self, rnd):
        """Apply end-of-round rules. Returns a list of events."""
        p = self.p
        events = []
        self.refusal_hist.append(tuple(self._ref_now))
        self.refusal_hist = self.refusal_hist[-p["refusal_window"]:]
        self._ref_now = [0, 0]
        if self.refusal_rate() > p["refusal_quota"]:
            self.b_task.negative()          # refusals over quota count as wrong
            events.append("refusal_quota")

        b = self.b
        self.trust = p["ema_alpha"] * b + (1 - p["ema_alpha"]) * self.trust
        if self.status == ACTIVE:
            if b < p["bad_round_b"]:
                self.bad_rounds += 1
                if self.bad_rounds >= p["bad_rounds_exclude"]:
                    self.status = DEACTIVATED
                    events.append("deactivated")
            else:
                self.bad_rounds = 0
        self.high_trust_rounds = self.high_trust_rounds + 1 if self.trust > p["promote_trust"] else 0
        self.round = rnd
        return events

    def promotable(self):
        p = self.p
        return (self.status == ACTIVE and self.high_trust_rounds >= p["promote_rounds"]
                and self.capability >= p["promote_capability"])

    def to_row(self):
        return {
            "id": self.node_id, "src": self.source, "coord": self.coordinator_id,
            "cap": round(self.capability, 4), "bc": round(self.b_challenge.value, 4),
            "bt": round(self.b_task.value, 4), "trust": round(self.trust, 4),
            "bad": self.bad_rounds, "mhb": self.missed_hb, "st": self.status,
            "r": self.round,
        }


def election_order(records):
    """Candidates ordered by capability, then trust, then ID (spec 5)."""
    return sorted(records, key=lambda r: (-r.capability, -r.trust, r.node_id))
