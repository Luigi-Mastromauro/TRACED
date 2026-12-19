"""P6-23: cross-cluster audit per run, from logs.json (LOG ver 16; ver 17 adds the audit SELF-REPORT, P6-23 bis).
usage: env/bin/python pc/audit_stats.py <run dir> [<run dir> ...]
For each run: audit requests (accuser, worker, auditor, proofs sent), verdicts (passed, valid
proofs, direct-test items correct / sent), decisions applied by the accuser (1 cancelled, 3 excluded),
requests refused; the worker's role from p6_truth.json (attacker type or honest)."""
import json, os, sys


def run(d):
    logs = json.load(open(os.path.join(d, "logs.json")))
    truth = {}
    tp = os.path.join(d, "p6_truth.json")
    if os.path.exists(tp):
        for a in json.load(open(tp)).get("attackers", []):
            truth[a["board"]] = a["type"]
    role = lambda b: truth.get(b, "honest")
    req, ver, dec, refused = [], [], [], {}
    for key, e in logs.items():
        parts = key.split("_")
        if len(parts) != 2 or not parts[0].isdigit() or not parts[1].isdigit() or not isinstance(e, dict) or "audit" not in e:
            continue
        b, r = int(parts[0]), int(parts[1])
        if False:
            continue
        for q in e.get("audit_req", []):
            req.append((r, b, q["worker"], q["auditor"], q["proofs"]))
        for v in e.get("audit_verdict", []):
            ver.append((r, b, v))
        for w, res in e.get("audit_decision", {}).items():
            dec.append((r, b, int(w), res))
        refused[b] = max(refused.get(b, 0), e.get("audit_refused", 0))
    print("== %s" % d)
    for r, b, w, a, n in sorted(req):
        print("  round %d: %d (%s) accuses %d (%s), auditor %d, proofs sent %d" % (r, b, role(b), w, role(w), a, n))
    for r, b, v in sorted(ver, key=lambda t: t[0]):
        print("  round %d: auditor %d on %d (%s), accuser %d (%s), accusation round %d: %s, valid proofs %d, test %d/%d%s" % (
            r, b, v["worker"], role(v["worker"]), v["accuser"], role(v["accuser"]), v["round"],
            "PASSED" if v["passed"] else "confirmed", v["valid_proofs"], v["correct"], v["sent"],
            (", self-report %s" % {0: "not asked", 1: "no reply", 2: "equal", 3: "DIFFERENT"}[v["selfreport"]] if "selfreport" in v else "") +
            (", test time %d ms, limit %d ms" % (v["test_ms"], v["limit_ms"]) if "test_ms" in v else "")))
    for r, b, w, res in sorted(dec):
        print("  round %d: %d applies to %d (%s): %s" % (r, b, w, role(w), {1: "cancelled", 3: "excluded"}.get(res, res)))
    print("  requests refused (max per board): %s" % ({k: v for k, v in refused.items() if v} or 0))
    return req, ver, dec


if __name__ == "__main__":
    for d in sys.argv[1:]:
        run(d)
