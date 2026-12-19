import struct, time, unittest
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tracedplus import messages as m, work, trust, params

# Input sizes used only by these unit tests. The protocol sizes are not set here:
# they were measured on the boards (pc/params.json, decision 7a).
TEST_SIZE = {"HASH": 512, "SORT": 300, "MATVEC": 16, "RANGE": 300, "SEQUENCE": 300}
TEST_MAX_PAYLOAD = 1400  # largest UDP payload measured board to board (decision 1b-rev)


class TestMessages(unittest.TestCase):
    def _roundtrip(self, mode):
        ks = m.make_keystores(range(1, 4), mode=mode)
        a1, a2 = m.Auth(1, ks[1]), m.Auth(2, ks[2])
        msg = m.Msg(m.T["WORK"], 1, 2, 7, b"hello")
        data = m.encode(msg, a1)
        got = m.parse(data, a2)
        self.assertIsNotNone(got)
        self.assertEqual((got.type, got.sender, got.dest, got.round, got.payload, got.nonce),
                         (msg.type, 1, 2, 7, b"hello", msg.nonce))
        # tampering anywhere -> dropped
        for i in range(len(data)):
            bad = bytearray(data); bad[i] ^= 1
            self.assertIsNone(m.parse(bytes(bad), a2), "byte %d" % i)
        # truncation / garbage -> dropped, never raises
        for n in range(len(data)):
            self.assertIsNone(m.parse(data[:n], a2))
        self.assertIsNone(m.parse(b"\x00" * 200, a2))
        # round out of range
        self.assertIsNone(m.parse(data, a2, max_round=6))
        return ks, data

    def test_ed25519(self):
        ks, data = self._roundtrip("ed25519")
        # node 3 cannot speak as node 1: signs with its own key, claims sender 1
        a3 = m.Auth(3, ks[3])
        forged = m.encode(m.Msg(m.T["SYNC"], 1, m.BROADCAST, 1, b"x"), a3)
        self.assertIsNone(m.parse(forged, m.Auth(2, ks[2])))
        # unknown id
        self.assertIsNone(m.parse(m.encode(m.Msg(m.T["HB"], 99, 2, 1), a3), m.Auth(2, ks[2])))

    def test_hmac(self):
        self._roundtrip("hmac")


class TestWork(unittest.TestCase):
    def test_kinds_fit_and_deterministic(self):
        p = params.merged()
        for kind in work.KINDS:
            a = work.make_input(kind, work.SplitMix64(5), TEST_SIZE[kind])
            b = work.make_input(kind, work.SplitMix64(5), TEST_SIZE[kind])
            self.assertEqual(a, b)
            self.assertLessEqual(len(a), TEST_MAX_PAYLOAD, kind)
            self.assertEqual(work.compute(a), work.compute(b))
            self.assertEqual(work.kind_of(a), kind)

    def test_known_values(self):
        import hashlib
        self.assertEqual(work.compute(bytes([work.K["HASH"]]) + b"abc"), hashlib.sha256(b"abc").digest())
        vals = [5, 1, 4]
        payload = bytes([work.K["SORT"]]) + struct.pack(">H3I", 3, *vals)
        self.assertEqual(work.compute(payload), hashlib.sha256(struct.pack(">3I", 1, 4, 5)).digest())
        # 2x2 matvec: [[1,2],[3,4]] x [5,6] = [17, 39]
        payload = bytes([work.K["MATVEC"]]) + struct.pack(">H6I", 2, 1, 2, 3, 4, 5, 6)
        self.assertEqual(work.compute(payload), hashlib.sha256(struct.pack(">2I", 17, 39)).digest())
        payload = bytes([work.K["RANGE"]]) + struct.pack(">H4I2I", 4, 1, 10, 20, 30, 5, 25)
        self.assertEqual(work.compute(payload), struct.pack(">III", 2, 10, 20))

    def test_malformed(self):
        for bad in (b"", b"\x09abc", bytes([work.K["SORT"]]) + b"\x00\x05\x00"):
            with self.assertRaises(Exception):
                work.compute(bad)

    def test_cost(self):
        p = params.merged()
        for kind in work.KINDS:
            x = work.make_input(kind, work.SplitMix64(1), TEST_SIZE[kind])
            t = time.perf_counter(); work.compute(x); dt = time.perf_counter() - t
            print("  %-8s %5d B  %.2f ms" % (kind, len(x), dt * 1000))


class TestTrust(unittest.TestCase):
    def setUp(self):
        self.p = params.merged()

    def test_streak(self):
        s = trust.Score(0.0, self.p)
        incs = []
        for _ in range(13):
            before = s.value; s.positive(); incs.append(round(s.value - before, 4))
        self.assertEqual(incs[:3], [0.10, 0.11, 0.12])
        s2 = trust.Score(0.5, self.p); s2.streak = 20; s2.positive()
        self.assertAlmostEqual(s2.value, 0.7)        # capped at +0.20
        s2.negative(); self.assertAlmostEqual(s2.value, 0.5); self.assertEqual(s2.streak, 0)

    def test_b_is_min_and_ema(self):
        r = trust.NodeRecord(1, self.p, adm_valid=9)
        self.assertAlmostEqual(r.b, 0.9)
        r.task_ok(False)                              # sabotage
        self.assertAlmostEqual(r.b, 0.7)
        r.end_round(1)
        self.assertAlmostEqual(r.trust, 0.3 * 0.7 + 0.7 * 0.5)

    def test_exclusion_after_5_bad_rounds(self):
        r = trust.NodeRecord(1, self.p, adm_valid=8)
        for i in range(10):
            r.task_ok(False)
            r.end_round(i + 1)
            if r.status == trust.DEACTIVATED:
                break
        self.assertEqual(r.status, trust.DEACTIVATED)

    def test_hb_failed_once(self):
        r = trust.NodeRecord(1, self.p, adm_valid=10)
        self.assertFalse(r.hb_missed()); self.assertFalse(r.hb_missed())
        self.assertTrue(r.hb_missed())
        self.assertEqual(r.status, trust.FAILED); self.assertAlmostEqual(r.trust, 0.0)
        r.hb_received(); r.trust = 0.6
        for _ in range(3): r.hb_missed()
        self.assertAlmostEqual(r.trust, 0.6)          # penalty only once

    def test_refusal_quota(self):
        r = trust.NodeRecord(1, self.p, adm_valid=10)
        for i in range(5):
            r.task_sent(refused=False); r.task_sent(refused=False); r.task_sent(refused=True)
            ev = r.end_round(i + 1)
        self.assertIn("refusal_quota", ev)

    def test_promotion_and_election_order(self):
        r = trust.NodeRecord(1, self.p, adm_valid=10, capability=0.8)
        for i in range(12):
            r.challenge_ok(True); r.task_ok(True); r.end_round(i + 1)
        self.assertTrue(r.promotable())
        a = trust.NodeRecord(5, self.p, capability=0.9); a.trust = 0.6
        b = trust.NodeRecord(3, self.p, capability=0.9); b.trust = 0.6
        c = trust.NodeRecord(2, self.p, capability=0.9); c.trust = 0.7
        self.assertEqual([x.node_id for x in trust.election_order([a, b, c])], [2, 3, 5])

    def test_params_roundtrip(self):
        p = params.merged({"round_s": 3, "size": {"HASH": 512}})
        q = params.decode(params.encode(p))
        self.assertEqual(q["round_s"], 3); self.assertEqual(q["size"]["HASH"], 512)
        self.assertIsNone(q["size"]["SORT"])  # unset values stay unset


if __name__ == "__main__":
    unittest.main()
