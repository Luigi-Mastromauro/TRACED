"""TRACED message header (decision 8a), the same as firmware/src/traced_msg.h.

magic "T+" | version u8 | type u8 | length u16 | run_id u32 | sender u16 |
dest u16 | round u32 | nonce u64 | payload | Ed25519 signature 64 (big-endian)
"""
import os, struct
from nacl.signing import SigningKey

VERSION, HDR, SIG, MAX_PAYLOAD, DEST_ALL, PC_ID = 1, 26, 64, 1380, 0xFFFF, 0
TYPES = ["PARAMS", "START", "ANNOUNCE", "JOIN_REQ", "ADM_CHALLENGE", "ADM_ANSWER", "JUDGEMENT",
         "ADMITTED", "REJECTED", "ELECTION_LIST", "HB", "PEER_HB", "WORK", "RESULT", "CHECK",
         "CHECK_REPLY", "PEER_CHALLENGE", "PEER_ANSWER", "SYNC", "SYNC_REQ", "ROLE_ANNOUNCE", "LOG", "TEST", "XFER_END", "AUDIT"]
T = {name: i + 1 for i, name in enumerate(TYPES)}
DROPS = ["malformed", "run", "dest", "type", "sender", "round", "duplicate", "replay", "bad_sig"]
KEYS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "keys")


def signer(node_id):
    return SigningKey(bytes.fromhex(open(os.path.join(KEYS, "node_%d.seed" % node_id)).read().strip()))


def header(mtype, length, run_id, sender, dest, rnd, nonce, magic=b"T+", version=VERSION):
    return magic + struct.pack(">BBHIHHIQ", version, mtype, length, run_id, sender, dest, rnd, nonce)


def build(key, mtype, run_id, sender, dest, rnd, nonce, payload=b"", **kw):
    """key: SigningKey used to sign (normally the sender's own)."""
    body = header(mtype, len(payload), run_id, sender, dest, rnd, nonce, **kw) + payload
    return body + key.sign(body).signature
