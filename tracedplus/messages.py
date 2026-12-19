"""Wire format, signing and parsing (spec section 4).

Packet = header | payload | auth
header (big endian, 20 bytes):
    magic 'T+' (2) | version (1) | type (1) | sender (2) | dest (2)
    | round (4) | nonce (8)
followed by payload_len (2) and the payload.
auth: Ed25519 signature (64 B) over header+len+payload, or HMAC-SHA256
(32 B) with a per-pair key (fallback mode, direct messages only).

parse() never raises: a malformed packet (bad length, unknown type,
round out of range, bad signature) returns None.
"""

import hashlib
import hmac
import os
import struct

MAGIC = b"T+"
VERSION = 1
BROADCAST = 0xFFFF
PC_ID = 0xFFFE

_HDR = struct.Struct(">2sBBHHIQH")
HDR_LEN = _HDR.size  # 22
SIG_LEN = 64
MAC_LEN = 32

TYPES = [
    "PARAMS", "JOIN_REQ", "ADM_CHALLENGE", "ADM_ANSWER", "ADMITTED", "REJECTED",
    "HB", "WORK", "RESULT", "CHECK", "CHECK_ANSWER", "PEER_HB", "PEER_CHALLENGE",
    "PEER_ANSWER", "SYNC", "SYNC_REQ", "ROLE_ANNOUNCE", "LOG", "START", "ANNOUNCE",
    "JUDGEMENTS", "ELECTION",
]
T = {name: i + 1 for i, name in enumerate(TYPES)}
NAME = {v: k for k, v in T.items()}


class Msg(object):
    __slots__ = ("type", "sender", "dest", "round", "nonce", "payload")

    def __init__(self, type, sender, dest, round, payload=b"", nonce=None):
        self.type = type
        self.sender = sender
        self.dest = dest
        self.round = round
        self.payload = payload
        self.nonce = nonce if nonce is not None else struct.unpack(">Q", os.urandom(8))[0]

    @property
    def name(self):
        return NAME.get(self.type, "?")

    def __repr__(self):
        return "Msg(%s %d->%s r%d %dB)" % (
            self.name, self.sender, "*" if self.dest == BROADCAST else self.dest,
            self.round, len(self.payload))


class Auth(object):
    """Ed25519 per node (default) or HMAC per pair (fallback).

    keystore: dict with
        "mode": "ed25519" | "hmac"
        "sk": bytes (own 32-byte seed)             [ed25519]
        "pk": {node_id: 32-byte public key}        [ed25519]
        "pair": {peer_id: 32-byte key}             [hmac]
    """

    def __init__(self, node_id, keystore):
        self.node_id = node_id
        self.mode = keystore["mode"]
        if self.mode == "ed25519":
            import nacl.signing
            self._sk = nacl.signing.SigningKey(keystore["sk"]) if keystore.get("sk") else None
            self._vk = {int(i): nacl.signing.VerifyKey(k) for i, k in keystore["pk"].items()}
            self.tag_len = SIG_LEN
        elif self.mode == "hmac":
            self._pair = {int(i): k for i, k in keystore["pair"].items()}
            self.tag_len = MAC_LEN
        else:
            raise ValueError("unknown auth mode %r" % self.mode)

    def known(self, node_id):
        return node_id in (self._vk if self.mode == "ed25519" else self._pair)

    def tag(self, body, dest):
        if self.mode == "ed25519":
            return self._sk.sign(body).signature
        key = self._pair[dest]
        return hmac.new(key, body, hashlib.sha256).digest()

    def check(self, body, tag, sender):
        if self.mode == "ed25519":
            vk = self._vk.get(sender)
            if vk is None:
                return False
            try:
                vk.verify(body, tag)
                return True
            except Exception:
                return False
        key = self._pair.get(sender)
        return key is not None and hmac.compare_digest(
            hmac.new(key, body, hashlib.sha256).digest(), tag)


def encode(msg, auth):
    body = _HDR.pack(MAGIC, VERSION, msg.type, msg.sender, msg.dest,
                     msg.round, msg.nonce, len(msg.payload)) + msg.payload
    return body + auth.tag(body, msg.dest)


def parse(data, auth, max_round=None):
    """bytes -> Msg, or None if the packet must be dropped."""
    try:
        if len(data) < HDR_LEN + auth.tag_len:
            return None
        magic, ver, mtype, sender, dest, rnd, nonce, plen = _HDR.unpack_from(data, 0)
        if magic != MAGIC or ver != VERSION or mtype not in NAME:
            return None
        if len(data) != HDR_LEN + plen + auth.tag_len:
            return None
        if max_round is not None and rnd > max_round:
            return None
        body = data[:HDR_LEN + plen]
        if not auth.check(body, data[HDR_LEN + plen:], sender):
            return None
        return Msg(mtype, sender, dest, rnd, bytes(data[HDR_LEN:HDR_LEN + plen]), nonce)
    except Exception:
        return None


# ---- key generation (done once, when the boards are programmed) ----------

def make_keystores(node_ids, mode="ed25519", pc_id=PC_ID):
    """Return {node_id: keystore}. Each node gets ONLY its own secret."""
    ids = list(node_ids) + [pc_id]
    if mode == "ed25519":
        import nacl.signing
        sks = {i: os.urandom(32) for i in ids}
        pks = {i: bytes(nacl.signing.SigningKey(s).verify_key) for i, s in sks.items()}
        return {i: {"mode": mode, "sk": sks[i], "pk": dict(pks)} for i in ids}
    pair = {}
    for a in ids:
        for b in ids:
            if a < b:
                pair[(a, b)] = os.urandom(32)
    return {i: {"mode": mode,
                "pair": {j: pair[(min(i, j), max(i, j))] for j in ids if j != i}}
            for i in ids}
