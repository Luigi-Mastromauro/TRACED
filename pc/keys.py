"""TRACED point 6: one Ed25519 key pair per node (spec sec. 4.2).

Generates, on the PC, a key pair for every board and one key blob per board.
The blob holds the board's OWN private seed(s) and the public keys of ALL
nodes; deploy.tcl loads it via JTAG at KEY_ADDR (never over the network).

node_id: provisionally the board's DIP number (the final ID scheme is point 8).

Blob layout (big-endian):
  "TKEY" | version u8 (1) | n_own u8 | n_pub u16
  | n_own x (node_id u16 | seed 32)
  | n_pub x (node_id u16 | public key 32)
  | SHA-256 of all the bytes above (32)

usage:
  env/bin/python pc/keys.py generate <id> [<id> ...]   new keys (refuses to overwrite)
  env/bin/python pc/keys.py blobs                       write keys/blob_<id>.bin for every node
  env/bin/python pc/keys.py blob2 <board> <second_id>   write keys/blob_<board>_2id.bin: the board's key + the key of
                                                        a second ID (the second-ID attacker, spec 4.1, decision 1a)
The keys/ folder holds PRIVATE keys: mode 700/600, never publish it.
"""
import hashlib, json, os, struct, sys
from nacl.signing import SigningKey

DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "keys")
PUB = os.path.join(DIR, "public.json")
KEY_ADDR = 0x1FF00000
BLOB_MAX = 4096
PC_ID = 0          # node_id of the PC key (decision 8g): signs PARAMS and START


def seed_path(i):
    return os.path.join(DIR, "node_%d.seed" % i)


def load_pub():
    return {int(k): bytes.fromhex(v) for k, v in json.load(open(PUB)).items()} if os.path.exists(PUB) else {}


def generate(ids):
    pub = load_pub()
    for i in ids:
        if os.path.exists(seed_path(i)) or i in pub:
            sys.exit("key for node %d already exists: refusing to overwrite" % i)
    for i in ids:
        seed = os.urandom(32)
        fd = os.open(seed_path(i), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, seed.hex().encode() + b"\n"); os.close(fd)
        pub[i] = bytes(SigningKey(seed).verify_key)
        print("node %d: public key %s" % (i, pub[i].hex()))
    json.dump({str(k): v.hex() for k, v in sorted(pub.items())}, open(PUB, "w"), indent=1)


def blob_for(own_ids, pub):
    b = b"TKEY" + struct.pack(">BBH", 1, len(own_ids), len(pub))
    for i in own_ids:
        seed = bytes.fromhex(open(seed_path(i)).read().strip())
        assert bytes(SigningKey(seed).verify_key) == pub[i], "seed/public mismatch for %d" % i
        b += struct.pack(">H", i) + seed
    for i in sorted(pub):
        b += struct.pack(">H", i) + pub[i]
    b += hashlib.sha256(b).digest()
    assert len(b) <= BLOB_MAX
    return b


def blobs():
    pub = load_pub()
    for i in sorted(pub):
        if i == PC_ID:
            continue                     # the PC key is never loaded on a board
        p = os.path.join(DIR, "blob_%d.bin" % i)
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.write(fd, blob_for([i], pub)); os.close(fd)
        print("wrote", p)


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "generate":
        generate([int(a) for a in sys.argv[2:]])
    elif len(sys.argv) == 2 and sys.argv[1] == "blobs":
        blobs()
    elif len(sys.argv) == 4 and sys.argv[1] == "blob2":
        b, x = int(sys.argv[2]), int(sys.argv[3])
        p = os.path.join(DIR, "blob_%d_2id.bin" % b)
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.write(fd, blob_for([b, x], load_pub())); os.close(fd)
        print("wrote", p)
    else:
        sys.exit(__doc__)
