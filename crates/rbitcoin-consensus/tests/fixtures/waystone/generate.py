"""Generate provisional regtest vectors with OpenSSL and the SHRINCS reference.

Run with PYTHONPATH pointing at SHRINCS/shrincs-bip c0cccc61 and
cryptography 46 installed. The keys are public test data. Never use for funds.
"""

from hashlib import sha256, sha512
import json
from struct import pack

from cryptography.hazmat.primitives.asymmetric import ec
from impl import shrincs
from tools.gen_test_vectors import SIGNATURES_VALID_TEST_VEC_INPUTS


def tagged(tag, message, digest=sha256):
    h = digest(tag).digest()
    return digest(h + h + message).digest()


def even_point(curve, seed):
    k = int.from_bytes(sha512(seed).digest(), "big") % curve.group_order
    p = ec.derive_private_key(k, curve).public_key().public_numbers()
    return (curve.group_order - k if p.y & 1 else k), p.x.to_bytes((curve.key_size + 7) // 8, "big")


def schnorr(curve, secret, pub, message, extra=b""):
    k, r = even_point(curve, curve.name.encode() + b"/vector/" + message + extra)
    if curve.key_size == 521:
        challenge = tagged(b"Waystone/P521/challenge", r + pub + message, sha512)
    else:
        challenge = tagged(b"BIP0340/challenge", r + pub + message)
    s = (k + int.from_bytes(challenge, "big") * secret) % curve.group_order
    s = s.to_bytes(len(pub), "big")
    if curve.key_size == 521:
        return bytes([2 * r[0] + s[0]]) + r[1:] + s[1:]
    return r + s


def frame(b):
    length = bytes([len(b)]) if len(b) < 253 else b"\xfd" + pack("<H", len(b))
    return length + b


def h(b):
    return sha256(b).digest()


def spend(key, op, mode, annex, branch):
    # One-input one-output BIP 341 SigMsg, including BIP 342 extension.
    push = frame(key) if len(key) <= 75 else b"\x4c" + frame(key)
    suffix = (b"\xac", b"\xad\x51", b"\xba")[op]
    script = (b"\x00" if op == 2 else b"") + push + b"\xab" + suffix
    return transaction(key[0], script, 2 if op == 2 else 1, mode, annex, branch)


def transaction(prefix, script, codesep, mode=0, annex=b"", branch=b""):
    leaf = tagged(b"TapLeaf", b"\xc2" + frame(script))
    root = tagged(b"TapBranch", b"".join(sorted([leaf, branch]))) if branch else leaf
    prevout = h(b"test funding tx") + pack("<I", 0)
    amount = pack("<Q", 50000)
    spk = frame(b"\x52\x20" + root)
    sequence = pack("<I", 0xfffffffd)
    out = pack("<Q", 49000) + frame(b"\x51")
    version, lock = pack("<I", 2), pack("<I", 0)
    tx = version + b"\x01" + prevout + b"\x00" + sequence + b"\x01" + out + lock
    fields = [prevout, amount, spk, sequence]
    msg = bytes([0, mode]) + version + lock
    if not mode & 128:
        msg += b"".join(map(h, fields))
    if mode & 3 in (0, 1):
        msg += h(out)
    msg += bytes([2 + bool(annex)])
    msg += b"".join(fields) if mode & 128 else pack("<I", 0)
    if annex:
        msg += h(frame(annex))
    if mode & 3 == 3:
        msg += h(out)
    msg += leaf + bytes([prefix]) + pack("<I", codesep)
    return tagged(b"TapSighash", msg), tx, amount + spk, script, b"\xc3" + branch


def vectors():
    k1 = ec.SECP256K1()
    p521 = ec.SECP521R1()
    d, x = even_point(k1, b"test k1")
    a, y = even_point(p521, b"test p521")
    sample = SIGNATURES_VALID_TEST_VEC_INPUTS[4]
    public = shrincs.shrincs_pubkey_from_seckey(sample.seckey)
    ctr = 64
    for prefix in (1, 2, 3, 5, 6, 7):
        key = bytes([prefix])
        if prefix & 4:
            key += x
        if prefix & 2:
            key += y
        if prefix & 1:
            key += public
        for op in range(3):
            mode = (0, 1, 2, 3, 129, 130, 131)[(prefix + op) % 7]
            annex = b"\x50test" if op == 1 else b""
            branch = h(b"sibling") if op == 2 else b""
            msg, tx, prevout, script, control = spend(key, op, mode, annex, branch)
            sig = schnorr(k1, d, x, msg) if prefix & 4 else b""
            alternate = b""
            if prefix & 2:
                if prefix & 1:
                    alternate = schnorr(p521, a, y, msg + sig, b"other nonce")
                sig += schnorr(p521, a, y, msg + sig)
            if prefix & 1:
                state = None if op == 2 else ctr
                ctr += 1
                component = shrincs.shrincs_sign(msg + sig, b"Waystone", sample.seckey, state, None)
                assert shrincs.shrincs_verify(msg + sig, component, b"Waystone", public)
                sig += component
            yield dict(key=key, msg=msg, sig=sig, alternate=alternate, tx=tx, prevout=prevout,
                       script=script, control=control, annex=annex, hash_type=bytes([mode]))


def script_vectors():
    curve = ec.SECP521R1()
    a, y = even_point(curve, b"test p521")
    key = b"\x02" + y
    # 2DUP CHECKSIGVERIFY CHECKSIG. Two checks cost 400. Witness
    # bytes other than the annex payload total 209 (including its length).
    script = b"\x6e\xad\xac"
    for size in (140, 141):
        annex = b"\x50" + bytes(size - 1)
        msg, tx, prevout, _, control = transaction(2, script, 0xffffffff, annex=annex)
        sig = schnorr(curve, a, y, msg) + b"\0"
        witness = [sig, key, script, control, annex]
        weight = 50 + 1 + sum(len(frame(item)) for item in witness)
        assert weight == 259 + size, weight
        yield dict(tx=tx.hex(), prevout=prevout.hex(), witness=[b.hex() for b in witness],
                   valid=weight >= 400)
    # Mixed 2-of-2. Each opcode commits to its own prefix.
    sample = SIGNATURES_VALID_TEST_VEC_INPUTS[4]
    pk = shrincs.shrincs_pubkey_from_seckey(sample.seckey)
    script = frame(key) + b"\xac" + frame(b"\x01" + pk) + b"\xba\x52\x9c"
    pmsg, tx, prevout, _, control = transaction(2, script, 0xffffffff)
    smsg = transaction(1, script, 0xffffffff)[0]
    sig = schnorr(curve, a, y, pmsg)
    pq = shrincs.shrincs_sign(smsg, b"Waystone", sample.seckey, 100, None)
    witness = [pq + b"\0", sig + b"\0", script, control]
    yield dict(tx=tx.hex(), prevout=prevout.hex(), witness=[b.hex() for b in witness], valid=True)


if __name__ == "__main__":
    import sys
    if "--script" in sys.argv:
        print(json.dumps(list(script_vectors()), indent=2))
        sys.exit()
    print(json.dumps([{k: v.hex() for k, v in row.items()} for row in vectors()], indent=2))
