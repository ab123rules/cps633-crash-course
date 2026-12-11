"""Interactive demos for the CPS633 crash course.

Every answer the page checks against is computed here, in Python, at build time:
BLP/Biba decision tables, Chinese Wall outcomes, block-cipher mode images, DES S-box
look-ups, Diffie-Hellman and RSA practice values, and the step-through walkthroughs.
build.py calls verify() and fails the build if anything is inconsistent.
"""
import random
from math import gcd

# ---------------------------------------------------------------- BLP and Biba
# Week 2: BLP levels Top Secret > Secret > Confidential > Unclassified; a level plus a
# category set is a compartment, and (L, C) dom (L', C') iff L' <= L and C' is a subset of C.
LEVELS = ["Unclassified", "Confidential", "Secret", "Top Secret"]
CATS = ["Nuclear", "Crypto", "NATO"]
# Week 2 Biba example (Windows Vista MIC): four integrity levels.
BIBA_LEVELS = ["Low", "Medium", "High", "System"]


def dom(l1, c1, l2, c2):
    """(l1, c1) dominates (l2, c2). Category sets are bit masks over CATS."""
    return l2 <= l1 and (c2 & ~c1) == 0


def blp(op, sl, sc, ol, oc):
    """Simple security property (no read up) and *-property (no write down)."""
    if op == "read":
        return dom(sl, sc, ol, oc)
    return dom(ol, oc, sl, sc)


def biba(op, sl, ol):
    """Week 2 Biba rules: s reads o iff i(s) <= i(o); s writes o iff i(o) <= i(s)."""
    if op == "read":
        return sl <= ol
    return ol <= sl


def blp_table():
    """One character per (op, sl, sc, ol, oc), in that nesting order. '1' = allowed."""
    out = []
    for op in ("read", "write"):
        for sl in range(4):
            for sc in range(8):
                for ol in range(4):
                    for oc in range(8):
                        out.append("1" if blp(op, sl, sc, ol, oc) else "0")
    return "".join(out)


def biba_table():
    return "".join("1" if biba(op, sl, ol) else "0"
                   for op in ("read", "write") for sl in range(4) for ol in range(4))


def _cats(names):
    m = 0
    for n in names:
        m |= 1 << CATS.index(n)
    return m


# (model, op, subject level, subject cats, object level, object cats)
_AC_PRACTICE = [
    ("BLP", "read", 2, [], 1, []),
    ("BLP", "read", 1, [], 3, []),
    ("BLP", "write", 2, [], 1, []),
    ("BLP", "write", 1, [], 2, []),
    ("BLP", "read", 3, ["Nuclear"], 2, ["Nuclear", "Crypto"]),
    ("BLP", "read", 2, ["Nuclear", "Crypto"], 2, ["Crypto"]),
    ("BLP", "write", 2, ["Crypto"], 3, ["Crypto", "NATO"]),
    ("BLP", "write", 2, ["Crypto", "NATO"], 3, ["Crypto"]),
    ("BLP", "read", 2, ["NATO"], 0, []),
    ("BLP", "write", 2, ["NATO"], 2, ["NATO"]),
    ("BLP", "read", 1, ["Crypto"], 1, ["Nuclear"]),
    ("BLP", "write", 0, [], 3, ["Nuclear", "Crypto", "NATO"]),
    ("Biba", "read", 2, [], 1, []),
    ("Biba", "read", 1, [], 3, []),
    ("Biba", "write", 3, [], 1, []),
    ("Biba", "write", 0, [], 2, []),
    ("Biba", "read", 2, [], 2, []),
    ("Biba", "write", 1, [], 1, []),
]


def ac_practice():
    out = []
    for model, op, sl, sc, ol, oc in _AC_PRACTICE:
        scm, ocm = _cats(sc), _cats(oc)
        ok = blp(op, sl, scm, ol, ocm) if model == "BLP" else biba(op, sl, ol)
        out.append({"model": model, "op": op, "sl": sl, "sc": scm, "ol": ol, "oc": ocm, "allowed": ok})
    return out


# ---------------------------------------------------------------- Chinese Wall
# Company datasets (CD) grouped into conflict-of-interest (COI) classes. "Public" holds sanitized data.
CW_COMPANIES = [
    ("Bank P", "Banks"), ("Bank Q", "Banks"), ("Bank R", "Banks"),
    ("Oil A", "Oil"), ("Oil B", "Oil"),
    ("Shop Y", "Retail"),
    ("Public", None),
]
CW_COI = {name: coi for name, coi in CW_COMPANIES}


def cw_read(history, cd):
    """CW-simple security: sanitized data, a CD already read, or a COI class never touched."""
    if CW_COI[cd] is None:
        return True, "sanitized"
    if cd in history:
        return True, "same-cd"
    if all(CW_COI[h] != CW_COI[cd] for h in history if CW_COI[h] is not None):
        return True, "new-coi"
    return False, "conflict"


def cw_write(history, cd):
    """CW-*-property: S may read O, and every unsanitized CD that S has read is O's own CD."""
    ok, why = cw_read(history, cd)
    if not ok:
        return False, "cannot-read"
    if CW_COI[cd] is None:
        others = [h for h in history if CW_COI[h] is not None]
        return (not others), ("leak-to-public" if others else "clean")
    others = [h for h in history if CW_COI[h] is not None and h != cd]
    if others:
        return False, "other-cd-read"
    return True, "only-this-cd"


def cw_run(requests):
    """Apply (op, cd) requests in order. An allowed read or write adds the CD to the history."""
    history, results = [], []
    for op, cd in requests:
        ok, why = (cw_read if op == "read" else cw_write)(history, cd)
        results.append({"op": op, "cd": cd, "allowed": ok, "why": why})
        if ok and cd not in history:
            history.append(cd)
    return results, history


# Practice: the history is given; predict the outcome of the final request.
_CW_PRACTICE = [
    (["Bank P"], ("read", "Bank Q")),
    (["Bank P"], ("read", "Oil A")),
    (["Bank P", "Oil A"], ("read", "Bank P")),
    (["Bank P", "Oil A"], ("read", "Oil B")),
    (["Oil A"], ("read", "Public")),
    (["Oil A"], ("write", "Oil A")),
    (["Oil A", "Shop Y"], ("write", "Shop Y")),
    (["Bank Q"], ("write", "Public")),
    ([], ("read", "Bank R")),
    (["Bank R", "Shop Y"], ("read", "Bank P")),
]


def cw_practice():
    out = []
    for hist, (op, cd) in _CW_PRACTICE:
        reqs = [("read", h) for h in hist] + [(op, cd)]
        res, _ = cw_run(reqs)
        assert all(r["allowed"] for r in res[:-1]), ("practice history must be reachable", hist)
        out.append({"history": hist, "op": op, "cd": cd, "allowed": res[-1]["allowed"], "why": res[-1]["why"]})
    return out


def cw_selftest(n=60, seed=633):
    """Random request sequences with their Python outcomes; the browser check replays them in JS."""
    rnd = random.Random(seed)
    names = [c for c, _ in CW_COMPANIES]
    out = []
    for _ in range(n):
        reqs = [(rnd.choice(["read", "read", "write"]), rnd.choice(names)) for _ in range(rnd.randint(1, 6))]
        res, _ = cw_run(reqs)
        out.append({"reqs": reqs, "allowed": [r["allowed"] for r in res]})
    return out


# ---------------------------------------------------------------- block cipher modes
# A toy block cipher on 8-bit blocks: a keyed permutation of 0..255. Each block holds four
# 2-bit pixels, so an image row of 16 pixels is 4 blocks.
PIC = [
    "0000000000000000",
    "0000011111100000",
    "0001111111111000",
    "0011112112111100",
    "0011111111111100",
    "0011211111121100",
    "0001121111211000",
    "0000112222110000",
    "0000011111100000",
    "0000000000000000",
    "0333333003333330",
    "0000000000000000",
]
MODE_KEY = 6330
MODE_IV = 0b10110010
MODE_NONCE = 0x5A


def toy_cipher(key=MODE_KEY):
    perm = list(range(256))
    random.Random(key).shuffle(perm)
    inv = [0] * 256
    for i, v in enumerate(perm):
        inv[v] = i
    return perm, inv


def pic_blocks():
    blocks = []
    for row in PIC:
        for k in range(0, 16, 4):
            px = [int(ch) for ch in row[k:k + 4]]
            blocks.append((px[0] << 6) | (px[1] << 4) | (px[2] << 2) | px[3])
    return blocks


def encrypt_modes(blocks, key=MODE_KEY):
    E, _ = toy_cipher(key)
    ecb = [E[p] for p in blocks]
    cbc, prev = [], MODE_IV
    for p in blocks:
        prev = E[p ^ prev]
        cbc.append(prev)
    ctr = [p ^ E[(MODE_NONCE + i) % 256] for i, p in enumerate(blocks)]
    return {"ECB": ecb, "CBC": cbc, "CTR": ctr}


def decrypt_modes(ct, key=MODE_KEY):
    E, D = toy_cipher(key)
    out = {"ECB": [D[c] for c in ct["ECB"]]}
    cbc, prev = [], MODE_IV
    for c in ct["CBC"]:
        cbc.append(D[c] ^ prev)
        prev = c
    out["CBC"] = cbc
    out["CTR"] = [c ^ E[(MODE_NONCE + i) % 256] for i, c in enumerate(ct["CTR"])]
    return out


CORRUPT_BLOCK = 21     # the block whose ciphertext gets one bit flipped
CORRUPT_BIT = 0b00000100


def corrupted(ct):
    bad = {m: list(v) for m, v in ct.items()}
    for m in bad:
        bad[m][CORRUPT_BLOCK] ^= CORRUPT_BIT
    return bad


def affected(plain, dec):
    return [i for i, (a, b) in enumerate(zip(plain, dec)) if a != b]


def modes_demo():
    plain = pic_blocks()
    ct = encrypt_modes(plain)
    dec = decrypt_modes(ct)
    bad = decrypt_modes(corrupted(ct))
    return {
        "width": 16, "plain": plain, "ct": ct,
        "corrupt_block": CORRUPT_BLOCK,
        "bad": {m: bad[m] for m in bad},
        "affected": {m: affected(plain, bad[m]) for m in bad},
        "distinct_plain": len(set(plain)),
        "distinct": {m: len(set(v)) for m, v in ct.items()},
        "ok_roundtrip": all(dec[m] == plain for m in dec),
    }


MODES_PRACTICE = [
    ("In ECB, the background blocks of the picture are all the same plaintext. What do their ciphertext blocks look like?",
     ["All the same as each other", "All different from each other", "Random noise with no pattern", "Identical to the plaintext"], "ecb_same"),
    ("One bit of ciphertext block 21 is flipped in transit. In CBC, how many decrypted blocks come out wrong?",
     ["1", "2", "All blocks after 21", "None"], "cbc_affected"),
    ("Same flipped bit, but the sender used CTR. How many decrypted blocks come out wrong?",
     ["1 (only the flipped bit's block)", "2", "All blocks after 21", "None"], "ctr_affected"),
    ("Same flipped bit in ECB. How many decrypted blocks come out wrong?",
     ["1", "2", "All blocks after 21", "None"], "ecb_affected"),
]


def modes_practice(md):
    out = []
    for q, opts, key in MODES_PRACTICE:
        if key == "ecb_same":
            bg = [i for i, p in enumerate(md["plain"]) if p == 0]
            assert len({md["ct"]["ECB"][i] for i in bg}) == 1
            assert len({md["ct"]["CBC"][i] for i in bg}) > 1
            ans = 0
        else:
            n = len(md["affected"][key.split("_")[0].upper()])
            ans = {1: 0, 2: 1}[n]
        out.append({"q": q, "options": opts, "answer": ans, "why": MODES_WHY[key]})
    return out


MODES_WHY = {
    "ecb_same": "ECB encrypts each block on its own with the same key, so equal plaintext blocks give equal ciphertext blocks. That is why the picture's outline survives.",
    "cbc_affected": "In CBC, P_i = D(C_i) XOR C_(i-1). A damaged C_i garbles block i and flips the same bit in block i+1; block i+2 is fine again.",
    "ctr_affected": "In CTR, P_i = C_i XOR E(counter_i). A flipped ciphertext bit flips exactly that plaintext bit and nothing else.",
    "ecb_affected": "ECB blocks are independent, so only the damaged block decrypts wrongly.",
}


# ---------------------------------------------------------------- DES S-box S1 (Week 3-4 slide)
S1 = [
    [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
    [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
    [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
    [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
]


def sbox(bits6):
    row = int(bits6[0] + bits6[5], 2)
    col = int(bits6[1:5], 2)
    return row, col, S1[row][col]


SBOX_PRACTICE = ["101111", "011011", "000000", "110010", "100101"]


def sbox_practice():
    out = []
    for b in SBOX_PRACTICE:
        r, c, v = sbox(b)
        out.append({"b": b, "row": r, "col": c, "out": v, "bits": format(v, "04b")})
    return out


# ---------------------------------------------------------------- Diffie-Hellman and RSA practice
DH_TASKS = [(23, 5, 6, 15), (11, 2, 3, 4), (13, 6, 5, 2), (17, 3, 4, 7)]


def dh_task(p, g, a, b):
    A, B = pow(g, a, p), pow(g, b, p)
    k1, k2 = pow(B, a, p), pow(A, b, p)
    assert k1 == k2
    return {"p": p, "g": g, "a": a, "b": b, "A": A, "B": B, "K": k1}


# (p, q, e, m): the first is the Week 5-6 slide example.
RSA_TASKS = [(11, 3, 3, 7), (5, 11, 3, 2), (3, 11, 7, 5), (7, 11, 7, 3)]


def rsa_task(p, q, e, m):
    n, phi = p * q, (p - 1) * (q - 1)
    assert gcd(e, phi) == 1, (p, q, e)
    d = pow(e, -1, phi)
    c = pow(m, e, n)
    assert pow(c, d, n) == m
    return {"p": p, "q": q, "e": e, "m": m, "n": n, "phi": phi, "d": d, "c": c}


def modpow_selftest():
    rnd = random.Random(9)
    return [[b, e, m, pow(b, e, m)] for b, e, m in
            ((rnd.randint(2, 999), rnd.randint(1, 99), rnd.randint(2, 999)) for _ in range(40))]


# ---------------------------------------------------------------- hash / MAC / signature sorter
SORTER = [
    ("A download page lists a SHA-256 value next to the file. You recompute it after downloading and it matches.", "Hash",
     "A keyless hash detects that the file changed by accident or on the way, but anyone who can change the page can change the value too. Integrity only, no authentication."),
    ("Two branch servers share a secret key. Each message carries F(K, m), and the receiver recomputes it.", "MAC",
     "A MAC is a keyed function of the message. A match shows the message is unchanged and came from someone holding K."),
    ("A contract carries the sender's private-key transformation of its hash. Anyone with the sender's public key can check it.", "Signature",
     "Only the private-key holder could have produced it, and anyone can verify it with the public key. That gives integrity, authentication and non-repudiation."),
    ("Later, the sender claims in court she never sent the message. The receiver needs proof a judge can check.", "Signature",
     "Non-repudiation needs something only the sender could produce. With a MAC the receiver holds the same key and could have made the tag."),
    ("The receiver appends a shared secret S, computes H(m || S), and compares it with the value that came with m.", "MAC",
     "Hashing the message together with a shared secret (Week 5-6 slide) works as a MAC: no encryption, but only holders of S can make the value."),
    ("An antivirus tool stores the checksum of each system file and recomputes it at every scan to spot changes.", "Hash",
     "A stored checksum (message digest) detects modification. It says nothing about who made a change, so it is integrity only."),
    ("A software vendor signs its installer so users' machines can confirm the code really came from that vendor.", "Signature",
     "Signed code (Week 9): a digital signature checked with PKI. Note that it proves origin, not that the code is safe."),
    ("A web form's hidden price field comes back with a tag computed under a key only the server knows, so edits are caught.", "MAC",
     "Only the server holds the key, so only it can make a valid tag. A plain hash could be recomputed by the user after editing the price."),
    ("Password files store H(password) so the system never keeps the password itself.", "Hash",
     "A one-way hash: easy to compute, infeasible to reverse. No key is involved."),
    ("A CA binds Bob's name to his public key so strangers can trust that key.", "Signature",
     "A certificate is the CA's digital signature over the identity and public key (Week 5-6)."),
]


# ---------------------------------------------------------------- walkthroughs (step-through players)
def _w(lines, title, call):
    return {"title": title, "call": call, "lines": lines, "steps": []}


def dh_walk(p=23, g=5, a=6, b=15):
    w = _w([
        "Alice and Bob agree in public on a prime p and a base g",
        "Alice picks a secret a",
        "Bob picks a secret b",
        "Alice computes A = g^a mod p and sends it",
        "Bob computes B = g^b mod p and sends it",
        "Alice computes K = B^a mod p",
        "Bob computes K = A^b mod p",
        "Both now hold the same K; Eve only saw p, g, A, B",
    ], "Diffie-Hellman key exchange", f"p = {p}, g = {g}, a = {a}, b = {b}")
    A, B = pow(g, a, p), pow(g, b, p)
    KA, KB = pow(B, a, p), pow(A, b, p)
    assert KA == KB
    alice, bob, pub = [], [], []

    def snap(l, say):
        w["steps"].append({"l": l, "say": say, "frames": [["Alice knows", list(alice)], ["Bob knows", list(bob)], ["Public: Eve sees this", list(pub)]]})

    pub += [["p", str(p)], ["g", str(g)]]
    alice += [["p", str(p)], ["g", str(g)]]
    bob += [["p", str(p)], ["g", str(g)]]
    snap(1, f"The prime p = {p} and base g = {g} are public. Anyone, including an eavesdropper, can know them.")
    alice.append(["a", f"{a} (secret)"])
    snap(2, f"Alice chooses a = {a} and never sends it.")
    bob.append(["b", f"{b} (secret)"])
    snap(3, f"Bob chooses b = {b} and never sends it.")
    alice.append(["A", str(A)])
    pub.append(["A", str(A)])
    bob.append(["A", str(A)])
    snap(4, f"Alice works out A = {g}^{a} mod {p} = {g ** a} mod {p} = {A} and sends A in the clear.")
    bob.append(["B", str(B)])
    pub.append(["B", str(B)])
    alice.append(["B", str(B)])
    snap(5, f"Bob works out B = {g}^{b} mod {p} = {B} and sends B in the clear.")
    alice.append(["K", str(KA)])
    snap(6, f"Alice raises what she received to her secret: K = {B}^{a} mod {p} = {KA}.")
    bob.append(["K", str(KB)])
    snap(7, f"Bob does the same with his secret: K = {A}^{b} mod {p} = {KB}. Same number, because (g^b)^a = (g^a)^b.")
    snap(8, f"Both hold K = {KA}. Eve has p, g, A and B but would need a or b, which means solving a discrete logarithm. "
            "DH alone does not say who is on the other end, so a man in the middle can run one exchange with each side. "
            "IKE in IPsec fixes this by exchanging identities and certificates after the DH step.")
    w["result"] = f"shared key K = {KA}"
    w["check"] = {"A": A, "B": B, "K": KA}
    return w


def toy_hash(msg, n):
    """A deliberately weak, readable stand-in for a real hash: sum of character codes mod n."""
    return sum(ord(ch) for ch in msg) % n


def rsa_sign_walk(p=5, q=11, e=3, msg="PAY BOB 20", forged="PAY BOB 90"):
    n, phi = p * q, (p - 1) * (q - 1)
    d = pow(e, -1, phi)
    w = _w([
        "Alice builds her key pair: n = p*q, phi(n) = (p-1)(q-1)",
        "She picks e with gcd(e, phi) = 1 and computes d with e*d = 1 mod phi",
        "Public key (n, e) goes to everyone; private key d stays with Alice",
        "Alice hashes the message: h = H(m)",
        "Alice signs the hash with her PRIVATE key: s = h^d mod n",
        "She sends m together with s",
        "Bob hashes what he received: h' = H(m)",
        "Bob applies Alice's PUBLIC key: v = s^e mod n",
        "Bob compares v with h': equal means valid",
    ], "RSA digital signature: sign and verify", f"p = {p}, q = {q}, e = {e}, m = \"{msg}\"")
    h = toy_hash(msg, n)
    s = pow(h, d, n)
    v = pow(s, e, n)
    hf = toy_hash(forged, n)
    assert v == h and hf != h
    alice, bob, pub = [], [], []

    def snap(l, say):
        w["steps"].append({"l": l, "say": say, "frames": [["Alice (signer)", list(alice)], ["Bob (verifier)", list(bob)], ["Public", list(pub)]]})

    alice += [["p", str(p)], ["q", str(q)], ["n", str(n)], ["phi(n)", str(phi)]]
    snap(1, f"n = {p} x {q} = {n} and phi(n) = {p - 1} x {q - 1} = {phi}. p, q and phi stay private.")
    alice += [["e", str(e)], ["d", f"{d} (private)"]]
    snap(2, f"e = {e} shares no factor with {phi}. d = {d}, because {e} x {d} = {e * d} = {e * d // phi} x {phi} + 1.")
    pub += [["n", str(n)], ["e", str(e)]]
    bob += [["n", str(n)], ["e", str(e)]]
    snap(3, f"Alice's public key is (n, e) = ({n}, {e}). Bob has a copy, ideally from a certificate.")
    alice += [["m", f"\"{msg}\""], ["h = H(m)", str(h)]]
    snap(4, f"The signature is over the hash, not the whole message (Week 5-6: Sg(S, H(m))). Toy hash: sum of character codes mod {n} = {h}.")
    alice.append(["s = h^d mod n", str(s)])
    snap(5, f"s = {h}^{d} mod {n} = {s}. Only the holder of d can produce this value.")
    pub += [["m", f"\"{msg}\""], ["s", str(s)]]
    bob += [["m", f"\"{msg}\""], ["s", str(s)]]
    snap(6, "Signing does not hide the message. For confidentiality Alice would also encrypt with Bob's public key.")
    bob.append(["h' = H(m)", str(h)])
    snap(7, f"Bob runs the same hash on the message he got: h' = {h}.")
    bob.append(["v = s^e mod n", str(v)])
    snap(8, f"v = {s}^{e} mod {n} = {v}. The public key undoes the private-key step.")
    bob.append(["result", "valid" if v == h else "invalid"])
    snap(9, f"v = {v} equals h' = {h}: the message is unchanged (integrity), it came from Alice (authentication), "
            f"and she cannot deny it (non-repudiation). Had Eve changed the text to \"{forged}\", Bob's hash would be {hf}, not {v}, and the check would fail.")
    w["result"] = f"signature {s} verifies"
    w["check"] = {"n": n, "phi": phi, "d": d, "h": h, "s": s, "v": v, "hf": hf}
    return w


def rsa_enc_walk(p=11, q=3, e=3, m=7):
    t = rsa_task(p, q, e, m)
    w = _w([
        "Choose primes p and q",
        "n = p*q and phi(n) = (p-1)(q-1)",
        "Choose e with 1 < e < phi(n) and gcd(e, phi(n)) = 1",
        "Find d with e*d = 1 (mod phi(n))",
        "Encrypt with the public key: C = M^e mod n",
        "Decrypt with the private key: M = C^d mod n",
    ], "RSA encryption (the Week 5-6 slide example)", f"p = {p}, q = {q}, e = {e}, M = {m}")
    keys = []

    def snap(l, say):
        w["steps"].append({"l": l, "say": say, "frames": [["Values so far", list(keys)]]})

    keys += [["p", str(p)], ["q", str(q)]]
    snap(1, f"The slide picks p = {p} and q = {q}. Real keys use primes hundreds of digits long.")
    keys += [["n", str(t["n"])], ["phi(n)", str(t["phi"])]]
    snap(2, f"n = {p} x {q} = {t['n']}; phi(n) = {p - 1} x {q - 1} = {t['phi']}.")
    keys.append(["e", str(e)])
    snap(3, f"e = {e}: gcd({e}, {t['phi']}) = 1, so e is allowed.")
    keys.append(["d", str(t["d"])])
    snap(4, f"d = {t['d']}, because {e} x {t['d']} = {e * t['d']} = 1 (mod {t['phi']}). Public key (n, e) = ({t['n']}, {e}); private key (n, d) = ({t['n']}, {t['d']}).")
    keys += [["M", str(m)], ["C", str(t["c"])]]
    snap(5, f"C = {m}^{e} mod {t['n']} = {m ** e} mod {t['n']} = {t['c']}.")
    keys.append(["decrypted M", str(pow(t["c"], t["d"], t["n"]))])
    snap(6, f"M = {t['c']}^{t['d']} mod {t['n']} = {t['c'] ** t['d']:,} mod {t['n']} = {m}. The original message comes back.")
    w["result"] = f"C = {t['c']}, decrypts to {m}"
    w["check"] = t
    return w


def walkthroughs():
    return {"dh": dh_walk(), "rsa_sign": rsa_sign_walk(), "rsa_enc": rsa_enc_walk()}


# ---------------------------------------------------------------- export + verification
def export():
    md = modes_demo()
    return {
        "levels": LEVELS, "cats": CATS, "bibaLevels": BIBA_LEVELS,
        "blpTable": blp_table(), "bibaTable": biba_table(),
        "acPractice": ac_practice(),
        "cwCompanies": CW_COMPANIES, "cwPractice": cw_practice(), "cwSelftest": cw_selftest(),
        "modes": md, "modesPractice": modes_practice(md),
        "s1": S1, "sboxPractice": sbox_practice(),
        "dhTasks": [dh_task(*t) for t in DH_TASKS],
        "rsaTasks": [rsa_task(*t) for t in RSA_TASKS],
        "modpowSelftest": modpow_selftest(),
        "sorter": [{"text": t, "answer": a, "why": y} for t, a, y in SORTER],
        "walks": walkthroughs(),
    }


def verify():
    """Return a list of problems; an empty list means every demo answer checks out."""
    bad = []
    # BLP sanity: the slide's examples.
    if not blp("read", 3, 0, 0, 0) or blp("read", 1, 0, 2, 0):
        bad.append("BLP read rule broken (no read up)")
    if not blp("write", 1, 0, 2, 0) or blp("write", 2, 0, 1, 0):
        bad.append("BLP write rule broken (no write down)")
    if blp("read", 3, _cats(["Nuclear"]), 2, _cats(["Nuclear", "Crypto"])):
        bad.append("BLP categories ignored")
    if not biba("read", 1, 3) or biba("read", 3, 1) or not biba("write", 3, 1) or biba("write", 0, 2):
        bad.append("Biba rules broken")
    t = blp_table()
    if len(t) != 2 * 4 * 8 * 4 * 8:
        bad.append("BLP table size")
    for x in ac_practice():
        idx = ((((0 if x["op"] == "read" else 1) * 4 + x["sl"]) * 8 + x["sc"]) * 4 + x["ol"]) * 8 + x["oc"]
        if x["model"] == "BLP" and (t[idx] == "1") != x["allowed"]:
            bad.append(f"BLP table disagrees with practice item {x}")
    ac = ac_practice()
    if not (any(x["allowed"] for x in ac) and any(not x["allowed"] for x in ac)):
        bad.append("AC practice is one-sided")
    # Chinese Wall: slide scenario. Read Oil A, read Shop Y, then writing Shop Y must be denied.
    res, _ = cw_run([("read", "Oil A"), ("read", "Shop Y"), ("write", "Shop Y")])
    if [r["allowed"] for r in res] != [True, True, False]:
        bad.append("Chinese Wall *-property does not block the slide's Oil A -> Shop Y leak")
    res, _ = cw_run([("read", "Bank P"), ("read", "Bank Q")])
    if res[1]["allowed"]:
        bad.append("Chinese Wall allows two banks")
    cp = cw_practice()
    if not (any(x["allowed"] for x in cp) and any(not x["allowed"] for x in cp)):
        bad.append("CW practice is one-sided")
    # Modes.
    md = modes_demo()
    if not md["ok_roundtrip"]:
        bad.append("mode decryption does not round-trip")
    if md["distinct"]["ECB"] != md["distinct_plain"]:
        bad.append("ECB should have exactly as many distinct blocks as the plaintext")
    if md["distinct"]["CBC"] <= md["distinct_plain"] or md["distinct"]["CTR"] <= md["distinct_plain"]:
        bad.append("CBC/CTR do not hide repeats")
    if len(md["affected"]["ECB"]) != 1 or len(md["affected"]["CBC"]) != 2 or len(md["affected"]["CTR"]) != 1:
        bad.append(f"error propagation not as the slides say: {md['affected']}")
    if md["affected"]["CBC"] != [CORRUPT_BLOCK, CORRUPT_BLOCK + 1]:
        bad.append("CBC error should hit block i and i+1")
    for q in modes_practice(md):
        if not 0 <= q["answer"] < len(q["options"]):
            bad.append("modes practice answer out of range")
    # S-box: the slide's worked example.
    if sbox("101111") != (3, 7, 7):
        bad.append("S1 lookup does not match the slide (101111 -> row 3, col 7, 7)")
    # DH / RSA.
    if dh_task(23, 5, 6, 15)["K"] != 2:
        bad.append("DH textbook example should give K = 2")
    s = rsa_task(11, 3, 3, 7)
    if (s["n"], s["phi"], s["d"], s["c"]) != (33, 20, 7, 13):
        bad.append("RSA slide example should give n=33, phi=20, d=7, C=13")
    ck = rsa_sign_walk()["check"]
    if ck["h"] in (0, 1) or ck["s"] == ck["h"] or ck["v"] != ck["h"] or ck["hf"] == ck["h"]:
        bad.append(f"RSA signature walkthrough is degenerate: {ck}")
    for x in [rsa_task(*t) for t in RSA_TASKS]:
        if x["d"] == x["e"] or (x["e"] * x["d"]) % x["phi"] != 1 or pow(x["c"], x["d"], x["n"]) != x["m"]:
            bad.append(f"RSA task bad: {x}")
    for x in [dh_task(*t) for t in DH_TASKS]:
        if pow(x["B"], x["a"], x["p"]) != pow(x["A"], x["b"], x["p"]):
            bad.append(f"DH task bad: {x}")
    # Sorter.
    for text, ans, why in SORTER:
        if ans not in ("Hash", "MAC", "Signature"):
            bad.append("sorter answer " + ans)
    # Walkthroughs.
    for k, w in walkthroughs().items():
        if not w["steps"]:
            bad.append("empty walkthrough " + k)
        for st in w["steps"]:
            if not 1 <= st["l"] <= len(w["lines"]):
                bad.append(f"walkthrough {k} step points at line {st['l']}")
    return bad


if __name__ == "__main__":
    print(verify() or "demos OK")
    md = modes_demo()
    print(md["affected"], md["distinct"], md["distinct_plain"])
