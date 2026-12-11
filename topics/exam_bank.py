"""Exam-level questions: close twins of questions from past CPS633 finals (same concept, format and
difficulty, new wording and numbers), plus a few more of each kind. Answers follow the lecture
slides; anything the slides don't cover says "Beyond the slides" in its explanation.

Numeric questions are generated here from their parameters, so the answer is computed, not typed.
"""
import math

from topics import Q

BEYOND = "Beyond the slides (from past finals; general knowledge): "


def X(q, options, why, code=None):
    return Q(q, options, why, code=code, exam=True)


def TF(statement, truth, why):
    return Q(statement, ["*True", "False"] if truth else ["True", "*False"], why, exam=True, tf=True)


# ---------------------------------------------------------------- computed questions
def _numeric(q, right, wrong, why):
    opts = ["*" + str(right)] + [str(w) for w in wrong]
    assert len({o.lstrip("*") for o in opts}) == len(opts), (q, opts)
    return X(q, opts, why)


def dh_q(p, g, a, b):
    A, B = pow(g, a, p), pow(g, b, p)
    k = pow(B, a, p)
    assert k == pow(A, b, p)
    wrong = sorted({(A * B) % p, pow(g, a * b % p, p) if pow(g, a * b % p, p) != k else (k + 1) % p, (A + B) % p} - {k})[:3]
    while len(wrong) < 3:
        wrong.append((wrong[-1] + 7) % p if wrong else (k + 3) % p)
    return _numeric(
        f"Diffie-Hellman with public p = {p} and g = {g}. Alice's secret is {a} and Bob's is {b}. What shared session key do they both compute?",
        k, wrong[:3],
        f"Alice sends A = {g}^{a} mod {p} = {A}; Bob sends B = {g}^{b} mod {p} = {B}. Alice computes {B}^{a} mod {p} = {k}, Bob computes {A}^{b} mod {p} = {k}.")


def dh_pub_q(p, g, a, b):
    A, B = pow(g, a, p), pow(g, b, p)
    opts = [f"*A = {A}, B = {B}", f"A = {B}, B = {A}", f"A = {pow(a, g, p)}, B = {pow(b, g, p)}", f"A = {g * a % p}, B = {g * b % p}"]
    assert len(set(opts)) == 4
    return X(f"Diffie-Hellman with p = {p}, g = {g}, Alice's private key {a}, Bob's private key {b}. What public values A and B do they send?",
             opts, f"A = g^a mod p = {g}^{a} mod {p} = {A}; B = g^b mod p = {g}^{b} mod {p} = {B}. The private keys never leave their owners.")


def rsa_q(p, q, e, m):
    n = p * q
    c = pow(m, e, n)
    wrong = [pow(m, e, (p - 1) * (q - 1)), (m * e) % n, pow(e, m, n)]
    wrong = [w if w != c else w + 1 for w in wrong]
    return _numeric(f"RSA with p = {p}, q = {q}, e = {e}. What is the ciphertext C for the message M = {m}?", c, wrong,
                    f"n = {p} x {q} = {n}. C = M^e mod n = {m}^{e} mod {n} = {m ** e} mod {n} = {c}. (phi(n) is only needed for d.)")


def bday_q(bits, k):
    n = 2 ** bits
    p = 1 - math.exp(-k * (k - 1) / (2 * n))
    right = math.floor(p * 100) / 100
    t = lambda v: math.floor(min(v, 0.99) * 100) / 100
    wrong = [t(k * (k - 1) / (2 * n)), t(1 - math.exp(-k * (k - 1) / n)), t(k * k / n)]
    wrong = [w if abs(w - right) > 1e-9 else round(w + 0.11, 2) for w in wrong]
    return _numeric(
        f"A cryptographic checksum produces {bits}-bit hashes. Using the approximation P = 1 - e^(-k(k-1)/(2n)), what is the probability of at least one collision after hashing k = {k} random messages? Truncate to two decimals.",
        f"{right:.2f}", [f"{w:.2f}" for w in wrong],
        BEYOND + f"n = 2^{bits} = {n}. k(k-1)/(2n) = {k * (k - 1)}/{2 * n} = {k * (k - 1) / (2 * n):.4f}. P = 1 - e^(-{k * (k - 1) / (2 * n):.4f}) = {p:.4f}, so {right:.2f}. This is the birthday paradox: collisions come far sooner than 2^{bits} messages.")


def merkle_q(c, K):
    h = [x % K for x in c]
    h12, h34 = (h[0] + h[1]) % K, (h[2] + h[3]) % K
    top = (h12 + h34) % K
    wrong = [sum(c) % K + (1 if sum(c) % K == top else 0), (h12 * h34) % K if (h12 * h34) % K != top else (top + 2) % K, sum(h) if sum(h) != top else top + K]
    return _numeric(
        f"Merkle's tree authentication with N = 4 certificates C[1..4] = {c}. Leaf hashes are h[i,i] = C[i] mod {K}; each parent is the sum of its two children mod {K} (h[1,2] = (h[1,1] + h[2,2]) mod {K}). What is the root h[1,4]?",
        top, wrong,
        BEYOND + f"Leaves: {h}. h[1,2] = ({h[0]} + {h[1]}) mod {K} = {h12}; h[3,4] = ({h[2]} + {h[3]}) mod {K} = {h34}; h[1,4] = ({h12} + {h34}) mod {K} = {top}.")


def lcg_q(a, b, n, x0, steps=3):
    xs = [x0]
    for _ in range(steps):
        xs.append((a * xs[-1] + b) % n)
    wrong = [xs[1], xs[2], (a * xs[2]) % n]
    wrong = [w if w != xs[-1] else w + 1 for w in wrong]
    return _numeric(
        f"A linear congruential generator computes x[k+1] = (a x[k] + b) mod n with a = {a}, b = {b}, n = {n} and x[0] = {x0}. What is x[{steps}]?",
        xs[-1], wrong,
        BEYOND + f"x[1] = ({a}*{xs[0]} + {b}) mod {n} = {xs[1]}; x[2] = ({a}*{xs[1]} + {b}) mod {n} = {xs[2]}; x[3] = ({a}*{xs[2]} + {b}) mod {n} = {xs[3]}. LCGs are predictable, so they are not cryptographically secure.")


def _ec_add(P, R, a, m):
    if P is None:
        return R
    if R is None:
        return P
    if P[0] == R[0] and (P[1] + R[1]) % m == 0:
        return None
    if P == R:
        lam = (3 * P[0] ** 2 + a) * pow(2 * P[1], -1, m) % m
    else:
        lam = (R[1] - P[1]) * pow(R[0] - P[0], -1, m) % m
    x = (lam * lam - P[0] - R[0]) % m
    return (x, (lam * (P[0] - x) - P[1]) % m)


def ecc_q(a, b, m, G, k):
    mult, R = [], None
    while True:
        R = _ec_add(R, G, a, m)
        if R is None:
            break
        mult.append(R)
    order = len(mult) + 1
    Q_ = mult[k % order - 1]
    listing = ", ".join(f"P{i + 1} = {pt}" for i, pt in enumerate(mult))
    wrong = [mult[(k % order)], mult[(k - 1) % order - 1] if (k - 1) % order else mult[0], G]
    wrong = [w for w in wrong if w != Q_][:3]
    i = 1
    while len(wrong) < 3:
        if mult[-i] != Q_ and mult[-i] not in wrong:
            wrong.append(mult[-i])
        i += 1
    return X(f"Elliptic curve y^2 = x^3 + {a}x + {b} mod {m}. Starting from P = {G}, the multiples are {listing}, then the point at infinity. If the private key is k = {k}, what is the public key Q = kP?",
             ["*Q = " + str(Q_)] + ["Q = " + str(w) for w in wrong],
             BEYOND + f"The group generated by P has {order} elements (including infinity), so kP = ({k} mod {order})P = {k % order}P = {Q_}. Finding k from Q is the elliptic-curve discrete log problem.")


def bb84_q(photons, bases):
    bit = {"-": 1, "|": 0, "<": 1, ">": 0}
    key = [bit[p] for p, b in zip(photons, bases) if ("R" if p in "-|" else "H") == b]
    wrong_all = [bit[p] for p in photons][: len(key)]
    wrong_bad = [bit[p] for p, b in zip(photons, bases) if ("R" if p in "-|" else "H") != b]
    wrong_flip = [1 - x for x in key]
    fmt = lambda v: ", ".join(map(str, v))
    opts = ["*" + fmt(key), fmt(wrong_all), fmt(wrong_bad), fmt(wrong_flip)]
    assert len(set(o.lstrip("*") for o in opts)) == 4
    return X("BB84 quantum key distribution. Rectilinear basis R: '-' = 1, '|' = 0. Hadamard basis H: '<' = 1, '>' = 0. "
             f"Alice sends {fmt(photons)}. Bob measures in bases {fmt(bases)}. With no eavesdropper and perfect detection, what is the shared key?",
             opts, BEYOND + "Keep only the positions where Bob's basis matches the basis Alice used (R for '-' and '|', H for '<' and '>'), and read Alice's bit there. The other positions are discarded after the bases are compared publicly.")


def yaksha_q(p, q, d1, d2):
    phi = (p - 1) * (q - 1)
    d = d1 * d2 % phi
    e = pow(d, -1, phi)
    opts = [f"*d = {d}, e = {e}", f"d = {d1 + d2}, e = {pow(d1 + d2, -1, phi) if math.gcd(d1 + d2, phi) == 1 else e + 2}",
            f"d = {d}, e = {pow(d, -1, p * q) if math.gcd(d, p * q) == 1 else e + 4}", f"d = {d1 * d2}, e = {phi - e}"]
    assert len(set(o.lstrip("*") for o in opts)) == 4
    return X(f"In the Yaksha system Alice's RSA private key is split into two components held by Alice and by the Yaksha server: d_A1 = {d1}, d_A2 = {d2}, with p = {p} and q = {q}. What are Alice's full private exponent d and public exponent e?",
             opts, BEYOND + f"phi(n) = ({p}-1)({q}-1) = {phi}. d = d_A1 x d_A2 mod phi = {d1} x {d2} mod {phi} = {d}. e is the inverse of d mod phi: {d} x {e} = 1 (mod {phi}). Neither party alone holds d.")


# ---------------------------------------------------------------- per-topic banks
BANK = {
"basics": [
    X("Which of the following is NOT a threat to the integrity of stored data?",
      ["*Digitally signing every outgoing message", "A virus that rewrites spreadsheet cells", "An insider with excessive write permissions", "An attacker who alters records in transit"],
      "Signing protects integrity; the others can modify data without authorization."),
    X("Which of the following is NOT a threat to data confidentiality?",
      ["*Strong encryption of the stored files", "A phone call that tricks staff into reading out data", "Access controls that let every user read HR files", "An intruder who sniffs the office network"],
      "Encryption is a control for confidentiality. Social engineering, weak access control and sniffing all cause disclosure."),
    X("Security threats are often grouped into three broad classes. Which item is NOT one of them?",
      ["*Ransomware and other malicious programs", "Disclosure of information to unauthorized parties", "Unauthorized access to (and use of) a system", "Denial of service: blocking legitimate access"],
      "Beyond the slides' wording: the three classes are disclosure, unauthorized access, and denial of service. Malware is a means of carrying out these threats, not a class of its own."),
    X("A hospital gives each clerk access only to the patient fields needed for billing and nothing else. Which principle is this?",
      ["*Least privilege", "Separation of duties", "Job rotation", "Mandatory vacation"],
      "Least privilege: each subject gets the minimum access needed to do its job. Separation of duties splits a task among people."),
    X("A teacher copies two pages of a textbook into lecture notes for criticism and teaching. Which copyright concept permits this?",
      ["*Fair use", "Reverse engineering", "Encryption research", "Personal privacy"],
      BEYOND + "fair use allows limited copying, quoting and distribution for purposes such as teaching, criticism and research."),
    X("The board of a company asks you, the new security manager, to make sure risk is eliminated. What is the correct response?",
      ["*Risk can be reduced to an acceptable level, but it cannot be eliminated", "Risk can be eliminated if the budget is large enough", "A quantitative risk assessment will eliminate the risk", "A thorough enough risk analysis removes all risk"],
      "Week 1: it is impossible to overcome all harms. Risk management weighs threats against the cost of controls."),
    X("What term describes the rights and obligations of people and organizations over the collection, use, retention and disclosure of personal information?",
      ["*Privacy", "Secrecy", "Availability", "Reliability"],
      "Week 1 lists privacy as a separate concern: control over personal information."),
    X("Which situation is NOT a violation of integrity?",
      ["*A squatter registers a company's domain name and refuses to release it", "A student changes a grade in the registrar's database", "Malware modifies a bank transfer amount in transit", "An attacker replays an old, valid funds-transfer order"],
      "Denying a company the use of a name is a problem of availability (and possibly law), not unauthorized modification. The others alter or fabricate data."),
    X("The goal of protecting confidentiality is to:",
      ["*Prevent unauthorized disclosure of sensitive information", "Prevent unauthorized modification of information", "Keep systems running when they are attacked", "Make sure users cannot deny their actions"],
      "Confidentiality: only authorized parties see the asset. Modification is integrity; uptime is availability; non-denial is non-repudiation."),
    X("In authentication, presenting information that corroborates the binding between an entity and its claimed identifier is called the:",
      ["*Verification step", "Identification step", "Registration step", "Authorization step"],
      BEYOND + "identification presents the identifier (user name); verification presents the evidence (password, token) that proves the binding."),
    X("Encryption and VPNs are controls that mainly protect which of the following?",
      ["*Data", "Firewalls", "Proxy servers", "Physical connection points"],
      "Both protect the data itself, at rest or in transit, not the network devices."),
    X("A login system asks for a user name and then a fingerprint. Which statement is correct?",
      ["*The user name is identification and the fingerprint is authentication", "The user name is authentication and the fingerprint is identification", "Both are authorization, since they lead to access", "Both are identification, since neither is secret"],
      "Identification claims an identity; authentication proves the claim."),
    X("Which of the following is NOT a threat to availability?",
      ["*Encrypting backups with a strong key held by the owner", "A flood of bogus connection requests to a web server", "A backhoe cutting the building's fibre line", "Ransomware that encrypts the only copy of the files"],
      "Encrypting your own backups (with your key) doesn't deny access. The others interrupt service or make data unusable."),
],
"access": [
    X("The main purpose of access control is to:",
      ["*Limit the actions a legitimate user can perform on the system's resources", "Grant full access to every user who logs in correctly, with no further checks", "Stop all outsiders, with no effect on authorized users", "Protect computers from viral infections"],
      "Access control decides what an authenticated subject may do to each object (Week 2)."),
    TF("A security mechanism is a statement of what is, and what is not, allowed.", False,
       "Week 2: that is a security POLICY. A mechanism is a method, tool or procedure that enforces a policy."),
    TF("A security policy is enforced by mechanisms, which can be technical or procedural.", True,
       "Week 2: policy says what is allowed; mechanisms (technical or procedural) enforce it."),
    TF("A military security policy is concerned mainly with integrity.", False,
       "Week 2: military (governmental) policies focus mainly on confidentiality; commercial policies focus mainly on integrity."),
    TF("A commercial security policy is concerned mainly with integrity.", True,
       "Week 2: commercial policies mainly protect integrity (correct transactions), as in Clark-Wilson."),
    X("BLP with levels Top Secret > Secret > Confidential > Unclassified. Subject Mia has clearance (Secret, {oak, pine, elm}). An object is classified (Secret, {oak, pine, elm, ash}). Under mandatory access control alone, what may Mia do?",
      ["*Write only: the object dominates her, so she can't read it", "Read only: she is at the same level as the object, so reading can't leak", "Read and write, since the levels are equal", "Nothing: equal levels block both read and write"],
      "Read needs Mia to dominate the object: {oak, pine, elm, ash} is not a subset of her categories, so no read. Write (*-property) needs the object to dominate Mia: same level and her categories are a subset, so write is allowed."),
    X("BLP: subject (Top Secret, {red, blue}) and object (Secret, {red}). Which accesses does mandatory access control allow?",
      ["*Read only", "Write only", "Read and write", "Neither read nor write"],
      "The subject dominates the object (higher level, superset of categories), so it may read. Writing would be a write down, which the *-property forbids."),
    X("BLP: subject (Confidential, {x}) and object (Top Secret, {y}). What is allowed?",
      ["*Neither read nor write", "Read only", "Write only", "Read and write"],
      "Neither dominates the other: {y} is not a subset of {x} and {x} is not a subset of {y}. With incomparable labels, BLP allows no read and no write."),
    X("An investment firm uses the Chinese Wall model with two conflict-of-interest classes, Banks {B1, B2, B3} and Energy {E1, E2}. Every company's unsanitized data must be read by some analyst. What is the minimum number of analysts, and how many are enough to read all sanitized data?",
      ["*Minimum 3 analysts for unsanitized data; 1 analyst for all sanitized data", "Minimum 2 analysts (one per COI class); sanitized data needs one analyst per company", "Minimum 5 analysts (one per company); 1 for sanitized data", "Minimum 3 analysts; sanitized data needs 2 analysts"],
      "An analyst can read at most one company per COI class, so the 3 banks need at least 3 analysts (each can also take one energy company). Sanitized data is open to everyone, so 1 analyst suffices."),
    X("A system enforces BLP the way Trusted Solaris does. What write restriction applies to ordinary processes?",
      ["*Writing is allowed only at the subject's own level", "Writing is allowed at any level at or above the subject's", "Writing is allowed at any level at or below the subject's", "Writing is never restricted, only reading"],
      BEYOND + "strict BLP allows write up, but implementations such as Trusted Solaris restrict writes to the same level, partly for integrity: users must not write into higher-level system logs."),
    X("A system enforces Bell-LaPadula. A virus is planted in a program at system high (the level that dominates all others). How far can it spread?",
      ["*Only among system-high objects: no lower subject may read or run it", "Throughout the system, since system high dominates every other level and may write down", "Only to system-low objects, by writing down", "Nowhere, because BLP blocks all execution of programs"],
      BEYOND + "no read up means lower processes cannot read or execute the infected program, and no write down stops system-high code infecting lower files. It stays at system high."),
    X("A system enforces Bell-LaPadula. A virus is placed at system low. How can it spread?",
      ["*Everywhere: every level may read and run system-low code", "Nowhere: system low is isolated from all other levels", "Only to system-high objects, because BLP allows writing up but no other flow", "Only to objects at system low, never higher"],
      BEYOND + "BLP protects confidentiality, not integrity. Higher-level subjects can read (and run) system-low programs, so an infection can travel up."),
    X("A system enforces Biba strict integrity (as in LOCUS). A virus is placed at system low. Ignoring any 'run untrusted' command, what happens?",
      ["*It stays at system low: no higher subject may read it, and it can't write up", "It spreads upward, because higher-integrity processes are allowed to read system-low files", "It spreads everywhere, because Biba only restricts writing", "It spreads only to the highest integrity level"],
      "Biba read rule: s reads o only if i(s) <= i(o), so no process above system low may read it; write rule stops it writing up. Contained."),
    X("A system enforces Biba. A virus is placed at system high. How far can it spread?",
      ["*To every level, because Biba allows writing down", "Nowhere: Biba forbids system-high subjects from writing at all", "Only within system high", "Only to subjects that read up"],
      BEYOND + "Biba lets higher-integrity subjects write down, so infected system-high code can write into every lower level. Biba protects the top from the bottom, not the reverse."),
    TF("Under Biba (Week 2 slides), a process at integrity level I may execute another process only if that process's integrity level is at most I.", True,
       "Week 2: s1 can execute s2 if and only if i(s2) <= i(s1)."),
    X("A company uses the Chinese Wall model. A macro virus is placed in a company dataset. Can it spread?",
      ["*Yes, through sanitized data that everyone reads and analysts who may write to other datasets", "No: the wall stops every flow between company datasets", "No: the CW-*-property blocks every write, so a virus can never leave the dataset it started in", "Only inside the conflict-of-interest class where it started"],
      BEYOND + "sanitized objects are readable by all subjects, and analysts who satisfy the CW-*-property can write into datasets they read. Chinese Wall controls conflicts of interest, not integrity."),
    TF("A leak of a right occurs when a command adds a generic right r to a cell of the access matrix that did not contain r before.", True,
       "Beyond the slides (Harrison-Ruzzo-Ullman, Bishop): leaking a right means it is entered where it was absent. A state is safe for r if r can never leak."),
    X("In an access matrix system with a copy flag c, process p wants to give process q the read right r over file f. Which condition must the grant command check?",
      ["*r in A[p,f] and c in A[p,f]", "r in A[q,f] and c in A[q,f]", "r in A[p,f] only, the copy flag is not needed", "c in A[q,f] only"],
      BEYOND + "p can pass on only a right it holds (r in A[p,f]) and is allowed to copy (c in A[p,f]). Checking q's cell instead makes the command pointless."),
],
"symmetric": [
    X("Cryptosystems are generically classified by:",
      ["*All of these: operations used, number of keys, and how the plaintext is processed", "Only the number of keys used", "Only the type of operations (substitution or transposition)", "Only whether the plaintext is processed as blocks or as a stream, since the other choices follow from it"],
      "Week 3-4: classification uses the operations used (substitution, transposition), the number of keys (symmetric or asymmetric) and the way plaintext is processed (block or stream)."),
    X("Studying a cryptosystem in order to break it is called:",
      ["*Cryptanalysis", "Cryptography", "Encryption", "Steganography"],
      "Week 3-4: cryptology = cryptography (making ciphers) + cryptanalysis (breaking them)."),
    X("Why are simple ciphers such as XOR with a short repeating key easy to break?",
      ["*The letter and word frequencies of the plaintext still show through", "Their public keys can be looked up by anyone, so the key is not secret", "They are broken by brute force, trying every possible key of 56 bits or fewer", "Binary operations are easy for processors to reverse"],
      "Simple substitutions and short repeating keys preserve frequency patterns that cryptanalysts exploit."),
    X("Cryptographers disguise a message mainly by using which basic techniques?",
      ["*Both substitution and transposition", "Substitution only", "Transposition only", "Neither: only compression"],
      "Week 3-4: substitution replaces symbols, transposition (permutation) rearranges them. Product ciphers combine both."),
    X("Which statement is FALSE?",
      ["*Transposition replaces each letter with a different letter", "Decryption recovers the plaintext from the ciphertext", "Encryption is a technique for scrambling a message", "Substitution replaces letters of the message with other letters or symbols"],
      "Transposition rearranges the letters; it does not replace them. That is substitution."),
    X("When used correctly, which cryptosystem is the only one known to be unbreakable?",
      ["*One-time pad", "AES-256", "Triple DES", "Vigenere"],
      "Week 3-4: a truly random key as long as the message, used once, gives perfect secrecy."),
    X("What are the two general approaches to attacking a symmetric cipher?",
      ["*Brute force and cryptanalysis", "Phishing and spoofing", "Replay and reflection", "Hashing and salting"],
      "Week 3-4: try every key (brute force) or exploit the algorithm and plaintext characteristics (cryptanalysis)."),
    TF("Saying a cipher achieves confusion means that a change in the plaintext is spread over many parts of the ciphertext.", False,
       "That describes diffusion. Confusion hides the relationship between the key (and plaintext) and the ciphertext (Week 3-4, Shannon)."),
    TF("Diffusion means that a small change in the plaintext affects many parts of the ciphertext, so the attacker needs much of the ciphertext.", True,
       "Week 3-4: diffusion spreads the plaintext's information over the ciphertext."),
    TF("Triple DES with two keys is more secure than double DES.", True,
       "Double DES falls to meet-in-the-middle at about 2^57 work; 2-key 3DES (EDE with K1, K2, K1) resists that attack."),
    TF("AES can be used in Cipher Block Chaining (CBC) mode.", True, "Modes of operation work with any block cipher, AES included."),
    TF("AES supports keys of 128, 192 and 256 bits.", True, "Week 3-4: AES has a 128-bit block and 128/192/256-bit keys."),
    TF("AES uses the same round key in every round.", False, "AES expands the key into a different round key for each round."),
    TF("AES processes its 128-bit block as a one-dimensional array of bits.", False,
       "Beyond the slides' detail: AES works on a 4 x 4 matrix of bytes called the state."),
    TF("AES must be run in Encrypt-Decrypt-Encrypt (EDE) mode because its key is too short.", False,
       "EDE is how Triple DES extends DES's short 56-bit key. AES's keys are long enough on their own."),
    X("A block cipher E is used in ECB mode: c_i = E_K(p_i). Which of the following is NOT a property of ECB?",
      ["*A corrupted ciphertext block garbles every plaintext block after it", "Identical plaintext blocks give identical ciphertext blocks", "Blocks can be encrypted and decrypted in parallel", "Reordering ciphertext blocks reorders the decrypted plaintext blocks the same way"],
      "ECB blocks are independent, so a damaged block affects only itself. The other three are ECB properties."),
    TF("A Caesar cipher is a Vigenere cipher whose key has length 1.", True,
       "Vigenere shifts each letter by the matching key letter; with a one-letter key every shift is the same, which is Caesar."),
    X("What is the minimum number of keys needed for secure two-way communication between two parties with symmetric encryption?",
      ["*One", "Two", "Three", "Four"],
      "One shared secret key works in both directions. (Separate keys per direction are better practice, but not required.)"),
    X("Two parties use the same symmetric key for both directions of a channel. Which attack does this make possible that separate per-direction keys would prevent?",
      ["*A reflection attack, sending a party's own message back to it", "A hash collision attack on the message digests the two sides exchange", "Passive eavesdropping on the ciphertext", "A denial of service by flooding the channel"],
      BEYOND + "with one key for both directions, a message from A can be reflected back to A and accepted as if it came from B. Eavesdropping is possible either way."),
    lcg_q(5, 17, 101, 60),
    lcg_q(3, 11, 89, 40),
    X("An attacker can flip chosen bits of a WEP ciphertext and so change the decrypted message. What is the best defence against this kind of active attack?",
      ["*Protect the ciphertext with a MAC under a separate key", "Use a longer stream-cipher key", "Add a checksum such as CRC-32 to the plaintext before encrypting it", "Change the IV for every packet"],
      BEYOND + "WEP's CRC is linear, so bit flips can be patched. Only a keyed MAC lets the receiver detect modification."),
],
"hashmac": [
    X("Which property must a cryptographic hash function provide?",
      ["*It is hard to find an input that hashes to a given value", "A one-to-one mapping between inputs and outputs", "An easy way to recover the input from the output", "Key revocation when the key is compromised"],
      "Preimage (one-way) resistance. A hash can't be one-to-one, since inputs are longer than outputs, and it has no key."),
    X("A cryptographic hash function takes a block of data of any size and returns:",
      ["*A bit string of fixed size", "A bit string the same size as the input", "A bit string whose size depends on the key", "Either fixed or variable size, depending on the data"],
      "Weeks 5-6: a hash produces a fixed-length value whatever the message length."),
    X("Which of these can a network protocol use to create a message digest?",
      ["*Both SHA-1 and MD5", "RSA only", "DES only", "SHA-1 only"],
      "SHA-1 and MD5 are hash functions. RSA and DES are ciphers."),
    X("MACs and digital signatures both authenticate a message's content. How do they differ?",
      ["*A MAC is verified with the same secret key that made it; a signature is verified with the signer's public key", "A MAC is verified from the message alone; a signature needs the signer's private key", "A MAC is verified with the signer's public key; a signature needs the shared secret", "Both are verified from the message alone, with no key at all"],
      "MAC: shared secret key, so both sides could have made it. Signature: anyone checks it with the public key, and only the private-key holder could have made it."),
    TF("A plain hash function such as SHA-1 cannot be used directly as a MAC, because it does not take a secret key.", True,
       "Anyone can recompute H(m). A MAC needs a key, for example HMAC or H(m || S)."),
    TF("Digital signatures use symmetric cryptography to provide integrity and authentication.", False,
       "Signatures use public-key cryptography: sign with the private key, verify with the public key."),
    bday_q(7, 10),
    bday_q(6, 8),
    merkle_q([9, 30, 77, 200], 13),
    merkle_q([14, 40, 63, 101], 11),
    X("Thousands of people want to check the integrity of a public report Alice publishes. What is the most efficient way for her to let them do so?",
      ["*Hash the report, sign the hash with her private key, and attach it", "Encrypt the report separately with each reader's public key", "Compute a MAC with a different secret key for every reader", "Encrypt the whole report with her private key"],
      "One signature on the hash serves every reader, who verifies with Alice's public key. Per-reader MACs or encryptions don't scale."),
    X("A software vendor wants downloaders to detect tampering even if an attacker controls the mirror site. What should it publish?",
      ["*A signature on the file's hash, made with the vendor's private key", "An MD5 hash of the file on the same mirror page", "The file encrypted with a password printed on the page", "A CRC-32 checksum of the file"],
      "An attacker controlling the mirror can replace both a file and a plain hash. He can't forge the vendor's signature."),
],
"pubkey": [
    X("Cryptographic keys are used to do all of the following EXCEPT:",
      ["*Maintain the privacy of the receiver's identity", "Keep message contents private", "Authenticate the sender of a message", "Test the integrity of a message"],
      "Keys give confidentiality, authentication and integrity checks. Hiding who the receiver is (anonymity) is not something encryption keys do by themselves."),
    X("Which goal can NOT be achieved with a secret-key (symmetric) cryptosystem alone?",
      ["*Non-repudiation", "Confidentiality", "Integrity", "Authentication between the two parties"],
      "Both parties share the key, so either could have produced a message. Non-repudiation needs a private key only one party holds."),
    X("If an efficient algorithm for factoring large integers were found, which scheme would no longer be secure?",
      ["*RSA", "Diffie-Hellman", "AES", "SHA-256"],
      "RSA rests on factoring. Diffie-Hellman rests on discrete logarithms; AES and SHA aren't based on factoring."),
    X("If an efficient algorithm for discrete logarithms were found, which scheme would break first?",
      ["*Diffie-Hellman", "RSA", "AES", "One-time pad"],
      "Diffie-Hellman's security rests on the discrete logarithm problem (Weeks 5-6)."),
    rsa_q(17, 29, 5, 3),
    rsa_q(13, 29, 5, 4),
    rsa_q(11, 23, 3, 7),
    dh_q(97, 5, 23, 41),
    dh_q(71, 7, 10, 15),
    dh_pub_q(83, 2, 11, 7),
    X("Alice has (PU_A, PR_A); Bob has (PU_B, PR_B). Following the Weeks 5-6 slides, Alice signs and then encrypts M for authentication and confidentiality. What does Bob compute to recover M from C?",
      ["*M = D(PU_A, D(PR_B, C))", "M = D(PR_A, D(PU_B, C))", "M = D(PR_B, D(PU_A, C))", "M = D(PU_B, D(PR_A, C))"],
      "Alice sends C = E(PU_B, E(PR_A, M)). Bob removes the outer layer with his private key, then checks the inner layer with Alice's public key."),
    X("S signs ciphertext C (made with R's public key) by computing Sg = D(C, K_PRIV-S) and sends C and Sg. Which check does R perform to verify the signature?",
      ["*E(Sg, K_PUB-S) = C", "D(Sg, K_PRIV-R) = C", "E(C, K_PUB-R) = Sg", "D(C, K_PUB-S) = Sg"],
      "Weeks 5-6: applying S's public key undoes S's private-key operation; if the result equals C, the signature is valid. Then R decrypts C with K_PRIV-R."),
    X("S sends a session key as C = E(k_PUB-R, E(k_PRIV-S, K)). Which expression does R use to recover K?",
      ["*K = D(k_PUB-S, D(k_PRIV-R, C))", "K = D(k_PRIV-S, D(k_PUB-R, C))", "K = D(k_PRIV-R, D(k_PUB-S, C))", "K = D(k_PUB-R, D(k_PRIV-S, C))"],
      "R peels the outer layer with its private key, then the inner layer with S's public key (solution 3 in Weeks 5-6)."),
    TF("Anyone may revoke someone else's digital certificate.", False, "Only the issuing CA revokes a certificate, by publishing it in its revocation list."),
    TF("Public-key algorithms usually run much faster than symmetric-key algorithms.", False, "Weeks 5-6: PKE is about 10,000 times slower; that is why it is used mainly to exchange symmetric keys."),
    X("In a PKI, which component captures and authenticates a user's identity before the certificate is issued?",
      ["*Registration authority", "Certificate authority's revocation list", "Validation authority", "Directory server"],
      "The RA is the interface between user and CA; it checks identity and submits the request."),
    TF("An RSA key of 1024 bits gives about the same security as a 256-bit elliptic-curve key.", False,
       BEYOND + "a 1024-bit RSA key compares with roughly a 160-bit ECC key; 256-bit ECC compares with about 3072-bit RSA."),
    X("Which attack exploits the mathematical properties of RSA by getting chosen ciphertexts decrypted?",
      ["*Chosen-ciphertext attack", "Meet-in-the-middle attack", "Birthday attack", "Dictionary attack"],
      BEYOND + "RSA is multiplicative, so an attacker can disguise a target ciphertext, have it decrypted, and undo the disguise."),
    X("Which attack measures how long modular exponentiation takes to learn an RSA private key, and works against any implementation that does not run in fixed time?",
      ["*Timing attack", "Chosen-plaintext attack", "Brute-force attack", "Replay attack"],
      BEYOND + "the decryption time leaks the bits of d; constant-time code or blinding defends against it."),
    TF("A key escrow system lets an authorized third party recover a cryptographic key.", True,
       BEYOND + "escrow agents hold key components so that authorized parties (e.g. law enforcement with a warrant) can recover the key."),
    TF("In typical ransomware, each victim file is encrypted directly with the attacker's RSA public key.", False,
       BEYOND + "files are encrypted with a fast symmetric key, and that key is encrypted with the attacker's public key (hybrid encryption)."),
    TF("Under a CA's authentication policy, a Class 1 certificate requires the applicant's name and address to be checked in person.", False,
       BEYOND + "Class 1 only confirms an email address online. Stronger classes add database checks (Class 2) and in-person or investigative checks (Class 3)."),
    TF("Under a CA's authentication policy, a Class 2 certificate requires the applicant's identity to be checked through an investigative service.", False,
       BEYOND + "Class 2 checks name and address against databases online. Investigative or in-person checks belong to Class 3."),
    TF("In identity-based cryptography, a private key can be computed by anyone from the publicly known identifier alone.", False,
       BEYOND + "the public key comes from the identity, but the private key is issued by a trusted key generator that holds a master secret."),
    ecc_q(1, 1, 5, (0, 1), 40),
    ecc_q(2, 2, 7, (0, 3), 30),
    TF("In the Signal protocol, the key pairs used to derive the master secret rely on the (elliptic-curve) discrete logarithm problem.", True,
       BEYOND + "Signal's X3DH uses elliptic-curve Diffie-Hellman (Curve25519), whose security rests on the ECDLP."),
    yaksha_q(101, 113, 3, 17),
    bb84_q(["-", "<", "|", ">", "-", "<", "|", "-", ">", "<", "|", "-"], ["R", "R", "R", "H", "H", "H", "R", "R", "H", "R", "H", "R"]),
    bb84_q(["<", "|", "-", ">", "<", "-", "|", ">", "-", "<"], ["H", "H", "R", "H", "R", "R", "R", "H", "H", "H"]),
    X("A KDC has given Alice and Bob a new session key K_S. To check that Alice is really present now, what should Bob send, and what should Alice reply?",
      ["*Bob sends E(K_S, N) for a fresh nonce N; Alice replies E(K_S, N - 1)", "Bob sends N in the clear; Alice replies with N encrypted under her password", "Bob sends E(K_S, N); Alice replies E(K_S, N) unchanged", "Bob resends the KDC's ticket; Alice replies with the same ticket"],
      BEYOND + "(Needham-Schroeder) a transformed nonce proves Alice holds K_S and is answering now. Echoing N unchanged could be a replay."),
    X("Alice sends {r}_k to Bob, Bob returns {r+1}_k, and Alice accepts if the answer is r+1. Does this authenticate Bob?",
      ["*No: an attacker can reflect or replay protocol messages without knowing k", "Yes: only someone with k can compute r+1", "Yes, provided r is at least 64 bits long", "No: Alice should send r in the clear instead"],
      BEYOND + "an attacker can open a parallel session or reuse old messages to get {r+1}_k made for him, so Alice can't be sure she talked to Bob."),
    X("Alice logs into Kerberos at an untrusted workstation and gets a ticket-granting ticket. Later an intruder dumps the workstation's memory. What can the intruder most likely do?",
      ["*Use the TGT to impersonate Alice until it expires, without learning her password", "Learn Alice's password from the TGT", "Nothing: tickets are never kept in memory", "Impersonate Alice forever, as tickets never expire"],
      BEYOND + "the TGT and session key sit in memory, so they can be stolen and used. The password itself is discarded after login, and tickets have limited lifetimes."),
],
"program": [
    X("Which statement about buffer overflow attacks is NOT true?",
      ["*Building an overflow exploit needs no programming knowledge", "Susceptibility to buffer overflow comes from software flaws", "An overflow can load malicious code into memory and run it", "Careful programs truncate or reject any input longer than the buffer"],
      "Crafting an overflow needs good knowledge of the target's code and memory layout. The other statements are true (Week 7)."),
    X("The spread of viruses is reduced by all of the following EXCEPT:",
      ["*Obeying an emailed 'security alert' that claims to be from a vendor", "Running an up-to-date virus scanner", "Not opening attachments you are unsure of", "Testing new software on an isolated machine before installing it widely"],
      "Emailed 'alerts' are a classic hoax and social-engineering route. The others are on the Week 7 list of good practices."),
    X("Which statement about worms is true?",
      ["*It replicates itself and spreads across networks on its own, exploiting vulnerabilities", "It activates only when a user opens the host program it is attached to, like a virus", "A worm hides in the boot sector and never spreads over networks", "A worm is the same as a logic bomb"],
      "Week 7: a worm runs independently and propagates complete copies of itself over the network."),
    X("Code inserted into a program that does nothing until a set condition occurs, and then performs an unauthorized act, is a:",
      ["*Logic bomb", "Trapdoor", "Worm", "Rabbit"],
      "Week 7: a logic bomb triggers on a condition (a time bomb on a time)."),
    X("A virus has been isolated on one infected machine. Which step is LEAST likely to be necessary to remove it?",
      ["*Reformat the machine and restore from backup", "Disconnect (isolate) the infected machine", "Run an up-to-date antivirus scan", "Look up and follow the antivirus vendor's removal instructions"],
      BEYOND + "most known viruses can be removed by isolation, scanning and following removal instructions; a full reformat is a last resort."),
    X("Which is the most widespread danger to a computer connected to the internet?",
      ["*Viruses and worms", "Session hijacking", "Password guessing", "Physical theft"],
      BEYOND + "malicious code is the most common threat, spreading by email, downloads and network vulnerabilities."),
    TF("The Zmist virus can infect files with either an encrypted or an unencrypted copy of itself.", True,
       BEYOND + "Zmist is a metamorphic virus that integrates itself into host code and may or may not encrypt its body."),
    TF("A TSR (terminate-and-stay-resident) virus stays on disk and can run only while the machine boots.", False,
       "Week 7: TSR programs stay in memory after they finish, so a TSR virus keeps running and can infect files while the system is in use."),
    X("Which statement is NOT true?",
      ["*The best defence against IP spoofing is a decryption algorithm", "The best defence against session hijacking is encrypting the session", "Patching promptly is a key defence against buffer overflows", "User education is the best defence against virus hoaxes"],
      "Spoofing is countered by authentication and filtering of forged addresses, not by decryption."),
    TF("Malware running in a compromised operating system can capture a password typed into a browser, even though the browser sends it over TLS.", True,
       "TLS only protects data on the network. The OS sees keystrokes and the browser's memory before encryption."),
    X("You suspect a browser extension is secretly sending cookies to a site, but you trust the operating system. How can you check what the browser actually sends?",
      ["*Capture the traffic with a sniffer such as Wireshark", "Look at the network log in the browser's own developer tools", "Ask the extension to list what it sends", "Clear the cookies and reload the page"],
      BEYOND + "the browser (and its tools) may be compromised, but a sniffer running in the trusted OS sees the real traffic. With HTTPS you'd need the session keys to read it."),
    X("A macro virus is hidden in a spreadsheet template on a shared drive. Which hiding place from Week 7 is this?",
      ["*An application program with macros (a document virus)", "The boot sector", "A memory-resident TSR program loaded when the spreadsheet opens", "The system's file directory"],
      "Week 7: document viruses in macros are currently the most common kind."),
],
"os": [
    X("Users: Amir (uid 1100), Bea (uid 2200), Cyd (uid 3300). Cyd owns the program tool and has set its set-UID bit. Amir runs tool, which creates a new file log. What are the process's real and effective UIDs, and who owns log?",
      ["*Real UID 1100, effective UID 3300; Cyd owns log", "Real UID 3300, effective UID 1100; Amir owns log", "Real and effective UID 1100; Amir owns log", "Real and effective UID 3300; Cyd owns log"],
      BEYOND + "set-UID runs the program with the file owner's effective UID (Cyd's), while the real UID stays that of the user who ran it (Amir). New files get the effective UID as owner."),
    X("A set-UID program owned by root has a buffer overflow. Why is this especially dangerous?",
      ["*Injected code runs with root's effective privileges, whoever started it", "The program's owner changes to the attacker", "The real UID becomes root permanently for the whole system", "Set-UID programs cannot be patched"],
      BEYOND + "set-UID raises the effective UID to the owner's. Week 7 calls this kind of escalation a privilege escalation."),
    X("Cyd's file secret has mode rw------- (owner Cyd). Cyd's set-UID program reader opens secret. Amir (not Cyd) runs reader. Is the open allowed?",
      ["*Yes: the permission check uses the effective UID, which is Cyd's", "No: the check uses the real UID, which is Amir's", "Only if Amir is in Cyd's group", "Only if secret also has its set-UID bit on"],
      BEYOND + "the kernel checks file access against the effective UID, so the program can do anything Cyd can. That is why set-UID programs must be written very carefully."),
    TF("After a set-UID program exits, the user's shell keeps running with the program owner's effective UID.", False,
       BEYOND + "the raised effective UID belongs only to the process running the set-UID program; the shell keeps the user's own IDs."),
    TF("If a file's set-UID bit is on, the program runs with the privileges of the file's owner rather than those of the user who runs it.", True,
       BEYOND + "that is the purpose of set-UID; Unix file permissions are covered in Week 2."),
],
"network": [
    TF("Link encryption is transparent (invisible) to users, their applications and their operating systems.", True,
       "Week 9: link encryption happens at the lowest layers, so users don't see it. End-to-end encryption is visible to the user."),
    X("Compared with end-to-end encryption, link encryption is:",
      ["*Less secure: messages are plaintext inside every intermediate host", "More secure, because the routing headers are encrypted as well as the data", "Equally secure, since both use the same ciphers", "More secure, because it is invisible to users"],
      "Week 9: link encryption exposes the message inside each host along the path; e2e keeps it encrypted to the destination application."),
    X("Alice and Bob are the only trusted parties on a network and confidentiality is their main goal. Which encryption, at which OSI layer, should they use?",
      ["*End-to-end encryption at the application layer", "Link encryption at the physical layer", "Link encryption at the network layer", "End-to-end encryption at the data link layer, between the two network cards"],
      "Intermediate hosts aren't trusted, so the message must stay encrypted until it reaches Bob's application (Week 9)."),
    X("A set of computers linked over a relatively insecure network that uses encryption and special protocols to give security is a:",
      ["*Virtual private network", "Stateful inspection firewall", "Proxy server", "Network switch"],
      "Week 9: a VPN gives a private-network feel over a public network through encryption."),
    X("An IDS approach that defines rules or attack patterns to decide whether behaviour is an intruder's is called:",
      ["*Signature detection", "Anomaly detection", "Threshold detection", "Profile-based detection"],
      "Week 9: signature-based IDSs match known attack patterns."),
    X("An IDS approach that collects data on legitimate users' behaviour over time and flags deviations is called:",
      ["*Anomaly detection", "Signature detection", "Misuse detection", "Rule-based detection"],
      "Week 9: anomaly-based (heuristic) IDSs model normal behaviour. Misuse detection models known bad behaviour."),
    X("Which is NOT a threat precursor in Week 9?",
      ["*Spoofing", "Port scanning", "OS and application fingerprinting", "Social engineering"],
      "Precursors gather information before an attack. Spoofing is itself an attack (masquerading, hijacking, MITM)."),
    X("IPsec provides security at which layer of the OSI model?",
      ["*Network layer", "Transport layer", "Session layer", "Application layer"],
      "Week 9: IPsec works at the IP (network) layer and protects everything above it."),
    TF("Simple packet-filtering firewalls are stateless: each packet is judged on its own, without memory of earlier packets.", True,
       "Week 9: packet filters look only at addresses and ports of each packet. Keeping state across packets is what application proxies (and stateful firewalls) add."),
    TF("SSL/TLS records carry an explicit sequence-number field in their header.", False,
       BEYOND + "the sequence number is implicit: each side counts records and includes the count in the MAC computation, so replay or reordering breaks the MAC."),
    TF("During the TLS handshake, messages sent before the MAC keys are computed are not protected by a MAC.", True,
       "The keys come from the master secret, which exists only after the key exchange. That is why the Finished messages later check a hash of the whole handshake."),
    TF("In SSL, a hash of all the handshake messages is exchanged at the end so that an attacker can't silently delete algorithms from the client's list.", True,
       BEYOND + "the Finished messages cover every handshake message, so a downgrade by tampering with the cipher list is detected."),
    TF("In SSL, under normal operation, the server computes the pre-master secret and sends it to the client.", False,
       "Week 9: the client generates the pre-master secret and sends it encrypted under the server's public key."),
    X("Which statement about firewalls is NOT true?",
      ["*They can reliably block viruses hidden inside permitted traffic", "They screen traffic between the protected network and outside", "Packet filters decide using IP addresses and port numbers", "They should themselves be immune to penetration, running on a minimal trusted system"],
      "Firewalls see headers (or, for proxies, application traffic), but can't catch every virus inside allowed traffic, such as encrypted email attachments."),
    X("Which part of a corporate network faces the internet in order to serve information to the public?",
      ["*The DMZ (demilitarized zone)", "The internal LAN", "The VPN concentrator", "The intranet"],
      BEYOND + "the DMZ sits between the outer and inner firewalls and holds public servers such as the web server."),
    TF("A company's public web server should never be placed in the DMZ.", False,
       BEYOND + "the DMZ is exactly where public-facing servers (web, mail, DNS) go, so a compromise doesn't expose the internal network."),
    X("A travelling salesperson's laptop L uses IPsec with both ESP and AH in transport mode to reach server S at headquarters (ESP applied first, then AH). How many SAs are needed for this direction, and what is the packet layout?",
      ["*2 SAs: IP header (L, S), AH header, ESP header, TCP segment, ESP trailer, ESP MAC", "1 SA: IP header (L, S), AH header, ESP header, TCP segment, ESP trailer, ESP MAC", "2 SAs: AH header, IP header (L, S), ESP header, TCP segment, ESP trailer, ESP MAC", "2 SAs: IP header (L, S), ESP header, ESP header, TCP segment, ESP trailers, ESP MACs"],
      BEYOND + "each protocol (AH, ESP) needs its own SA, and an SA is one-way (Week 9). In transport mode the original IP header stays in front; AH, applied last, sits right after it."),
    X("Host H1 talks to H2 with an ESP tunnel-mode SA, and routers R1 and R2 also run an ESP tunnel-mode SA between them. Between R1 and R2, what is the packet layout (from H1 to H2), and how many encryptions has the data had?",
      ["*IP(R1,R2), ESP2, IP(H1,H2), ESP1, IP(H1,H2), TCP, ESP trailer 1, ESP MAC 1, ESP trailer 2, ESP MAC 2; 2 encryptions", "IP(H1,H2), ESP1, TCP, ESP trailer 1, ESP MAC 1; 1 encryption", "IP(R1,R2), ESP2, ESP1, IP(H1,H2), TCP, ESP trailer 2, ESP MAC 2, ESP trailer 1, ESP MAC 1; 2 encryptions", "IP(R1,R2), IP(H1,H2), ESP1, ESP2, TCP, ESP trailers, ESP MACs; 1 encryption"],
      BEYOND + "each tunnel-mode ESP wraps the whole packet it receives and adds a new outer IP header. The host tunnel is inside the router tunnel, so the data is encrypted twice."),
    TF("In IPsec, a new security association must be set up for every packet in a stream sent from host A to host B.", False,
       "Week 9: an SA covers a one-way channel for its lifespan; all packets of the stream use it, selected by the SPI."),
    TF("With ESP in transport mode, the ESP header is covered by ESP's authentication.", True,
       BEYOND + "ESP authentication covers the ESP header, payload and ESP trailer (not the outer IP header)."),
    TF("AH authenticates every field of the original IP header, including those that change in transit.", False,
       BEYOND + "mutable fields such as TTL and the header checksum are set to zero for the AH computation."),
    TF("AH in IPsec provides source authentication and data integrity, but not confidentiality.", True,
       "Week 9: AH is authentication only; ESP adds encryption."),
    TF("In a reflector-based DDoS attack, the zombies spoof the SOURCE address of their requests to be the victim's, so the reflectors' replies flood the victim.", True,
       BEYOND + "the requests go to innocent reflectors (destination); the forged source makes the replies go to the victim. Week 9 covers zombies and DDoS."),
    X("A sender uses PGP with three anonymous remailers A, B and C, in that order, to reach receiver R. Public keys are E_A, E_B, E_C and E_R. What does the sender give to remailer A?",
      ["*E_A(B, E_B(C, E_C(R, E_R(msg))))", "E_R(E_C(E_B(E_A(msg))))", "E_S(A, E_A(B, E_B(R, msg)))", "E_A(msg), with B, C and R in the clear"],
      BEYOND + "each layer, opened with one remailer's private key, reveals only the next hop and an inner layer it can't read. The message itself is encrypted for R."),
    X("In SET, the customer's dual signature links the order information (OI) and payment information (PI). How is it made?",
      ["*Sign H(H(PI) || H(OI)) with the customer's private key", "Sign H(PI || OI) with the merchant's private key", "Encrypt PI and OI with the bank's public key", "Sign H(OI) and H(PI) separately with two different keys"],
      BEYOND + "the hashes of PI and OI are concatenated and hashed again, then signed. The merchant sees OI and H(PI), the bank sees PI and H(OI), and both can check the link."),
    X("In SET over an established TLS session, the customer sends a purchase request (E1), the merchant replies (E2), and the customer sends the order (E3). Which description is correct?",
      ["*E1: goods; E2: order, transaction ID, prices, merchant certificate; E3: order, payment info under a symmetric key, digital envelope for the bank, dual signature", "E1: card number; E2: order and prices; E3: order and payment info in the clear", "E1: goods; E2: prices; E3: payment info with a digital envelope for the merchant only", "E1: certificate; E2: dual signature; E3: goods list"],
      BEYOND + "the payment info is encrypted with a one-time symmetric key, and that key goes in a digital envelope under the payment gateway's (bank's) public key, so the merchant can't read the card data."),
]}


def verify():
    """Extra checks on the computed questions (the generators assert as they build)."""
    bad = []
    if pow(pow(5, 41, 97), 23, 97) != 90:
        bad.append("DH twin")
    if pow(4, 5, 13 * 29) != 270:
        bad.append("RSA twin")
    return bad
