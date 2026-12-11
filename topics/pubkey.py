from topics import Q

TOPIC = {
    "id": "pubkey",
    "title": "Public-key crypto, signatures and PKI",
    "nav": "Public key, signatures, PKI",
    "week": "Weeks 5-6 (and Week 9 PKI)",
    "exam": "Exam list: RSA, Diffie-Hellman, digital signatures and certificates, their use in cryptography and PKI",
    "summary": "Which key does what, RSA key generation and use, Diffie-Hellman key exchange and its man-in-the-middle weakness, digital signatures, certificates, and the PKI that issues and revokes them.",
    "notes": r"""
## Symmetric versus public key (Weeks 5-6)
- Symmetric: K_enc = K_dec. Public key encryption (PKE): K_enc differs from K_dec.
- **Keys needed**: symmetric needs n(n - 1)/2 keys for n users; PKE needs only **2n** (one pair each). From O(n^2) down to O(n).
- PKE requirements: easy to encrypt and decrypt with the right key; computationally infeasible to derive the private key from the public key, or from a chosen-plaintext attack.
- PKE is **10,000+ times slower** than symmetric encryption (exponentiation versus bit operations), so we still need symmetric ciphers: PKE moves a symmetric session key, the session key encrypts the data.
- Popular public-key schemes: **RSA** (encryption and signatures), **Diffie-Hellman** (key exchange only, no encryption), **DSS** (digital signatures only, with SHA-1), elliptic curve cryptography.

## Which key? (the Alice and Bob slide)
| Alice encrypts with | Who can read it | What it gives |
| Bob's public key | Only Bob | Confidentiality |
| Her own private key | Anyone with her public key | Authentication of Alice and integrity (a signature) |
| Her own public key | Only Alice | Nothing useful for Bob |
| Bob's private key | (Alice shouldn't have it) | |

- Confidentiality: c = E[PU_B, p]; Bob recovers p = D[PR_B, c].
- Authentication and integrity: c = E[PR_A, p]; Bob checks with PU_A. Only Alice could have made c, and c can't be changed without PR_A.
- Both: c = E[PR_A, p], then c' = E[PU_B, c]. Bob decrypts with PR_B, then checks with PU_A.

!! Encrypt with the RECEIVER's public key for secrecy. Sign with the SENDER's private key for authenticity. The exam loves swapping these.

## RSA
Hard problem: **factoring** a large n into its primes. RSA works because P = E(D(P)) = D(E(P)): the order doesn't matter.

Key generation:
1. Choose two large random primes p and q.
2. n = p x q and phi(n) = (p - 1)(q - 1).
3. Choose e with 1 < e < phi(n) and **gcd(e, phi(n)) = 1**.
4. Compute d with 1 < d < phi(n) and **e x d = 1 (mod phi(n))**.
- Public key **(n, e)**; private key **(n, d)**. p, q and phi(n) stay private.
- Encrypt **C = M^e mod n**; decrypt **M = C^d mod n**.
- Security: secure today with a large enough key (the slides say at least 2048 bits; an older slide says over 1024 bits, about 300 decimal digits) and a correct implementation.

WALK: rsa_enc

## Diffie-Hellman key exchange
DH lets two parties who share nothing agree on a secret key over a public channel. It **does not encrypt** anything by itself. Week 9 describes it as the key exchange inside IPsec's IKE.
1. Public values: a large prime p and a base g.
2. X picks secret x, Y picks secret y (the Week 9 slide calls them "large primes"; any large secret numbers work).
3. X sends g^x mod p; Y sends g^y mod p.
4. X computes (g^y)^x mod p, Y computes (g^x)^y mod p. They are equal: the shared secret.
5. In IKE, X and Y then exchange identities and **certificates**, derive the crypto key, and enter a security association.

An eavesdropper sees p, g, g^x and g^y; getting x from g^x mod p is the discrete logarithm problem. But plain DH has **no authentication**: a man in the middle can do one exchange with each side. That is why IKE adds certificates.

WALK: dh

## Getting a symmetric key to someone with PKE (Weeks 5-6)
| Solution | S sends | Problem |
| 1 | E(k_PRIV-S, K) | Anyone with S's public key can read K |
| 2 | E(k_PUB-R, K) | Only R can read K, but R can't tell who sent it (no authentication) |
| 3 | E(k_PUB-R, E(k_PRIV-S, K)) | Good: only R can open it, and only S could have made it |

## Digital signatures
A type of electronic signature that validates the **authenticity and integrity** of a message. Properties of Sg(S, M):
- **Unforgeable**: only S can produce the pair [M, Sg(S, M)].
- **Authenticable / non-repudiation**: R can verify the signature comes from S, and it's firmly attached to M.
- **Not alterable**: once sent, neither S, R nor an attacker can change M + Sg (integrity).
- **Not reusable**: if M is received again, S detects that M is old.

Signing with PKE: C = E(P, K_PUB-R) for privacy, Sg = D(C, K_PRIV-S) for authenticity; R checks E(Sg, K_PUB-S) = C, then decrypts C with K_PRIV-R. In practice the signature is over **H(m)**, which is much shorter than m.

Typical use (Weeks 5-6): Alice hashes the message, encrypts the digest with **her private key** (the signature), attaches it, encrypts the package with **Bob's public key**. Bob decrypts with his private key, decrypts the digest with **Alice's public key**, hashes the plaintext himself, and compares.

WALK: rsa_sign

## Man-in-the-middle and why certificates exist
Charlie sits between Alice and Bob, gives each of them his own public key while pretending to be the other, and reads (and can change) everything. The fix is a **certificate**: a trusted third party (TTP) signs the binding between an identity and a public key, so "KPUB-X really is X's key".

## Certificates and trust hierarchies (Weeks 5-6)
- Trust can be implicit or explicit; an organization's hierarchy is a basis for trust. In the slide's company, the CEO (Sushil) signs a certificate for division manager Diana: M = <Diana, K_PUB-Diana>, signed with Sushil's private key.
- Diana signs certificates for her own managers and **attaches her own certificate**, so a certificate deep in the tree is a **chain** of pre-certificates back to the CEO. Anyone who trusts Sushil's public key can check the whole chain. Others can read a certificate, but only its issuer can update it.
- A digital certificate is an electronic ID: it contains the subject's public key and identity, information about the CA, a validity period, and the **CA's digital signature**.
- **Signing a certificate**: hash the unsigned certificate, encrypt the hash with the **CA's private key**. **Verifying**: decrypt the signature with the **CA's public key** and compare with your own hash of the certificate. If they match, it hasn't been tampered with.

## PKI (Weeks 5-6 and Week 9)
- **PKI** enables public-key cryptography in large, distributed settings. Elements: **policies** (rules), **procedures** (how keys are generated, managed, used), **products** (implement them).
- PKI services: create certificates, give them out, sign them, confirm or deny a certificate's validity when asked, and **revoke** certificates (entity no longer certified, or private key exposed).
- **CA (certificate authority)**: trusted; manages the whole certificate life cycle, binds identity to key with its signature, sets expiry dates, revokes certificates by publishing **revocation lists (CRL)**. Verifiers must check the CRL. Analogy: a credit card company.
- **RA (registration authority)**: the interface between user and CA; captures and authenticates the user's identity and submits the request. Analogy: the post office checking ID for a passport application.
- **VA (validation authority)**: the party a relying party asks to check a certificate.
- In practice: the user applies at the RA, the RA confirms identity to the CA, the CA issues the certificate, the user signs with it, the other party checks with the VA.
- **CSR (certificate signing request)**: the client creates a key pair, keeps the private key protected, sends the public key and identity to the CA in a CSR, and gets back an **X.509** certificate.
- Certificate-based authentication: the server presents its certificate, the client verifies it (against its trust store), optionally the client presents its own and the server verifies it, then access is granted.
""",
    "demos": ["dhcalc", "rsacalc"],
    "quizzes": [
        Q("Alice wants to send Bob a message that only Bob can read. Which key does she encrypt with?",
          ["Alice's private key", "Alice's public key", "*Bob's public key", "Bob's private key"],
          "Encrypting with Bob's public key means only Bob's private key can decrypt it."),
        Q("Alice encrypts a message with HER OWN private key. What does this achieve?",
          ["Only Bob can read it", "*Anyone with Alice's public key can read it, and it proves Alice produced it", "Nobody can read it", "It hides the message from everyone except Alice, since only she holds that key"],
          "This is the authentication (signature) use: anyone can decrypt with Alice's public key, but only Alice could have made it."),
        Q("Alice wants a message that is both secret and provably from her. Using the Weeks 5-6 scheme, what does she send?",
          ["E[PU_A, E[PR_B, p]]", "*E[PU_B, E[PR_A, p]]", "E[PR_B, E[PU_A, p]]", "E[PU_A, p]"],
          "Sign with her private key PR_A, then encrypt with Bob's public key PU_B. Bob undoes it with PR_B and then PU_A."),
        Q("RSA's security rests on the difficulty of which problem?",
          ["Computing discrete logarithms modulo a large prime number", "*Factoring a large number into its prime factors", "Finding hash collisions", "Inverting a permutation"],
          "Week 5-6: the underlying hard problem is finding the prime factors of a large number. Discrete logs are DH's problem."),
        Q("RSA with p = 5 and q = 11. What are n and phi(n)?",
          ["n = 55, phi(n) = 55", "*n = 55, phi(n) = 40", "n = 16, phi(n) = 40", "n = 55, phi(n) = 54"],
          "n = 5 x 11 = 55; phi(n) = (5 - 1)(11 - 1) = 4 x 10 = 40."),
        Q("RSA with phi(n) = 20. Which value can NOT be used as e?",
          ["3", "7", "*5", "9"],
          "e needs gcd(e, phi(n)) = 1. gcd(5, 20) = 5, so 5 is not allowed. 3, 7 and 9 share no factor with 20."),
        Q("RSA with phi(n) = 20 and e = 3. What is d?",
          ["3", "*7", "13", "17"],
          "We need 3 x d = 1 (mod 20). 3 x 7 = 21 = 20 + 1, so d = 7 (the slide example)."),
        Q("Using the slide's keys n = 33, e = 3, what is the RSA encryption of M = 2?",
          ["6", "*8", "9", "2"],
          "C = M^e mod n = 2^3 mod 33 = 8."),
        Q("In RSA, which values make up the PUBLIC key?",
          ["(p, q)", "(n, d)", "*(n, e)", "(phi(n), e)"],
          "Public key (n, e); private key (n, d). p, q and phi(n) must stay private."),
        Q("Which statement about Diffie-Hellman is correct?",
          ["It encrypts the message with the shared key it has just agreed on with the other side", "It needs a pre-shared secret", "*It only allows the secure exchange of a secret key, with no encryption", "It provides digital signatures"],
          "Weeks 5-6: Diffie-Hellman only allows secure exchange of a secret key. The key is then used by a symmetric cipher."),
        Q("Diffie-Hellman with p = 23, g = 5. Alice's secret is a = 6. What does she send to Bob?",
          ["5^6 = 15625", "*8", "6", "19"],
          "A = g^a mod p = 5^6 mod 23 = 15625 mod 23 = 8. (19 is Bob's value when b = 15.)"),
        Q("Diffie-Hellman with p = 11, g = 2, a = 3, b = 4. What shared key do Alice and Bob compute?",
          ["3", "*4", "5", "8"],
          "A = 2^3 mod 11 = 8, B = 2^4 mod 11 = 5. Alice: 5^3 mod 11 = 125 mod 11 = 4. Bob: 8^4 mod 11 = 4096 mod 11 = 4."),
        Q("What does an eavesdropper on a Diffie-Hellman exchange see?",
          ["The secrets x and y", "The shared key", "*p, g, g^x mod p and g^y mod p", "Nothing at all"],
          "The public values travel in the clear. Recovering x from g^x mod p (a discrete logarithm) is the hard part."),
        Q("Why is plain Diffie-Hellman vulnerable to a man-in-the-middle attack?",
          ["Its exponents are too small to resist a brute-force search by the attacker", "*It does not authenticate who is on the other end", "It uses symmetric keys", "The prime p is secret"],
          "Nothing ties g^x to a person, so an attacker can run one exchange with each side. IKE adds identities and certificates to fix this."),
        Q("In IPsec's IKE, what happens right after the Diffie-Hellman values are exchanged, according to Week 9?",
          ["The DH values are published in a CRL so others can check them", "*They swap identities and certificates, derive the key, and enter a security association", "The session ends and a new one starts with the shared key", "X and Y immediately encrypt all further traffic with the raw DH value, using DES in ECB mode"],
          "The certificates authenticate the identities that the DH step alone cannot."),
        Q("S picks a session key K and sends E(k_PUB-R, K) to R. What is the remaining weakness, per Weeks 5-6?",
          ["Anyone can read K", "*R has no assurance that S sent it", "K is too short", "R cannot decrypt it"],
          "Solution 2: only R can decode K, but anybody could have encrypted with R's public key, so there is no authentication. Solution 3 adds S's private key."),
        Q("Which Weeks 5-6 solution for sending a symmetric key K gives both secrecy and authentication?",
          ["E(k_PRIV-S, K)", "E(k_PUB-R, K)", "*E(k_PUB-R, E(k_PRIV-S, K))", "E(k_PUB-S, K)"],
          "Only R can open the outer layer, and only S could have made the inner one."),
        Q("Which is NOT a property of digital signatures listed in Weeks 5-6?",
          ["Unforgeable", "Not alterable", "Not reusable", "*Confidential: hides the message from outsiders"],
          "A signature gives unforgeability, authenticity/non-repudiation, integrity and non-reusability. Hiding the message needs encryption."),
        Q("Bob verifies Alice's signature on a document. Which key does he use?",
          ["Bob's private key", "Bob's public key", "Alice's private key", "*Alice's public key"],
          "Alice signs with her private key; anyone verifies with her public key."),
        Q("What does a certificate authority's signature on a certificate assert?",
          ["That the subject's private key is stored safely and has never been shared with anyone", "*That the public key in the certificate really belongs to the named identity", "That the subject is trustworthy in business", "That the certificate is encrypted"],
          "The TTP's signature certifies the binding of K_PUB-X to X's identity."),
        Q("To check that a certificate hasn't been tampered with, a verifier:",
          ["Decrypts the whole certificate with the verifier's own private key", "*Decrypts the signature with the CA's public key and compares it with its own hash", "Asks the subject to send its private key and tests that it matches", "Re-signs the certificate with the CA's private key and checks that the two signatures match"],
          "The CA signed a hash of the certificate with its private key; anyone holding the CA's public key can check it."),
        Q("Which PKI component captures and authenticates a user's identity and passes the certificate request on to the CA?",
          ["Validation authority", "*Registration authority", "Certificate revocation list", "Key distributor"],
          "The RA is the interface between user and CA (the post office in the passport analogy)."),
        Q("A company's private key was stolen. What should its CA do?",
          ["Issue the same certificate again", "*Revoke the certificate and publish it in a certificate revocation list", "Change the company's public key inside the existing certificate and re-sign it", "Nothing, certificates expire anyway"],
          "PKI invalidates certificates whose private keys have been exposed, publishing revocation lists that verifiers must check."),
        Q("In the slides' company example, Debbie's certificate includes Diana's certificate, which was signed by the CEO. Why?",
          ["To make the certificate harder to copy by making it longer", "*So anyone who trusts the CEO's key can verify the whole chain down to Debbie", "Because Debbie's public key must be kept secret from outsiders, so only the CEO can read it", "Because Diana has no private key of her own to sign with"],
          "Each manager attaches her own certificate, building a chain of trust back to the root (the CEO)."),
        Q("Which three elements of a PKI does Week 9 list?",
          ["Hashes, MACs and signatures", "*Policies, procedures and products", "Users, groups and roles", "CAs, RAs and firewalls"],
          "Policies define rules, procedures dictate how keys are generated and used, products implement them."),
        Q("Why do systems still use symmetric encryption when public-key encryption exists?",
          ["Symmetric keys are easier to distribute", "*Public-key encryption is about 10,000 times slower", "Public-key encryption can't encrypt text", "Symmetric encryption gives non-repudiation, which public-key encryption cannot"],
          "PKE uses exponentiation; symmetric ciphers use fast bit operations. PKE is used to exchange the symmetric key."),
        Q("How many keys do 50 users need in total with public-key encryption?",
          ["50", "*100", "1,225", "2,500"],
          "One key pair per user: 2n = 100. Pairwise symmetric keys would need 50 x 49 / 2 = 1,225."),
        Q("Which scheme from the Weeks 5-6 list provides only a digital signature function, with SHA-1?",
          ["RSA", "Diffie-Hellman", "*DSS (Digital Signature Standard)", "AES"],
          "DSS provides only a digital signature function. RSA does encryption and signatures; DH only key exchange."),
        Q("In a CSR (certificate signing request), what does the client send to the CA?",
          ["Its private key and identity", "*Its public key and identity information", "Both keys", "Only a hash of its private key, so the CA can check it later"],
          "The private key stays protected in the client's key store. The CA returns an X.509 certificate."),
    ],
}
