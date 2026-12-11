from topics import Q

TOPIC = {
    "id": "hashmac",
    "title": "Hash functions and MACs",
    "nav": "Hashes & MACs",
    "week": "Weeks 5-6",
    "exam": "Exam list: hash functions, MAC and their use",
    "summary": "How to tell that a message arrived unchanged and from the right sender: parity and checksums, keyless hashes, keyed MACs, and how they combine with encryption and signatures.",
    "notes": r"""
## Passive versus active attacks (Weeks 5-6)
- **Encryption** protects against **passive** attacks (snooping): attempts to learn or use information without affecting the system.
- **Message authentication** protects against **active** attacks: it verifies that the message is unaltered and that its origin is authentic, and can also check timeliness and sequence (1, 2, 3...).
- General approach: generate an **authentication tag** and append it to each message. The message itself does **not** have to be encrypted.

## MAC: message authentication code
- Source and destination share a secret key K.
- The source computes a fixed-length **MAC_m = F(K, m)** and sends it with m.
- The receiver recomputes F(K, m) on the m it received. If the two match and K is secret, m is accepted as authentic: unchanged, and sent by someone who holds K.

## Hash functions
- A hash function takes a **variable-size** message m and produces a **fixed-size** digest h = H(m) (also called hash value, message digest, hash code).
- **Unlike a MAC, a hash takes no secret key.**
- One-way: easy to compute, infeasible to reverse. A change in **any bit** of m gives a different hash value.
- To authenticate with a hash, the hash value itself must be protected (authenticated) when it is sent.

| Algorithm | Digest |
| MD4 / MD5 | 128 bits |
| SHA-1 (and SHA/SHS on the checksum slide) | 160 bits |
| SHA-2 family | SHA-224, SHA-256, SHA-384, SHA-512 (named after the digest length) |
| HAVAL | 128, 160, 192, 224 or 256 bits, using 3, 4 or 5 rounds; faster than MD5 |

## Using a hash for authentication (Weeks 5-6 diagrams)
1. **Hash and send, then compare**: Alice sends m with H(m); Bob hashes m again and compares. Only safe if H(m) can't be swapped along with m.
2. **Authentication and confidentiality**: send E[K, m || H(m)]. Bob decrypts, hashes m, compares. Encryption hides m and protects the hash.
3. **Authentication without encryption**: source and destination share a secret S. Send m together with H(m || S). Bob computes H(m || S) himself and compares. Hashing is much faster than encryption, and only holders of S can produce the value, so this acts like a MAC.
4. **Digital signatures** sign H(m), not m, because H(m) is much shorter (see the public-key page).

## Checksums
- Send n + k bits: the n-bit message plus a k-bit checksum computed from it.
- **Parity** (not cryptographic). Week 5-6 example with **odd** parity: data 1011 (three 1s) is sent as 10110; data 0110 (two 1s) is sent as 01101, so every sent block has an odd number of 1s.
- Parity detects an error in 1 bit (or any odd number of bits), **cannot detect 2 (or any even number of) bit errors**, and cannot say which bit is wrong, so it can't repair anything.
- **File checksum**: computed over all bits of the file, encrypted and stored with it; the receiver decrypts the stored c1, computes its own c2, and compares.
- **Keyed (cryptographic) checksum**: needs a key, e.g. DES or AES in a **chaining** mode, so each block depends on all earlier ones and the last block can serve as the checksum of the whole file.
- **Keyless checksum**: MD4/MD5 (128-bit), SHA/SHS (160-bit), also MD2, HAVAL, Snefru. Good for **integrity** (modification becomes hard to hide), but **no authentication**: the receiver can't prove who sent the message.

!! Keyless hash = integrity only. MAC (shared key) = integrity + authentication between the two key holders, but no non-repudiation, because the receiver could have made the tag too. Digital signature (private key) = integrity + authentication + non-repudiation.

## Which tool gives which property
| Tool | Key | Who can create | Who can verify | Gives |
| Hash H(m) | None | Anyone | Anyone | Integrity (detects change) |
| MAC: F(K, m), or H of m joined with a secret S | Shared secret | Anyone with K | Anyone with K | Integrity + authentication |
| Signature over H(m) | Sender's private key | Only the sender | Anyone with the public key | Integrity + authentication + non-repudiation |
| Encryption | Key | | | Confidentiality |
""",
    "demos": ["sorter"],
    "quizzes": [
        Q("What is the key difference between a hash function and a MAC?",
          ["A hash has a fixed-size output, while a MAC's output grows with the message", "*A MAC takes a secret key as input and a hash does not", "A hash needs a public key", "A MAC can only be used with encryption"],
          "Weeks 5-6: unlike a MAC, a hash function does not take a secret key as input. Both produce fixed-length outputs."),
        Q("Bob receives m and MAC_m. He recomputes F(K, m) and it matches. What can he conclude, assuming K is secret?",
          ["*m was not altered and came from someone who knows K", "m came from Alice, and she cannot later deny having sent it", "m was kept confidential in transit", "m is not a replay of an old message"],
          "A matching MAC shows integrity and authentication by a key holder. It gives no confidentiality (m may travel in the clear) and, since Bob knows K too, no non-repudiation."),
        Q("Which output size matches SHA-1?",
          ["128 bits", "*160 bits", "256 bits", "512 bits"],
          "SHA-1 creates a 160-bit hash. MD5 gives 128 bits; SHA-256 gives 256."),
        Q("Which hash family includes SHA-224, SHA-256, SHA-384 and SHA-512?",
          ["SHA-1", "*SHA-2", "MD5", "HAVAL"],
          "SHA-2 is named after the lengths of the digests it produces."),
        Q("Which of the following is a property of a cryptographic hash function from the slides?",
          ["It needs a shared secret key", "Its output grows with the message", "*A change in any bit of m gives a different hash value", "It can be decrypted back into m by anyone who has the right key"],
          "H takes any length input to a fixed-length digest, and any change in m changes H(m). There is no key and no decryption."),
        Q("Alice and Bob share a secret S but want to avoid encryption for speed. Which scheme from Weeks 5-6 authenticates m?",
          ["Send m and H(m)", "*Send m and H(m || S); Bob recomputes and compares", "Send E[K, m]", "Send m together with its parity bit, so Bob can check every byte"],
          "Hashing m together with the shared secret means only someone with S can produce the value, and hashing is much faster than encryption."),
        Q("Why is sending m together with a plain H(m) weak against an active attacker?",
          ["H(m) can be run backwards, so it reveals m to the attacker", "*The attacker can change m and simply recompute H(m)", "H(m) is longer than m, so sending both wastes bandwidth", "Bob has no way to compute H himself without the key"],
          "A keyless hash can be recomputed by anyone, so it must be protected (encrypted, keyed or signed) to authenticate anything."),
        Q("Which scheme from the slides gives BOTH confidentiality and message authentication?",
          ["m || H(m)", "*E[K, m || H(m)]", "m || H(m || S)", "m with an odd parity bit"],
          "Encrypting the message together with its hash hides m and protects the hash. Bob decrypts, hashes m and compares."),
        Q("Using odd parity, which block would be sent for the data bits 1101?",
          ["11011", "*11010", "11000", "01101"],
          "1101 already has three 1s (odd), so the parity bit is 0: 11010."),
        Q("With odd parity, the receiver gets the block 10010 (data 1001, parity bit 0). What does it know?",
          ["The block is correct", "*An error occurred, but it cannot tell which bit", "The parity bit itself is wrong, and the four data bits are correct", "Exactly two bits are wrong"],
          "1 + 0 + 0 + 1 + 0 = two 1s, an even count, so odd parity fails and an error is detected. Parity can't locate the bad bit, so it can't repair it."),
        Q("Which error can simple parity NOT detect?",
          ["A single flipped bit", "Three flipped bits", "*Two flipped bits", "Any odd number of flipped bits"],
          "Flipping two bits leaves the count of 1s with the same parity, so the check still passes."),
        Q("A keyless checksum such as MD5 provides which property?",
          ["Confidentiality", "*Integrity, but no authentication", "Integrity and non-repudiation", "Authentication, but no integrity"],
          "Weeks 5-6: keyless checksums make modification difficult (integrity) but the receiver cannot prove who sent the message."),
        Q("In a keyed cryptographic checksum using DES in chaining mode, why can the last block serve as the file's checksum?",
          ["It is the longest block, so it holds the most information", "*With chaining, each block depends on all previous blocks, so the last depends on every bit of the file", "It contains the secret key, which is mixed in at the very end", "It is the IV, which is chosen fresh for every file"],
          "Chaining links each block to all the earlier ones, which is the same idea as CBC."),
        Q("Message authentication protects against which kind of attack, according to Weeks 5-6?",
          ["Passive attacks such as snooping on or eavesdropping a message", "*Active attacks such as altering or forging messages", "Only denial of service", "Only traffic analysis"],
          "Encryption protects against passive attacks; message authentication protects against active attacks."),
        Q("Which statement about message authentication is correct?",
          ["The message must always be encrypted before the tag is computed", "*An authentication tag is appended, and the message itself need not be encrypted", "It only checks that messages arrive in the right order", "It needs public-key cryptography, with the tag made by a private key"],
          "The general approach on the slides: generate a tag, append it; the message can stay in the clear."),
        Q("A MAC is NOT enough to give non-repudiation because:",
          ["MAC tags are too short to resist a brute-force search", "*The receiver shares the key, so it could have produced the tag itself", "A MAC can't detect changes made to the message after it is sent over the network", "A MAC is only valid with a certificate from a CA"],
          "Both sides hold K, so a third party can't tell which of them made the tag. A signature uses a private key only the sender holds."),
        Q("A file is stored with an encrypted checksum c1. A user later computes c2 from the file. When is integrity confirmed?",
          ["When c1 is longer than c2", "*When the decrypted c1 equals c2", "When c2 can be decrypted", "When c1 and c2 differ in one bit"],
          "The receiver decrypts the stored checksum and compares it with an independently computed one. Equal means unchanged."),
        Q("Which algorithm on the slides produces digests of 128, 160, 192, 224 or 256 bits using 3, 4 or 5 rounds?",
          ["MD5", "SHA-1", "*HAVAL", "Snefru"],
          "HAVAL (Hash of Variable Length), described as faster than MD5."),
        Q("Why does a digital signature usually sign H(m) instead of m?",
          ["H(m) is secret", "*H(m) is much shorter than m, so signing is faster", "Signing m directly would reveal the private key to the receiver", "m cannot be encrypted"],
          "length H(m) << length(m), and public-key operations are slow, so the signature is computed over the digest."),
        Q("A downloaded file comes with an MD5 value published on the same web page. An attacker controls the page. What protection remains?",
          ["*None against the attacker: he can replace both the file and the hash", "Full integrity protection, because the hash is one-way", "Authentication of the publisher, since only they know the hash", "Non-repudiation, because the hash is tied to the original file"],
          "A keyless hash is only as trustworthy as the channel it arrived on. A signed hash or a MAC would stop this."),
        Q("Which property do a MAC and a digital signature BOTH provide?",
          ["Non-repudiation: the sender cannot deny sending it", "Confidentiality", "*Integrity and authentication of the origin", "Availability"],
          "Both detect modification and show who made the value (a key holder for a MAC, the private-key owner for a signature). Only the signature adds non-repudiation; neither hides the message."),
        Q("Which statement about the hash value of a message is correct?",
          ["It has the same length as the message", "*It has a fixed length, whatever the message length", "It is shorter than the message only when the message is over 1 KB", "It changes length with the key"],
          "A hash maps a variable-size input to a fixed-size output (e.g. 160 bits for SHA-1)."),
    ],
}
