from topics import Q

TOPIC = {
    "id": "symmetric",
    "title": "Symmetric cryptography",
    "nav": "Symmetric crypto",
    "week": "Weeks 3-4",
    "exam": "Exam list: stream vs block ciphers, keys, DES and AES and their variants (double/triple DES), working principles, modes of operation",
    "summary": "Cryptosystem vocabulary, classical substitution and transposition ciphers, stream versus block, DES inside and out, why double DES fails and triple DES works, AES, and the five block-cipher modes.",
    "notes": r"""
## Cryptosystem vocabulary (Weeks 3-4)
- Plaintext P (by convention UPPERCASE), ciphertext C (lowercase). C = E(K_E, P), P = D(K_D, C), and we need D(K_D, E(K_E, P)) = P.
- **Encryption** (encoding, enciphering) hides the meaning; **decryption** reverses it.
- **Cryptology** = **cryptography** (keeping messages secure) + **cryptanalysis** (breaking ciphertext).
- **Keyless** systems keep only the method secret (weak). **Symmetric**: K_E = K_D (or one is easily derived from the other). **Asymmetric / public key**: K_E differs from K_D and one is computationally infeasible to derive from the other.
- **Work factor**: the effort needed to break an encryption. Per Shannon (1948), only a system with the one-time pad's properties is unbreakable; practical ones are breakable given time, so the aim is to make breaking them too much work.
- An interceptor O between sender S and receiver R can **block** (availability), **intercept** (confidentiality), **modify** or **fabricate** (integrity). Encryption addresses most of these.

## Symmetric encryption
Five ingredients: plaintext, encryption algorithm, **secret key**, ciphertext, decryption algorithm. Two requirements: a strong algorithm (knowing E and C does not reveal P or K), and both sides get the key securely and keep it secret.

The big problem is **key management**: n users talking in pairs need **n(n - 1)/2** keys, growing with the square of n.

TIP: 10 users need 10 x 9 / 2 = 45 symmetric keys. With public keys each user needs one pair, so 2n = 20 keys.

## Classical ciphers
- **Substitution** replaces letters. **Caesar**: c = p + 3 mod 26 (key 3, or 'D'). Only 26 keys, so **exhaustive search** works; **statistical (frequency) analysis** with the English 1-gram table also breaks it (Week 3's 'khoor zruog' attack picks key 3, giving HELLO WORLD).
- A one-letter key gives a **monoalphabetic** cipher. A longer key gives a **polyalphabetic** one (two-key substitution, **Vigenere tableaux**), which hides letter frequencies much better.
- **One-time pad**: a long, non-repeating key used once and destroyed. **Vernam**: (letter + random number) mod 26.
- **Transposition** (permutation) rearranges letters: **columnar** (key = number of columns, e.g. HELLO WORLD in 3 columns, read by column, gives hlodeorxlwlx) and **rail-fence** (key = number of rails). Attacked by **anagramming** with digram/trigram frequencies: 1-gram frequencies look like English but 2-grams do not, so it's probably a transposition.
- **Product cipher**: E2(E1(P, K1), K2). It might not be stronger than its parts.

## What makes a good cipher
- Shannon's criteria (1949): secrecy should match the effort; keys and algorithm free from complexity; implementation as simple as possible; **error propagation limited**; ciphertext no larger than plaintext.
- **Confusion**: an attacker can't predict what happens to C when one character of P changes; the relationship between (P, K) and C is hidden.
- **Diffusion**: a change in P spreads over much of C, so an attacker needs much of C to infer anything.
- Commercial principles: sound mathematics, verified by experts, stood the test of time (DES, RSA, AES).

## Stream versus block ciphers
| | Stream cipher | Block cipher |
| Unit | One character (or bit) of P to one of C | A block of P to a block of C |
| Example in the slides | Polyalphabetic (Vigenere with key EXODUS) | Columnar transposition; DES, AES |
| Strengths (textbook) | Fast, low error propagation | High diffusion, immune to inserted symbols |
| Weaknesses (textbook) | Low diffusion, open to malicious insertion/modification | Slower, padding, an error affects a whole block |

!! In the Week 3 stream example, dropping one character of the key stream makes every later character decrypt wrongly: sender and receiver must stay in step.

## Cryptanalysis approaches (Week 3 wording)
1. **Ciphertext-only**: only C (the Caesar and columnar examples).
2. **Known plaintext**: the analyst has C and P and works out E (and then D).
3. **Probable plaintext**: a partial decryption matches part of C and gives clues.
4. **Chosen plaintext**: the analyst can get chosen messages encrypted and watch the effects.
5. **Chosen ciphertext**: the analyst has E and C and runs E on many candidate plaintexts until E(P) = C, to find the key.

## DES (Data Encryption Standard)
- **64-bit block**, **16 rounds**, **16 subkeys of 48 bits**. Substitutions give confusion, permutations give diffusion.
- Key: **56 bits** effective. The specified key is 64 bits (8 bytes), but the 8th bit of each byte is a **parity-check bit** (the XOR of the previous 7).
- Structure: **initial permutation (IP)**, 16 rounds, swap, **final permutation IP^-1** (the inverse of IP).
- Each round (Feistel): **L_i = R_(i-1)** and **R_i = L_(i-1) XOR f(R_(i-1), K_i)**.
- **f**: expand R from 32 to 48 bits (E table; 16 bits appear twice), XOR with the 48-bit subkey, split into 8 groups of 6 bits, each through an **S-box** (6 bits in, 4 bits out), then a fixed permutation **P**. **S-boxes are the only non-linear part of DES.**
- **S-box lookup**: for input b1..b6, bits b1b6 pick the **row** (0-3) and b2b3b4b5 the **column** (0-15). Week 3: S1 with 101111 is row 11 = 3, column 0111 = 7, value 7 = 0111.
- **Key schedule**: PC-1 drops the 8 parity bits and splits 56 bits into C0 and D0 (28 each). Each round both halves rotate left (**1 position in rounds 1, 2, 9 and 16, 2 positions otherwise**), then PC-2 picks 48 bits for K_i.
- **Decryption** uses the same algorithm with the subkeys in reverse order (K16 first).
- **Weak keys**: DES has 4 weak keys (e.g. 0101 0101 0101 0101 in hex). They make every subkey the same, so encryption is its own inverse: E_K(E_K(x)) = x.
- Problems: the key is fixed at 56 bits (2^56, about 10^15 keys). 1997: 3,500 machines took 4 months. 1998: a special DES-cracker machine took 4 days.

## Double DES and meet-in-the-middle
C = E_k2(E_k1(P)), with a 112-bit key. It sounds twice as strong, but the slide says it **only doubles the attacker's work**. The reason is the **meet-in-the-middle** attack: with one known (P, C) pair, encrypt P under all 2^56 values of k1 and store the results; decrypt C under all 2^56 values of k2 and look for a match in the middle. That is about 2 x 2^56 = 2^57 operations, not 2^112.

## Triple DES (3DES)
Not simply three encryptions with three keys. The slide's trick: **C = E(k1, D(k2, E(k1, P)))** and **P = D(k1, E(k2, D(k1, C)))**. Two keys, k1 used twice, D in the middle. Effective key length 112 bits, strong against all feasible known attacks.

TIP: With k1 = k2, E(k1, D(k1, E(k1, P))) collapses to E(k1, P): the encrypt-decrypt-encrypt form can talk to plain DES.

## AES (Advanced Encryption Standard)
- NIST call in 1997: public, royalty-free, a symmetric **block cipher for 128-bit blocks** with keys of **128, 192 and 256 bits**. 15 candidates in 1998, 5 finalists in 1999 (MARS, RC6, **Rijndael**, Serpent, Twofish). Rijndael (Daemen and Rijmen) won in 2001 and became **FIPS 197**.
- Rounds: **10, 12 or 14** for 128-, 192- and 256-bit keys. (One slide counts 9/11/13 "rounds": those are the full rounds before a last round that leaves out MixColumns.)
- Before the rounds, the state is XORed with the first 4 words of the key schedule.
- Each encryption round: **SubBytes** (byte substitution, confusion), **ShiftRows** (transposition, diffusion), **MixColumns** (shift and XOR, confusion and diffusion), **AddRoundKey** (XOR with 4 words of the key schedule).
- Decryption rounds: inverse shift rows, inverse substitute bytes, inverse add round key, inverse mix columns.

| | DES | AES |
| Created | 1976 | 1999 |
| Block size | 64 bits | 128 bits |
| Key length | 56 bits effective | 128, 192, 256 |
| Primitives | Substitution, permutation | Substitution, shift, bit mixing |
| Design | Open | Open |
| Design rationale | Closed (secret) | Open |
| Selection | Secret | Secret, but public comments accepted |
| Source | IBM | Independent Dutch cryptographers |

## Modes of operation
| Mode | Encryption | Slide properties |
| ECB | C_i = E_K(M_i) | Deterministic: equal blocks encrypt equally, so patterns show. Malleable: reorder C, reorder P. One bad ciphertext block does not spread. Not recommended for more than one block. |
| CBC | C_i = E_K(M_i XOR C_(i-1)), C_0 = IV | Randomized (random IVs). Each block depends on all earlier plaintext; reordering breaks decryption. One bit error in C_i garbles all of M_i and one bit of M_(i+1). Sequential, can't use parallel hardware. Pick a random IV and protect its integrity. |
| CFB | C_i = M_i XOR E_K(C_(i-1)), C_0 = IV | Randomized; depends on earlier blocks; errors spread a few blocks but it self-synchronizes; lower throughput; sequential. |
| OFB | E_K applied repeatedly to the IV makes a key stream XORed with M | Randomized; key stream can be pre-computed; error propagation limited; has the limitations of a stream cipher. |
| CTR | C_i = M_i XOR E_K(nonce + i) | Another way to build a pseudo-random generator. The nonce (number used once) works like an IV and need not be secret; only K is secret. |

!! ECB is the one that leaks the picture: identical plaintext blocks give identical ciphertext blocks. Try it in the demo below.

## DES S-box practice
Use the S1 table in the demo below: outer bits choose the row, inner four bits choose the column.
""",
    "demos": ["modes", "sbox"],
    "quizzes": [
        Q("How many keys do 20 users need if every pair must share its own symmetric key?",
          ["20", "40", "*190", "400"],
          "n(n - 1)/2 = 20 x 19 / 2 = 190. With public keys they would need only 2n = 40 keys."),
        Q("What are DES's block size and effective key length?",
          ["128-bit block, 56-bit key", "*64-bit block, 56-bit key", "64-bit block, 64-bit key", "56-bit block, 48-bit key"],
          "DES works on 64-bit blocks. The key is specified as 64 bits but 8 of them are parity bits, leaving 56."),
        Q("Why is the DES key said to be 56 bits when it is supplied as 64 bits?",
          ["8 bits are reserved for the IV", "*The 8th bit of each byte is a parity-check bit", "8 bits are discarded by the final permutation IP^-1 before output", "The last byte selects the S-box"],
          "Each byte's 8th bit is the XOR of the other seven, for error control. PC-1 drops them."),
        Q("In DES round i, which pair of equations is correct?",
          ["L_i = L_(i-1); R_i = R_(i-1) XOR K_i", "*L_i = R_(i-1); R_i = L_(i-1) XOR f(R_(i-1), K_i)", "L_i = f(R_(i-1), K_i); R_i = L_(i-1)", "L_i = R_(i-1) XOR K_i; R_i = L_(i-1)"],
          "That is the Feistel round on the Week 3-4 slides."),
        Q("Which part of DES is the ONLY non-linear element?",
          ["The initial permutation", "The expansion function E", "*The S-boxes", "The P permutation"],
          "The slides stress it: S-boxes are the only non-linear elements in DES. Everything else is a permutation, expansion or XOR."),
        Q("A DES S-box receives the 6 bits 110101. Which row and column of the S-box are used?",
          ["*Row 3, column 10", "Row 2, column 13", "Row 1, column 10", "Row 3, column 5"],
          "The outer bits b1 b6 = 1 and 1 give row 11 = 3. The inner bits b2..b5 = 1010 give column 10."),
        Q("What does each DES S-box do to its input?",
          ["Expands 32 bits to 48 bits", "*Maps 6 input bits to 4 output bits", "Maps 4 input bits to 6 output bits", "Permutes 64 bits"],
          "Eight S-boxes each turn 6 bits into 4, taking the 48-bit XOR result back down to 32 bits."),
        Q("How does DES decryption differ from DES encryption?",
          ["It uses a different set of S-boxes", "It runs 32 rounds", "*Same algorithm, subkeys applied in reverse order", "It needs the inverse of every S-box, applied in the same round order"],
          "Thanks to the Feistel structure, decryption is the same algorithm with K16 first and K1 last."),
        Q("In the DES key schedule, how far do C and D rotate each round?",
          ["1 position every round", "2 positions every round", "*1 position in rounds 1, 2, 9 and 16, otherwise 2", "2 positions in rounds 1, 2, 9 and 16, otherwise 1"],
          "From the key generation slide: shift one position if i = 1, 2, 9 or 16, two positions otherwise (28 shifts in total)."),
        Q("What is special about a DES weak key?",
          ["It has fewer than 56 effective bits, so brute force is quick", "*All 16 subkeys are identical, so encrypting twice gives back the plaintext", "It makes the S-boxes linear, so the cipher can be solved with algebra", "It works only in ECB mode, so repeated blocks always show"],
          "With a weak key every subkey is the same, so E_K(E_K(x)) = x: encryption and decryption are the same."),
        Q("Double DES uses two 56-bit keys. Why isn't it about 2^112 times as hard to break as DES?",
          ["Because the two keys must be equal", "Because DES is a group", "*A meet-in-the-middle attack needs only about 2^57 operations", "Because the parity bits of the two keys leak half of each key's bits"],
          "Encrypt P under every k1, decrypt C under every k2, and match in the middle: roughly 2 x 2^56 work, which only doubles the attacker's effort."),
        Q("Which formula is the Triple DES construction on the Week 3-4 slides?",
          ["C = E(k3, E(k2, E(k1, P)))", "*C = E(k1, D(k2, E(k1, P)))", "C = D(k1, E(k2, D(k1, P)))", "C = E(k2, E(k1, P))"],
          "The slide's tricks: D (not E) in the middle step and k1 used in steps 1 and 3. The first option is the naive three-key version the slide rejects; the last is double DES."),
        Q("What effective key length do the slides give for 3DES with two keys?",
          ["56 bits", "*112 bits", "168 bits", "192 bits"],
          "Two independent 56-bit keys: the slide says it doubles the effective key length to 112 bits, strong against all feasible known attacks."),
        Q("Which statement about AES is correct?",
          ["It uses 64-bit blocks and a 56-bit key", "*It uses 128-bit blocks and keys of 128, 192 or 256 bits", "It was designed by IBM and the NSA, with a secret rationale for the S-boxes", "Its key length is fixed at 128 bits"],
          "NIST's criteria: a symmetric block cipher for 128-bit blocks, usable with 128-, 192- and 256-bit keys."),
        Q("Which of these was the algorithm chosen as AES in 2001?",
          ["MARS", "Twofish", "Serpent", "*Rijndael"],
          "Rijndael by Vincent Rijmen and Joan Daemen was adopted as FIPS 197. MARS, RC6, Serpent and Twofish were the other finalists."),
        Q("How many rounds does AES use with a 256-bit key?",
          ["10", "12", "*14", "16"],
          "10, 12 or 14 rounds for 128-, 192- and 256-bit keys. (16 rounds is DES.)"),
        Q("Which is NOT one of the four steps of an AES encryption round?",
          ["SubBytes (substitute bytes)", "ShiftRows", "MixColumns", "*Expansion permutation E"],
          "AES rounds are substitute bytes, shift rows, mix columns and add round key. The expansion function belongs to DES's f."),
        Q("In AES, which step mainly provides diffusion through transposition?",
          ["SubBytes", "*ShiftRows", "AddRoundKey", "The key schedule"],
          "The slides tag byte substitution as confusion, shift rows as transposition (diffusion), mix columns as both, and add subkey as confusion."),
        Q("An image is encrypted block by block, and the outline of the picture is still visible in the ciphertext. Which mode was most likely used?",
          ["CBC", "CTR", "*ECB", "OFB"],
          "ECB is deterministic: identical plaintext blocks become identical ciphertext blocks, so patterns show."),
        Q("In CBC mode, one bit of ciphertext block C_i is flipped in transit. What happens on decryption?",
          ["Only that bit of M_i is wrong", "*All of M_i is garbled and one bit of M_(i+1) is wrong", "Every block from M_i to the end of the message is garbled", "Nothing, CBC corrects it"],
          "Week 3-4 CBC properties: an error in one block propagates to two blocks: all bits of M_i and one bit of M_(i+1)."),
        Q("Which CBC encryption equation is correct?",
          ["C_i = E_K(M_i) XOR C_(i-1)", "*C_i = E_K(M_i XOR C_(i-1)), with C_0 = IV", "C_i = M_i XOR E_K(C_(i-1))", "C_i = M_i XOR E_K(IV + i)"],
          "CBC XORs the plaintext with the previous ciphertext before encrypting. The third option is CFB, the fourth CTR."),
        Q("Which mode builds a key stream from E_K(nonce + i), where the nonce need not be secret?",
          ["ECB", "CBC", "CFB", "*CTR"],
          "Counter mode: C_i = M_i XOR E_K[nonce + i]. Sender and receiver share the nonce and the secret key."),
        Q("Which mode lets the key stream be computed before the message arrives, and is 'subject to the limitations of stream ciphers'?",
          ["ECB", "CBC", "*OFB", "CFB"],
          "OFB repeatedly encrypts the IV to make a pseudo-random stream; pre-processing is possible and error propagation limited."),
        Q("Which property does the Week 3-4 slide give for ECB mode?",
          ["Randomized encryption", "Errors propagate to the next block", "*Malleable: reordering ciphertext blocks reorders the plaintext", "Sequential: encryption cannot use parallel hardware, since each block needs the last"],
          "ECB is deterministic and malleable, and errors in one ciphertext block do not propagate."),
        Q("What is the difference between confusion and diffusion?",
          ["*Confusion hides how key and plaintext relate to the ciphertext; diffusion spreads each plaintext change widely", "Confusion spreads one plaintext change over many ciphertext bits; diffusion hides how the key relates to the ciphertext", "Both mean the same thing", "Confusion applies to stream ciphers only, diffusion to block ciphers only"],
          "Those are the Week 3 definitions; DES uses substitutions for confusion and permutations for diffusion."),
        Q("Which is an advantage of a stream cipher over a block cipher?",
          ["High diffusion", "Immunity to inserted symbols", "*Low error propagation and speed", "Resistance to malicious modification"],
          "A stream cipher encrypts each symbol on its own, so it is fast and one error affects one symbol. The trade-off is low diffusion."),
        Q("The cryptanalyst has a ciphertext and also the matching plaintext, and tries to deduce the encryption. Which approach is this?",
          ["Ciphertext-only", "*Known plaintext", "Chosen ciphertext", "Probable plaintext"],
          "Known plaintext attack: the analyst has C and P and needs to deduce E (and then D)."),
        Q("The Caesar cipher can be broken by trying every key. How many keys are there?",
          ["3", "*26", "52", "26!"],
          "A shift cipher has 26 possible keys (A to Z, or 0 to 25), small enough for exhaustive search."),
        Q("A ciphertext's single-letter frequencies match English, but its digram frequencies do not. What kind of cipher is it probably?",
          ["Caesar", "Vigenere", "*Transposition", "One-time pad"],
          "Transposition only rearranges letters, so 1-gram frequencies survive while n-grams for n > 1 are scrambled (Week 3)."),
        Q("Columnar transposition of HELLO WORLD into 3 columns, padded with X and read column by column, gives:",
          ["hloolelwrd", "*hlodeorxlwlx", "helloworldxx", "hlodxeorlwlx"],
          "Rows: HEL / LOW / ORL / DXX. Reading down the columns gives HLOD, EORX, LWLX, which is the slide's answer."),
        Q("Which statement about the one-time pad is correct?",
          ["It is a transposition cipher", "*Its key is long, non-repeating and used only once", "It can safely reuse a key page if the message is short", "It needs a 56-bit key"],
          "Pages of a large non-repeating key are used once and destroyed by both sides. Per Shannon, it's the model for unbreakable encryption."),
        Q("Which of Shannon's criteria says one error should not invalidate the whole ciphertext?",
          ["Simple implementation", "Keys free from complexity", "*Propagation of errors should be limited", "Size of C should be restricted"],
          "Criterion 4: errors happen, so their effects should be limited."),
    ],
}
